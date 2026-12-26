// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The share gate (core/share_gate.hpp) on the LTC node: the record is fed by
// the node's own handlers, the waits end, and main_ltc.cpp asks the gate for
// the logins, for a job on no share, and for the mint. The rule itself is tested in core
// (core/test/share_gate_test.cpp).
//
// Driven on a real ltc::NodeImpl: the version handler, the share requests
// with their replies, the store, think() on its compute thread, the reload of
// a LevelDB store, and the end of a connection. The share-request sender is a
// recorder; each test answers the requests itself.
//
//   - A peer's version message that names a share this node lacks opens a
//     claim; one that names none, or a held one, opens none.
//   - The claim is asked of the peer that named it, also while other peers
//     are connected, and ends after MAX_EMPTY_RETRIES failures there.
//   - A failure counts only when its request was sent a request timeout (15 s)
//     after the last one that counted: three empty answers take 30 s, three
//     silent requests 45 s, three busy peers in one second are one failure.
//   - A share is not asked for again while its request is in flight or its
//     reply is on the way to the store.
//     A reply cut by the ingest budget is no failure of the peer.
//   - A reply without the share asked for counts as a failure; one with it
//     ends the claim, and the store counts as unexamined until think() ran.
//   - think() (run_think and clean_tracker) ends the wait of the store, or
//     names the parents it wants: each ends after MAX_EMPTY_RETRIES failures.
//   - Stored shares that were never verified count as waiting from the load.
//   - A peer that leaves takes its claim with it.
//   - While a peer is connected, a head that is not verified is no best
//     share, for either node: no job is built on it, and it holds. With no
//     peer the tallest stored head is the best share.
//
// Folded into the EXISTING allowlisted `share_test` target (the #769 trap).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <cctype>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <future>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <source_location>
#include <string>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include <boost/asio.hpp>

#include <c2pool/storage/sharechain_storage.hpp>
#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/pack.hpp>
#include <core/share_gate.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/node.hpp>
#include <impl/ltc/share.hpp>
#include <sharechain/share.hpp>

#include "think_pipeline_settle.hpp"

namespace {

using boost::asio::ip::tcp;
using ltc_test::settle;
namespace gate = core::share_gate;

constexpr int kMaxFailed = gate::ShareRecord<NetService>::kMaxFailed;
constexpr uint32_t kBits = 0x1e0fffff;
constexpr std::chrono::seconds kPace{ltc::NodeImpl::SHARE_REQUEST_TIMEOUT_SEC};

uint256 H(uint64_t n) { return uint256(0x660000 + n); }
const uint256 kWanted = H(0xbe57);

// share_test.cpp's golden v35 share (type 0x23), as restart_reload_window_test.cpp.
constexpr const char* kGoldenShareHex =
    "23fd9601fe00000020654f11363698fc9a54e43f126f294bd1a33b650148e8b6bb532fc0"
    "8500cb6966e8103066140b041db0022a77e3af9c1de80a16583bed2a6179b63ed410b890"
    "b113cfd0fcd68bafa4096779b90503fd823100731a92d3226d6839617a4b447852353747"
    "66374a575a756e6e43324a7a37325351747746544b68dec14025000000000000fe2302a4"
    "1fb37f52f6747afbbeae61462feaa40b8b3655f8fb7af60843111101ec5f958e93b9a76bb"
    "46536bf807b1caef9635f432d982bd907eb5050130b6ec00aeabc2bb9ca34c5f1ba0bd332"
    "fc3d217d9853754fe42797e32cf9ddddcab6f66ab8056f1b64efa2157281c406fc6a5d9de"
    "6db5e2adf63c86646a4edc91c51f86d74c707c0221e8828011ef310306675b32100739905"
    "93df0d00000000000000000000000100000000000000c357550d5a390b342f665a3d853c0"
    "39a626b803bb37976c20ba0b5ee5a56fceedc0220e67c088987582af73218c99820276bbf"
    "0004c5c18f7dd691f9c4326bfd9930d5567a6d109fec00f4eca887c42e80ddaa57df9bda8"
    "db8b277110a50a9a268b6";

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
    return prefix;
}

struct StubCommunicator : public core::ICommunicator
{
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override { return test_prefix(); }
};

// A peer: one real TCP connection on loopback, so peer->addr() is a real one.
struct Link
{
    tcp::acceptor acceptor;
    tcp::socket ours;
    tcp::socket theirs;
    explicit Link(boost::asio::io_context& ioc)
        : acceptor(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0)), ours(ioc), theirs(ioc)
    {
        ours.connect(acceptor.local_endpoint());
        theirs = acceptor.accept();
    }
};

struct GateNode : public ltc::NodeImpl
{
    std::vector<std::pair<uint256, NetService>> asked;   // request id, peer asked
    std::vector<uint256> asked_hash;

    explicit GateNode(boost::asio::io_context& ioc) : ltc::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_context = &ioc;
        m_nonce = 0x5e1f;
        m_share_getter = decltype(m_share_getter)(
            &ioc,
            [this](uint256 id, peer_ptr to, std::vector<uint256> hashes, uint64_t, std::vector<uint256>) {
                asked.emplace_back(id, to->addr());
                asked_hash.push_back(hashes.at(0));
            },
            3600);   // no timeout inside a test: the test ends each request
    }
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using ltc::NodeImpl::m_clean_running;
    using ltc::NodeImpl::drain_pending_adds;
    using ltc::NodeImpl::m_downloading_shares;
    using ltc::NodeImpl::m_peers;
    using ltc::NodeImpl::m_pending_adds;
    using ltc::NodeImpl::m_storage;
    using ltc::NodeImpl::m_think_running;
    using ltc::NodeImpl::m_tracker;
    using ltc::NodeImpl::processing_shares_phase2;
    using ltc::NodeImpl::SHARE_REQUEST_TIMEOUT_SEC;

    // The clock of the pace between two requests that count.
    std::chrono::steady_clock::time_point clock = std::chrono::steady_clock::now();
    std::chrono::steady_clock::time_point share_ask_now() const override { return clock; }

    gate::Decision serves_as(bool may_start_chain) { return gate::decide(share_gate_inputs(may_start_chain)); }
    bool claim() const { return share_record().waits().peer_claims_best; }
    bool unverified() const { return share_record().waits().unverified_shares; }

    void answer_last_empty() { got_share_reply(asked.back().first, ltc::ShareReplyData{}); }
    // A reply with `shares`, whose hashes are already known (the verify pool
    // computes only an unset one).
    void answer_last(const std::vector<std::pair<uint256, uint256>>& shares)
    {
        ltc::ShareReplyData reply;
        for (const auto& [hash, prev] : shares) {
            auto* s = new ltc::MergedMiningShare(hash, prev);
            s->m_bits = kBits;
            s->m_max_bits = kBits;
            s->m_timestamp = static_cast<uint32_t>(std::time(nullptr));
            ltc::ShareType v;
            v = s;
            reply.owned().m_items.push_back(v);
        }
        got_share_reply(asked.back().first, reply);
    }

    // A share in the chain; a verified one also in the verified set.
    void add_share(const uint256& hash, const uint256& prev, bool verified)
    {
        const auto now = static_cast<uint32_t>(std::time(nullptr));
        auto* s = new ltc::MergedMiningShare(hash, prev);
        s->m_desired_version = 36;
        s->m_bits = kBits;
        s->m_max_bits = kBits;
        s->m_timestamp = now;
        s->m_min_header.m_bits = 0x1b0fffff;
        s->m_min_header.m_timestamp = now;
        ltc::ShareType v;
        v = s;
        m_tracker.add(v);
        m_tracker.chain.get_index(hash)->time_seen = now;
        if (verified)
            m_tracker.verified.add(m_tracker.chain.get_share(hash));
    }
};

class LtcShareGateWiring : public ::testing::Test
{
protected:
    boost::asio::io_context ioc;
    StubCommunicator stub;
    std::vector<std::unique_ptr<Link>> links;
    uint64_t next_nonce = 0xa1;

    // The node's address store and LevelDB are files of this test only.
    std::filesystem::path saved = core::filesystem::data_dir_override();
    std::filesystem::path dir;
    void SetUp() override
    {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path()
            / ("c2pool-ltc-share-gate-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        core::filesystem::set_data_dir(dir);
    }
    void TearDown() override
    {
        core::filesystem::set_data_dir(saved);
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    ltc::NodeImpl::peer_ptr make_peer()
    {
        links.push_back(std::make_unique<Link>(ioc));
        auto sock = std::make_shared<core::Socket>(
            std::make_unique<tcp::socket>(std::move(links.back()->ours)), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        return std::make_shared<ltc::NodeImpl::peer_t>(sock);
    }

    // The peer's version message, naming `best`.
    ltc::NodeImpl::peer_ptr handshake(GateNode& node, const uint256& best)
    {
        auto peer = make_peer();
        const uint64_t nonce = next_nonce++;
        const auto verdict = node.handle_version(
            ltc::message_version::make_raw(
                ltc::PoolConfig::ADVERTISED_PROTOCOL_VERSION, 1, addr_t{1, NetService{"0.0.0.0", 0}},
                addr_t{1, NetService{"0.0.0.0", ltc::PoolConfig::P2P_PORT}}, nonce,
                std::string("/c2pool:test/"), 1, best),
            peer);
        EXPECT_TRUE(verdict.has_value());
        EXPECT_EQ(node.m_peers.count(nonce), 1u);
        return peer;
    }

    // Run what is queued: a reply goes through the verify pool and back.
    template <typename Pred>
    bool run_until(Pred pred)
    {
        const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(30);
        while (!pred()) {
            if (std::chrono::steady_clock::now() > limit)
                return false;
            ioc.restart();
            ioc.run_for(std::chrono::milliseconds(5));
        }
        return true;
    }
    void run_a_while()   // the drain timer of an empty reply is 50 ms
    {
        ioc.restart();
        ioc.run_for(std::chrono::milliseconds(200));
    }
};

} // namespace

// ── claims ──────────────────────────────────────────────────────────────────

TEST_F(LtcShareGateWiring, AVersionMessageThatNamesAShareOpensAClaim)
{
    GateNode node(ioc);
    handshake(node, uint256{});
    EXPECT_FALSE(node.claim()) << "a peer without a best share claims none";
    EXPECT_FALSE(node.serves_as(true).hold()) << "two empty nodes: both serve";

    const auto peer = handshake(node, kWanted);
    EXPECT_TRUE(node.claim());
    ASSERT_EQ(node.asked.size(), 1u);
    EXPECT_EQ(node.asked[0].second, peer->addr());
    EXPECT_EQ(std::string(node.serves_as(true).reason), gate::kDownloadingReason);
}

TEST_F(LtcShareGateWiring, AHeldShareIsNoClaim)
{
    GateNode node(ioc);
    node.m_think_running.store(true);   // no think in this test
    node.add_share(kWanted, uint256{}, /*verified=*/false);
    handshake(node, kWanted);
    EXPECT_FALSE(node.claim());
    EXPECT_TRUE(node.asked.empty());
}

TEST_F(LtcShareGateWiring, AClaimIsAskedOfThePeerThatNamedItAndEndsAfterThreeFailures)
{
    GateNode node(ioc);
    const auto other = handshake(node, uint256{});
    const auto named_by = handshake(node, kWanted);
    ASSERT_EQ(node.asked.size(), 1u);
    node.answer_last_empty();   // the first failure at the peer
    run_a_while();
    // The parent-fetch rotation asks the other peer: its failure is not one
    // of the peer that named the share.
    ASSERT_EQ(node.asked.size(), 2u);
    ASSERT_EQ(node.asked[1].second, other->addr());
    node.answer_last_empty();
    run_a_while();
    ASSERT_EQ(node.asked.size(), 2u);

    for (int failed = 1; failed < kMaxFailed; ++failed) {
        ASSERT_TRUE(node.claim()) << failed << " failures";
        ASSERT_TRUE(node.serves_as(true).hold());
        node.clock += kPace;
        node.ask_waited_shares();
        ASSERT_EQ(node.asked.size(), static_cast<size_t>(2 + failed));
        EXPECT_EQ(node.asked.back().second, named_by->addr()) << "asked of the peer that named it";
        EXPECT_EQ(node.asked_hash.back(), kWanted);
        node.answer_last_empty();
        run_a_while();
        ASSERT_EQ(node.asked.size(), static_cast<size_t>(2 + failed));
    }
    EXPECT_FALSE(node.claim()) << "the third failure at that peer ends the claim";
    EXPECT_FALSE(node.serves_as(true).hold()) << "a node that may start a chain serves";
    EXPECT_TRUE(node.serves_as(false).hold()) << "one that may not waits on";
    node.clock += kPace;
    node.ask_waited_shares();
    EXPECT_EQ(node.asked.size(), static_cast<size_t>(1 + kMaxFailed)) << "nothing left to ask for";
}

// The gate asks once a second. A peer whose tracker is busy answers empty at
// once: its claim still lasts two request timeouts, and it is asked three
// times.
TEST_F(LtcShareGateWiring, ThreeEmptyAnswersTakeThirtySeconds)
{
    GateNode node(ioc);
    const auto peer = handshake(node, kWanted);
    int second = 0;
    size_t answered = 0;
    for (; second < 120 && node.claim(); ++second, node.clock += std::chrono::seconds(1)) {
        node.ask_waited_shares();
        if (node.asked.size() > answered) {
            node.answer_last_empty();
            answered = node.asked.size();
        }
        if (node.claim())
            EXPECT_TRUE(node.serves_as(true).hold()) << "second " << second;
    }
    EXPECT_EQ(second, 2 * GateNode::SHARE_REQUEST_TIMEOUT_SEC + 1) << "ended in second 30";
    EXPECT_EQ(node.asked.size(), 3u);
    for (const auto& a : node.asked)
        EXPECT_EQ(a.second, peer->addr());
}

// A silent peer: each request ends with its timeout, the next follows at once.
TEST_F(LtcShareGateWiring, ThreeSilentRequestsTakeFortyFiveSeconds)
{
    GateNode node(ioc);
    handshake(node, kWanted);   // sends the first request
    size_t sent = 1, ended = 0;
    auto sent_at = node.clock;
    int second = 0;
    for (; second < 120; ++second, node.clock += std::chrono::seconds(1)) {
        if (ended < sent && node.clock - sent_at >= kPace) {
            node.answer_last_empty();   // as the request's timer does
            ++ended;
        }
        if (!node.claim())
            break;
        node.ask_waited_shares();
        if (node.asked.size() > sent) {
            sent = node.asked.size();
            sent_at = node.clock;
        }
    }
    EXPECT_EQ(second, 3 * GateNode::SHARE_REQUEST_TIMEOUT_SEC);
    EXPECT_EQ(sent, 3u);
}

// A missing parent is asked of the other peers at once after an empty answer.
// Three busy peers in one second are one failure of its wait.
TEST_F(LtcShareGateWiring, ThreeBusyPeersAreOneFailureOfAParent)
{
    GateNode node(ioc);
    for (int i = 0; i < 3; ++i)
        handshake(node, uint256{});
    node.m_think_running.store(true);
    node.add_share(H(0x78), H(0x77), /*verified=*/false);
    node.m_think_running.store(false);
    node.run_think();
    ASSERT_TRUE(settle(node, ioc));
    for (size_t i = 0; i < 3; ++i) {
        ASSERT_EQ(node.asked.size(), i + 1);
        node.answer_last_empty();
        run_a_while();
    }
    std::set<NetService> asked_of;
    for (const auto& a : node.asked)
        asked_of.insert(a.second);
    ASSERT_EQ(asked_of.size(), 3u) << "each peer once";
    EXPECT_TRUE(node.unverified());
    EXPECT_TRUE(node.serves_as(true).hold());
    for (int counted = 2; counted <= kMaxFailed; ++counted) {
        ASSERT_TRUE(node.unverified()) << "before failure " << counted;
        node.clock += kPace;
        node.ask_waited_shares();
        node.answer_last_empty();
    }
    EXPECT_FALSE(node.unverified());
}

TEST_F(LtcShareGateWiring, AShareInFlightIsNotAskedForAgain)
{
    GateNode node(ioc);
    node.m_think_running.store(true);   // the store stays unexamined
    handshake(node, kWanted);
    ASSERT_EQ(node.asked.size(), 1u);
    node.m_downloading_shares.clear();   // as every think cycle does
    node.clock += kPace;
    node.ask_waited_shares();
    EXPECT_EQ(node.asked.size(), 1u) << "the first request has not ended";

    // The reply is in, its shares are not in the store yet (nothing ran). A
    // root share: no parent for the reply's own walk to ask for.
    node.answer_last({{kWanted, uint256{}}});
    ASSERT_FALSE(node.m_tracker.chain.contains(kWanted));
    node.clock += kPace;
    node.ask_waited_shares();
    EXPECT_EQ(node.asked.size(), 1u) << "the answer is on its way to the store";

    ASSERT_TRUE(run_until([&] { return node.m_tracker.chain.contains(kWanted); }));
    EXPECT_FALSE(node.claim()) << "in the store: the claim is over";
    EXPECT_TRUE(node.unverified()) << "think() has not looked at it yet";
    EXPECT_TRUE(node.serves_as(true).hold());

    // think() looks at the store and wants no parent (a root share): nothing
    // is waited for any more.
    node.m_think_running.store(false);
    node.run_think();
    ASSERT_TRUE(settle(node, ioc));
    EXPECT_FALSE(node.unverified()) << "think() has looked at the store";
    EXPECT_EQ(node.share_record().tracked_parents(), 0u);
}

TEST_F(LtcShareGateWiring, AReplyThatWaitsForTheStoreIsStillInFlight)
{
    GateNode node(ioc);
    node.m_think_running.store(true);
    handshake(node, kWanted);
    node.m_downloading_shares.clear();
    std::promise<void> held, release;
    std::thread cycle([&] {   // a think cycle holds the tracker lock
        std::unique_lock<std::shared_mutex> lock(node.tracker_mutex());
        held.set_value();
        release.get_future().wait();
    });
    held.get_future().wait();
    node.answer_last({{kWanted, H(1)}});
    const bool queued = run_until([&] { return !node.m_pending_adds.empty(); });
    node.clock += kPace;
    node.ask_waited_shares();
    const size_t asked = node.asked.size();
    release.set_value();
    cycle.join();
    ASSERT_TRUE(queued);
    EXPECT_EQ(asked, 1u) << "the answer is in the queue behind the tracker lock";
    ASSERT_TRUE(node.claim());
    node.drain_pending_adds();
    EXPECT_TRUE(node.m_tracker.chain.contains(kWanted));
    EXPECT_FALSE(node.claim());
}

// The ingest budget may drop the front of a waiting batch, the share asked
// for among it: that is no failure of the peer.
TEST_F(LtcShareGateWiring, AnEvictedReplyIsNoFailure)
{
    GateNode node(ioc);
    node.m_think_running.store(true);
    const auto peer = handshake(node, kWanted);
    for (int i = 0; i < kMaxFailed; ++i) {
        ltc::HandleSharesData batch;
        batch.m_ask = std::make_shared<const ltc::ShareAsk>(ltc::ShareAsk{peer->addr(), kWanted});
        for (const uint256& hash : {kWanted, H(0x9000 + i)}) {
            auto* s = new ltc::MergedMiningShare(hash, uint256{});
            s->m_bits = kBits;
            ltc::ShareType v;
            v = s;
            batch.add(v, {});
        }
        batch.evict_oldest(1, 0);
        node.processing_shares_phase2(batch, peer->addr());
        ASSERT_TRUE(node.m_tracker.chain.contains(H(0x9000 + i)));
    }
    EXPECT_TRUE(node.claim());
}

TEST_F(LtcShareGateWiring, AReplyWithoutTheShareIsAFailure)
{
    GateNode node(ioc);
    node.m_think_running.store(true);
    handshake(node, kWanted);
    for (int failed = 1; failed <= kMaxFailed; ++failed) {
        ASSERT_TRUE(node.claim()) << "before failure " << failed;
        ASSERT_EQ(node.asked.size(), static_cast<size_t>(failed));
        const uint256 stray = H(0x5000 + failed);
        node.answer_last({{stray, uint256{}}});
        ASSERT_TRUE(run_until([&] { return node.m_tracker.chain.contains(stray); }));
        node.clock += kPace;
        node.ask_waited_shares();
    }
    EXPECT_FALSE(node.claim());
    EXPECT_EQ(node.asked.size(), static_cast<size_t>(kMaxFailed));
}

TEST_F(LtcShareGateWiring, APeerThatLeavesTakesItsClaimWithIt)
{
    for (const bool by_error : {true, false}) {
        SCOPED_TRACE(by_error ? "error()" : "close_connection()");
        GateNode node(ioc);
        const auto peer = handshake(node, kWanted);
        ASSERT_TRUE(node.claim());
        ASSERT_EQ(node.share_record().tracked_peers(), 1u);
        if (by_error)
            node.error(std::string("the link is gone"), peer->addr());
        else
            node.close_connection(peer->addr());
        EXPECT_FALSE(node.claim());
        EXPECT_EQ(node.share_record().tracked_peers(), 0u);
        EXPECT_FALSE(node.serves_as(true).hold());
        EXPECT_EQ(std::string(node.serves_as(false).reason), gate::kNoPeersReason);
    }
}

// ── the store ───────────────────────────────────────────────────────────────

TEST_F(LtcShareGateWiring, ThinkNamesTheParentAndItsWaitEnds)
{
    for (const bool by_clean : {false, true}) {
        SCOPED_TRACE(by_clean ? "clean_tracker()" : "run_think()");
        GateNode node(ioc);
        handshake(node, uint256{});
        node.m_think_running.store(true);
        const uint256 missing = H(0x77);
        node.add_share(H(0x78), missing, /*verified=*/false);
        node.m_think_running.store(false);
        if (by_clean)
            node.clean_tracker();
        else
            node.run_think();
        ASSERT_TRUE(settle(node, ioc));
        ASSERT_EQ(node.share_record().tracked_parents(), 1u);
        EXPECT_TRUE(node.unverified());
        EXPECT_TRUE(node.serves_as(true).hold());

        // think() asked for it; each further request is the gate's.
        for (int failed = 0; failed < kMaxFailed; ++failed) {
            ASSERT_TRUE(node.unverified()) << failed << " failures";
            if (node.asked.size() == static_cast<size_t>(failed)) {
                node.clock += kPace;
                node.ask_waited_shares();
            }
            ASSERT_EQ(node.asked.size(), static_cast<size_t>(failed + 1));
            EXPECT_EQ(node.asked_hash.back(), missing);
            node.answer_last_empty();
            run_a_while();
        }
        EXPECT_FALSE(node.unverified()) << "nobody has the parent: the wait is over";
        EXPECT_FALSE(node.serves_as(true).hold());
        EXPECT_TRUE(node.serves_as(false).hold());

        // The next cycle wants it still; its count is kept.
        node.run_think();
        ASSERT_TRUE(settle(node, ioc));
        EXPECT_FALSE(node.unverified());
    }
}

TEST_F(LtcShareGateWiring, AVerifiedBestShareServesEitherNode)
{
    GateNode node(ioc);
    handshake(node, uint256{});
    node.add_share(H(1), uint256{}, true);
    node.add_share(H(2), H(1), true);
    node.run_think();
    ASSERT_TRUE(settle(node, ioc));
    EXPECT_FALSE(node.unverified());
    EXPECT_FALSE(node.serves_as(false).hold());
    EXPECT_FALSE(node.serves_as(true).hold());
    EXPECT_FALSE(node.share_gate_inputs(false).best_share_null);
}

TEST_F(LtcShareGateWiring, StoredSharesThatWereNeverVerifiedWaitFromTheLoad)
{
    for (const bool verified : {false, true}) {
        SCOPED_TRACE(verified ? "all verified" : "none verified");
        const std::string name = verified ? "gate_v" : "gate_u";
        auto store = std::make_unique<c2pool::storage::SharechainStorage>(name);
        ASSERT_TRUE(store->is_available());
        {
            // A real share's bytes (share_test's golden v35 share), with its own
            // hash and a time before the share-version flag day.
            PackStream in;
            in.from_hex(kGoldenShareHex);
            chain::RawShare raw;
            in >> raw;
            ltc::ShareType v = ltc::load_share(raw, NetService{"kat", 0});
            v.invoke([&](auto* obj) {
                obj->m_hash = H(1);
                obj->m_prev_hash = uint256{};
                obj->m_absheight = 1;
                obj->m_timestamp = 1700000001u;
            });
            std::vector<c2pool::storage::SharechainStorage::ShareBatchEntry> batch;
            batch.push_back(ltc::NodeImpl::share_db_entry(v, nullptr));
            v.destroy();
            ASSERT_TRUE(store->store_shares_batch(batch));
            if (verified)
                ASSERT_TRUE(store->mark_shares_verified_with_pow({{H(1), H(0xabc)}}));
        }
        GateNode node(ioc);
        node.m_storage = std::move(store);
        node.load_persisted_shares();
        ASSERT_TRUE(node.m_tracker.chain.contains(H(1)));
        EXPECT_EQ(node.unverified(), !verified);
        node.m_think_running.store(true);
        handshake(node, uint256{});
        EXPECT_EQ(node.serves_as(false).hold(), !verified);
        EXPECT_EQ(node.serves_as(true).hold(), !verified);
    }
}

// ── the inputs ──────────────────────────────────────────────────────────────

// Shares in the store, none verified, a parent missing. With no peer the
// tallest stored head is the best share, as best_share_hash() names it. From
// the first peer on it is none: both nodes hold, and no job may start a chain.
TEST_F(LtcShareGateWiring, AHeadThatIsNotVerifiedIsNoBestShareWhileAPeerIsConnected)
{
    GateNode node(ioc);
    node.m_think_running.store(true);
    node.add_share(H(0x71), H(0x70), /*verified=*/false);
    node.add_share(H(0x72), H(0x71), /*verified=*/false);
    ASSERT_EQ(node.best_share_hash(), H(0x72)) << "no peers";
    EXPECT_FALSE(node.serves_as(false).hold());

    const auto peer = handshake(node, uint256{});
    EXPECT_TRUE(node.best_share_hash().IsNull());
    EXPECT_TRUE(node.serves_as(false).hold());
    node.m_think_running.store(false);
    node.run_think();   // names the parent
    ASSERT_TRUE(settle(node, ioc));
    EXPECT_TRUE(node.best_share_hash().IsNull());
    EXPECT_EQ(std::string(node.serves_as(true).reason), gate::kDownloadingReason);
    EXPECT_EQ(std::string(node.serves_as(false).reason), gate::kDownloadingReason);
    {
        std::unique_lock<std::shared_mutex> held(node.tracker_mutex());
        EXPECT_TRUE(node.share_gate_inputs(true, held).best_share_null) << "the mint, under its own lock";
        EXPECT_FALSE(gate::solve_makes_share(true, node.share_gate_inputs(true, held)));
    }
    node.close_connection(peer->addr());
    EXPECT_EQ(node.best_share_hash(), H(0x72)) << "no peers again";
}

TEST_F(LtcShareGateWiring, AVerifiedChainTakesNoSecondRoot)
{
    GateNode node(ioc);
    node.add_share(H(1), uint256{}, /*verified=*/true);
    EXPECT_EQ(node.best_share_hash(), H(1));
    std::unique_lock<std::shared_mutex> held(node.tracker_mutex());
    EXPECT_FALSE(gate::solve_makes_share(true, node.share_gate_inputs(true, held)));
    EXPECT_FALSE(gate::solve_makes_share(true, node.share_gate_inputs(false, held)));
}

TEST_F(LtcShareGateWiring, AnEmptyNodeStartsAChainOnlyWhenItMay)
{
    GateNode node(ioc);
    std::unique_lock<std::shared_mutex> held(node.tracker_mutex());
    EXPECT_TRUE(gate::solve_makes_share(true, node.share_gate_inputs(true, held)));
    EXPECT_FALSE(gate::solve_makes_share(true, node.share_gate_inputs(false, held)));
    EXPECT_TRUE(gate::solve_makes_share(false, node.share_gate_inputs(false, held)))
        << "a solve on a share is not this gate's question";
}

// ── main_ltc.cpp ────────────────────────────────────────────────────────────

namespace {

std::string source_of(const std::string& path)   // without comments and white space
{
    std::ifstream in(std::string(C2POOL_IMPL_DIR) + path);
    std::string line, out;
    while (std::getline(in, line)) {
        if (const auto c = line.find("//"); c != std::string::npos && (c == 0 || line[c - 1] != ':'))
            line.resize(c);
        for (const char ch : line)
            if (!std::isspace(static_cast<unsigned char>(ch)))
                out += ch;
    }
    return out;
}

std::string main_ltc_source() { return source_of("/../c2pool/main_ltc.cpp"); }

} // namespace

TEST(LtcShareGateMain, TheGateIsSetBeforeTheIoContextRunsAndTheJobAndTheMintAskIt)
{
    const std::string src = main_ltc_source();
    ASSERT_GT(src.size(), 100'000u);
    EXPECT_NE(src.find("constboolmay_start_chain=startup_mode!=StartupMode::WAIT;"), std::string::npos);

    const auto node = src.find("p2p_node=std::make_shared<ltc::Node>(");
    const auto set = src.find("share_gate_check();share_gate_tick=");
    const auto run = src.find("ioc.run");
    ASSERT_NE(node, std::string::npos);
    ASSERT_NE(set, std::string::npos);
    ASSERT_NE(run, std::string::npos);
    EXPECT_LT(node, set);
    EXPECT_LT(set, run) << "the stratum port is open: the gate comes before the first login is read";
    EXPECT_NE(src.find("core::share_gate::decide(p2p_node->share_gate_inputs(may_start_chain))"),
              std::string::npos);
    EXPECT_NE(src.find("core::share_gate::gate_tick(*watch,d,now_sec,*mi,*server)"), std::string::npos);
    EXPECT_NE(src.find("if(d.hold())p2p_node->ask_waited_shares();"), std::string::npos);

    // A job on no share: the gate, before the job's pair is taken.
    const auto pair = src.find("autojob_pair_fn=[");
    ASSERT_NE(pair, std::string::npos);
    const auto held = src.find("if(prev_share_hash.IsNull()&&!core::share_gate::solve_makes_share(true,"
                               "p2p_node->share_gate_inputs(may_start_chain)))returnstd::nullopt;", pair);
    const auto step = src.find("ltc::ratchet_job_pair(", pair);
    ASSERT_NE(held, std::string::npos);
    ASSERT_NE(step, std::string::npos);
    EXPECT_LT(held, step);

    // The mint (deferred_mint_ltc.hpp): the gate, under the mint's own lock,
    // before the share is made. main_ltc.cpp makes no share beside it.
    EXPECT_EQ(src.find("ltc::create_local_share("), std::string::npos);
    EXPECT_NE(src.find("mint_deps.may_start_chain=may_start_chain;"), std::string::npos);
    const std::string body = source_of("/ltc/deferred_mint_ltc.hpp");
    const auto mint = body.find("mint_solve_once(NodeT&node,");
    ASSERT_NE(mint, std::string::npos);
    const auto asked = body.find("if(p.prev_share_hash.IsNull()&&!core::share_gate::solve_makes_share("
                                 "true,node.share_gate_inputs(deps.may_start_chain,tracker_lock)))", mint);
    const auto made = body.find("ltc::create_local_share(", mint);
    const auto told = body.find("Startingasharechainofthisnode:", mint);
    ASSERT_NE(asked, std::string::npos);
    ASSERT_NE(told, std::string::npos);
    ASSERT_NE(made, std::string::npos);
    EXPECT_LT(asked, told);
    EXPECT_LT(told, made);

    // The record of a found block reads the template held or not.
    EXPECT_EQ(src.find("get_current_work_template()"), std::string::npos);
    EXPECT_NE(src.find("autotmpl=mi->cached_work_template();if(!tmpl.is_null()&&tmpl.contains(\"height\"))"),
              std::string::npos);
    EXPECT_NE(src.find("autotmpl=mi->cached_work_template();if(!tmpl.is_null()&&tmpl.contains(\"coinbasevalue\"))"),
              std::string::npos);
}
