// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The btc IO thread reads the share tracker only under its lock (rides
// btc_share_test). The LTC lane's #2656 (io_chain_reads_lock_test.cpp,
// io_phase_verified_counts_test.cpp, the held-share case of
// parent_fetch_rotation_test.cpp) on the BTC node.
//
// think() and clean_tracker() change the share chain on the compute thread
// under the exclusive tracker lock, and a stratum mint changes the verified
// chain under the same lock (the stratum server runs on the node's
// io_context; the mint test below runs it on its own thread, as any caller
// off the io thread would). The IO thread read the chain
// with no lock in the version handler (the peer's best share), in a share
// reply (the oldest share's parent), in download_shares' stops build (the
// live heads container), and in run_think's IO phase (verified size, tails,
// heads). Now:
//
// | Tracker | peer_best_share_held | reply_should_ask_parent |
// |---|---|---|
// | free, share held | true (think runs) | false |
// | free, share missing | false (download runs) | true |
// | busy | false (download runs) | false (no parent this cycle) |
//
//   - each busy read is counted (m_io_chain_busy); the compute thread, which
//     holds the lock, reads directly;
//   - download_shares builds its stops under the try-lock (busy: the request
//     is abandoned and counted, the hash leaves the in-flight set) and does
//     not request a share already held;
//   - run_think's IO phase acts on the verified counts its compute phase took
//     under the lock: a share verified between the release and the IO phase
//     is seen by the next cycle;
//   - a mint while the IO phase runs races nothing (a case for a
//     ThreadSanitizer build);
//   - source pins: the handlers read through the try-lock helpers, and the IO
//     phase names no tracker member.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <ctime>
#include <fstream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <core/netaddress.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>
#include <impl/btc/node.hpp>
#include <impl/btc/share.hpp>

#ifndef BTC_NODE_SRC
#error "BTC_NODE_SRC must be defined to the path of src/impl/btc/node.cpp"
#endif

namespace {

using boost::asio::ip::tcp;

uint256 H(uint64_t n) { return uint256(0x300000 + n); }

constexpr uint32_t kBits      = 0x1e0fffff;
constexpr uint32_t kBlockBits = 0x1b0fffff;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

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

struct SocketPair
{
    boost::asio::io_context ioc;
    std::unique_ptr<tcp::acceptor> acceptor;
    std::unique_ptr<tcp::socket> theirs;
    std::unique_ptr<tcp::socket> ours;

    SocketPair()
    {
        acceptor = std::make_unique<tcp::acceptor>(
            ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        acceptor->listen();
        ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
    }
};

// A real btc::NodeImpl: no LevelDB, no timers; the io_context is the test's,
// so a run_think() IO phase runs when the test polls it. The share-request
// sender records each SHAREREQ download_shares sends.
struct ReadsNode : public btc::NodeImpl
{
    std::vector<std::pair<uint256, NetService>> asked;

    explicit ReadsNode(boost::asio::io_context& ioc) : btc::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_context = &ioc;
        m_share_getter = decltype(m_share_getter)(
            &ioc,
            [this](uint256 id, peer_ptr to, std::vector<uint256>, uint64_t, std::vector<uint256>) {
                asked.emplace_back(id, to->addr());
            },
            15);
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using btc::NodeImpl::io_chain_contains;
    using btc::NodeImpl::peer_best_share_held;
    using btc::NodeImpl::reply_should_ask_parent;
    using btc::NodeImpl::m_tracker;
    using btc::NodeImpl::m_io_chain_busy;
    using btc::NodeImpl::m_stops_lock_busy;
    using btc::NodeImpl::m_downloading_shares;
    using btc::NodeImpl::m_peers;
    using btc::NodeImpl::m_think_running;
    using btc::NodeImpl::m_think_computed;
    using btc::NodeImpl::m_verified_was_empty;
    using btc::NodeImpl::m_readvert_timer;

    void become_compute_thread() { m_compute_thread_id.store(std::this_thread::get_id()); }

    void add_raw(const uint256& hash, const uint256& prev)
    {
        m_tracker.chain.add(new btc::MergedMiningShare(hash, prev));
    }

    /// A verified share on `prev`, as a mint adds it (caller holds the lock).
    void add_verified(const uint256& h, const uint256& prev)
    {
        const auto now = static_cast<uint32_t>(std::time(nullptr));
        auto* sh = new btc::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = 36;
        sh->m_bits = kBits;
        sh->m_max_bits = kBits;
        sh->m_timestamp = now;
        sh->m_min_header.m_bits = kBlockBits;
        sh->m_min_header.m_timestamp = now;
        btc::ShareType st;
        st = sh;
        m_tracker.add(st);
        m_tracker.verified.add(m_tracker.chain.get_share(h));
    }

    void drop_verified(const uint256& h)
    {
        m_tracker.verified.remove(h, /*owns_data=*/false);   // the chain owns it
        m_tracker.chain.remove(h);
    }

    peer_ptr attach_peer(SocketPair& pair, StubCommunicator& stub, uint64_t nonce)
    {
        auto sock = std::make_shared<core::Socket>(
            std::move(pair.ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        auto peer = std::make_shared<btc::NodeImpl::peer_t>(sock);
        peer->m_other_version = btc::PoolConfig::ADVERTISED_PROTOCOL_VERSION;
        peer->m_nonce = nonce;
        m_peers[nonce] = peer;
        return peer;
    }
};

// Another thread holds the tracker lock exclusively until release().
struct Holder {
    std::atomic<bool> holding{false}, go{false};
    std::thread t;
    explicit Holder(std::shared_mutex& m)
        : t([this, &m] {
              std::unique_lock<std::shared_mutex> lk(m);
              holding = true;
              while (!go.load())
                  std::this_thread::yield();
          })
    {
        while (!holding.load())
            std::this_thread::yield();
    }
    void release() { go = true; if (t.joinable()) t.join(); }
    ~Holder() { release(); }
};

template <typename Pred>
bool wait_for(Pred pred)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (!pred()) {
        if (std::chrono::steady_clock::now() > deadline)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

// Run the io_context until no think is in flight and nothing ran for a while.
::testing::AssertionResult settle(ReadsNode& node, boost::asio::io_context& ioc)
{
    using namespace std::chrono;
    const auto deadline = steady_clock::now() + seconds(60);
    int quiet = 0;
    while (steady_clock::now() < deadline) {
        ioc.restart();
        const std::size_t ran = ioc.poll();
        if (ran == 0 && !node.m_think_running.load()) {
            if (++quiet >= 40)
                return ::testing::AssertionSuccess();
        } else {
            quiet = 0;
        }
        std::this_thread::sleep_for(milliseconds(5));
    }
    return ::testing::AssertionFailure() << "the think pipeline did not go idle in 60 s";
}

std::string read_src(const std::string& path)
{
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

} // namespace

TEST(BtcIoTrackerReads, AFreeTrackerAnswersMembership)
{
    QuietLog quiet;
    boost::asio::io_context ioc;
    ReadsNode node(ioc);
    node.add_raw(H(1), uint256());

    EXPECT_EQ(node.io_chain_contains(H(1)), std::optional<bool>(true));
    EXPECT_EQ(node.io_chain_contains(H(2)), std::optional<bool>(false));
    EXPECT_TRUE(node.peer_best_share_held(H(1)));
    EXPECT_FALSE(node.peer_best_share_held(H(2)));
    EXPECT_FALSE(node.reply_should_ask_parent(H(1))) << "held: no parent to ask";
    EXPECT_TRUE(node.reply_should_ask_parent(H(2))) << "missing: ask";
    EXPECT_FALSE(node.reply_should_ask_parent(uint256())) << "the chain's root has no parent";
    EXPECT_EQ(node.m_io_chain_busy.load(), 0u);
}

TEST(BtcIoTrackerReads, ABusyTrackerIsNotReadAndNothingWaits)
{
    QuietLog quiet;
    boost::asio::io_context ioc;
    ReadsNode node(ioc);
    node.add_raw(H(1), uint256());
    Holder busy(node.tracker_mutex());

    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_EQ(node.io_chain_contains(H(1)), std::nullopt);
    EXPECT_FALSE(node.peer_best_share_held(H(1))) << "busy: the download path runs";
    EXPECT_FALSE(node.reply_should_ask_parent(H(2))) << "busy: no parent this cycle";
    EXPECT_LT(std::chrono::steady_clock::now() - t0, std::chrono::seconds(3)) << "a read waited for the lock";
    EXPECT_EQ(node.m_io_chain_busy.load(), 3u);
    busy.release();
    EXPECT_EQ(node.io_chain_contains(H(1)), std::optional<bool>(true));
}

// The compute thread holds the lock exclusively and reads directly: a
// std::shared_mutex must not be shared-locked by a thread that owns it.
TEST(BtcIoTrackerReads, TheComputeThreadReadsDirectly)
{
    QuietLog quiet;
    boost::asio::io_context ioc;
    ReadsNode node(ioc);
    node.add_raw(H(1), uint256());
    std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
    node.become_compute_thread();
    EXPECT_EQ(node.io_chain_contains(H(1)), std::optional<bool>(true));
    EXPECT_EQ(node.io_chain_contains(H(2)), std::optional<bool>(false));
    EXPECT_EQ(node.m_io_chain_busy.load(), 0u);
}

// Reads on the test thread while another thread adds and removes shares under
// the exclusive lock (ThreadSanitizer-clean); every read is a value or busy.
// The reads go on until the churn has run all its rounds (at least 2000
// reads), so the end state does not depend on which thread is faster.
TEST(BtcIoTrackerReads, ReadsDuringChainChurnRaceNothing)
{
    QuietLog quiet;
    boost::asio::io_context ioc;
    ReadsNode node(ioc);
    std::atomic<bool> churned{false};
    std::thread churn([&] {
        for (uint64_t r = 0; r < 200; ++r) {
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
            node.add_raw(H(1000 + r), uint256());
            if (r > 0)
                node.m_tracker.chain.remove(H(1000 + r - 1));
        }
        churned = true;
    });
    uint64_t answered = 0;
    for (int i = 0; i < 2000 || !churned.load(); ++i) {
        const auto v = node.io_chain_contains(H(1000 + (i % 200)));
        if (v.has_value())
            ++answered;
        (void)node.reply_should_ask_parent(H(1000 + (i % 200)));
    }
    churn.join();
    EXPECT_GT(answered + node.m_io_chain_busy.load(), 0u);
    EXPECT_EQ(node.io_chain_contains(H(1000 + 199)), std::optional<bool>(true));
    EXPECT_EQ(node.io_chain_contains(H(1000 + 198)), std::optional<bool>(false)) << "a removed share is gone";
}

// A held share is never requested and the hash is not left in flight; once
// the share is gone it is requested. A busy tracker abandons the request
// (counted) instead of sending it without stops.
TEST(BtcIoTrackerReads, DownloadSharesAsksOnlyForAMissingShare)
{
    QuietLog quiet;
    SocketPair pa;
    StubCommunicator stub;
    ReadsNode node(pa.ioc);
    auto peer = node.attach_peer(pa, stub, 0xa1);
    node.add_raw(H(7), uint256());

    node.download_shares(peer, H(7));
    EXPECT_TRUE(node.asked.empty()) << "a held share was requested";
    EXPECT_EQ(node.m_downloading_shares.count(H(7)), 0u) << "the hash stayed marked in flight";

    {
        Holder busy(node.tracker_mutex());
        node.download_shares(peer, H(8));
        EXPECT_TRUE(node.asked.empty()) << "a request was sent while think() held the tracker";
        EXPECT_EQ(node.m_downloading_shares.count(H(8)), 0u);
        EXPECT_EQ(node.m_stops_lock_busy.load(), 1u);
    }

    node.m_tracker.chain.remove(H(7));
    node.download_shares(peer, H(7));
    EXPECT_EQ(node.asked.size(), 1u) << "a missing share is requested";
    EXPECT_EQ(node.m_downloading_shares.count(H(7)), 1u);
}

// The verified chain is empty when the compute phase counts it; a share is
// verified on another thread after the lock is released and before the IO
// phase runs. The IO phase acts on the empty count; the next cycle sees the
// share and schedules the re-advert.
TEST(BtcIoTrackerReads, TheIoPhaseActsOnTheCountsTakenUnderTheLock)
{
    QuietLog quiet;
    boost::asio::io_context ioc;
    auto node = std::make_unique<ReadsNode>(ioc);

    node->run_think();
    ASSERT_TRUE(wait_for([&] { return node->m_think_computed.load() >= 1; })) << "cycle 1 never computed";
    {
        std::unique_lock<std::shared_mutex> lk(node->tracker_mutex());
        node->add_verified(H(1), uint256());
    }
    ASSERT_TRUE(node->m_think_running.load()) << "the IO phase must not have run yet";
    ASSERT_TRUE(settle(*node, ioc));

    EXPECT_TRUE(node->m_verified_was_empty)
        << "the IO phase read the live tracker, not the counts its compute phase took";
    EXPECT_EQ(node->m_readvert_timer, nullptr);

    node->run_think();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_FALSE(node->m_verified_was_empty) << "the next cycle sees the minted share";
    EXPECT_NE(node->m_readvert_timer, nullptr) << "the re-advert is scheduled";
}

// Each round a mint thread adds and removes a verified share under the
// exclusive lock while the test thread runs the cycle's IO phase (an empty
// chain: its no-best path). A read of the live tracker in the IO phase is a
// reported race under ThreadSanitizer. Logging stays on: the no-best
// warning's operands are evaluated only when the record is written.
TEST(BtcIoTrackerReads, AMintWhileTheIoPhaseRunsRacesNothing)
{
    boost::asio::io_context ioc;
    auto node = std::make_unique<ReadsNode>(ioc);
    for (int round = 0; round < 20; ++round) {
        node->run_think();
        ASSERT_TRUE(wait_for([&] { return node->m_think_computed.load() >= uint64_t(round + 1); }))
            << "cycle " << round << " never computed";
        std::thread mint([&] {
            std::unique_lock<std::shared_mutex> lk(node->tracker_mutex());
            node->add_verified(H(100 + round), uint256());
            node->drop_verified(H(100 + round));
        });
        const bool settled = static_cast<bool>(settle(*node, ioc));
        mint.join();
        ASSERT_TRUE(settled) << "round " << round;
    }
    EXPECT_TRUE(node->m_verified_was_empty) << "every mint was removed in the same hold";
}

TEST(BtcIoTrackerReads, TheHandlersAndTheIoPhaseReadThroughTheLock)
{
    const std::string src = read_src(BTC_NODE_SRC);
    ASSERT_FALSE(src.empty());
    EXPECT_NE(src.find("if (!peer_best_share_held(msg->m_best_share))"), std::string::npos);
    EXPECT_NE(src.find("if (reply_should_ask_parent(oldest_parent))"), std::string::npos);

    // download_shares: the stops and the held check inside the try-lock.
    const auto d = src.find("void NodeImpl::download_shares(");
    ASSERT_NE(d, std::string::npos);
    const auto lock_at = src.find("std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);", d);
    const auto held_at = src.find("if (m_chain != nullptr && m_chain->contains(target_hash)) {", d);
    const auto stops_at = src.find("stops = pool::download::build_stops(m_tracker.chain);", d);
    ASSERT_NE(lock_at, std::string::npos);
    ASSERT_NE(held_at, std::string::npos);
    ASSERT_NE(stops_at, std::string::npos);
    EXPECT_LT(lock_at, held_at);
    EXPECT_LT(held_at, stops_at);
    EXPECT_EQ(src.find("m_tracker.chain.get_heads()", d), src.find("m_tracker.chain.get_heads()", stops_at))
        << "no heads walk in download_shares outside build_stops";

    // The IO phase run_think() posts names no tracker member.
    const std::string from = "boost::asio::post(*m_context, [this, result = std::move(result),";
    const auto a = src.find(from);
    ASSERT_NE(a, std::string::npos);
    const auto b = src.find("\n      });", a);
    ASSERT_NE(b, std::string::npos);
    const std::string io_phase = src.substr(a, b - a);
    EXPECT_NE(io_phase.find("verified_counts"), std::string::npos);
    EXPECT_EQ(io_phase.find("m_tracker"), std::string::npos) << io_phase;
    EXPECT_EQ(io_phase.find("m_best_share_hash"), std::string::npos) << io_phase;
}
