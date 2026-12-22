// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Per-peer remembered-tx cap on the LTC sharechain: p2pool p2p.py
// max_remembered_txs_size as the LTC network's peers run it
// (p2pool-merged-v36@b91879d p2p.py:40 and :561-562). A peer's remembered set
// is capped at 25,000,000 bytes, each tx charged its packed size plus 100
// bytes, and a peer whose set reaches the cap is disconnected. A python peer
// whose current share version at connect is below 34 sends its template tx
// set as remember_tx when it connects and keeps it remembered at our node
// (p2p.py:222-223, :263-284).
//
//   [1] a standing set of 24,999,999 bytes is kept; one of 25,000,000 bytes
//       disconnects the peer, and the tx that reaches the cap is not added to
//       the known txs; a segwit tx is charged its packed size with witness;
//   [2] a hash-only entry is charged the packed size of the known tx, with
//       the same boundary;
//   [3] share txs on top of a standing set that reach the cap disconnect;
//   [4] send side: remember_cap_prefix keeps one remember_tx strictly under
//       Peer::MAX_REMEMBER_TX_SEND (2,500,000 bytes), charging a tx several
//       shares list once;
//   [5] send_shares' plan (remember_send_plan) charges each tx, a segwit tx
//       included, exactly as the receiver does; the prefix it allows stays
//       under 2,500,000 bytes at the receiver, and one share more goes over;
//   [6] send_shares sends only that prefix and takes its needed txs from the
//       plan;
//   [7] the plan leaves out the txs the peer announced or remembered at our
//       node, charges the rest with witness plus 100 bytes, and charges a tx
//       we do not hold nothing;
//   [8] the dashboard's peer snapshot reports what the peer has remembered,
//       in bytes, as txpool_size (#2601; p2pool web.py peer_txpool_sizes =
//       peer.remembered_txs_size).
//
// [1]-[3] and [8] run against both handlers (ltc::Legacy, ltc::Actual), each with a
// real loopback socket peer and a private data dir. Rides share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/ltc/node.hpp>
#include <impl/ltc/messages.hpp>
#include <impl/ltc/share_tx_refs.hpp>

#include <core/filesystem.hpp>
#include <core/hash.hpp>
#include <core/netaddress.hpp>
#include <core/opscript.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <memory>
#include <sstream>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

#ifndef C2POOL_IMPL_DIR
#error "C2POOL_IMPL_DIR must be defined by CMake to the path of src/impl"
#endif

namespace {

using boost::asio::ip::tcp;

constexpr std::int64_t kCap      = 25'000'000; // p2pool-merged-v36 p2p.py:40
constexpr std::int64_t kOverhead = 100;        // p2pool per-entry charge
constexpr std::size_t kScript    = 990'000;     // ~990 kB packed per filler tx

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xfb}, std::byte{0xc0}, std::byte{0xb6}, std::byte{0xdb}};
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
            ioc, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
        acceptor->listen();
        ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor->local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor->accept());
    }
};

// One connected peer, as the protocol handlers receive it.
struct SocketPeer
{
    SocketPair pair;
    StubCommunicator stub;
    ltc::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        auto sock = std::make_shared<core::Socket>(
            std::move(pair.ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<ltc::NodeImpl::peer_t>(sock);
    }
};

// The real handlers of `Proto`; close_connection is recorded, not executed.
template <typename Proto>
class CapProbe : public Proto
{
public:
    using Proto::handle;
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    void close_connection(const NetService& addr) override { closed.push_back(addr); }

    void know(const ltc::coin::MutableTransaction& tx, const uint256& hash)
    {
        this->m_known_txs.emplace(hash, ltc::coin::Transaction(tx));
    }
    bool knows(const uint256& hash) const { return this->m_known_txs.contains(hash); }

    // Hold `peer` as a handshaken peer, keyed by its nonce as the IO thread
    // keys m_peers; the peer-info snapshot lists m_peers.
    void adopt(std::uint64_t nonce, const ltc::NodeImpl::peer_ptr& peer)
    {
        this->m_peers[nonce] = peer;
    }

    std::vector<NetService> closed;
};

struct Tx
{
    ltc::coin::MutableTransaction mtx;
    uint256 hash;
    std::int64_t charge;   // packed size + 100, as p2pool charges it
};

Tx make_tx_with_script(uint32_t seq, std::size_t script_len)
{
    ltc::coin::MutableTransaction mtx;
    mtx.version = 2;
    mtx.locktime = seq;
    ltc::coin::TxIn in;
    in.prevout.hash = uint256();
    in.prevout.index = seq;
    in.sequence = 0xffffffff;
    mtx.vin.push_back(in);
    ltc::coin::TxOut out;
    out.value = 1;
    const std::vector<unsigned char> script(script_len, 0x6a);
    out.scriptPubKey = OPScript(script.data(), script.data() + script.size());
    mtx.vout.push_back(out);
    auto packed = pack(ltc::coin::TX_WITH_WITNESS(mtx));
    const auto hash = Hash(packed.get_span());
    return Tx{mtx, hash, static_cast<std::int64_t>(packed.size()) + kOverhead};
}

Tx make_tx(uint32_t seq) { return make_tx_with_script(seq, kScript); }

// A segwit tx: one input with a 2-item witness (72 and 33 bytes), which adds
// 110 bytes with witness (marker, flag, item count, two length-prefixed items).
Tx make_segwit_tx(uint32_t seq, std::size_t script_len)
{
    Tx t = make_tx_with_script(seq, script_len);
    t.mtx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(72, 0x30),
                                        std::vector<unsigned char>(33, 0x02)};
    auto packed = pack(ltc::coin::TX_WITH_WITNESS(t.mtx));
    t.hash = Hash(packed.get_span());
    t.charge = static_cast<std::int64_t>(packed.size()) + kOverhead;
    return t;
}

std::int64_t packed_without_witness(const Tx& t)
{
    return static_cast<std::int64_t>(pack(ltc::coin::TX_NO_WITNESS(t.mtx)).size());
}

// A tx whose charge (packed size + 100) is exactly `charge`.
Tx make_tx_charged(uint32_t seq, std::int64_t charge)
{
    std::int64_t len = charge - 200;
    for (int i = 0; i < 16 && len > 0; ++i)
    {
        Tx t = make_tx_with_script(seq, static_cast<std::size_t>(len));
        if (t.charge == charge)
            return t;
        len += charge - t.charge;
    }
    ADD_FAILURE() << "harness: no tx is charged exactly " << charge;
    return make_tx_with_script(seq, 1);
}

std::vector<Tx> make_txs(uint32_t first, std::size_t n)
{
    std::vector<Tx> out;
    for (std::size_t i = 0; i < n; ++i)
        out.push_back(make_tx(first + static_cast<uint32_t>(i)));
    return out;
}

std::int64_t charge_of(const std::vector<Tx>& txs)
{
    std::int64_t total = 0;
    for (const auto& t : txs)
        total += t.charge;
    return total;
}

std::unique_ptr<ltc::message_remember_tx> remember_bodies(const std::vector<Tx>& txs)
{
    auto m = std::make_unique<ltc::message_remember_tx>();
    for (const auto& t : txs)
        m->m_txs.push_back(t.mtx);
    return m;
}

std::unique_ptr<ltc::message_remember_tx> remember_hashes(const std::vector<Tx>& txs)
{
    auto m = std::make_unique<ltc::message_remember_tx>();
    for (const auto& t : txs)
        m->m_tx_hashes.push_back(t.hash);
    return m;
}

// 24 filler txs (~23.8 MB) plus one tx that brings the set to `total`.
std::vector<Tx> standing_set(uint32_t first, std::int64_t total)
{
    auto txs = make_txs(first, 24);
    const std::int64_t rest = total - charge_of(txs);
    txs.push_back(make_tx_charged(first + 1000, rest));
    return txs;
}

// What the dashboard reads for the one peer `node` holds (#2601): -1 when the
// peer-info snapshot does not list it with an integer txpool_size.
template <typename NodeT>
std::int64_t reported_txpool_size(NodeT& node)
{
    node.publish_peer_info_snapshot();
    const auto snap = node.get_peer_info_json();
    if (!snap.is_array() || snap.size() != 1 || !snap[0].contains("txpool_size")
        || !snap[0]["txpool_size"].is_number_integer())
        return -1;
    return snap[0]["txpool_size"].template get<std::int64_t>();
}

// A default-constructed node's AddrStore is file-backed: private data dir.
class PrivateDataDirTest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-ltc-rtxcap-kat-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);
    }
    void TearDown() override
    {
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
};

template <typename Proto>
class LtcRememberedTxCapHandlers : public PrivateDataDirTest {};

using Handlers = ::testing::Types<ltc::Legacy, ltc::Actual>;
TYPED_TEST_SUITE(LtcRememberedTxCapHandlers, Handlers);

} // namespace

// [1]
TYPED_TEST(LtcRememberedTxCapHandlers, AStandingSetIsKeptBelowTheCapAndDisconnectsAtIt)
{
    static_assert(ltc::Peer::MAX_REMEMBERED_TXS_SIZE == kCap);
    static_assert(ltc::Peer::REMEMBERED_TX_OVERHEAD == kOverhead);
    {
        CapProbe<TypeParam> node;
        SocketPeer p;
        const auto txs = standing_set(0, kCap - 1);
        ASSERT_EQ(charge_of(txs), 24'999'999);
        node.handle(remember_bodies(txs), p.peer);
        EXPECT_TRUE(node.closed.empty()) << "24,999,999 bytes are kept";
        EXPECT_EQ(p.peer->m_remembered_txs_size, 24'999'999);
        EXPECT_EQ(p.peer->m_remembered_txs.size(), txs.size());
        for (const auto& t : txs)
            EXPECT_TRUE(node.knows(t.hash));
    }
    {
        CapProbe<TypeParam> node;
        SocketPeer p;
        const auto txs = standing_set(0, kCap);
        ASSERT_EQ(charge_of(txs), 25'000'000);
        node.handle(remember_bodies(txs), p.peer);
        ASSERT_EQ(node.closed.size(), 1u) << "25,000,000 bytes disconnect the peer";
        EXPECT_TRUE(node.closed[0] == p.peer->addr());
        EXPECT_FALSE(node.knows(txs.back().hash)) << "the tx that reaches the cap is not added";
    }
    {
        CapProbe<TypeParam> node;
        SocketPeer p;
        const Tx sw = make_segwit_tx(50, 1'000);
        ASSERT_EQ(sw.charge, packed_without_witness(sw) + 110 + kOverhead) << "harness: the witness is packed";
        node.handle(remember_bodies({sw}), p.peer);
        EXPECT_TRUE(node.closed.empty());
        ASSERT_EQ(p.peer->m_remembered_txs_bytes.count(sw.hash), 1u) << "keyed by the hash with witness";
        EXPECT_EQ(p.peer->m_remembered_txs_bytes.at(sw.hash), sw.charge) << "charged with witness plus 100";
        EXPECT_EQ(p.peer->m_remembered_txs_size, sw.charge);
    }
}

// [2]
TYPED_TEST(LtcRememberedTxCapHandlers, HashOnlyEntriesAreChargedTheKnownTxSize)
{
    {
        CapProbe<TypeParam> node;
        SocketPeer p;
        const auto txs = standing_set(100, kCap - 1);
        for (const auto& t : txs)
            node.know(t.mtx, t.hash);
        node.handle(remember_hashes(txs), p.peer);
        EXPECT_TRUE(node.closed.empty());
        EXPECT_EQ(p.peer->m_remembered_txs_size, 24'999'999);
    }
    {
        CapProbe<TypeParam> node;
        SocketPeer p;
        const auto txs = standing_set(100, kCap);
        for (const auto& t : txs)
            node.know(t.mtx, t.hash);
        node.handle(remember_hashes(txs), p.peer);
        EXPECT_EQ(node.closed.size(), 1u);
    }
}

// [3]
TYPED_TEST(LtcRememberedTxCapHandlers, ShareTxsOnTopOfAStandingSetThatReachTheCapDisconnect)
{
    CapProbe<TypeParam> node;
    SocketPeer p;
    // A standing set 599 bytes under the cap, as a template push at connect.
    node.handle(remember_bodies(standing_set(200, kCap - 599)), p.peer);
    ASSERT_TRUE(node.closed.empty());

    // A share's tx charged 299 bytes: kept, 300 bytes under the cap.
    node.handle(remember_bodies({make_tx_charged(300, 299)}), p.peer);
    EXPECT_TRUE(node.closed.empty());
    EXPECT_EQ(p.peer->m_remembered_txs_size, kCap - 300);

    // A share's tx charged 300 bytes reaches the cap.
    node.handle(remember_bodies({make_tx_charged(301, 300)}), p.peer);
    EXPECT_EQ(node.closed.size(), 1u);
}

// [8]
TYPED_TEST(LtcRememberedTxCapHandlers, TheSnapshotReportsTheRememberedBytes)
{
    SocketPeer p;   // outlives the node, which holds the peer in m_peers
    CapProbe<TypeParam> node;
    node.adopt(1, p.peer);
    const auto txs = make_txs(700, 3);

    EXPECT_EQ(reported_txpool_size(node), 0) << "a peer that remembered nothing reports 0";

    node.handle(remember_bodies(txs), p.peer);
    ASSERT_TRUE(node.closed.empty()) << "harness: 3 txs stay under the cap";
    const std::int64_t all = charge_of(txs);
    ASSERT_EQ(p.peer->m_remembered_txs_size, all) << "harness: the handler charges packed + 100 each";
    EXPECT_EQ(reported_txpool_size(node), all) << "txpool_size is the bytes remembered";

    auto forget_first = std::make_unique<ltc::message_forget_tx>();
    forget_first->m_tx_hashes.push_back(txs[0].hash);
    node.handle(std::move(forget_first), p.peer);
    EXPECT_EQ(reported_txpool_size(node), txs[1].charge + txs[2].charge)
        << "forget_tx lowers it by what it gave back";
}

// ---- send side ----------------------------------------------------------

// [4]
TEST(LtcRememberSendCap, KeepsTheLongestPrefixStrictlyUnderTheSendCap)
{
    static_assert(ltc::Peer::MAX_REMEMBER_TX_SEND == 2'500'000);
    static_assert(ltc::Peer::remembered_tx_charge(0) == kOverhead);
    constexpr std::int64_t kSend = ltc::Peer::MAX_REMEMBER_TX_SEND;

    const uint256 a(1), b(2), c(3), d(4), e(5);
    const std::map<uint256, std::int64_t> charge{
        {a, 1'000'000}, {b, 1'000'000}, {c, 1'000'000}, {d, 499'999}, {e, 500'000}};
    const auto ch = [&](const uint256& h) { return charge.at(h); };
    const auto all = [](const uint256&) { return true; };
    using Refs = std::vector<std::vector<uint256>>;
    const auto prefix = [&](const Refs& refs) {
        return ltc::remember_cap_prefix(refs, kSend, all, ch);
    };

    EXPECT_EQ(prefix(Refs{{a}, {b}, {c}}), 2u);
    EXPECT_EQ(prefix(Refs{{a}, {b}, {d}}), 3u) << "2,499,999 bytes fit";
    EXPECT_EQ(prefix(Refs{{a}, {b}, {e}}), 2u) << "2,500,000 bytes do not";
    EXPECT_EQ(prefix(Refs{{a, b}, {a, b}, {b, a}, {d}}), 4u)
        << "a tx in several shares is charged once";
    EXPECT_EQ(prefix(Refs{{a, a, b}, {d}}), 2u) << "a tx listed twice in one share is charged once";
    EXPECT_EQ(ltc::remember_cap_prefix(Refs{{a}, {b}, {c}}, kSend,
                                       [&](const uint256& h) { return h != c; }, ch), 3u)
        << "a tx the peer already holds is not sent and not charged";
    EXPECT_EQ(prefix(Refs{{}, {}, {a}}), 3u) << "a share with no new-tx list costs nothing";
    EXPECT_EQ(prefix(Refs{{a, b, c}, {d}}), 0u) << "a share over the cap on its own is not sent";
    EXPECT_EQ(prefix(Refs{}), 0u);
}

class LtcRememberSendCapRoundTrip : public PrivateDataDirTest {};

// [5]
TEST_F(LtcRememberSendCapRoundTrip, ThePrefixStaysUnderTheSendCapAtTheReceiverAndOneShareMoreDoesNot)
{
    // 8 shares of 2 txs each, ~300 kB per tx, ~4.8 MB in all; the first tx
    // of every share is segwit.
    std::vector<Tx> txs;
    for (uint32_t i = 0; i < 16; ++i)
        txs.push_back(i % 2 == 0 ? make_segwit_tx(600 + i, 300'000) : make_tx_with_script(600 + i, 300'000));
    std::map<uint256, ltc::coin::Transaction> known;   // send_shares' m_known_txs
    for (const auto& t : txs)
        known.emplace(t.hash, ltc::coin::Transaction(t.mtx));
    std::vector<std::vector<uint256>> refs(8);
    for (std::size_t s = 0; s < refs.size(); ++s)
        refs[s] = {txs[2 * s].hash, txs[2 * s + 1].hash};

    const ltc::Peer fresh{};   // holds none of the txs
    const auto plan = ltc::remember_send_plan(fresh, known, refs);
    const std::size_t fits = plan.fits;
    ASSERT_GT(fits, 0u);
    ASSERT_LT(fits, refs.size()) << "harness: the whole batch does not fit";
    EXPECT_EQ(plan.needed.size(), 2 * fits) << "the txs of the prefix, and only those";
    for (std::size_t i = 0; i < txs.size(); ++i)
        EXPECT_EQ(plan.needed.count(txs[i].hash), i < 2 * fits ? 1u : 0u) << "tx " << i;
    const auto charge = [&](const uint256& h) { return ltc::remember_send_charge(known, h); };
    const auto first_shares = [&](std::size_t n) {
        return std::vector<Tx>(txs.begin(), txs.begin() + static_cast<std::ptrdiff_t>(2 * n));
    };

    {
        CapProbe<ltc::Actual> node;
        SocketPeer p;
        node.handle(remember_bodies(first_shares(fits)), p.peer);
        EXPECT_TRUE(node.closed.empty());
        for (std::size_t i = 0; i < 2 * fits; ++i)
            EXPECT_EQ(p.peer->m_remembered_txs_bytes.at(txs[i].hash), charge(txs[i].hash))
                << "the receiver charges tx " << i << " what the sender counted";
        EXPECT_LT(p.peer->m_remembered_txs_size, 2'500'000)
            << "under a receiver that disconnects over 2,500,000 bytes";
    }
    {
        CapProbe<ltc::Actual> node;
        SocketPeer p;
        node.handle(remember_bodies(first_shares(fits + 1)), p.peer);
        EXPECT_TRUE(node.closed.empty()) << "under this receiver's own cap";
        EXPECT_GT(p.peer->m_remembered_txs_size, 2'500'000)
            << "one share more would go over a receiver capped at 2,500,000 bytes";
    }
}

namespace {

std::string rtx_read_text(const std::string& path)
{
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << "cannot open " << path;
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

} // namespace

// [6]
TEST(LtcRememberSendCap, SendSharesSendsOnlyThePrefixThatFits)
{
    const std::string cpp = rtx_read_text(std::string(C2POOL_IMPL_DIR) + "/ltc/node.cpp");
    const auto from = cpp.find("std::vector<uint256> NodeImpl::send_shares(");
    const auto to = cpp.find("void NodeImpl::post_broadcast_share(", from);
    ASSERT_NE(from, std::string::npos);
    ASSERT_NE(to, std::string::npos);
    const std::string body = cpp.substr(from, to - from);

    const auto gate   = body.find("core::retain_backable_shares(");
    const auto cap    = body.find("const auto plan = ltc::remember_send_plan(*peer, m_known_txs, per_share_refs);");
    const auto trim   = body.find("shares.erase(shares.begin() + static_cast<std::ptrdiff_t>(plan.fits), shares.end());");
    const auto needed = body.find("const std::set<uint256>& needed_txs = plan.needed;");
    const auto rtx    = body.find("message_remember_tx::make_raw(");
    ASSERT_NE(gate, std::string::npos);
    ASSERT_NE(cap, std::string::npos) << "the prefix and the needed txs come from remember_send_plan";
    ASSERT_NE(trim, std::string::npos) << "shares past the prefix are dropped from this send";
    ASSERT_NE(needed, std::string::npos) << "the txs to remember are the plan's";
    EXPECT_EQ(body.find("m_remembered_txs.count("), std::string::npos) << "no needed rule of its own";
    EXPECT_EQ(body.find("remembered_tx_charge("), std::string::npos) << "no charge of its own";
    ASSERT_NE(rtx, std::string::npos);
    EXPECT_LT(gate, cap);
    EXPECT_LT(cap, trim);
    EXPECT_LT(trim, needed) << "the txs to remember are collected over the prefix only";
    EXPECT_LT(needed, rtx);
}

// [7]
TEST(LtcRememberSendCap, ThePlanLeavesOutWhatThePeerHoldsAndChargesTheRestWithWitness)
{
    const Tx announced = make_tx_with_script(700, 1'000);
    const Tx remembered = make_tx_with_script(701, 1'000);
    const Tx sw = make_segwit_tx(702, 1'000);
    const Tx plain = make_tx_with_script(703, 2'000);
    const Tx unheld = make_tx_with_script(704, 1'000);
    std::map<uint256, ltc::coin::Transaction> known;
    for (const Tx* t : {&announced, &remembered, &sw, &plain})
        known.emplace(t->hash, ltc::coin::Transaction(t->mtx));

    ltc::Peer peer{};
    peer.m_remote_txs.insert(announced.hash);                                       // have_tx
    peer.m_remembered_txs.emplace(remembered.hash, ltc::coin::Transaction(remembered.mtx)); // at our node

    EXPECT_FALSE(ltc::remember_send_needed(peer, announced.hash));
    EXPECT_FALSE(ltc::remember_send_needed(peer, remembered.hash));
    EXPECT_TRUE(ltc::remember_send_needed(peer, sw.hash));
    EXPECT_EQ(ltc::remember_send_charge(known, sw.hash), sw.charge) << "packed with witness, plus 100";
    EXPECT_EQ(ltc::remember_send_charge(known, sw.hash), packed_without_witness(sw) + 110 + kOverhead);
    EXPECT_EQ(ltc::remember_send_charge(known, plain.hash), plain.charge);
    EXPECT_EQ(ltc::remember_send_charge(known, unheld.hash), 0) << "a tx we do not hold";

    const std::vector<std::vector<uint256>> refs{{announced.hash, remembered.hash, sw.hash}, {plain.hash}};
    const std::int64_t both = sw.charge + plain.charge;
    {
        const auto plan = ltc::remember_send_plan(peer, known, refs, both + 1);
        EXPECT_EQ(plan.fits, 2u) << "only the needed txs are charged";
        EXPECT_EQ(plan.needed, (std::set<uint256>{sw.hash, plain.hash}));
    }
    {
        const auto plan = ltc::remember_send_plan(peer, known, refs, both);
        EXPECT_EQ(plan.fits, 1u) << "a total that reaches the cap does not fit";
        EXPECT_EQ(plan.needed, (std::set<uint256>{sw.hash}));
    }
}
