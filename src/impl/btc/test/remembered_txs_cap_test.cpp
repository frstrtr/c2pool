// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Per-peer remembered-tx cap on the BTC sharechain. p2pool p2p.py
// max_remembered_txs_size, as the network's peers run it: a peer's remembered
// set is capped at 25,000,000 bytes, each tx charged its packed size plus 100
// bytes.
//
//   [1] a remember_tx whose bodies take the peer over the cap disconnects it;
//       nothing after the crossing tx is stored;
//   [2] a hash-only entry is charged the packed size of the known tx;
//   [3] the cap holds across messages; forget_tx gives back exactly what was
//       charged, and forgetting a hash never remembered gives back nothing;
//   [4] send side: remember_cap_prefix keeps one remember_tx strictly under
//       the cap, and a remember_tx it allows never trips the receiver.
//   [5] the dashboard's peer snapshot reports what the peer has remembered,
//       in bytes, as txpool_size (#2601; p2pool web.py peer_txpool_sizes =
//       peer.remembered_txs_size).
//
// [1]-[3] and [5] run against both handlers (btc::Legacy, btc::Actual), each with a
// real loopback socket peer and a private data dir. Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/node.hpp>
#include <impl/btc/known_txs_retention.hpp>
#include <impl/btc/messages.hpp>

#include <core/filesystem.hpp>
#include <core/hash.hpp>
#include <core/netaddress.hpp>
#include <core/opscript.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

namespace {

using boost::asio::ip::tcp;

constexpr std::int64_t kCap      = 25'000'000; // p2pool p2p.py max_remembered_txs_size
constexpr std::int64_t kOverhead = 100;        // p2pool per-entry charge
constexpr std::size_t kScript    = 990'000;     // ~990 kB packed per test tx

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
    btc::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        auto sock = std::make_shared<core::Socket>(
            std::move(pair.ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<btc::NodeImpl::peer_t>(sock);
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

    void know(const btc::coin::MutableTransaction& tx, const uint256& hash)
    {
        this->m_known_txs.emplace(hash, btc::coin::Transaction(tx));
    }
    bool knows(const uint256& hash) const { return this->m_known_txs.contains(hash); }

    // Hold `peer` as a handshaken peer, keyed by its nonce as the IO thread
    // keys m_peers; the peer-info snapshot lists m_peers.
    void adopt(std::uint64_t nonce, const btc::NodeImpl::peer_ptr& peer)
    {
        this->m_peers[nonce] = peer;
    }

    std::vector<NetService> closed;
};

struct Tx
{
    btc::coin::MutableTransaction mtx;
    uint256 hash;
    std::int64_t charge;   // packed size + 100, as p2pool charges it
};

Tx make_tx(uint32_t seq)
{
    btc::coin::MutableTransaction mtx;
    mtx.version = 2;
    mtx.locktime = seq;
    btc::coin::TxIn in;
    in.prevout.hash = uint256();
    in.prevout.index = seq;
    in.sequence = 0xffffffff;
    mtx.vin.push_back(in);
    btc::coin::TxOut out;
    out.value = 1;
    const std::vector<unsigned char> script(kScript, 0x6a);
    out.scriptPubKey = OPScript(script.data(), script.data() + script.size());
    mtx.vout.push_back(out);
    auto packed = pack(btc::coin::TX_WITH_WITNESS(mtx));
    const auto hash = Hash(packed.get_span());
    return Tx{mtx, hash, static_cast<std::int64_t>(packed.size()) + kOverhead};
}

std::vector<Tx> make_txs(uint32_t first, std::size_t n)
{
    std::vector<Tx> out;
    for (std::size_t i = 0; i < n; ++i)
        out.push_back(make_tx(first + static_cast<uint32_t>(i)));
    return out;
}

// Index of the first tx whose running charge goes over the cap.
std::size_t crossing_index(const std::vector<Tx>& txs)
{
    std::int64_t total = 0;
    for (std::size_t i = 0; i < txs.size(); ++i)
        if ((total += txs[i].charge) > kCap)
            return i;
    return txs.size();
}

std::unique_ptr<btc::message_remember_tx>
remember_bodies(std::vector<Tx>::const_iterator b, std::vector<Tx>::const_iterator e)
{
    auto m = std::make_unique<btc::message_remember_tx>();
    for (; b != e; ++b)
        m->m_txs.push_back(b->mtx);
    return m;
}

std::unique_ptr<btc::message_remember_tx> remember_hashes(const std::vector<Tx>& txs)
{
    auto m = std::make_unique<btc::message_remember_tx>();
    for (const auto& t : txs)
        m->m_tx_hashes.push_back(t.hash);
    return m;
}

std::unique_ptr<btc::message_forget_tx>
forget(std::vector<Tx>::const_iterator b, std::vector<Tx>::const_iterator e)
{
    auto m = std::make_unique<btc::message_forget_tx>();
    for (; b != e; ++b)
        m->m_tx_hashes.push_back(b->hash);
    return m;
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
              / ("c2pool-rtxcap-kat-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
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
class BtcRememberedTxCap : public PrivateDataDirTest {};

using Handlers = ::testing::Types<btc::Legacy, btc::Actual>;
TYPED_TEST_SUITE(BtcRememberedTxCap, Handlers);

} // namespace

// [1]
TYPED_TEST(BtcRememberedTxCap, BodiesOverTheCapDisconnectAndNothingPastTheCrossingIsStored)
{
    CapProbe<TypeParam> node;
    SocketPeer p;
    const auto txs = make_txs(0, 30);
    const std::size_t k = crossing_index(txs);
    ASSERT_LT(k, txs.size()) << "harness: 30 txs of ~990 kB cross 25,000,000 bytes";

    node.handle(remember_bodies(txs.begin(), txs.end()), p.peer);

    ASSERT_EQ(node.closed.size(), 1u) << "the peer is disconnected";
    EXPECT_TRUE(node.closed[0] == p.peer->addr());
    EXPECT_FALSE(node.knows(txs[k].hash)) << "the crossing tx is not added to the known txs";
    for (std::size_t i = k + 1; i < txs.size(); ++i)
    {
        EXPECT_FALSE(p.peer->m_remembered_txs.contains(txs[i].hash)) << "tx " << i;
        EXPECT_FALSE(node.knows(txs[i].hash)) << "tx " << i;
    }
    for (std::size_t i = 0; i < k; ++i)
        EXPECT_TRUE(p.peer->m_remembered_txs.contains(txs[i].hash)) << "tx " << i;
}

// [2]
TYPED_TEST(BtcRememberedTxCap, HashOnlyEntriesAreChargedTheKnownTxSize)
{
    CapProbe<TypeParam> node;
    SocketPeer p;
    const auto txs = make_txs(100, 30);
    for (const auto& t : txs)
        node.know(t.mtx, t.hash);
    const std::size_t k = crossing_index(txs);
    ASSERT_LT(k, txs.size());

    node.handle(remember_hashes(txs), p.peer);

    ASSERT_EQ(node.closed.size(), 1u) << "the peer is disconnected";
    for (std::size_t i = k + 1; i < txs.size(); ++i)
        EXPECT_FALSE(p.peer->m_remembered_txs.contains(txs[i].hash)) << "tx " << i;
}

// [3]
TYPED_TEST(BtcRememberedTxCap, TheCapHoldsAcrossMessages)
{
    CapProbe<TypeParam> node;
    SocketPeer p;
    const auto txs = make_txs(200, 30);

    node.handle(remember_bodies(txs.begin(), txs.begin() + 15), p.peer);
    EXPECT_TRUE(node.closed.empty()) << "15 txs (~14.9 MB) are under the cap";

    node.handle(remember_bodies(txs.begin() + 15, txs.end()), p.peer);
    EXPECT_EQ(node.closed.size(), 1u) << "30 txs over two messages (~29.7 MB) cross it";
}

TYPED_TEST(BtcRememberedTxCap, ForgetGivesTheBudgetBack)
{
    CapProbe<TypeParam> node;
    SocketPeer p;
    const auto txs = make_txs(300, 40);

    node.handle(remember_bodies(txs.begin(), txs.begin() + 20), p.peer);
    node.handle(forget(txs.begin(), txs.begin() + 20), p.peer);
    EXPECT_TRUE(p.peer->m_remembered_txs.empty());

    node.handle(remember_bodies(txs.begin() + 20, txs.end()), p.peer);
    EXPECT_TRUE(node.closed.empty()) << "20 + 20 txs with a forget between stay under the cap";
    EXPECT_EQ(p.peer->m_remembered_txs.size(), 20u);
}

TYPED_TEST(BtcRememberedTxCap, ForgettingHashesNeverRememberedGivesNothingBack)
{
    CapProbe<TypeParam> node;
    SocketPeer p;
    const auto txs = make_txs(400, 30);
    const auto strangers = make_txs(500, 20);

    node.handle(remember_bodies(txs.begin(), txs.begin() + 20), p.peer);
    node.handle(forget(strangers.begin(), strangers.end()), p.peer);
    node.handle(remember_bodies(txs.begin() + 20, txs.end()), p.peer);
    EXPECT_EQ(node.closed.size(), 1u) << "30 remembered txs (~29.7 MB) cross the cap";
}

// [5]
TYPED_TEST(BtcRememberedTxCap, TheSnapshotReportsTheRememberedBytes)
{
    SocketPeer p;   // outlives the node, which holds the peer in m_peers
    CapProbe<TypeParam> node;
    node.adopt(1, p.peer);
    const auto txs = make_txs(700, 3);

    EXPECT_EQ(reported_txpool_size(node), 0) << "a peer that remembered nothing reports 0";

    node.handle(remember_bodies(txs.begin(), txs.end()), p.peer);
    ASSERT_TRUE(node.closed.empty()) << "harness: 3 txs stay under the cap";
    const std::int64_t all = txs[0].charge + txs[1].charge + txs[2].charge;
    ASSERT_EQ(p.peer->m_remembered_txs_size, all) << "harness: the handler charges packed + 100 each";
    EXPECT_EQ(reported_txpool_size(node), all) << "txpool_size is the bytes remembered";

    node.handle(forget(txs.begin(), txs.begin() + 1), p.peer);
    EXPECT_EQ(reported_txpool_size(node), txs[1].charge + txs[2].charge)
        << "forget_tx lowers it by what it gave back";
}

// ---- send side ----------------------------------------------------------

// [4]
TEST(BtcRememberSendCap, KeepsTheLongestPrefixStrictlyUnderTheCap)
{
    static_assert(btc::Peer::MAX_REMEMBERED_TXS_SIZE == kCap);
    static_assert(btc::Peer::remembered_tx_charge(0) == kOverhead);

    const uint256 a(1), b(2), c(3), d(4), e(5);
    const std::map<uint256, std::int64_t> charge{
        {a, 10'000'000}, {b, 10'000'000}, {c, 10'000'000}, {d, 4'999'999}, {e, 5'000'000}};
    const auto ch = [&](const uint256& h) { return charge.at(h); };
    const auto all = [](const uint256&) { return true; };
    using Refs = std::vector<std::vector<uint256>>;
    const auto prefix = [&](const Refs& refs) {
        return btc::remember_cap_prefix(refs, kCap, all, ch);
    };

    EXPECT_EQ(prefix(Refs{{a}, {b}, {c}}), 2u);
    EXPECT_EQ(prefix(Refs{{a, b}, {a, b}, {b, a}}), 3u) << "a tx in several shares is charged once";
    EXPECT_EQ(btc::remember_cap_prefix(Refs{{a}, {b}, {c}}, kCap,
                                       [&](const uint256& h) { return h != c; }, ch), 3u)
        << "a tx the peer already holds is not sent and not charged";
    EXPECT_EQ(prefix(Refs{{a}, {b}, {d}}), 3u) << "24,999,999 bytes fit";
    EXPECT_EQ(prefix(Refs{{a}, {b}, {e}}), 2u) << "25,000,000 bytes do not";
    EXPECT_EQ(prefix(Refs{{a, b, c}, {d}}), 0u) << "a share over the cap on its own is not sent";
    EXPECT_EQ(prefix(Refs{}), 0u);
}

class BtcRememberSendCapRoundTrip : public PrivateDataDirTest {};

TEST_F(BtcRememberSendCapRoundTrip, ARememberTheSenderAllowsNeverTripsTheReceiver)
{
    // 8 shares of 4 txs each, ~31.7 MB in all.
    const auto txs = make_txs(600, 32);
    std::map<uint256, const Tx*> by_hash;
    for (const auto& t : txs)
        by_hash[t.hash] = &t;
    std::vector<std::vector<uint256>> refs(8);
    for (std::size_t s = 0; s < refs.size(); ++s)
        for (std::size_t j = 0; j < 4; ++j)
            refs[s].push_back(txs[s * 4 + j].hash);

    // send_shares' charge: packed size with witness of the held tx, plus 100.
    const auto charge = [&](const uint256& h) -> std::int64_t {
        btc::coin::Transaction held(by_hash.at(h)->mtx);
        return btc::Peer::remembered_tx_charge(
            static_cast<std::int64_t>(pack(btc::coin::TX_WITH_WITNESS(held)).size()));
    };
    const std::size_t fits = btc::remember_cap_prefix(
        refs, btc::Peer::MAX_REMEMBERED_TXS_SIZE, [](const uint256&) { return true; }, charge);
    ASSERT_GT(fits, 0u);
    ASSERT_LT(fits, refs.size()) << "harness: the whole batch does not fit";

    {
        CapProbe<btc::Actual> node;
        SocketPeer p;
        node.handle(remember_bodies(txs.begin(), txs.begin() + fits * 4), p.peer);
        EXPECT_TRUE(node.closed.empty()) << "the allowed remember_tx is accepted";
        EXPECT_LT(p.peer->m_remembered_txs_size, kCap);
        node.handle(forget(txs.begin(), txs.begin() + fits * 4), p.peer);
        EXPECT_EQ(p.peer->m_remembered_txs_size, 0);
    }
    {
        CapProbe<btc::Actual> node;
        SocketPeer p;
        node.handle(remember_bodies(txs.begin(), txs.begin() + (fits + 1) * 4), p.peer);
        EXPECT_EQ(node.closed.size(), 1u) << "one share more would have tripped it";
    }
}
