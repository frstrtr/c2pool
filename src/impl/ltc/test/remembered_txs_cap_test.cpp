// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Per-peer remembered-tx cap on the LTC sharechain: p2pool p2p.py
// max_remembered_txs_size as the LTC network's peers run it
// (p2pool-merged-v36@b91879d p2p.py:40 and :561-562). A peer's remembered set
// is capped at 25,000,000 bytes, each tx charged its packed size plus 100
// bytes, and a peer whose set reaches the cap is disconnected. Those peers
// send their whole template tx set as remember_tx when they connect and keep
// it remembered at ours.
//
//   [1] a standing set of 24,999,999 bytes is kept; one of 25,000,000 bytes
//       disconnects the peer, and the tx that reaches the cap is not added to
//       the known txs;
//   [2] a hash-only entry is charged the packed size of the known tx, with
//       the same boundary;
//   [3] share txs on top of a standing set that reach the cap disconnect.
//
// Each runs against both handlers (ltc::Legacy, ltc::Actual), each with a real
// loopback socket peer and a private data dir. Rides share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/ltc/node.hpp>
#include <impl/ltc/messages.hpp>

#include <core/filesystem.hpp>
#include <core/hash.hpp>
#include <core/netaddress.hpp>
#include <core/opscript.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>

#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <system_error>
#include <unistd.h>
#include <vector>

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
