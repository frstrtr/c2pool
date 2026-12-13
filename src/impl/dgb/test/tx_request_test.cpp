// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The DGB coin P2P node takes a `tx` only as the answer to its own getdata on
// the connection (coin/p2p_node.hpp, coin/tx_request_tracker.hpp; rides
// dgb_mempool_ingest_test):
//   - a tx announced (inv) and requested is delivered on new_tx, and
//     reaches the pool; so is one the coin peer pool asks for (request_tx);
//   - a tx the pool's fetch filter does not want is not requested;
//   - a tx no request of ours asked for is dropped and counted: unannounced,
//     a second answer to one request, or the answer to a request made on a
//     connection that has since ended (by a disconnect, a peer error or a new
//     connection);
//   - a MSG_WTX announcement is answered by the tx whose wtxid it named;
//   - a request is answered at most TxRequestTracker::kExpiry after it, and
//     at most kMaxTracked requests are pending.
// Each connection is a socket that is not open: its getdata goes nowhere,
// and its messages are handled with the socket's own address (the node
// takes a message only from its current connection).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/coin/mempool_ingest.hpp>
#include <impl/dgb/coin/node_interface.hpp>
#include <impl/dgb/coin/p2p_node.hpp>
#include <impl/dgb/coin/transaction.hpp>
#include <impl/dgb/coin/tx_request_tracker.hpp>

#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace {

using dgb::coin::MutableTransaction;
using dgb::coin::Transaction;
using dgb::coin::TxRequestTracker;
using dgb::coin::compute_txid;
namespace p2p = dgb::coin::p2p;

/// What NodeP2P reads from its config: the network magic.
struct KatP2PConfig {
    struct P2P {
        std::vector<std::byte> prefix{std::byte{0xfa}, std::byte{0xc3}, std::byte{0xb6}, std::byte{0xda}};
        NetService address;
    };
    struct Coin {
        P2P m_p2p;
    };
    Coin m_coin;
    Coin* coin() { return &m_coin; }
};

using KatNode = p2p::NodeP2P<KatP2PConfig>;

MutableTransaction relay_tx(uint32_t index)
{
    MutableTransaction tx;
    tx.version = 1;
    tx.locktime = 0;
    dgb::coin::TxIn in;
    in.prevout.hash = uint256(static_cast<uint64_t>(0x5100 + index));
    in.prevout.index = index;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    dgb::coin::TxOut out;
    out.value = 40'000;
    // A 25-byte output script: the relay path refuses a tx under 65
    // non-witness bytes (tx-size-small).
    out.scriptPubKey.m_data.assign(25, 0x76);
    tx.vout.push_back(out);
    return tx;
}

uint256 wtxid_of(const MutableTransaction& tx)
{
    auto packed = pack(dgb::coin::TX_WITH_WITNESS(tx));
    return Hash(packed.get_span());
}

std::unique_ptr<RawMessage> inv_of(p2p::inventory_type::inv_type type, const uint256& hash)
{
    return p2p::message_inv::make_raw({p2p::inventory_type(type, hash)});
}

// A node with a connection, its new_tx deliveries (txids) recorded.
struct RelayRig {
    boost::asio::io_context ioc;
    KatP2PConfig cfg;
    dgb::interfaces::Node sink;
    std::shared_ptr<KatNode> node;
    std::shared_ptr<core::Socket> socket;   // the current connection's
    std::vector<uint256> delivered;
    std::shared_ptr<EventDisposable> sub;

    RelayRig()
    {
        node = std::make_shared<KatNode>(&ioc, &sink, &cfg, "kat");
        connect();
        sub = sink.new_tx.subscribe([this](const Transaction& tx) {
            delivered.push_back(compute_txid(MutableTransaction(tx)));
        });
    }
    /// A new connection (over the current one, if any).
    void connect()
    {
        socket = std::make_shared<core::Socket>(std::make_unique<boost::asio::ip::tcp::socket>(ioc),
                                                core::outgoing, node.get(),
                                                std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        node->connected(socket);
    }
    const NetService& peer() const { return socket->get_addr(); }
    void announce(const uint256& txid) { node->handle(inv_of(p2p::inventory_type::tx, txid), peer()); }
    void send(const MutableTransaction& tx) { node->handle(p2p::message_tx::make_raw(tx), peer()); }
};

} // namespace

// A tx the node requested (it was announced by inv) is delivered on new_tx,
// and the pool wired to new_tx takes it.
TEST(DgbTxRelay, ARequestedTxIsDelivered)
{
    RelayRig r;
    dgb::coin::Mempool pool;
    auto ingest = c2pool::dgb::wire_mempool_ingest(r.sink, pool);
    const MutableTransaction tx = relay_tx(1);
    const uint256 txid = compute_txid(tx);

    r.announce(txid);
    EXPECT_EQ(r.node->tx_requests_pending(), 1u) << "an announced tx was not requested";
    r.send(tx);
    ASSERT_EQ(r.delivered.size(), 1u) << "a requested tx was not delivered";
    EXPECT_EQ(r.delivered[0], txid);
    EXPECT_EQ(r.node->unsolicited_tx_dropped(), 0u);
    EXPECT_EQ(r.node->tx_requests_pending(), 0u) << "the answered request is still pending";
    EXPECT_TRUE(pool.contains(txid)) << "the delivered tx did not reach the pool";
}

// A tx no getdata of ours asked for is dropped and counted, and never
// reaches the pool: unannounced; a second answer to one request; the answer
// to a request made on a connection that has since ended.
TEST(DgbTxRelay, AnUnrequestedTxIsDroppedAndCounted)
{
    RelayRig r;
    dgb::coin::Mempool pool;
    auto ingest = c2pool::dgb::wire_mempool_ingest(r.sink, pool);

    const MutableTransaction a = relay_tx(2);
    r.send(a);
    EXPECT_TRUE(r.delivered.empty()) << "an unrequested tx was delivered";
    EXPECT_EQ(r.node->unsolicited_tx_dropped(), 1u) << "the dropped tx was not counted";
    EXPECT_FALSE(pool.contains(compute_txid(a))) << "an unrequested tx reached the pool";

    // Requested once, sent twice: the first is the answer, the second is not.
    const MutableTransaction b = relay_tx(3);
    r.announce(compute_txid(b));
    r.send(b);
    r.send(b);
    EXPECT_EQ(r.delivered.size(), 1u);
    EXPECT_EQ(r.node->unsolicited_tx_dropped(), 2u);

    // Requested on a connection that ended: the new connection asked nothing.
    const MutableTransaction c = relay_tx(4);
    r.announce(compute_txid(c));
    EXPECT_EQ(r.node->tx_requests_pending(), 1u);
    r.node->disconnect();
    r.connect();
    EXPECT_EQ(r.node->tx_requests_pending(), 0u) << "requests outlived their connection";
    r.send(c);
    EXPECT_EQ(r.delivered.size(), 1u) << "the answer to an ended connection's request was delivered";
    EXPECT_EQ(r.node->unsolicited_tx_dropped(), 3u);
    EXPECT_FALSE(pool.contains(compute_txid(c)));
}

// Requests end with their connection, whichever way it ends: a disconnect,
// a peer error, or a new connection made over it. Each time the answer to a
// request made before is dropped and counted.
TEST(DgbTxRelay, RequestsEndWithTheirConnection)
{
    RelayRig r;
    const auto ends = [&](const char* how, const std::function<void()>& end, uint32_t index) {
        const MutableTransaction tx = relay_tx(index);
        r.announce(compute_txid(tx));
        ASSERT_EQ(r.node->tx_requests_pending(), 1u) << how;
        const uint64_t dropped = r.node->unsolicited_tx_dropped();
        end();
        EXPECT_EQ(r.node->tx_requests_pending(), 0u) << how << ": requests outlived their connection";
        r.connect();
        r.send(tx);
        EXPECT_TRUE(r.delivered.empty()) << how << ": the answer to an ended connection's request was delivered";
        EXPECT_EQ(r.node->unsolicited_tx_dropped(), dropped + 1) << how;
    };
    ends("disconnect", [&] { r.node->disconnect(); }, 20);
    ends("peer error", [&] { r.node->error(std::string("kat"), r.peer()); }, 21);
    ends("a new connection", [&] { r.connect(); }, 22);
}

// A MSG_WTX announcement names the wtxid: the tx with that wtxid answers it.
TEST(DgbTxRelay, AWtxidAnnouncementIsAnsweredByItsTx)
{
    RelayRig r;
    MutableTransaction w = relay_tx(5);
    w.vin[0].scriptWitness.stack = {std::vector<unsigned char>{0x01, 0x02}};
    const uint256 txid = compute_txid(w);
    const uint256 wtxid = wtxid_of(w);
    ASSERT_NE(txid, wtxid);
    r.node->handle(inv_of(p2p::inventory_type::wtx, wtxid), r.peer());
    r.send(w);
    ASSERT_EQ(r.delivered.size(), 1u) << "the tx a MSG_WTX announcement named was dropped";
    EXPECT_EQ(r.delivered[0], txid);
    EXPECT_EQ(r.node->unsolicited_tx_dropped(), 0u);
}

// The coin peer pool's asks (its retries, a caller's own fetches) go
// through request_tx: each is a request of this connection, so its answer
// is delivered once; a tx the pool's fetch filter does not want is not
// requested, and its answer is dropped.
TEST(DgbTxRelay, ThePoolsAsksAreRequestsAndItsFilterHolds)
{
    RelayRig r;
    const MutableTransaction a = relay_tx(30);
    const MutableTransaction b = relay_tx(31);
    const MutableTransaction c = relay_tx(32);
    r.node->request_tx(compute_txid(a));
    r.node->request_tx(std::vector<uint256>{compute_txid(b), compute_txid(c)});
    EXPECT_EQ(r.node->tx_requests_pending(), 3u) << "a pool ask is not a request of the connection";
    r.send(a);
    r.send(b);
    r.send(c);
    r.send(c);
    ASSERT_EQ(r.delivered.size(), 3u) << "the answer to a pool ask was dropped";
    EXPECT_EQ(r.delivered[0], compute_txid(a));
    EXPECT_EQ(r.delivered[2], compute_txid(c));
    EXPECT_EQ(r.node->unsolicited_tx_dropped(), 1u) << "a second answer to one ask was taken";

    // Pooled: an announcement the filter refuses (another peer was asked)
    // is not requested here.
    std::vector<uint256> filtered;
    r.node->set_fetch_filter([&](const uint256& h, bool is_block) {
        if (!is_block)
            filtered.push_back(h);
        return false;
    });
    const MutableTransaction d = relay_tx(33);
    r.announce(compute_txid(d));
    ASSERT_EQ(filtered.size(), 1u) << "the fetch filter was not asked";
    EXPECT_EQ(r.node->tx_requests_pending(), 0u) << "a tx the filter refused was requested";
    r.send(d);
    EXPECT_EQ(r.delivered.size(), 3u) << "the answer to a refused announcement was delivered";
    EXPECT_EQ(r.node->unsolicited_tx_dropped(), 2u);
}

// The tracker: an answer is taken once, by txid or wtxid, at most kExpiry
// after the request; at most kMaxTracked requests are pending (a request
// past them is refused until older ones expire).
TEST(DgbTxRelay, RequestsExpireAndAreBounded)
{
    using Clock = TxRequestTracker::Clock;
    const Clock::time_point t0{};
    TxRequestTracker t;
    const uint256 h1(static_cast<uint64_t>(1));
    const uint256 h2(static_cast<uint64_t>(2));
    const uint256 none(static_cast<uint64_t>(99));
    ASSERT_TRUE(t.note(h1, t0));
    EXPECT_TRUE(t.take(h1, none, t0 + std::chrono::seconds(1)));
    EXPECT_FALSE(t.take(h1, none, t0 + std::chrono::seconds(1))) << "one request answered twice";
    ASSERT_TRUE(t.note(h2, t0));
    EXPECT_TRUE(t.take(none, h2, t0 + TxRequestTracker::kExpiry - std::chrono::seconds(1))) << "by wtxid";
    ASSERT_TRUE(t.note(h1, t0));
    EXPECT_FALSE(t.take(h1, none, t0 + TxRequestTracker::kExpiry)) << "an expired request was answered";
    EXPECT_EQ(t.size(), 0u);

    // The bound: kMaxTracked pending, the next refused; once they expire, a
    // new one is taken.
    for (std::size_t i = 0; i < TxRequestTracker::kMaxTracked; ++i)
        ASSERT_TRUE(t.note(uint256(static_cast<uint64_t>(1000 + i)), t0)) << i;
    EXPECT_EQ(t.size(), TxRequestTracker::kMaxTracked);
    EXPECT_FALSE(t.note(h1, t0 + std::chrono::seconds(1))) << "a request past the bound was taken";
    EXPECT_TRUE(t.note(h1, t0 + TxRequestTracker::kExpiry)) << "expired requests still held the bound";
    EXPECT_EQ(t.size(), 1u);
    t.clear();
    EXPECT_EQ(t.size(), 0u);
}
