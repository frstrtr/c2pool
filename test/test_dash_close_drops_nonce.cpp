// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Closing a peer connection removes that peer's nonce entry.
//
// The node keeps one m_peers entry per handshaken peer, keyed by the nonce the
// peer sent in its version, and refuses a new connection whose nonce is
// already held (handle_version duplicate guard). Every path that removes a
// link must therefore release the link's nonce entry, or the same peer's next
// connection is refused as a duplicate until the node restarts.
//
// Two rules, both on the REAL dash::Node: the link is attached through the
// real NodeImpl::connected() over a loopback TCP pair, and every message goes
// through the real NodeBridge::handle() (pool/node.hpp), the entry the socket
// read loop calls.
//   1. A peer whose remembered-tx set reaches the 2,500,000-byte cap is
//      closed; its nonce entry goes with the link, so the same peer
//      reconnecting with the same nonce completes the handshake.
//   2. The release is keyed by the closed link's endpoint, not by the nonce:
//      when a second link presenting an already-held nonce is closed by the
//      duplicate guard, the holder keeps its link and its entry, and the
//      entry still refuses a third link with that nonce.
//
// Folded into the existing allowlisted test_dash_node target.

#include <gtest/gtest.h>

#include "dash_socket_harness.hpp"

#include <impl/dash/node.hpp>
#include <impl/dash/config.hpp>
#include <impl/dash/messages.hpp>
#include <impl/dash/remembered_txs.hpp>
#include <impl/dash/coin/transaction.hpp>

#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/uint256.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <vector>

namespace {

using namespace dash_socket_harness;
using dash::coin::MutableTransaction;

constexpr uint64_t kPeerNonce = 0x6e6f6e63655f4b41ull;

struct NonceNode : dash::Node
{
    NonceNode(boost::asio::io_context* ctx, dash::Config* cfg)
        : dash::NodeImpl(ctx, cfg), dash::Node(ctx, cfg) {}
    bool has_connection(const NetService& a) const { return m_connections.contains(a); }
    dash::NodeImpl::peer_ptr connection(const NetService& a)
    {
        auto it = m_connections.find(a);
        return it == m_connections.end() ? nullptr : it->second;
    }
    bool holds_nonce(uint64_t n) const { return m_peers.contains(n); }
    // The endpoint of the link that holds nonce n, if any.
    std::optional<NetService> nonce_holder(uint64_t n) const
    {
        auto it = m_peers.find(n);
        if (it == m_peers.end() || !it->second)
            return std::nullopt;
        return it->second->addr();
    }
    std::size_t peer_count() const { return m_peer_count.load(std::memory_order_relaxed); }
};

struct Link
{
    LoopbackPair pair;   // a new ephemeral port per link
    NetService addr;
    dash::NodeImpl::peer_ptr peer;
};

std::string unique_config_name()
{
    const auto ticks = std::chrono::steady_clock::now().time_since_epoch().count();
    return std::string("dash-close-nonce-kat-") + std::to_string(ticks);
}

// A tx with one output script of `script_bytes` bytes, distinct per `tag`.
MutableTransaction script_tx(std::uint32_t tag, std::size_t script_bytes)
{
    MutableTransaction tx;
    tx.locktime = tag;
    dash::coin::TxIn in;
    in.prevout.hash = uint256(static_cast<uint64_t>(0x6e0c0000ull + tag));
    in.prevout.index = tag;
    in.sequence = 0xFFFFFFFF;
    tx.vin.push_back(in);
    dash::coin::TxOut out;
    out.value = 1000 + tag;
    out.scriptPubKey.m_data.assign(script_bytes, static_cast<uint8_t>(0x51));
    tx.vout.push_back(out);
    return tx;
}

// 30 txs of ~100 KB each: past the 2,500,000-byte cap, which the 25th reaches.
std::vector<MutableTransaction> txs_past_the_cap()
{
    static_assert(dash::MAX_REMEMBERED_TXS_BYTES == 2500000,
                  "p2pool-dash p2p.py:30 max_remembered_txs_size");
    std::vector<MutableTransaction> out;
    for (std::uint32_t i = 0; i < 30; ++i)
        out.push_back(script_tx(i, 100000));
    return out;
}

struct NonceRig
{
    boost::asio::io_context ioc;
    std::string name = unique_config_name();
    dash::Config cfg{name};
    StubCommunicator stub;
    std::vector<std::unique_ptr<Link>> links;   // outlive the node (their sockets live in it)
    std::unique_ptr<NonceNode> node;

    NonceRig()
    {
        cfg.pool()->m_prefix = test_prefix();
        node = std::make_unique<NonceNode>(&ioc, &cfg);
    }
    ~NonceRig()
    {
        node->join_compute_pools();
        ioc.restart();
        ioc.poll();
        node->shutdown_persistence();
        for (auto& l : links) l->peer.reset();
        node.reset();
        ioc.restart();
        ioc.poll();   // run the deferred peer releases while the sockets' contexts live
        links.clear();
        std::error_code ec;
        std::filesystem::remove_all(core::filesystem::config_path() / name, ec);
    }

    // A new inbound-style link, through the real connected().
    Link& attach()
    {
        links.push_back(std::make_unique<Link>());
        Link& l = *links.back();
        auto sock = std::make_shared<core::Socket>(
            std::move(l.pair.ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        l.addr = sock->get_addr();
        node->connected(sock);
        l.peer = node->connection(l.addr);
        return l;
    }

    // One message through the real NodeBridge::handle(), with the link's io
    // context running (the handshake writes the node's replies on it).
    void deliver(Link& l, std::unique_ptr<RawMessage> msg)
    {
        IoThread io(l.pair.ioc_node);
        node->handle(std::move(msg), l.addr);
        io.stop(l.pair.ioc_node);
    }

    void version(Link& l, uint64_t nonce)
    {
        const uint32_t proto = dash::SharechainConfig::share_profile().advertised_protocol_version;
        deliver(l, dash::message_version::make_raw(
            proto, uint64_t{0},
            addr_t(1u, NetService("203.0.113.1", 9999)),
            addr_t(1u, NetService("203.0.113.2", 8888)),
            nonce, std::string("c2pool-dash-close-nonce-kat"), 1u, uint256()));
    }

    void remember(Link& l, const std::vector<MutableTransaction>& txs)
    {
        deliver(l, dash::message_remember_tx::make_raw(std::vector<uint256>{}, txs));
    }

    bool connected(const Link& l) const { return node->has_connection(l.addr); }
};

} // namespace

// ─────────────────────────────────────────────────────────────────────────────
// 1. The remembered-tx cap closes the link; the peer's nonce entry goes with
//    it, so the same peer reconnecting with the same nonce is accepted.
// ─────────────────────────────────────────────────────────────────────────────
TEST(DashCloseDropsNonce, CapClosedPeerReconnectsWithTheSameNonce)
{
    NonceRig rig;
    Link& first = rig.attach();
    ASSERT_TRUE(first.peer) << "fixture: the first link is attached";
    rig.version(first, kPeerNonce);
    ASSERT_TRUE(rig.connected(first)) << "fixture: the first handshake completes";
    ASSERT_TRUE(rig.node->holds_nonce(kPeerNonce));
    ASSERT_EQ(rig.node->peer_count(), 1u);

    rig.remember(first, txs_past_the_cap());
    ASSERT_FALSE(rig.connected(first))
        << "fixture: a remembered-tx set at the 2,500,000-byte cap closes the link";
    EXPECT_FALSE(rig.node->holds_nonce(kPeerNonce))
        << "closing a peer connection removes that peer's nonce entry";
    EXPECT_EQ(rig.node->peer_count(), 0u) << "the peer-count mirror follows the map";

    Link& again = rig.attach();
    ASSERT_TRUE(again.peer) << "the reconnect is not banned: the cap close is not a ban";
    rig.version(again, kPeerNonce);
    EXPECT_TRUE(rig.connected(again))
        << "the same peer reconnecting with the same nonce completes the handshake";
    ASSERT_TRUE(rig.node->holds_nonce(kPeerNonce));
    EXPECT_EQ(rig.node->nonce_holder(kPeerNonce), std::optional<NetService>(again.addr))
        << "the nonce entry is the new link's";
    EXPECT_EQ(rig.node->peer_count(), 1u);
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. A second link presenting a nonce the first link holds is closed by the
//    duplicate guard; the holder keeps its link and its entry, and the entry
//    still refuses a third link with that nonce.
// ─────────────────────────────────────────────────────────────────────────────
TEST(DashCloseDropsNonce, ClosingADuplicateKeepsTheHoldersEntry)
{
    NonceRig rig;
    Link& holder = rig.attach();
    ASSERT_TRUE(holder.peer);
    rig.version(holder, kPeerNonce);
    ASSERT_TRUE(rig.connected(holder)) << "fixture: the holder's handshake completes";

    Link& dup = rig.attach();
    ASSERT_TRUE(dup.peer);
    ASSERT_NE(dup.addr, holder.addr) << "fixture: a second link is another endpoint";
    rig.version(dup, kPeerNonce);
    EXPECT_FALSE(rig.connected(dup)) << "a second link with a held nonce is closed";

    EXPECT_TRUE(rig.connected(holder)) << "the holder's link stays";
    EXPECT_EQ(rig.node->nonce_holder(kPeerNonce), std::optional<NetService>(holder.addr))
        << "closing the duplicate leaves the holder's nonce entry";
    EXPECT_EQ(rig.node->peer_count(), 1u);

    Link& third = rig.attach();
    ASSERT_TRUE(third.peer);
    rig.version(third, kPeerNonce);
    EXPECT_FALSE(rig.connected(third))
        << "the holder's entry still refuses another link with its nonce";
    EXPECT_TRUE(rig.connected(holder));
    EXPECT_EQ(rig.node->nonce_holder(kPeerNonce), std::optional<NetService>(holder.addr));
}
