// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// coin_peer_pool_p2p.hpp -- one pooled BCH coin peer (the shared
// btc::coin::BasicNodeP2PPoolPeer over bch::coin::p2p::NodeP2P, which is pooled
// once the pool's fetch filter is set: the pool asks for headers and bodies),
// and the host that ties the pool to a HeaderChain.

#include "coin_peer_pool.hpp"
#include "header_chain.hpp"
#include "header_ibd.hpp"
#include "merkle.hpp"
#include "node_interface.hpp"
#include "p2p_node.hpp"

#include <impl/btc/coin/basic_coin_peer_pool_p2p.hpp>

#include <core/netaddress.hpp>

#include <boost/asio.hpp>

#include <cassert>
#include <ctime>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace bch::coin {

/// One pooled BCH coin peer: the shared NodeP2P adapter over the BCH driver
/// (the same shape as BTC, BIP110 and DGB).
template <typename ConfigT>
using BchPoolPeer = btc::coin::BasicNodeP2PPoolPeer<BchPoolCoin, ConfigT, p2p::NodeP2P,
                                                    bch::interfaces::Node>;

/// A body matches its header: the merkle root over its txids, with no
/// mutated (duplicated-subtree) tx list.
inline bool body_matches_header(const BlockType& block)
{
    std::vector<uint256> txids;
    txids.reserve(block.m_txs.size());
    for (const auto& tx : block.m_txs)
        txids.push_back(compute_txid(tx));
    bool mutated = false;
    const uint256 root = compute_merkle_root(txids, &mutated);
    return !mutated && root == block.m_merkle_root;
}

/// What the BCH pool host is built from.
template <typename ConfigT>
struct BchPoolWiring {
    boost::asio::io_context* ioc = nullptr;
    ConfigT* config = nullptr;
    HeaderChain* chain = nullptr;
    std::vector<NetService> pins;   // --peer: pinned peers (outside the target)
    // The pins at each refill instead of `pins` (a resolved hostname --peer).
    std::function<std::vector<NetService>()> pin_source;
    bool exclusive = false;
    std::function<std::vector<PeerEndpoint>(const std::set<std::string>&)> manager;
    std::function<void(const std::string&)> dialing;        // peer manager (optional)
    std::function<void(const std::string&)> connected;      // a completed handshake
    std::function<void(const std::string&)> disconnected;
    std::function<void(const std::string&)> dial_failed;
    std::function<void(const std::string&, bool written)> block_relayed;   // a won block's relay, per peer
    std::function<void(const std::vector<BlockHeaderType>&)> on_headers;   // default: chain->add_headers
    std::function<void(const uint256&)> on_block_announced;
    std::function<void(const Transaction&)> on_tx;
    // Relay quorum and admission (optional): every transaction announcement
    // and every delivery (asked of that peer), each with the peer's key; and
    // whether an announced transaction not tracked yet is asked for.
    std::function<void(const uint256&, const std::string&)> on_tx_announced;
    std::function<void(const std::string&, const Transaction&)> on_tx_from;
    std::function<bool(const uint256&)> tx_wanted;
    // A body passed on once, when it first arrives (mempool cleanup).
    std::function<void(const BlockType&)> on_full_block;
    // Every delivery of a body, in chain order: a body asked for again
    // (fetch_bodies) is delivered again here.
    std::function<void(const BlockType&)> on_body_in_order;
    typename BchPoolPeer<ConfigT>::Configure configure;     // per driver (optional)
    std::function<CoinPeerPoolHost::Clock::time_point()> now;   // tests
};

template <typename ConfigT>
CoinPeerPoolHost make_pool_host(BchPoolWiring<ConfigT> w)
{
    CoinPeerPoolHost h;
    h.dial = [ioc = w.ioc, config = w.config, configure = w.configure, dialing = w.dialing](
                 const NetService& addr, PoolPeerHooks hooks) -> std::unique_ptr<PoolPeer> {
        if (dialing)
            dialing(addr.to_string());
        return std::make_unique<BchPoolPeer<ConfigT>>(ioc, config, addr, std::move(hooks),
                                                      std::string(), configure);
    };
    h.pinned_peers = [pins = w.pins, pin_source = w.pin_source]() {
        return pinned_endpoints(pin_source ? pin_source() : pins);
    };
    h.candidates = [exclusive = w.exclusive, manager = w.manager](const std::set<std::string>& exclude) {
        return pool_candidates(exclude, exclusive, manager);
    };
    h.connected = w.connected;
    h.disconnected = w.disconnected;
    h.dial_failed = w.dial_failed;
    h.block_relayed = w.block_relayed;
    HeaderChain* chain = w.chain;
    h.has_header = [chain](const uint256& hash) { return chain->has_header(hash); };
    h.locator = [chain]() { return chain->get_locator(); };
    h.height = [chain]() { return chain->height(); };
    h.header_height = [chain](const uint256& hash) -> std::optional<uint32_t> {
        if (auto e = chain->get_header(hash))
            return e->height;
        return std::nullopt;
    };
    h.tip = [chain]() {
        auto t = chain->tip();
        return t ? t->block_hash : uint256();
    };
    h.caught_up = [chain]() {
        return headers_caught_up(*chain, static_cast<int64_t>(std::time(nullptr)));
    };
    h.body_valid = [](const BlockType& b) { return body_matches_header(b); };
    h.on_headers = w.on_headers ? w.on_headers
                                : std::function<void(const std::vector<BlockHeaderType>&)>(
                                      [chain](const std::vector<BlockHeaderType>& hs) {
                                          chain->add_headers(hs);
                                      });
    h.on_block_announced = w.on_block_announced;
    h.on_tx = w.on_tx;
    h.on_tx_announced = w.on_tx_announced;
    h.on_tx_from = w.on_tx_from;
    h.tx_wanted = w.tx_wanted;
    h.on_full_block = w.on_full_block;
    h.on_body_in_order = w.on_body_in_order;
    if (w.now)
        h.now = w.now;
    return h;
}

} // namespace bch::coin
