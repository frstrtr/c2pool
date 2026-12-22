// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// coin_peer_pool.hpp -- the BCH coin-network peer pool: the shared
// btc::coin::BasicCoinPeerPool (src/impl/btc/coin/basic_coin_peer_pool.hpp)
// over BCH's header, block and transaction types. Up to kCoinPoolTargetPeers
// outbound peers; failed dials and lost links are dropped and refilled; the
// peer that moved the header tip least recently is rotated out; block bodies
// are re-asked of another peer; a won block goes to every handshaked peer.
//
// Pins (--peer) are the pool's pinned peers (pinned_endpoints): each is
// dialed whenever it holds no slot, in a slot outside the target, and is
// never rotated out. Candidates (pool_candidates): the peer manager's,
// de-duplicated against the pool's own slots; none in exclusive mode
// (--coin-p2p-exclusive: the pins only).

#include "block.hpp"
#include "mempool.hpp"      // compute_txid
#include "transaction.hpp"

#include <impl/btc/coin/basic_coin_peer_pool.hpp>

#include <core/hash.hpp>
#include <core/netaddress.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace bch::coin {

/// The BCH coin types and hashes of the pool. BCH has no witness: the wtxid
/// is the txid, and a txid announcement names one exact copy
/// (kTxidCoversAllBytes: the relay quorum notes it).
struct BchPoolCoin {
    using Header = BlockHeaderType;
    using Block  = BlockType;
    using Tx     = Transaction;
    static constexpr bool kTxidCoversAllBytes = true;

    static uint256 header_hash(const Header& header)
    {
        auto packed = pack(header);
        return Hash(packed.get_span());
    }

    static uint256 txid(const Tx& tx) { return compute_txid(MutableTransaction(tx)); }
    static uint256 wtxid(const Tx& tx) { return txid(tx); }
};

using PoolPeer         = btc::coin::PoolPeer;
using PoolPeerHooks    = btc::coin::BasicPoolPeerHooks<BchPoolCoin>;
using CoinPeerPoolHost = btc::coin::BasicCoinPeerPoolHost<BchPoolCoin>;
using CoinPeerPool     = btc::coin::BasicCoinPeerPool<BchPoolCoin>;

/// The coin peer pool dials its pins only: --coin-p2p-exclusive, or regtest
/// without --coin-p2p-discover (a LAN test network has no public peers).
inline bool coin_pool_pins_only(bool exclusive, bool is_regtest, bool discover)
{
    return exclusive || (is_regtest && !discover);
}

/// The pool's pinned peers: the pins (--peer), each address once.
inline std::vector<PeerEndpoint> pinned_endpoints(const std::vector<NetService>& pins)
{
    std::set<std::string> seen;
    std::vector<PeerEndpoint> out;
    for (const auto& ns : pins)
        if (auto ep = PeerEndpoint::from(ns); ep && seen.insert(ep->to_string()).second)
            out.push_back(*ep);
    return out;
}

/// The pool's candidates: `manager(exclude)` unless `exclusive`, each address
/// once, none of `exclude` (the pool's slots). The pins are not candidates:
/// the pool dials them as pinned peers.
inline std::vector<PeerEndpoint> pool_candidates(
    const std::set<std::string>& exclude, bool exclusive,
    const std::function<std::vector<PeerEndpoint>(const std::set<std::string>&)>& manager)
{
    std::vector<PeerEndpoint> out;
    if (exclusive || !manager)
        return out;
    std::set<std::string> taken = exclude;
    for (const auto& ep : manager(taken))
        if (taken.insert(ep.to_string()).second)
            out.push_back(ep);
    return out;
}

/// "host:port" or "[v6]:port" (BCHN getpeerinfo "addr"); a missing port is
/// `default_port`.
inline std::optional<NetService> parse_host_port(const std::string& s, uint16_t default_port) {
    // A port is 1-5 decimal digits, at most 65535; anything else: nullopt.
    auto parse_port = [](const std::string& p) -> std::optional<uint16_t> {
        if (p.empty() || p.size() > 5
            || !std::all_of(p.begin(), p.end(), [](char c) { return c >= '0' && c <= '9'; }))
            return std::nullopt;
        const unsigned long v = std::stoul(p);
        if (v == 0 || v > 65535)
            return std::nullopt;
        return static_cast<uint16_t>(v);
    };
    std::string host = s;
    uint16_t port = default_port;
    if (!s.empty() && s.front() == '[') {
        const auto close = s.find(']');
        if (close == std::string::npos)
            return std::nullopt;
        host = s.substr(1, close - 1);
        if (close + 1 < s.size()) {
            if (s[close + 1] != ':')
                return std::nullopt;
            const auto p = parse_port(s.substr(close + 2));
            if (!p)
                return std::nullopt;
            port = *p;
        }
    } else if (const auto colon = s.rfind(':');
               colon != std::string::npos && s.find(':') == colon) {
        host = s.substr(0, colon);
        const auto p = parse_port(s.substr(colon + 1));
        if (!p)
            return std::nullopt;
        port = *p;
    }
    if (host.empty() || port == 0)
        return std::nullopt;
    return NetService(host, port);
}

} // namespace bch::coin
