// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// coin_peer_pool.hpp -- the DGB coin-network peer pool: the shared
// btc::coin::BasicCoinPeerPool (src/impl/btc/coin/basic_coin_peer_pool.hpp)
// over DGB's header, block and transaction types. Up to
// kCoinPoolTargetPeers outbound peers; failed dials and lost links are
// dropped and refilled; the peer that moved the header tip least recently is
// rotated out; block bodies are re-asked of another peer; a won block goes
// to every handshaked peer.
//
// Pins (--coin-daemon: the operator's digibyted) are the pool's pinned
// peers: each is dialed whenever it holds no slot, in a slot outside the
// target, and is never rotated out. Candidates: the peer manager's,
// de-duplicated against the pool's own slots; none in pins-only mode
// (--coin-p2p-exclusive, or --regtest without --coin-p2p-discover).
//
// A header's identity is SHA256d of its 80 bytes for every algo (the id the
// header ingest keys by), never the per-algo PoW hash.

#include "block.hpp"
#include "header_chain.hpp"
#include "header_ingest.hpp"     // ForkBuffer
#include "mempool.hpp"           // compute_txid
#include "merkle_root.hpp"       // build_block_merkle_root
#include "transaction.hpp"
#include "witness_commitment.hpp" // compute_wtxid

#include <impl/btc/coin/basic_block_body_check.hpp>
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

namespace dgb::coin {

/// The DGB coin types and hashes of the pool.
struct DgbPoolCoin {
    using Header = BlockHeaderType;
    using Block  = BlockType;
    using Tx     = Transaction;

    /// DigiByte Core PROTOCOL_VERSION (p2p_node.hpp), carried by the pool's
    /// getheaders.
    static constexpr uint32_t kGetheadersVersion = 70019;

    static uint256 header_hash(const Header& header)
    {
        auto packed = pack(header);
        return Hash(packed.get_span());
    }

    static uint256 txid(const Tx& tx) { return compute_txid(MutableTransaction(tx)); }
    static uint256 wtxid(const Tx& tx) { return compute_wtxid(MutableTransaction(tx)); }

    /// Its serialized size, witness included (a peer's delivered bytes).
    static size_t tx_bytes(const Tx& tx)
    {
        MutableTransaction mtx(tx);
        return pack(TX_WITH_WITNESS(mtx)).size();
    }
};

using PoolPeer         = btc::coin::PoolPeer;
using PoolPeerHooks    = btc::coin::BasicPoolPeerHooks<DgbPoolCoin>;
using CoinPeerPoolHost = btc::coin::BasicCoinPeerPoolHost<DgbPoolCoin>;
using CoinPeerPool     = btc::coin::BasicCoinPeerPool<DgbPoolCoin>;

/// The DGB hashes of btc::coin::basic_block_body_matches_header (Core's
/// IsBlockMutated checks: one coinbase first, no duplicate txid, the txid
/// merkle root, the BIP 141 witness commitment).
struct DgbBodyHashes {
    static uint256 txid(const MutableTransaction& tx) { return compute_txid(tx); }
    static uint256 wtxid(const MutableTransaction& tx) { return compute_wtxid(tx); }
    static uint256 merkle_root(const std::vector<uint256>& txids)
    {
        return build_block_merkle_root(txids);
    }
    /// The witness root over the non-coinbase wtxids, the coinbase's leaf 0.
    static uint256 witness_merkle_root(const std::vector<uint256>& other_wtxids)
    {
        std::vector<uint256> leaves;
        leaves.reserve(1 + other_wtxids.size());
        leaves.push_back(uint256());
        leaves.insert(leaves.end(), other_wtxids.begin(), other_wtxids.end());
        return build_block_merkle_root(std::move(leaves));
    }
};

/// A pooled body belongs to its header.
inline bool block_body_matches_header(const BlockType& block)
{
    return btc::coin::basic_block_body_matches_header<DgbBodyHashes>(block);
}

/// The coin peer pool dials its pins only: --coin-p2p-exclusive, or
/// --regtest without --coin-p2p-discover (a LAN test network has no public
/// peers).
inline bool coin_pool_pins_only(bool exclusive, bool is_regtest, bool discover)
{
    return exclusive || (is_regtest && !discover);
}

/// The pool's pinned peers: the pins, each address once.
inline std::vector<PeerEndpoint> pinned_endpoints(const std::vector<NetService>& pins)
{
    std::set<std::string> seen;
    std::vector<PeerEndpoint> out;
    for (const auto& ns : pins)
        if (auto ep = PeerEndpoint::from(ns); ep && seen.insert(ep->to_string()).second)
            out.push_back(*ep);
    return out;
}

/// The pool's candidates: `manager(exclude)` unless pins-only, each address
/// once, none of `exclude` (the pool's slots). The pins are not candidates:
/// the pool dials them as pinned peers.
inline std::vector<PeerEndpoint> pool_candidates(
    const std::set<std::string>& exclude, bool pins_only,
    const std::function<std::vector<PeerEndpoint>(const std::set<std::string>&)>& manager)
{
    std::vector<PeerEndpoint> out;
    if (pins_only || !manager)
        return out;
    std::set<std::string> taken = exclude;
    for (const auto& ep : manager(taken))
        if (taken.insert(ep.to_string()).second)
            out.push_back(ep);
    return out;
}

/// "host:port" or "[v6]:port" (DigiByte Core getpeerinfo "addr"); a missing
/// port is `default_port`; nullopt for anything else.
inline std::optional<NetService> parse_host_port(const std::string& s, uint16_t default_port)
{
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

/// The header chain as the pool sees it: a block the chain holds (retained
/// window), one in the kept fork branch, or block 0 (`genesis`, which the
/// chain does not store). The fork branch counts, so a batch extending it
/// connects and goes on to the ingest.
inline bool pool_has_header(const c2pool::dgb::HeaderChain& chain, const c2pool::dgb::ForkBuffer* fork,
                            const uint256& genesis, const uint256& hash)
{
    if (hash.IsNull())
        return false;
    if (!genesis.IsNull() && hash == genesis)
        return true;
    uint256 h = hash;
    const auto id = c2pool::dgb::u256::from_le_bytes(reinterpret_cast<const unsigned char*>(h.begin()));
    if (chain.find_index(id))
        return true;
    if (fork)
        for (const auto& s : fork->headers)
            if (s.block_hash == id)
                return true;
    return false;
}

/// The absolute height of a block the chain retains (nullopt otherwise).
inline std::optional<uint32_t> pool_header_height(const c2pool::dgb::HeaderChain& chain, const uint256& hash)
{
    uint256 h = hash;
    const auto id = c2pool::dgb::u256::from_le_bytes(reinterpret_cast<const unsigned char*>(h.begin()));
    if (const auto i = chain.find_index(id))
        return static_cast<uint32_t>(chain.base_height() + *i);
    return std::nullopt;
}

} // namespace dgb::coin
