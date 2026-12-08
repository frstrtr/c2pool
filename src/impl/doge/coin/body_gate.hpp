// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// The gate a received DOGE block body passes before anything uses it (the
/// UTXO lanes, the pool's cleanup): its transactions are the ones its header
/// commits to (ltc::coin::block_merkle_ok: the coinbase first and only, the
/// Merkle root over the txids, not mutated), and none carries witness data
/// (Dogecoin has no segwit: ContextualCheckBlock, unexpected-witness).

#include <impl/ltc/coin/block.hpp>
#include <impl/ltc/coin/compact_blocks.hpp>

#include <core/uint256.hpp>

#include <cstdint>

namespace doge::coin {

inline bool body_matches_header(const ltc::coin::BlockType& block)
{
    if (!ltc::coin::block_merkle_ok(block))
        return false;
    for (const auto& tx : block.m_txs)
        if (tx.HasWitness())
            return false;
    return true;
}

/// The hash the header chain's active chain holds at `height` (null: none,
/// or no chain).
template <typename Chain>
uint256 active_hash_at(const Chain* chain, uint32_t height)
{
    if (!chain || height == 0)
        return uint256();
    const auto e = chain->get_header_by_height(height);
    return e ? e->block_hash : uint256();
}

/// What a received DOGE body (`block_hash` at `height`) does to the pool
/// outside the ordered pipeline:
///   - clean (remove_for_block): the active chain holds it at `height`
///     (`active_at_height`), and it connected or is at most one below
///     `chain_height`;
///   - set_tip (set_tip_height(height)): also `height` is `chain_height`.
/// A body under a header the chain refused, holds off its active chain (a
/// stale sibling) or does not know does neither.
struct PoolPass {
    bool clean{false};
    bool set_tip{false};
};

inline PoolPass pool_pass_for_body(const uint256& block_hash, uint32_t height, const uint256& active_at_height,
                                   uint32_t chain_height, bool connected)
{
    PoolPass p;
    if (height == 0 || block_hash.IsNull() || block_hash != active_at_height)
        return p;
    if (!connected && height + 1 < chain_height)
        return p;
    p.clean = true;
    p.set_tip = height == chain_height;
    return p;
}

} // namespace doge::coin
