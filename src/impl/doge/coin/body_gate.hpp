// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// The gate a received DOGE block body passes before anything uses it (the
/// UTXO lanes, the pool's cleanup): its transactions are the ones its header
/// commits to (ltc::coin::block_merkle_ok: the coinbase first and only, the
/// Merkle root over the txids, not mutated), and none carries witness data
/// (Dogecoin has no segwit: ContextualCheckBlock, unexpected-witness).

#include <impl/ltc/coin/block.hpp>
#include <impl/ltc/coin/compact_blocks.hpp>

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

} // namespace doge::coin
