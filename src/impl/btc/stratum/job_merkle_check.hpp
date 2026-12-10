// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// The BTC stratum merkle checks, both over a job's own leaf set.
//
// A job's coinbase, merkle branches and transactions (tx_data) are frozen
// from ONE template, and a won block is the job's header, its coinbase and
// its tx_data. Its merkle root is the root over the job's leaves, not over the
// current template's: the template cache follows the mempool epoch and a job
// is not re-sent when the mempool changes, so a miner works a job whose
// template is older than the current one, and that is not a fault. A check
// against the current template warns on every submit made after a mempool
// change (many times a second while the mempool fills after a restart) and
// misses a fault in the job itself.
//
//  * job_branches_fold_to_leaves: at job build, the job's branches folded up
//    from a coinbase leaf give the root of [coinbase, tx1..txN] over the
//    job's own txids. A job that fails it is not served.
//  * check_won_block_body: on a won block, after its dispatch, the root over
//    the txids of the block's own transactions is its header's root. Logged
//    only: the block is already out, and the network decides.

#include <cstddef>
#include <cstring>
#include <exception>
#include <span>
#include <string>
#include <vector>

#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <impl/btc/coin/block.hpp>
#include <impl/btc/coin/template_builder.hpp>   // compute_merkle_root, merkle_hash_pair
#include <impl/btc/coin/mempool.hpp>            // compute_txid

namespace btc::stratum
{

/// True iff `branches`, folded up from a coinbase leaf, give the merkle root
/// over [coinbase, leaves...]. The coinbase's own hash is the miner's; any
/// value stands for it, since the branches are the siblings of leaf 0.
inline bool job_branches_fold_to_leaves(const std::vector<uint256>& branches,
                                        const std::vector<uint256>& leaves)
{
    uint256 coinbase;
    std::memset(coinbase.data(), 0xcb, 32);
    uint256 folded = coinbase;
    for (const auto& b : branches)
        folded = btc::coin::merkle_hash_pair(folded, b);
    std::vector<uint256> all;
    all.reserve(leaves.size() + 1);
    all.push_back(coinbase);
    all.insert(all.end(), leaves.begin(), leaves.end());
    return folded == btc::coin::compute_merkle_root(std::move(all));
}

/// The job check at build: `n_tx` transactions (the job's tx_data), one per
/// txid in `leaves`, and `branches` that fold to the root over them.
inline bool job_leaves_ok(const std::vector<uint256>& branches,
                          const std::vector<uint256>& leaves,
                          size_t n_tx)
{
    return n_tx == leaves.size() && job_branches_fold_to_leaves(branches, leaves);
}

struct WonBlockBodyCheck
{
    bool        ok = false;
    std::string reason;          // why not, when !ok
    uint256     header_root;
    uint256     body_root;
    size_t      tx_count = 0;
};

/// Decode a serialized won block (80-byte header, then its transactions with
/// witness) and compare the merkle root over its transactions' txids with
/// the header's.
inline WonBlockBodyCheck check_won_block_body(std::span<const unsigned char> block)
{
    WonBlockBodyCheck r;
    if (block.size() < 81) {
        r.reason = "block shorter than its header and transaction count";
        return r;
    }
    std::memcpy(r.header_root.data(), block.data() + 36, 32);
    btc::coin::BlockType b;
    try {
        PackStream ps(std::vector<unsigned char>(block.begin(), block.end()));
        b.Unserialize(ps);
        if (!ps.empty()) {
            r.reason = "trailing bytes after the last transaction";
            return r;
        }
    } catch (const std::exception& e) {
        r.reason = std::string("the block does not decode: ") + e.what();
        return r;
    }
    r.tx_count = b.m_txs.size();
    std::vector<uint256> txids;
    txids.reserve(b.m_txs.size());
    for (const auto& tx : b.m_txs)
        txids.push_back(btc::coin::compute_txid(tx));
    r.body_root = btc::coin::compute_merkle_root(std::move(txids));
    if (r.body_root != r.header_root) {
        r.reason = "the root over the block's txids is not the header's";
        return r;
    }
    r.ok = true;
    return r;
}

} // namespace btc::stratum
