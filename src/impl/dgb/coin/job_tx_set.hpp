// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The transactions of a DGB job, exactly as the python DGB network handles
// them (p2pool-dgb-scrypt bitcoin/helper.py, data.py generate_transaction):
//   - each transaction's hash is hash256(data), its bytes as served (GBT
//     `data`, with witness): the wtxid of a witness transaction;
//   - inclusion (python_inclusion): template order, stopping at the first one
//     past BLOCK_MAX_SIZE / BLOCK_MAX_WEIGHT with python's estimates (80-byte
//     header, gentx 50000 bytes / 200000 weight, 500 / 2000 slack; a
//     transaction's size and "real size" are both its stripped size);
//   - the share subsidy: coinbasevalue less the fees of the transactions left
//     out when all of those are known, else SUBSIDY(height) + the known fees
//     of the included ones;
//   - V35 segwit_data: txid_merkle_link over [None] + txids, wtxid_merkle_root
//     = merkle_hash([0] + wtxids) (a transaction with no witness: wtxid =
//     txid);
//   - the share's merkle_link: over [None] + the hash256(data) hashes.
// ---------------------------------------------------------------------------

#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <impl/dgb/share_types.hpp>   // dgb::SegwitData, MerkleLink

#include "merkle_link.hpp"
#include "mempool.hpp"                // compute_txid
#include "transaction.hpp"

namespace dgb {
namespace coin {

struct JobTx {
    std::vector<unsigned char> data;   // the bytes as served (with witness)
    uint256 txid;                      // hash256 of the stripped serialization
    uint256 data_hash;                 // hash256(data): python's transaction hash
    uint256 wtxid;                     // data_hash with a non-empty witness, else txid
    uint64_t stripped_size = 0;
    std::optional<uint64_t> fee;       // none: unknown
};

/// One transaction from its served bytes. Throws on bytes that are not
/// exactly one transaction.
inline JobTx make_job_tx(std::vector<unsigned char> data, std::optional<uint64_t> fee)
{
    JobTx t;
    PackStream ps(data);
    MutableTransaction tx;
    UnserializeTransaction(tx, ps, TX_WITH_WITNESS);
    if (!ps.empty())
        throw std::out_of_range("make_job_tx: trailing bytes after the transaction");
    t.txid = compute_txid(tx);
    t.data_hash = Hash(std::span<const unsigned char>(data.data(), data.size()));
    t.wtxid = tx.HasWitness() ? t.data_hash : t.txid;
    auto stripped = pack(TX_NO_WITNESS(tx));
    t.stripped_size = stripped.get_span().size();
    t.data = std::move(data);
    t.fee = fee;
    return t;
}

inline constexpr uint64_t kBlockMaxSize = 32'000'000;     // DGB net BLOCK_MAX_SIZE
inline constexpr uint64_t kBlockMaxWeight = 128'000'000;  // DGB net BLOCK_MAX_WEIGHT
inline constexpr uint64_t kGentxSizeEstimate = 50'000;    // Share.gentx_size
inline constexpr uint64_t kGentxWeightEstimate = 200'000; // Share.gentx_weight

struct Inclusion {
    std::vector<JobTx> included;
    uint64_t subsidy = 0;
};

/// python's inclusion and share subsidy over `desired` (template order).
inline Inclusion python_inclusion(const std::vector<JobTx>& desired, uint64_t coinbasevalue, uint64_t base_subsidy,
                                  uint64_t block_max_size = kBlockMaxSize,
                                  uint64_t block_max_weight = kBlockMaxWeight)
{
    Inclusion out;
    uint64_t all_stripped = 0, all_weight = 0;
    std::size_t n = 0;
    for (; n < desired.size(); ++n) {
        const uint64_t s = desired[n].stripped_size;
        const uint64_t w = s + 3 * s;   // python: real size is the stripped size too
        if (all_stripped + s + 80 + kGentxSizeEstimate + 500 > block_max_size)
            break;
        if (all_weight + w + 4 * 80 + kGentxWeightEstimate + 2000 > block_max_weight)
            break;
        all_stripped += s;
        all_weight += w;
    }
    out.included.assign(desired.begin(), desired.begin() + static_cast<std::ptrdiff_t>(n));
    bool removed_unknown = false;
    uint64_t removed = 0, definite = 0;
    for (std::size_t i = n; i < desired.size(); ++i) {
        if (!desired[i].fee)
            removed_unknown = true;
        else
            removed += *desired[i].fee;
    }
    for (const auto& t : out.included)
        definite += t.fee.value_or(0);
    out.subsidy = removed_unknown ? base_subsidy + definite : coinbasevalue - removed;
    return out;
}

/// V35 segwit_data of a job's transactions.
inline SegwitData segwit_data_of(const std::vector<JobTx>& txs)
{
    std::vector<uint256> txids, wtxids;
    for (const auto& t : txs) {
        txids.push_back(t.txid);
        wtxids.push_back(t.wtxid);
    }
    MerkleLink link;
    link.m_branch = coinbase_merkle_branch(txids);
    link.m_index = 0;
    return SegwitData(link, witness_merkle_root(wtxids));
}

/// The stratum branch (over txids): the header's merkle root path.
inline std::vector<uint256> stratum_branch_of(const std::vector<JobTx>& txs)
{
    std::vector<uint256> txids;
    for (const auto& t : txs)
        txids.push_back(t.txid);
    return coinbase_merkle_branch(txids);
}

/// The share's merkle_link branch (over the hash256(data) hashes).
inline std::vector<uint256> share_merkle_branch_of(const std::vector<JobTx>& txs)
{
    std::vector<uint256> hs;
    for (const auto& t : txs)
        hs.push_back(t.data_hash);
    return coinbase_merkle_branch(hs);
}

} // namespace coin
} // namespace dgb
