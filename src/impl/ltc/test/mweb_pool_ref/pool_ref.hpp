// SPDX-License-Identifier: AGPL-3.0-or-later
// Litecoin Core's transaction pool (CTxMemPool, txmempool.cpp of v0.21.5.8,
// unmodified) as the reference for the LTC pool's tests (#2137, P3a), with
// the MWEB transactions and blocks they need, made by libmw's own test
// framework. Litecoin's code uses names c2pool uses too (uint256...), so it
// sits in one object that keeps only the functions below global
// (CMakeLists.txt, ltc_mweb_pool_ref): only standard-library types cross
// this boundary.
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#if defined(__GNUC__)
#define LTC_MWEB_POOL_REF_API __attribute__((visibility("default")))
#else
#define LTC_MWEB_POOL_REF_API
#endif

namespace ltc {
namespace mweb {
namespace pool_ref {

using Id = std::array<uint8_t, 32>;   // internal byte order, as uint256

/// A created MWEB output and where it is in the tx's bytes.
struct Place {
    Id id{};
    uint32_t offset = 0;
    uint32_t length = 0;
};

/// A tx the reference made, or read from bytes. What Core computes from it.
struct Tx {
    std::string error;                // empty: the tx is there
    uint32_t handle = 0;              // its number in this reference
    std::vector<uint8_t> bytes;       // Litecoin's network serialization
    Id txid{};
    bool mweb_only = false;
    bool has_pegout = false;
    int64_t fee = 0;                  // when the reference knows the coins: the kernels' fees and in - out
    int64_t vsize = 0;                // GetVirtualTransactionSize, no sigops
    int64_t fee_per_kb = 0;           // CFeeRate(fee, vsize, mweb_weight)
    uint64_t mweb_weight = 0;
    int64_t mweb_fee = 0;
    int32_t lock_height = 0;
    uint32_t pegout_sigops = 0;
    std::vector<Id> kernel_ids;       // in the order of the bytes
    std::vector<Id> spent_ids;
    std::vector<Place> outputs;
};

/// A block: the ordinary side of each of its txs, and one MWEB part that
/// holds all their MWEB parts. The ids of that part.
struct Block {
    std::string error;
    uint32_t handle = 0;
    std::vector<Id> kernel_ids;
    std::vector<Id> spent_ids;
    std::vector<Id> created_ids;
};

struct Reference;

LTC_MWEB_POOL_REF_API Reference* open_reference();
LTC_MWEB_POOL_REF_API void close_reference(Reference* r);

// Txs. The reference keeps the keys of every MWEB output it made, and
// spends them by id.

/// A peg-in of `amount` from one ordinary coin: vout 0 is the peg-in, vout 1
/// pays `coin_value - amount - fee` to `change_script`. Its MWEB part
/// creates one output of `amount`.
LTC_MWEB_POOL_REF_API Tx pegin(Reference* r, const Id& coin_txid, uint32_t coin_index, int64_t coin_value,
                               int64_t amount, int64_t fee, const std::vector<uint8_t>& change_script);
/// MWEB-only: spends `inputs`, creates `outputs` outputs, one kernel that
/// pays `fee`, with `lock_height` when it is above 0.
LTC_MWEB_POOL_REF_API Tx spend(Reference* r, const std::vector<Id>& inputs, uint32_t outputs, int64_t fee,
                               int32_t lock_height);
/// MWEB-only: spends `input`, pegs out half of it less `fee`, keeps the
/// rest in one output.
LTC_MWEB_POOL_REF_API Tx pegout(Reference* r, const Id& input, int64_t fee);
/// MWEB-only: the MWEB-only txs `a` and `b` as one (libmw's Aggregation).
LTC_MWEB_POOL_REF_API Tx aggregate(Reference* r, uint32_t a, uint32_t b);
/// A tx from its bytes (an ordinary one the test made). Its fee is unknown here.
LTC_MWEB_POOL_REF_API Tx read_tx(Reference* r, const std::vector<uint8_t>& bytes);

// Core's pool.

/// CTxMemPool::addUnchecked of tx `tx` with `fee`. False: no such tx.
LTC_MWEB_POOL_REF_API bool add(Reference* r, uint32_t tx, int64_t fee);
/// The txids in CTxMemPool, sorted.
LTC_MWEB_POOL_REF_API std::vector<Id> pool_txids(Reference* r);

// Blocks.

/// A block of the txs `txs`, in this order; an MWEB-only tx has its MWEB
/// part in it only.
LTC_MWEB_POOL_REF_API Block block_of(Reference* r, const std::vector<uint32_t>& txs, int32_t height);
/// CTxMemPool::removeForBlock for block `block`. False: no such block.
LTC_MWEB_POOL_REF_API bool remove_for_block(Reference* r, uint32_t block, uint32_t height);

} // namespace pool_ref
} // namespace mweb
} // namespace ltc
