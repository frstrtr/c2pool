// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// What the LTC pool knows of a transaction with an MWEB part (#2137, P3a).
/// Litecoin Core's code computes every number here from the transaction's
/// bytes and the coins it spends (mweb_native/mweb_tx.hpp, the MWEB state);
/// the pool stores them and computes none of them itself.

#include <core/uint256.hpp>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace ltc {
namespace coin {

/// An output the MWEB part creates, and where it is in the tx's bytes.
struct MwebOutputPlace {
    uint256  id;
    uint32_t offset{0};
    uint32_t length{0};
};

struct MwebFacts {
    std::vector<uint256>         kernel_ids;
    std::vector<uint256>         spent_ids;    // MWEB outputs it spends
    std::vector<MwebOutputPlace> outputs;      // MWEB outputs it creates
    uint64_t mweb_weight{0};
    int64_t  mweb_fee{0};        // the kernels' fees
    int64_t  fee{0};             // the whole tx's: what Core's CheckTxInputs gives
    int64_t  vsize{0};           // Core GetVirtualTransactionSize, sigops included
    int64_t  fee_per_kb{0};      // Core CFeeRate(fee, vsize, mweb_weight)
    int64_t  sigop_cost{0};
    uint32_t pegout_sigops{0};
    int32_t  lock_height{0};     // the highest of the kernels
    bool     has_pegout{false};
};

/// MempoolEntry::mweb: the facts, the tx's key (compute_tx_key) and the bytes
/// the pool counts for the MWEB part: its own, 32 for each stored id and 48
/// for each created output's place.
struct MwebPart {
    MwebFacts facts;
    uint256   key;
    size_t    held_bytes{0};

    static size_t bytes_held(const MwebFacts& f, size_t part_size) {
        return part_size + 32 * (f.kernel_ids.size() + f.spent_ids.size()) + 48 * f.outputs.size();
    }
};

/// The ids of one block's MWEB part: the state's answer to a connected block.
struct MwebBlockIds {
    uint256              block_hash;
    std::vector<uint256> kernel_ids;
    std::vector<uint256> spent_ids;    // MWEB outputs the block spends
    std::vector<uint256> created_ids;  // MWEB outputs it creates
};

} // namespace coin
} // namespace ltc
