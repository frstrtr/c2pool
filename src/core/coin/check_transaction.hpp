// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// core::coin::check_transaction: a transaction's structural validity,
/// Core's consensus CheckTransaction (Bitcoin Core / Litecoin Core
/// consensus/tx_check.cpp; Dogecoin Core 1.14 validation.cpp), plus the
/// mempool rule that a coinbase is never admitted (MemPoolAccept::PreChecks /
/// AcceptToMemoryPoolWorker). Core's rule order, so the first fault is the
/// one named, with Core's error names:
///    1  vin non-empty                             bad-txns-vin-empty
///    2  vout non-empty                            bad-txns-vout-empty
///    3  base size (no witness) <= max_base_size   bad-txns-oversize
///    4  each output value >= 0                    bad-txns-vout-negative
///    5  each output value <= MAX_MONEY            bad-txns-vout-toolarge
///    6  the running output sum <= MAX_MONEY       bad-txns-txouttotal-toolarge
///    7  no prevout twice within the inputs        bad-txns-inputs-duplicate
///    8  coinbase: scriptSig of 2..100 bytes       bad-cb-length
///    9  not a coinbase: no null prevout           bad-txns-prevout-null
///   10  mempool: not a coinbase                   coinbase
/// Per chain: MAX_MONEY is ChainLimits::max_money; max_base_size is the
/// chain's (MAX_BLOCK_WEIGHT / 4 = 1,000,000 bytes on Bitcoin and Litecoin,
/// MAX_BLOCK_BASE_SIZE = 1,000,000 on Dogecoin 1.14). A Litecoin MWEB-only
/// tx (no canonical inputs or outputs) skips rules 1 and 2.
///
/// Tx: vin[i].prevout.{hash, index}, vin[i].scriptSig.m_data, vout[i].value.
/// base_size(tx): its serialized size without witness (or MWEB) data.

#include <core/coin/utxo.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <set>
#include <string>
#include <utility>

namespace core::coin {

/// Core CTransaction::IsCoinBase: one input whose prevout is null (hash all
/// zero, index 0xffffffff).
template <typename Tx>
bool is_coinbase_tx(const Tx& tx)
{
    return tx.vin.size() == 1 && tx.vin[0].prevout.hash.IsNull() && tx.vin[0].prevout.index == 0xffffffffu;
}

/// Whether some prevout appears twice in `tx`'s inputs (rule 7).
template <typename Tx>
bool has_duplicate_inputs(const Tx& tx)
{
    std::set<std::pair<uint256, uint32_t>> seen;
    for (const auto& in : tx.vin)
        if (!seen.insert({in.prevout.hash, in.prevout.index}).second)
            return true;
    return false;
}

/// True when `tx` passes rules 1-10; else false with `reason` Core's name.
/// mempool = false stops after rule 9 (a block's coinbase passes).
template <typename Tx, typename BaseSize>
bool check_transaction(const Tx& tx, const ChainLimits& lim, uint64_t max_base_size, BaseSize&& base_size,
                       std::string& reason, bool mweb_only = false, bool mempool = true)
{
    if (!mweb_only) {
        if (tx.vin.empty())  { reason = "bad-txns-vin-empty";  return false; }
        if (tx.vout.empty()) { reason = "bad-txns-vout-empty"; return false; }
    }
    if (static_cast<uint64_t>(base_size(tx)) > max_base_size) {
        reason = "bad-txns-oversize";
        return false;
    }
    int64_t value_out = 0;
    for (const auto& out : tx.vout) {
        if (out.value < 0)             { reason = "bad-txns-vout-negative"; return false; }
        if (out.value > lim.max_money) { reason = "bad-txns-vout-toolarge"; return false; }
        // The sum stays within MAX_MONEY: checked before adding (value_out
        // is never above it, so the difference cannot overflow).
        if (out.value > lim.max_money - value_out) {
            reason = "bad-txns-txouttotal-toolarge";
            return false;
        }
        value_out += out.value;
    }
    if (has_duplicate_inputs(tx)) {
        reason = "bad-txns-inputs-duplicate";
        return false;
    }
    const bool coinbase = is_coinbase_tx(tx);
    if (coinbase) {
        const size_t n = tx.vin[0].scriptSig.m_data.size();
        if (n < 2 || n > 100) { reason = "bad-cb-length"; return false; }
    } else {
        for (const auto& in : tx.vin)
            if (in.prevout.hash.IsNull() && in.prevout.index == 0xffffffffu) {
                reason = "bad-txns-prevout-null";
                return false;
            }
    }
    if (mempool && coinbase) { reason = "coinbase"; return false; }
    return true;
}

} // namespace core::coin
