// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// btc::coin::check_transaction -- structural transaction validity, ported from
// Bitcoin Core consensus/tx_check.cpp CheckTransaction(), plus the
// mempool-context coinbase rejection from MemPoolAccept::PreChecks.
//
// The structural floor between the wire (new_tx) and the embedded mempool and
// template: a tx that fails it is rejected by its Core error name before it is
// priced or stored. Per-coin copy of bip110/coin/check_transaction.hpp; BTC
// differences: the oversize bound is Core's MAX_BLOCK_WEIGHT (4,000,000 WU),
// and the value bounds are BTC's (BTC_LIMITS: MAX_MONEY = 21,000,000 BTC).
// ---------------------------------------------------------------------------

#include "transaction.hpp"

#include <core/coin/utxo.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <set>
#include <string>
#include <utility>

namespace btc {
namespace coin {

/// Bitcoin's chain limits: Core MAX_MONEY (21,000,000 * COIN), COINBASE_MATURITY
/// 100, no pegout.
inline constexpr core::coin::ChainLimits BTC_LIMITS = {2'100'000'000'000'000LL, 100, 0};

/// Core consensus.h MAX_BLOCK_WEIGHT.
inline constexpr uint64_t BTC_MAX_BLOCK_WEIGHT = 4'000'000u;

/// Core CTransaction::IsCoinBase: exactly one input whose prevout is null
/// (hash all-zero, index 0xffffffff).
inline bool is_coinbase(const MutableTransaction& tx)
{
    return tx.vin.size() == 1
        && tx.vin[0].prevout.hash.IsNull()
        && tx.vin[0].prevout.index == 0xffffffffu;
}

/// Core CheckTransaction + the mempool coinbase rejection. True iff `tx` is
/// structurally valid and admissible to the mempool; on failure `reason` is
/// Core's error name. Reads only `tx` (safe outside the mempool mutex).
///
/// Rule order (Core's, so the first fault is the one named):
///   1  vin non-empty                         bad-txns-vin-empty
///   2  vout non-empty                        bad-txns-vout-empty
///   3  base size * 4 <= MAX_BLOCK_WEIGHT     bad-txns-oversize
///   4  each vout.value >= 0                  bad-txns-vout-negative
///   5  each vout.value <= MAX_MONEY          bad-txns-vout-toolarge
///   6  running output sum <= MAX_MONEY       bad-txns-txouttotal-toolarge
///   7  no duplicate prevout within the vin   bad-txns-inputs-duplicate
///   8  coinbase scriptSig length 2..100      bad-cb-length
///   9  non-coinbase: no null prevout         bad-txns-prevout-null
///  10  mempool context: not a coinbase       coinbase
inline bool check_transaction(const MutableTransaction& tx, const core::coin::ChainLimits& lim,
                              std::string& reason)
{
    if (tx.vin.empty())  { reason = "bad-txns-vin-empty";  return false; }
    if (tx.vout.empty()) { reason = "bad-txns-vout-empty"; return false; }

    {
        auto legacy = pack(TX_NO_WITNESS(tx));
        if (static_cast<uint64_t>(legacy.size()) * 4u > BTC_MAX_BLOCK_WEIGHT) {
            reason = "bad-txns-oversize";
            return false;
        }
    }

    int64_t value_out = 0;
    for (const auto& out : tx.vout) {
        if (out.value < 0)             { reason = "bad-txns-vout-negative"; return false; }
        if (out.value > lim.max_money) { reason = "bad-txns-vout-toolarge"; return false; }
        value_out += out.value;
        if (!core::coin::money_range(value_out, lim)) {
            reason = "bad-txns-txouttotal-toolarge";
            return false;
        }
    }

    {
        std::set<std::pair<uint256, uint32_t>> seen;
        for (const auto& in : tx.vin) {
            if (!seen.insert({in.prevout.hash, in.prevout.index}).second) {
                reason = "bad-txns-inputs-duplicate";
                return false;
            }
        }
    }

    if (is_coinbase(tx)) {
        const size_t cblen = tx.vin[0].scriptSig.m_data.size();
        if (cblen < 2 || cblen > 100) { reason = "bad-cb-length"; return false; }
    } else {
        for (const auto& in : tx.vin) {
            if (in.prevout.hash.IsNull() && in.prevout.index == 0xffffffffu) {
                reason = "bad-txns-prevout-null";
                return false;
            }
        }
    }

    // Mempool context (Core MemPoolAccept::PreChecks): a coinbase is never a
    // mempool tx. After the structural rules, so a malformed coinbase names its
    // structural fault first.
    if (is_coinbase(tx)) { reason = "coinbase"; return false; }
    return true;
}

} // namespace coin
} // namespace btc
