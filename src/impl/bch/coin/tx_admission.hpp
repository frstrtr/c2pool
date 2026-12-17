// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// Admission checks for a transaction a coin peer relayed, before it enters
// the mempool. Each check, in this order, refuses with BCHN's reason string
// (bitcoin-cash-node 30f467a):
//   consensus (consensus/tx_check.cpp CheckRegularTransaction,
//   consensus/tx_verify.cpp ContextualCheckTransaction):
//     no input                         "bad-txns-vin-empty"
//     no output                        "bad-txns-vout-empty"
//     more than kMaxTxSize bytes       "bad-txns-oversize"
//     an output below 0                "bad-txns-vout-negative"
//     an output above MAX_MONEY        "bad-txns-vout-toolarge"
//     outputs summing above MAX_MONEY  "bad-txns-txouttotal-toolarge"
//     a coinbase                       "bad-tx-coinbase"
//     a null input                     "bad-txns-prevout-null"
//     one outpoint spent twice         "bad-txns-inputs-duplicate"
//     fewer than kMinTxSize bytes      "bad-txns-undersize"
//     version outside 1..2             "bad-txns-version"
//   policy (policy/policy.cpp IsStandardTx, upgrade 12 active):
//     more than kMaxStandardTxSize     "tx-size"
//     a scriptSig above kMaxScriptSigSize bytes "scriptsig-size"
//     a scriptSig that is not push-only "scriptsig-not-pushonly"
// The output-type, token and dust rules of IsStandardTx need BCHN's script
// solver; they come with the vendored interpreter.
#include "transaction.hpp"

#include <cstddef>
#include <cstdint>
#include <set>
#include <utility>
#include <vector>

namespace bch::coin {

/// consensus.h MIN_TX_SIZE_UPGRADE9, MAX_TX_SIZE (ONE_MEGABYTE).
inline constexpr uint32_t kMinTxSize = 65;
inline constexpr uint32_t kMaxTxSize = 1'000'000;
/// policy.h MAX_STANDARD_TX_SIZE.
inline constexpr uint32_t kMaxStandardTxSize = 100'000;
/// policy.cpp IsStandardTx: after upgrade 12 a scriptSig may be as long as
/// MAX_SCRIPT_SIZE (script/vm_limits.h).
inline constexpr size_t kMaxScriptSigSize = 10'000;
/// transaction.h MIN_CONSENSUS_VERSION / MAX_CONSENSUS_VERSION (Upgrade9).
inline constexpr int32_t kMinTxVersion = 1;
inline constexpr int32_t kMaxTxVersion = 2;
/// validation.h DEFAULT_MIN_RELAY_TX_FEE_PER_KB: 1000 sat per 1000 bytes.
inline constexpr uint64_t kMinRelayFeePerKb = 1000;
/// consensus/amount.h MAX_MONEY.
inline constexpr int64_t kMaxMoney = 2'100'000'000'000'000LL;

/// BCHN CFeeRate::GetFee at kMinRelayFeePerKb: the least fee a `bytes`-byte
/// transaction pays (at least 1 sat for a non-empty one).
inline uint64_t min_relay_fee(uint32_t bytes)
{
    const uint64_t fee = kMinRelayFeePerKb * bytes / 1000;
    return (fee == 0 && bytes != 0) ? 1 : fee;
}

/// BCHN CScript::IsPushOnly: every op is a push (an opcode up to OP_16) and
/// every push is complete.
inline bool script_push_only(const std::vector<unsigned char>& s)
{
    size_t pc = 0;
    while (pc < s.size()) {
        const unsigned op = s[pc++];
        if (op <= 0x4e) {                       // OP_PUSHDATA4 and below
            uint64_t n = op;
            if (op == 0x4c) {                   // OP_PUSHDATA1
                if (s.size() - pc < 1) return false;
                n = s[pc];
                pc += 1;
            } else if (op == 0x4d) {            // OP_PUSHDATA2
                if (s.size() - pc < 2) return false;
                n = uint64_t(s[pc]) | uint64_t(s[pc + 1]) << 8;
                pc += 2;
            } else if (op == 0x4e) {            // OP_PUSHDATA4
                if (s.size() - pc < 4) return false;
                n = uint64_t(s[pc]) | uint64_t(s[pc + 1]) << 8 | uint64_t(s[pc + 2]) << 16
                    | uint64_t(s[pc + 3]) << 24;
                pc += 4;
            }
            if (s.size() - pc < n) return false;
            pc += n;
        } else if (op > 0x60) {                 // above OP_16
            return false;
        }
    }
    return true;
}

inline bool prevout_null(const TxPrevOut& p)
{
    return p.hash.IsNull() && p.index == 0xffffffffu;
}

/// The first rule `tx` (serialized in `bytes` bytes) breaks, as BCHN's reason
/// string; nullptr when it breaks none.
inline const char* relay_refusal(const MutableTransaction& tx, uint32_t bytes)
{
    if (tx.vin.empty())
        return "bad-txns-vin-empty";
    if (tx.vout.empty())
        return "bad-txns-vout-empty";
    if (bytes > kMaxTxSize)
        return "bad-txns-oversize";
    int64_t total = 0;
    for (const auto& out : tx.vout) {
        if (out.value < 0)
            return "bad-txns-vout-negative";
        if (out.value > kMaxMoney)
            return "bad-txns-vout-toolarge";
        total += out.value;   // each term <= kMaxMoney, the sum <= 2 * kMaxMoney before the check
        if (total > kMaxMoney)
            return "bad-txns-txouttotal-toolarge";
    }
    if (tx.vin.size() == 1 && prevout_null(tx.vin[0].prevout))
        return "bad-tx-coinbase";
    std::set<std::pair<uint256, uint32_t>> spent;
    for (const auto& in : tx.vin) {
        if (prevout_null(in.prevout))
            return "bad-txns-prevout-null";
        if (!spent.emplace(in.prevout.hash, in.prevout.index).second)
            return "bad-txns-inputs-duplicate";
    }
    if (bytes < kMinTxSize)
        return "bad-txns-undersize";
    if (tx.version < kMinTxVersion || tx.version > kMaxTxVersion)
        return "bad-txns-version";
    if (bytes > kMaxStandardTxSize)
        return "tx-size";
    for (const auto& in : tx.vin) {
        if (in.scriptSig.m_data.size() > kMaxScriptSigSize)
            return "scriptsig-size";
        if (!script_push_only(in.scriptSig.m_data))
            return "scriptsig-not-pushonly";
    }
    return nullptr;
}

}  // namespace bch::coin
