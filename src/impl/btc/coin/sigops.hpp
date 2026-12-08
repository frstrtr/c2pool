// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ---------------------------------------------------------------------------
// btc::coin::sigops -- a BTC transaction's sigop cost for the block template,
// Bitcoin Core consensus/tx_verify.cpp GetTransactionSigOpCost over the shared
// script counters (core/coin/sigop_cost.hpp): legacy sigops (every scriptSig
// and scriptPubKey) x WITNESS_SCALE_FACTOR, then P2SH redeem-script sigops x 4
// and witness sigops x 1. The block's limit is Core's MAX_BLOCK_SIGOPS_COST
// (80,000), with Core BlockAssembler's 400 reserved for the coinbase.
// ---------------------------------------------------------------------------

#include "transaction.hpp"

#include <core/coin/sigop_cost.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

namespace btc::coin::sigops {

/// Bitcoin Core consensus.h: MAX_BLOCK_SIGOPS_COST 80,000,
/// WITNESS_SCALE_FACTOR 4; P2SH and segwit active.
inline constexpr core::coin::sigops::SigopRules BTC_SIGOP_RULES{true, true, 4, 80'000};
/// Core BlockAssembler::resetBlock: the coinbase's share of the block's cost.
inline constexpr int64_t COINBASE_SIGOP_RESERVE = 400;

/// The sigop cost of `tx` (not a coinbase). `prevout_script(hash, index)` is
/// the scriptPubKey an input spends: a UTXO coin's or a mempool parent's
/// output (nullopt: unknown, and so is the cost).
inline std::optional<int64_t> tx_sigop_cost(
    const MutableTransaction& tx,
    const std::function<std::optional<std::vector<unsigned char>>(const uint256&, uint32_t)>& prevout_script,
    const core::coin::sigops::SigopRules& rules = BTC_SIGOP_RULES)
{
    namespace sg = core::coin::sigops;
    auto bytes = [](const std::vector<unsigned char>& v) { return sg::Bytes(v.data(), v.size()); };
    int64_t legacy = 0;
    for (const auto& in : tx.vin)
        legacy += sg::script_sigops(bytes(in.scriptSig.m_data), false);
    for (const auto& out : tx.vout)
        legacy += sg::script_sigops(bytes(out.scriptPubKey.m_data), false);
    int64_t cost = legacy * rules.scale;
    for (const auto& in : tx.vin) {
        const auto spk = prevout_script(in.prevout.hash, in.prevout.index);
        if (!spk)
            return std::nullopt;
        if (rules.p2sh && sg::is_p2sh(bytes(*spk)))
            cost += static_cast<int64_t>(sg::p2sh_sigops(bytes(*spk), bytes(in.scriptSig.m_data))) * rules.scale;
        if (rules.witness)
            cost += sg::witness_sigops(bytes(in.scriptSig.m_data), bytes(*spk), in.scriptWitness.stack);
    }
    return cost;
}

}  // namespace btc::coin::sigops
