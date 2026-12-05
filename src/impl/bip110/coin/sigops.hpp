// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// bip110::coin::sigops — the sigop cost of a template candidate for the
// daemonless block assembler (GAP3). BIP-110 is a Bitcoin fork, so the cost is
// Bitcoin Core's GetTransactionSigOpCost (consensus/tx_verify.cpp): legacy
// sigops (every scriptSig and scriptPubKey, inaccurate) x WITNESS_SCALE_FACTOR,
// the P2SH sigops (CScript::GetSigOpCount(scriptSig): the redeem script is the
// last item a push-only scriptSig pushes, OP_0..OP_16 included; any other
// opcode counts 0) x WITNESS_SCALE_FACTOR, and the witness sigops
// (CountWitnessSigOps) unscaled. The script counting is the shared
// core::coin::sigops (core/coin/sigop_cost.hpp), as BTC and LTC count it.
//
// Under GAP2's inclusion rule every candidate input's prevout script is
// resolvable — from the confirmed UTXO Coin (Coin stores scriptPubKey) or from
// an in-template parent's vout — so an unresolved prevout is genuinely
// exceptional and returns std::nullopt (⇒ the assembler EXCLUDES the tx, fail
// closed). The cap is the weight-scaled conservative bound RDTS_MAX_BLOCK_
// SIGOPS_COST (params.hpp): stricter than Bitcoin's unscaled 80000, so on doubt
// we exclude a valid tx (an inclusion-% cost) but NEVER admit an invalid one.
// ---------------------------------------------------------------------------

#include "transaction.hpp"

#include <core/coin/sigop_cost.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

namespace bip110 {
namespace coin {
namespace sigops {

inline constexpr uint32_t WITNESS_SCALE_FACTOR = 4;

// GetTransactionSigOpCost for a non-coinbase transaction. prevout_script
// resolves an outpoint's scriptPubKey (confirmed coin OR in-template parent
// vout); nullopt if any input's prevout script cannot be resolved (⇒ exclude).
inline std::optional<uint32_t> tx_sigop_cost(
    const MutableTransaction& tx,
    const std::function<std::optional<std::vector<unsigned char>>(const uint256&, uint32_t)>& prevout_script)
{
    namespace cs = core::coin::sigops;
    // Legacy sigops: own scriptSigs + own scriptPubKeys, scaled ×4.
    uint64_t legacy = 0;
    for (const auto& in : tx.vin)  legacy += cs::script_sigops(in.scriptSig.m_data, /*accurate=*/false);
    for (const auto& out : tx.vout) legacy += cs::script_sigops(out.scriptPubKey.m_data, /*accurate=*/false);
    uint64_t cost = legacy * WITNESS_SCALE_FACTOR;

    // P2SH (scaled ×4) + witness (unscaled) sigops need each prevout script.
    for (const auto& in : tx.vin) {
        auto spk = prevout_script(in.prevout.hash, in.prevout.index);
        if (!spk) return std::nullopt;   // unresolvable ⇒ fail closed
        if (cs::is_p2sh(*spk))
            cost += uint64_t(cs::p2sh_sigops(*spk, in.scriptSig.m_data)) * WITNESS_SCALE_FACTOR;
        cost += cs::witness_sigops(in.scriptSig.m_data, *spk, in.scriptWitness.stack);
    }
    if (cost > 0xffffffffULL) return 0xffffffffu;
    return static_cast<uint32_t>(cost);
}

} // namespace sigops
} // namespace coin
} // namespace bip110
