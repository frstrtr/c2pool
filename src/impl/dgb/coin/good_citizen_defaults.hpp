// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// GOOD-CITIZEN mempool-serving posture resolver for DGB — a PURE function so
/// the truth table is KAT-testable (test in dgb_mempool_ingest_test).
///
/// == WHY THIS EXISTS ========================================================
/// A daemonless DGB node (--coin-p2p-discover, no digibyted) builds every
/// served template from the embedded builder alone: unlike DASH, the DGB RPC
/// arm supplies only previousblockhash+bits, so there is no gbt cross-check /
/// fallback that could inject a daemon's full transactions[]. The embedded
/// builder is the SOLE transactions[] source in EVERY posture. The baseline a
/// good network citizen serves is what digibyted's own CreateNewBlock does:
/// include the valid, fee-paying mempool set, filling the block.
///
/// == THE TWO LEVERS =========================================================
///   embedded_utxo      — S1, --embedded-serve-mempool-txs (settings key
///                        embedded.serve_mempool_txs): open the UTXO view and
///                        fee-prove each relayed tx against it, so
///                        make_mempool_tx_source can select fee_known txs into
///                        a FEE-BEARING GBT template. Without it no tx ever
///                        fee-proves (fee_known=false) and the template stays
///                        coinbase-only.
///   serve_mempool_body — S2, --embedded-serve-mempool-body (settings key
///                        embedded.serve_mempool_body): the stratum jobs carry
///                        the fee-proven mempool body (main_dgb:
///                        DGBWorkSource::set_serve_mempool_txs): its txs under
///                        the job's merkle branches, their fees in the
///                        connection coinbase, and a block whose coinbase
///                        carries no witness commitment keeps only the txs
///                        before the first witness one. Each flag arms its own
///                        lever only: a node that already passes
///                        --embedded-serve-mempool-txs keeps S2 off.
///
/// == DEFAULT ================================================================
/// embedded_utxo defaults ON (good-citizen): a DGB node opens the UTXO view and
/// fee-proves the relayed mempool by default, so its advisory GBT template is
/// fee-bearing rather than coinbase-only — matching digibyted's CreateNewBlock.
/// An explicit --embedded-serve-mempool-txs=false opts out. serve_mempool_body
/// defaults OFF: only an explicit --embedded-serve-mempool-body (or the
/// settings key set to true) arms it.
///
/// == REWARD SAFETY ==========================================================
/// embedded_utxo alone only makes fees COMPUTABLE for the advisory GBT
/// template: the connection coinbase stays subsidy-only and the won block
/// coinbase-only. serve_mempool_body changes the mined block, so it needs the
/// fee-proof lane behind it (the resolver clamps it off without), and the
/// body admits only txs whose fee is proven against the view at the tip and
/// that the announce quorum accepts (not wired yet: it refuses every tx).

namespace dgb {
namespace coin {

/// One serving lever as requested on the command line. `on` is the positive
/// flag; `explicit_off` records the --<flag>=false spelling. Both false =
/// "operator said nothing" = eligible for the good-citizen default.
struct TxServeLever {
    bool on{false};
    bool explicit_off{false};
};

/// The levers the resolver governs (see header comment).
struct TxServeLevers {
    TxServeLever embedded_utxo;       // S1: fee-proof lane (--embedded-serve-mempool-txs)
    TxServeLever serve_mempool_body;  // S2: the mempool body in stratum jobs (--embedded-serve-mempool-body)
};

/// The resolved posture.
struct TxServePosture {
    bool arm_embedded_utxo{false};       // open UTXO view + fee-prove relayed txs
    bool arm_serve_mempool_body{false};  // stratum jobs carry the mempool body
};

/// Pure resolver.
///
/// The two levers carry SEPARATE good-citizen defaults:
///   `embedded_utxo_default_on`      — the default for the S1 fee-proof lane.
///                                     main_dgb passes it TRUE: a daemonless
///                                     DGB node serves the fee-paying mempool
///                                     by default, matching digibyted's
///                                     CreateNewBlock (good citizen). An
///                                     explicit --embedded-serve-mempool-txs=false
///                                     opts out.
///   `serve_mempool_body_default_on` — the default for the S2 lever. main_dgb
///                                     passes it FALSE: only an explicit
///                                     --embedded-serve-mempool-body arms it.
///
/// An explicit ON always wins; an explicit OFF always wins. serve_mempool_body
/// can never be armed without embedded_utxo (a fee-bearing job needs
/// fee-proved txs behind it), so the resolver clamps it.
inline TxServePosture resolve_tx_serve_posture(const TxServeLevers& levers,
                                               bool embedded_utxo_default_on,
                                               bool serve_mempool_body_default_on = false)
{
    auto resolve = [](const TxServeLever& l, bool default_on) -> bool {
        if (l.explicit_off) return false;   // explicit opt-out wins
        if (l.on)           return true;    // explicit opt-in wins
        return default_on;                  // silence -> the posture default
    };

    TxServePosture out;
    out.arm_embedded_utxo      = resolve(levers.embedded_utxo, embedded_utxo_default_on);
    out.arm_serve_mempool_body = resolve(levers.serve_mempool_body, serve_mempool_body_default_on);
    // Clamp: no fee-bearing job without the fee-proof lane behind it.
    if (!out.arm_embedded_utxo)
        out.arm_serve_mempool_body = false;
    return out;
}

} // namespace coin
} // namespace dgb
