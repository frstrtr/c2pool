// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ===========================================================================
// dgb::coin::EmbeddedCoinNode -- embedded (no external digibyted) work source.
//
// Implements CoinNodeInterface::getwork() (coin/template_builder.hpp) by
// assembling a GBT-compatible work template ENTIRELY from in-process embedded
// chain state -- the HeaderChain (coin/header_chain.hpp) plus the coin's
// subsidy schedule -- with NO external RPC. This is the SECOND caller of
// dgb::coin::build_work_template(): the stratum work source
// (DGBWorkSource::get_current_work_template, stratum/work_source.cpp) is the
// first. Routing BOTH the miner-facing stratum path and the embedded
// CoinNodeInterface path through the one build_work_template SSOT is what makes
// the "the two paths cannot emit a divergent template" guarantee CONCRETE
// rather than theoretical (integrator directive, 2026-06-19).
//
// CONSENSUS DISCIPLINE (identical to build_work_template + the stratum caller):
//   * coinbasevalue is resolved through the #207 resolve_coinbase_value SSOT.
//     On the embedded path there is no external GBT figure, so it is derived
//     as subsidy_func(height) + total_fees via embedded_coinbase_value.hpp.
//     The external-daemon GBT fallback (NodeRPC::getwork) is a SEPARATE path
//     and is untouched -- this node is the no-external-daemon source only.
//   * version pins the Scrypt lane (build_work_template, DGB_BLOCK_VERSION_SCRYPT).
//   * transactions[] + the fee total come from an injected EmbeddedTxSource
//     (default empty -> empty transactions[], 0 fees, byte-identical to the
//     pre-tx-select call site). The production source (embedded_tx_select.cpp,
//     make_mempool_tx_source) selects fee-sorted mempool txs; their fee total
//     is folded into coinbasevalue via resolve_coinbase_value (#207), never
//     fabricated, and transactions[] is passed through build_work_template
//     verbatim.
//   * previousblockhash is emitted ONLY when HeaderChain::template_tip_hash()
//     carries a real tip id (a tip whose own PoW the chain verified), rendered
//     through the coin/hash_format.hpp SSOT so it is
//     byte-identical to the stratum caller's previousblockhash.
//   * bits is HELD BACK (MultiShield V4 next-target is a 5-algo global window
//     == V37; a Scrypt-only walk would emit a known-wrong difficulty). It
//     becomes a GBT pass-through once an external-daemon bits source is plumbed.
//
// Header-only + pure w.r.t. its inputs: make_inputs(curtime) is split out so
// the assembly is deterministically unit-testable without a wall clock or a
// running node; getwork() supplies std::time(nullptr) in production exactly as
// the stratum caller does.
// ===========================================================================

#include <ctime>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <functional>
#include <string>
#include <utility>

#include <core/pow.hpp>   // core::SubsidyFunc

#include "header_chain.hpp"            // c2pool::dgb::HeaderChain
#include "hash_format.hpp"            // u256_be_display_hex SSOT
#include "embedded_coinbase_value.hpp"  // resolve_coinbase_value SSOT (#207)
#include "template_builder.hpp"       // build_work_template SSOT + CoinNodeInterface
#include "live_node_status.hpp"    // make_live_node_status SSOT (D-DGB.LIVEADAPTER)
#include <functional>
#include "rpc_data.hpp"               // rpc::WorkData

namespace dgb::coin
{

// Caller-supplied embedded transaction selection. Decouples EmbeddedCoinNode
// from the heavy tx/UTXO codec (mempool.hpp -> transaction.hpp pulls the
// btclibs serialization templates -- the #143 SCC trap): the node consumes
// only the ALREADY-SHAPED GBT transactions[] array + the fee total, both plain
// JSON/integer, so this header stays codec-free and a guard-weight TU that
// reaches it never compiles the serialization templates. The production shaper
// lives out-of-line in embedded_tx_select.cpp (make_mempool_tx_source).
struct EmbeddedTxSelection
{
    // GBT transactions[] array, per-tx {data,txid,hash,fee} -- build_work_template
    // passes it through verbatim. Empty array = no txs selected.
    nlohmann::json transactions = nlohmann::json::array();
    // Sum of the known fees across the selected txs, folded into coinbasevalue
    // via the #207 resolve_coinbase_value SSOT (NOT added to the template here).
    uint64_t total_fees = 0;
};

// Injected transaction source. An empty std::function (the default) means NO
// transaction source is wired: the node emits an empty transactions[] and 0
// fees -- byte-identical to the pre-tx-select #237 call site. The production
// wiring injects make_mempool_tx_source(mempool, max_weight).
using EmbeddedTxSource = std::function<EmbeddedTxSelection()>;

class EmbeddedCoinNode : public CoinNodeInterface
{
public:
    EmbeddedCoinNode(c2pool::dgb::HeaderChain& chain,
                     core::SubsidyFunc        subsidy_func,
                     EmbeddedTxSource         tx_source = {})
        : m_chain(chain), m_subsidy_func(std::move(subsidy_func)),
          m_tx_source(std::move(tx_source))
    {
    }

    // Assemble the build_work_template inputs from the live embedded chain
    // state. Split from getwork() so the curtime is injectable for
    // deterministic tests (the stratum caller does the same with std::time).
    WorkTemplateInputs make_inputs(int64_t curtime) const
    {
        const uint32_t height = m_chain.next_block_height();

        // Pull the caller-supplied transaction selection (empty when no source
        // is wired -> byte-identical to the pre-tx-select template). The heavy
        // codec that shapes these lives out-of-line (embedded_tx_select.cpp);
        // this node only folds the fee total into coinbasevalue and passes the
        // transactions[] array through build_work_template.
        EmbeddedTxSelection sel;
        if (m_tx_source)
            sel = m_tx_source();

        WorkTemplateInputs in;
        in.next_height      = height;
        // Embedded path: no external GBT value -> derive subsidy(height)+fees
        // via the #207 SSOT. total_fees comes from the selected txs (0 when no
        // source is wired).
        in.coinbasevalue    = resolve_coinbase_value(m_subsidy_func, height,
                                                      /*total_fees=*/sel.total_fees,
                                                      /*gbt_coinbasevalue=*/std::nullopt);
        in.median_time_past = m_chain.median_time_past();
        in.curtime          = curtime;
        in.transactions     = std::move(sel.transactions);
        if (auto th = m_chain.template_tip_hash()) {   // a tip whose own PoW was verified
            in.previousblockhash = u256_be_display_hex(*th);
            // #179: real DigiByte-Core MultiShield V4 next-target from the synced
            // header chain (SAME SSOT as the stratum work source), replacing the
            // fabricated diff-1. nullopt (window too shallow) leaves bits unset --
            // build_work_template then omits it, a truthful absence, never 1d00ffff.
            if (auto nb = m_chain.next_scrypt_bits()) {
                char bits_buf[9];
                std::snprintf(bits_buf, sizeof(bits_buf), "%08x", *nb);
                in.bits = std::string(bits_buf);
            }
        }
        return in;
    }

    // CoinNodeInterface: produce a WorkData carrying the embedded template.
    // m_hashes stays empty (transactions[] is empty), m_latency 0 (no RPC).
    rpc::WorkData getwork() override
    {
        rpc::WorkData wd;
        wd.m_data = build_work_template(make_inputs(std::time(nullptr)));
        return wd;
    }

    // Minimal chain-info shaped like getblockchaininfo's relevant fields. The
    // embedded chain reports its absolute tip height (0 on an empty chain).
    nlohmann::json getblockchaininfo() override
    {
        nlohmann::json info = nlohmann::json::object();
        info["blocks"] = m_chain.tip_height().value_or(0);
        return info;
    }

    // Not synced until the embedded P2P header-download ingest is wired (it is
    // what populates HeaderSample.block_hash and gives real UTXO depth). A
    // truthful false, never an optimistic claim of readiness.
    bool is_synced() const override { return false; }

    // -- D-DGB.LIVEADAPTER: live embedded-node handle --------------------------
    // A LIVE embedded coin node (a handshaked coin peer feeding m_chain) is
    // what makes the dashboard's height and synced MEANINGFUL. main_dgb sets
    // the probe where the coin peer pool starts: the coin side's handshake.
    // With no pool (--offline) it stays NULL and the status reads "no live
    // node". NULL probe (or one returning false) => no live upstream. Never
    // dereferenced when absent.
    using LiveNodeProbe = std::function<bool()>;
    void set_live_node_probe(LiveNodeProbe probe) { m_live_probe = std::move(probe); }

    // The live node's readings for live_status(), read on the dashboard's
    // thread: its header tip height (none while the chain is empty) and
    // whether its header sync caught up. main_dgb sets them from the coin
    // peer pool's snapshots. Unset, live_status() reads the chain and
    // is_synced(). Display only: is_synced() (the aux and work gates) is
    // not changed by them.
    using LiveHeightProbe = std::function<std::optional<uint32_t>()>;
    using LiveSyncedProbe = std::function<bool()>;
    void set_live_node_readings(LiveHeightProbe height, LiveSyncedProbe synced)
    {
        m_live_height = std::move(height);
        m_live_synced = std::move(synced);
    }

    // True iff a live embedded coin-daemon node handle is present AND reports
    // up. A throwing probe is treated as NOT-live (never propagates a crash to
    // the dashboard hook) -- "never a crash" per D-DGB.LIVEADAPTER.
    bool has_live_node() const
    {
        if (!m_live_probe) return false;
        try { return m_live_probe(); } catch (...) { return false; }
    }

    // Dashboard-facing status object. Routes through the make_live_node_status
    // SSOT so /api/spv_progress and /api/node_topology label an absent handle
    // IDENTICALLY as {"live":false,"state":"no live node"} with null height/
    // synced -- never a fake zero. Reads the chain tip ONLY when live.
    // A throwing reading is treated as no live node, like a throwing probe.
    nlohmann::json live_status()
    {
        if (!has_live_node())
            return make_live_node_status(false, 0, false);
        long long height = 0;
        bool synced = false;
        try {
            height = m_live_height ? static_cast<long long>(m_live_height().value_or(0))
                                   : getblockchaininfo().value("blocks", 0LL);
            synced = m_live_synced ? m_live_synced() : is_synced();
        } catch (...) {
            return make_live_node_status(false, 0, false);
        }
        return make_live_node_status(true, height, synced);
    }

private:
    c2pool::dgb::HeaderChain& m_chain;
    core::SubsidyFunc         m_subsidy_func;
    EmbeddedTxSource          m_tx_source;
    LiveNodeProbe             m_live_probe;   // NULL => no live embedded node (D-DGB.LIVEADAPTER)
    LiveHeightProbe           m_live_height;  // NULL => the chain's tip (set_live_node_readings)
    LiveSyncedProbe           m_live_synced;  // NULL => is_synced()
};

} // namespace dgb::coin