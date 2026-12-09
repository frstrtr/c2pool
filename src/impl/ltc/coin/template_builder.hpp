// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Phase 3: LTC Template Builder
///
/// Builds block templates (WorkData) natively from HeaderChain + Mempool,
/// removing the getblocktemplate RPC dependency for LTC.
///
/// Provides:
///   get_block_subsidy()   — LTC halving schedule (50 LTC, halving every 840,000 blocks)
///   compute_merkle_root() — SHA256d-based Merkle tree (Bitcoin/Litecoin compatible)
///   TemplateBuilder       — static build_template() → WorkData
///   CoinNodeInterface     — abstract interface (getwork / submit_block / getblockchaininfo)
///   EmbeddedCoinNode      — concrete implementation backed by HeaderChain + Mempool

#include <functional>
#include "header_chain.hpp"
#include "mempool.hpp"
#include "fill_budget.hpp"
#include "fill_budget_runtime.hpp"
#include "mweb_builder.hpp"
#include "mweb_ext_import.hpp"
#include "rpc_data.hpp"
#include "transaction.hpp"
#include "block.hpp"

#include <core/hash.hpp>
#include <core/pack.hpp>
#include <core/log.hpp>
#include <core/coin/mweb_shape.hpp>
#include <core/coin/template_gate.hpp>
#include <core/coin/template_txs_check.hpp>

#include <btclibs/util/strencodings.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <ctime>
#include <cstdio>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace ltc {
namespace coin {

// ─── LTC Subsidy ─────────────────────────────────────────────────────────────

/// Generic block subsidy using ChainParams halving_interval and initial_subsidy.
/// Works for any coin with Bitcoin-style halvings (LTC, BTC).
/// Coins without halvings (DOGE, Dash) should use CoinParams.subsidy_func instead.
inline uint64_t get_block_subsidy(uint32_t height, const bitcoin_family::coin::ChainParams& params) {
    if (params.halving_interval == 0) return params.initial_subsidy; // no halving
    int halvings = static_cast<int>(height / params.halving_interval);
    if (halvings >= 64) return 0;
    return params.initial_subsidy >> halvings;
}

/// Legacy LTC-specific overload (for code that doesn't have ChainParams yet).
inline uint64_t get_block_subsidy(uint32_t height) {
    static constexpr uint64_t COIN            = 100'000'000ULL;
    static constexpr uint64_t INITIAL_SUBSIDY = 50ULL * COIN;
    static constexpr uint32_t HALVING_INTERVAL = 840'000u;
    int halvings = static_cast<int>(height / HALVING_INTERVAL);
    if (halvings >= 64) return 0;
    return INITIAL_SUBSIDY >> halvings;
}

// ─── Merkle Tree ─────────────────────────────────────────────────────────────

/// Hash two adjacent Merkle nodes together (SHA256d of concatenation).
inline uint256 merkle_hash_pair(const uint256& left, const uint256& right) {
    auto sl = std::span<const uint8_t>(left.data(),  32);
    auto sr = std::span<const uint8_t>(right.data(), 32);
    return Hash(sl, sr);
}

/// Compute the Merkle root of a list of txids.
/// Implements Bitcoin/Litecoin Core's ComputeMerkleRoot() algorithm
/// (SHA256d pairwise, duplicating the last element if count is odd).
/// Returns uint256::ZERO for an empty list.
inline uint256 compute_merkle_root(std::vector<uint256> hashes) {
    if (hashes.empty()) return uint256::ZERO;

    while (hashes.size() > 1) {
        if (hashes.size() & 1u)
            hashes.push_back(hashes.back());  // duplicate last for odd count

        std::vector<uint256> next;
        next.reserve(hashes.size() / 2);
        for (size_t i = 0; i < hashes.size(); i += 2)
            next.push_back(merkle_hash_pair(hashes[i], hashes[i + 1]));
        hashes = std::move(next);
    }
    return hashes[0];
}

// ─── CoinNodeInterface ────────────────────────────────────────────────────────

/// Abstract interface for obtaining work and submitting blocks.
/// Allows swapping between RPC (legacy), embedded, or hybrid implementations
/// without changing downstream code (share creation, Stratum, etc.).
class CoinNodeInterface {
public:
    virtual ~CoinNodeInterface() = default;

    /// Return a block template as WorkData.
    /// Throws std::runtime_error if no template can be produced.
    virtual rpc::WorkData getwork() = 0;

    /// Submit a found block.
    virtual void submit_block(BlockType& block) = 0;

    /// Return chain info (analogous to getblockchaininfo RPC).
    virtual nlohmann::json getblockchaininfo() = 0;

    /// True when the embedded chain is up to date with the network
    /// AND has enough UTXO depth for coinbase maturity validation.
    virtual bool is_synced() const { return false; }
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Format a compact bits value as an 8-character lowercase hex string,
/// matching the format litecoind returns in getblocktemplate.
inline std::string bits_to_hex(uint32_t bits) {
    char buf[9];
    std::snprintf(buf, sizeof(buf), "%08x", bits);
    return std::string(buf);
}

// ─── TemplateBuilder ─────────────────────────────────────────────────────────

/// Builds an LTC block template from a validated HeaderChain and Mempool.
///
/// The resulting WorkData is layout-compatible with the GBT JSON that
/// NodeRPC::getwork() returns, so all downstream code (web_server, share
/// creation, Stratum) works without modification.
///
/// JSON fields produced:
///   version           — derived from chain tip (BIP9 base 0x20000000 + signaling bits)
///   previousblockhash — SHA256d hex of tip header (big-endian display)
///   bits              — compact target for next block as 8-char hex
///   height            — next block height
///   curtime           — current wall-clock timestamp
///   coinbasevalue     — miner subsidy in satoshis (no fees — no UTXO set)
///   transactions      — array with "data" (hex) and "txid" per tx
///   rules             — ["csv", "!segwit", "taproot", "mweb"] once MWEB is active,
///                       else ["segwit"]
///   coinbaseflags     — "" (empty)
///   mweb              — serialized mw::Block hex (empty MWEB block with carry-forward roots)
///   sigoplimit        — 80000
///   sizelimit         — 4000000
///   weightlimit       — 4000000
///   mintime           — tip.timestamp + 1
class TemplateBuilder {
public:
    // BIP9 base version — all modern blocks use 0x20000000 as the base with
    // optional version-bit signaling.  We derive the actual version from the
    // chain tip so we automatically mirror whatever signaling bits the network
    // is using (e.g. MWEB, Taproot, future soft-forks).
    static constexpr uint32_t BIP9_BASE_VERSION = 0x20000000u;
    static constexpr uint32_t MAX_BLOCK_WEIGHT  = 4'000'000u;
    static constexpr uint32_t COINBASE_RESERVE  = 2'000u;   // weight reserved for coinbase tx
    // Sigop cost reserved for the coinbase when the caller does not know it
    // (EmbeddedCoinNode passes the built coinbase's own): 4,200 legacy
    // sigops -- 4,000 P2PKH payees and a margin -- at Litecoin's scale.
    static constexpr int64_t  COINBASE_SIGOP_RESERVE = 4'200 * 4;

    // ── Underfill guard (v36 cutover deploy path) ──────────────────────────
    // Detects the "near-empty template on a non-empty mempool" regression:
    // the tx selector returns almost no transactions even though the local
    // mempool holds a substantial fee-paying backlog. c2pool-side template-fill
    // safety net — NOT the byte-parity KAT axis; thresholds pinned from the
    // legacy p2pool near-empty floor (~50 kB) and reviewable by btc-heap-opt.
    static constexpr uint64_t UNDERFILL_MIN_FILL_BYTES = 50'000ull; // < this = near-empty block
    static constexpr uint64_t UNDERFILL_BACKLOG_SLACK  = 50'000ull; // unselected fee-paying material that should have filled it

    /// The underfill guard's predicate (DOGE's, doge/coin/template_builder.hpp):
    /// a near-empty template while the pool holds fee-paying backlog that
    /// should have filled it. `priced_bytes` is the pool's priced txs
    /// (Mempool::priced_bytes): an unpriced tx enters no template, so it is
    /// no backlog (a partial UTXO view holds hundreds of them).
    /// Both sizes are WIRE bytes (base + witness): what a selected tx adds
    /// to the block, and Mempool::priced_bytes (not Mempool::byte_size, the
    /// base-only size of the pool's cap).
    static bool underfill(uint64_t selected_wire_bytes, uint64_t priced_wire_bytes, uint64_t mempool_fees)
    {
        const bool near_empty  = selected_wire_bytes < UNDERFILL_MIN_FILL_BYTES;
        const bool has_backlog = mempool_fees > 0
                              && priced_wire_bytes > selected_wire_bytes + UNDERFILL_BACKLOG_SLACK;
        return near_empty && has_backlog;
    }
    static_assert(UNDERFILL_MIN_FILL_BYTES == Mempool::LEFT_OUT_SCAN_BELOW_BYTES,
                  "the selection scans its left-out split exactly when the guard can warn");

    /// ", N tx / BB <what>" for a non-empty bucket of the UNDERFILL split.
    static std::string held_note(const Mempool::LeftOut& b, const char* what)
    {
        if (b.txs == 0)
            return {};
        return ", " + std::to_string(b.txs) + " tx / " + std::to_string(b.bytes) + "B " + what;
    }

    /// litecoind's CBlockIndex::GetMedianTimePast (chain.h): the median of the
    /// timestamps of `tip` and up to 10 of its ancestors.
    static int64_t median_time_past(const HeaderChain& chain, const IndexEntry& tip)
    {
        std::vector<int64_t> times;
        times.reserve(11);
        std::optional<IndexEntry> cur = tip;
        for (int i = 0; i < 11 && cur; ++i) {
            times.push_back(static_cast<int64_t>(cur->header.m_timestamp));
            if (cur->prev_hash.IsNull())
                break;
            cur = chain.get_header(cur->prev_hash);
        }
        std::sort(times.begin(), times.end());
        return times[times.size() / 2];
    }

    /// The median time past of the best chain's block at height `h`, for
    /// BIP68's coin times (LockTimeCutoff::mtp_at): exact when the 11 blocks
    /// ending at `h` are known, or the chain's history from genesis is. Below
    /// that (a fast-start checkpoint is a root without history) the first
    /// exact value above `h`, which is no lower: each block's time is above
    /// its parent's median time past, so the median never decreases along a
    /// chain. nullopt when the chain holds no block at or above `h`.
    static std::optional<int64_t> median_time_past_at(const HeaderChain& chain, uint32_t h)
    {
        auto exact = [&chain](uint32_t height) -> std::optional<int64_t> {
            std::optional<IndexEntry> cur = chain.get_header_by_height(height);
            if (!cur)
                return std::nullopt;
            std::vector<int64_t> times;
            times.reserve(11);
            for (;;) {
                // A root above genesis (a fast-start checkpoint): its header
                // and history are not known.
                if (cur->height != 0 && cur->prev_hash.IsNull())
                    return std::nullopt;
                times.push_back(static_cast<int64_t>(cur->header.m_timestamp));
                if (times.size() == 11 || cur->height == 0)
                    break;
                cur = chain.get_header(cur->prev_hash);
                if (!cur)
                    return std::nullopt;
            }
            std::sort(times.begin(), times.end());
            return times[times.size() / 2];
        };
        if (auto m = exact(h))
            return m;
        const auto tip = chain.tip();
        if (!tip || tip->height < h)
            return std::nullopt;
        // The lowest height at or above h the best chain holds (its heights
        // run from its root to the tip), then the first exact value from it.
        uint32_t lo = h, hi = tip->height;
        while (lo < hi) {
            const uint32_t mid = lo + (hi - lo) / 2;
            if (chain.get_header_by_height(mid))
                hi = mid;
            else
                lo = mid + 1;
        }
        for (uint32_t k = lo; k <= tip->height && k - lo <= 11; ++k)  // a root's first exact value is 11 above it
            if (auto m = exact(k))
                return m;
        return std::nullopt;
    }

    /// Build a WorkData template from the current chain tip + mempool.
    /// When mweb_tracker is provided and has state, the template includes
    /// a HogEx transaction (last tx) and MWEB block data.
    /// MWEB is active once the tracker has seen an MWEB block or the next
    /// height reaches ChainParams::mweb_activation_height; an MWEB-active
    /// template without a HogEx + mweb is never emitted.
    /// The pool's txs enter the template only when the pool was cleaned for
    /// the tip and the UTXO view's best block IS the tip
    /// (core::coin::template_pool_gate, #2136). Otherwise the template is
    /// coinbase + HogEx only on the tip, marked degraded under
    /// core::coin::kTemplateDegradedKey and served: valid whatever the view
    /// and the pool hold (mempool-not-cleaned-for-tip, utxo-view-not-at-tip).
    /// Returns std::nullopt if the chain has no tip yet (not synced to genesis)
    /// or the built template fails the MWEB shape check -- MWEB is active and
    /// there is no MWEB state for the tip (its body has not arrived), so no
    /// HogEx can be built; the refused template (no pool txs, no HogEx) is
    /// then handed out through `refused` when given, and the caller keeps
    /// today's MWEB behaviour: HOLD the previous template, or with none serve
    /// it degraded (shares and merged work only; block assembly refuses every
    /// LTC block from it). A refusal the shape check cannot see is named under
    /// core::coin::kTemplateRefusalKey.
    /// max_weight bounds the mempool selection (the HogEx is appended after it).
    /// The built template also passes core::coin::check_template_txs and
    /// coinbasevalue == subsidy + listed fees (fee-reconcile); with
    /// template_tx_check_strict a failure refuses it like the shape check,
    /// otherwise it is logged only.
    /// With `mweb_ext` in litecoind mode (#2137 S3) a full template -- the
    /// pool cleaned for the tip, the UTXO view's best block the tip, the
    /// tip's MWEB state present -- carries litecoind's MWEB extension when it
    /// passes mweb_ext::check_extension against that state: coinbase,
    /// litecoind's peg-ins (and their ancestors) in its order, the pool's
    /// selection (never spending what they spend, never repeating them),
    /// litecoind's HogEx, its mw::Block; coinbasevalue adds their listed
    /// fees. On any failure, and when the merged template fails the checks
    /// above, the template is the one built without it (the empty body and
    /// c2pool's own HogEx); every outcome is reported to `mweb_ext`.
    /// Without `mweb_ext` (none mode) nothing here changes.
    /// coinbase_sigop_cost is the coinbase's sigop cost under the pool's
    /// rules: the block's total (the coinbase, the HogEx, litecoind's imported
    /// txs, the selection) stays within the chain's limit, and an extension
    /// whose imports alone would pass it falls back
    /// (imported-sigops-over-limit).
    /// new_tx_budget: G2 fill-budget grant (FillBudget::grant(), frozen per
    /// work event by the caller). nullopt = unlimited, byte-identical to the
    /// pre-G2 template. When set, selection stops at the first tx that would
    /// push committed bytes past the grant (NewTxBudgetGate) and
    /// coinbasevalue drops the fees of the cut tail.
    static std::optional<rpc::WorkData> build_template(
        const HeaderChain& chain,
        const Mempool&     pool,
        bool               is_testnet = false,
        const MWEBTracker* mweb_tracker = nullptr,
        uint32_t           max_weight = MAX_BLOCK_WEIGHT - COINBASE_RESERVE,
        std::optional<rpc::WorkData>* refused = nullptr,
        bool               template_tx_check_strict = true,
        int64_t            coinbase_sigop_cost = COINBASE_SIGOP_RESERVE,
        mweb_ext::MwebExtSource* mweb_ext = nullptr,
        std::optional<int64_t> new_tx_budget = std::nullopt)
    {
        if (mweb_ext && !mweb_ext->enabled())
            mweb_ext = nullptr;
        (void)is_testnet;  // reserved for future per-network rules
        auto t0 = std::chrono::steady_clock::now();

        auto tip_opt = chain.tip();
        if (!tip_opt)
            return std::nullopt;  // chain has no genesis yet

        const IndexEntry& tip       = *tip_opt;
        uint32_t          next_h    = tip.height + 1;
        // litecoind refuses a block at or below its parent's median time past
        // (time-too-old, validation.cpp:3653) and dates its own templates
        // max(MTP + 1, now) (miner.cpp:31 UpdateTime): a local clock behind
        // the network's MTP must not date ours too early.
        const int64_t     mtp       = median_time_past(chain, tip);
        uint32_t          now_ts    = static_cast<uint32_t>(
            std::max<int64_t>(static_cast<int64_t>(std::time(nullptr)), mtp + 1));

        // ── Next difficulty ────────────────────────────────────────────────
        auto get_ancestor = [&](uint32_t h) -> std::optional<IndexEntry> {
            return chain.get_header_by_height(h);
        };
        uint32_t next_bits = get_next_work_required(
            get_ancestor,
            tip.height,
            tip.header.m_bits,
            tip.header.m_timestamp,
            now_ts,
            chain.params());
        // After a checkpoint, the chain may lack enough headers for difficulty
        // calculation (need 2016+ ancestors). Fall back to tip's bits or
        // pow_limit if bits came back as 0.
        if (next_bits == 0) {
            if (tip.header.m_bits != 0)
                next_bits = tip.header.m_bits;
            else
                next_bits = chain.params().pow_limit.GetCompact();
            LOG_INFO << "[EMB-LTC] TemplateBuilder: bits fallback to 0x"
                     << std::hex << next_bits << std::dec
                     << " (chain too short for retarget)";
        }

        // ── Block version ──────────────────────────────────────────────────
        uint32_t block_version = static_cast<uint32_t>(tip.header.m_version);
        if (block_version < BIP9_BASE_VERSION)
            block_version = BIP9_BASE_VERSION;

        // ── Subsidy ────────────────────────────────────────────────────────
        uint64_t subsidy = get_block_subsidy(next_h);

        // ── What the template may take from the pool (#2136) ──────────────
        // The txs the tip confirmed leave the pool when the tip's body runs
        // through remove_for_block, and the selection prices against the UTXO
        // view: only a pool cleaned for the tip, priced on a view whose best
        // block IS the tip, can show every input unspent at the tip. A view
        // behind the tip (a gap or reorg fill, a body nobody serves), beside
        // it (a heal that cannot rewind) or above it would price a tx one of
        // the tip's ancestors confirmed (cleaned once, relayed again
        // afterwards). Otherwise: coinbase + HogEx only, on the tip, marked
        // degraded and served -- valid whatever the view and the pool hold;
        // the fees wait until the view reaches the tip (the drain's refresh).
        const size_t pool_size = pool.size();
        std::optional<core::coin::BlockRef> view_best;
        if (pool_size != 0) {
            if (const auto* view = pool.utxo()) {
                const auto [best_hash, best_height] = view->get_best();
                if (!best_hash.IsNull())
                    view_best = core::coin::BlockRef{best_height, best_hash};
            }
        }
        const char* degraded = core::coin::template_pool_gate(
            pool_size == 0, pool_size == 0 || pool.cleaned_for(tip.block_hash), view_best,
            core::coin::BlockRef{tip.height, tip.block_hash});
        if (degraded) {
            static std::atomic<uint32_t> s_last_degraded_height{0};
            if (s_last_degraded_height.exchange(next_h) != next_h) {
                LOG_WARNING << "[EMB-LTC] TemplateBuilder: empty template on the tip at height " << next_h
                            << " (" << degraded << ": UTXO view at h="
                            << (view_best ? std::to_string(view_best->height) : std::string("none"))
                            << ", tip h=" << tip.height << ")";
            }
        }

        // ── The tip's MWEB state (the HogEx spends the tip's HogEx) ───────
        // The HogEx spends the HogEx output of the block we build on. State
        // from any other block (e.g. a late body that lands after the tip
        // moved on) would spend an output the tip already spent and still
        // pass the shape check, so it counts as no state: refused -> HOLD.
        std::optional<MWEBState> mweb_state;
        if (mweb_tracker) {
            mweb_state = mweb_tracker->get_state();
            if (mweb_state && (mweb_state->captured_at_height != tip.height
                               || mweb_state->captured_block_hash != tip.block_hash)) {
                LOG_DEBUG_COIND << "[EMB-LTC] MWEB state is for h=" << mweb_state->captured_at_height
                                << " " << mweb_state->captured_block_hash.GetHex().substr(0, 16)
                                << ", tip is h=" << tip.height << " "
                                << tip.block_hash.GetHex().substr(0, 16) << " — not used";
                mweb_state.reset();
            }
        }

        // ── litecoind's MWEB extension (#2137 S3) ─────────────────────────
        // Only into a full template: the pool cleaned for the tip and the
        // view's best block the tip (the gate's rule, also for an empty
        // pool), and the tip's MWEB state to check it against. The empty
        // template on the tip never imports.
        std::shared_ptr<const mweb_ext::ExtensionBundle> ext;
        mweb_ext::Outcome ext_outcome;
        int64_t ext_sigops = 0;  // the imported txs' and litecoind's HogEx's sigop cost
        if (mweb_ext) {
            bool view_at_tip = false;
            if (const auto* view = pool.utxo()) {
                const auto [best_hash, best_height] = view->get_best();
                view_at_tip = best_hash == tip.block_hash && best_height == tip.height;
            }
            if (degraded || !view_at_tip || !pool.cleaned_for(tip.block_hash)) {
                ext_outcome.kind = mweb_ext::Outcome::skipped;
                ext_outcome.reason = mweb_ext::kSkipNotFull;
            } else if (!mweb_state) {
                ext_outcome.kind = mweb_ext::Outcome::skipped;
                ext_outcome.reason = mweb_ext::kSkipNoMwebState;
            } else {
                auto cur = mweb_ext->current();
                ext_outcome.g_age_ms = cur.age_ms;
                const mweb_ext::CoinLookup coin_of =
                    [view = pool.utxo()](const mweb_ext::Outpoint& op, core::coin::Coin& coin) {
                        return view && view->get_coin(core::coin::Outpoint(op.first, op.second), coin);
                    };
                std::optional<mweb_ext::Failure> why;
                if (!cur.bundle)
                    why = mweb_ext::Failure{cur.reason, cur.detail};
                else
                    why = mweb_ext::check_extension(
                        *cur.bundle, *mweb_state, tip.block_hash, tip.height, static_cast<int64_t>(subsidy),
                        coin_of);
                // BIP68 in the template's block, as for the pool's txs (on a
                // chain that enforces it, Mempool::bip68): an imported tx's
                // input from the view counts at its coin's height, one from an
                // earlier imported tx at the template's (litecoind
                // ConnectBlock's SequenceLocks). A lock the block does not
                // satisfy falls back.
                if (!why && pool.bip68()) {
                    const LockTimeCutoff block{next_h, mtp, [&chain](uint32_t h) {
                        return median_time_past_at(chain, h);
                    }};
                    std::set<uint256> earlier;
                    for (const auto& t : cur.bundle->txs) {
                        if (has_sequence_locks(t.tx)) {
                            const auto l = calculate_sequence_locks(t.tx, [&](size_t i) -> std::optional<uint32_t> {
                                const auto& op = t.tx.vin[i].prevout;
                                if (earlier.count(op.hash))
                                    return next_h;
                                core::coin::Coin c;
                                if (coin_of && coin_of(mweb_ext::Outpoint{op.hash, op.index}, c))
                                    return c.height;
                                return std::nullopt;
                            }, block);
                            if (!l || !evaluate_sequence_locks(block, *l)) {
                                why = mweb_ext::Failure{mweb_ext::kImportedNonBip68Final,
                                                        "entry " + std::to_string(t.g_index)
                                                        + ": relative lock-times not satisfied at h="
                                                        + std::to_string(next_h)};
                                break;
                            }
                        }
                        earlier.insert(t.txid);
                    }
                }
                // The imported txs and litecoind's HogEx count against the
                // block's sigop limit with the coinbase: imports that alone
                // pass it fall back.
                if (!why) {
                    const auto c = mweb_ext::extension_sigop_cost(*cur.bundle, coin_of, pool.sigop_rules());
                    const int64_t limit = pool.sigop_rules().max_block_cost;
                    if (!c || std::max<int64_t>(coinbase_sigop_cost, 0) + *c > limit)
                        why = mweb_ext::Failure{mweb_ext::kImportedSigopsOverLimit,
                                                "imported sigop cost " + (c ? std::to_string(*c) : std::string("unknown"))
                                                + " + coinbase " + std::to_string(coinbase_sigop_cost)
                                                + " > " + std::to_string(limit)};
                    else
                        ext_sigops = *c;
                }
                if (why) {
                    ext_outcome.kind = mweb_ext::Outcome::fallback;
                    ext_outcome.reason = why->reason;
                    ext_outcome.detail = why->detail;
                } else {
                    ext = cur.bundle;
                }
            }
        }

        // ── Transactions from mempool (fee-sorted when UTXO available) ────
        // Only txs final in this block and spendable in it: IsFinalTx and
        // coinbase maturity at next_h, the lock time against the tip's median
        // time past (litecoind BlockAssembler's nLockTimeCutoff), and BIP68's
        // relative lock-times at next_h and that median time past.
        // The HogEx appended below spends the tip's HogEx output 0 (its
        // vin[0]): the selection starts with that outpoint spent, so no pool
        // tx spends it too (bad-txns-inputs-missingorspent).
        Mempool::SelectionSeed seed;
        if (mweb_state)
            seed.consumed.emplace(mweb_state->prev_hogex_txid, mweb_state->prev_hogex_vout);
        // The block's sigop cost (bad-blk-sigops): the coinbase's is the
        // caller's (the built coinbase's own, under the pool's rules);
        // c2pool's own HogEx has none (its only output is the HogAddr, its
        // only input spends one: no legacy, P2SH or v0 witness sigop);
        // litecoind's imported txs and HogEx count with theirs (ext_sigops).
        seed.sigop_cost = std::max<int64_t>(coinbase_sigop_cost, 0) + ext_sigops;
        // With litecoind's extension the selection also starts from its txs
        // and its HogEx's inputs: no pool tx spends what they spend or repeats
        // one of them, and the budget leaves room for them and their HogEx.
        uint32_t select_weight = max_weight;
        if (ext) {
            seed.consumed.insert(ext->hogex.prevouts.begin(), ext->hogex.prevouts.end());
            seed.consumed.insert(ext->spent.begin(), ext->spent.end());
            seed.in_template = ext->txids;
            const uint64_t w = ext->weight();
            select_weight = w < max_weight ? static_cast<uint32_t>(max_weight - w) : 0;
        }
        Mempool::SelectionLeftOut left_out;   // the underfill guard's split
        auto [selected_txs, total_fees] = degraded == nullptr
            ? pool.get_sorted_txs_with_fees(select_weight, LockTimeCutoff{next_h, mtp, [&chain](uint32_t h) {
                  return median_time_past_at(chain, h);
              }}, &seed, &left_out)
            : std::pair<std::vector<Mempool::SelectedTx>, uint64_t>{};

        nlohmann::json         tx_array = nlohmann::json::array();
        std::vector<Transaction> tx_objects;
        std::vector<uint256>     tx_hashes;

        // litecoind's peg-ins and their ancestors first, in its order: the
        // HogEx spends their pegin outputs in block order, and the pool's
        // txs never carry one.
        if (ext) {
            for (const auto& t : ext->txs) {
                nlohmann::json entry;
                entry["data"] = t.hex;
                entry["txid"] = t.txid.GetHex();
                entry["hash"] = t.wtxid.GetHex();
                entry["fee"] = t.fee;
                tx_array.push_back(std::move(entry));
                tx_objects.push_back(Transaction(t.tx));
                tx_hashes.push_back(t.txid);
            }
        }

        NewTxBudgetGate budget_gate(new_tx_budget);
        uint64_t included_fees  = 0;  // known fees of the admitted prefix
        uint64_t selected_wire_bytes = 0;  // wire bytes (base + witness) packed into this template (underfill guard)
        if (ext)
            for (const auto& t : ext->txs)
                selected_wire_bytes += t.hex.size() / 2;  // litecoind's txs fill it too
        for (const auto& stx : selected_txs) {
            auto        packed   = pack(TX_WITH_WITNESS(stx.tx));
            if (!budget_gate.admit(packed.get_span().size()))
                break;
            uint256     txid     = compute_txid(stx.tx);
            selected_wire_bytes += packed.get_span().size();  // TX_WITH_WITNESS: wire bytes
            if (stx.fee_known)
                included_fees += stx.fee;
            std::string hex_data = HexStr(packed.get_span());
            // wtxid for the witness merkle tree (litecoind GetWitnessHash)
            uint256     wtxid    = compute_wtxid(stx.tx);

            nlohmann::json entry;
            entry["data"] = hex_data;
            entry["txid"] = txid.GetHex();
            entry["hash"] = wtxid.GetHex();  // wtxid for witness commitment
            // Per-tx fee field — p2pool reads this in helper.py:123
            // and uses it in data.py:876-884 to adjust subsidy when
            // transactions are excluded from shares.
            if (stx.fee_known)
                entry["fee"] = static_cast<int64_t>(stx.fee);
            else
                entry["fee"] = nullptr;  // JSON null → p2pool uses base_subsidy fallback
            tx_array.push_back(std::move(entry));

            tx_objects.push_back(Transaction(stx.tx));
            tx_hashes.push_back(txid);
        }

        // coinbasevalue = block reward + included transaction fees
        // Matches litecoind's getblocktemplate coinbasevalue field. Without a
        // budget cut the admitted set is the whole selection and total_fees
        // is used unchanged (byte-identical pre-G2 path).
        const uint64_t fees = budget_gate.truncated() ? included_fees : total_fees;
        uint64_t coinbasevalue = subsidy + fees;
        // litecoind's MWEB extension (imported whole, outside the G2 gate)
        if (ext)
            coinbasevalue += static_cast<uint64_t>(ext->txs_fee() + ext->fee_hogex());

        // ── Underfill guard ────────────────────────────────────────────────
        // Do not silently treat a near-empty template as healthy when the
        // mempool held fee-paying backlog that should have filled it. We cannot
        // fabricate transactions, so we surface loudly (WARNING) for
        // contabo-prod-watch / the operator rather than shipping a false-empty
        // block as normal. Genuinely empty mempools never trip this, nor does a
        // degraded template (the gate chose empty; it says so itself). The
        // backlog is the priced txs only: an unpriced tx enters no template
        // (the field's alarms on a partial view were that backlog). The line
        // also names the priced txs no block on this view can carry yet (an
        // unselected pool parent, an input absent from the view; and, when
        // any, those the pool's own gates hold: senders that do not qualify
        // yet, scripts not yet passed). Those stay in the backlog: the
        // warning fires and says why.
        if (!degraded) {
            const uint64_t priced_wire_bytes = pool.priced_bytes();
            const uint64_t mempool_fees      = pool.total_fees();
            if (underfill(selected_wire_bytes, priced_wire_bytes, mempool_fees)) {
                // Every size on the line is wire bytes (base + witness).
                LOG_WARNING << "[EMB-LTC] TemplateBuilder UNDERFILL: selected "
                            << tx_hashes.size() << " tx / " << selected_wire_bytes
                            << "B into template while mempool holds " << pool.size()
                            << " tx (" << priced_wire_bytes
                            << "B priced, " << mempool_fees << " sat fees; left out: "
                            << left_out.parent_unselected.txs << " tx / "
                            << left_out.parent_unselected.bytes << "B with an unselected parent, "
                            << left_out.coin_absent.txs << " tx / "
                            << left_out.coin_absent.bytes << "B with an input absent from the view"
                            << held_note(left_out.relay_waiting, "awaiting relay quorum")
                            << held_note(left_out.scripts_pending, "with scripts not yet passed")
                            << (left_out.capped ? ", view lookups capped" : "") << ")"
                            << " — near-empty block on a non-empty mempool; template-fill regression, gates cutover."
                            << (budget_gate.truncated() ? " (G2 fill-budget cut)" : "");
            }
        }

        // ── MWEB: HogEx transaction + empty MWEB block ────────────────────
        std::string mweb_hex;
        bool has_mweb = false;
        const uint32_t mweb_seen = mweb_tracker ? mweb_tracker->mweb_seen_height() : 0;
        const uint32_t mweb_activation = chain.params().mweb_activation_height;
        const bool mweb_active = mweb_seen > 0
            || (mweb_activation != 0 && next_h >= mweb_activation);

        if (mweb_tracker) {
            if (ext) {
                // litecoind's HogEx and mw::Block, checked against the tip's
                // state (check_extension).
                nlohmann::json hogex_entry;
                hogex_entry["data"] = ext->hogex.hex;
                hogex_entry["txid"] = ext->hogex.txid.GetHex();
                hogex_entry["hash"] = ext->hogex.wtxid.GetHex();
                hogex_entry["fee"] = ext->fee_hogex();  // the MWEB-only txs' kernel fees
                tx_array.push_back(std::move(hogex_entry));
                tx_objects.push_back(Transaction(ext->hogex_tx));
                tx_hashes.push_back(ext->hogex.txid);
                mweb_hex = ext->mweb_hex;
                has_mweb = true;
                LOG_INFO << "[EMB-LTC] MWEB: litecoind's extension: " << ext->n_pegins() << " peg-in(s), "
                         << ext->txs.size() << " imported tx(s), " << ext->body.kernels.size()
                         << " kernel(s), HogEx " << ext->hogex.txid.GetHex().substr(0, 16)
                         << " last, mweb_hex=" << mweb_hex.size() / 2 << " bytes";
            } else if (mweb_state) {
                // Build HogEx transaction (last tx in block)
                auto hogex = MWEBBuilder::build_hogex(*mweb_state, next_h);
                std::string hogex_hex = MWEBBuilder::serialize_hogex_hex(hogex);
                uint256 hogex_txid = MWEBBuilder::compute_hogex_txid(hogex);

                nlohmann::json hogex_entry;
                hogex_entry["data"] = hogex_hex;
                hogex_entry["txid"] = hogex_txid.GetHex();
                hogex_entry["hash"] = hogex_txid.GetHex();  // HogEx: wtxid == txid (no witness)
                hogex_entry["fee"] = 0;  // empty MWEB body: no MWEB fee (litecoind lists 0)
                tx_array.push_back(std::move(hogex_entry));

                tx_objects.push_back(Transaction(hogex));
                tx_hashes.push_back(hogex_txid);

                // Build empty MWEB block (carry-forward roots)
                auto mweb_bytes = MWEBBuilder::build_empty_mweb_block(*mweb_state, next_h);
                mweb_hex = HexStr(std::span<const unsigned char>(mweb_bytes.data(), mweb_bytes.size()));
                has_mweb = true;

                LOG_INFO << "[EMB-LTC] MWEB: HogEx added as last tx, mweb_hex="
                         << mweb_hex.size() / 2 << " bytes";
            } else {
                LOG_DEBUG_COIND << "[EMB-LTC] MWEB tracker has no state yet";
            }
        }

        // ── Build GBT-compatible JSON ──────────────────────────────────────
        nlohmann::json data;
        data["version"]           = static_cast<int>(block_version);
        data["previousblockhash"] = tip.block_hash.GetHex();
        data["bits"]              = bits_to_hex(next_bits);
        data["height"]            = static_cast<int>(next_h);
        data["curtime"]           = static_cast<int64_t>(now_ts);
        data["coinbasevalue"]     = static_cast<int64_t>(coinbasevalue);
        data["transactions"]      = std::move(tx_array);
        // Match litecoind GBT rules exactly. Keyed on MWEB being active, not
        // on whether this build found tracker state: a template must never
        // claim "segwit only" on an MWEB chain.
        data["rules"]             = mweb_active
            ? nlohmann::json::array({"csv", "!segwit", "taproot", "mweb"})
            : nlohmann::json::array({"segwit"});
        data["coinbaseflags"]     = "";
        data["mweb"]              = mweb_hex;
        data["sigoplimit"]        = 80000;
        data["sizelimit"]         = 4'000'000;
        data["weightlimit"]       = 4'000'000;
        data["mintime"]           = static_cast<int64_t>(mtp + 1);

        // Post-build MWEB shape check: an MWEB-active template without a
        // trailing HogEx + mweb can only yield "mweb-missing" blocks.
        std::optional<std::string> refusal;
        {
            const auto& txs = data["transactions"];
            const std::string* last_tx_hex = txs.empty()
                ? nullptr : &txs.back()["data"].get_ref<const std::string&>();
            refusal = core::coin::check_block_shape(last_tx_hex, mweb_hex, mweb_active);
        }
        if (degraded)
            data[core::coin::kTemplateDegradedKey] = degraded;
        // Structural check of the transactions (what litecoind would reject
        // the block for) and the fee total: c2pool's own selection must never
        // yield either; refusing turns such a bug into a HOLD.
        if (!refusal) {
            std::optional<std::string> code, detail;
            if (auto r = core::coin::check_template_txs(data)) {
                code = r->code;
                detail = "tx " + std::to_string(r->index) + " " + r->txid + ": " + r->detail;
            } else {
                int64_t listed = 0;
                for (const auto& e : data["transactions"])
                    if (e.contains("fee") && e["fee"].is_number_integer())
                        listed += e["fee"].get<int64_t>();
                if (static_cast<int64_t>(coinbasevalue) != static_cast<int64_t>(subsidy) + listed) {
                    code = "fee-reconcile";
                    detail = "coinbasevalue " + std::to_string(coinbasevalue) + " != subsidy "
                           + std::to_string(subsidy) + " + fees " + std::to_string(listed);
                }
            }
            if (code && ext) {
                // The merged template fails a check: build it without the
                // extension (below), whatever the check mode.
                refusal = *code + " (" + *detail + ")";
                ext_outcome.reason = std::string(mweb_ext::kMergedCheckPrefix) + *code;
                ext_outcome.detail = *detail;
            } else if (code && template_tx_check_strict) {
                refusal = *code + " (" + *detail + ")";
                data[core::coin::kTemplateRefusalKey] = *code;
            } else if (code) {
                LOG_WARNING << "[EMB-LTC] TemplateBuilder: template-tx check " << *code
                            << " at height " << next_h << " (" << *detail << ") — warn mode, served";
            }
        }
        if (refusal && ext) {
            // Never a template with litecoind's extension that fails a check:
            // the same template without it (the empty body, c2pool's HogEx).
            // When that one is refused too, the failure was c2pool's own
            // selection, not the extension (own-<code>).
            if (ext_outcome.reason.empty()) {
                ext_outcome.reason = std::string(mweb_ext::kMergedCheckPrefix) + "shape";
                ext_outcome.detail = *refusal;
            }
            auto without = build_template(chain, pool, is_testnet, mweb_tracker, max_weight, refused,
                                          template_tx_check_strict, coinbase_sigop_cost, nullptr, new_tx_budget);
            if (!without)
                ext_outcome.reason = std::string(mweb_ext::kOwnCheckPrefix)
                                   + ext_outcome.reason.substr(std::string(mweb_ext::kMergedCheckPrefix).size());
            ext_outcome.kind = mweb_ext::Outcome::fallback;
            mweb_ext->note(next_h, ext_outcome);
            return without;
        }
        if (mweb_ext) {
            if (ext) {
                ext_outcome.kind = mweb_ext::Outcome::imported;
                ext_outcome.txs = ext->txs.size();
                ext_outcome.pegins = ext->n_pegins();
                ext_outcome.kernels = ext->body.kernels.size();
                ext_outcome.fee_sat = ext->txs_fee() + ext->fee_hogex();
            }
            mweb_ext->note(next_h, ext_outcome);
        }
        if (refusal) {
            // Every refresh rebuilds the template; one ERROR per tip height.
            static std::atomic<uint32_t> s_last_refused_height{0};
            if (s_last_refused_height.exchange(next_h) != next_h) {
                LOG_ERROR << "[EMB-LTC] TemplateBuilder: template REFUSED at height " << next_h
                          << ": " << *refusal << " (mweb_seen=" << mweb_seen
                          << " activation=" << mweb_activation
                          << " tracker_state=" << (has_mweb ? "yes" : "no") << ")";
            } else {
                LOG_DEBUG_COIND << "[EMB-LTC] TemplateBuilder: template refused at height "
                                << next_h << ": " << *refusal;
            }
        }

        LOG_INFO << "[EMB-LTC] TemplateBuilder: height=" << next_h
                 << " version=0x" << std::hex << block_version << std::dec
                 << " prev=" << tip.block_hash.GetHex().substr(0, 16) << "..."
                 << " bits=" << bits_to_hex(next_bits)
                 << " subsidy=" << subsidy << " fees=" << fees
                 << " coinbasevalue=" << coinbasevalue << " sat"
                 << " txs=" << data["transactions"].size()
                 << " newtx_bytes=" << budget_gate.spent()
                 << (budget_gate.truncated() ? " (G2 budget cut)" : "")
                 << " mweb=" << (has_mweb ? "yes" : "no")
                 << (ext ? " mweb_ext=litecoind" : "")
                 << " tip_ts=" << tip.header.m_timestamp
                 << " now=" << now_ts
                 << " synced=" << chain.is_synced();
        if (!refusal)
            pool.note_template(degraded);   // /local_stats ltc_mempool: templates, degraded by code
        auto t1 = std::chrono::steady_clock::now();
        auto latency_ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
        rpc::WorkData wd{std::move(data), std::move(tx_objects), std::move(tx_hashes), latency_ms};
        wd.m_newtx_bytes = budget_gate.spent();
        if (refusal) {
            if (refused)
                *refused = std::move(wd);
            return std::nullopt;
        }
        return wd;
    }

};

// ─── EmbeddedCoinNode ─────────────────────────────────────────────────────────

/// Concrete CoinNodeInterface backed by a HeaderChain and Mempool.
/// Calls TemplateBuilder::build_template() for getwork().
class EmbeddedCoinNode : public CoinNodeInterface {
public:
    EmbeddedCoinNode(HeaderChain& chain, Mempool& pool, bool testnet = false,
                     MWEBTracker* mweb_tracker = nullptr)
        : m_chain(chain)
        , m_pool(pool)
        , m_testnet(testnet)
        , m_mweb_tracker(mweb_tracker)
    {}

    /// Build a template from the current chain tip + mempool.
    /// Throws std::runtime_error if the chain has no genesis yet or not synced.
    rpc::WorkData getwork() override {
        LOG_DEBUG_COIND << "[EMB-LTC] EmbeddedCoinNode::getwork() called"
                  << " chain_height=" << m_chain.height()
                  << " mempool_size=" << m_pool.size()
                  << " synced=" << m_chain.is_synced();
        if (!m_chain.is_synced()) {
            LOG_INFO << "[EMB-LTC] getwork() blocked: chain not synced (height="
                     << m_chain.height() << ")";
            throw std::runtime_error("EmbeddedCoinNode::getwork: chain not synced — waiting for header sync");
        }
        // G2: one grant per work event (one getwork() == one refresh_work()),
        // after the lazy block reset when the parent tip moved. Off by
        // default (LTC_FILL_BUDGET_DEFAULT_ON): no grant, the build is uncut.
        const bool g2 = m_fill_budget_enabled.load(std::memory_order_relaxed);
        std::optional<int64_t> grant;
        if (auto tip = m_chain.tip(); g2 && tip)
            grant = m_fill_budget.begin_work(tip->block_hash);
        std::optional<rpc::WorkData> refused;
        auto result = TemplateBuilder::build_template(
            m_chain, m_pool, m_testnet, m_mweb_tracker, tx_weight_budget(), &refused,
            m_template_tx_check_strict.load(std::memory_order_relaxed), coinbase_sigop_cost(), m_mweb_ext, grant);
        if (!result && refused) {
            // MWEB is active but there is no MWEB state for the next block yet
            // (a pool or view not ready for the tip gives a served empty
            // template instead), or the template fails the template-tx check
            // (logged by the builder). Not a work
            // failure: hand the template to refresh_work's ingress guard,
            // which keeps the previous valid template (HOLD) or, with none,
            // serves this one degraded. Without MWEB state its rules name
            // "mweb" and it has no mweb data, so block assembly refuses every
            // LTC block from it. Recorded like a served template so a share
            // found on it settles its grant.
            if (g2)
                m_fill_budget.record(refused->m_hashes, refused->m_newtx_bytes);
            return std::move(*refused);
        }
        if (!result) {
            LOG_WARNING << "[EMB-LTC] EmbeddedCoinNode::getwork() FAILED: no tip (chain empty)";
            throw std::runtime_error("EmbeddedCoinNode::getwork: chain has no tip (not yet synced to genesis)");
        }
        if (g2)
            m_fill_budget.record(result->m_hashes, result->m_newtx_bytes);
        return *result;
    }

    /// G2 settle: a local share was FOUND on the job whose coinbase merkle
    /// branch is `branch` (ShareCreationParams::merkle_branches). The one
    /// debit; also advances the ramp. Call for DOA/orphan shares too.
    /// No-op (0 bytes, bucket untouched) while the budget is off.
    ParentFillBudget::Settled settle_found_share(const std::vector<uint256>& branch) {
        if (!m_fill_budget_enabled.load(std::memory_order_relaxed))
            return {0, false};
        auto s = m_fill_budget.settle_found(branch);
        LOG_INFO << "[EMB-LTC] G2 settle: " << s.bytes << "B"
                 << (s.matched ? "" : " (template not recent, held grant)")
                 << " cap=" << m_fill_budget.current_cap()
                 << " ramp=" << m_fill_budget.shares_since_reset()
                 << " tokens=" << static_cast<int64_t>(m_fill_budget.tokens());
        return s;
    }

    const ParentFillBudget& fill_budget() const { return m_fill_budget; }

    /// G2 opt-in. Default LTC_FILL_BUDGET_DEFAULT_ON (off) keeps parity with
    /// p2pool-merged-v36 #32 (no LTC new-tx cut).
    void set_fill_budget_enabled(bool on) {
        m_fill_budget_enabled.store(on, std::memory_order_relaxed);
    }
    bool fill_budget_enabled() const {
        return m_fill_budget_enabled.load(std::memory_order_relaxed);
    }

    /// Block relay in embedded mode is handled by CoinBroadcaster via
    /// MiningInterface::on_block_relay, not through this interface.
    /// This override is intentionally empty — the RPC-based NodeRPC path
    /// uses its own submit_block_hex() directly.
    void submit_block(BlockType& /*block*/) override { }

    /// Return basic chain state info (analogous to getblockchaininfo RPC).
    nlohmann::json getblockchaininfo() override {
        nlohmann::json info;
        info["chain"]    = m_testnet ? "test" : "main";
        info["blocks"]   = static_cast<int>(m_chain.height());
        info["headers"]  = static_cast<int>(m_chain.height());
        info["synced"]   = m_chain.is_synced();

        auto tip = m_chain.tip();
        if (tip) {
            info["bestblockhash"] = tip->block_hash.GetHex();
            info["bits"]          = bits_to_hex(tip->header.m_bits);
        } else {
            info["bestblockhash"] = std::string(64, '0');
            info["bits"]          = "00000000";
        }
        LOG_DEBUG_COIND << "[EMB-LTC] getblockchaininfo: height=" << info["blocks"].get<int>()
                  << " synced=" << info["synced"].get<bool>()
                  << " best=" << info["bestblockhash"].get<std::string>().substr(0, 16);
        return info;
    }

    /// Set UTXO readiness callback — blocks getwork() until UTXO has
    /// enough depth for coinbase maturity validation (100 blocks for LTC).
    void set_utxo_ready_fn(std::function<bool()> fn) { m_utxo_ready = std::move(fn); }

    /// The weight a template leaves free for the coinbase (and the header,
    /// tx count and HogEx): MiningInterface::coinbase_weight_reserve, so a
    /// full mempool and a PPLNS coinbase of many outputs stay within
    /// litecoind's 4,000,000 (bad-blk-weight). Unset: COINBASE_RESERVE.
    void set_coinbase_reserve_fn(std::function<uint32_t()> fn) { m_coinbase_reserve = std::move(fn); }

    /// The legacy sigops the next coinbase carries
    /// (MiningInterface::coinbase_sigop_reserve). Unset:
    /// TemplateBuilder::COINBASE_SIGOP_RESERVE.
    void set_coinbase_sigop_reserve_fn(std::function<uint32_t()> fn) { m_coinbase_sigops = std::move(fn); }

    /// The coinbase's sigop cost under the pool's rules (a coinbase has
    /// only legacy sigops, x scale).
    int64_t coinbase_sigop_cost() const {
        if (!m_coinbase_sigops)
            return TemplateBuilder::COINBASE_SIGOP_RESERVE;
        return static_cast<int64_t>(m_coinbase_sigops()) * m_pool.sigop_rules().scale;
    }

    /// The weight the mempool selection may use (never more than
    /// MAX_BLOCK_WEIGHT - COINBASE_RESERVE).
    uint32_t tx_weight_budget() const {
        uint32_t reserve = m_coinbase_reserve ? m_coinbase_reserve() : 0;
        reserve = std::max(reserve, TemplateBuilder::COINBASE_RESERVE);
        return reserve < TemplateBuilder::MAX_BLOCK_WEIGHT ? TemplateBuilder::MAX_BLOCK_WEIGHT - reserve : 0;
    }

    /// Template-tx check mode for the built templates (see build_template):
    /// strict refuses, warn logs only (config template_tx_check).
    void set_template_tx_check_strict(bool strict) {
        m_template_tx_check_strict.store(strict, std::memory_order_relaxed);
    }

    /// litecoind's MWEB extension for the templates (ltc_mweb_ext:
    /// litecoind, #2137 S3); null or mode none: the empty body as before.
    /// Set before the first getwork; it outlives this node.
    void set_mweb_ext(mweb_ext::MwebExtSource* ext) { m_mweb_ext = ext; }

    bool is_synced() const override {
        if (!m_chain.is_synced()) return false;
        if (m_utxo_ready && !m_utxo_ready()) return false;
        return true;
    }

private:
    HeaderChain& m_chain;
    Mempool&     m_pool;
    std::function<bool()> m_utxo_ready;  // coinbase maturity gate
    std::function<uint32_t()> m_coinbase_reserve;  // template budget (see set_coinbase_reserve_fn)
    std::function<uint32_t()> m_coinbase_sigops;   // the coinbase's legacy sigops (see set_coinbase_sigop_reserve_fn)
    bool         m_testnet;
    MWEBTracker* m_mweb_tracker{nullptr};
    mweb_ext::MwebExtSource* m_mweb_ext{nullptr};
    std::atomic<bool> m_template_tx_check_strict{true};
    ParentFillBudget m_fill_budget = ParentFillBudget::ltc();  // G2 LTC bucket
    std::atomic<bool> m_fill_budget_enabled{LTC_FILL_BUDGET_DEFAULT_ON};
};

} // namespace coin
} // namespace ltc