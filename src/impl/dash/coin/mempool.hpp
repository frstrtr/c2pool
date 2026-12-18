// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Phase C-MEMPOOL step 1: in-memory Dash mempool.
///
/// Adapted from src/impl/ltc/coin/mempool.hpp (~735 LOC) with these
/// Dash-specific simplifications:
///   - No segwit → no TX_WITH_WITNESS / TX_NO_WITNESS distinction; just
///     `pack(tx)` and `dash::coin::dash_txid()`.
///   - No weight calculation → just base_size = sizeof serialized tx.
///   - No wtxid index (BIP 152 v2 never reaches Dash; we already pin
///     CMPCTBLOCKS_VERSION=1 in Phase U).
///   - Special-tx (type 1-4 ProTx, type 5 CCbTx, type 6 quorum
///     commitment) are stored as opaque MutableTransaction blobs;
///     consumers (Phase C-PAY's state machine, future block-template
///     builder) decode their own way.
///
/// Step 1 SCOPE: storage layer + UTXO fee + LRU size-cap eviction +
/// confirm-eviction + double-spend conflict detection. All thread-safe
/// via single std::mutex.
///
/// Step 2 ADDS:
///   - Feerate-sorted index (m_feerate_index) maintained on add/remove
///   - get_sorted_txs_with_fees(max_bytes): highest-feerate-first
///     selection up to a byte cap, with stale-input guard. Phase
///     C-TEMPLATE prerequisite.
///   - recompute_unknown_fees(utxo): re-attempts fee computation for
///     entries marked fee_known=false (typically after a block
///     connect added their inputs to UTXO).
///
/// DEFERRED (later steps):
///   - BIP 35 mempool initial sync drain (step 3 — wire already in
///     p2p_node.hpp, no consumer yet)
///   - revalidate_inputs (evict txs whose inputs got spent without
///     us catching it via remove_for_block conflict path)
///   - Orphan-children removal after conflict eviction
///   - Lightweight summary API for the explorer/dashboard
///
/// ██ SOLE-INGESTION-PATH INVARIANT (audit N-A-BY-SOURCE-INVARIANT rows) ██
/// The ONLY path that feeds add_tx() in a live node is dashd-peer relay:
/// interfaces::Node::new_tx → wire_mempool_ingest (mempool_ingest.hpp) →
/// CoinStateMaintainer::on_mempool_tx → add_tx. Two whole ConnectBlock
/// reject classes are argued N-A on exactly this invariant
/// (DASH_CONNECTBLOCK_REJECT_SURFACE_AUDIT.md §6):
///   - bad-txns-nonfinal (BIP68/locktime): relay-admitted txs are final at
///     admission and finality is monotonic in height/MTP;
///   - mandatory-script-verify-flag (CheckInputScripts): relay-admitted txs
///     passed full script checks at every relaying dashd, and we never
///     mutate tx bytes.
/// If ANY other ingestion seam is ever added (RPC sendrawtransaction, local
/// wallet submission, cross-coin tx forward, BIP35 sync drain), those two
/// rows become GAPs: re-audit and add local finality + script checks BEFORE
/// wiring it. Do not silently add callers of add_tx().

#include "block.hpp"
#include "transaction.hpp"
#include "tx_version_rules.hpp"    // ContextualCheckTransaction (v23.1.9 bad-txns-version)
#include "utxo_adapter.hpp"
#include "vendor/providertx.hpp"  // B.8: ProTx payloads for block-connect eviction
#include "sigops.hpp"             // G2: bad-blk-sigops accounting during selection
#include "vendor/assetlock.hpp"   // DIP-0027 CAssetUnlockPayload (type-9 fee source)
#include "asset_lock_fold.hpp"    // check_asset_lock_tx: type-8 selection gate
#include "shared_collateral.hpp"  // Dash Core v24 shared-collateral template script
#include "vendor/mnhftx.hpp"      // MNHF signal (type 7): its zero fee needs no UTXO view
#include "vendor/bls_verify.hpp"  // opkey_to_basic: one point, one byte string (provider conflicts)
#include "islock_conflict.hpp"    // N2: verified-islock conflicts in an already-built body
#include "islock_store.hpp"       // InstantSend lock store + lock lifetime
#include "islock_persist.hpp"     // IslockRecord: the saved form of a held lock

#include <core/uint256.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/coin/utxo_view_cache.hpp>

#include <algorithm>             // get_summary(): feerate percentile sort (display-only)
#include <array>
#include <atomic>
#include <cmath>                 // block_min_fee_for_size: dashd CFeeRate::GetFee std::ceil
#include <functional>
#include <limits>               // add_inject: the default max_fee (no cap)
#include <cstdint>
#include <ctime>
#include <deque>
#include <map>
#include <memory>                // the compact-block extra ring holds shared txs
#include <random>                // unknown-input class: random eviction
#include <set>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace dash {
namespace coin {

/// The ProTx version of a type 1-4 tx (ProRegTx, ProUpServTx, ProUpRegTx,
/// ProUpRevTx) when its payload parses (parse_protx_payload: the exact layout
/// of a version this code knows, 1..3); nullopt for any other type and for a
/// payload that does not parse.
template <typename Tx>
inline std::optional<uint16_t> protx_payload_version(const Tx& tx)
{
    if (!tx_has_extra_payload(tx.version, tx.type)) return std::nullopt;
    const auto version_of = [&tx](auto p) -> std::optional<uint16_t> {
        if (!vendor::parse_protx_payload(tx.extra_payload, p)) return std::nullopt;
        return p.nVersion;
    };
    switch (tx.type) {
    case vendor::CProRegTx::SPECIALTX_TYPE:    return version_of(vendor::CProRegTx{});
    case vendor::CProUpServTx::SPECIALTX_TYPE: return version_of(vendor::CProUpServTx{});
    case vendor::CProUpRegTx::SPECIALTX_TYPE:  return version_of(vendor::CProUpRegTx{});
    case vendor::CProUpRevTx::SPECIALTX_TYPE:  return version_of(vendor::CProUpRevTx{});
    default:                                   return std::nullopt;
    }
}

/// A ProTx payload format valid before Dash Core v24: a type 1-4 tx whose
/// payload parses with ProTx version 1 or 2 (<= ProTxVersion::BASIC_BLS).
template <typename Tx>
inline bool is_legacy_format_protx(const Tx& tx)
{
    const auto v = protx_payload_version(tx);
    return v.has_value() && *v <= vendor::ProTxVersion::BASIC_BLS;
}

/// What the v24 provider opt-out (--embedded-include-v24-provider-txs=false)
/// holds among types 1-4, together with types 10-12: every type 1-4 tx that
/// is not in a legacy format. That is version 3 (ExtAddr; shared
/// registrations included), which Dash Core accepts only with v24 active
/// (specialtxman.cpp: nVersion > ProTxVersion::GetMax is bad-protx-version,
/// and GetMax is ExtAddr only with v24; protx_check.hpp max_version), and,
/// failing closed, any payload that does not parse.
template <typename Tx>
inline bool is_v24_opt_out_protx(const Tx& tx)
{
    return tx.type >= tx_type::PROVIDER_REGISTER && tx.type <= tx_type::PROVIDER_UPDATE_REVOKE
        && !is_legacy_format_protx(tx);
}

struct MempoolEntry {
    MutableTransaction tx;
    uint256  txid;
    uint32_t base_size{0};
    uint64_t fee{0};            // satoshi (computed from UTXO when available)
    // W5-B: PrioritiseTransaction-style fee delta (dashd mapDeltas /
    // CTxMemPoolEntry::GetModifiedFee). SCORING uses fee + fee_delta
    // (feerate index, ancestor aggregates, blockMinFeeRate gate — dashd's
    // nModFeesWithAncestors basis); ACCOUNTING (total_fees → coinbasevalue,
    // SelectedTx.fee) stays BASE fee, exactly dashd's split (miner.cpp
    // AddToBlock nFees += iter->GetFee()). Today's only writer is the
    // BLS-verified DSTX admission (+0.1 COIN, net_processing.cpp:3609);
    // 0 everywhere else = byte-identical ordering (modified == base).
    uint64_t fee_delta{0};
    bool     fee_known{false};
    // EXCLUSION-DISCIPLINE selection predicate (tx-serving reward-safety).
    // fee_known is TWO things: "priceable via the W5 UTXO fold" OR "a DSTX
    // whose fee was FORCED to 0 because the fold could not price it"
    // (add_tx_locked is_dstx branch). The forced case sets fee_known=true on
    // inputs the fold could NOT vouch for, so fee_known ⇏ inputs-proven-present
    // — unsafe to SELECT a template member on. fee_fold_proven is set ONLY by
    // compute_fee_locked success (every vin priced from our own UTXO view /
    // in-pool parent, in_sum >= out_sum, or an input-free type-9 with a
    // well-formed explicit-fee payload). It is the ONE bit that proves BOTH
    // invariant-1 "inputs available in our UTXO view" AND invariant-2 "fee is
    // fold-exact, never overstated". The template selector gates on THIS, never
    // on fee_known; fee_known stays the RELAY/index/stats predicate unchanged.
    bool     fee_fold_proven{false};
    // An input is in none of the coin sources (our view, the folds, the
    // pool): the entry is in the unknown-input class, which Dash Core keeps
    // in its orphanage (bounded in bytes, expired after 20 minutes).
    // unknown_slot is its index in Mempool::m_unknown_ids while it is.
    bool     inputs_unknown{false};
    uint32_t unknown_slot{0};
    // Legacy + P2SH sigop count, as Dash Core counts it for the mempool entry
    // (validation.cpp:1036 with consensus/tx_verify.cpp:149-161@v24.0.5,
    // standard flags, so P2SH counts). Set together with the fee by
    // compute_fee_locked, which resolves the coins the P2SH count reads; 0
    // while the fee is unpriced. Feeds the relay size (Mempool::policy_vsize).
    uint32_t sigops{0};
    time_t   time_added{0};
    // Stored result of the input-script check (Mempool::entry_scripts_ok_locked
    // is the one reader and writer, under the pool lock; mutable because
    // template selection is const). It stands for this tx, these script flags
    // and these scriptPubKeys only: script_verdict_spks is the hash of the
    // scriptPubKeys it was reached with, in input order and with their
    // lengths. An entry starts with `none`, and an input whose coin cannot be
    // resolved stores nothing.
    enum class ScriptVerdict : uint8_t { none, pass, fail };
    mutable ScriptVerdict script_verdict{ScriptVerdict::none};
    mutable uint32_t      script_verdict_flags{0};
    mutable uint256       script_verdict_spks;

    uint64_t modified_fee() const { return fee + fee_delta; }

    double feerate_satvb() const {
        return (fee_known && base_size > 0)
            ? static_cast<double>(fee) / base_size
            : 0.0;
    }
};

/// Deterministic block-template selection key. Sorts highest-feerate
/// first; ties broken by txid ascending. Byte-reproducible across
/// nodes/runs AND bit-for-bit conformant with dashcore BlockAssembler
/// ordering. dashcore CompareTxMemPoolEntryByAncestorFee compares two
/// entries by cross-multiplication of (fee, size) as doubles --
/// f1 = a.fee * b.size vs f2 = b.fee * a.size -- explicitly "avoid
/// division by rewriting (a/b > c/d) as (a*d > c*b)". A pre-divided
/// fee/base_size double rounds where the cross-multiply does not, so the
/// two representations can order a tie-pair differently. We therefore
/// carry (fee, base_size) and reproduce the exact double cross-multiply;
/// equal feerate is broken by GetHash()/txid ascending, as the oracle
/// does.
///
/// The persistent m_feerate_index keys FeeKey by an entry's STANDALONE
/// (fee, base_size). The block-template selector (get_sorted_txs_with_fees)
/// additionally reuses this exact comparator over the ANCESTOR-SCORE
/// (min-of-two) values — see anc_score_key / build_anc_state_locked — which
/// is precisely how dashd shares CompareTxMemPoolEntryByAncestorFee between
/// mapTx and mapModifiedTx (D1/D2). The struct and its operator< are
/// identical either way; only the (fee, size) fed in differ.
// dashcore CompareIteratorByHash / CTransaction::GetHash() tie-break order.
//
// The embedded uint256 is base_uint<256>, whose operator< delegates to
// CompareTo(): an ARITHMETIC limb comparison, most-significant 32-bit limb
// first. dashcore breaks every equal-feerate / equal-ancestor-count mining tie
// with CTxMemPool::CompareIteratorByHash, i.e. uint256::operator< ==
// base_blob::Compare == std::memcmp over the RAW (wire-serialized, little-
// endian) hash bytes, byte 0 first. Those two orders differ, so using the
// arithmetic operator< for the tie-break transposes adjacent equal-key txs vs
// dashd and diverges the block tx-merkle root (the tx-serving ordering
// residual). Reproduce dashd's memcmp exactly: compare the serialized bytes,
// byte 0 (limb 0 LSB) first. Extraction is by shift, so it is identical on any
// host endianness and matches the wire bytes dashd hashes.
inline bool txid_oracle_less(const uint256& a, const uint256& b)
{
    for (int i = 0; i < 32; ++i) {
        const uint8_t ba = static_cast<uint8_t>(a.pn[i >> 2] >> (8 * (i & 3)));
        const uint8_t bb = static_cast<uint8_t>(b.pn[i >> 2] >> (8 * (i & 3)));
        if (ba != bb) return ba < bb;
    }
    return false;
}

struct FeeKey {
    uint64_t fee;        // satoshi
    uint32_t base_size;  // serialized bytes (>0 for every indexed entry)
    uint256  txid;
    bool operator<(const FeeKey& o) const {
        // dashcore CompareTxMemPoolEntryByAncestorFee, division-free form.
        const double f1 = static_cast<double>(fee)   * o.base_size;
        const double f2 = static_cast<double>(o.fee) * base_size;
        if (f1 != f2) return f1 > f2;   // higher feerate first
        return txid_oracle_less(txid, o.txid);   // dashd GetHash() memcmp tie-break
    }
};

class Mempool {
public:
    // PR-C4 (embedded-fold-checkscripts): consensus-exact per-input script
    // verifier callback type. Args: (serialized tx bytes, input index, the
    // referenced coin scriptPubKey bytes, DASH consensus script flags). Returns
    // true iff the input scriptSig satisfies the scriptPubKey. Backed by
    // dash_scriptcheck.so (dashcore VerifyScript). POD-only so this header needs
    // no dashcore include.
    using ScriptCheckFn = std::function<bool(const std::vector<uint8_t>& tx_bytes,
                                             uint32_t nIn,
                                             const std::vector<uint8_t>& script_pubkey,
                                             uint32_t script_flags)>;
    // The same check over ALL inputs of one tx: (serialized tx bytes, the
    // scriptPubKey of every input in input order, script flags). True iff
    // every input satisfies its scriptPubKey. One call parses the tx once.
    using TxScriptCheckFn = std::function<bool(
        const std::vector<uint8_t>& tx_bytes,
        const std::vector<std::vector<uint8_t>>& script_pubkeys,
        uint32_t script_flags)>;
    static constexpr size_t DEFAULT_MAX_BYTES   = 300ULL * 1024 * 1024;
    static constexpr time_t DEFAULT_EXPIRY_SECS = 14 * 24 * 3600;

    // ── Pool limits ─────────────────────────────────────────────────────
    /// At most this many entries, priced and unknown-input alike. A new entry
    /// at the cap evicts by the byte-cap rule (oldest first).
    static constexpr size_t DEFAULT_MAX_ENTRIES = 200000;
    /// Dash Core MAX_STANDARD_TX_SIZE (policy/policy.h): a relayed or DSTX tx
    /// of this serialized size or more is refused "tx-size". The pin and
    /// inject lanes keep their own size gates.
    static constexpr size_t MAX_STANDARD_TX_SIZE = 100000;
    /// Dash Core's orphanage limits for the unknown-input class:
    /// DEFAULT_MAX_ORPHAN_TRANSACTIONS_SIZE (10 MB serialized),
    /// ORPHAN_TX_EXPIRE_TIME (20 min) and ORPHAN_TX_EXPIRE_INTERVAL (5 min,
    /// the sweep batching of TxOrphanage::LimitOrphans).
    static constexpr size_t  UNKNOWN_INPUTS_MAX_BYTES   = 10'000'000;
    static constexpr int64_t UNKNOWN_INPUTS_EXPIRE_SECS = 20 * 60;
    static constexpr int64_t UNKNOWN_INPUTS_SWEEP_SECS  = 5 * 60;
    /// Dash Core DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN: the ring of recent
    /// unknown-input and refused txs a compact block is matched against
    /// after the pool.
    static constexpr size_t EXTRA_TXN_RING = 100;
    /// Expired unknown-input txids kept to count expired_then_mined
    /// (telemetry only; the same 100 as the ring above).
    static constexpr size_t EXPIRED_TXID_RING = 100;

    /// dashd DEFAULT_BLOCK_MIN_TX_FEE (src/policy/policy.h:25) — the minimum
    /// ancestor-package feerate, in duffs per 1000 bytes, below which
    /// BlockAssembler::addPackageTxs stops adding transactions (miner.cpp:69,
    /// blockMinFeeRate = CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE)). This is the
    /// canonical dashd default: keeping it here makes the embedded selection
    /// terminate at the SAME floor as dashd's own miner out of the box.
    static constexpr int64_t DEFAULT_BLOCK_MIN_TX_FEE = 1000;

    /// Dash Core DEFAULT_MIN_RELAY_TX_FEE (policy/policy.h:49,
    /// kernel/mempool_options.h:54@v24.0.5): the default -minrelaytxfee, in
    /// duffs per 1000 bytes of relay size. A tx paying less is refused at
    /// admission (validation.cpp:1068-1072).
    static constexpr int64_t DEFAULT_MIN_RELAY_TX_FEE = 1000;

    /// Dash Core DEFAULT_BYTES_PER_SIGOP (policy/policy.h:37@v24.0.5): the
    /// default -bytespersigop, the bytes one sigop counts as in the relay size
    /// (policy_vsize).
    static constexpr uint32_t DEFAULT_BYTES_PER_SIGOP = 20;

    /// Dash Core DUST_RELAY_TX_FEE (policy/policy.h:47,
    /// kernel/mempool_options.h:55@v24.0.5): the default -dustrelayfee, in
    /// duffs per 1000 bytes. It defines the dust threshold of an output
    /// (dust_threshold): 546 duffs for P2PKH, 540 for P2SH.
    static constexpr int64_t DUST_RELAY_TX_FEE = 3000;

    /// Dash Core MAX_SCRIPT_SIZE (script/script.h:33@v24.0.5): a longer
    /// scriptPubKey is unspendable (script/script.h:534-537).
    static constexpr size_t MAX_SCRIPT_SIZE = 10000;

    /// dashd BlockAssembler MAX_CONSECUTIVE_FAILURES (src/node/miner.cpp:490):
    /// once this many packages in a row fail the byte/sigop caps AND the block
    /// is within 1000 bytes of full, addPackageTxs gives up scanning.
    static constexpr int64_t MAX_CONSECUTIVE_FAILURES = 1000;

    /// dashd WAIT_FOR_ISLOCK_TIMEOUT (src/chainlock/handler.cpp:35, 10min) —
    /// the IS/CL MINING-SAFETY HOLD. On mainnet (spork2 InstantSend + spork3
    /// RejectConflictingBlocks active) dashd's BlockAssembler REFUSES any
    /// package member with vins that is not islocked AND whose first-seen age
    /// is under this bound (TestPackageTransactions, miner.cpp:374-391 →
    /// ChainlockHandler::IsTxSafeForMining, handler.cpp:204-215). It is the
    /// miner-side defence against the islock-formation race: mine a tx whose
    /// outpoints then get islocked to a CONFLICTING spend and the won block
    /// dies conflict-tx-lock (validation.cpp). MempoolEntry::time_added is our
    /// txFirstSeenTime; a tx with a KNOWN islock (either lock store) is safe
    /// immediately, exactly dashd's IsLocked(txid) short-circuit.
    static constexpr time_t WAIT_FOR_ISLOCK_TIMEOUT_SECS = 600;

    /// c2pool-side LIVENESS GATE on the hold (NO dashd equivalent — dashd
    /// trusts its own islock db to be alive). Our islock knowledge rides the
    /// coin-P2P isdlock leg; if that leg goes dark (the qrinfo-#1077 silent-
    /// registry failure class) an armed hold would quietly hold EVERY young tx
    /// for 10 minutes — far WORSE template parity than no hold at all. So the
    /// hold is active only while an islock has been seen this recently; a dark
    /// feed degrades to the pre-hold include-immediately behaviour (reward-
    /// safe: the #1218 gbt-xcheck fails closed to dashd on any divergence
    /// while the fallback arm exists). Mainnet forms an islock for most txs,
    /// so a healthy feed ticks many times per block interval.
    static constexpr time_t ISLOCK_FEED_FRESH_SECS = 600;

    explicit Mempool(size_t max_bytes  = DEFAULT_MAX_BYTES,
                     time_t expiry_sec = DEFAULT_EXPIRY_SECS)
        : m_max_bytes(max_bytes)
        , m_expiry_sec(expiry_sec)
    {}

    Mempool(const Mempool&) = delete;
    Mempool& operator=(const Mempool&) = delete;

    void set_utxo(::core::coin::UTXOViewCache* u) { m_utxo.store(u); }

    /// What the chain's UTXO set can PROVE about one outpoint, for checks that
    /// may only DROP a tx on proof (sml_special_fold.hpp external-collateral
    /// check). The forward-built view is complete only for coins created since
    /// it started, so a miss there proves nothing; the at-tip full-history fold
    /// (fold_active: wired AND at the tip) is authoritative both ways.
    ///   Unspent — the coin exists unspent; `out` holds it.
    ///   Absent  — a block among the last kRecentSpentBlocks connected spent
    ///             it, or the at-tip fold proves no such unspent coin exists.
    ///   Unknown — neither source can decide (forward-view miss, no live fold).
    enum class CoinProof : uint8_t { Unknown, Unspent, Absent };
    /// How many connected blocks' spent outpoints prove_chain_coin remembers
    /// (recorded by remove_protx_conflicts_for_block), and the hard cap on
    /// outpoints held — the oldest blocks leave first. ~100 blocks is ~4 hours
    /// of mainnet: a ProRegTx relayed later than that by a lagging peer is
    /// not covered (see IMPL-NOTES S2).
    static constexpr size_t kRecentSpentBlocks       = 100;
    static constexpr size_t kRecentSpentMaxOutpoints = 200'000;
    /// Where a recorded block sits: its height and identity hash, so a chain
    /// switch can tell the blocks it disconnected from the ones still on the
    /// chain (islock_store.hpp).
    using ChainPos = ::dash::coin::ChainPos;
    /// Reorg undo for the spent ring: forget every recorded block that is no
    /// longer on the active chain (`active_hash_at(height)` differs from the
    /// recorded hash, or the height is above the new tip), and every block
    /// recorded without a position. With no lookup the whole ring is cleared:
    /// that only gives up proof (Unknown), it never refuses a valid ProRegTx.
    /// Per-outpoint counts keep an outpoint the surviving chain also spent.
    /// Returns the number of blocks forgotten. The lookup runs outside the
    /// pool lock (it reads the header chain, which has its own).
    size_t forget_chain_spends_off_chain(
        const std::function<std::optional<uint256>(uint32_t)>& active_hash_at)
    {
        std::vector<ChainPos> held;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& b : m_recent_chain_spend_blocks)
                if (b.pos) held.push_back(*b.pos);
        }
        std::set<std::pair<uint32_t, uint256>> on_chain;
        if (active_hash_at)
            for (const auto& p : held)
                if (const auto h = active_hash_at(p.height); h && *h == p.hash)
                    on_chain.emplace(p.height, p.hash);
        std::lock_guard<std::mutex> lock(m_mutex);
        size_t n = 0;
        for (auto it = m_recent_chain_spend_blocks.begin();
             it != m_recent_chain_spend_blocks.end();) {
            if (it->pos && on_chain.count({it->pos->height, it->pos->hash})) {
                ++it;
                continue;
            }
            it = drop_spend_block_locked(it);
            ++n;
        }
        return n;
    }
    /// Forget one recorded block (the live lane refused it: dashd rejects
    /// it, so its spends are not chain spends). Returns whether it was held.
    bool forget_chain_spends_of_block(const uint256& block_hash)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto it = m_recent_chain_spend_blocks.end();
             it != m_recent_chain_spend_blocks.begin();) {
            --it;
            if (it->pos && it->pos->hash == block_hash) {
                drop_spend_block_locked(it);
                return true;
            }
        }
        return false;
    }
    size_t recent_chain_spend_blocks() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_recent_chain_spend_blocks.size();
    }
    /// How many chain-coin proofs have been asked for (any answer). A
    /// diagnostic counter (and a KAT probe that a fold really consulted the
    /// chain-coin view); the folded-root memo keys on the recorded ANSWERS
    /// instead (ChainCoinRecorder below).
    uint64_t chain_coin_proofs() const
    {
        return m_chain_coin_proofs.load(std::memory_order_relaxed);
    }

    /// One prove_chain_coin answer: the outpoint asked, the proof, and the
    /// coin (Unspent only; a default coin otherwise).
    struct ChainCoinAnswer {
        ::core::coin::Outpoint op;
        CoinProof              proof{CoinProof::Unknown};
        ::core::coin::Coin     coin;
    };

    /// Records every prove_chain_coin answer given ON THIS THREAD while the
    /// recorder is alive (nested recorders restore the outer one).
    ///
    /// The P-2 folded-root memo (node_coin_state.hpp) needs it. Some provider
    /// txs make the fold ask the chain-coin view (a ProRegTx reusing an
    /// existing coin as its collateral; a ProUpRegTx, whose Dash Core check
    /// reads its masternode's collateral): the recent-spend ring, the UTXO view
    /// and the replay fold. Those move without a new tip or a list write, so
    /// the memo key alone cannot tell a stale root from a good one. Instead of
    /// tracking every way those three can change, the memo stores the answers
    /// the fold got and, on a hit, asks the same outpoints again
    /// (chain_coin_answers_unchanged): the fold is a function of the list
    /// state (keyed), the body (keyed) and these answers, so identical answers
    /// mean an identical root. Thread-local: selection on another thread asks
    /// the same view without landing in this record.
    class ChainCoinRecorder {
    public:
        explicit ChainCoinRecorder(std::vector<ChainCoinAnswer>& out)
            : m_prev(recorder_slot())
        {
            recorder_slot() = &out;
        }
        ~ChainCoinRecorder() { recorder_slot() = m_prev; }
        ChainCoinRecorder(const ChainCoinRecorder&) = delete;
        ChainCoinRecorder& operator=(const ChainCoinRecorder&) = delete;

    private:
        std::vector<ChainCoinAnswer>* m_prev;
    };

    /// Ask each recorded outpoint again; true iff every answer (proof, and for
    /// Unspent the whole coin) is the same as recorded. Not counted in
    /// chain_coin_proofs() and never recorded.
    bool chain_coin_answers_unchanged(const std::vector<ChainCoinAnswer>& answers) const
    {
        for (const auto& a : answers) {
            ::core::coin::Coin c;
            const CoinProof p = prove_chain_coin_uncounted(a.op, c);
            if (p != a.proof) return false;
            if (p == CoinProof::Unspent
                && !(c.value == a.coin.value
                     && c.scriptPubKey.m_data == a.coin.scriptPubKey.m_data
                     && c.height == a.coin.height
                     && c.coinbase == a.coin.coinbase
                     && c.pegout == a.coin.pegout))
                return false;
        }
        return true;
    }

    CoinProof prove_chain_coin(const ::core::coin::Outpoint& op,
                               ::core::coin::Coin& out) const
    {
        m_chain_coin_proofs.fetch_add(1, std::memory_order_relaxed);
        const CoinProof p = prove_chain_coin_uncounted(op, out);
        if (auto* rec = recorder_slot())
            rec->push_back(ChainCoinAnswer{op, p, p == CoinProof::Unspent ? out : ::core::coin::Coin{}});
        return p;
    }

private:
    static std::vector<ChainCoinAnswer>*& recorder_slot()
    {
        static thread_local std::vector<ChainCoinAnswer>* slot = nullptr;
        return slot;
    }

    CoinProof prove_chain_coin_uncounted(const ::core::coin::Outpoint& op,
                                         ::core::coin::Coin& out) const
    {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_recent_chain_spends.count({op.txid, op.index}))
                return CoinProof::Absent;
        }
        if (auto* utxo = m_utxo.load()) {
            ::core::coin::Coin c;
            // get_coin is true exactly for a coin the view holds (absence is an
            // erased or missing entry). Coin::is_spent() would also read a real
            // (value 0, empty script) coin as absent (VERIFY-S1 S2-3).
            if (utxo->get_coin(op, c)) { out = c; return CoinProof::Unspent; }
        }
        if (fold_active()) {
            ::core::coin::Coin c;
            if (fold_resolve(op, c)) { out = c; return CoinProof::Unspent; }
            return CoinProof::Absent;
        }
        return CoinProof::Unknown;
    }

public:
    /// blockmintxfee-equivalent knob (dashd -blockmintxfee / BlockAssembler
    /// Options::blockMinFeeRate, miner.cpp:100). Sets the min ancestor-package
    /// feerate in duffs/kB used by the blockMinFeeRate early-return in
    /// get_sorted_txs_with_fees. DEFAULT_BLOCK_MIN_TX_FEE (1000) matches
    /// canonical dashd; callers may lower it (e.g. 0 to disable the floor) or
    /// raise it. Locked because the selector reads it under m_mutex.
    void set_block_min_tx_fee(int64_t duff_per_k)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_block_min_tx_fee = duff_per_k;
    }
    int64_t block_min_tx_fee() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_block_min_tx_fee;
    }

    /// Dash Core v24 MIN_STANDARD_TX_SIZE (policy/policy.h, 65 bytes): a tx
    /// whose serialization is shorter is "tx-size-small" (CVE-2017-12842
    /// shape) and never accepted, relayed or mined by Core. 0 (default, unit
    /// tests) disables the rule; c2pool-dash arms 65. Applied at admission and
    /// again at selection (an entry that predates the knob never rides).
    void set_min_standard_tx_size(uint32_t bytes)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_min_standard_tx_size = bytes;
    }
    uint32_t min_standard_tx_size() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_min_standard_tx_size;
    }

    /// Dash Core -minrelaytxfee (node/mempool_args.cpp:60-66@v24.0.5), in
    /// duffs per 1000 bytes of relay size. Admission refuses a priced tx whose
    /// modified fee is below the fee for its relay size at this rate
    /// (fee_floor_refusal_locked). 0 (default, unit tests) disables the rule;
    /// c2pool-dash arms DEFAULT_MIN_RELAY_TX_FEE at startup.
    void set_min_relay_tx_fee(int64_t duff_per_k)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_min_relay_tx_fee = duff_per_k;
    }
    int64_t min_relay_tx_fee() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_min_relay_tx_fee;
    }
    /// Txs refused for the min relay fee: at admission, and when an entry
    /// admitted unpriced is priced (recompute_unknown_fees).
    uint64_t min_relay_fee_refusals() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_min_relay_fee_refusals;
    }

    /// Dash Core's relay size of a tx (policy/policy.cpp:214-217, as the
    /// mempool entry reads it, kernel/mempool_entry.h:142-145@v24.0.5): the
    /// serialized size, or its sigop count times the bytes per sigop when
    /// that is larger. Dash has no witness, so the serialized size is the
    /// whole tx, extra payload included (primitives/transaction.cpp:142-145).
    static uint64_t policy_vsize(uint32_t serialized_size, uint32_t sigops,
                                 uint32_t bytes_per_sigop = DEFAULT_BYTES_PER_SIGOP)
    {
        return std::max<uint64_t>(serialized_size,
                                  static_cast<uint64_t>(sigops) * bytes_per_sigop);
    }

    /// The fee Dash Core asks of `vsize` relay bytes at `duff_per_k`
    /// (policy/feerate.cpp:23-37@v24.0.5): rounded up, and at least 1 duff for
    /// a nonzero size at a positive rate.
    static int64_t min_relay_fee_for_vsize(int64_t duff_per_k, uint64_t vsize)
    {
        return block_min_fee_for_size(duff_per_k, vsize);
    }

    /// Dash Core -dustrelayfee (node/mempool_args.cpp:75-80@v24.0.5), in duffs
    /// per 1000 bytes. Admission refuses a tx with an output below its dust
    /// threshold at this rate (dust_output_locked). 0 (default, unit tests)
    /// makes every threshold 0, as -dustrelayfee=0 does in Core; c2pool-dash
    /// arms DUST_RELAY_TX_FEE at startup.
    void set_dust_relay_fee(int64_t duff_per_k)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_dust_relay_fee = duff_per_k;
    }
    int64_t dust_relay_fee() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_dust_relay_fee;
    }
    /// Txs refused at admission for a dust output.
    uint64_t dust_refusals() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_dust_refusals;
    }

    /// Dash Core's dust threshold of an output (policy/policy.cpp:29-45
    /// @v24.0.5): 0 for an unspendable scriptPubKey (OP_RETURN first, or longer
    /// than MAX_SCRIPT_SIZE, script/script.h:534-537); otherwise the fee at
    /// `duff_per_k` (rounded up, policy/feerate.cpp:23-37) for the serialized
    /// output (8-byte value, compact-size length, script) plus the 148 bytes
    /// of the input that would spend it. An output whose value is below it is
    /// dust (policy/policy.cpp:47-50).
    static int64_t dust_threshold(const std::vector<unsigned char>& script_pubkey,
                                  int64_t duff_per_k)
    {
        if ((!script_pubkey.empty() && script_pubkey[0] == 0x6a /* OP_RETURN */)
            || script_pubkey.size() > MAX_SCRIPT_SIZE)
            return 0;
        const uint64_t n = script_pubkey.size();
        const uint64_t len_bytes = n < 253 ? 1 : n <= 0xffff ? 3 : n <= 0xffffffffull ? 5 : 9;
        return block_min_fee_for_size(duff_per_k, 8 + len_bytes + n + 148);
    }

    /// Arm/disarm the IS/CL mining-safety hold. The caller (main_dash, off the
    /// coin-P2P SporkState on its io thread) pushes the spork2+spork3
    /// conjunction here — dashd's own gate: TestPackageTransactions skips the
    /// hold entirely when !RejectConflictingBlocks() || !IsInstantSendEnabled()
    /// (miner.cpp:382). Atomic because the selection path reads it from the
    /// serve executor. DEFAULT OFF so unit tests and un-wired callers keep the
    /// pre-hold selection behaviour bit-for-bit; even when armed, the hold
    /// additionally self-gates on isdlock-feed liveness (ISLOCK_FEED_FRESH_SECS).
    void set_instantsend_mining_hold(bool armed)
    {
        m_is_hold_armed.store(armed, std::memory_order_relaxed);
    }
    bool instantsend_mining_hold() const
    {
        return m_is_hold_armed.load(std::memory_order_relaxed);
    }

    /// Dash Core v24: DEPLOYMENT_V24 is active for the block after our tip, so
    /// admission applies Core v24's ContextualCheckTransaction type list and
    /// accepts the shared-masternode provider types 10-12 (Core's mempool
    /// accepts them from activation and rejects them as bad-txns-type before).
    /// The node sets it on every tip change (NodeCoinState::set_tip). Default
    /// off: the v23.1.9 list (0..9), unchanged.
    void set_v24_admission(bool active)
    {
        m_v24_admission.store(active, std::memory_order_relaxed);
    }
    bool v24_admission() const
    {
        return m_v24_admission.load(std::memory_order_relaxed);
    }

    /// A masternode at the chain tip, as the provider-tx admission rules
    /// read it (Dash Core m_dmnman.GetListAtChainTip().GetMN). `Unknown`: the
    /// node's list is not at the tip, so the list-dependent rules are skipped
    /// rather than guessed (the template fold still refuses a forbidden
    /// in-block pair); `Absent`: the list is at the tip and lacks it.
    enum class TipMn : uint8_t { Unknown, Absent, Listed };
    struct TipOperatorKey {
        TipMn state{TipMn::Unknown};
        std::array<uint8_t, vendor::BLS_PUBKEY_SIZE> key{};   ///< canonical basic bytes (Listed)
    };
    /// Wired by the node from its masternode list. It decides Dash Core's
    /// "masternode is not in the list" and "only one operator key change in
    /// the mempool" rules for ProUpRegTx, ProUpRevTx, ProUpShareTx and
    /// ProUpSharedRegTx at admission (txmempool.cpp existsProviderTxConflict,
    /// hasKeyChangeInMempool) and the same-key exemption of
    /// existsProviderTxCrossSchemeConflict. Unset: as Unknown.
    using TipOperatorKeyFn = std::function<TipOperatorKey(const uint256& protx)>;
    void set_tip_operator_key_fn(TipOperatorKeyFn fn)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_tip_opkey = std::move(fn);
    }

    /// ── PINNED-LOCAL-TX include gate (donation-dust consolidation lane) ────
    /// A pinned tx is an operator-supplied, externally-signed, ZERO-fee
    /// transaction that rides OUR OWN block template (relay rejects 0-fee, so
    /// self-mining is its only chain-ward path). A bad pinned tx would make
    /// the whole found block invalid — a lost block — so admission is checked
    /// against the live UTXO view on EVERY template build and the tx is
    /// EXCLUDED (never the template refused) on any failure:
    ///   * every input must exist unspent in our UTXO view;
    ///   * a coinbase-output input must be MATURE at the template height
    ///     (100 confs — donation outputs ARE coinbase outputs, so the newest
    ///     ones are immature for ~4.5 h after their block; the tx self-heals
    ///     into templates once they mature);
    ///   * inputs minus outputs must equal EXACTLY ZERO — this lane's
    ///     contract. Nonzero means the snapshot the tx was built from has
    ///     drifted (or the wrong tx was pinned); negative would be
    ///     consensus-invalid (bad-txns-in-belowout) outright.
    /// Once mined, the inputs leave the UTXO set and the gate excludes the tx
    /// forever after — no explicit "done" state is needed.
    enum class PinnedTxGate : uint8_t {
        Ok = 0,
        UtxoViewUnset,          // no UTXO view wired yet (cold start)
        InputMissingOrSpent,    // an input is not an unspent coin we know
        ImmatureCoinbaseInput,  // a coinbase-output input below 100 confs
        FeeNotZero,             // sum(in) - sum(out) != 0: snapshot drift
        TooLarge,               // serialized size exceeds the consensus cap
        SpecialTx,              // type != 0: never pinnable (see below)
    };
    /// Dash rejects an oversize transaction at CONSENSUS, not merely policy —
    /// CheckTransaction() returns "bad-txns-oversize", so a block carrying one
    /// is INVALID, not just non-standard. That distinction cost a real block:
    ///
    ///   2026-08-07 14:33:45  won block height=2517855 bytes=152889
    ///   2026-08-07 14:33:45  submit_block_hex result: "bad-txns-oversize"
    ///
    /// height 2517855 went to another miner. The pinned tx was 152258 bytes
    /// (1032 inputs). Every gate face we had — inputs unspent, coinbase
    /// maturity, fee exactly zero, no MN-collateral spend — PASSED. The tx was
    /// admissible by every rule we had thought to write, and unmineable.
    /// Confirmed independently against the daemon:
    ///   testmempoolaccept -> allowed=false reject-reason="bad-txns-oversize"
    ///
    /// A pin costs the WHOLE BLOCK when it is wrong, not just its own value.
    static constexpr size_t kMaxPinnedTxBytes = 100000;
    /// Cumulative cap across ALL pins in one template. Well under Dash's
    /// 2 MB block limit, because the pins are not the only thing in the block
    /// and a template we cannot mine is worth nothing.
    static constexpr size_t kMaxPinnedTotalBytes = 400000;
    /// Dash's consensus maximum serialized block size (DIP-0001, 2 MB).
    static constexpr size_t kMaxBlockBytes = 2000000;
    /// Headroom the pin splice refuses to touch: the 80-byte header, the
    /// tx-count varint, and a coinbase that carries the DIP-0004 payload plus
    /// every masternode/superblock/platform output. 100 KB is far more than any
    /// of those need; the point is that the number is CONSERVATIVE and named,
    /// not that it is tight.
    static constexpr size_t kBlockBytesReserve = 100000;
    /// THE BLOCK-LEVEL BUDGET. kMaxPinnedTotalBytes caps the pins against each
    /// OTHER; this caps them against what the template they are being appended
    /// to ALREADY holds. Without it a 400 KB pin set is admitted onto a dashd
    /// template that is already near 2 MB and the block is unmineable
    /// (bad-blk-length) -- the same class of loss as the 152258-byte pin that
    /// cost block 2517855, one level up.
    static constexpr size_t kMaxPinnedBlockBytes =
        kMaxBlockBytes - kBlockBytesReserve;
    static const char* pinned_gate_name(PinnedTxGate g) {
        switch (g) {
            case PinnedTxGate::Ok:                    return "ok";
            case PinnedTxGate::UtxoViewUnset:         return "utxo-view-unset";
            case PinnedTxGate::InputMissingOrSpent:   return "input-missing-or-spent";
            case PinnedTxGate::ImmatureCoinbaseInput: return "immature-coinbase-input";
            case PinnedTxGate::TooLarge:              return "tx-too-large";
            case PinnedTxGate::FeeNotZero:            return "fee-not-zero";
            case PinnedTxGate::SpecialTx:             return "special-tx-not-pinnable";
        }
        return "ok";
    }
    /// SECOND SOURCE for coin lookup (money-path, added 2026-08-07 after the
    /// production primary refused a valid pin). The embedded UTXO view is
    /// built forward from the height the node was started at, so coins older
    /// than that are simply ABSENT from it — the gate then reports
    /// input-missing-or-spent for inputs that are, in fact, perfectly unspent.
    ///
    /// This is NOT a relaxation. The gate still demands the same three facts —
    /// the coin exists, it is unspent, and its value is known so fee==0 can be
    /// COMPUTED rather than assumed — it just accepts a second authoritative
    /// place to learn them (the coin daemon's own UTXO set, when an RPC arm is
    /// wired). A pin whose inputs neither source can resolve is still refused.
    void set_external_coin_lookup(
        std::function<bool(const ::core::coin::Outpoint&, ::core::coin::Coin&)> fn)
    {
        m_external_coin_lookup = std::move(fn);
    }
    bool has_external_coin_lookup() const { return static_cast<bool>(m_external_coin_lookup); }

    /// PR-C1 (embedded-fold-live): wire the full-history replay UTXO fold as the
    /// LIVE serve-path input-pricing source. Consulted by compute_fee_locked ONLY
    /// after the forward UTXO view and every in-pool parent miss -- so a tx whose
    /// inputs predate the forward view (was permanently fee-unknown, template-
    /// excluded) is priced from a set proven byte-equal to dashd's and becomes
    /// fee_fold_proven. Set once at wiring time (before any template build).
    /// Unset (default) => byte-identical to master.
    void set_fold_coin_lookup(
        std::function<bool(const ::core::coin::Outpoint&, ::core::coin::Coin&)> fn)
    {
        m_fold_coin_lookup = std::move(fn);
    }
    bool has_fold_coin_lookup() const { return static_cast<bool>(m_fold_coin_lookup); }

    /// PR-C1 (embedded-fold-live) AT-TIP SERVING GUARD. The fold is a true
    /// tip-tracking view only while its cursor is caught up to the serve tip and
    /// chain-identical (FoldLiveController::at_tip). This predicate carries that
    /// answer into the mempool: the fold-input pricing/viability sources below
    /// are consulted ONLY when the gate is UNSET (no guard wired -- unit tests)
    /// or reports true. When it reports false (cold start, a gap in the live
    /// block feed, mid-reorg, or a stranded view) the fold is treated as absent
    /// and the tx stays fee-unknown -- byte-identical to master's exclusion, so
    /// a coin the fold has not yet advanced past can never price a template.
    void set_fold_at_tip_gate(std::function<bool()> fn)
    {
        m_fold_at_tip_gate = std::move(fn);
    }
    bool has_fold_at_tip_gate() const { return static_cast<bool>(m_fold_at_tip_gate); }

    // PR-C4 (embedded-fold-checkscripts): wire a consensus-exact
    // CheckInputScripts callback over the SAME at-tip fold view C1 prices from.
    // For each candidate served/admitted mempool tx, the template selector runs
    // this over EVERY input, once per entry and flag set (the verdict stays on
    // the entry, entry_scripts_ok_locked) -- resolving on every build the
    // referenced coin's scriptPubKey from
    // our own UTXO view / in-pool parent / the at-tip fold -- and EXCLUDES the tx
    // (fail-closed, whole package dropped) if any input's scriptSig does not
    // satisfy it, or the coin cannot be resolved at-tip. The callback is
    // dashcore's own VerifyScript (dash_scriptcheck.so, byte-identical
    // interpreter + secp256k1 ECDSA); flags are GetBlockScriptFlags at the
    // serving tip height (script_flags_for_height). Set once at wiring time
    // (main_dash.cpp) ONLY under --embedded-fold-checkscripts. UNSET (default)
    // => the selector skips the check entirely and is byte-identical to master.
    // Reward-safe: a script check can only DROP a tx from the template (lose its
    // fee), never inflate value or admit an invalid tx.
    // `all_inputs` is the same check in one call per tx; unset => the selector
    // calls `fn` per input. A new checker starts without stored verdicts.
    void set_script_check(ScriptCheckFn fn, TxScriptCheckFn all_inputs = {})
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_script_check    = std::move(fn);
        m_tx_script_check = std::move(all_inputs);
        for (auto& [id, e] : m_pool) e.script_verdict = MempoolEntry::ScriptVerdict::none;
    }
    bool has_script_check() const { return static_cast<bool>(m_script_check); }
    /// THIRD SOURCE for FEE PRICING + selection vin resolution (W5-A) — the
    /// graduated full-history UTXO fold (fold_fee_source.hpp). DELIBERATELY a
    /// separate slot from m_external_coin_lookup above: that slot is the
    /// dashd-RPC arm feeding ONLY pinned_tx_admissible, and routing the whole
    /// mempool's fee pricing through it would be an unflagged production
    /// behaviour change on every node with a pin armed. This slot is
    /// consulted ONLY when (a) the forward-built UTXOViewCache misses AND
    /// (b) the in-pool CPFP parent misses — i.e. precisely the "coin older
    /// than the replay horizon" class — and the installed fn (FoldFeeSource::
    /// lookup) itself answers nothing until the fold has GRADUATED
    /// (hash_serialized_2 byte-equal to dashd at the pinned anchor) and is
    /// live at the tip. Unset (every configuration without
    /// --embedded-utxo-fold-fees) = byte-identical behaviour.
    /// Set once at wiring time, before any template build, never mutated
    /// afterwards (same discipline as m_external_coin_lookup).
    void set_fee_coin_lookup(
        std::function<bool(const ::core::coin::Outpoint&, ::core::coin::Coin&)> fn)
    {
        m_fee_coin_lookup = std::move(fn);
    }
    bool has_fee_coin_lookup() const { return static_cast<bool>(m_fee_coin_lookup); }

    PinnedTxGate pinned_tx_admissible(const MutableTransaction& tx,
                                      uint32_t next_height) const {
        // SIZE FIRST. It is the cheapest check and the only one whose failure
        // is certain regardless of chain state — an oversize tx is invalid at
        // every height, against every UTXO view. Checking it before the 1032
        // coin lookups also stops us paying for a verdict we already know.
        if (::pack(tx).get_span().size() > kMaxPinnedTxBytes)
            return PinnedTxGate::TooLarge;
        // SPECIAL TXS NEVER PIN. A pin is appended to a template whose
        // coinbase is already built, and the selection gates (the type-8
        // CheckAssetLockTx port, the special-tx mask, the MN-list fold) never
        // see it. An asset lock (type 8) changes the CbTx creditPoolBalance the
        // coinbase commits to, so even a lock Dash Core accepts would make the
        // block invalid (bad-cbtx-assetlocked-amount), and an invalid one
        // (CheckAssetLockTx) is invalid on its own; ProTx types change the
        // committed MN-list root. The pin lane is plain zero-fee
        // consolidation: refuse every special tx by name. Chain-state
        // independent, so it runs before the coin lookups.
        if (tx.type != 0)
            return PinnedTxGate::SpecialTx;
        auto* utxo = m_utxo.load();
        if (utxo == nullptr && !m_external_coin_lookup)
            return PinnedTxGate::UtxoViewUnset;
        constexpr uint32_t kCoinbaseMaturity = 100;
        int64_t in_value = 0;
        for (const auto& vin : tx.vin) {
            ::core::coin::Coin coin;
            ::core::coin::Outpoint op{vin.prevout.hash, vin.prevout.index};
            // View: present == unspent (no is_spent() filter, VERIFY-S1 S2-3).
            bool found = utxo != nullptr && utxo->get_coin(op, coin);
            if (!found && m_external_coin_lookup) {
                coin = ::core::coin::Coin{};
                found = m_external_coin_lookup(op, coin) && !coin.is_spent();
            }
            if (!found)
                return PinnedTxGate::InputMissingOrSpent;
            if (coin.coinbase && next_height < coin.height + kCoinbaseMaturity)
                return PinnedTxGate::ImmatureCoinbaseInput;
            in_value += coin.value;
        }
        int64_t out_value = 0;
        for (const auto& vout : tx.vout) out_value += vout.value;
        if (in_value - out_value != 0) return PinnedTxGate::FeeNotZero;
        return PinnedTxGate::Ok;
    }

    // ── Mutation ────────────────────────────────────────────────────

    /// Add a transaction. Returns false if already known. When `utxo`
    /// is passed (or set_utxo was called), attempts fee computation;
    /// falls back to fee_known=false on missing-input.
    bool add_tx(const MutableTransaction& tx)
    {
        return add_tx(tx, m_utxo.load());
    }

    bool add_tx(const MutableTransaction& tx,
                ::core::coin::UTXOViewCache* utxo)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return add_tx_locked(tx, utxo, /*is_dstx=*/false);
    }

    /// TEST SEAM ONLY: admit WITHOUT the ContextualCheckTransaction gate, to
    /// model an entry that entered the pool before that gate existed (a node
    /// upgraded mid-flight) so the selector's belt can be pinned. Never called
    /// on a live path.
    bool add_tx_skipping_contextual_check_for_test(const MutableTransaction& tx)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return add_tx_locked(tx, m_utxo.load(), /*is_dstx=*/false,
                             /*contextual_check=*/false);
    }

    /// W5-B: dashd's DSTX prioritisation delta — PrioritiseTransaction(hash,
    /// COIN/10) fired by ValidateDSTX on every BLS-verified CoinJoin
    /// broadcast tx BEFORE mempool acceptance (net_processing.cpp:3609).
    static constexpr uint64_t DSTX_FEE_DELTA = 10'000'000;   // 0.1 COIN, duffs

    /// W5-B: admit a BLS-VERIFIED CoinJoin broadcast tx. ONLY caller is
    /// CoinStateMaintainer::on_new_dstx AFTER the operator-signature BLS gate
    /// passed (fail-closed; see the sole-ingestion-path invariant above —
    /// this is a second, explicitly-audited seam: structural validity was
    /// checked at the P2P handler, the tx is a protocol-forced denominated
    /// mixing tx, and finality/script arguments carry over from the same
    /// dashd-relay source).
    ///
    /// Mirrors dashd's ORDER exactly: the delta is recorded BEFORE admission
    /// (mapDeltas pre-dates and survives acceptance), then the tx is admitted
    /// with fee=0 when inputs are unpriceable — reward-SAFE because a DSTX's
    /// protocol shape (vin.size()==vout.size(), all-denominated outputs)
    /// forces fee≈0, and even a hostile signed nonzero-fee DSTX only makes
    /// total_fees UNDERSTATE ⇒ coinbase pays ≤ allowed ⇒ never an invalid
    /// block. If compute_fee_locked CAN price it, the computed base fee is
    /// kept. If the plain MSG_TX body arrived first (already pooled), the
    /// delta is applied RETROACTIVELY — we converge on dashd's STATE (the
    /// prioritised pool), not its message-order accident.
    bool add_dstx(const MutableTransaction& tx,
                  uint64_t fee_delta = DSTX_FEE_DELTA)
    {
        const uint256 txid = dash_txid(tx);
        std::lock_guard<std::mutex> lock(m_mutex);
        record_fee_delta_locked(txid, fee_delta);
        auto it = m_pool.find(txid);
        if (it != m_pool.end()) {
            // Retro-apply: re-key the feerate index under the new modified
            // fee (every index site keys FeeKey{modified_fee(), size, txid}).
            if (it->second.fee_delta != fee_delta) {
                if (it->second.fee_known)
                    m_feerate_index.erase(FeeKey{it->second.modified_fee(),
                                                 it->second.base_size, txid});
                it->second.fee_delta = fee_delta;
                if (it->second.fee_known)
                    m_feerate_index.insert(FeeKey{it->second.modified_fee(),
                                                  it->second.base_size, txid});
                LOG_INFO << "[MEMPOOL] dstx delta retro-applied txid="
                         << txid.GetHex().substr(0, 16)
                         << " delta=" << fee_delta;
            }
            return false;   // already known (same contract as add_tx)
        }
        return add_tx_locked(tx, m_utxo.load(), /*is_dstx=*/true);
    }

    // ── MINER/USER TX-INJECTION (#157, post-cut Tier-3, --embedded-tx-inject) ──
    /// The single consensus maximum an injected tx may occupy — mirrors the
    /// PIN lane's kMaxPinnedTxBytes (Dash rejects an oversize tx at CONSENSUS,
    /// "bad-txns-oversize"; that once cost block 2517855). Checked first in
    /// add_inject because it is the cheapest verdict and true against any
    /// chain state.
    static constexpr size_t kMaxInjectTxBytes = 100000;

    /// INJECTION PRIORITY DELTA (W5-B mapDeltas, dashd PrioritiseTransaction).
    /// An injected tx is prioritised by recording this delta, exactly the
    /// mechanism dashd uses for DSTX (+0.1 COIN) and MNHF-signal txs. It lifts
    /// the tx's MODIFIED fee so it sorts to the very top of the ancestor-score
    /// index AND clears the blockMinFeeRate floor even at base fee 0 — the tx
    /// is OFFERED FIRST, never guard-bypassed. 1000 DASH in duffs dominates any
    /// real mempool fee; INJECT_POOL_MAX_ENTRIES bounds how many can be pooled,
    /// keeping the modfee_wa ancestor aggregation far below uint64 overflow.
    ///
    /// REWARD-SAFE BY CONSTRUCTION: modified_fee() feeds ONLY scoring /
    /// ordering / the blockMinFeeRate gate (dashd nModFeesWithAncestors). The
    /// base `fee` that feeds total_fees → coinbasevalue / SelectedTx.fee is
    /// UNTOUCHED (see get_sorted_txs_with_fees total_fees += e->fee). A 0-fee
    /// inject therefore contributes exactly 0 to the coinbase, as any 0-fee
    /// body tx would — the delta cannot inflate a single duff of reward.
    static constexpr uint64_t INJECT_FEE_DELTA = 100'000'000'000ULL;   // 1000 DASH, duffs

    /// dashcore consensus/amount.h: MAX_MONEY = 21e6 * COIN (COIN = 1e8 duffs).
    /// MoneyRange(v) := 0 <= v <= MAX_MONEY — the exact CheckTransaction /
    /// GetValueOut value-range predicate (vendor/dashscript consensus/amount.h).
    static constexpr int64_t DASH_MAX_MONEY = 21'000'000LL * 100'000'000LL;
    static constexpr bool money_range(int64_t v) {
        return v >= 0 && v <= DASH_MAX_MONEY;
    }

    /// BIP68 relative-locktime opt-in sentinel (dashcore consensus/txinfo.h
    /// CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG). A vin whose nSequence has this
    /// bit CLEAR (and a tx of nVersion >= 2) opts into a relative time-lock.
    static constexpr uint32_t SEQUENCE_LOCKTIME_DISABLE_FLAG = 0x80000000u;

    /// Every add_inject refusal is NAMED (DEF3 discipline — no silent drops).
    enum class InjectGate : uint8_t {
        Ok = 0,
        TooLarge,            // serialized size > kMaxInjectTxBytes
        ScriptCheckUnarmed,  // has_script_check()==false — a NEW ingestion seam
                             // MUST script-verify (sole-ingestion-path invariant)
        AlreadyKnown,        // txid already in our pool
        AlreadyConfirmed,    // #125 own-output-present: the tx is already mined
        Unpriceable,         // inputs not present in our view/fold → fee not
                             // fold-proven → would be template-excluded silently
        Bip68Unsupported,    // GAP-1: nVersion>=2 with a BIP68 relative-lock input.
                             // The new ingestion seam breaks the sole-ingestion-
                             // path invariant's "relay-admitted txs are final at
                             // admission" premise (bad-txns-nonfinal). Full
                             // SequenceLocks is M2; until then FAIL-CLOSED.
        BadVoutRange,        // GAP-2: a vout value outside MoneyRange. Admitting
                             // it lets the uint64 cast in compute_fee wrap out_sum
                             // (INT64_MIN → huge) → inflated total_fees → the
                             // coinbase value moves → an invalid, reward-unsafe
                             // block (CheckTransaction bad-txns-vout-* / -txouttotal).
        BadVersionOrType,    // ContextualCheckTransaction (v23.1.9): unknown
                             // special type, or a negative nVersion
                             // (bad-txns-type / bad-txns-version).
        FeeAboveMax,         // S2: the priced fee exceeds the submitter's max_fee
                             // (a local operator submit defaults to 0: a fee-paying
                             // tx the operator did not ask for is refused).
        ScriptInvalid,       // S3a: an input's scriptSig fails dashcore VerifyScript
                             // at admission, or its scriptPubKey cannot be resolved.
        SpentShapedOutput,   // VERIFY-S2 Must-Fix 1: an output with value 0 and an
                             // empty scriptPubKey. Consensus-valid and a coin of the
                             // full set, but non-standard in dashd (IsStandardTx:
                             // scriptpubkey), which never relays or mines it; c2pool
                             // admits nothing dashd would refuse to relay here.
        BadAssetLock,        // a type-8 asset lock that fails CheckAssetLockTx
                             // (asset_lock_fold.hpp, Dash Core's reject reason).
                             // The selector would drop it anyway; refuse by name.
        Dust,                // an output below its dust threshold at -dustrelayfee
                             // (dust_output_locked; Dash Core reason "dust").
    };
    static const char* inject_gate_name(InjectGate g) {
        switch (g) {
            case InjectGate::Ok:                 return "ok";
            case InjectGate::TooLarge:           return "inject-oversize";
            case InjectGate::ScriptCheckUnarmed: return "inject-script-check-unarmed";
            case InjectGate::AlreadyKnown:       return "inject-already-known";
            case InjectGate::AlreadyConfirmed:   return "inject-already-confirmed";
            case InjectGate::Unpriceable:        return "inject-unpriceable";
            case InjectGate::Bip68Unsupported:   return "inject-bip68-unsupported";
            case InjectGate::BadVoutRange:       return "inject-bad-txns-vout-range";
            case InjectGate::BadVersionOrType:   return "inject-bad-txns-version-or-type";
            case InjectGate::FeeAboveMax:        return "inject-fee-above-max";
            case InjectGate::ScriptInvalid:      return "inject-script-invalid";
            case InjectGate::SpentShapedOutput:  return "inject-spent-shaped-output";
            case InjectGate::BadAssetLock:       return "inject-bad-assetlocktx";
            case InjectGate::Dust:               return "inject-dust";
        }
        return "inject-unknown";
    }

    /// Admit an INJECTED transaction into the mempool with priority.
    ///
    /// An inject rides the SAME add_tx path and the SAME selector as any other
    /// mempool tx — the topology (G1), double-spend (`consumed`), script
    /// (CheckInputScripts), finality (IsFinalTx), sigop (G2), coinbase-maturity
    /// (G3) and islock (G4) guards in get_sorted_txs_with_fees all run over it
    /// UNCHANGED. Priority = the tx is OFFERED FIRST (a large mapDeltas delta
    /// so it out-sorts the fee market and clears the min-fee floor); it is NOT
    /// a guard bypass. An invalid inject is DROPPED by the selector, never
    /// served — its only effect is having occupied a pool slot.
    ///
    /// This is a new ingestion seam, so per the sole-ingestion-path invariant
    /// at the top of this header it REFUSES unless the consensus-exact
    /// CheckInputScripts callback is wired (has_script_check()); the selector
    /// then script-verifies it, and IsFinalTx runs when the caller passes a
    /// non-zero lock_time_cutoff (the embedded GBT always does). An inject
    /// whose inputs cannot be fold-priced is REFUSED here BY NAME (never left
    /// in the pool to be silently template-excluded).
    ///
    /// S2: `max_fee` caps the priced fee (inject-fee-above-max); the library
    /// default is no cap, the operator entry points (main_dash: the hex file
    /// loader, the loopback HTTP submit) pass 0 unless told otherwise. S3a:
    /// after pricing, every input is script-verified once at admission with
    /// the full buried flag set (script_flags_for_height(0)); a failure, or an
    /// input whose scriptPubKey no at-tip source resolves, refuses by name
    /// (inject-script-invalid). The selector checks it again at the first
    /// build, with the serving height's flags (the belt).
    ///
    /// Caller holds no lock. Returns a named InjectGate verdict.
    InjectGate add_inject(const MutableTransaction& tx,
                          uint64_t max_fee = std::numeric_limits<uint64_t>::max()) {
        std::lock_guard<std::mutex> lock(m_mutex);
        // (1) .. (2b): the chain-state-independent checks (inject_shape_gate_locked).
        if (const auto g = inject_shape_gate_locked(tx))
            return *g;
        const uint256 txid = dash_txid(tx);
        // (3) dedup against our own pool.
        if (m_pool.count(txid))
            return InjectGate::AlreadyKnown;
        // (4) record the priority delta BEFORE admission — dashd mapDeltas
        //     order (the delta pre-dates and survives acceptance; add_tx_locked
        //     picks it up into entry.fee_delta). REWARD-SAFE: scoring-only.
        record_fee_delta_locked(txid, INJECT_FEE_DELTA);
        // (5) admit through the SAME path as any tx (runs the #125
        //     already-confirmed reject). A false return here, after the pool
        //     dedup above, is the own-output-present (already-mined) case.
        if (!add_tx_locked(tx, m_utxo.load(), /*is_dstx=*/false,
                           /*contextual_check=*/true, /*relay_policy=*/false)) {
            m_fee_deltas.erase(txid);            // undo the speculative delta
            return InjectGate::AlreadyConfirmed;
        }
        // (6) the tx MUST be fold-priced (inputs present, in_sum >= out_sum) or
        //     the selector's fee_fold_proven gate would silently exclude it.
        //     Refuse by name and roll back rather than leave a dead entry.
        auto it = m_pool.find(txid);
        if (it == m_pool.end() || !it->second.fee_fold_proven) {
            remove_tx_locked(txid);
            m_fee_deltas.erase(txid);
            return InjectGate::Unpriceable;
        }
        // (7) S2 fee ceiling: the coinbase moves by exactly this fee.
        if (it->second.fee > max_fee) {
            LOG_WARNING << "[MEMPOOL] inject refused txid=" << txid.GetHex().substr(0, 16)
                        << " fee=" << it->second.fee << " > max_fee=" << max_fee
                        << " (inject-fee-above-max)";
            remove_tx_locked(txid);
            m_fee_deltas.erase(txid);
            return InjectGate::FeeAboveMax;
        }
        // (8) S3a admission-time script verify (consensus-exact, every input).
        {
            uint32_t vi = 0;
            bool resolved = true;
            if (!inject_scripts_ok_locked(tx, vi, resolved)) {
                LOG_WARNING << "[MEMPOOL] inject refused txid=" << txid.GetHex().substr(0, 16)
                            << " input " << vi << (resolved ? " fails VerifyScript"
                                                            : " has no resolvable scriptPubKey")
                            << " (inject-script-invalid)";
                remove_tx_locked(txid);
                m_fee_deltas.erase(txid);
                return InjectGate::ScriptInvalid;
            }
        }
        LOG_INFO << "[MEMPOOL] inject admitted txid=" << txid.GetHex().substr(0, 16)
                 << " base_fee=" << it->second.fee << " max_fee=" << max_fee
                 << " scripts=ok prioritised (delta=" << INJECT_FEE_DELTA << " duffs, scoring-only)";
        return InjectGate::Ok;
    }

    /// Which of `ops` a pool entry spends, each with the spending txid (one
    /// pair per spender, in pool order). Read-only, any thread. Every entry's
    /// inputs are read: m_spent_outputs keeps one spender per outpoint and
    /// loses the outpoint when one of two pool txs spending it leaves. Used by
    /// GET /api/utxo/scan (mempool_spent).
    std::vector<std::pair<::core::coin::Outpoint, uint256>>
    pool_spenders(const std::vector<::core::coin::Outpoint>& ops) const {
        std::vector<std::pair<::core::coin::Outpoint, uint256>> out;
        if (ops.empty()) return out;
        std::vector<std::pair<uint256, uint32_t>> want;
        want.reserve(ops.size());
        for (const auto& op : ops) want.emplace_back(op.txid, op.index);
        std::sort(want.begin(), want.end());
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& [txid, e] : m_pool)
            for (const auto& vin : e.tx.vin)
                if (std::binary_search(want.begin(), want.end(),
                                       std::make_pair(vin.prevout.hash, vin.prevout.index)))
                    out.emplace_back(::core::coin::Outpoint(vin.prevout.hash, vin.prevout.index), txid);
        return out;
    }

    /// The injects in the pool (the txids carrying INJECT_FEE_DELTA), for the
    /// per-build RIDES / HELD lines.
    std::vector<uint256> inject_txids_in_pool() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<uint256> out;
        for (const auto& [txid, delta] : m_fee_deltas)
            if (delta == static_cast<decltype(delta)>(INJECT_FEE_DELTA) && m_pool.count(txid))
                out.push_back(txid);
        return out;
    }

    // ── Confirmed injects, kept for a rewind (VERIFY-S2 S-2) ──────────────
    /// c2pool has no DisconnectedBlockTransactions: a tx a rewound block had
    /// confirmed is not put back by itself, and dashd peers do not relay a
    /// zero-fee inject back to us, so our node may hold its only copy. The
    /// full set's lane hands every connected block here before
    /// remove_for_block; the injects it confirms are kept (body and fee) for
    /// as many blocks as a rewind can reach (the undo keep), bounded in bytes.
    static constexpr uint32_t kConfirmedInjectDepth = DASH_MIN_BLOCKS_TO_KEEP;
    static constexpr size_t   kMaxConfirmedInjectBytes = 4 * kMaxPinnedTotalBytes;

    /// Keep the injects `block` (at `height`) confirms. Call before
    /// remove_for_block(block), while they are still pool entries. Entries at
    /// `height` or above (a branch no rewind went through) are dropped first.
    void remember_confirmed_injects(const dash::coin::BlockType& block, uint32_t height) {
        std::lock_guard<std::mutex> lock(m_mutex);
        while (!m_confirmed_injects.empty() && m_confirmed_injects.back().height >= height)
            pop_confirmed_inject_locked(/*front=*/false);
        for (const auto& tx : block.m_txs) {
            const uint256 txid = dash_txid(tx);
            auto d = m_fee_deltas.find(txid);
            auto it = m_pool.find(txid);
            if (d == m_fee_deltas.end() || it == m_pool.end() || d->second != INJECT_FEE_DELTA)
                continue;
            ConfirmedInject c;
            c.height = height;
            c.txid = txid;
            c.tx = it->second.tx;
            c.fee = it->second.fee;
            c.bytes = it->second.base_size;
            m_confirmed_inject_bytes += c.bytes;
            m_confirmed_injects.push_back(std::move(c));
        }
        while (!m_confirmed_injects.empty() &&
               (m_confirmed_injects.front().height + kConfirmedInjectDepth < height ||
                m_confirmed_inject_bytes > kMaxConfirmedInjectBytes))
            pop_confirmed_inject_locked(/*front=*/true);
    }

    struct InjectReadmit {
        std::vector<uint256> readmitted;
        std::vector<std::pair<uint256, InjectGate>> refused;
        std::vector<uint256> not_wanted;   // the inject ledger no longer tracks it
    };

    /// Whether a confirmed inject a rewind would put back is still wanted
    /// (VERIFY-S2b S-B). NodeCoinState wires its inject ledger: an inject whose
    /// expiry_height the tip passed was reaped from it, and would otherwise
    /// come back untracked and never expire. Unset (a bare mempool): wanted.
    using InjectWantedFn = std::function<bool(const uint256& txid)>;
    void set_inject_still_wanted_fn(InjectWantedFn fn) { m_inject_still_wanted = std::move(fn); }

    /// A rewind disconnected every block from `from_height` up: the injects
    /// they confirmed go back through add_inject (the normal admission gate,
    /// max_fee = the fee each was confirmed with), lowest height first so a
    /// parent is back before its child. Each one leaves the kept list.
    InjectReadmit readmit_disconnected_injects(uint32_t from_height) {
        std::vector<ConfirmedInject> back;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            while (!m_confirmed_injects.empty() && m_confirmed_injects.back().height >= from_height) {
                back.push_back(m_confirmed_injects.back());
                pop_confirmed_inject_locked(/*front=*/false);
            }
        }
        InjectReadmit r;
        for (auto it = back.rbegin(); it != back.rend(); ++it) {
            if (m_inject_still_wanted && !m_inject_still_wanted(it->txid)) {
                r.not_wanted.push_back(it->txid);
                continue;
            }
            const InjectGate g = add_inject(it->tx, it->fee);
            if (g == InjectGate::Ok || g == InjectGate::AlreadyKnown)
                r.readmitted.push_back(it->txid);
            else
                r.refused.emplace_back(it->txid, g);
        }
        return r;
    }

    /// The FIFO bound of the prioritisation deltas (MAX_FEE_DELTAS), for KATs.
    static constexpr size_t fee_delta_cap() { return MAX_FEE_DELTAS; }

    /// How many confirmed injects are kept (diagnostics, KATs).
    size_t confirmed_injects_kept() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_confirmed_injects.size();
    }

    // ── Inject dry run (POST /api/tx-inject/validate, c2wallet N3) ─────────
    /// One input of a dry-run tx as the pool resolves it: the forward/full
    /// view, an in-pool parent, the at-tip fold, the fee fold (the order
    /// compute_fee_locked prices in).
    struct InjectInput {
        ::core::coin::Outpoint op;
        bool        resolved{false};
        const char* source{"none"};   // "utxo" | "mempool" | "fold" | "fee-fold" | "none"
        int64_t     value{0};
        uint32_t    height{0};        // 0 for "mempool": unconfirmed
        bool        coinbase{false};
        std::optional<uint256> pool_spender;   // another pool tx spending the same coin
    };
    struct InjectDryRun {
        InjectGate gate{InjectGate::Ok};
        uint256    txid;
        bool       priced{false};     // every input resolved and in >= out
        uint64_t   fee{0};
        std::optional<uint32_t> script_failed_input;   // gate ScriptInvalid: the first failing input
        std::vector<InjectInput> inputs;
    };

    /// add_inject's verdict for `tx` against the pool as it is now, with
    /// NOTHING changed: the same checks in the same order (the shape checks,
    /// dedup, add_tx_locked's #125 already-confirmed check, pricing, max_fee,
    /// the admission script verify), but the tx is priced on a scratch entry
    /// and never inserted, no fee delta is recorded, nothing is logged as
    /// admitted. It also reports every input's coin and any other pool tx
    /// spending it (add_inject admits such a conflict; the selector then
    /// keeps one of the two). The one thing it cannot see: a real admission
    /// into a FULL pool first evicts the oldest entries, which could include
    /// an in-pool parent of `tx`.
    InjectDryRun validate_inject(const MutableTransaction& tx,
                                 uint64_t max_fee = std::numeric_limits<uint64_t>::max()) {
        InjectDryRun r;
        r.txid = dash_txid(tx);
        std::lock_guard<std::mutex> lock(m_mutex);
        auto* utxo = m_utxo.load();
        std::map<std::pair<uint256, uint32_t>, size_t> index;
        for (const auto& vin : tx.vin) {
            InjectInput in;
            in.op = ::core::coin::Outpoint(vin.prevout.hash, vin.prevout.index);
            ::core::coin::Coin c;
            if (utxo && utxo->get_coin(in.op, c)) {
                in.source = "utxo";
            } else if (auto pit = m_pool.find(in.op.txid);
                       pit != m_pool.end() && in.op.index < pit->second.tx.vout.size()) {
                in.source = "mempool";
                c = ::core::coin::Coin(pit->second.tx.vout[in.op.index].value,
                                       pit->second.tx.vout[in.op.index].scriptPubKey, 0, false);
            } else if (fold_resolve(in.op, c)) {
                in.source = "fold";
            } else if (m_fee_coin_lookup && m_fee_coin_lookup(in.op, c) && !c.is_spent()) {
                in.source = "fee-fold";
            }
            in.resolved = std::string(in.source) != "none";
            if (in.resolved) {
                in.value = c.value;
                in.height = c.height;
                in.coinbase = c.coinbase;
            }
            index.emplace(std::make_pair(in.op.txid, in.op.index), r.inputs.size());
            r.inputs.push_back(in);
        }
        for (const auto& [txid, e] : m_pool) {
            if (txid == r.txid) continue;
            for (const auto& vin : e.tx.vin) {
                auto it = index.find(std::make_pair(vin.prevout.hash, vin.prevout.index));
                if (it != index.end() && !r.inputs[it->second].pool_spender)
                    r.inputs[it->second].pool_spender = txid;
            }
        }
        // (1) .. (2b)
        if (const auto g = inject_shape_gate_locked(tx)) { r.gate = *g; return r; }
        // (3) dedup
        if (m_pool.count(r.txid)) { r.gate = InjectGate::AlreadyKnown; return r; }
        // (5) add_tx_locked: its contextual, spent-shaped and dust refusals
        //     are in the shape gate above; what is left is the #125 check.
        if (own_output_already_a_coin_locked(tx, r.txid, utxo)) {
            r.gate = InjectGate::AlreadyConfirmed;
            return r;
        }
        // (6) priced on a scratch entry (compute_fee_locked writes only it).
        MempoolEntry scratch;
        scratch.tx = tx;
        scratch.txid = r.txid;
        compute_fee_locked(scratch, utxo);
        r.priced = scratch.fee_fold_proven;
        r.fee = scratch.fee;
        if (!scratch.fee_fold_proven) { r.gate = InjectGate::Unpriceable; return r; }
        // (7)
        if (scratch.fee > max_fee) { r.gate = InjectGate::FeeAboveMax; return r; }
        // (8)
        uint32_t vi = 0;
        bool resolved = true;
        if (!inject_scripts_ok_locked(tx, vi, resolved)) {
            r.gate = InjectGate::ScriptInvalid;
            r.script_failed_input = vi;
            return r;
        }
        r.gate = InjectGate::Ok;
        return r;
    }

private:
    /// CheckSharedCollateralTemplateOutputs for one tx: every output paying
    /// the template is the collateral output of this tx's own shared
    /// registration (internal collateral, at exactly that index).
    static bool is_shared_registration_collateral_only(const MutableTransaction& tx)
    {
        if (!tx_has_extra_payload(tx.version, tx.type) || tx.type != vendor::CProRegTx::SPECIALTX_TYPE) return false;
        vendor::CProRegTx p;
        if (!vendor::decode_special_payload(tx.extra_payload, p) || !p.IsShared()
            || !p.collateralOutpoint.hash.IsNull())
            return false;
        for (uint32_t i = 0; i < tx.vout.size(); ++i)
            if (is_shared_collateral_script(tx.vout[i].scriptPubKey.m_data) && i != p.collateralOutpoint.index)
                return false;
        return true;
    }

    // ── Dash Core provider-tx references (txmempool.cpp mapProTxRefs and the
    // per-type unique-property maps), derived from a pool tx's payload. ──
    struct ProviderRef {
        uint256  txid;
        uint16_t type{0};
        uint256  mn;                               ///< the masternode it names (a ProRegTx: itself)
        std::optional<std::array<uint8_t, vendor::BLS_PUBKEY_SIZE>> opkey_basic;   ///< types 1, 3, 12
        bool     opkey_wire_legacy{false};         ///< the payload encodes it in the legacy scheme
        uint160  voting;                           ///< type 12
        std::optional<uint160> reward_key;         ///< type 11: the P2PKH/P2PK key its reward pays
    };

    /// ExtractDestination(script) == PKHash(key): the key a P2PKH or P2PK
    /// script pays, else nullopt.
    static std::optional<uint160> paid_key_of(const std::vector<unsigned char>& s)
    {
        uint160 id;
        if (s.size() == 25 && s[0] == 0x76 && s[1] == 0xa9 && s[2] == 0x14 && s[23] == 0x88 && s[24] == 0xac) {
            std::copy(s.begin() + 3, s.begin() + 23, id.data());
            return id;
        }
        const bool p2pk33 = s.size() == 35 && s[0] == 33 && (s[1] == 0x02 || s[1] == 0x03) && s[34] == 0xac;
        const bool p2pk65 = s.size() == 67 && s[0] == 65 && s[1] == 0x04 && s[66] == 0xac;
        if (p2pk33 || p2pk65) {
            CHash160()
                .Write(std::span<const unsigned char>(s.data() + 1, s.size() - 2))
                .Finalize(std::span<unsigned char>(id.data(), 20));
            return id;
        }
        return std::nullopt;
    }

    static std::optional<ProviderRef> provider_ref_of(const MutableTransaction& tx, const uint256& txid)
    {
        if (!tx_has_extra_payload(tx.version, tx.type)) return std::nullopt;
        ProviderRef r;
        r.txid = txid;
        r.type = tx.type;
        switch (tx.type) {
        case vendor::CProRegTx::SPECIALTX_TYPE: {
            vendor::CProRegTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return std::nullopt;
            r.mn = txid;
            r.opkey_wire_legacy = p.nVersion < vendor::ProTxVersion::BASIC_BLS;
            r.opkey_basic = vendor::opkey_to_basic(p.pubKeyOperator, r.opkey_wire_legacy);
            return r;
        }
        case vendor::CProUpServTx::SPECIALTX_TYPE: {
            vendor::CProUpServTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return std::nullopt;
            r.mn = p.proTxHash;
            return r;
        }
        case vendor::CProUpRegTx::SPECIALTX_TYPE: {
            vendor::CProUpRegTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return std::nullopt;
            r.mn = p.proTxHash;
            r.opkey_wire_legacy = p.nVersion < vendor::ProTxVersion::BASIC_BLS;
            r.opkey_basic = vendor::opkey_to_basic(p.pubKeyOperator, r.opkey_wire_legacy);
            return r;
        }
        case vendor::CProUpRevTx::SPECIALTX_TYPE: {
            vendor::CProUpRevTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return std::nullopt;
            r.mn = p.proTxHash;
            return r;
        }
        case vendor::CProDisTx::SPECIALTX_TYPE: {
            vendor::CProDisTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return std::nullopt;
            r.mn = p.proTxHash;
            return r;
        }
        case vendor::CProUpShareTx::SPECIALTX_TYPE: {
            vendor::CProUpShareTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return std::nullopt;
            r.mn = p.proTxHash;
            r.reward_key = paid_key_of(p.scriptReward.m_data);
            return r;
        }
        case vendor::CProUpSharedRegTx::SPECIALTX_TYPE: {
            vendor::CProUpSharedRegTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return std::nullopt;
            r.mn = p.proTxHash;
            r.opkey_wire_legacy = false;   // always the basic scheme
            r.opkey_basic = vendor::opkey_to_basic(p.pubKeyOperator, false);
            r.voting = p.keyIDVoting;
            return r;
        }
        default:
            return std::nullopt;
        }
    }

    TipOperatorKey tip_mn_locked(const uint256& protx) const
    {
        return m_tip_opkey ? m_tip_opkey(protx) : TipOperatorKey{};
    }

    /// CTxMemPoolEntry::isKeyChangeProTx (txmempool.cpp addUncheckedProTx): a
    /// ProUpRegTx / ProUpSharedRegTx with a key other than the tip's, a
    /// ProUpRevTx of a masternode holding a key. Core fixes it at admission;
    /// this reads the tip now (a pending update whose key the chain has since
    /// changed was evicted by rule 4 of remove_protx_conflicts_for_block).
    bool is_key_change_locked(const ProviderRef& r) const
    {
        if (r.type != vendor::CProUpRegTx::SPECIALTX_TYPE && r.type != vendor::CProUpRevTx::SPECIALTX_TYPE
            && r.type != vendor::CProUpSharedRegTx::SPECIALTX_TYPE)
            return false;
        const TipOperatorKey tip = tip_mn_locked(r.mn);
        if (tip.state != TipMn::Listed) return false;
        if (r.type == vendor::CProUpRevTx::SPECIALTX_TYPE)
            return std::any_of(tip.key.begin(), tip.key.end(), [](uint8_t b) { return b != 0; });
        return r.opkey_basic && *r.opkey_basic != tip.key;
    }

    /// Dash Core v24 admission conflicts (validation.cpp PreChecks ->
    /// existsProviderTxConflict, then existsProviderTxCrossSchemeConflict;
    /// "protx-dup") for the masternode-share types and every pair they form
    /// with the older provider types:
    ///   * ProUpRegTx, ProUpRevTx, ProUpShareTx, ProUpSharedRegTx(X): X is
    ///     not in the list at the tip; a key change while another key change
    ///     of X is pending (not ProUpShareTx: it never changes the key);
    ///   * ProUpSharedRegTx(X): a pending ProUpShareTx(X) whose reward pays
    ///     the new voting key;
    ///   * ProUpShareTx(X): a pending ProUpSharedRegTx(X) whose voting key the
    ///     new reward pays;
    ///   * ProRegTx / ProUpRegTx / ProUpSharedRegTx where one side of the pair
    ///     is a ProUpSharedRegTx: both claim the same operator key under the
    ///     same encoding, or under the other encoding of the same point unless
    ///     the pending one is the same masternode's own registrar update or
    ///     the incoming update keeps the key the masternode holds.
    ///   * ProUpServTx: an unconfirmed ancestor changes an operator key, or
    ///     is an MNHF signal, an asset lock or an asset unlock
    ///     (IsUnorderableServiceUpdate).
    /// With the list not at the tip (TipMn::Unknown) the list-dependent rules
    /// are skipped; the template fold still refuses a forbidden pair inside
    /// one block. The ProRegTx/ProUpRegTx pairs among themselves stay with
    /// the template fold, as before v24.
    std::optional<std::string> provider_admission_conflict_locked(const MutableTransaction& tx,
                                                                  const uint256& txid) const
    {
        const uint16_t t = tx.type;
        constexpr uint16_t kReg = vendor::CProRegTx::SPECIALTX_TYPE;
        constexpr uint16_t kUpReg = vendor::CProUpRegTx::SPECIALTX_TYPE;
        constexpr uint16_t kUpRev = vendor::CProUpRevTx::SPECIALTX_TYPE;
        constexpr uint16_t kUpShare = vendor::CProUpShareTx::SPECIALTX_TYPE;
        constexpr uint16_t kUpSharedReg = vendor::CProUpSharedRegTx::SPECIALTX_TYPE;
        constexpr uint16_t kUpServ = vendor::CProUpServTx::SPECIALTX_TYPE;
        if (t == kUpServ && tx_has_extra_payload(tx.version, tx.type)) {
            // IsUnorderableServiceUpdate: block assembly puts a service update
            // in front of a key change of its masternode together with its
            // unconfirmed ancestors (service_update_order.hpp), which it cannot
            // do past a key change, an MNHF signal, an asset lock or unlock.
            std::vector<uint256> stack;
            std::set<uint256> seen;
            for (const auto& in : tx.vin) stack.push_back(in.prevout.hash);
            while (!stack.empty()) {
                const uint256 h = stack.back();
                stack.pop_back();
                if (!seen.insert(h).second) continue;
                const auto it = m_pool.find(h);
                if (it == m_pool.end()) continue;
                const auto& a = it->second.tx;
                if (tx_has_extra_payload(a.version, a.type)) {
                    if (a.type == vendor::MNHFTxPayload::SPECIALTX_TYPE || a.type == 8 || a.type == 9)
                        return "unorderable service update (an unconfirmed ancestor " + h.GetHex().substr(0, 16)
                             + " is of type " + std::to_string(a.type) + ")";
                    if (const auto r = provider_ref_of(a, h); r && is_key_change_locked(*r))
                        return "unorderable service update (an unconfirmed ancestor " + h.GetHex().substr(0, 16)
                             + " changes an operator key)";
                }
                for (const auto& in : a.vin) stack.push_back(in.prevout.hash);
            }
            return std::nullopt;
        }
        if (t != kReg && t != kUpReg && t != kUpRev && t != kUpShare && t != kUpSharedReg)
            return std::nullopt;
        const auto me = provider_ref_of(tx, txid);
        if (!me) return std::nullopt;   // an unparseable payload: the Core checks refuse it later
        std::vector<ProviderRef> refs;
        for (const auto& [id, e] : m_pool) {
            const uint16_t et = e.tx.type;
            if ((et < 1 || et > 4) && !tx_type_is_v24_provider(et)) continue;
            if (auto r = provider_ref_of(e.tx, id)) refs.push_back(std::move(*r));
        }
        auto short_id = [](const uint256& h) { return h.GetHex().substr(0, 16); };

        const TipOperatorKey tip = t == kReg ? TipOperatorKey{} : tip_mn_locked(me->mn);
        if (t != kReg) {
            if (tip.state == TipMn::Absent) return std::string("masternode not in the list");
            if (tip.state == TipMn::Listed && is_key_change_locked(*me))
                for (const auto& r : refs)
                    if (r.mn == me->mn && is_key_change_locked(r))
                        return "another operator key change of masternode " + short_id(me->mn) + " is pending ("
                             + short_id(r.txid) + ")";
        }
        if (t == kUpSharedReg)
            for (const auto& r : refs)
                if (r.type == kUpShare && r.mn == me->mn && r.reward_key && *r.reward_key == me->voting)
                    return "a pending share reward update pays the new voting key (" + short_id(r.txid) + ")";
        if (t == kUpShare && me->reward_key)
            for (const auto& r : refs)
                if (r.type == kUpSharedReg && r.mn == me->mn && r.voting == *me->reward_key)
                    return "a pending shared registrar update makes the new reward the voting key ("
                         + short_id(r.txid) + ")";

        if (me->opkey_basic && (t == kReg || t == kUpReg || t == kUpSharedReg)) {
            const bool keeps_tip_key = t != kReg && tip.state == TipMn::Listed && *me->opkey_basic == tip.key;
            for (const auto& r : refs) {
                if (r.type != kReg && r.type != kUpReg && r.type != kUpSharedReg) continue;
                if (t != kUpSharedReg && r.type != kUpSharedReg) continue;   // see above
                if (!r.opkey_basic || *r.opkey_basic != *me->opkey_basic) continue;
                if (r.opkey_wire_legacy == me->opkey_wire_legacy)
                    return "operator key claimed by pending " + short_id(r.txid);
                const bool own_registrar = t != kReg && r.type != kReg && r.mn == me->mn;
                if (!own_registrar && !keeps_tip_key)
                    return "operator key claimed under the other scheme by pending " + short_id(r.txid);
            }
        }
        return std::nullopt;
    }

    /// A fee floor refused the tx: Core's reject reason, the fee asked and the
    /// relay size it was asked for.
    struct FeeFloorRefusal {
        const char* reason;
        int64_t     need{0};
        uint64_t    vsize{0};
    };

    /// The fee floors of Dash Core's mempool admission, in its order
    /// (validation.cpp:1061-1084@v24.0.5), for an entry compute_fee_locked
    /// has priced:
    ///   * an MNHF signal (special version, type 7) is exempt from all of them
    ///     (:1066-1068: it has no inputs, outputs or fee);
    ///   * min relay fee: the modified fee (base fee plus the prioritisation
    ///     deltas recorded before admission, :1038-1040) must reach
    ///     min_relay_fee_for_vsize(-minrelaytxfee, relay size) (:1069-1072).
    ///     No other exemption: an InstantSend lock does not waive it, and a
    ///     special tx of any other type pays it like any tx. Core skips it
    ///     only for the txs it puts back from disconnected blocks (:450-452);
    ///     this pool puts none back that way (confirmed injects come back
    ///     through add_inject, carrying their priority delta).
    /// An entry whose fee is not proven (fee_fold_proven false: an input no
    /// source resolves, or the zero fee forced on an unpriceable DSTX) makes
    /// no claim and is not refused here; recompute_unknown_fees applies the
    /// floors once it is priced.
    std::optional<FeeFloorRefusal> fee_floor_refusal_locked(const MempoolEntry& e) const
    {
        if (tx_is_special_version(e.tx.version) && e.tx.type == tx_type::MNHF_SIGNAL)
            return std::nullopt;
        if (!e.fee_fold_proven) return std::nullopt;
        const uint64_t vsize = policy_vsize(e.base_size, e.sigops);
        const int64_t need = min_relay_fee_for_vsize(m_min_relay_tx_fee, vsize);
        if (need > 0 && e.modified_fee() < static_cast<uint64_t>(need))
            return FeeFloorRefusal{"min relay fee not met", need, vsize};
        // Next in Core's order (:1073-1083): the mempool's rolling minimum fee
        // (step 2, the trim port), which, unlike the floor above, is waived for
        // a tx with InstantSend evidence. It belongs here.
        return std::nullopt;
    }

    /// The first output of `tx` below its dust threshold at -dustrelayfee, as
    /// Dash Core's standardness check finds it at admission
    /// (policy/policy.cpp:113-143, called at validation.cpp:877-879@v24.0.5).
    /// Every output is checked, whatever the tx type and whether or not an
    /// InstantSend lock is held: Core has no exemption by type or lock. The
    /// one output skipped is the shared-collateral template at the declared
    /// collateral index of a shared ProRegTx with internal collateral
    /// (policy/policy.cpp:118-129); consensus requires that output to hold
    /// the collateral amount (evo/specialtxman.cpp:1272-1276). An OP_RETURN
    /// output has threshold 0, so it is never dust. Core applies the check
    /// before it reads any input, so an unpriced tx is checked too, and to
    /// the txs it puts back from disconnected blocks (validation.cpp:450-452
    /// does not skip it). The other standardness rules of that loop are not
    /// ported here; a tx this refuses, Core refuses.
    std::optional<uint32_t> dust_output_locked(const MutableTransaction& tx) const
    {
        if (m_dust_relay_fee == 0) return std::nullopt;
        std::optional<vendor::CProRegTx> shared_reg;
        bool shared_reg_read = false;
        for (uint32_t i = 0; i < tx.vout.size(); ++i) {
            const auto& out = tx.vout[i];
            if (tx_is_special_version(tx.version) && tx.type == vendor::CProRegTx::SPECIALTX_TYPE
                && is_shared_collateral_script(out.scriptPubKey.m_data)) {
                if (!shared_reg_read) {
                    shared_reg_read = true;
                    vendor::CProRegTx p;
                    if (vendor::decode_special_payload(tx.extra_payload, p)) shared_reg = std::move(p);
                }
                if (shared_reg && shared_reg->IsShared() && shared_reg->collateralOutpoint.hash.IsNull()
                    && shared_reg->collateralOutpoint.index == i)
                    continue;
            }
            if (out.value < dust_threshold(out.scriptPubKey.m_data, m_dust_relay_fee)) return i;
        }
        return std::nullopt;
    }

    /// `relay_policy`: the relay and DSTX paths (Dash Core
    /// AcceptToMemoryPool for a relayed tx): refuse tx-size and
    /// bad-txns-in-belowout, and keep refused txs under MAX_STANDARD_TX_SIZE
    /// in the compact-block extra ring. The inject lane passes false and
    /// keeps its own gates.
    bool add_tx_locked(const MutableTransaction& tx,
                       ::core::coin::UTXOViewCache* utxo,
                       bool is_dstx,
                       bool contextual_check = true,
                       bool relay_policy = true)
    {
        auto packed = ::pack(tx);
        const size_t ser_size = packed.size();
        const uint256 txid = dash_txid(tx);
        // Dash Core keeps a refused relayed tx for compact block
        // reconstruction (net_processing AddToCompactExtraTransactions, under
        // 100,000 B of dynamic usage); every refusal below comes after the
        // tx-size check, so it is under MAX_STANDARD_TX_SIZE serialized.
        const auto refused = [&]() {
            if (relay_policy) extra_txn_add_locked(tx, txid);
            return false;
        };
        // Dash Core IsStandardTx "tx-size" (policy.cpp): >= is refused.
        if (relay_policy && ser_size >= MAX_STANDARD_TX_SIZE) {
            ++m_refused_tx_size;
            LOG_INFO << "[MEMPOOL] reject tx-size txid="
                     << txid.GetHex().substr(0, 16)
                     << " size=" << ser_size << " (Dash Core MAX_STANDARD_TX_SIZE "
                     << MAX_STANDARD_TX_SIZE << ")";
            return false;
        }
        // ContextualCheckTransaction (dashd validation.cpp:317-349 @ v23.1.9),
        // post-DIP3 — the pool only ever serves the live tip. The single choke
        // point for relay (add_tx), DSTX (add_dstx) and inject (add_inject):
        // an unknown special type, a typed non-special-version tx, or (v23.1.9,
        // 07494dd62) a negative nVersion is a consensus-invalid tx that would
        // make any block we serve with it bad-txns-*. No dashd of any version
        // relays one (IsStandardTx rejects nVersion < 1), so only a dialled
        // non-dashd peer can push it.
        if (contextual_check) {
            const bool v24 = m_v24_admission.load(std::memory_order_relaxed);
            if (auto why = v24 ? contextual_tx_check_v24(tx, /*is_coinbase=*/false)
                               : contextual_tx_check(tx, /*is_coinbase=*/false)) {
                LOG_INFO << "[MEMPOOL] reject " << *why << " txid="
                         << txid.GetHex().substr(0, 16)
                         << " version16=" << wire_version_i16(tx.version)
                         << " type=" << tx.type;
                return refused();
            }
        }
        // VERIFY-S2 Must-Fix 1, every seam: an output with value 0 and an
        // empty scriptPubKey is consensus-valid (the full set keeps it as
        // dashd does) but non-standard: dashd never relays or mines one, so
        // only a peer that is not a dashd can send it, and it is never
        // admitted or served here either (dashd relay parity). A lost fee at
        // most, never a lost block.
        for (const auto& vout : tx.vout) {
            if (vout.value == 0 && vout.scriptPubKey.m_data.empty()) {
                LOG_INFO << "[MEMPOOL] reject spent-shaped-output txid="
                         << txid.GetHex().substr(0, 16)
                         << " (an output with value 0 and an empty script)";
                return refused();
            }
        }
        // Dash Core's dust rule, in its place: the standardness check
        // (validation.cpp:877-879@v24.0.5) runs just before tx-size-small
        // (:885-886) and before any input is read (dust_output_locked).
        if (const auto i = dust_output_locked(tx)) {
            ++m_dust_refusals;
            LOG_INFO << "[MEMPOOL] reject dust txid=" << txid.GetHex().substr(0, 16)
                     << " output " << *i << " value=" << tx.vout[*i].value << " < "
                     << dust_threshold(tx.vout[*i].scriptPubKey.m_data, m_dust_relay_fee)
                     << " at " << m_dust_relay_fee << " duff/kB";
            return refused();
        }
        if (m_min_standard_tx_size != 0 && ser_size < m_min_standard_tx_size) {
            LOG_INFO << "[MEMPOOL] reject tx-size-small txid="
                     << txid.GetHex().substr(0, 16)
                     << " (below Dash Core's MIN_STANDARD_TX_SIZE "
                     << m_min_standard_tx_size << ")";
            return refused();
        }
        if (m_pool.count(txid)) return false;
        // Dash Core's provider-tx admission conflicts for the v24 types
        // (existsProviderTxConflict / existsProviderTxCrossSchemeConflict):
        // the pool keeps a pairwise-safe set, as Core's does.
        if (auto why = provider_admission_conflict_locked(tx, txid)) {
            LOG_INFO << "[MEMPOOL] reject protx-dup txid=" << txid.GetHex().substr(0, 16) << " (" << *why << ")";
            return refused();
        }

        // #125 — REJECT ALREADY-CONFIRMED TRANSACTIONS AT ADMISSION.
        //
        // A peer can relay a transaction that is ALREADY MINED. The txid-dedup
        // above only catches a tx already in OUR pool (the benign
        // txn-already-in-mempool case); it does NOT catch one that is already
        // in a block but never passed through our pool. Admitting such a tx and
        // then packing it into a template produces an INVALID BLOCK (a lost
        // block), so it must be refused here — upstream of the mempool validity
        // gate, which is correct and untouched.
        //
        // Ported EXACTLY from dashd MemPoolAccept::PreChecks
        // (/tmp/dashsrc/src/validation.cpp:851-857):
        //     if (!m_view.HaveCoin(txin.prevout)) {
        //         for (size_t out = 0; out < tx.vout.size(); out++)
        //             if (coins_cache.HaveCoinInCache(COutPoint(hash, out)))
        //                 return state.Invalid(TX_CONFLICT, "txn-already-known");
        //         return state.Invalid(TX_MISSING_INPUTS, ...);
        //     }
        // The signal: when an input's coin is MISSING from the view but one of
        // the tx's OWN outputs is already a coin in the view, that output can
        // only exist because the identical tx (txid = Hash(tx)) is already in a
        // block. A genuine unconfirmed tx has its inputs PRESENT and its own
        // outputs ABSENT, so it never reaches the own-output scan.
        //
        // ORDERING IS LOAD-BEARING (dashd's !HaveCoin guard): we consult
        // own-outputs ONLY when at least one input is missing. We must NEVER
        // reject a tx whose inputs are all present (a normal unconfirmed tx),
        // and — unlike dashd's else-branch — we do NOT reject on
        // input-missing-alone: CPFP chains, coins older than the node's start
        // height, and orphans are admitted today with fee_known=false and must
        // stay admitted. The reject fires ONLY on own-output-present.
        //
        // FAIL-OPEN (false-negative-safe): the check runs only when a UTXO view
        // is wired; if the forward-built view cannot tell (no view, or a
        // confirmed tx whose outputs were since spent / predate our start
        // height), we ADMIT and let the mempool validity gate / serve path
        // decide. This is deliberate: a false REJECT of a genuinely-unconfirmed
        // valid tx would silently DROP its fees once --embedded-serve-mempool-txs
        // arms. A false positive is impossible here — for an own output
        // (txid:n) to already be a coin, some tx must have produced the
        // identical outpoint, and identical outpoint ⇒ identical txid ⇒
        // identical tx, i.e. the already-confirmed instance, never a distinct
        // unconfirmed tx.
        if (utxo != nullptr) {
            bool any_input_missing = false;
            for (const auto& vin : tx.vin) {
                ::core::coin::Outpoint op(vin.prevout.hash, vin.prevout.index);
                if (!utxo->have_coin(op)) { any_input_missing = true; break; }
            }
            if (any_input_missing) {
                for (size_t out = 0; out < tx.vout.size(); ++out) {
                    ::core::coin::Outpoint own(txid, static_cast<uint32_t>(out));
                    if (utxo->have_coin(own)) {
                        LOG_INFO << "[MEMPOOL] reject txn-already-known txid="
                                 << txid.GetHex().substr(0, 16)
                                 << " (own output " << out
                                 << " already a coin, an input is missing)";
                        return refused();
                    }
                }
            }
        }

        MempoolEntry entry;
        entry.tx         = tx;
        entry.txid       = txid;
        entry.base_size  = static_cast<uint32_t>(ser_size);
        entry.time_added = static_cast<time_t>(now_locked());
        // W5-B: a recorded prioritisation delta applies WHENEVER the tx is
        // admitted, on either path (dashd mapDeltas semantics — the delta
        // pre-dates and survives acceptance). Read before the fee floors
        // below, as Dash Core reads it (validation.cpp:1038-1040@v24.0.5): a
        // delta recorded before admission (DSTX, inject) counts toward them.
        if (auto dit = m_fee_deltas.find(txid); dit != m_fee_deltas.end())
            entry.fee_delta = dit->second;

        FeeMiss miss = FeeMiss::none;
        compute_fee_locked(entry, utxo, &miss);
        // Dash Core bad-txns-in-belowout (Consensus::CheckTxInputs): every
        // input is known and they total less than the outputs. No block can
        // carry it, so the pool does not keep it.
        if (relay_policy && miss == FeeMiss::in_below_out) {
            ++m_refused_in_belowout;
            LOG_INFO << "[MEMPOOL] reject bad-txns-in-belowout txid="
                     << txid.GetHex().substr(0, 16)
                     << " (its inputs total less than its outputs)";
            return refused();
        }
        // W5-B: a BLS-verified DSTX whose inputs the view cannot price is
        // admitted at fee=0 (see add_dstx — understate-only, reward-safe);
        // a priceable one keeps its computed base fee.
        //
        // EXCLUSION-DISCIPLINE: this FORCES fee_known=true so the DSTX rides
        // the relay pool / feerate index, but it does NOT set fee_fold_proven
        // — the fold could not vouch for these inputs (or priced in_sum <
        // out_sum). So the template selector, which gates on fee_fold_proven,
        // EXCLUDES this entry: an unpriceable DSTX collects no fee and never
        // risks a lost block, while a fold-priceable DSTX (fee_known already
        // true above) keeps fee_fold_proven=true and rides at its true base
        // fee. This is the ONE in-tree hole the discipline closes.
        if (is_dstx && !entry.fee_known) {
            entry.fee = 0;
            entry.fee_known = true;
            // entry.fee_fold_proven deliberately stays false → template-excluded.
        }

        // Dash Core's fee floors, after pricing and before anything is
        // evicted to make room (fee_floor_refusal_locked).
        if (const auto r = fee_floor_refusal_locked(entry)) {
            ++m_min_relay_fee_refusals;
            LOG_INFO << "[MEMPOOL] reject " << r->reason << " txid="
                     << txid.GetHex().substr(0, 16)
                     << " fee=" << entry.fee << " modified=" << entry.modified_fee()
                     << " < " << r->need << " for " << r->vsize << " relay bytes"
                     << " (serialized " << entry.base_size << ", sigops " << entry.sigops << ")";
            return refused();
        }

        // W5-B: the one priority delta every dashd records by itself. Dash
        // Core adds 0.1 DASH to the modified fee of every MNHF/EHF-signal tx
        // (type 7) when the tx enters its pool (txmempool.cpp:690-691
        // @v24.0.5). These signals are ~0-fee on the wire but MUST sort to
        // the very top of the block template; without the delta the embedded
        // ancestor-score selector orders them at their base (≈0) feerate and
        // drops/misplaces them, diverging dashd's tx-set and tx-merkle root.
        // Unlike the DSTX delta (recorded in add_dstx, network-DSTX-only), this
        // one is intrinsic to the tx type, so it is reproduced on EVERY
        // admission path (plain MSG_TX included), exactly as dashd does it.
        // Recorded into m_fee_deltas so it survives / retro-applies
        // identically to the DSTX delta. Applied after the fee floors, in
        // Core's order (its fee checks run before the tx enters the pool): the
        // floors never see it; an MNHF signal is exempt from them by type
        // (fee_floor_refusal_locked).
        //
        // REWARD-SAFE: the delta only raises modified_fee() — the scoring /
        // ordering / blockMinFeeRate basis. The raw `fee` that feeds
        // total_fees → coinbasevalue is UNTOUCHED, so the coinbase is never
        // overstated and no invalid block can result. A type-7 whose inputs
        // our UTXO fold cannot price stays fee_fold_proven == false →
        // template-excluded (fail-closed), matching the exclusion discipline;
        // the recorded delta simply lets it ride at the correct modified fee
        // once recompute_unknown_fees can price it.
        static constexpr uint16_t TRANSACTION_MNHF_SIGNAL = 7;
        if (tx.type == TRANSACTION_MNHF_SIGNAL) {
            record_fee_delta_locked(txid, DSTX_FEE_DELTA);
            entry.fee_delta = DSTX_FEE_DELTA;
        }

        // Over the byte cap or the entry cap: evict the oldest first.
        int evicted = 0;
        while (!m_time_index.empty()
               && (m_total_bytes + entry.base_size > m_max_bytes
                   || m_pool.size() >= m_max_entries)) {
            if (m_total_bytes + entry.base_size <= m_max_bytes) ++m_count_cap_evicted;
            evict_one_locked(m_time_index.begin()->second);
            ++evicted;
        }

        m_pool[txid] = std::move(entry);
        auto& stored = m_pool[txid];
        m_time_index.emplace(stored.time_added, txid);
        m_total_bytes += stored.base_size;
        // An input in none of the coin sources: the unknown-input class,
        // which Dash Core keeps in its orphanage and in the compact-block
        // extra ring. A forced-fee DSTX is a member too.
        const bool unknown_inputs = (miss == FeeMiss::input_unknown);
        if (unknown_inputs) {
            unknown_class_add_locked(txid, stored);
            if (relay_policy) extra_txn_add_locked(stored.tx, txid);
        }

        // Spent-outputs index for double-spend conflict detection.
        for (const auto& vin : stored.tx.vin) {
            m_spent_outputs[std::make_pair(
                vin.prevout.hash, vin.prevout.index)] = txid;
        }

        // Feerate-sorted index (step 2) — only if fee was known.
        // Unknown-fee txs sit out of the sorted view until
        // recompute_unknown_fees() resolves them after a UTXO update.
        // Keyed by MODIFIED fee (W5-B) — every insert/erase site keys
        // FeeKey{modified_fee(), size, txid}, one invariant; delta==0 for
        // every non-DSTX entry keeps this byte-identical to the base key.
        if (stored.fee_known) {
            m_feerate_index.insert(
                FeeKey{stored.modified_fee(), stored.base_size, txid});
        }

        // Periodic stats — every 100 entries + first 5 + every eviction.
        if (m_pool.size() % 100 == 0 || m_pool.size() <= 5 || evicted > 0) {
            LOG_INFO << "[MEMPOOL] add txid=" << txid.GetHex().substr(0, 16)
                     << " size=" << m_pool.size()
                     << " bytes=" << m_total_bytes << "/" << m_max_bytes
                     << " base=" << stored.base_size
                     << " fee=" << (stored.fee_known
                                    ? std::to_string(stored.fee) : "?")
                     << (evicted > 0 ? " evict=" + std::to_string(evicted) : "");
        }
        // The class bound may take this entry back out (Dash Core
        // LimitOrphans may evict the orphan it just added). An inject with
        // unknown inputs is refused by add_inject right after (Unpriceable).
        if (unknown_inputs && relay_policy) {
            limit_unknown_class_locked(now_locked());
            return m_pool.count(txid) > 0;
        }
        return true;
    }

    /// W5-B: bounded mapDeltas (dashd CTxMemPool::mapDeltas). FIFO-evicted
    /// beyond the cap (relay is untrusted input, same posture as the islock
    /// maps); confirmed txids are pruned by remove_for_block.
    ///
    /// A txid has at most one FIFO entry (#2122). remove_for_block and the
    /// add_inject refusals erase the map entry and leave its FIFO entry; a new
    /// delta for that txid first removes it, so the new delta's own entry is
    /// the only one, and no stale entry ends it when it reaches the front.
    void record_fee_delta_locked(const uint256& txid, uint64_t delta)
    {
        if (!m_fee_deltas.count(txid))
            erase_fee_delta_order_locked(txid);
        while (m_fee_delta_order.size() >= MAX_FEE_DELTAS
               && !m_fee_delta_order.empty()) {
            m_fee_deltas.erase(m_fee_delta_order.front());
            m_fee_delta_order.pop_front();
        }
        auto [it, inserted] = m_fee_deltas.insert_or_assign(txid, delta);
        (void)it;
        if (inserted) m_fee_delta_order.push_back(txid);
    }

    /// Remove every FIFO entry of `txid` (#2122).
    void erase_fee_delta_order_locked(const uint256& txid)
    {
        m_fee_delta_order.erase(
            std::remove(m_fee_delta_order.begin(), m_fee_delta_order.end(), txid),
            m_fee_delta_order.end());
    }

    /// Erase `txid`'s delta if it is INJECT_FEE_DELTA, with every FIFO entry
    /// of it (#2122): its slot in the bounded FIFO is free at once, and a
    /// later record of the same txid starts at the back. Returns true if a
    /// delta was erased.
    bool erase_inject_delta_locked(const uint256& txid)
    {
        auto d = m_fee_deltas.find(txid);
        if (d == m_fee_deltas.end() || d->second != INJECT_FEE_DELTA)
            return false;
        m_fee_deltas.erase(d);
        erase_fee_delta_order_locked(txid);
        return true;
    }

public:
    void remove_tx(const uint256& txid)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        remove_tx_locked(txid);
    }

    /// Withdraw an inject (#2122): remove the entry AND drop its inject
    /// priority delta, so a copy a peer relays back later is an ordinary
    /// mempool tx (no priority; inject_txids_in_pool does not list it, so the
    /// inject ledger does not track it again). The delta is dropped whether or
    /// not the entry is still in the pool. Only INJECT_FEE_DELTA is dropped;
    /// a txid whose delta was replaced after the inject (add_dstx records
    /// with insert_or_assign) keeps that delta. Used by the inject ledger's
    /// reconcile for expiry and for refused or evicted injects.
    ///
    /// Injects that leave the pool another way do not come here. A confirmed
    /// one already lost its delta in remove_for_block; a rewind gets it back
    /// through readmit_disconnected_injects -> add_inject. One that left
    /// outside a block (size trim, age sweep, an islock conflict) or was
    /// evicted by a block keeps its delta while the ledger holds its released
    /// record, so a relayed copy is re-tracked with its original expiry; once
    /// the record is pruned or trimmed, reconcile drops the delta through
    /// drop_inject_delta_outside_pool. Two cases come here before that, and
    /// in both the released record stays: a copy whose retrack the caps
    /// refuse, and an untracked child refused with its parent
    /// (inject-pool-parent-refused). Both are withdrawn, entry and delta.
    ///
    /// A released record whose expiry the next block passes does not come
    /// here: reconcile drops the record and calls withdraw_inject_copy, which
    /// removes the pool entry only when the txid carries INJECT_FEE_DELTA.
    void withdraw_inject(const uint256& txid)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        remove_tx_locked(txid);
        erase_inject_delta_locked(txid);
    }

    /// The expiry of a RELEASED inject record (#2122). The pool entry of
    /// `txid` is removed only when m_fee_deltas holds INJECT_FEE_DELTA for
    /// it: that entry is the inject's copy (inject_txids_in_pool lists it).
    /// The delta goes with it, also when there is no pool entry. A pool entry
    /// without the inject delta is an ordinary tx (a copy relayed after
    /// withdraw_inject dropped the delta, while the released record stood):
    /// it stays in the pool, as a copy relayed after the expiry does.
    /// Returns true if a pool entry was removed.
    bool withdraw_inject_copy(const uint256& txid)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!erase_inject_delta_locked(txid))
            return false;
        const bool had_entry = m_pool.count(txid) != 0;
        remove_tx_locked(txid);
        return had_entry;
    }

    /// The txids that carry INJECT_FEE_DELTA and have no pool entry (#2122).
    std::vector<uint256> inject_delta_txids_outside_pool() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<uint256> out;
        for (const auto& [txid, delta] : m_fee_deltas)
            if (delta == static_cast<decltype(delta)>(INJECT_FEE_DELTA) && !m_pool.count(txid))
                out.push_back(txid);
        return out;
    }

    /// Drop `txid`'s INJECT_FEE_DELTA while `txid` has no pool entry (#2122).
    /// The inject ledger's reconcile calls it for a txid it holds no record
    /// of (neither tracked nor released), so a copy a peer relays later is an
    /// ordinary tx. Returns true if a delta was dropped.
    bool drop_inject_delta_outside_pool(const uint256& txid)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_pool.count(txid))
            return false;
        return erase_inject_delta_locked(txid);
    }

    /// Eviction on block confirm. Two phases:
    ///   1. Remove every confirmed tx by txid.
    ///   2. Remove mempool txs that spend the same outputs as confirmed
    ///      txs (double-spend conflicts).
    /// InstantSend locks are NOT touched here: a lock stays until the block
    /// that confirmed its tx (or spent one of its inputs) is ChainLocked
    /// (record_lock_positions_for_block / prune_confirmed_locks), as in Dash
    /// Core, whose lock does not depend on its tx being in the mempool
    /// (instantsend/instantsend.cpp:133-144@v24.0.5).
    void remove_for_block(const dash::coin::BlockType& block)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        int removed = 0, conflicts = 0;

        // Phase 1
        for (const auto& mtx : block.m_txs) {
            uint256 txid = dash_txid(mtx);
            if (m_pool.count(txid)) ++removed;
            remove_tx_locked(txid);
            // Telemetry only: an unknown-input tx that expired here and that
            // this block carries (the last EXPIRED_TXID_RING expiries).
            auto ex = std::find(m_expired_ids.begin(), m_expired_ids.end(), txid);
            if (ex != m_expired_ids.end()) {
                m_expired_ids.erase(ex);
                ++m_expired_then_mined;
            }
        }

        // Phase 2
        for (const auto& mtx : block.m_txs) {
            for (const auto& vin : mtx.vin) {
                auto key = std::make_pair(vin.prevout.hash,
                                          vin.prevout.index);
                auto it = m_spent_outputs.find(key);
                if (it == m_spent_outputs.end()) continue;
                auto conflict_txid = it->second;
                if (m_pool.count(conflict_txid)) {
                    LOG_INFO << "[MEMPOOL] removing conflict tx "
                             << conflict_txid.GetHex().substr(0, 16)
                             << " (spends same input as confirmed tx "
                             << dash_txid(mtx).GetHex().substr(0, 16) << ")";
                    ++conflicts;
                }
                remove_tx_locked(conflict_txid);
            }
        }

        // W5-B: a confirmed tx no longer needs its prioritisation delta
        // (dashd also clears mapDeltas on block connect). Its txid stays in
        // m_fee_delta_order until the FIFO pops it, or until the same txid is
        // recorded again: record_fee_delta_locked removes the stale entry
        // first (#2122), so it never ends the new delta.
        for (const auto& mtx : block.m_txs)
            m_fee_deltas.erase(dash_txid(mtx));

        if (removed > 0 || conflicts > 0) {
            LOG_INFO << "[MEMPOOL] block cleanup removed=" << removed
                     << " conflicts=" << conflicts
                     << " remaining=" << m_pool.size();
        }
    }

    // ── B.8: block-connect ProTx eviction (dashd removeProTxConflicts) ──
    /// Owner of a TRACKED masternode collateral in the PRE-block list, or
    /// nullopt (MnStateMachine::find_by_collateral, read before apply_block).
    using CollateralOwnerFn = std::function<std::optional<uint256>(
        const bitcoin_family::coin::TxPrevOut&)>;
    /// The operator key a masternode holds in the PRE-block list, as BYTES
    /// under that masternode's own scheme (legacy iff its nVersion <
    /// BasicBLS) — what dashd's validForProTxKey hashes. nullopt = unknown MN.
    using PreBlockOperatorKeyFn =
        std::function<std::optional<std::array<uint8_t, vendor::BLS_PUBKEY_SIZE>>(
            const uint256& protx)>;

    /// Phase 3 of block-connect eviction: drop the pending provider txs a
    /// connected block invalidates — dashd CTxMemPool::removeForBlock →
    /// removeProTxConflicts (txmempool.cpp:1034-1110 @ v23.1.9, with
    /// removeProTxSpentCollateralConflicts / removeProTxKeyChangedConflicts /
    /// removeProTxReferences / removeProTx*Conflicts). Without it a pending
    /// ProUpServTx signed with an operator key a mined ProUpRegTx/ProUpRevTx
    /// just replaced stays here (no dashd will ever mine it) and every block
    /// we serve with it is bad-protx-sig. Phases 1-2 (confirmed txids,
    /// outpoint double-spends) stay in remove_for_block, which the UTXO lane
    /// calls; this phase needs the PRE-block masternode list, so the
    /// CoinStateMaintainer calls it before apply_block.
    ///
    /// Rules, per mined tx (pool entries are matched by parsed payload; a
    /// pool tx whose payload does not parse is left alone — the template fold
    /// refuses it):
    ///   1. every vin: an outpoint that is a tracked MN collateral evicts the
    ///      pool types 2-4 naming that MN; an outpoint that is the collateral
    ///      of a pool ProRegTx evicts that ProRegTx (and updates naming it).
    ///   2. ProRegTx P: evicts pool ProRegTx with the same keyIDOwner,
    ///      pubKeyOperator, collateral or service, and (Evo) pool ProRegTx /
    ///      ProUpServTx with the same platformNodeID; keyIDOwner and
    ///      platformNodeID are ONE namespace (#7846). If P's external
    ///      collateral backed MN X, evicts the pool types 2-4 naming X (#7489).
    ///   3. ProUpServTx(X): evicts pool ProRegTx/ProUpServTx with the same
    ///      service, and (Evo) the same platformNodeID / an owner key equal to
    ///      it.
    ///   4. ProUpRegTx(X): removeProTxKeyChangedConflicts(X, hash(newKey))
    ///      evicts every pool entry naming X whose validForProTxKey differs.
    ///      Dash Core v24.0.0 sets validForProTxKey to the MN's tip key at
    ///      admission for ProUpServTx, ProUpRegTx and ProUpRevTx alike
    ///      (txmempool.cpp addUncheckedProTx; v23 left a ProUpServTx's null, so
    ///      every mined ProUpRegTx(X) evicted it). A pending type 2-4 tx naming X stays when the
    ///      key does not change: the pre-block key's bytes under its holder's
    ///      scheme equal the new key's wire bytes (SerializeHash compares bytes,
    ///      so a legacy key re-sent in the basic encoding IS a change here).
    ///      Unknown MN or no `pre_block_operator_key` ⇒ evicted. Also evicts
    ///      pool ProRegTx/ProUpRegTx with the same pubKeyOperator.
    ///   5. ProUpRevTx(X): evicts every pool type 2-4 naming X.
    ///   Dash Core v24 (shared masternodes):
    ///   1/2 also evict the pending types 10-12 naming the masternode
    ///      (removeProTxReferences), and a shared registration's share owner
    ///      keys conflict like an owner key;
    ///   6. ProUpSharedRegTx(X): the operator-key conflicts of rule 4, the
    ///      key-changed conflicts of rule 4 (types 2-4 only: the shared types
    ///      are authorized by share owner keys), and every pending
    ///      ProUpShareTx(X) whose reward pays the new voting key;
    ///   7. ProUpShareTx(X): every pending ProUpSharedRegTx(X) whose voting key
    ///      the new reward pays.
    /// It also records the block's spent outpoints for prove_chain_coin (S2),
    /// under `at` (height + hash) so a reorg can forget them again
    /// (forget_chain_spends_off_chain); a block recorded without a position
    /// is forgotten on any reorg.
    /// Drop-only: a false eviction costs that tx's fee, never a block.
    /// Returns the number of pool txs evicted.
    size_t remove_protx_conflicts_for_block(
        const dash::coin::BlockType& block,
        const CollateralOwnerFn& pre_block_collateral_owner,
        const PreBlockOperatorKeyFn& pre_block_operator_key = {},
        const std::optional<ChainPos>& at = std::nullopt)
    {
        using bitcoin_family::coin::TxPrevOut;
        using Service = std::pair<std::array<uint8_t, vendor::NETADDR_SIZE>, uint16_t>;
        auto service_of = [](const vendor::LegacyNetService& n) -> std::optional<Service> {
            // Dash Core: an invalid service is an empty netInfo, which carries
            // no entry (whatever its port), so it conflicts with nothing.
            if (n.IsEmpty()) return std::nullopt;
            return Service{n.ip, n.port_be};
        };
        auto same_out = [](const TxPrevOut& a, const TxPrevOut& b) {
            return a.hash == b.hash && a.index == b.index;
        };

        std::lock_guard<std::mutex> lock(m_mutex);
        record_chain_spends_locked(block, at);

        // Index the pool's provider txs once (special txs are rare).
        struct PoolProTx {
            uint256  txid;
            uint16_t type{0};
            uint256  names_mn;                  // types 2-4, 10-12: the proTxHash
            TxPrevOut collateral;               // type 1: resolved collateral
            uint160  owner;                     // type 1
            std::vector<uint160> share_owners;  // type 1 (shared registration)
            std::array<uint8_t, vendor::BLS_PUBKEY_SIZE> opkey{};   // types 1,3,12 (wire bytes)
            bool     has_opkey{false};
            uint160  platform;                  // types 1,2 (Evo only)
            std::optional<Service> service;     // types 1,2
            uint160  voting;                    // type 12
            std::optional<uint160> reward_key;  // type 11 (P2PKH/P2PK reward)
        };
        std::vector<PoolProTx> pro;
        for (const auto& [txid, e] : m_pool) {
            const auto& tx = e.tx;
            if ((tx.type < 1 || tx.type > 4) && !tx_type_is_v24_provider(tx.type)) continue;
            if (!tx_has_extra_payload(tx.version, tx.type)) continue;
            PoolProTx p;
            p.txid = txid;
            p.type = tx.type;
            bool ok = false;
            if (tx.type == vendor::CProRegTx::SPECIALTX_TYPE) {
                vendor::CProRegTx pl;
                if ((ok = vendor::parse_protx_payload(tx.extra_payload, pl))) {
                    p.collateral = pl.collateralOutpoint;
                    if (pl.collateralOutpoint.hash.IsNull()) p.collateral.hash = txid;
                    p.owner = pl.keyIDOwner;
                    for (const auto& sh : pl.shares) p.share_owners.push_back(sh.keyIDOwner);
                    p.opkey = pl.pubKeyOperator; p.has_opkey = true;
                    if (pl.nType == vendor::MnType::EVO) p.platform = pl.platformNodeID;
                    p.service = service_of(pl.netInfo);
                }
            } else if (tx.type == vendor::CProUpServTx::SPECIALTX_TYPE) {
                vendor::CProUpServTx pl;
                if ((ok = vendor::parse_protx_payload(tx.extra_payload, pl))) {
                    p.names_mn = pl.proTxHash;
                    if (pl.nType == vendor::MnType::EVO) p.platform = pl.platformNodeID;
                    p.service = service_of(pl.netInfo);
                }
            } else if (tx.type == vendor::CProUpRegTx::SPECIALTX_TYPE) {
                vendor::CProUpRegTx pl;
                if ((ok = vendor::parse_protx_payload(tx.extra_payload, pl))) {
                    p.names_mn = pl.proTxHash;
                    p.opkey = pl.pubKeyOperator; p.has_opkey = true;
                }
            } else if (tx.type == vendor::CProUpRevTx::SPECIALTX_TYPE) {
                vendor::CProUpRevTx pl;
                if ((ok = vendor::parse_protx_payload(tx.extra_payload, pl)))
                    p.names_mn = pl.proTxHash;
            } else if (tx.type == vendor::CProDisTx::SPECIALTX_TYPE) {
                vendor::CProDisTx pl;
                if ((ok = vendor::parse_protx_payload(tx.extra_payload, pl)))
                    p.names_mn = pl.proTxHash;
            } else if (tx.type == vendor::CProUpShareTx::SPECIALTX_TYPE) {
                vendor::CProUpShareTx pl;
                if ((ok = vendor::parse_protx_payload(tx.extra_payload, pl))) {
                    p.names_mn = pl.proTxHash;
                    p.reward_key = paid_key_of(pl.scriptReward.m_data);
                }
            } else {
                vendor::CProUpSharedRegTx pl;
                if ((ok = vendor::parse_protx_payload(tx.extra_payload, pl))) {
                    p.names_mn = pl.proTxHash;
                    p.opkey = pl.pubKeyOperator; p.has_opkey = true;
                    p.voting = pl.keyIDVoting;
                }
            }
            if (ok) pro.push_back(std::move(p));
        }
        if (pro.empty()) return 0;

        std::map<uint256, std::string> evict;   // txid -> reason (first wins)
        auto mark = [&](const PoolProTx& p, const uint256& mined, const char* why) {
            if (p.txid == mined) return;        // dashd: conflictHash != tx_hash
            evict.emplace(p.txid, why);
        };
        // removeProTxReferences: every pending tx naming the masternode,
        // the v24 shared-masternode types included (`with_shared`); the
        // key-changed eviction (removeProTxKeyChangedConflicts) skips those:
        // share owner keys, not the operator key, authorize them.
        auto evict_updates_of = [&](const uint256& mn, const uint256& mined,
                                    const char* why, bool with_shared = true) {
            for (const auto& p : pro) {
                const bool v24_shared_type = tx_type_is_v24_provider(p.type);
                if (((p.type >= 2 && p.type <= 4) || (with_shared && v24_shared_type)) && p.names_mn == mn)
                    mark(p, mined, why);
            }
        };
        auto evict_id_conflicts = [&](const uint160& id, const uint256& mined) {
            if (id.IsNull()) return;
            for (const auto& p : pro) {
                if (p.type == 1 && p.owner == id)
                    mark(p, mined, "dup-owner-or-platform-id");
                if (p.type == 1 && std::find(p.share_owners.begin(), p.share_owners.end(), id) != p.share_owners.end())
                    mark(p, mined, "dup-owner-or-platform-id");
                if ((p.type == 1 || p.type == 2) && !p.platform.IsNull() && p.platform == id)
                    mark(p, mined, "dup-owner-or-platform-id");
            }
        };
        auto evict_service_conflicts = [&](const std::optional<Service>& s,
                                           const uint256& mined) {
            if (!s) return;
            for (const auto& p : pro)
                if ((p.type == 1 || p.type == 2) && p.service && *p.service == *s)
                    mark(p, mined, "dup-service");
        };
        auto evict_opkey_conflicts = [&](const std::array<uint8_t, vendor::BLS_PUBKEY_SIZE>& k,
                                         const uint256& mined) {
            for (const auto& p : pro)
                if ((p.type == 1 || p.type == 3 || p.type == vendor::CProUpSharedRegTx::SPECIALTX_TYPE)
                    && p.has_opkey && p.opkey == k)
                    mark(p, mined, "dup-operator-key");
        };

        for (const auto& tx : block.m_txs) {
            const uint256 mined = dash_txid(tx);
            // Rule 1 — removeProTxSpentCollateralConflicts.
            for (const auto& in : tx.vin) {
                if (pre_block_collateral_owner) {
                    if (auto mn = pre_block_collateral_owner(in.prevout))
                        evict_updates_of(*mn, mined, "mn-collateral-spent");
                }
                for (const auto& p : pro) {
                    if (p.type == 1 && same_out(p.collateral, in.prevout)) {
                        mark(p, mined, "registration-collateral-spent");
                        evict_updates_of(p.txid, mined, "registration-collateral-spent");
                    }
                }
            }
            if (!tx_has_extra_payload(tx.version, tx.type)) continue;
            if (tx.type == vendor::CProRegTx::SPECIALTX_TYPE) {
                // Rule 2.
                vendor::CProRegTx pl;
                if (!vendor::parse_protx_payload(tx.extra_payload, pl)) continue;
                TxPrevOut coll = pl.collateralOutpoint;
                if (coll.hash.IsNull()) coll.hash = mined;
                evict_service_conflicts(service_of(pl.netInfo), mined);
                evict_id_conflicts(pl.keyIDOwner, mined);
                for (const auto& sh : pl.shares) evict_id_conflicts(sh.keyIDOwner, mined);
                evict_opkey_conflicts(pl.pubKeyOperator, mined);
                if (pl.nType == vendor::MnType::EVO)
                    evict_id_conflicts(pl.platformNodeID, mined);
                for (const auto& p : pro)
                    if (p.type == 1 && same_out(p.collateral, coll))
                        mark(p, mined, "dup-collateral");
                if (!pl.collateralOutpoint.hash.IsNull() && pre_block_collateral_owner) {
                    if (auto mn = pre_block_collateral_owner(pl.collateralOutpoint))
                        evict_updates_of(*mn, mined, "mn-replaced-by-collateral-reuse");
                }
            } else if (tx.type == vendor::CProUpServTx::SPECIALTX_TYPE) {
                // Rule 3.
                vendor::CProUpServTx pl;
                if (!vendor::parse_protx_payload(tx.extra_payload, pl)) continue;
                evict_service_conflicts(service_of(pl.netInfo), mined);
                if (pl.nType == vendor::MnType::EVO)
                    evict_id_conflicts(pl.platformNodeID, mined);
            } else if (tx.type == vendor::CProUpRegTx::SPECIALTX_TYPE) {
                // Rule 4 — removeProTxPubKeyConflicts + removeProTxKeyChangedConflicts.
                vendor::CProUpRegTx pl;
                if (!vendor::parse_protx_payload(tx.extra_payload, pl)) continue;
                evict_opkey_conflicts(pl.pubKeyOperator, mined);
                std::optional<std::array<uint8_t, vendor::BLS_PUBKEY_SIZE>> held;
                if (pre_block_operator_key) held = pre_block_operator_key(pl.proTxHash);
                const bool key_changes = !held || *held != pl.pubKeyOperator;
                for (const auto& p : pro) {
                    if (p.names_mn != pl.proTxHash) continue;
                    if ((p.type == vendor::CProUpServTx::SPECIALTX_TYPE
                         || p.type == vendor::CProUpRegTx::SPECIALTX_TYPE
                         || p.type == vendor::CProUpRevTx::SPECIALTX_TYPE)
                        && key_changes)
                        mark(p, mined, "operator-key-changed");
                }
            } else if (tx.type == vendor::CProUpRevTx::SPECIALTX_TYPE) {
                // Rule 5 — removeProTxKeyChangedConflicts(null key); the v24
                // shared-masternode types are not keyed on the operator.
                vendor::CProUpRevTx pl;
                if (!vendor::parse_protx_payload(tx.extra_payload, pl)) continue;
                evict_updates_of(pl.proTxHash, mined, "operator-revoked", /*with_shared=*/false);
            } else if (tx.type == vendor::CProUpSharedRegTx::SPECIALTX_TYPE) {
                // Rule 6 (Dash Core v24) — removeProTxPubKeyConflicts,
                // removeProTxKeyChangedConflicts and
                // removeProTxVotingPayeeConflicts(X, voting, UPDATE_SHARE).
                vendor::CProUpSharedRegTx pl;
                if (!vendor::parse_protx_payload(tx.extra_payload, pl)) continue;
                evict_opkey_conflicts(pl.pubKeyOperator, mined);
                std::optional<std::array<uint8_t, vendor::BLS_PUBKEY_SIZE>> held;
                if (pre_block_operator_key) held = pre_block_operator_key(pl.proTxHash);
                const bool key_changes = !held || *held != pl.pubKeyOperator;
                for (const auto& p : pro) {
                    if (p.names_mn != pl.proTxHash) continue;
                    if ((p.type == vendor::CProUpServTx::SPECIALTX_TYPE
                         || p.type == vendor::CProUpRegTx::SPECIALTX_TYPE
                         || p.type == vendor::CProUpRevTx::SPECIALTX_TYPE)
                        && key_changes)
                        mark(p, mined, "operator-key-changed");
                    else if (p.type == vendor::CProUpShareTx::SPECIALTX_TYPE && p.reward_key
                             && *p.reward_key == pl.keyIDVoting)
                        mark(p, mined, "share-reward-pays-the-new-voting-key");
                }
            } else if (tx.type == vendor::CProUpShareTx::SPECIALTX_TYPE) {
                // Rule 7 (Dash Core v24) — removeProTxVotingPayeeConflicts(X,
                // reward key, UPDATE_SHARED_REGISTRAR).
                vendor::CProUpShareTx pl;
                if (!vendor::parse_protx_payload(tx.extra_payload, pl)) continue;
                if (const auto k = paid_key_of(pl.scriptReward.m_data))
                    for (const auto& p : pro)
                        if (p.type == vendor::CProUpSharedRegTx::SPECIALTX_TYPE && p.names_mn == pl.proTxHash
                            && p.voting == *k)
                            mark(p, mined, "voting-key-is-a-share-reward");
            }
        }

        for (const auto& [txid, why] : evict) {
            LOG_INFO << "[MEMPOOL] evicting provider tx "
                     << txid.GetHex().substr(0, 16)
                     << " (" << why << ", invalidated by the connected block)";
            remove_tx_locked(txid);
        }
        return evict.size();
    }

    // ── G4 (audit): InstantSend-lock conflict tracking ──────────────────
    /// Register an islock: `locked_txid` holds the exclusive InstantSend
    /// right to spend each outpoint in `inputs`. dashd rejects a block
    /// containing any tx that conflicts with a known islock
    /// (validation.cpp:2622 `conflict-tx-lock`), so the template builder
    /// must never pack such a tx. Two defences, mirroring dashd's own
    /// CInstantSendManager::RemoveConflictingLock posture:
    ///   1. eviction NOW: any pool entry already spending one of these
    ///      outpoints under a DIFFERENT txid is removed immediately;
    ///   2. selection guard: get_sorted_txs_with_fees() re-checks every
    ///      candidate vin against this map (belt for txs admitted between
    ///      islock arrival and eviction, and for re-added conflicts).
    ///
    /// RESIDUAL RACE (not closable node-side): an islock that FORMS after a
    /// template was emitted invalidates a block won on that template before
    /// we can know — the islock-formation window, the same race dashd's own
    /// miner runs. dashd's validator waives conflict-tx-lock only for a block
    /// that is ALREADY ChainLocked (v24.0.2 validation.cpp:2811-2829), which
    /// a freshly found block never is, so a block in this window is lost.
    /// There is no pre-emit oracle for "an islock will form for the OTHER
    /// spend".
    ///
    /// CLOSABLE PART (N2): an islock that has REACHED us and been verified
    /// while a template carrying the conflicting tx is still being served.
    /// Eviction (1) and the selection guard (2) only shape the NEXT template;
    /// add_verified_islock records the verified outpoints, the emit gate
    /// refuses a body that conflicts with one, and main_dash forces a clean
    /// work refresh when the served template does.
    ///
    /// FEED: dashd-peer relay (the sole-ingestion-path invariant covers
    /// islocks too — they arrive from the same relay peers as the txs), via
    /// the coin-P2P isdlock leg: inv(MSG_ISDLOCK=31) → getdata → isdlock →
    /// Node::new_islock → CoinStateMaintainer::on_islock → here. The BLS sig
    /// is NOT yet verified (see the trust-posture note on message_isdlock,
    /// p2p_messages.hpp), which is why every consumer of this map sits in the
    /// fee-only-safe direction. An un-wired node (no coin-P2P) keeps the map
    /// empty and selection behaves exactly as before (empty map = no
    /// exclusions, hold self-disarmed by the liveness gate).
    void add_islock(const uint256& locked_txid,
                    const std::vector<std::pair<uint256, uint32_t>>& inputs)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        add_islock_locked(locked_txid, inputs, /*verified=*/false);
    }

    /// add_islock's body. An UNVERIFIED (relay-lane) lock never overrides an
    /// outpoint a VERIFIED lock owns: it neither rewrites that entry nor
    /// evicts the pool entry spending it. Otherwise the G4 selection guard
    /// (which then reads the rewritten entry) and the emit gate's belt (which
    /// reads the verified map) would disagree, and every freshly built
    /// template would be refused.
    ///
    /// The relay-lane store is bounded by count (MAX_ISLOCK_OUTPOINTS locks
    /// and as many outpoints; relay is untrusted input), evicting in the byte
    /// cap's order: locks awaiting a ChainLock deepest first, then the oldest
    /// unconfirmed ones. Within that bound it follows the verified store's
    /// lifetime (see "Lock lifetime" below): no entry leaves when its tx is
    /// confirmed, only when that block is ChainLocked.
    ///
    /// EXCLUSION-ONLY locks (keep_unverifiable_islock) and CONTESTED
    /// outpoints:
    ///   * a relay-lane copy naming an exclusion-only txid changes nothing
    ///     here; the outpoints such a copy names are claimed when it is kept
    ///     (keep_unverifiable_islock);
    ///   * an unverified lock leaves an outpoint an exclusion-only lock of
    ///     another txid holds, or a contested one, as it is (no claim, no
    ///     pool eviction). If that lock is kept, keep_unverifiable_islock
    ///     co-claims the outpoint: it is contested, the G4 guard refuses
    ///     every spend of it, and the mark goes with the last lock claiming
    ///     it;
    ///   * a VERIFIED lock takes an outpoint over: every exclusion-only lock
    ///     of another txid claiming it leaves whole, and other unverified
    ///     claims on it are dropped. A verified copy of an exclusion-only txid
    ///     locks it again and drops the outpoints the verified lock does not
    ///     name.
    void add_islock_locked(const uint256& locked_txid,
                           const std::vector<std::pair<uint256, uint32_t>>& inputs,
                           bool verified)
    {
        if (!verified && m_relay_locks.exclusion_only(locked_txid)) {
            m_last_islock_seen = std::time(nullptr);   // the feed is alive
            return;
        }
        // Locked-TXID index — dashd's IsLocked(txid) equivalent for the IS
        // mining-safety hold: a tx WITH a known islock is safe to mine
        // immediately (TestPackageTransactions skips the 10-min hold for it).
        while (!m_relay_locks.has(locked_txid)
               && m_relay_locks.lock_count() >= MAX_ISLOCK_OUTPOINTS)
            if (!evict_relay_lock_locked(locked_txid)) break;
        const bool fresh = m_relay_locks.add(locked_txid);
        if (verified && m_relay_locks.exclusion_only(locked_txid)) {
            const std::set<std::pair<uint256, uint32_t>> named(inputs.begin(), inputs.end());
            std::vector<std::pair<uint256, uint32_t>> stale;
            if (const IslockStore::Lock* l = m_relay_locks.find(locked_txid))
                for (const auto& op : l->inputs)
                    if (!named.count(op)) stale.push_back(op);
            for (const auto& op : stale) m_relay_locks.release(op, locked_txid);
            m_relay_locks.clear_exclusion_only(locked_txid);
        }
        // Feed-liveness tick for the hold's ISLOCK_FEED_FRESH_SECS gate.
        m_last_islock_seen = std::time(nullptr);
        for (const auto& in : inputs) {
            if (!verified) {
                const uint256* v = m_verified_locks.owner(in);
                if (v != nullptr && *v != locked_txid)
                    continue;   // a verified lock owns this outpoint
                const uint256* k = m_relay_locks.owner(in);
                if (k != nullptr && *k != locked_txid
                    && (m_relay_locks.contested(in) || m_relay_locks.exclusion_only(*k)))
                    continue;   // co-claimed when this lock is kept
            }
            while (m_relay_locks.owner(in) == nullptr
                   && m_relay_locks.outpoint_count() >= MAX_ISLOCK_OUTPOINTS)
                if (!evict_relay_lock_locked(locked_txid)) break;
            relay_claim_locked(locked_txid, in, verified);
            // Defence 1: evict a conflicting pool entry right away.
            auto sit = m_spent_outputs.find(in);
            if (sit != m_spent_outputs.end() && sit->second != locked_txid
                && m_pool.count(sit->second)) {
                LOG_INFO << "[MEMPOOL] evicting islock-conflicting tx "
                         << sit->second.GetHex().substr(0, 16)
                         << " (outpoint locked to "
                         << locked_txid.GetHex().substr(0, 16) << ")";
                remove_tx_locked(sit->second);
            }
        }
        if (fresh) position_from_recent_blocks_locked(m_relay_locks, locked_txid);
    }

    size_t islock_outpoint_count() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_relay_locks.outpoint_count();
    }

    // ── N2: VERIFIED islock outpoints ────────────────────────────────────
    /// What add_verified_islock did.
    struct VerifiedLockAdd {
        /// Refused: another txid holds a verified lock on `outpoint`. This
        /// call changed nothing (no store write, no pool eviction).
        bool                         refused{false};
        std::pair<uint256, uint32_t> outpoint;
        uint256                      held_by;
        /// First adoption, and the locked tx is neither in the pool nor in a
        /// block on record: the caller asks peers for it.
        bool                         tx_missing{false};
        /// Locks the byte cap evicted to make room.
        size_t                       evicted{0};
    };

    /// Adopt a BLS-VERIFIED islock (CoinStateMaintainer::on_new_isdlock, after
    /// the verifier passed). Does everything add_islock does — the unverified
    /// relay lane has normally run for the same lock already, so that part is
    /// idempotent — and also records the outpoints in the VERIFIED map.
    ///
    /// add_islock evicts the conflicting pool entry and the G4 selection guard
    /// keeps it out of NEW templates, but a template built and served before
    /// the lock arrived still carries it, and a block won on that job is
    /// rejected (Dash Core v24.0.2 validation.cpp:2811-2829, conflict-tx-lock;
    /// the waiver there applies only to a block that is already ChainLocked).
    /// The verified map is what may act on that: the emit gate's belt
    /// (verified_islock_conflict_in) and the forced work refresh main_dash
    /// fires when the served template spends a just-verified lock's outpoint.
    /// The unverified map must not drive either: a forged lock would otherwise
    /// refuse templates or force clean_jobs notifies on demand.
    ///
    /// A second verified lock on a verified-locked outpoint (a different txid)
    /// is refused as a whole before the verified store or the pool changes:
    /// the lock held stays until a ChainLock decides (Dash Core
    /// PreVerifyIsLock, instantsend/instantsend.cpp:97-104@v24.0.5). Through
    /// the isdlock handler the relay lane has run first for the same message
    /// and may already have evicted a pool tx spending one of the refused
    /// lock's other inputs (relay-lane behaviour; the caller then revokes the
    /// relay-lane copy). The same lock again (same txid) is not a second
    /// lock: it is re-applied (its pool conflicts are evicted again).
    ///
    /// `tx_missing` is set on the lock's first adoption only: a lock held
    /// already does not ask for its tx again. `ask_for_tx` false (a drained
    /// lock): the lock records that its tx is never asked for, also not when
    /// a block holding the tx leaves the active chain (LockPrune::missing).
    VerifiedLockAdd add_verified_islock(const uint256& locked_txid,
                                        const std::vector<std::pair<uint256, uint32_t>>& inputs,
                                        bool ask_for_tx = true)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        VerifiedLockAdd r;
        for (const auto& in : inputs) {
            const uint256* held = m_verified_locks.owner(in);
            if (held != nullptr && *held != locked_txid) {
                r.refused  = true;
                r.outpoint = in;
                r.held_by  = *held;
                return r;
            }
        }
        add_islock_locked(locked_txid, inputs, /*verified=*/true);
        const bool fresh = m_verified_locks.add(locked_txid);
        if (fresh) m_verified_locks.set_ask_for_tx(locked_txid, ask_for_tx);
        for (const auto& in : inputs) m_verified_locks.claim(locked_txid, in);
        if (fresh) position_from_recent_blocks_locked(m_verified_locks, locked_txid);
        r.evicted = enforce_verified_lock_cap_locked(locked_txid);
        const IslockStore::Lock* l = m_verified_locks.find(locked_txid);
        r.tx_missing = fresh && l != nullptr && !l->mined && !m_pool.count(locked_txid);
        return r;
    }

    /// What revoke_unverified_islock undid.
    struct IslockRevoke {
        bool   hold_restored{false};       // txid left the relay-lane store (the hold applies again)
        size_t g4_cleared{0};              // outpoint entries this lock wrote, removed
        size_t g4_restored{0};             // entries it had overwritten, back to the verified lock
    };

    /// Lane 2 REFUSED this lock (BLS verification failed, or a verified lock
    /// already holds one of its inputs): undo what the unverified relay lane
    /// (on_islock -> add_islock) did with it. Dash Core only ever acts on
    /// locks it verified and stored (its IsLocked short-circuit of
    /// IsTxSafeForMining, miner.cpp:430-436), so a refused lock must not keep
    /// a tx out of the 600 s mining-safety hold or keep its outpoints excluded.
    /// Both lanes run synchronously in one isdlock handler (p2p_client.hpp:
    /// new_islock, then new_isdlock), so the revoke lands before any template
    /// can be built in between.
    ///
    ///   * txid: its relay-lane lock is removed unless a VERIFIED lock holds
    ///     the same txid (an unverified copy naming a verified txid changes nothing);
    ///   * each input: an entry this lock wrote (still mapped to its txid) is
    ///     removed, or set back to the VERIFIED lock's txid when the forged
    ///     lock had overwritten a verified entry (otherwise G4 would stop
    ///     excluding a tx the emit belt still refuses);
    ///   * the feed-liveness tick (m_last_islock_seen) is left alone: a
    ///     revocation must not make the feed look dark and disarm the hold;
    ///   * an EXCLUSION-ONLY lock on the txid stays as it is: the relay lane
    ///     changed nothing for this copy (add_islock_locked).
    ///
    /// Not undone: a pool entry add_islock already EVICTED stays evicted (it is
    /// re-relayed or mined elsewhere; the cost is fees, never a block).
    /// `bad_signature`: the signature failed against a quorum we hold (counted
    /// for islock_stats).
    IslockRevoke revoke_unverified_islock(const uint256& locked_txid,
                                          const std::vector<std::pair<uint256, uint32_t>>& inputs,
                                          bool bad_signature = false)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (bad_signature) ++m_islock_revoked_bad_signature;
        return revoke_unverified_islock_locked(locked_txid, inputs);
    }

    IslockRevoke revoke_unverified_islock_locked(const uint256& locked_txid,
                                                 const std::vector<std::pair<uint256, uint32_t>>& inputs)
    {
        IslockRevoke r;
        const bool kept = m_relay_locks.exclusion_only(locked_txid);
        // No verified lock holds the txid: its relay-lane lock goes as a whole
        // (one pass over its inputs); only verified-owned outpoints are
        // looked at one by one, to point them back at the verified lock.
        const bool whole = !kept && !m_verified_locks.has(locked_txid);
        for (const auto& in : inputs) {
            if (const uint256* v = m_verified_locks.owner(in)) {
                const uint256 vt = *v;
                const uint256* cur = m_relay_locks.owner(in);
                if (cur == nullptr || *cur != vt) {
                    // Its relay-lane copy may have left (count bound): back,
                    // with the verified lock's positions.
                    if (m_relay_locks.add(vt)) {
                        const IslockStore::Lock* vl = m_verified_locks.find(vt);
                        const auto mined    = vl ? vl->mined : std::nullopt;
                        const auto conflict = vl ? vl->conflict : std::nullopt;
                        if (mined)    m_relay_locks.set_mined(vt, *mined);
                        if (conflict) m_relay_locks.set_conflict(vt, *conflict);
                    }
                    relay_claim_locked(vt, in, /*verified=*/true);
                    ++r.g4_restored;
                }
                continue;
            }
            if (kept) continue;
            if (whole) {
                const uint256* cur = m_relay_locks.owner(in);
                if (cur != nullptr && *cur == locked_txid) ++r.g4_cleared;
            } else if (m_relay_locks.release(in, locked_txid)) {
                ++r.g4_cleared;
            }
        }
        if (whole && m_relay_locks.erase(locked_txid)) r.hold_restored = true;
        return r;
    }

    // ── Unverifiable locks: the signing quorum is not held ───────────────
    /// What keep_unverifiable_islock did.
    struct UnverifiableLockKeep {
        bool         kept{false};      // the relay-lane lock is exclusion-only now
        bool         over_cap{false};  // its outpoints exceed MAX_UNVERIFIABLE_LOCK_OUTPOINTS
        size_t       outpoints{0};     // the outpoints it keeps excluded (over_cap: it would)
        size_t       released{0};      // exclusion-only locks the expiry or the sub-cap released
        bool         released_self{false};   // this lock among them
        IslockRevoke revoked;          // not kept: what was undone instead
    };

    /// The verifier could select no quorum we hold for this lock, and the
    /// lock passed every check Dash Core runs before signature work
    /// (islock_verify.hpp classify_islock: QuorumNotHeld). Such a lock names
    /// an older cycle, or the previous cycle while our retained set is empty
    /// (after a restart between rotations); valid locks arrive in both cases.
    /// Dash Core refuses a block carrying a tx that conflicts with a lock it
    /// holds (validation.cpp:2828-2846@v24.0.5, conflict-tx-lock), so the
    /// relay-lane lock is kept EXCLUSION-ONLY:
    ///   * its outpoint claims stay: the G4 guard keeps every spend of them by
    ///     another txid out of templates;
    ///   * its txid is not locked: no mining-hold short-circuit
    ///     (islock_txid_known is false);
    ///   * nothing in the verified store: no emit-gate belt, no forced
    ///     refresh, no request for its tx.
    /// It leaves as a relay-lane lock does (Lock lifetime below: a verified
    /// ChainLock on a block of the active chain holding its tx, or spending
    /// one of its outpoints with another tx; the relay-lane count bound),
    /// when a verified lock takes its last outpoint, at the sub-cap
    /// (MAX_UNVERIFIABLE_LOCK_OUTPOINTS, the oldest first), or once kept
    /// longer than UNVERIFIABLE_LOCK_KEEP_SECS (expire_unverifiable_islocks).
    /// A verified copy of it later locks it as usual (add_verified_islock).
    ///
    /// The lock claims every outpoint it names that the relay lane left alone
    /// (one another lock holds is co-claimed: contested), and so does a later
    /// copy naming the same txid with other outpoints, unless a verified lock
    /// owns the outpoint.
    ///
    /// Not kept, and revoked as a refused lock instead: a verified lock holds
    /// the txid (Dash Core keeps one lock per txid, instantsend/
    /// instantsend.cpp:93-96@v24.0.5), the relay lane holds no outpoint for
    /// it, or it would claim more than MAX_UNVERIFIABLE_LOCK_OUTPOINTS
    /// outpoints (refused before anything is released; an exclusion-only lock
    /// then keeps what it held).
    UnverifiableLockKeep keep_unverifiable_islock(const uint256& locked_txid,
                                                  const std::vector<std::pair<uint256, uint32_t>>& inputs,
                                                  int64_t now = std::time(nullptr))
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        UnverifiableLockKeep r;
        const IslockStore::Lock* l = m_relay_locks.find(locked_txid);
        if (m_verified_locks.has(locked_txid) || l == nullptr) {
            r.revoked = revoke_unverified_islock_locked(locked_txid, inputs);
            return r;
        }
        const bool was_kept = m_relay_locks.exclusion_only(locked_txid);
        if (was_kept && m_relay_locks.pinned(locked_txid)) {
            // A read-back hold waiting for its slice: kept as it is, as one
            // over the sub-cap; a copy adds no claims to it.
            r.kept = true;
            r.outpoints = l->inputs.size();
            return r;
        }
        std::vector<std::pair<uint256, uint32_t>> extra;
        for (const auto& in : inputs) {
            if (l->inputs.count(in)) continue;
            const uint256* v = m_verified_locks.owner(in);
            if (v != nullptr && *v != locked_txid) continue;   // a verified lock owns it
            extra.push_back(in);
        }
        r.outpoints = l->inputs.size() + extra.size();
        if (r.outpoints > MAX_UNVERIFIABLE_LOCK_OUTPOINTS) {
            r.over_cap = true;
            if (was_kept) {
                r.kept = true;
                r.outpoints = l->inputs.size();
            } else {
                r.revoked = revoke_unverified_islock_locked(locked_txid, inputs);
            }
            return r;
        }
        for (const auto& in : extra) {
            if (m_relay_locks.owner(in) != nullptr) {
                m_relay_locks.co_claim(locked_txid, in);
                continue;
            }
            while (m_relay_locks.outpoint_count() >= MAX_ISLOCK_OUTPOINTS)
                if (!evict_relay_lock_locked(locked_txid)) break;
            m_relay_locks.claim(locked_txid, in);
        }
        l = m_relay_locks.find(locked_txid);
        if (l == nullptr || l->inputs.empty()) {
            r.outpoints = 0;
            r.revoked = revoke_unverified_islock_locked(locked_txid, inputs);
            return r;
        }
        m_relay_locks.set_exclusion_only(locked_txid, now);
        r.released = release_unverifiable_locks_locked(now);
        if (const IslockStore::Lock* k = m_relay_locks.find(locked_txid)) {
            r.kept = true;
            r.outpoints = k->inputs.size();
        } else {
            r.released_self = true;
        }
        return r;
    }

    /// Release the exclusion-only locks kept longer than
    /// UNVERIFIABLE_LOCK_KEEP_SECS at `now` (and any over the sub-cap).
    /// Returns how many left.
    size_t expire_unverifiable_islocks(int64_t now = std::time(nullptr))
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return release_unverifiable_locks_locked(now);
    }

    size_t unverifiable_lock_count() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_relay_locks.exclusion_only_count();
    }
    size_t unverifiable_lock_outpoints() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_relay_locks.exclusion_only_outpoints();
    }
    /// The relay-lane store keeps `txid` exclusion-only.
    bool unverifiable_islock_kept(const uint256& txid) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_relay_locks.exclusion_only(txid);
    }
    /// An exclusion-only hold: when it was marked (seconds) and its adoption
    /// order in the relay-lane store. A hold that left and came back differs
    /// in one of them (the order always; the mark unless in the same second).
    struct UnverifiableHold {
        int64_t  marked_at{0};
        uint64_t seq{0};
        bool operator==(const UnverifiableHold&) const = default;
    };
    /// The exclusion-only hold of `txid`; nullopt when the relay-lane store
    /// does not keep it exclusion-only.
    std::optional<UnverifiableHold> unverifiable_islock_hold(const uint256& txid) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto at = m_relay_locks.exclusion_marked_at(txid);
        const IslockStore::Lock* l = m_relay_locks.find(txid);
        if (!at || l == nullptr) return std::nullopt;
        return UnverifiableHold{*at, l->seq};
    }
    /// A read-back lock's exclusion-only hold waits for its slice: the
    /// sub-cap release passes it over until unpin_restored_islock (the
    /// expiry does not). The pin leaves with the hold.
    void pin_restored_islock(const uint256& txid)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_relay_locks.pin_exclusion_only(txid, true);
    }
    void unpin_restored_islock(const uint256& txid)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_relay_locks.pin_exclusion_only(txid, false);
    }
    /// The exclusion-only hold of `txid` is pinned (pin_restored_islock).
    bool restored_islock_pinned(const uint256& txid) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_relay_locks.pinned(txid);
    }
    /// Exclusion-only locks the expiry or the sub-cap released, in all.
    uint64_t unverifiable_locks_released() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_unverifiable_released_expiry + m_unverifiable_released_cap;
    }

    /// The InstantSend lock stores' counts (/local_stats "islock"), read in
    /// one go under the pool lock. Releases count exclusion-only locks.
    struct IslockStats {
        size_t   verified_held{0};        // verified locks held
        size_t   unverified_kept{0};      // outpoints exclusion-only locks keep excluded
        size_t   unverified_locks{0};     // exclusion-only locks
        size_t   unverified_cap{0};       // MAX_UNVERIFIABLE_LOCK_OUTPOINTS
        uint64_t released_chainlock{0};   // by a ChainLock (or the keep-lock depth, ChainLocks off)
        uint64_t released_expiry{0};
        uint64_t released_cap{0};
        uint64_t released_relay_bound{0}; // by the relay-lane store's count bound
        size_t   contested{0};            // contested outpoints
        uint64_t revoked{0};              // locks revoked: bad signature against a held quorum
    };
    IslockStats islock_stats() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        IslockStats s;
        s.verified_held      = m_verified_locks.lock_count();
        s.unverified_kept    = m_relay_locks.exclusion_only_outpoints();
        s.unverified_locks   = m_relay_locks.exclusion_only_count();
        s.unverified_cap     = MAX_UNVERIFIABLE_LOCK_OUTPOINTS;
        s.released_chainlock = m_unverifiable_released_chainlock;
        s.released_expiry    = m_unverifiable_released_expiry;
        s.released_cap       = m_unverifiable_released_cap;
        s.released_relay_bound = m_unverifiable_released_relay_bound;
        s.contested          = m_relay_locks.contested_count();
        s.revoked            = m_islock_revoked_bad_signature;
        return s;
    }
    /// The txid the G4 guard holds outpoint `op` locked to (the verified
    /// entry first, then the relay-lane one); nullopt when none.
    std::optional<uint256> islock_owner(const std::pair<uint256, uint32_t>& op) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (const uint256* v = m_verified_locks.owner(op)) return *v;
        if (const uint256* t = m_relay_locks.owner(op)) return *t;
        return std::nullopt;
    }

    /// Two or more unverified locks claim `op` for different txids, one of
    /// them exclusion-only (the G4 guard refuses every spend of it unless a
    /// verified lock owns it).
    bool islock_contested(const std::pair<uint256, uint32_t>& op) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_relay_locks.contested(op);
    }

    /// Hold short-circuit probe (dashd IsLocked(txid) equivalent) for KATs
    /// and diagnostics: the relay-lane store locks `txid` (an exclusion-only
    /// lock does not).
    bool islock_txid_known(const uint256& txid) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_relay_locks.is_locked(txid);
    }

    /// First tx of an already-built body that spends an outpoint a VERIFIED
    /// islock assigns to a different txid (nullopt = none). `txids` parallel
    /// to `txs` when available (DashWorkData m_txs / m_tx_hashes).
    template <typename TxT>
    std::optional<IslockConflict>
    verified_islock_conflict_in(const std::vector<TxT>& txs,
                                const std::vector<uint256>& txids) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_verified_locks.outpoint_count() == 0) return std::nullopt;
        return first_islock_conflict(txs, txids,
            [this](const std::pair<uint256, uint32_t>& op) -> std::optional<uint256> {
                const uint256* t = m_verified_locks.owner(op);
                if (t == nullptr) return std::nullopt;
                return *t;
            });
    }

    size_t verified_islock_outpoint_count() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_verified_locks.outpoint_count();
    }

    // ── Lock lifetime (Dash Core v24.0.5) ────────────────────────────────
    /// A lock stays until the block that confirmed its tx, or a block spending
    /// one of its inputs with another tx, is ChainLocked; leaving the pool, a
    /// block connect and a count of newer locks no longer end it.
    ///
    ///   * record_lock_positions_for_block: a block on the active chain
    ///     records itself on the locks whose tx it holds (`mined`) and on the
    ///     locks an input of which it spends with another tx (`conflict`) —
    ///     Dash Core WriteBlockISLocks (net_instantsend.cpp:543-580);
    ///   * forget_lock_positions_off_chain: positions naming a block no longer
    ///     on the active chain are cleared (RemoveBlockISLocks, :582-587); the
    ///     block's re-connect records them again;
    ///   * prune_confirmed_locks(H): on a verified ChainLock at H, the locks
    ///     confirmed at or below H on the active chain leave
    ///     (RemoveConfirmedInstantSendLocks, instantsend.cpp:537-563), and a
    ///     lock whose input another tx spent there leaves with the locks
    ///     built on it (RemoveConflictingLock, instantsend.cpp:361-371). With
    ///     ChainLocks off the caller prunes, `conflicts` false, the locks
    ///     confirmed at or below tip - nInstantSendKeepLock: only locks whose
    ///     own tx is there (UpdatedBlockTip -> RemoveConfirmedInstantSendLocks,
    ///     net_instantsend.cpp:520-535).
    ///
    /// Both stores follow it; the verified store's only other bound is a byte
    /// cap (set_verified_lock_byte_cap), a safety bound reached only when
    /// ChainLocks stop for a long time.

    /// Record where block `at` confirms locked txs or spends locked outpoints.
    /// The caller passes blocks on the active chain only.
    void record_lock_positions_for_block(const dash::coin::BlockType& block, const ChainPos& at)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_relay_locks.empty() && m_verified_locks.empty()) return;
        for (size_t i = 1; i < block.m_txs.size(); ++i) {   // the coinbase spends nothing
            const auto& tx = block.m_txs[i];
            const uint256 txid = dash_txid(tx);
            for (IslockStore* s : {&m_relay_locks, &m_verified_locks}) {
                if (s->has(txid)) s->set_mined(txid, at);
                for (const auto& vin : tx.vin)
                    for (const auto& c : s->claimants({vin.prevout.hash, vin.prevout.index}))
                        if (c != txid) s->set_conflict(c, at);
            }
        }
    }

    /// What a prune or a position clear did (verified store; the relay-lane
    /// store follows the same rule and is not counted).
    struct LockPrune {
        size_t confirmed{0};            // locks whose tx is in a ChainLocked block
        size_t conflicting{0};          // locks another tx in such a block spends an input of
        size_t chained{0};              // locks built on those (removed with them)
        size_t positions_cleared{0};    // positions naming a block not on the active chain
        std::vector<uint256> missing;   // locks whose tx is now neither pooled nor in a block on record
    };

    /// Prune the locks confirmed at or below `height` on the active chain
    /// (`active_hash_at(h)` is the active chain's block hash at h), and, when
    /// `conflicts` (a verified ChainLock), the locks an input of which another
    /// tx spent there, with the locks built on them. Positions at or below
    /// `height` naming a block not on the active chain are cleared instead.
    /// No lookup: nothing is pruned. The lookup runs outside the pool lock (it
    /// reads the header chain, which has its own).
    LockPrune prune_confirmed_locks(uint32_t height,
                                    const std::function<std::optional<uint256>(uint32_t)>& active_hash_at,
                                    bool conflicts = true)
    {
        LockPrune r;
        if (!active_hash_at) return r;
        std::set<IslockStore::BlockKey> held, ring;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const IslockStore* s : {&m_relay_locks, &m_verified_locks})
                for (const auto& b : s->blocks(height)) held.insert(b);
            if (held.empty()) return r;
            ring_block_keys_locked(ring);
        }
        std::set<IslockStore::BlockKey> keys = held;
        keys.insert(ring.begin(), ring.end());
        const auto on_chain = lock_blocks_on_chain(keys, active_hash_at);
        std::lock_guard<std::mutex> lock(m_mutex);
        bool cleared = false;
        for (const auto& b : held)
            if (!on_chain.count(b)) cleared |= clear_lock_block_locked(b, r);
        // A lock whose position named a block off the active chain takes its
        // on-chain block, when one is recorded.
        if (cleared) rederive_lock_positions_locked(on_chain);
        std::set<IslockStore::BlockKey> due;
        for (const IslockStore* s : {&m_relay_locks, &m_verified_locks})
            for (const auto& b : s->blocks(height))
                if (on_chain.count(b)) due.insert(b);
        const size_t kept_before = m_relay_locks.exclusion_only_count();
        for (const auto& b : due) {
            prune_lock_block_locked(m_relay_locks, b, nullptr, conflicts);
            prune_lock_block_locked(m_verified_locks, b, &r, conflicts);
        }
        m_unverifiable_released_chainlock += kept_before - m_relay_locks.exclusion_only_count();
        // A lock a re-derived position confirmed is no longer missing.
        r.missing.erase(std::remove_if(r.missing.begin(), r.missing.end(),
                                       [this](const uint256& t) {
                                           const IslockStore::Lock* l = m_verified_locks.find(t);
                                           return l == nullptr || l->mined.has_value();
                                       }),
                        r.missing.end());
        return r;
    }

    /// Clear every lock position naming a block no longer on the active
    /// chain, then give the locks without a position the recorded on-chain
    /// block that holds their tx (or spends one of their inputs), if any. No
    /// lookup: nothing changes (a position is only ever acted on after the
    /// same check).
    LockPrune forget_lock_positions_off_chain(
        const std::function<std::optional<uint256>(uint32_t)>& active_hash_at)
    {
        LockPrune r;
        if (!active_hash_at) return r;
        std::set<IslockStore::BlockKey> held, ring;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_relay_locks.empty() && m_verified_locks.empty()) return r;
            for (const IslockStore* s : {&m_relay_locks, &m_verified_locks})
                for (const auto& b : s->blocks()) held.insert(b);
            ring_block_keys_locked(ring);
        }
        std::set<IslockStore::BlockKey> keys = held;
        keys.insert(ring.begin(), ring.end());
        const auto on_chain = lock_blocks_on_chain(keys, active_hash_at);
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& b : held)
            if (!on_chain.count(b)) clear_lock_block_locked(b, r);
        rederive_lock_positions_locked(on_chain);
        r.missing.erase(std::remove_if(r.missing.begin(), r.missing.end(),
                                       [this](const uint256& t) {
                                           const IslockStore::Lock* l = m_verified_locks.find(t);
                                           return l == nullptr || l->mined.has_value();
                                       }),
                        r.missing.end());
        return r;
    }

    /// Clear the lock positions block `at` recorded (the live lane refused
    /// it: Dash Core rejects it, so it confirms nothing).
    LockPrune forget_lock_positions_of_block(const ChainPos& at)
    {
        LockPrune r;
        std::lock_guard<std::mutex> lock(m_mutex);
        clear_lock_block_locked(IslockStore::BlockKey{at.height, at.hash}, r);
        return r;
    }

    /// A verified lock holds `txid`, and its tx is neither in the pool nor in
    /// a block on record — what asking peers for it is for.
    bool locked_tx_missing(const uint256& txid) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const IslockStore::Lock* l = m_verified_locks.find(txid);
        return l != nullptr && !l->mined && !m_pool.count(txid);
    }

    /// The verified store's byte cap (default DEFAULT_VERIFIED_LOCK_BYTES).
    void set_verified_lock_byte_cap(size_t bytes)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_verified_lock_byte_cap = bytes;
    }
    bool verified_islock_held(const uint256& txid) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_verified_locks.has(txid);
    }
    size_t verified_lock_count() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_verified_locks.lock_count();
    }
    size_t verified_lock_bytes() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_verified_locks.bytes();
    }
    size_t verified_locks_awaiting_chainlock() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_verified_locks.awaiting_chainlock_count();
    }
    size_t relay_lock_count() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_relay_locks.lock_count();
    }
    /// The block recorded as confirming lock `txid` (verified or relay-lane
    /// store); nullopt when none, or no such lock.
    std::optional<ChainPos> lock_mined_at(const uint256& txid, bool verified) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const IslockStore::Lock* l = (verified ? m_verified_locks : m_relay_locks).find(txid);
        if (l == nullptr) return std::nullopt;
        return l->mined;
    }
    /// Input-set elements both lock stores visited removing inputs, in all
    /// (IslockStore::input_steps: one per removed input).
    uint64_t lock_store_input_steps() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_relay_locks.input_steps() + m_verified_locks.input_steps();
    }
    /// Locks the verified store's byte cap evicted, in all.
    uint64_t verified_locks_cap_evicted() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_verified_cap_evicted;
    }

    // ── Lock persistence (islock_persist.hpp) ────────────────────────────
    /// The isdlock a held lock came from: its inputs in their signed order,
    /// its cycleHash and signature, so that a saved lock can be verified
    /// again when it is read back.
    struct IslockProof {
        std::vector<std::pair<uint256, uint32_t>> inputs;
        uint256                                   cycle_hash;
        std::array<uint8_t, 96>                   sig{};
    };

    /// Remember the isdlock behind a lock the verified store holds, or the
    /// relay-lane store keeps exclusion-only (CoinStateMaintainer, after it
    /// adopted or kept the lock). The map is bounded by its inputs, in two
    /// parts: the isdlocks of verified locks by the verified store's
    /// outpoints plus ISLOCK_PROOF_SLACK_INPUTS, the others by the
    /// exclusion-only outpoints plus as many, so an exclusion-only hold
    /// whose claims dropped never keeps a verified lock's isdlock out.
    /// Proofs of locks no longer held are dropped once the map holds more
    /// than twice the held locks plus ISLOCK_PROOF_SLACK entries, or its part
    /// would go over its bound (looked for only when a lock left a store
    /// since the last look, or one not held was remembered); a proof that
    /// would still go over is not kept (its lock is not saved). Proofs of
    /// locks no longer held are never saved. Returns whether it was kept.
    bool remember_islock_proof(const uint256& txid, IslockProof proof)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (const auto old = m_islock_proofs.find(txid); old != m_islock_proofs.end())
            forget_islock_proof_locked(old);
        const bool verified = m_verified_locks.has(txid);
        const size_t n = proof.inputs.size();
        auto over = [&] {
            return verified ? m_islock_proof_inputs_verified + n
                                  > m_verified_locks.outpoint_count() + ISLOCK_PROOF_SLACK_INPUTS
                            : m_islock_proof_inputs_kept + n
                                  > m_relay_locks.exclusion_only_outpoints() + ISLOCK_PROOF_SLACK_INPUTS;
        };
        const size_t held = m_verified_locks.lock_count() + m_relay_locks.exclusion_only_count();
        const uint64_t erased = m_verified_locks.erased() + m_relay_locks.erased();
        const bool unheld_may_exist = m_islock_proof_unheld || erased != m_islock_proof_looked_at;
        if (unheld_may_exist && (m_islock_proofs.size() + 1 > 2 * held + ISLOCK_PROOF_SLACK || over())) {
            for (auto it = m_islock_proofs.begin(); it != m_islock_proofs.end();) {
                if (m_verified_locks.has(it->first) || m_relay_locks.exclusion_only(it->first)) ++it;
                else it = forget_islock_proof_locked(it);
            }
            m_islock_proof_looked_at = erased;
            m_islock_proof_unheld = false;
        }
        if (over()) return false;
        if (verified) {
            m_islock_proof_verified.insert(txid);
            m_islock_proof_inputs_verified += n;
        } else {
            m_islock_proof_inputs_kept += n;
            if (!m_relay_locks.exclusion_only(txid)) m_islock_proof_unheld = true;
        }
        m_islock_proofs.emplace(txid, std::move(proof));
        return true;
    }
    size_t islock_proof_count() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_islock_proofs.size();
    }
    /// The inputs the remembered isdlocks name, in all.
    size_t islock_proof_inputs() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_islock_proof_inputs_verified + m_islock_proof_inputs_kept;
    }

    /// The locks to save: the verified store's locks in adoption order, then
    /// the relay-lane store's exclusion-only locks in the order they were
    /// marked, each with its positions and its proof; an exclusion-only lock
    /// also with every outpoint it claims (the union of the copies that
    /// named its txid). A lock without a proof is not saved.
    std::vector<IslockRecord> islock_records() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto record = [this](const uint256& t, const IslockStore::Lock& l) -> std::optional<IslockRecord> {
            const auto p = m_islock_proofs.find(t);
            if (p == m_islock_proofs.end()) return std::nullopt;
            IslockRecord r;
            r.txid       = t;
            r.inputs     = p->second.inputs;
            r.cycle_hash = p->second.cycle_hash;
            r.sig        = p->second.sig;
            r.mined      = l.mined;
            r.conflict   = l.conflict;
            return r;
        };
        std::vector<std::pair<std::pair<int64_t, uint64_t>, IslockRecord>> verified, kept;
        m_verified_locks.for_each([&](const uint256& t, const IslockStore::Lock& l) {
            if (auto r = record(t, l)) verified.emplace_back(std::make_pair(int64_t{0}, l.seq), std::move(*r));
        });
        m_relay_locks.for_each([&](const uint256& t, const IslockStore::Lock& l) {
            const auto at = m_relay_locks.exclusion_marked_at(t);
            if (!at || l.inputs.empty()) return;
            if (auto r = record(t, l)) {
                r->exclusion_only = true;
                r->marked_at      = *at;
                r->claims.assign(l.inputs.begin(), l.inputs.end());
                kept.emplace_back(std::make_pair(*at, l.seq), std::move(*r));
            }
        });
        auto by_key = [](const auto& a, const auto& b) { return a.first < b.first; };
        std::sort(verified.begin(), verified.end(), by_key);
        std::sort(kept.begin(), kept.end(), by_key);
        std::vector<IslockRecord> out;
        out.reserve(verified.size() + kept.size());
        for (auto& v : verified) out.push_back(std::move(v.second));
        for (auto& k : kept) out.push_back(std::move(k.second));
        return out;
    }

    /// Give lock `txid` the positions it was saved with, in either store that
    /// holds it (a read-back lock; the caller checked the blocks are on the
    /// active chain).
    void restore_lock_positions(const uint256& txid, const std::optional<ChainPos>& mined,
                                const std::optional<ChainPos>& conflict)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (IslockStore* s : {&m_relay_locks, &m_verified_locks}) {
            if (!s->has(txid)) continue;
            if (mined) s->set_mined(txid, *mined);
            if (conflict) s->set_conflict(txid, *conflict);
        }
    }

    /// A read-back lock the verifier refused: the outpoints the refused copy
    /// names (`inputs`) leave its exclusion-only hold; the others, claimed by
    /// other copies of the txid, stay until the hold's mark expires. The hold
    /// leaves once it claims nothing. Nothing changes when the txid is not
    /// held exclusion-only or a verified lock holds it. Returns the outpoints
    /// released.
    size_t release_refused_restored_islock(const uint256& txid,
                                           const std::vector<std::pair<uint256, uint32_t>>& inputs)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_relay_locks.exclusion_only(txid) || m_verified_locks.has(txid)) return 0;
        size_t n = 0;
        for (const auto& op : inputs)
            if (m_relay_locks.release(op, txid)) ++n;
        const IslockStore::Lock* l = m_relay_locks.find(txid);
        if (l != nullptr && l->inputs.empty()) m_relay_locks.erase(txid);
        return n;
    }

    /// The feed-liveness tick (when a lock was last seen; 0 = never). A
    /// read-back of saved locks leaves it as it was.
    time_t islock_feed_seen_at() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_last_islock_seen;
    }
    void set_islock_feed_seen_at(time_t t)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_last_islock_seen = t;
    }

    void evict_expired()
    {
        time_t cutoff = std::time(nullptr) - m_expiry_sec;
        std::lock_guard<std::mutex> lock(m_mutex);
        int evicted = 0;
        while (!m_time_index.empty()
               && m_time_index.begin()->first < cutoff) {
            evict_one_locked(m_time_index.begin()->second);
            ++evicted;
        }
        if (evicted > 0) {
            LOG_INFO << "[MEMPOOL] expiry sweep evicted " << evicted
                     << " entries (older than " << (m_expiry_sec / 3600)
                     << "h), remaining=" << m_pool.size();
        }
    }

    void clear()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_pool.clear();
        m_time_index.clear();
        m_spent_outputs.clear();
        m_feerate_index.clear();
        m_relay_locks.clear();
        m_verified_locks.clear();
        m_islock_proofs.clear();
        m_islock_proof_verified.clear();
        m_islock_proof_inputs_verified = 0;
        m_islock_proof_inputs_kept = 0;
        m_islock_proof_unheld = false;
        m_islock_proof_looked_at = m_verified_locks.erased() + m_relay_locks.erased();
        m_last_islock_seen = 0;
        m_fee_deltas.clear();
        m_fee_delta_order.clear();
        m_total_bytes = 0;
        m_unknown_ids.clear();
        m_unknown_bytes = 0;
        m_unknown_next_sweep = 0;
    }

    /// Re-attempt fee computation for entries marked fee_known=false, and
    /// for unknown-input DSTX entries admitted at fee 0. Call after a
    /// block-connect: the block's outputs are now in UTXO and may resolve
    /// previously-unknown inputs. An entry whose inputs are all known
    /// leaves the unknown-input class; one whose inputs then total less
    /// than its outputs leaves the pool (bad-txns-in-belowout); one with
    /// an input in no coin source joins the class. Then the class limits
    /// run. Returns the number of newly-resolved entries kept in the pool.
    ///
    /// An entry priced here meets the fee floors now (fee_floor_refusal_locked)
    /// and leaves the pool if it fails them: Dash Core prices every tx when it
    /// admits it (an orphan when its parents arrive) and never holds one below
    /// them, and this pool admitted the entry only because it could not price
    /// it then. Its in-pool children stay, as with any removal here; the
    /// selector drops a child whose parent is gone.
    int recompute_unknown_fees(::core::coin::UTXOViewCache* utxo)
    {
        if (!utxo) return 0;
        std::lock_guard<std::mutex> lock(m_mutex);
        int resolved = 0, still_unknown = 0;
        uint64_t resolved_fees = 0;
        std::vector<uint256> below_out;
        std::vector<uint256> refused;
        for (auto& [txid, entry] : m_pool) {
            // A DSTX admitted at fee 0 with unknown inputs (add_tx_locked).
            const bool forced = entry.fee_known && entry.inputs_unknown;
            if (entry.fee_known && !forced) continue;
            if (forced)
                m_feerate_index.erase(
                    FeeKey{entry.modified_fee(), entry.base_size, txid});
            FeeMiss miss = FeeMiss::none;
            const bool priced = compute_fee_locked(entry, utxo, &miss);
            if (miss == FeeMiss::input_unknown) unknown_class_add_locked(txid, entry);
            else unknown_class_leave_locked(entry);
            if (miss == FeeMiss::in_below_out) {
                below_out.push_back(txid);
                continue;
            }
            if (priced) {
                if (fee_floor_refusal_locked(entry)) {
                    refused.push_back(txid);
                    continue;
                }
                m_feerate_index.insert(
                    FeeKey{entry.modified_fee(), entry.base_size, txid});
                resolved_fees += entry.fee;
                ++resolved;
            } else {
                if (forced) {
                    // Still unpriceable: the DSTX keeps its fee-0 admission.
                    entry.fee = 0;
                    entry.fee_known = true;
                    m_feerate_index.insert(
                        FeeKey{entry.modified_fee(), entry.base_size, txid});
                }
                ++still_unknown;
            }
        }
        // Neither list is in the feerate index (a forced entry's key was
        // erased above, the rest are inserted only once kept), so the
        // fee_known removal path finds no stale key to erase.
        for (const auto& id : below_out) remove_tx_locked(id);
        m_refused_in_belowout += below_out.size();
        for (const auto& id : refused) remove_tx_locked(id);
        m_min_relay_fee_refusals += refused.size();
        limit_unknown_class_locked(now_locked());
        if (resolved > 0 || still_unknown > 0 || !below_out.empty() || !refused.empty()) {
            LOG_INFO << "[MEMPOOL] fee revalidation: resolved=" << resolved
                     << " still_unknown=" << still_unknown
                     << " in_belowout_removed=" << below_out.size()
                     << " refused_min_relay_fee=" << refused.size()
                     << " resolved_fees=" << resolved_fees << " sat"
                     << " pool_size=" << m_pool.size();
        }
        return resolved;
    }

    /// Run the unknown-input class limits now (expiry sweep when due, byte
    /// bound). The add path and recompute_unknown_fees run them too; the
    /// periodic stats tick calls this so expiry needs no new arrival.
    void maintain_unknown_class()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        limit_unknown_class_locked(now_locked());
    }

    /// Pool limit gauges ([MEMPOOL] stats line, explorer getmempoolinfo).
    struct LimitStats {
        size_t   entries{0};
        size_t   bytes{0};
        size_t   max_entries{0};
        size_t   unknown_entries{0};
        size_t   unknown_bytes{0};
        uint64_t unknown_expired{0};
        uint64_t unknown_evicted{0};
        uint64_t count_cap_evicted{0};
        uint64_t refused_tx_size{0};
        uint64_t refused_in_belowout{0};
        uint64_t refused_min_fee{0};
        uint64_t refused_dust{0};
        uint64_t cmpct_extra_hits{0};
        uint64_t expired_then_mined{0};
        size_t   extra_txn_held{0};
        size_t   expired_ids_held{0};
    };
    LimitStats limit_stats() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        LimitStats s;
        s.entries             = m_pool.size();
        s.bytes               = m_total_bytes;
        s.max_entries         = m_max_entries;
        s.unknown_entries     = m_unknown_ids.size();
        s.unknown_bytes       = m_unknown_bytes;
        s.unknown_expired     = m_unknown_expired;
        s.unknown_evicted     = m_unknown_evicted;
        s.count_cap_evicted   = m_count_cap_evicted;
        s.refused_tx_size     = m_refused_tx_size;
        s.refused_in_belowout = m_refused_in_belowout;
        s.refused_min_fee     = m_min_relay_fee_refusals;
        s.refused_dust        = m_dust_refusals;
        s.cmpct_extra_hits    = m_cmpct_extra_hits.load(std::memory_order_relaxed);
        s.expired_then_mined  = m_expired_then_mined;
        s.extra_txn_held      = m_extra_txn.size();
        s.expired_ids_held    = m_expired_ids.size();
        return s;
    }
    std::string limit_stats_line() const
    {
        const LimitStats s = limit_stats();
        return "[MEMPOOL] stats entries=" + std::to_string(s.entries)
             + "/" + std::to_string(s.max_entries)
             + " bytes=" + std::to_string(s.bytes)
             + " unknown_inputs=" + std::to_string(s.unknown_entries)
             + "/" + std::to_string(s.unknown_bytes) + "B"
             + " unknown_expired=" + std::to_string(s.unknown_expired)
             + " unknown_evicted=" + std::to_string(s.unknown_evicted)
             + " count_cap_evicted=" + std::to_string(s.count_cap_evicted)
             + " refused(tx_size/in_belowout)=" + std::to_string(s.refused_tx_size)
             + "/" + std::to_string(s.refused_in_belowout)
             + " refused_min_fee=" + std::to_string(s.refused_min_fee)
             + " refused_dust=" + std::to_string(s.refused_dust)
             + " cmpct_extra_hits=" + std::to_string(s.cmpct_extra_hits)
             + " extra_ring=" + std::to_string(s.extra_txn_held)
             + " expired_then_mined=" + std::to_string(s.expired_then_mined)
             + " (of the last " + std::to_string(EXPIRED_TXID_RING)
             + " expired; undercounts when more expire before a block carries one)";
    }

    /// The compact-block extra ring, oldest first (Dash Core
    /// vExtraTxnForCompact), for PartiallyDownloadedBlock::InitData.
    std::vector<std::pair<uint256, std::shared_ptr<const MutableTransaction>>>
    extra_txn_snapshot() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return {m_extra_txn.begin(), m_extra_txn.end()};
    }
    /// Extra-ring txs that filled a compact block slot (cmpct_extra_hits).
    void note_cmpct_extra_hits(size_t n) const
    {
        m_cmpct_extra_hits.fetch_add(n, std::memory_order_relaxed);
    }

    /// The entry cap (DEFAULT_MAX_ENTRIES unless set).
    void set_max_entries(size_t n)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_max_entries = n;
    }
    /// TEST SEAMS: the clock the unknown-input class and time_added read,
    /// and the seed of its random eviction.
    void set_clock_for_test(std::function<int64_t()> fn)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_now_fn = std::move(fn);
    }
    void seed_rng_for_test(uint64_t seed)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_rng.seed(seed);
    }
    /// Whether `txid` is in the unknown-input class.
    bool in_unknown_class(const uint256& txid) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pool.find(txid);
        return it != m_pool.end() && it->second.inputs_unknown;
    }
    /// TEST SEAM: every class slot names a pooled member that knows its
    /// slot, the members' bytes add up, and no other entry is marked.
    bool unknown_class_consistent_for_test() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        size_t bytes = 0;
        for (size_t i = 0; i < m_unknown_ids.size(); ++i) {
            auto it = m_pool.find(m_unknown_ids[i]);
            if (it == m_pool.end() || !it->second.inputs_unknown
                || it->second.unknown_slot != i)
                return false;
            bytes += it->second.base_size;
        }
        size_t marked = 0;
        for (const auto& kv : m_pool)
            if (kv.second.inputs_unknown) ++marked;
        return bytes == m_unknown_bytes && marked == m_unknown_ids.size();
    }

    // ── Queries ────────────────────────────────────────────────────

    bool contains(const uint256& txid) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_pool.count(txid) > 0;
    }

    /// Read-only diagnosis of one pool entry: is it a template candidate, and
    /// if not, which input could no coin source price. Feeds GET
    /// /mempool_entry (fee-parity shadow tooling: the comparator asks it for
    /// every tx dashd mined and we did not). Mutates nothing, not even the
    /// fee cache. The input walk mirrors compute_fee_locked's general path,
    /// source for source: our UTXO view, an in-pool parent, the live fold
    /// (fold_resolve), the fee-coin lookup.
    struct Probe {
        bool     in_pool{false};
        time_t   time_added{0};
        bool     fee_known{false};
        bool     fee_fold_proven{false};  ///< what the template selector gates on
        bool     in_feerate_index{false};
        uint64_t fee{0};
        uint64_t fee_delta{0};
        uint32_t base_size{0};
        int32_t  tx_type{0};
        uint32_t n_vin{0};
        uint32_t n_vin_unresolved{0};     ///< inputs no source can price now
        // Coin sources wired on this node.
        bool     utxo_view{false};
        bool     fold_live{false};        ///< fold_resolve can answer (wired and at tip)
        bool     fee_coin_lookup{false};
        // The first input no source could price (n_vin_unresolved > 0).
        uint32_t first_unresolved_vin{0};
        uint256  first_unresolved_hash;
        uint32_t first_unresolved_index{0};
        bool     first_unresolved_parent_in_pool{false};  ///< parent held, index past its vouts
        bool     first_unresolved_coin_spent{false};      ///< fee-coin lookup knows it, spent
    };
    Probe probe(const uint256& txid) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        Probe p;
        auto* utxo = m_utxo.load();
        p.utxo_view       = utxo != nullptr;
        p.fold_live       = fold_active();
        p.fee_coin_lookup = static_cast<bool>(m_fee_coin_lookup);
        auto it = m_pool.find(txid);
        if (it == m_pool.end()) return p;
        const MempoolEntry& e = it->second;
        p.in_pool          = true;
        p.time_added       = e.time_added;
        p.fee_known        = e.fee_known;
        p.fee_fold_proven  = e.fee_fold_proven;
        p.fee              = e.fee;
        p.fee_delta        = e.fee_delta;
        p.base_size        = e.base_size;
        p.tx_type          = static_cast<int32_t>(e.tx.type);
        p.n_vin            = static_cast<uint32_t>(e.tx.vin.size());
        p.in_feerate_index = e.fee_known
            && m_feerate_index.count(FeeKey{e.modified_fee(), e.base_size, txid}) > 0;
        for (uint32_t i = 0; i < e.tx.vin.size(); ++i) {
            const auto& vin = e.tx.vin[i];
            ::core::coin::Outpoint op(vin.prevout.hash, vin.prevout.index);
            ::core::coin::Coin coin;
            if (utxo && utxo->get_coin(op, coin)) continue;
            auto pit = m_pool.find(vin.prevout.hash);
            const bool parent_held = pit != m_pool.end();
            if (parent_held && vin.prevout.index < pit->second.tx.vout.size()) continue;
            if (fold_resolve(op, coin)) continue;
            bool spent = false;
            if (m_fee_coin_lookup) {
                ::core::coin::Coin fc;
                if (m_fee_coin_lookup(op, fc)) {
                    if (!fc.is_spent()) continue;
                    spent = true;
                }
            }
            if (p.n_vin_unresolved++ == 0) {
                p.first_unresolved_vin            = i;
                p.first_unresolved_hash           = vin.prevout.hash;
                p.first_unresolved_index          = vin.prevout.index;
                p.first_unresolved_parent_in_pool = parent_held;
                p.first_unresolved_coin_spent     = spent;
            }
        }
        return p;
    }

    /// The txids of `txids` the pool holds, read under one lock (one
    /// consistent view for a whole template body).
    std::set<uint256> contained(const std::set<uint256>& txids) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::set<uint256> out;
        for (const auto& id : txids)
            if (m_pool.count(id) > 0) out.insert(id);
        return out;
    }

    size_t size() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_pool.size();
    }

    size_t byte_size() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_total_bytes;
    }

    uint64_t total_known_fees() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        uint64_t sum = 0;
        for (const auto& [_, e] : m_pool) {
            if (e.fee_known) sum += e.fee;
        }
        return sum;
    }

    /// The type-9 asset unlocks in the pool, in txid order. Selection never
    /// takes them; the credit-pool follower's admission does
    /// (credit_pool_lane.hpp), so this is its candidate list.
    std::vector<MutableTransaction> asset_unlock_candidates() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<MutableTransaction> out;
        for (const auto& kv : m_pool)
            if (kv.second.tx.type == vendor::CAssetUnlockPayload::SPECIALTX_TYPE)
                out.push_back(kv.second.tx);
        return out;
    }

    std::optional<MempoolEntry> get_entry(const uint256& txid) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pool.find(txid);
        if (it == m_pool.end()) return std::nullopt;
        return it->second;
    }

    std::vector<uint256> all_txids() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<uint256> out;
        out.reserve(m_pool.size());
        for (auto& [txid, _] : m_pool) out.push_back(txid);
        return out;
    }

    /// Read-only display snapshot for the lite explorer API
    /// (/api/explorer/getmempoolinfo, getrawmempool). DISPLAY-ONLY: taken under
    /// m_mutex like every other accessor, it touches NO selection/gentx/fee
    /// path — it copies the same fields the dashboard already reads elsewhere
    /// into one atomic snapshot so the three explorer callbacks need a single
    /// lock acquisition. Feerate percentiles are computed over fee_known
    /// entries (feerate_satvb == 0 for unpriced txs, consistent with the DASH
    /// exclusion-discipline selector).
    struct MempoolSummary {
        struct Entry {
            uint256  txid;
            uint32_t base_size{0};
            uint64_t fee{0};
            bool     fee_known{false};
            double   feerate{0.0};   // sat/vB (== MempoolEntry::feerate_satvb())
            size_t   n_vin{0};
            size_t   n_vout{0};
            time_t   time_added{0};
        };
        size_t   tx_count{0};
        uint64_t total_bytes{0};
        uint64_t total_fees{0};       // sum of KNOWN fees (satoshi)
        size_t   fee_known_count{0};
        double   min_feerate{0.0};
        double   max_feerate{0.0};
        double   median_feerate{0.0};
        double   avg_feerate{0.0};
        time_t   oldest_time{0};
        std::vector<Entry> entries;
    };

    MempoolSummary get_summary() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        MempoolSummary s;
        s.tx_count    = m_pool.size();
        s.total_bytes = m_total_bytes;
        s.entries.reserve(m_pool.size());
        std::vector<double> frs;
        frs.reserve(m_pool.size());
        for (const auto& [txid, e] : m_pool) {
            MempoolSummary::Entry se;
            se.txid       = txid;
            se.base_size  = e.base_size;
            se.fee        = e.fee;
            se.fee_known  = e.fee_known;
            se.feerate    = e.feerate_satvb();
            se.n_vin      = e.tx.vin.size();
            se.n_vout     = e.tx.vout.size();
            se.time_added = e.time_added;
            if (e.fee_known) {
                s.total_fees += e.fee;
                ++s.fee_known_count;
                frs.push_back(se.feerate);
            }
            if (e.time_added > 0 &&
                (s.oldest_time == 0 || e.time_added < s.oldest_time))
                s.oldest_time = e.time_added;
            s.entries.push_back(std::move(se));
        }
        if (!frs.empty()) {
            std::sort(frs.begin(), frs.end());
            s.min_feerate    = frs.front();
            s.max_feerate    = frs.back();
            s.median_feerate = frs[frs.size() / 2];
            double sum = 0.0;
            for (double f : frs) sum += f;
            s.avg_feerate = sum / static_cast<double>(frs.size());
        }
        return s;
    }

    /// #107 PHASE 2: the pending type-8 (TRANSACTION_ASSET_LOCK) txs currently
    /// resident in the pool. The credit-pool fold (asset_lock_fold.hpp) accrues
    /// these into the embedded CbTx creditPoolBalance so it matches dashd's,
    /// which builds its template from the SAME pending locks. Returns the raw
    /// txs (not entries) — the fold reads only tx.vout / tx.extra_payload, and
    /// validity is re-checked by check_asset_lock_tx, so no fee/UTXO context is
    /// needed here. Deterministic order (std::map is txid-ascending) so the
    /// builder and the emit-gate re-derivation over the same snapshot agree.
    std::vector<MutableTransaction> pending_asset_lock_txs() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<MutableTransaction> out;
        for (const auto& [_, e] : m_pool) {
            if (e.tx.type == 8 /*CAssetLockPayload::SPECIALTX_TYPE*/)
                out.push_back(e.tx);
        }
        return out;
    }

    /// Snapshot of all transactions keyed by txid. Used (eventually)
    /// by BIP 152 compact-block reconstruction + by block-template
    /// builder in Phase C-TEMPLATE.
    std::map<uint256, MutableTransaction> all_txs_map() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::map<uint256, MutableTransaction> out;
        for (const auto& [txid, e] : m_pool) out[txid] = e.tx;
        return out;
    }

    /// BIP 152 short-id walk (Dash Core PartiallyDownloadedBlock::InitData:
    /// LOCK(pool->cs), then every pool->vTxHashes entry). Calls `fn` once per
    /// pooled tx, under the pool lock, with the tx by reference: nothing is
    /// copied here. The key is the INSTANCE hash Dash Core v24 keys vTxHashes
    /// by (txmempool.cpp GetInstanceHash): the pool key (dash_txid) for every
    /// tx except a version-2 asset unlock, whose stable txid zeroes the quorum
    /// signing info and so differs from the instance hash. `fn` returns false
    /// to stop the walk. It must not call back into this Mempool.
    template <typename Fn>
    void for_each_tx_by_instance_hash(Fn&& fn) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& [txid, e] : m_pool) {
            if (is_asset_unlock_with_stable_txid(e.tx)) {
                if (!fn(dash_instance_hash(e.tx), e.tx)) return;
            } else if (!fn(txid, e.tx)) {
                return;
            }
        }
    }

    /// Phase C-TEMPLATE prerequisite — fee-aware tx selection.
    /// Returns transactions in TOPOLOGICALLY-VALID feerate order (see G1
    /// below) up to `max_bytes` of base-size budget. Transactions with
    /// unknown fees are EXCLUDED — they'd poison the coinbasevalue if we
    /// included them at fee=0 vs dashd's GBT (which always knows
    /// fees because it sees the full mempool with full UTXO).
    ///
    /// ── ConnectBlock reject-surface audit gaps closed here ─────────────
    /// (frstrtr/the docs/DASH_CONNECTBLOCK_REJECT_SURFACE_AUDIT.md §1)
    ///
    /// G1 `bad-txns-inputs-missingorspent` — TOPOLOGICAL selection. The
    ///   pre-fix selector walked the feerate index strictly descending, so a
    ///   CPFP child that out-feed its parent was packed BEFORE (or without)
    ///   the parent — a consensus-invalid block on a winning share. Now every
    ///   candidate is expanded to its ancestor PACKAGE (all unselected
    ///   in-mempool ancestors, parents-first); the whole package is admitted
    ///   atomically or the child is dropped. A vin is satisfied only by a
    ///   live UTXO coin or by a parent ALREADY IN THE SELECTED SET /
    ///   earlier in this package — never by bare mempool membership.
    ///
    /// G2 `bad-blk-sigops` — sigop accounting (sigops.hpp). Running
    ///   legacy+P2SH sigop count, seeded with dashd's 100-sigop coinbase
    ///   reserve; a package that would reach MaxBlockSigOps (40k) is
    ///   skipped, mirroring dashd miner TestPackage.
    ///
    /// G3 `bad-txns-premature-spend-of-coinbase` — coinbase maturity. When
    ///   the caller supplies `next_height`, a vin resolved from the UTXO
    ///   view must be mature at that height (Coin::is_mature, DASH_LIMITS
    ///   coinbase_maturity=100) or the package is dropped. `next_height==0`
    ///   (legacy callers) skips the check.
    ///
    /// G4 `conflict-tx-lock` — islock conflicts. A vin spending an outpoint
    ///   that a known islock assigns to a DIFFERENT txid drops the package
    ///   (see add_islock for the tracking + the documented residual race).
    ///
    /// Stale-input guard: re-checks each candidate's inputs against
    /// the live UTXO + selected-set parents before including. Catches
    /// the brief window between tip-change and full_block arrival
    /// where remove_for_block hasn't yet evicted now-double-spent
    /// txs.
    ///
    /// Returns (selected, total_fees_sat).
    struct SelectedTx {
        MutableTransaction tx;
        uint64_t           fee{0};
        uint32_t           base_size{0};
    };

    /// dashd policy DEFAULT_ANCESTOR_LIMIT: a candidate whose in-mempool
    /// ancestor package exceeds this is dropped (unminable by dashd's own
    /// miner too — its mempool never admits deeper chains).
    static constexpr size_t MAX_PACKAGE_TXS = 25;

    // ── PER-TYPE SPECIAL-TX SELECTION MASK ────────────────────────────────
    // dashd's BlockAssembler builds the coinbase CbTx roots (merkleRootMNList
    // / merkleRootQuorums) and the DIP-0027 creditPoolBalance by APPLYING the
    // block's OWN special txs (BuildNewListFromBlock, GetCreditPoolDiffForBlock).
    // So a special tx may ride the embedded template ONLY when the template
    // side folds that same effect into the CbTx. Which types the builder can
    // account for varies at runtime (the SML fold may be unavailable, the
    // credit-pool seed may be stale), so selection admits special txs PER TYPE
    // rather than all-or-nothing. This mask is that per-type gate:
    //
    //   * types 1-4 (ProRegTx/ProUpServTx/ProUpRegTx/ProUpRevTx) — admitted
    //     when allow_mn_types (the template folds them into merkleRootMNList,
    //     sml_special_fold.hpp);
    //   * type 8 (AssetLock) — admitted when allow_locks (the template accrues
    //     the credit-pool lock term from the SELECTED body, asset_lock_fold.hpp)
    //     AND the lock passes check_asset_lock_tx (applied in selection, on
    //     every path, so a lock the fold refuses never rides the body);
    //   * types 5/6/7/9 — NEVER admitted through selection: type-5 is the
    //     coinbase itself, type-6 quorum commitments are builder-generated
    //     (dkg_commitments), type-9 AssetUnlock is admission-path-only
    //     (credit_pool_idx.hpp), and any mempool copy of these would duplicate
    //     or invalidate the mandatory builder-side object.
    //
    // Legacy bool compatibility: the historical parameter was `exclude_special`
    // (true = drop every special tx; false = admit ALL of them, the general
    // pricing/selection capability). The implicit constructor preserves BOTH
    // meanings byte-for-byte for every existing caller — `true` masks all
    // special out, `false`/default admits all — so only the embedded builder,
    // which now passes an explicit partial mask, changes behaviour.
    //
    // Dash Core v24 (the embedded builder sets these from its own inputs):
    //   * types 10-12 (ProDisTx/ProUpShareTx/ProUpSharedRegTx) — admitted when
    //     allow_v24_provider (DEPLOYMENT_V24 active for the block, the v24
    //     fold armed and no --embedded-include-v24-provider-txs=false opt-out:
    //     the template folds them, sml_special_fold.hpp); a
    //     ProDisTx may then spend its shared masternode's template-script
    //     collateral, the only spend Core allows of that coin;
    //   * hold_non_legacy_protx — a type 1-4 tx is never selected unless its
    //     payload parses with ProTx version 1 or 2 (is_v24_opt_out_protx:
    //     version 3, shared registrations included, and any payload that does
    //     not parse are held); set only by the
    //     --embedded-include-v24-provider-txs=false opt-out under v24, so
    //     every other mask leaves it as before;
    //   * type 7 (MNHF signal) — admitted when allow_mnhf (the builder runs
    //     Dash Core's CheckMNHFTx and the duplicate rule, mnhf_check.hpp);
    //   * v24_rules — the block's ContextualCheckTransaction type list is Core
    //     v24's (0..12) instead of v23.1.9's (0..9).
    struct SpecialTxSelectMask {
        bool allow_all_special;   // legacy exclude_special == false
        bool allow_mn_types;      // types 1-4
        bool allow_locks;         // type 8
        bool allow_v24_provider;  // types 10-12 (only with v24_rules)
        bool hold_non_legacy_protx;  // types 1-4 held unless parsed version 1/2
        bool allow_mnhf;          // type 7
        bool v24_rules;           // DEPLOYMENT_V24 active for the block
        // A single user-provided constructor (default exclude_special=false =>
        // legacy admit-all). No in-class member initializers: those would be
        // odr-used by the `= {}` default argument on get_sorted_txs_with_fees
        // while Mempool is still incomplete, which GCC rejects.
        // NOLINTNEXTLINE(google-explicit-constructor) — the implicit bool path
        // is exactly the source-compat contract with pre-mask callers.
        constexpr SpecialTxSelectMask(bool exclude_special = false)
            : allow_all_special(!exclude_special),
              allow_mn_types(false),
              allow_locks(false),
              allow_v24_provider(false),
              hold_non_legacy_protx(false),
              allow_mnhf(false),
              v24_rules(false) {}
        constexpr bool admits(uint16_t tx_type) const {
            if (tx_type == 0) return true;              // ordinary tx
            if (allow_all_special) return true;         // legacy general path
            if (tx_type >= 1 && tx_type <= 4) return allow_mn_types;
            if (tx_type == 7) return allow_mnhf;
            if (tx_type == 8) return allow_locks;
            if (tx_type_is_v24_provider(tx_type)) return allow_v24_provider && v24_rules;
            return false;                               // 5/6/9 never here
        }
    };

    // lock_time_cutoff: dashd m_lock_time_cutoff = MTP(pindexPrev)
    // (miner.cpp:223) for the per-member IsFinalTx re-check
    // (TestPackageTransactions, miner.cpp:377). 0 (legacy/test callers) skips
    // the check, preserving the sole-ingestion-path N-A argument unchanged;
    // the embedded GBT passes the tip MTP, which closes that argument's reorg
    // edge (height/MTP can REGRESS across a reorg while the tx stays pooled).
    std::pair<std::vector<SelectedTx>, uint64_t>
    get_sorted_txs_with_fees(uint32_t max_bytes,
                             SpecialTxSelectMask special_mask = {},
                             uint32_t next_height = 0,
                             int64_t lock_time_cutoff = 0) const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<SelectedTx> result;
        std::set<uint256> selected;   // G1: the parent-in-selected-set check
        // INTRA-TEMPLATE DOUBLE-SPEND GUARD (the #1494/#1497 `consumed` set,
        // ported into DASH's richer dashd-port selector — DASH had no per-
        // template consumed-outpoint set: m_spent_outputs is last-writer, so two
        // pool txs spending the same outpoint could BOTH be selected and produce
        // a bad-txns-inputs-* (double-spent) INVALID block). Every outpoint an
        // already-selected package spends is recorded here; a later package whose
        // member spends the same outpoint is DROPPED (kept: the higher
        // ancestor-score one, selected first). Load-bearing for tx-injection —
        // a double-spending inject is dropped PER-TX, never per-template — and a
        // latent correctness fix for the whole serve path. Reward-safe: dropping
        // a conflicting tx can only lower total_fees, and the coinbase follows.
        std::set<std::pair<uint256, uint32_t>> consumed;
        uint64_t total_fees   = 0;
        uint32_t total_bytes  = 0;
        uint32_t total_sigops = DASH_COINBASE_SIGOPS_RESERVE;   // G2
        auto* utxo = m_utxo.load();

        // IS/CL mining-safety hold (dashd TestPackageTransactions): active
        // only when ARMED (spork2+spork3 via set_instantsend_mining_hold —
        // dashd's !RejectConflictingBlocks()/!IsInstantSendEnabled() skip)
        // AND the isdlock feed is demonstrably ALIVE (c2pool-side liveness
        // gate, see ISLOCK_FEED_FRESH_SECS — a dark feed must degrade to the
        // pre-hold behaviour, never hold every young tx for 10 minutes).
        const time_t now_ts = std::time(nullptr);
        const bool is_hold_active =
            m_is_hold_armed.load(std::memory_order_relaxed)
            && m_last_islock_seen != 0
            && now_ts - m_last_islock_seen <= ISLOCK_FEED_FRESH_SECS;

        // ── D1: static ancestor closure + LOCAL ancestor-score index ─────────
        // The persistent m_feerate_index (keyed by standalone feerate) is left
        // untouched; the ancestor-score index is rebuilt locally per template,
        // so add/remove maintenance can never regress (design-review invariant
        // (6)). Built over fee_known, non-over_limit entries only (R1) so the
        // no-package pure-feerate path stays byte-identical: a tx with no
        // in-pool ancestors has size_wa==base_size, modfee_wa==fee, count_wa==1,
        // so its anc_score_key == its old FeeKey bit-for-bit.
        const AncState anc = build_anc_state_locked();
        std::set<FeeKey> anc_index;
        for (const auto& [txid, e] : m_pool) {
            // EXCLUSION-DISCIPLINE: candidate ONLY if the fold proved the fee
            // (inputs present in our view, in_sum >= out_sum). fee_known alone
            // admits a DSTX force-priced at 0 on inputs the fold could not
            // vouch for — a template MUST NOT select on that. delta==0 for
            // every fee_fold_proven non-DSTX entry, so with no forced entries
            // in the pool this loop is byte-identical to the fee_known form.
            if (!e.fee_fold_proven) continue;
            if (anc.over_limit.count(txid)) continue;
            // W5-B: SCORE on the MODIFIED fee (dashd sorts on
            // GetModFeesWithAncestors); delta==0 ⇒ byte-identical to base.
            anc_index.insert(anc_score_key(e.modified_fee(), e.base_size,
                                           anc.modfee_wa.at(txid),
                                           anc.size_wa.at(txid), txid));
        }

        // ── D2: mapModifiedTx equivalent (dashd miner.cpp:480) ───────────────
        std::map<uint256, ModEntry> mod_by_txid;   // dashd's by-txiter unique index
        std::set<FeeKey>            mod_score;      // dashd's ancestor_score index
        std::set<uint256>           failed;        // dashd failedTx (:482)

        auto mod_key = [](const ModEntry& m) {
            return anc_score_key(m.self_fee, m.self_size,
                                 m.mod_modfee_wa, m.mod_size_wa, m.txid);
        };
        auto erase_mod = [&](const uint256& id) {
            auto it = mod_by_txid.find(id);
            if (it == mod_by_txid.end()) return;
            mod_score.erase(mod_key(it->second));   // recompute-and-erase BEFORE drop (R2)
            mod_by_txid.erase(it);
        };

        // dashd addPackageTxs main loop (miner.cpp:493-641). Two candidate
        // sources — the static ancestor-score index (anc_index / `mi`) and the
        // re-scored mapModifiedTx (mod_score) — scored on the SAME min-of-two
        // basis (FeeKey::operator<), so a CPFP descendant re-competes at its
        // lighter remaining-package feerate once an ancestor is included.
        // PORT 2 (dashd miner.cpp:491): consecutive cap-failure counter — the
        // give-up heuristic that stops scanning once the block is nearly full
        // and nothing is fitting. Reset to 0 on each admitted package (:625).
        int64_t nConsecutiveFailed = 0;

        auto mi = anc_index.begin();
        while (mi != anc_index.end() || !mod_by_txid.empty()) {
            // (a) SKIP GUARD (dashd :507-514): a mapTx entry already staged in
            //     mapModifiedTx / selected / failed carries stale ancestor
            //     state — advance past it.
            if (mi != anc_index.end()) {
                const uint256& mt = mi->txid;
                if (mod_by_txid.count(mt) || selected.count(mt)
                    || failed.count(mt)) {
                    ++mi;
                    continue;
                }
            }

            // (b) PICK BETTER OF TWO (dashd :517-540). FeeKey::operator< IS
            //     CompareTxMemPoolEntryByAncestorFee, and both indices already
            //     hold min-of-two keys, so this is dashd's wrap-mapTx-entry-in-
            //     CTxMemPoolModifiedEntry comparison exactly.
            bool    using_mod = false;
            uint256 txid;
            if (mi == anc_index.end()) {
                txid = mod_score.begin()->txid;          // mapTx exhausted
                using_mod = true;
            } else if (!mod_score.empty() && *mod_score.begin() < *mi) {
                txid = mod_score.begin()->txid;          // modified entry strictly better
                using_mod = true;
            } else {
                txid = mi->txid;
                ++mi;
            }

            // (d) A vanished / already-selected pick is discarded (dashd's
            //     inBlock assert / project<0> guards). Under the lock a pool
            //     miss cannot happen, but keep the belt.
            if (selected.count(txid) || m_pool.find(txid) == m_pool.end()) {
                if (using_mod) erase_mod(txid);
                continue;
            }

            // (d.5) PORT 1: blockMinFeeRate EARLY-RETURN (dashd
            //     miner.cpp:576-587). Take the winning candidate's
            //     WHOLE-ancestor-package feerate — dashd's packageFees =
            //     GetModFeesWithAncestors(), packageSize = GetSizeWithAncestors()
            //     (the modified totals when the pick came from mapModifiedTx) —
            //     and stop the WHOLE loop once it drops below the min feerate.
            //
            //     SOURCE-OF-FEE/SIZE (money-path, get this exactly right): use
            //     the SAME ancestor tables that KEYED the ancestor_score index —
            //       * mapTx pick : anc.modfee_wa/anc.size_wa (full static totals)
            //       * mod pick   : the ModEntry's mod_modfee_wa/mod_size_wa
            //         (static-minus-in-block-ancestors, dashd nModFeesWithAncestors)
            //     NOT collect_package_locked's pkg_fees/pkg_bytes remainder: that
            //     is only the UNSELECTED-ancestor subset, a higher feerate, and
            //     gating on it would drop higher-fee txs = revenue loss.
            //
            //     WHOLE-package feerate, NOT the min-of-two anc_score key: dashd
            //     SORTS by min(self, ancestor-package) but GATES on the whole
            //     ancestor-package feerate. We mirror that split exactly.
            //
            //     `return`, NEVER `continue`: both candidate indices are sorted
            //     by ancestor score descending and `txid` is the best of the two,
            //     so once this pick is sub-floor everything remaining is too —
            //     dashd's "Everything else we might consider has a lower fee
            //     rate". min-fee is POLICY, not consensus: the worst case of
            //     over-including (floor set too low) is a valid, fee-suboptimal
            //     block, never an invalid/orphaned one.
            uint64_t fee_wa;
            uint32_t size_wa;
            {
                if (using_mod) {
                    const ModEntry& me = mod_by_txid.at(txid);
                    fee_wa  = me.mod_modfee_wa;
                    size_wa = me.mod_size_wa;
                } else {
                    fee_wa  = anc.modfee_wa.at(txid);
                    size_wa = anc.size_wa.at(txid);
                }
                if (static_cast<int64_t>(fee_wa)
                        < block_min_fee_for_size(m_block_min_tx_fee, size_wa)) {
                    return {std::move(result), total_fees};
                }
            }

            // (d.6) dashd TestPackage BYTE leg, IN dashd's position (miner.cpp
            //     :592-604 calls TestPackage on packageSize — the ancestor-
            //     score totals, exactly our size_wa — BEFORE the package is
            //     even collected and BEFORE any member-level check), with
            //     dashd's boundary: nBlockSize + packageSize >= nBlockMaxSize
            //     fails AT the cap (miner.cpp:361, `>=`, not the old `>`).
            //     This is the counter-parity half of the audit's ordering
            //     divergence: a package failing BOTH the byte cap and a
            //     member-level check must bump nConsecutiveFailed (dashd bumps
            //     at TestPackage, before TestPackageTransactions ever runs).
            //     size_wa == the collected package's byte remainder whenever
            //     the package is admittable (any mismatch implies a
            //     fee-unknown member, which block (f) drops regardless).
            //     The sigop half of TestPackage stays in (g): dashd tests a
            //     CACHED sigops-with-ancestors we do not maintain (ours is
            //     computed during member validation); a package failing ONLY
            //     the sigop cap still bumps there, so the residual counter
            //     divergence is the dual-fail (sigop-cap AND member-check)
            //     package — vanishingly rare at DASH's 40k-sigop cap.
            if (static_cast<uint64_t>(total_bytes) + size_wa
                    >= static_cast<uint64_t>(max_bytes)) {
                if (using_mod) { erase_mod(txid); failed.insert(txid); }
                ++nConsecutiveFailed;
                if (nConsecutiveFailed > MAX_CONSECUTIVE_FAILURES
                    && static_cast<int64_t>(total_bytes)
                           > static_cast<int64_t>(max_bytes) - 1000) {
                    break;
                }
                continue;
            }

            // (e) BUILD PACKAGE. collect_package_locked stays the AUTHORITATIVE
            //     topology / ancestor-limit gate (design-review consensus_risks:
            //     over_limit is only a candidate filter, never the sole drop —
            //     its >25 threshold is off-by-one vs collect's >=25). Returns
            //     the unselected-ancestor remainder, parents-first == dashd
            //     CalculateMemPoolAncestors + onlyUnconfirmed + insert(iter).
            //     false = over-deep chain: drop.
            std::vector<const MempoolEntry*> package;
            {
                std::set<uint256> seen;
                if (!collect_package_locked(txid, selected, seen, package, 0)) {
                    if (using_mod) { erase_mod(txid); failed.insert(txid); }
                    continue;
                }
            }

            // Package membership for intra-package vin resolution (a parent
            // earlier in `package` is as good as one already selected).
            std::set<uint256> in_package;
            for (const auto* e : package) in_package.insert(e->txid);

            // Outpoints THIS package spends. Seeded empty; every member's vin is
            // checked against the committed `consumed` set (a prior selected
            // package) AND against this set (two members of the same package
            // spending one outpoint), then inserted. Merged into `consumed` only
            // if the whole package is admitted (block h). This is the per-tx
            // double-spend drop — a conflicting tx is excluded, never the
            // template refused.
            std::set<std::pair<uint256, uint32_t>> pkg_spends;

            // ── (f) Validate the WHOLE package; any failing member drops the
            // candidate (never a partial package — that is exactly the
            // childless-parent / parentless-child shape G1 forbids). This block
            // is LIFTED UNCHANGED from the pre-D2 selector. ──────────────────
            bool     ok         = true;
            uint32_t pkg_bytes  = 0;
            uint64_t pkg_fees   = 0;
            uint32_t pkg_sigops = 0;
            for (const auto* e : package) {
                // EXCLUSION-DISCIPLINE: a member is includable ONLY if its fee
                // was fold-proven (inputs present + in_sum >= out_sum). A
                // force-priced DSTX (fee_known, fee_fold_proven==false) drops
                // its WHOLE package here — never packed, never a lost block.
                if (!e->fee_fold_proven) { ok = false; break; }

                // PR-C4 (embedded-fold-checkscripts): consensus-exact
                // CheckInputScripts over the fold view. Runs ONLY when the
                // callback is wired (--embedded-fold-checkscripts); UNSET =>
                // this block is skipped and selection is byte-identical to
                // master. For each input, resolve the referenced coin's
                // scriptPubKey from the SAME at-tip sources C1 prices from and
                // run dashcore's own VerifyScript with GetBlockScriptFlags at
                // the serving tip height. ANY input whose script fails to
                // verify, or whose coin cannot be resolved at-tip, drops the
                // WHOLE package (fail-closed) -- the tx is never emitted. A DIP2
                // input-free special tx (type-9 asset unlock) has no scripts to
                // check and passes this block unchanged. The coins are looked
                // up on every build; the scripts run once per entry and flag
                // set (entry_scripts_ok_locked).
                if (m_script_check && !e->tx.vin.empty()
                    && !entry_scripts_ok_locked(*e, script_flags_for_height(next_height))) {
                    ok = false;
                    break;
                }
                // PER-TYPE special-tx admission (see SpecialTxSelectMask):
                // the legacy exclude_special=true collapses to admits()==false
                // for every type!=0; the partial embedded mask admits types
                // 1-4, 7, 8 and (v24) 10-12, and 5/6/9 are never selected.
                if (!special_mask.admits(e->tx.type)) { ok = false; break; }
                // The v24 provider opt-out also holds every type 1-4 tx that is
                // not in a legacy (version 1/2) ProTx format: version 3, shared
                // registrations included, and any payload that does not parse
                // (is_v24_opt_out_protx, fail closed). Dropping the member drops
                // its package, so a child spending one of its outputs never
                // rides either.
                if (special_mask.hold_non_legacy_protx
                    && is_v24_opt_out_protx(e->tx)) { ok = false; break; }
                // An MNHF signal rides only in the shape Dash Core's signer
                // builds: no inputs and no outputs (MNHFTxPayload::PrepareTx,
                // evo/mnhftx.cpp:37-45). CheckTransaction lets a type-7 tx
                // carry both (consensus/tx_check.cpp:18-21), but a signal with
                // an output can have an in-mempool child while the builder
                // refuses signals one by one (mnhf_check.hpp). Dropping the
                // member drops its package, so such a child never rides.
                if (e->tx.type == vendor::MNHFTxPayload::SPECIALTX_TYPE
                    && (!e->tx.vin.empty() || !e->tx.vout.empty())) { ok = false; break; }
                // A type-8 lock rides only when it is a valid block member:
                // the CheckAssetLockTx port of asset_lock_fold.hpp (version 1,
                // P2PKH credit outputs, one `6a 00` marker equal to the
                // credits). The CbTx creditPoolBalance fold applies the same
                // check, so before this gate a lock it refused (a version-2
                // lock, a non-P2PKH credit output) still rode the body: an
                // invalid block before Dash Core v24, a wrong committed
                // creditPoolBalance after it. Dropping the member drops its
                // package, and any descendant fails the parent check.
                if (e->tx.type == vendor::CAssetLockPayload::SPECIALTX_TYPE
                    && !check_asset_lock_tx(e->tx)) { ok = false; break; }
                // Dash Core v24 IsStandardSpecialTx: a lock with more than 100
                // inputs, larger than 20480 bytes or of payload version 2 is
                // nonstandard; Core never mines one from its mempool, and
                // Platform cannot fund from it (good citizen).
                if (e->tx.type == vendor::CAssetLockPayload::SPECIALTX_TYPE
                    && asset_lock_standard_refusal(e->tx)) { ok = false; break; }
                // MIN_STANDARD_TX_SIZE, for entries that predate the knob.
                if (m_min_standard_tx_size != 0 && e->base_size < m_min_standard_tx_size) {
                    ok = false;
                    break;
                }
                // Dash Core v24 shared-collateral template (04445348437551):
                // a tx paying it never rides (shared_collateral.hpp), except
                // a shared registration whose collateral output it is, under
                // v24 with the provider fold armed and no v24 provider opt-out
                // (CheckSharedCollateralTemplateOutputs). A tx spending it is
                // caught where the stale-input guard resolves each input's
                // coin below.
                {
                    bool pays_template = false;
                    for (const auto& out : e->tx.vout)
                        if (is_shared_collateral_script(out.scriptPubKey.m_data)) { pays_template = true; break; }
                    if (pays_template
                        && !(special_mask.v24_rules && special_mask.allow_mn_types
                             && !special_mask.hold_non_legacy_protx
                             && is_shared_registration_collateral_only(e->tx))) {
                        ok = false;
                        break;
                    }
                }
                // Belt for the admission gate (add_tx_locked): a pool entry
                // that predates it (or any future seam that bypasses it) must
                // never ride — dashd rejects the block (bad-txns-version /
                // bad-txns-type, ContextualCheckTransaction post-DIP3).
                if (special_mask.v24_rules ? contextual_tx_check_v24(e->tx, /*is_coinbase=*/false).has_value()
                                           : contextual_tx_check(e->tx, /*is_coinbase=*/false).has_value()) {
                    ok = false;
                    break;
                }

                // ── dashd TestPackageTransactions (node/miner.cpp:374-391),
                // member-level; either failure drops the WHOLE package and —
                // like dashd — does NOT bump nConsecutiveFailed. ────────────
                //
                // (1) IsFinalTx(tx, nHeight, MTP(prev)): the selection-time
                //     finality re-check. Steady-state this is a no-op (the
                //     sole-ingestion-path invariant: relay-admitted txs are
                //     final at admission and finality is monotonic), but
                //     across a REORG next-height/MTP can regress while the tx
                //     stays pooled — this closes that documented edge.
                //     lock_time_cutoff==0 (legacy/test callers) skips.
                if (lock_time_cutoff != 0 && next_height != 0
                    && !is_final_tx(e->tx, next_height, lock_time_cutoff)) {
                    ok = false;
                    break;
                }
                // (2) IS/CL mining-safety hold (WAIT_FOR_ISLOCK_TIMEOUT): a
                //     member WITH vins, with NO known islock, first seen less
                //     than 10 minutes ago is not yet safe to mine — the
                //     islock that eventually forms may lock a CONFLICTING
                //     spend, and a won block carrying this tx then dies
                //     conflict-tx-lock. vin-less members (type-9 asset
                //     unlocks) are exempt exactly as in dashd
                //     (!it->GetTx().vin.empty(), miner.cpp:386). An UNKNOWN
                //     first-seen in dashd yields age 0 => held; time_added is
                //     always set here, so the same posture holds by
                //     construction.
                if (is_hold_active && !e->tx.vin.empty()
                    && !m_relay_locks.is_locked(e->txid)
                    && !m_verified_locks.has(e->txid)
                    && now_ts - e->time_added < WAIT_FOR_ISLOCK_TIMEOUT_SECS) {
                    ok = false;
                    break;
                }

                // G4 for an asset unlock: it spends no coin, so the vin
                // check below never sees it. An islock on it names one
                // outpoint derived from its withdrawal index (lock_inputs),
                // and a block carrying an unlock whose index is locked to
                // another txid is conflict-tx-lock in Dash Core as well.
                if (is_asset_unlock_payload(e->tx)
                    && islock_g4_refuses(m_verified_locks, m_relay_locks,
                                         asset_unlock_lock_input(e->tx), e->txid)) {
                    ok = false;
                    break;
                }

                // G2: legacy sigops (every scriptSig + every scriptPubKey,
                // multisig = 20), exactly dashd GetLegacySigOpCount.
                uint32_t tx_sigops = 0;
                for (const auto& vout : e->tx.vout) {
                    tx_sigops += count_script_sigops(
                        vout.scriptPubKey.m_data, /*accurate=*/false);
                }

                for (const auto& vin : e->tx.vin) {
                    tx_sigops += count_script_sigops(
                        vin.scriptSig.m_data, /*accurate=*/false);

                    auto opkey = std::make_pair(vin.prevout.hash,
                                                vin.prevout.index);

                    // G4: islock conflict — the outpoint is locked to a
                    // different txid; packing this tx is conflict-tx-lock.
                    //     A VERIFIED entry outranks the relay-lane one
                    //     (the emit gate's belt reads the verified map), and
                    //     a contested outpoint refuses every spender unless a
                    //     verified lock owns it (islock_g4_refuses).
                    if (islock_g4_refuses(m_verified_locks, m_relay_locks, opkey, e->txid)) {
                        ok = false;
                        break;
                    }

                    // INTRA-TEMPLATE DOUBLE-SPEND: this outpoint is already
                    // spent by an ALREADY-SELECTED package (`consumed`), or by
                    // an earlier member of THIS package (pkg_spends insert
                    // fails) → drop the whole candidate. Two txs spending one
                    // coin cannot both be valid in a block; the higher-scored
                    // one won selection first, so this drop is deterministic.
                    // (An in-package parent's OUTPUT is a distinct outpoint from
                    // any coin's, so a normal parent→child spend never trips
                    // this — only a genuine conflict does.)
                    if (consumed.count(opkey)
                        || !pkg_spends.insert(opkey).second) {
                        ok = false;
                        break;
                    }

                    // Resolve the prevout: in-package/selected parent first
                    // (an in-mempool parent output can never be a coinbase,
                    // so no maturity question), then the live UTXO view.
                    auto parent = m_pool.find(vin.prevout.hash);
                    if (parent != m_pool.end()
                        && (in_package.count(vin.prevout.hash)
                            || selected.count(vin.prevout.hash))) {
                        if (vin.prevout.index
                                >= parent->second.tx.vout.size()) {
                            ok = false;
                            break;
                        }
                        const auto& pscript = parent->second.tx
                            .vout[vin.prevout.index].scriptPubKey.m_data;
                        // Shared-collateral template spend (unreachable: a
                        // parent paying it never rides), kept for symmetry.
                        if (is_shared_collateral_script(pscript)) { ok = false; break; }
                        if (is_p2sh_script(pscript)) {
                            tx_sigops += count_p2sh_sigops(
                                vin.scriptSig.m_data);
                        }
                        continue;
                    }
                    if (utxo) {
                        ::core::coin::Outpoint op(vin.prevout.hash,
                                                  vin.prevout.index);
                        ::core::coin::Coin coin;
                        bool have = utxo->get_coin(op, coin);
                        if (!have) {
                            // PR-C1 (embedded-fold-live): the input predates the
                            // forward view; resolve it from the full-history
                            // replay UTXO fold (byte-proven vs dashd
                            // kernel/coinstats.cpp) so a fold-PRICED tx is also
                            // SELECTABLE end-to-end. fold_resolve consults the
                            // fold ONLY while it is caught up to the serve tip and
                            // chain-identical (at-tip guard), and only if the coin
                            // is present + unspent there -- so an input the fold
                            // has advanced past reads MISSING, not stale-unspent.
                            // The fold's Coin carries height+coinbase, so the G3
                            // maturity check below stays dashd-exact. Off-tip /
                            // flag-off => byte-identical to master (not selected).
                            have = fold_resolve(op, coin);
                        }
                        if (!have && m_fee_coin_lookup) {
                            // FOLD THIRD SOURCE (W5-A): a tx whose fee the fold
                            // priced spends a coin the forward view CANNOT hold --
                            // without this arm the stale-input guard would drop
                            // at selection exactly what pricing just admitted.
                            // Tried AFTER the PR-C1 fold above (same precedence
                            // as compute_fee_locked: view, then PR-C1 fold, then
                            // the graduated W5 fold); the installed fn answers
                            // nothing until graduated + live, so unset/
                            // ungraduated keeps this branch byte-identical to
                            // the pre-W5 guard.
                            have = m_fee_coin_lookup(op, coin) && !coin.is_spent();
                        }
                        if (!have) {
                            // Stale input: not a selected parent, and neither the
                            // forward UTXO view nor (when armed) either fold has it.
                            ok = false;
                            break;
                        }
                        // Dash Core v24: only a ProDisTx may spend a coin locked
                        // to the shared-collateral template; one rides only
                        // with the v24 fold armed (the builder's fold then
                        // checks it, CheckProDisTx, and removes the masternode).
                        if (is_shared_collateral_script(coin.scriptPubKey.m_data)
                            && !(special_mask.allow_v24_provider && special_mask.v24_rules
                                 && tx_is_special_version(e->tx.version)
                                 && e->tx.type == tx_type::PROVIDER_DISSOLVE)) {
                            ok = false;
                            break;
                        }
                        // G3: coinbase maturity. dashd CheckTxInputs rejects
                        // a spend of a coinbase younger than 100 confs
                        // (bad-txns-premature-spend-of-coinbase); the Coin
                        // carries is_coinbase+height, so refuse here instead
                        // of shipping the reject. next_height==0 = legacy
                        // caller, check skipped.
                        if (next_height != 0
                            && !coin.is_mature(next_height, DASH_LIMITS)) {
                            ok = false;
                            break;
                        }
                        if (is_p2sh_script(coin.scriptPubKey.m_data)) {
                            tx_sigops += count_p2sh_sigops(
                                vin.scriptSig.m_data);
                        }
                        continue;
                    }
                    // No UTXO view attached (unit-test / cold-start): the
                    // pre-fix selector accepted the vin unchecked; keep that
                    // behaviour for non-mempool prevouts (topological order
                    // and sigop caps above still apply).
                }
                if (!ok) break;

                pkg_bytes  += e->base_size;
                pkg_fees   += e->fee;
                pkg_sigops += tx_sigops;
            }
            if (!ok) {
                if (using_mod) { erase_mod(txid); failed.insert(txid); }
                continue;
            }
            (void)pkg_fees;    // accounted below via per-entry e->fee
            (void)pkg_bytes;   // byte cap now tested pre-collect on size_wa,
                               // dashd TestPackage's position — see (d.6)

            // ── (g) Sigop cap, `>=` (reject AT the cap). The byte half of
            // dashd TestPackage moved to (d.6); this half stays here because
            // dashd tests a CACHED sigops-with-ancestors and ours is computed
            // during the member walk above. Each failure is one dashd
            // TestPackage() failure: only a mapModifiedTx pick is
            // erased+failed (dashd :590-596); a mapTx pick already had `mi`
            // advanced.
            //
            // PORT 2: nConsecutiveFailed cutoff (dashd miner.cpp:598-603). Each
            // cap-fail bumps the counter; once >1000 consecutive fails AND the
            // block is within 1000 bytes of the cap, dashd stops scanning
            // (`break`) — nothing more will fit. `continue` otherwise (a later,
            // smaller candidate may still fit — superset-safe). Near-no-op for
            // DASH's block sizes but ported for exact addPackageTxs parity. The
            // give-up test uses int64 arithmetic so `max_bytes - 1000` cannot
            // underflow when max_bytes < 1000 (dashd's nBlockMaxSize is clamped
            // >=1000, miner.cpp:212; ours is a caller-supplied param).
            if (total_sigops + pkg_sigops >= DASH_MAX_BLOCK_SIGOPS) {
                if (using_mod) { erase_mod(txid); failed.insert(txid); }
                ++nConsecutiveFailed;
                if (nConsecutiveFailed > MAX_CONSECUTIVE_FAILURES
                    && static_cast<int64_t>(total_bytes)
                           > static_cast<int64_t>(max_bytes) - 1000) {
                    break;
                }
                continue;
            }

            // ── (h) Admit. D3 SortForBlock (ancestor-count asc, txid asc)
            // re-orders the SAME members before emit → within-package
            // hashMerkleRoot parity. This vector order flows unchanged into
            // embedded_gbt.hpp's vtx. ────────────────────────────────────────
            //
            // PORT 2: this package makes it in — reset the consecutive-failure
            // counter ONCE per admitted PACKAGE (dashd miner.cpp:625, before
            // SortForBlock), not per-tx.
            nConsecutiveFailed = 0;
            // COMMIT this package's spends so a later package that double-spends
            // any of them is dropped in block (f) above.
            consumed.insert(pkg_spends.begin(), pkg_spends.end());
            sort_package_for_block(package, anc);
            for (const auto* e : package) {
                selected.insert(e->txid);
                total_bytes += e->base_size;
                total_fees  += e->fee;
                result.push_back({e->tx, e->fee, e->base_size});
                erase_mod(e->txid);            // dashd :634
            }
            total_sigops += pkg_sigops;

            // ── (i) UpdatePackagesForAdded (dashd :415-440 / :640). For each
            // just-admitted tx, re-score its TRANSITIVE descendants (RC1) on
            // their now-lighter remaining package via mapModifiedTx. Seeded
            // ONCE from static totals, then each in-block ancestor subtracts
            // its own fee/size exactly once (RC2) → static-minus-in-block-
            // ancestors, matching dashd's repeated update_for_parent_inclusion.
            for (const auto* a : package) {
                auto dit = anc.descendants.find(a->txid);
                if (dit == anc.descendants.end()) continue;
                for (const uint256& desc : dit->second) {
                    if (selected.count(desc)) continue;
                    if (anc.over_limit.count(desc)) continue;   // hopeless: collect drops it (RC3)
                    auto it = mod_by_txid.find(desc);
                    if (it == mod_by_txid.end()) {
                        // Seed once from the static ancestor totals. `a` is a
                        // transitive ancestor of desc (desc ∈ descendants[a]),
                        // so the static totals include a's fee/size — the
                        // subtraction below removes it exactly once.
                        const auto& de = m_pool.at(desc);
                        ModEntry m;
                        m.txid          = desc;
                        m.self_fee      = de.modified_fee();   // scoring basis (W5-B)
                        m.self_size     = de.base_size;
                        m.mod_modfee_wa = anc.modfee_wa.at(desc);
                        m.mod_size_wa   = anc.size_wa.at(desc);
                        it = mod_by_txid.emplace(desc, m).first;
                        // key inserted once, after the subtraction below
                    } else {
                        mod_score.erase(mod_key(it->second));   // stale key out first (R2)
                    }
                    it->second.mod_modfee_wa -= a->modified_fee();  // update_for_parent_inclusion
                    it->second.mod_size_wa   -= a->base_size;       // (miner.h:140-141; modified basis, W5-B)
                    mod_score.insert(mod_key(it->second));
                }
            }
        }
        return {std::move(result), total_fees};
    }

private:
    // G4: count bound on the relay-lane lock store (relay-fed, so untrusted
    // input): at most this many locks and this many outpoints, evicting in
    // the byte cap's order (add_islock_locked).
    static constexpr size_t MAX_ISLOCK_OUTPOINTS = 100'000;
public:
    // Exclusion-only (unverifiable) locks claim at most a quarter of the
    // relay-lane store's outpoint bound, so three quarters always stay for
    // the other relay-lane locks; at the sub-cap the oldest exclusion-only
    // lock leaves first. Mainnet refused about 300 such locks per node after
    // one rotation (one to a few inputs each), and a ChainLock releases each
    // within minutes of its tx being mined.
    static constexpr size_t MAX_UNVERIFIABLE_LOCK_OUTPOINTS = MAX_ISLOCK_OUTPOINTS / 4;
    // A standard tx has at most MAX_STANDARD_TX_SIZE / 41 = 2,439 inputs
    // (100,000 bytes, Dash Core policy/policy.h:27@v24.0.5; 41 bytes is the
    // smallest input: outpoint 36, empty scriptSig 1, sequence 4), so a lock
    // on a standard tx is never wider than the sub-cap.
    static constexpr size_t MAX_STANDARD_TX_INPUTS = 100'000 / 41;
    static_assert(MAX_STANDARD_TX_INPUTS == 2'439);
    static_assert(MAX_UNVERIFIABLE_LOCK_OUTPOINTS > MAX_STANDARD_TX_INPUTS);
    // How long an exclusion-only lock may stay: Dash Core's mempool expiry,
    // DEFAULT_MEMPOOL_EXPIRY_HOURS = 336 (kernel/mempool_options.h:29@v24.0.5,
    // applied by LimitMempoolSize, validation.cpp:401; DEFAULT_EXPIRY_SECS
    // here). Dash Core expires a tx whose lock it does not hold after that
    // long; a tx whose lock it holds is pinned until mined (txmempool.cpp:
    // 2050-2057), and once mined, the ChainLock on its block releases the
    // exclusion here first.
    static constexpr int64_t UNVERIFIABLE_LOCK_KEEP_SECS = 336 * 3600;
private:

    mutable std::mutex                                 m_mutex;
    std::map<uint256, MempoolEntry>                    m_pool;
    std::multimap<time_t, uint256>                     m_time_index;
    std::map<std::pair<uint256, uint32_t>, uint256>    m_spent_outputs;
    // prove_chain_coin calls (chain_coin_proofs()); a relaxed counter, read by
    // the emit gate around one fold on the same thread.
    mutable std::atomic<uint64_t>                      m_chain_coin_proofs{0};
    // Step 2: feerate-sorted index. greater<double> means begin() =
    // highest feerate, so iteration is best-first.
    std::set<FeeKey>                                   m_feerate_index;
    // Pool limits (see DEFAULT_MAX_ENTRIES and below).
    size_t                                             m_max_entries{DEFAULT_MAX_ENTRIES};
    // The unknown-input class: members in random-access order (the random
    // eviction of TxOrphanage::LimitOrphans), their serialized bytes, and
    // the next expiry sweep (TxOrphanage m_next_sweep).
    std::vector<uint256>                               m_unknown_ids;
    size_t                                             m_unknown_bytes{0};
    int64_t                                            m_unknown_next_sweep{0};
    std::mt19937_64                                    m_rng{std::random_device{}()};
    std::function<int64_t()>                           m_now_fn;   // unset: std::time
    // Dash Core vExtraTxnForCompact: (instance hash, tx), oldest first.
    std::deque<std::pair<uint256, std::shared_ptr<const MutableTransaction>>> m_extra_txn;
    // Expired unknown-input txids, oldest first (expired_then_mined).
    std::deque<uint256>                                m_expired_ids;
    uint64_t                                           m_unknown_expired{0};
    uint64_t                                           m_unknown_evicted{0};
    uint64_t                                           m_count_cap_evicted{0};
    uint64_t                                           m_refused_tx_size{0};
    uint64_t                                           m_refused_in_belowout{0};
    uint64_t                                           m_expired_then_mined{0};
    mutable std::atomic<uint64_t>                      m_cmpct_extra_hits{0};
    // G4 + IS mining-safety hold: the InstantSend lock stores
    // (islock_store.hpp). Each maps a locked txid to its inputs and its place
    // in the chain, and an outpoint to the txid locked to it; a txid held by
    // either store bypasses the 10-minute hold (dashd IsLocked(txid)).
    //   * m_relay_locks: every lock the relay lane saw (unverified), count-
    //     bounded (MAX_ISLOCK_OUTPOINTS, evicting in the byte cap's order);
    //   * m_verified_locks: the locks adopted through the BLS-VERIFIED lane
    //     only (add_verified_islock). Drives the emit belt and the forced
    //     refresh; revoke_unverified_islock never strips a txid it holds.
    // Both live until the confirming block is ChainLocked (Lock lifetime).
    // The verified locks and the exclusion-only ones outlive a restart
    // through the lock file (islock_records; islock_persist.hpp).
    IslockStore                                        m_relay_locks;
    IslockStore                                        m_verified_locks;
    // The isdlocks behind the held locks (remember_islock_proof), for the
    // lock file; at most twice the held locks plus ISLOCK_PROOF_SLACK.
    static constexpr size_t                            ISLOCK_PROOF_SLACK = 1024;
    // and at most the inputs the held locks claim plus this many (about
    // 3.6 MB of outpoints).
    static constexpr size_t                            ISLOCK_PROOF_SLACK_INPUTS = 100'000;
    std::map<uint256, IslockProof>                     m_islock_proofs;
    std::set<uint256>                                  m_islock_proof_verified;   // kept for a verified lock
    size_t                                             m_islock_proof_inputs_verified{0};
    size_t                                             m_islock_proof_inputs_kept{0};
    // A proof of a lock not held may be in the map: one was remembered for a
    // txid not held, or a lock left a store since the last look (the stores'
    // erased() sum then).
    bool                                               m_islock_proof_unheld{false};
    uint64_t                                           m_islock_proof_looked_at{0};
    /// Drop the remembered isdlock at `it`; returns the next entry.
    std::map<uint256, IslockProof>::iterator forget_islock_proof_locked(
        std::map<uint256, IslockProof>::iterator it)
    {
        const size_t n = it->second.inputs.size();
        if (m_islock_proof_verified.erase(it->first)) m_islock_proof_inputs_verified -= n;
        else m_islock_proof_inputs_kept -= n;
        return m_islock_proofs.erase(it);
    }
    // The verified store's byte cap: a safety bound, not the lifetime rule.
    // Dash Core signers stop locking once locked txs take half of a default
    // mempool (250 MB of Core's memory accounting, instantsend/signing.cpp:
    // 360-369@v24.0.5 GetLockFeeFloor), about 180k typical txs network-wide.
    // A two-input lock costs ~0.74 KB here (IslockStore::kLockBytes +
    // 2 * kInputBytes), so the cap holds ~180k of them: the network's whole
    // locked unconfirmed set at that bound. At the cap the locks awaiting a
    // ChainLock leave first, deepest first, then the oldest unconfirmed ones.
    static constexpr size_t DEFAULT_VERIFIED_LOCK_BYTES = 128ULL * 1024 * 1024;
    size_t                                             m_verified_lock_byte_cap{DEFAULT_VERIFIED_LOCK_BYTES};
    uint64_t                                           m_verified_cap_evicted{0};
    uint64_t                                           m_relay_locks_evicted{0};
    uint64_t                                           m_unverifiable_released_chainlock{0};
    uint64_t                                           m_unverifiable_released_expiry{0};
    uint64_t                                           m_unverifiable_released_cap{0};
    uint64_t                                           m_unverifiable_released_relay_bound{0};
    uint64_t                                           m_islock_revoked_bad_signature{0};
    // Cap evictions not yet reported, and when the last WARN line went out.
    size_t                                             m_cap_unlogged_awaiting{0};
    size_t                                             m_cap_unlogged_unconfirmed{0};
    time_t                                             m_cap_warn_at{0};
    // W5-B: dashd mapDeltas — txid → prioritisation delta (duffs), recorded
    // pre-admission and applied on ANY later admission; bounded FIFO (relay
    // is untrusted input), pruned on block confirm.
    static constexpr size_t MAX_FEE_DELTAS = 10'000;
    std::map<uint256, uint64_t>                        m_fee_deltas;
    std::deque<uint256>                                m_fee_delta_order;
    // VERIFY-S2 S-2: injects confirmed by the last kConfirmedInjectDepth
    // connected blocks, oldest first (remember_confirmed_injects).
    struct ConfirmedInject {
        uint32_t           height{0};
        uint256            txid;
        MutableTransaction tx;
        uint64_t           fee{0};
        size_t             bytes{0};
    };
    std::deque<ConfirmedInject>                        m_confirmed_injects;
    size_t                                             m_confirmed_inject_bytes{0};
    InjectWantedFn                                     m_inject_still_wanted;
    void pop_confirmed_inject_locked(bool front) {
        auto& c = front ? m_confirmed_injects.front() : m_confirmed_injects.back();
        m_confirmed_inject_bytes -= c.bytes;
        if (front) m_confirmed_injects.pop_front();
        else       m_confirmed_injects.pop_back();
    }
    // Feed-liveness tick (last add_islock wall time; 0 = never) — the hold's
    // ISLOCK_FEED_FRESH_SECS self-disarm reads this under m_mutex.
    time_t                                             m_last_islock_seen{0};
    // Hold arm-bit (spork2+spork3, pushed from the io thread via
    // set_instantsend_mining_hold; read on the serve executor). DEFAULT OFF.
    std::atomic<bool>                                  m_is_hold_armed{false};
    std::atomic<bool>                                  m_v24_admission{false};   // set_v24_admission
    TipOperatorKeyFn                                   m_tip_opkey;              // set_tip_operator_key_fn
    size_t                                             m_total_bytes{0};
    size_t                                             m_max_bytes;
    time_t                                             m_expiry_sec;
    // PORT 1: blockmintxfee-equivalent floor (duff/kB) for the blockMinFeeRate
    // early-return in get_sorted_txs_with_fees. Default = canonical dashd
    // DEFAULT_BLOCK_MIN_TX_FEE. Read under m_mutex (selector holds it); written
    // via set_block_min_tx_fee (also under the lock).
    int64_t                                            m_block_min_tx_fee{DEFAULT_BLOCK_MIN_TX_FEE};
    uint32_t                                           m_min_standard_tx_size{0};   // 0 = off; c2pool-dash: 65
    int64_t                                            m_min_relay_tx_fee{0};       // 0 = off; c2pool-dash: 1000
    uint64_t                                           m_min_relay_fee_refusals{0};
    int64_t                                            m_dust_relay_fee{0};         // 0 = off; c2pool-dash: 3000
    uint64_t                                           m_dust_refusals{0};
    std::atomic<::core::coin::UTXOViewCache*>          m_utxo{nullptr};
    // Second-source coin lookup for the PINNED-TX gate only (see
    // set_external_coin_lookup). Set once at wiring time, before any template
    // build, and never mutated afterwards — the gate reads it on the template
    // path where m_utxo is already read lock-free.
    // PR-C1 (embedded-fold-live): a fold read is LIVE only when a lookup is
    // wired AND the at-tip gate (if any) is satisfied. Unset gate => consult
    // (preserves the flag-off / unit-test path). fold_resolve additionally
    // demands the coin be present and unspent in the fold, so an input the fold
    // has already advanced past (spent in (R, tip]) resolves false and the tx
    // is priced fee-unknown / withheld -- never a stale UNSPENT answer.
    bool fold_active() const
    {
        return static_cast<bool>(m_fold_coin_lookup)
               && (!m_fold_at_tip_gate || m_fold_at_tip_gate());
    }
    bool fold_resolve(const ::core::coin::Outpoint& op,
                      ::core::coin::Coin& out) const
    {
        return fold_active() && m_fold_coin_lookup(op, out) && !out.is_spent();
    }

    std::function<bool(const ::core::coin::Outpoint&, ::core::coin::Coin&)>
                                                      m_external_coin_lookup;
    // Third-source coin lookup for fee pricing + selection vin resolution
    // (W5-A graduated UTXO fold; see set_fee_coin_lookup). Same set-once
    // discipline. Consulted under m_mutex; the installed fn takes its own
    // mutex AFTER ours (lock order Mempool::m_mutex → FoldFeeSource::m_mutex,
    // no cycle — the fold's feed path never calls into Mempool).
    std::function<bool(const ::core::coin::Outpoint&, ::core::coin::Coin&)>
                                                      m_fee_coin_lookup;

    // PR-C1 (embedded-fold-live): full-history replay UTXO fold view, wired as
    // the LIVE serve-path last-source for input pricing when --embedded-fold-live
    // is armed. EMPTY on master and whenever the flag is off, so every read of it
    // below is skipped and fee pricing is byte-identical. When set (main_dash.cpp)
    // it is ReplayUtxoFold::get_coin -- a set byte-proven equal to dashd's
    // (kernel/coinstats.cpp hash_serialized_2), so a coin it resolves keeps the
    // computed fee fold-EXACT (never overstated) and lets a tx whose inputs
    // predate the forward view become fee_fold_proven instead of fee-unknown.
    std::function<bool(const ::core::coin::Outpoint&, ::core::coin::Coin&)>
                                                      m_fold_coin_lookup;

    // PR-C1 (embedded-fold-live) at-tip serving guard predicate (see
    // set_fold_at_tip_gate). EMPTY on master / when the flag is off (fold_active
    // then depends only on m_fold_coin_lookup, itself empty => never consulted).
    std::function<bool()>                             m_fold_at_tip_gate;

    // PR-C4 (embedded-fold-checkscripts): consensus-exact input-script verifier
    // over the at-tip fold view. EMPTY on master / when the flag is off (the
    // selector then never calls it => byte-identical pricing AND selection).
    ScriptCheckFn                                     m_script_check;
    // The same check in one call per tx (set_script_check); may be empty.
    TxScriptCheckFn                                   m_tx_script_check;

    // PR-C4: DASH consensus script-verify flag bits. Values are dashcore's
    // SCRIPT_VERIFY_* (script/interpreter.h) == dashconsensus_SCRIPT_FLAGS_*
    // (script/bitcoinconsensus.h); the dash_scriptcheck wrapper static_asserts
    // this mapping. Kept here so the header carries no dashcore dependency.
    static constexpr uint32_t kScriptVerifyP2SH      = (1u << 0);
    static constexpr uint32_t kScriptVerifyDERSIG    = (1u << 2);
    static constexpr uint32_t kScriptVerifyNULLDUMMY = (1u << 4);
    static constexpr uint32_t kScriptVerifyCLTV      = (1u << 9);
    static constexpr uint32_t kScriptVerifyCSV       = (1u << 10);

    // PR-C4: dashd GetBlockScriptFlags (validation.cpp:2231) for the block being
    // connected, ported with DASH mainnet buried-deployment heights
    // (chainparams.cpp CMainParams): P2SH is ALWAYS active on Dash chains;
    // DeploymentActiveAt(pindex, DEPLOYMENT_*) for a buried deployment is
    // pindex.nHeight >= <Height>, and the served block sits at next_height:
    //   BIP66/DERSIG     >= 245817
    //   BIP65/CLTV       >= 619382
    //   BIP112/CSV       >= 622944
    //   BIP147/NULLDUMMY >= 939456
    // next_height==0 marks a legacy/test caller that never serves a template;
    // every buried deployment is long-active on today's mainnet tip, so 0 maps
    // to the full set (stricter can only reject a truly-invalid script, never a
    // valid one at the live tip). The flags MUST match dashd exactly at the
    // height: this gate can only DROP a tx, so the sole risk is a false reject
    // of a valid tx (a lost fee, never a lost block).
    static uint32_t script_flags_for_height(uint32_t next_height) {
        uint32_t f = kScriptVerifyP2SH;
        if (next_height == 0 || next_height >= 245817) f |= kScriptVerifyDERSIG;
        if (next_height == 0 || next_height >= 619382) f |= kScriptVerifyCLTV;
        if (next_height == 0 || next_height >= 622944) f |= kScriptVerifyCSV;
        if (next_height == 0 || next_height >= 939456) f |= kScriptVerifyNULLDUMMY;
        return f;
    }

    // PR-C4: resolve the scriptPubKey of a referenced coin using the SAME source
    // priority as compute_fee_locked -- our forward UTXO view, then an in-pool
    // parent output (CPFP), then the at-tip replay fold (fold_resolve, which is
    // gated by the C1b at-tip guard). Returns false when no at-tip source can
    // vouch for the coin => the caller fails closed (excludes the tx). Caller
    // holds m_mutex.
    bool resolve_input_spk_locked(const ::core::coin::Outpoint& op,
                                  std::vector<uint8_t>& spk_out) const {
        auto* utxo = m_utxo.load();
        ::core::coin::Coin coin;
        if (utxo && utxo->get_coin(op, coin)) {   // present == unspent (S2-3)
            spk_out = coin.scriptPubKey.m_data; return true;
        }
        auto pit = m_pool.find(op.txid);
        if (pit != m_pool.end() && op.index < pit->second.tx.vout.size()) {
            spk_out = pit->second.tx.vout[op.index].scriptPubKey.m_data; return true;
        }
        ::core::coin::Coin fc;
        if (fold_resolve(op, fc)) { spk_out = fc.scriptPubKey.m_data; return true; }
        return false;
    }

    // The input-script check of one pool entry under `flags`, for template
    // selection. Every input's coin is looked up on every build and a missing
    // one fails the entry; only the scripts themselves are not run again while
    // the flags and the scriptPubKeys found equal those of the stored verdict.
    // Caller holds m_mutex and m_script_check is set.
    bool entry_scripts_ok_locked(const MempoolEntry& e, uint32_t flags) const {
        std::vector<std::vector<uint8_t>> spks(e.tx.vin.size());
        std::vector<uint8_t> all;   // every scriptPubKey behind its length
        for (size_t vi = 0; vi < spks.size(); ++vi) {
            const auto& prevout = e.tx.vin[vi].prevout;
            if (!resolve_input_spk_locked(::core::coin::Outpoint(prevout.hash, prevout.index),
                                          spks[vi]))
                return false;
            const uint32_t len = static_cast<uint32_t>(spks[vi].size());
            for (int shift = 0; shift < 32; shift += 8)
                all.push_back(static_cast<uint8_t>(len >> shift));
            all.insert(all.end(), spks[vi].begin(), spks[vi].end());
        }
        const uint256 spks_hash =
            ::Hash(std::span<const unsigned char>(all.data(), all.size()));
        using Verdict = MempoolEntry::ScriptVerdict;
        if (e.script_verdict != Verdict::none && e.script_verdict_flags == flags
            && e.script_verdict_spks == spks_hash)
            return e.script_verdict == Verdict::pass;

        std::vector<uint8_t> tx_bytes;
        {
            auto ps = ::pack(e.tx);
            auto sp = ps.get_span();
            const auto* b = reinterpret_cast<const uint8_t*>(sp.data());
            tx_bytes.assign(b, b + sp.size());
        }
        bool pass = true;
        if (m_tx_script_check) {
            pass = m_tx_script_check(tx_bytes, spks, flags);
        } else {
            for (uint32_t vi = 0; pass && vi < spks.size(); ++vi)
                pass = m_script_check(tx_bytes, vi, spks[vi], flags);
        }
        e.script_verdict       = pass ? Verdict::pass : Verdict::fail;
        e.script_verdict_flags = flags;
        e.script_verdict_spks  = spks_hash;
        return pass;
    }

    // add_inject (1) .. (2b): the chain-state-independent checks, shared with
    // the dry run (validate_inject). nullopt = passed. Caller holds m_mutex.
    std::optional<InjectGate> inject_shape_gate_locked(const MutableTransaction& tx) const {
        // (1) size — cheapest, chain-state-independent.
        if (::pack(tx).get_span().size() > kMaxInjectTxBytes)
            return InjectGate::TooLarge;
        // (1a) ContextualCheckTransaction — add_tx_locked refuses it too, but
        //     that refusal would surface here as AlreadyConfirmed; name it.
        if (contextual_tx_check(tx, /*is_coinbase=*/false))
            return InjectGate::BadVersionOrType;
        // (1b) CheckAssetLockTx for a type-8 inject, pre-v24 rules as the
        //     template applies them (the selection gate is the belt).
        if (tx.type == vendor::CAssetLockPayload::SPECIALTX_TYPE && !check_asset_lock_tx(tx))
            return InjectGate::BadAssetLock;
        // (2) new-seam script-verify requirement (fail-closed).
        if (!m_script_check)
            return InjectGate::ScriptCheckUnarmed;
        // (2a) GAP-1 — BIP68 relative-locktime FAIL-CLOSED. This is a NEW
        //     ingestion seam, so the sole-ingestion-path invariant's argument
        //     that bad-txns-nonfinal is N/A ("relay-admitted txs are final at
        //     admission") no longer holds: a directly-injected tx never passed a
        //     relaying dashd's SequenceLocks. We port absolute-locktime finality
        //     (is_final_tx, run in the selector), but NOT relative BIP68
        //     SequenceLocks (that is M2). Until then, refuse any tx that OPTS IN
        //     to a relative lock — nVersion >= 2 with an input whose nSequence
        //     leaves SEQUENCE_LOCKTIME_DISABLE_FLAG clear — rather than risk
        //     selecting a bad-txns-nonfinal tx into a template. Chain-state
        //     independent, so it sits with the other cheap pre-admission gates.
        if (tx.version >= 2) {
            for (const auto& vin : tx.vin) {
                if ((vin.sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG) == 0)
                    return InjectGate::Bip68Unsupported;
            }
        }
        // (2b) GAP-2 — CheckTransaction output value-range (bad-txns-vout-*).
        //     dashcore CheckTransaction / CTransaction::GetValueOut reject any
        //     vout outside MoneyRange and any running-sum overflow BEFORE the tx
        //     is priced. compute_fee_locked casts vout.value to uint64 for
        //     out_sum, so an out-of-range value (e.g. INT64_MIN) would wrap the
        //     sum and inflate in_sum - out_sum → total_fees → the coinbase.
        //     Refuse by name here, ahead of admission/pricing. No-op for any
        //     valid tx (every vout already in range).
        //     VERIFY-S2 Must-Fix 1: an output with value 0 and an empty
        //     scriptPubKey is refused too (inject-spent-shaped-output): it is
        //     consensus-valid (the full set keeps it as dashd does) but
        //     non-standard in dashd, so no dashd-built block carries it.
        {
            int64_t vout_running = 0;
            for (const auto& vout : tx.vout) {
                if (!money_range(vout.value) || !money_range(vout_running + vout.value))
                    return InjectGate::BadVoutRange;
                if (vout.value == 0 && vout.scriptPubKey.m_data.empty())
                    return InjectGate::SpentShapedOutput;
                vout_running += vout.value;
            }
        }
        // (2c) Dash Core's dust rule (dust_output_locked). add_tx_locked
        //     refuses it too, but that refusal would surface here as
        //     AlreadyConfirmed; name it, for the dry run as well.
        if (dust_output_locked(tx))
            return InjectGate::Dust;
        return std::nullopt;
    }

    // add_inject (8): every input's scriptSig against its resolved
    // scriptPubKey with the full buried flag set. False at the first input
    // that fails (`failed_vin`; `resolved` false when no at-tip source has its
    // scriptPubKey). Shared with the dry run. Caller holds m_mutex.
    bool inject_scripts_ok_locked(const MutableTransaction& tx, uint32_t& failed_vin,
                                  bool& resolved) const {
        std::vector<uint8_t> tx_bytes;
        {
            auto ps = ::pack(tx);
            auto sp = ps.get_span();
            const auto* b = reinterpret_cast<const uint8_t*>(sp.data());
            tx_bytes.assign(b, b + sp.size());
        }
        const uint32_t sflags = script_flags_for_height(0);
        for (uint32_t vi = 0; vi < tx.vin.size(); ++vi) {
            ::core::coin::Outpoint op(tx.vin[vi].prevout.hash, tx.vin[vi].prevout.index);
            std::vector<uint8_t> spk;
            resolved = resolve_input_spk_locked(op, spk);
            if (!resolved || !m_script_check(tx_bytes, vi, spk, sflags)) {
                failed_vin = vi;
                return false;
            }
        }
        return true;
    }

    // add_tx_locked's #125 predicate for the dry run: an input is missing
    // from the view while one of the tx's own outputs is already a coin, so
    // the identical tx is mined. Same predicate as the block in
    // add_tx_locked (kept in step by the dry-run parity KAT).
    bool own_output_already_a_coin_locked(const MutableTransaction& tx, const uint256& txid,
                                          ::core::coin::UTXOViewCache* utxo) const {
        if (utxo == nullptr) return false;
        bool any_input_missing = false;
        for (const auto& vin : tx.vin) {
            if (!utxo->have_coin(::core::coin::Outpoint(vin.prevout.hash, vin.prevout.index))) {
                any_input_missing = true;
                break;
            }
        }
        if (!any_input_missing) return false;
        for (size_t out = 0; out < tx.vout.size(); ++out)
            if (utxo->have_coin(::core::coin::Outpoint(txid, static_cast<uint32_t>(out))))
                return true;
        return false;
    }

    /// G1: gather `txid` plus every UNSELECTED in-mempool ancestor into
    /// `out`, parents strictly before children (post-order DFS). `seen`
    /// de-duplicates diamond dependencies within one package. Returns false
    /// when the package exceeds MAX_PACKAGE_TXS (drop the candidate; such a
    /// chain is deeper than dashd's own mempool would admit). Caller must
    /// hold m_mutex. Recursion depth is bounded by MAX_PACKAGE_TXS.
    bool collect_package_locked(const uint256& txid,
                                const std::set<uint256>& already_selected,
                                std::set<uint256>& seen,
                                std::vector<const MempoolEntry*>& out,
                                size_t depth) const
    {
        if (depth > MAX_PACKAGE_TXS || out.size() >= MAX_PACKAGE_TXS)
            return false;
        auto it = m_pool.find(txid);
        if (it == m_pool.end()) return false;
        if (!seen.insert(txid).second) return true;  // already scheduled
        for (const auto& vin : it->second.tx.vin) {
            if (already_selected.count(vin.prevout.hash)) continue;
            if (m_pool.find(vin.prevout.hash) == m_pool.end()) continue;
            if (!collect_package_locked(vin.prevout.hash, already_selected,
                                        seen, out, depth + 1)) {
                return false;
            }
        }
        if (out.size() >= MAX_PACKAGE_TXS) return false;
        out.push_back(&it->second);
        return true;
    }

    // ── D1/D2/D3: dashd BlockAssembler::addPackageTxs parity ─────────────────
    //
    // The pre-D1 selector walked m_feerate_index by STANDALONE per-tx feerate
    // and only pulled a candidate's unselected-ancestor package on demand, so
    // CPFP re-scoring worked only accidentally and the within-package emit order
    // was a post-order DFS. dashd's BlockAssembler instead:
    //   D1 sorts by ancestor_score = min(self-feerate, whole-ancestor-package
    //      feerate)  — CompareTxMemPoolEntryByAncestorFee / GetModFeeAndSize
    //      (src/txmempool.h:274-312);
    //   D2 maintains mapModifiedTx, re-scoring a tx's descendants on their
    //      now-lighter remaining package as ancestors are included
    //      (src/node/miner.cpp:480,493-640, UpdatePackagesForAdded :415-440);
    //   D3 emits each accepted package ordered by GetCountWithAncestors() asc,
    //      txid asc  — SortForBlock (src/node/miner.cpp:442-451,
    //      src/node/miner.h:104-112).
    // The three together make the embedded template select the same tx SET in
    // the same ORDER as dashd for the same tip+mempool → identical
    // hashMerkleRoot. Reward-safety is unaffected (the #1218 gbt-xcheck guard
    // fails closed to dashd on ANY divergence); this only lowers swap frequency.

    /// Static ancestor/descendant closure over the fee_known pool, built ONCE
    /// per template. Pure mempool topology (independent of `selected`), so the
    /// count/size/modfee totals are the FULL static GetXxxWithAncestors values —
    /// only the mapModifiedTx entries (ModEntry) carry reduced values.
    /// Built over fee_known entries ONLY (design-review R1): a fee_known child
    /// of a fee_unknown parent is unadmittable anyway (collect_package_locked
    /// still pulls the unpriced parent and the validation loop drops the
    /// package), and excluding fee_unknown parents keeps the no-package
    /// pure-feerate path byte-identical to m_feerate_index.
    struct AncState {
        std::map<uint256, uint32_t>              count_wa;    // incl self
        std::map<uint256, uint32_t>              size_wa;     // sum base_size incl self
        std::map<uint256, uint64_t>              modfee_wa;   // sum fee incl self
        std::map<uint256, std::set<uint256>>     descendants; // TRANSITIVE, excl self
        std::set<uint256>                        over_limit;  // closure > MAX_PACKAGE_TXS
    };

    /// mapModifiedTx entry (dashd CTxMemPoolModifiedEntry, miner.h:60-79). Its
    /// ancestor-score key is the min-of-two of (self_fee,self_size) vs the
    /// reduced (mod_modfee_wa,mod_size_wa) — the CPFP re-score.
    struct ModEntry {
        uint256  txid;
        uint64_t self_fee{0};
        uint32_t self_size{0};
        uint64_t mod_modfee_wa{0};
        uint32_t mod_size_wa{0};
    };

    /// dashd CompareTxMemPoolEntryByAncestorFee::GetModFeeAndSize min-of-two
    /// (txmempool.h:297-311): return the (fee,size) of the SMALLER feerate of
    /// {self, whole-ancestor-package}, using the same division-free
    /// cross-multiply as FeeKey::operator< (no pre-divided double).
    /// dashd CFeeRate::GetFee (src/policy/feerate.cpp:23-37): the minimum fee,
    /// in duffs, that `num_bytes` must pay at `sat_per_k` duff/kB. Reproduces
    /// dashd EXACTLY: ceil of the double quotient (nSatoshisPerK*nSize/1000.0),
    /// plus the round-up-to-1 floor when a nonzero size would otherwise truncate
    /// to a zero fee. The int64 product matches dashd's `nSatoshisPerK * nSize`
    /// (evaluated before the /1000.0 promotes to double); block sizes keep it
    /// far from int64 overflow.
    static int64_t block_min_fee_for_size(int64_t sat_per_k, uint64_t num_bytes)
    {
        const int64_t n_size = static_cast<int64_t>(num_bytes);
        int64_t n_fee = static_cast<int64_t>(
            std::ceil(static_cast<double>(sat_per_k * n_size) / 1000.0));
        if (n_fee == 0 && n_size != 0) {
            if (sat_per_k > 0) n_fee = 1;
            else if (sat_per_k < 0) n_fee = -1;
        }
        return n_fee;
    }

    /// dashd IsFinalTx (src/consensus/tx_verify.cpp), exact port over
    /// MutableTransaction: locktime==0 => final; locktime below its
    /// height/time threshold cutoff => final; otherwise final only if EVERY
    /// vin carries SEQUENCE_FINAL (the nLockTime-disable sentinel). Called at
    /// selection with (next_height, MTP(prev)) — dashd's exact
    /// TestPackageTransactions arguments (nHeight, m_lock_time_cutoff).
    static bool is_final_tx(const MutableTransaction& tx, uint32_t block_height,
                            int64_t block_time)
    {
        constexpr int64_t  LOCKTIME_THRESHOLD = 500000000;   // consensus.h
        constexpr uint32_t SEQUENCE_FINAL     = 0xffffffff;  // CTxIn
        if (tx.locktime == 0) return true;
        const int64_t lt = static_cast<int64_t>(tx.locktime);
        if (lt < (lt < LOCKTIME_THRESHOLD
                      ? static_cast<int64_t>(block_height) : block_time)) {
            return true;
        }
        for (const auto& vin : tx.vin) {
            if (vin.sequence != SEQUENCE_FINAL) return false;
        }
        return true;
    }

    static FeeKey anc_score_key(uint64_t self_fee, uint32_t self_size,
                                uint64_t modfee_wa, uint32_t size_wa,
                                const uint256& txid)
    {
        // f1 > f2  ⇔  self feerate > ancestor-package feerate  ⇒ min = ancestor.
        const double f1 = static_cast<double>(self_fee) * size_wa;
        const double f2 = static_cast<double>(modfee_wa) * self_size;
        if (f1 > f2) return FeeKey{modfee_wa, size_wa, txid};   // ancestor pair
        return FeeKey{self_fee, self_size, txid};               // self pair (also on tie)
    }

    /// Build the static ancestor/descendant closure. Memoized transitive
    /// ancestor sets over in-pool fee_known parents; descendants is the reverse
    /// (transitive, design-review RC1). Caller must hold m_mutex.
    AncState build_anc_state_locked() const
    {
        AncState st;
        std::map<uint256, std::set<uint256>> anc;   // transitive ancestors, excl self

        // Memoized DFS. std::map nodes are reference-stable across inserts, so
        // returning a reference into `anc` during recursion is safe. The
        // mempool is a DAG (a tx cannot spend a descendant's output), so no
        // cycle guard is needed.
        std::function<const std::set<uint256>&(const uint256&)> closure =
            [&](const uint256& txid) -> const std::set<uint256>& {
                auto memo = anc.find(txid);
                if (memo != anc.end()) return memo->second;
                std::set<uint256> acc;
                auto it = m_pool.find(txid);
                if (it != m_pool.end() && it->second.fee_fold_proven) {
                    for (const auto& vin : it->second.tx.vin) {
                        const uint256& p = vin.prevout.hash;
                        auto pit = m_pool.find(p);
                        if (pit == m_pool.end() || !pit->second.fee_fold_proven)
                            continue;   // edge leaves the fold-proven pool
                        acc.insert(p);
                        const auto& panc = closure(p);
                        acc.insert(panc.begin(), panc.end());
                    }
                }
                return anc.emplace(txid, std::move(acc)).first->second;
            };

        for (const auto& [txid, e] : m_pool) {
            // EXCLUSION-DISCIPLINE: ancestor aggregates + over_limit are built
            // over fold-proven entries only, so a force-priced DSTX is invisible
            // to scoring/ordering exactly as it is to selection. With no forced
            // entries this is byte-identical to the fee_known form.
            if (!e.fee_fold_proven) continue;
            const auto& a = closure(txid);
            uint32_t cnt = static_cast<uint32_t>(a.size()) + 1;
            uint64_t szf = e.base_size;
            // W5-B: modfee_wa IS dashd's nModFeesWithAncestors — MODIFIED
            // fees (base + delta). Base-fee accounting (total_fees /
            // SelectedTx.fee) never reads these aggregates.
            uint64_t mff = e.modified_fee();
            for (const auto& at : a) {
                const auto& ae = m_pool.at(at);
                szf += ae.base_size;
                mff += ae.modified_fee();
            }
            st.count_wa[txid]  = cnt;
            st.size_wa[txid]   = static_cast<uint32_t>(szf);
            st.modfee_wa[txid] = mff;
            if (cnt > MAX_PACKAGE_TXS) st.over_limit.insert(txid);
            for (const auto& at : a) st.descendants[at].insert(txid);  // reverse, transitive
        }
        return st;
    }

    /// dashd SortForBlock (miner.cpp:442-451) + CompareTxIterByAncestorCount
    /// (miner.h:104-112): order an accepted package by full static
    /// GetCountWithAncestors ascending, then txid ascending. For A depending on
    /// B, count(A) > count(B) (A's ancestor set ⊇ B's ∪ {B}) regardless of
    /// in-block subtraction, so this is always a valid topological emit order.
    void sort_package_for_block(std::vector<const MempoolEntry*>& pkg,
                                const AncState& anc) const
    {
        std::sort(pkg.begin(), pkg.end(),
                  [&](const MempoolEntry* a, const MempoolEntry* b) {
                      auto ia = anc.count_wa.find(a->txid);
                      auto ib = anc.count_wa.find(b->txid);
                      uint32_t ca = ia != anc.count_wa.end() ? ia->second : 1;
                      uint32_t cb = ib != anc.count_wa.end() ? ib->second : 1;
                      if (ca != cb) return ca < cb;
                      return txid_oracle_less(a->txid, b->txid);
                  });
    }

    // By value: callers pass m_time_index.begin()->second, a node that
    // remove_tx_locked erases before it is done with the txid.
    void evict_one_locked(uint256 txid)
    {
        remove_tx_locked(txid);
    }

    // S2: outpoints spent by the last kRecentSpentBlocks connected blocks, in
    // connect order (count per outpoint so forgetting one block never drops
    // an outpoint another recorded block also spent).
    struct RecentSpendBlock {
        std::optional<ChainPos>                    pos;
        std::vector<std::pair<uint256, uint32_t>>  spent;   // sorted
        std::vector<uint256>                       txids;   // non-coinbase, sorted
    };
    using RecentSpendBlocks = std::deque<RecentSpendBlock>;
    std::map<std::pair<uint256, uint32_t>, uint32_t>  m_recent_chain_spends;
    RecentSpendBlocks                                 m_recent_chain_spend_blocks;
    size_t                                            m_recent_chain_spend_count{0};

    void record_chain_spends_locked(const dash::coin::BlockType& block,
                                    const std::optional<ChainPos>& at)
    {
        RecentSpendBlock rec;
        rec.pos = at;
        for (size_t i = 1; i < block.m_txs.size(); ++i) {   // the coinbase spends nothing
            for (const auto& in : block.m_txs[i].vin)
                rec.spent.emplace_back(in.prevout.hash, in.prevout.index);
            rec.txids.push_back(dash_txid(block.m_txs[i]));
        }
        // Sorted, so a lock adopted after its tx (or a conflicting one) was
        // mined finds that block (position_from_recent_blocks_locked).
        std::sort(rec.spent.begin(), rec.spent.end());
        std::sort(rec.txids.begin(), rec.txids.end());
        for (const auto& op : rec.spent) ++m_recent_chain_spends[op];
        m_recent_chain_spend_count += rec.spent.size();
        m_recent_chain_spend_blocks.push_back(std::move(rec));
        while (!m_recent_chain_spend_blocks.empty()
               && (m_recent_chain_spend_blocks.size() > kRecentSpentBlocks
                   || m_recent_chain_spend_count > kRecentSpentMaxOutpoints))
            drop_spend_block_locked(m_recent_chain_spend_blocks.begin());
    }

    RecentSpendBlocks::iterator
    drop_spend_block_locked(RecentSpendBlocks::iterator blk)
    {
        for (const auto& op : blk->spent) {
            auto it = m_recent_chain_spends.find(op);
            if (it != m_recent_chain_spends.end() && --it->second == 0)
                m_recent_chain_spends.erase(it);
        }
        m_recent_chain_spend_count -= blk->spent.size();
        return m_recent_chain_spend_blocks.erase(blk);
    }

    // ── lock lifetime helpers (under m_mutex) ────────────────────────────

    /// Evict one relay-lane lock other than `keep` (count bound), in the
    /// byte cap's order.
    bool evict_relay_lock_locked(const uint256& keep)
    {
        const auto candidate = m_relay_locks.eviction_candidate(keep);
        if (!candidate) return false;
        if (m_relay_locks.exclusion_only(*candidate)) ++m_unverifiable_released_relay_bound;
        m_relay_locks.erase(*candidate);
        ++m_relay_locks_evicted;
        return true;
    }

    /// Point `op` at relay-lane lock `txid`. For a VERIFIED lock, every other
    /// claim on `op` yields first: an exclusion-only lock leaves whole, any
    /// other claim on a contested `op` is dropped, and the mark goes.
    void relay_claim_locked(const uint256& txid, const std::pair<uint256, uint32_t>& op,
                            bool verified)
    {
        if (verified) {
            for (const auto& c : m_relay_locks.claimants(op)) {
                if (c == txid) continue;
                if (m_relay_locks.exclusion_only(c)) m_relay_locks.erase(c);
                else if (m_relay_locks.contested(op)) m_relay_locks.release(op, c);
            }
        }
        m_relay_locks.claim(txid, op);
        if (verified) m_relay_locks.settle(op);
    }

    /// Release exclusion-only locks, the oldest first: those kept longer than
    /// UNVERIFIABLE_LOCK_KEEP_SECS at `now` (strictly older, as Dash Core's
    /// CTxMemPool::Expire), then any over MAX_UNVERIFIABLE_LOCK_OUTPOINTS.
    /// No other lock leaves here.
    size_t release_unverifiable_locks_locked(int64_t now)
    {
        size_t n = 0;
        while (const auto o = m_relay_locks.oldest_exclusion_only()) {
            if (!(o->marked_at < now - UNVERIFIABLE_LOCK_KEEP_SECS)) break;
            m_relay_locks.erase(o->txid);
            ++m_unverifiable_released_expiry;
            ++n;
        }
        // Over the sub-cap: the oldest first, read-back holds waiting for
        // their slice passed over (they claim at most half of it).
        while (m_relay_locks.exclusion_only_outpoints() > MAX_UNVERIFIABLE_LOCK_OUTPOINTS) {
            const auto o = m_relay_locks.oldest_unpinned_exclusion_only();
            if (!o) break;
            m_relay_locks.erase(o->txid);
            ++m_unverifiable_released_cap;
            ++n;
        }
        return n;
    }

    /// Hold the verified store under its byte cap: the locks awaiting a
    /// ChainLock leave first, deepest (lowest position height) first, ties by
    /// adoption order; then the oldest unconfirmed ones (`keep`, the lock just
    /// adopted, never). One WARN line a minute at most, naming the counts.
    size_t enforce_verified_lock_cap_locked(const uint256& keep)
    {
        size_t n = 0;
        while (m_verified_locks.bytes() > m_verified_lock_byte_cap) {
            const auto candidate = m_verified_locks.eviction_candidate(keep);
            if (!candidate) break;
            const IslockStore::Lock* l = m_verified_locks.find(*candidate);
            if (l != nullptr && l->awaiting_chainlock()) ++m_cap_unlogged_awaiting;
            else                                         ++m_cap_unlogged_unconfirmed;
            m_verified_locks.erase(*candidate);
            ++n;
        }
        if (n == 0) return 0;
        m_verified_cap_evicted += n;
        const time_t now = std::time(nullptr);
        if (m_cap_warn_at == 0 || now - m_cap_warn_at >= 60) {
            LOG_WARNING << "[MEMPOOL] verified InstantSend lock store at its cap of "
                        << m_verified_lock_byte_cap << " bytes: evicted "
                        << m_cap_unlogged_awaiting << " lock(s) awaiting a ChainLock and "
                        << m_cap_unlogged_unconfirmed << " unconfirmed lock(s) since the last"
                           " line; holding " << m_verified_locks.lock_count() << " lock(s), "
                        << m_verified_locks.bytes() << " bytes";
            m_cap_unlogged_awaiting = 0;
            m_cap_unlogged_unconfirmed = 0;
            m_cap_warn_at = now;
        }
        return n;
    }

    /// A lock adopted after a recorded block already holds its tx (or spends
    /// one of its inputs with another tx) takes that block as its position,
    /// as Dash Core records the mined height of a lock whose tx it finds in a
    /// block (net_instantsend.cpp:384-398@v24.0.5): the newest such block;
    /// `mined` when that block holds the tx. An input no recorded block
    /// spends (m_recent_chain_spends) costs one lookup; only the others scan
    /// the recorded blocks.
    void position_from_recent_blocks_locked(IslockStore& s, const uint256& txid)
    {
        const IslockStore::Lock* l = s.find(txid);
        if (l == nullptr || l->awaiting_chainlock()) return;
        const auto& ring = m_recent_chain_spend_blocks;
        const size_t none = ring.size();
        auto newest = [&](auto&& holds) {
            for (size_t i = ring.size(); i-- > 0;)
                if (ring[i].pos && holds(ring[i])) return i;
            return none;
        };
        const size_t at_tx = newest([&](const RecentSpendBlock& b) {
            return std::binary_search(b.txids.begin(), b.txids.end(), txid);
        });
        size_t at_spend = none;
        for (const auto& op : l->inputs) {
            if (!m_recent_chain_spends.count(op)) continue;
            const size_t i = newest([&](const RecentSpendBlock& b) {
                return std::binary_search(b.spent.begin(), b.spent.end(), op);
            });
            if (i != none && (at_spend == none || i > at_spend)) at_spend = i;
        }
        if (at_tx != none && (at_spend == none || at_tx >= at_spend))
            s.set_mined(txid, *ring[at_tx].pos);
        else if (at_spend != none)
            s.set_conflict(txid, *ring[at_spend].pos);
    }

    /// Positions for the locks that have none, from the recorded blocks the
    /// active chain holds (`on_chain`): what record_lock_positions_for_block
    /// would have recorded had each block connected while active (a body
    /// that arrived while another block held its height, or a position that
    /// named a block the chain no longer holds). Only on-chain blocks are
    /// used, so every position names a block of the active chain.
    void rederive_lock_positions_locked(const std::set<IslockStore::BlockKey>& on_chain)
    {
        for (const auto& b : m_recent_chain_spend_blocks) {
            if (!b.pos || !on_chain.count({b.pos->height, b.pos->hash})) continue;
            for (IslockStore* s : {&m_relay_locks, &m_verified_locks}) {
                if (s->empty()) continue;
                for (const auto& t : b.txids) {
                    const IslockStore::Lock* l = s->find(t);
                    if (l != nullptr && !l->mined) s->set_mined(t, *b.pos);
                }
                for (const auto& op : b.spent) {
                    for (const auto& w : s->claimants(op)) {
                        const IslockStore::Lock* l = s->find(w);
                        if (l == nullptr || l->awaiting_chainlock()) continue;
                        if (std::binary_search(b.txids.begin(), b.txids.end(), w)) continue;   // its own spend
                        s->set_conflict(w, *b.pos);
                    }
                }
            }
        }
    }

    /// The recorded blocks' positions (for an on-chain lookup).
    void ring_block_keys_locked(std::set<IslockStore::BlockKey>& out) const
    {
        for (const auto& b : m_recent_chain_spend_blocks)
            if (b.pos) out.insert({b.pos->height, b.pos->hash});
    }

    /// Which of `blocks` the active chain holds; runs WITHOUT m_mutex.
    static std::set<IslockStore::BlockKey> lock_blocks_on_chain(
        const std::set<IslockStore::BlockKey>& blocks,
        const std::function<std::optional<uint256>(uint32_t)>& active_hash_at)
    {
        std::set<IslockStore::BlockKey> on_chain;
        for (const auto& b : blocks)
            if (const auto h = active_hash_at(b.first); h && *h == b.second)
                on_chain.insert(b);
        return on_chain;
    }

    /// Block `b` is ChainLocked (or nInstantSendKeepLock deep with ChainLocks
    /// off) on the active chain: the locks it confirms leave. When
    /// `conflicts` (ChainLocked only), a lock an input of which another tx
    /// there spends leaves with the locks built on it (Dash Core
    /// RemoveConflictingLock -> CInstantSendDb::RemoveChainedInstantSendLocks,
    /// instantsend/db.cpp:348-389@v24.0.5).
    void prune_lock_block_locked(IslockStore& s, const IslockStore::BlockKey& b, LockPrune* r,
                                 bool conflicts)
    {
        const ChainPos at{b.first, b.second};
        for (const auto& a : s.at_block(b)) {
            const IslockStore::Lock* l = s.find(a.txid);
            if (l == nullptr) continue;   // left already, as a lock built on another
            if (l->mined && *l->mined == at) {
                s.erase(a.txid);
                if (r) ++r->confirmed;
            } else if (conflicts && l->conflict && *l->conflict == at) {
                const size_t chained = remove_chained_locks_locked(s, a.txid);
                if (r) { ++r->conflicting; r->chained += chained; }
            }
        }
    }

    /// Remove lock `txid` and every lock built on it (their inputs spend its
    /// outputs, recursively). Returns how many locks were built on it.
    static size_t remove_chained_locks_locked(IslockStore& s, const uint256& txid)
    {
        size_t n = 0;
        std::vector<uint256> stack{txid};
        std::set<uint256> seen{txid};
        while (!stack.empty()) {
            const uint256 parent = stack.back();
            stack.pop_back();
            for (const auto& child : s.children_of(parent)) {
                if (!s.erase(child)) continue;
                ++n;
                if (seen.insert(child).second) stack.push_back(child);
            }
        }
        s.erase(txid);
        return n;
    }

    /// Block `b` is not on the active chain: forget the positions it gave.
    /// A verified lock that so loses its confirming block, and whose tx is not
    /// in the pool, is reported missing (the caller asks peers for the tx),
    /// unless its tx is never asked for (Lock::ask_for_tx, a drained lock).
    /// Returns whether any position was cleared (either store).
    bool clear_lock_block_locked(const IslockStore::BlockKey& b, LockPrune& r)
    {
        const bool relay = !m_relay_locks.at_block(b).empty();
        const bool verified = !m_verified_locks.at_block(b).empty();
        m_relay_locks.clear_block(b);
        for (const auto& txid : m_verified_locks.clear_block(b)) {
            ++r.positions_cleared;
            const IslockStore::Lock* l = m_verified_locks.find(txid);
            if (l != nullptr && !l->mined && !m_pool.count(txid) && l->ask_for_tx)
                r.missing.push_back(txid);
        }
        return relay || verified;
    }

    void remove_tx_locked(const uint256& txid)
    {
        auto it = m_pool.find(txid);
        if (it == m_pool.end()) return;

        // Drop from time index.
        auto trng = m_time_index.equal_range(it->second.time_added);
        for (auto rit = trng.first; rit != trng.second; ++rit) {
            if (rit->second == txid) {
                m_time_index.erase(rit);
                break;
            }
        }

        // Drop from feerate index (only present if fee was known). Same
        // modified-fee key every insert site used (single invariant, W5-B).
        if (it->second.fee_known) {
            m_feerate_index.erase(FeeKey{it->second.modified_fee(),
                                         it->second.base_size, txid});
        }

        // Drop from spent-outputs index.
        for (const auto& vin : it->second.tx.vin) {
            auto key = std::make_pair(vin.prevout.hash, vin.prevout.index);
            auto sit = m_spent_outputs.find(key);
            if (sit != m_spent_outputs.end() && sit->second == txid) {
                m_spent_outputs.erase(sit);
            }
        }

        unknown_class_leave_locked(it->second);
        m_total_bytes -= it->second.base_size;
        m_pool.erase(it);
    }

    int64_t now_locked() const
    {
        return m_now_fn ? m_now_fn() : static_cast<int64_t>(std::time(nullptr));
    }

    // ── Unknown-input class (Dash Core's orphanage limits) ──────────────
    void unknown_class_add_locked(const uint256& txid, MempoolEntry& e)
    {
        if (e.inputs_unknown) return;
        e.inputs_unknown = true;
        e.unknown_slot = static_cast<uint32_t>(m_unknown_ids.size());
        m_unknown_ids.push_back(txid);
        m_unknown_bytes += e.base_size;
    }

    // Swap-and-pop out of m_unknown_ids; the moved member learns its slot.
    void unknown_class_leave_locked(MempoolEntry& e)
    {
        if (!e.inputs_unknown) return;
        const uint32_t slot = e.unknown_slot;
        const uint256 last = m_unknown_ids.back();
        m_unknown_ids[slot] = last;
        m_unknown_ids.pop_back();
        if (slot < m_unknown_ids.size()) {
            auto mv = m_pool.find(last);
            if (mv != m_pool.end()) mv->second.unknown_slot = slot;
        }
        m_unknown_bytes -= e.base_size;
        e.inputs_unknown = false;
        e.unknown_slot = 0;
    }

    // TxOrphanage::LimitOrphans: the expiry sweep (when due, batched to run
    // UNKNOWN_INPUTS_SWEEP_SECS after the next member is due), then random
    // eviction down to the byte bound.
    void limit_unknown_class_locked(int64_t now)
    {
        if (m_unknown_next_sweep <= now) {
            int64_t min_exp = now + UNKNOWN_INPUTS_EXPIRE_SECS - UNKNOWN_INPUTS_SWEEP_SECS;
            std::vector<uint256> expired;
            for (const auto& id : m_unknown_ids) {
                auto it = m_pool.find(id);
                if (it == m_pool.end()) continue;
                const int64_t exp = static_cast<int64_t>(it->second.time_added)
                                    + UNKNOWN_INPUTS_EXPIRE_SECS;
                if (exp <= now) expired.push_back(id);
                else min_exp = std::min(min_exp, exp);
            }
            for (const auto& id : expired) {
                m_expired_ids.push_back(id);
                if (m_expired_ids.size() > EXPIRED_TXID_RING) m_expired_ids.pop_front();
                remove_tx_locked(id);
            }
            m_unknown_expired += expired.size();
            m_unknown_next_sweep = min_exp + UNKNOWN_INPUTS_SWEEP_SECS;
            if (!expired.empty())
                LOG_INFO << "[MEMPOOL] unknown-input expiry: " << expired.size()
                         << " removed (" << (UNKNOWN_INPUTS_EXPIRE_SECS / 60)
                         << " min), class=" << m_unknown_ids.size()
                         << "/" << m_unknown_bytes << "B";
        }
        size_t evicted = 0;
        while (m_unknown_bytes > UNKNOWN_INPUTS_MAX_BYTES && !m_unknown_ids.empty()) {
            std::uniform_int_distribution<size_t> pick(0, m_unknown_ids.size() - 1);
            const uint256 picked = m_unknown_ids[pick(m_rng)];
            remove_tx_locked(picked);
            ++evicted;
        }
        if (evicted > 0) {
            m_unknown_evicted += evicted;
            LOG_INFO << "[MEMPOOL] unknown-input class over "
                     << UNKNOWN_INPUTS_MAX_BYTES << "B: " << evicted
                     << " evicted at random, class=" << m_unknown_ids.size()
                     << "/" << m_unknown_bytes << "B";
        }
    }

    // Dash Core AddToCompactExtraTransactions: the ring a compact block is
    // matched against after the pool, keyed by instance hash.
    void extra_txn_add_locked(const MutableTransaction& tx, const uint256& txid)
    {
        const uint256 key = is_asset_unlock_with_stable_txid(tx) ? dash_instance_hash(tx) : txid;
        m_extra_txn.emplace_back(key, std::make_shared<const MutableTransaction>(tx));
        if (m_extra_txn.size() > EXTRA_TXN_RING) m_extra_txn.pop_front();
    }

    /// Why compute_fee_locked could not price an entry.
    enum class FeeMiss : uint8_t {
        none,            // priced
        no_view,         // no UTXO view wired: nothing can be said
        input_unknown,   // an input is in none of the coin sources
        in_below_out,    // every input known, and they total less than the outputs
        bad_value,       // a malformed type-9 payload, or an output outside MoneyRange
    };

    /// Dash Core's legacy sigop count (consensus/tx_verify.cpp:118-130
    /// @v24.0.5): every scriptSig and every scriptPubKey, inexact (a multisig
    /// counts 20).
    static uint32_t legacy_sigop_count(const MutableTransaction& tx)
    {
        uint32_t n = 0;
        for (const auto& vin : tx.vin) n += count_script_sigops(vin.scriptSig.m_data, /*accurate=*/false);
        for (const auto& vout : tx.vout) n += count_script_sigops(vout.scriptPubKey.m_data, /*accurate=*/false);
        return n;
    }

    /// Compute fee = sum(input_values) - sum(output_values).
    /// Inputs come from UTXO set (confirmed); falls back to parent
    /// mempool tx outputs (CPFP / chain-of-unconfirmed). Sets
    /// entry.fee_known on success, and entry.sigops: the legacy count plus,
    /// for each input spending a P2SH coin, its redeem script's count (Dash
    /// Core with the standard flags, consensus/tx_verify.cpp:132-161
    /// @v24.0.5), read from the coins resolved here. `miss`, when given,
    /// says why it could not price the entry.
    bool compute_fee_locked(MempoolEntry& entry,
                            ::core::coin::UTXOViewCache* utxo,
                            FeeMiss* miss = nullptr)
    {
        FeeMiss dummy = FeeMiss::none;
        FeeMiss& why = miss ? *miss : dummy;
        why = FeeMiss::none;
        entry.sigops = 0;
        // DIP-0027 asset-UNLOCK special case (type 9, E2b/#738). An
        // asset-unlock tx mints UTXO from the credit pool and carries NO
        // regular inputs, so the generic in-minus-out path below yields
        // in_sum(0) < out_sum -> permanently fee_known=false, and the
        // conservative selection guard would exclude it forever. Its miner
        // fee is EXPLICIT in the payload (CAssetUnlockPayload.fee — the
        // amount deducted from the unlock total for the miner's coinbase;
        // vendor/assetlock.hpp), exactly what dashd's GBT reports for it.
        // Pricing from the payload needs no UTXO view, so this branch sits
        // ahead of the null-utxo bail-out. TARGETED: only an input-free
        // type-9 body with a well-formed payload qualifies; anything else
        // (including a malformed type-9) falls through to / stays on the
        // conservative unknown-fee path. The general unknown-fee exclusion
        // for every other tx class is untouched.
        if (entry.tx.type == vendor::CAssetUnlockPayload::SPECIALTX_TYPE
            && entry.tx.vin.empty()) {
            vendor::CAssetUnlockPayload payload;
            if (vendor::parse_assetunlock_payload(entry.tx.extra_payload,
                                                  payload)) {
                entry.fee = payload.fee;
                entry.fee_known = true;
                // Explicit, exact miner fee from the DIP-0027 payload (no UTXO
                // fold needed, never overstated) → fold-proven for selection.
                entry.fee_fold_proven = true;
                // No inputs: the outputs' legacy count is the whole count.
                entry.sigops = legacy_sigop_count(entry.tx);
                return true;
            }
            entry.fee_known = false;
            entry.fee_fold_proven = false;
            entry.fee = 0;
            why = FeeMiss::bad_value;
            return false;
        }

        // MNHF signal (type 7): Dash Core's CheckTransaction lets it carry no
        // inputs and no outputs, and such a signal pays exactly zero (Core
        // skips its relay-fee check, validation.cpp:1066-1068). Exact without
        // a UTXO view; its +0.1 DASH priority delta (above) is modified fee
        // only. A type 7 with inputs or outputs takes the general path.
        if (entry.tx.type == vendor::MNHFTxPayload::SPECIALTX_TYPE
            && entry.tx.vin.empty() && entry.tx.vout.empty()) {
            entry.fee = 0;
            entry.fee_known = true;
            entry.fee_fold_proven = true;
            return true;
        }
        if (!utxo) {
            entry.fee_known = false;
            entry.fee_fold_proven = false;
            why = FeeMiss::no_view;
            return false;
        }
        uint64_t in_sum = 0, out_sum = 0;
        uint32_t sigops = legacy_sigop_count(entry.tx);
        for (const auto& vin : entry.tx.vin) {
            const auto p2sh_sigops = [&sigops, &vin](const std::vector<unsigned char>& spk) {
                if (is_p2sh_script(spk)) sigops += count_p2sh_sigops(vin.scriptSig.m_data);
            };
            ::core::coin::Outpoint op(vin.prevout.hash, vin.prevout.index);
            ::core::coin::Coin coin;
            if (utxo->get_coin(op, coin)) {
                in_sum += static_cast<uint64_t>(coin.value);
                p2sh_sigops(coin.scriptPubKey.m_data);
                continue;
            }
            // Try parent mempool tx (CPFP).
            auto pit = m_pool.find(vin.prevout.hash);
            if (pit != m_pool.end()
                && vin.prevout.index < pit->second.tx.vout.size()) {
                in_sum += static_cast<uint64_t>(
                    pit->second.tx.vout[vin.prevout.index].value);
                p2sh_sigops(pit->second.tx.vout[vin.prevout.index].scriptPubKey.m_data);
                continue;
            }
            // PR-C1 (embedded-fold-live): the forward-from-start UTXO view and
            // every in-pool parent missed this prevout -- on master that is a
            // permanent fee-unknown (the pre-window-input class, ~20/34 of the
            // tx-merkle divergence). Consult the full-history replay UTXO fold as
            // the authoritative last source. EMPTY unless --embedded-fold-live
            // armed it => this clause is skipped and pricing is byte-identical to
            // master. When wired, the coin comes from a set proven byte-equal to
            // dashd (kernel/coinstats.cpp hash_serialized_2), so the fee stays
            // fold-EXACT (never overstated) and the tx earns fee_fold_proven below.
            {
                ::core::coin::Coin fc;
                if (fold_resolve(op, fc)) {
                    in_sum += static_cast<uint64_t>(fc.value);
                    p2sh_sigops(fc.scriptPubKey.m_data);
                    continue;
                }
            }
            // FOLD THIRD SOURCE (W5-A): full-history GRADUATED UTXO fold,
            // tried AFTER the PR-C1 fold above -- a further fallback on the
            // same "coin older than the replay horizon" class, gated by its
            // own hash_serialized_2 graduation check rather than PR-C1's
            // at-tip guard. Order is load-bearing: the forward UTXOViewCache
            // is the only source that knows RECENT spends/creates and must
            // win; in-pool parents cover the unconfirmed; the PR-C1 fold is
            // tried first when armed; this graduated fold is a further
            // fallback when the PR-C1 fold is unset/off-tip. Coin value/
            // height/coinbase are immutable facts, so a fold answer for a
            // coin it holds is historically correct regardless of cursor
            // lag; the installed fn (FoldFeeSource::lookup) additionally
            // answers NOTHING until graduated + live (fail-toward-exclusion).
            if (m_fee_coin_lookup) {
                ::core::coin::Coin fold_coin;
                if (m_fee_coin_lookup(op, fold_coin)
                    && !fold_coin.is_spent()) {
                    in_sum += static_cast<uint64_t>(fold_coin.value);
                    p2sh_sigops(fold_coin.scriptPubKey.m_data);
                    continue;
                }
            }
            entry.fee_known = false;
            entry.fee_fold_proven = false;
            entry.fee = 0;
            why = FeeMiss::input_unknown;
            return false;
        }
        for (const auto& vout : entry.tx.vout) {
            // GAP-2 — MoneyRange guard (CheckTransaction bad-txns-vout-*). Any
            // ingestion seam other than add_inject (relay add_tx, BIP35 drain,
            // …) reaches this pricing path WITHOUT the add_inject range gate, so
            // an out-of-range vout must be caught HERE too: static_cast<uint64_t>
            // of a negative value (INT64_MIN → 2^63) wraps out_sum, so
            // in_sum - out_sum would report a fabricated positive fee, a value-
            // creating hole that moves the coinbase. Fail-closed: unpriced,
            // fee_fold_proven stays false → template-excluded. No-op for any
            // valid tx (every vout already in MoneyRange).
            if (!money_range(vout.value)) {
                entry.fee_known = false;
                entry.fee_fold_proven = false;
                entry.fee = 0;
                why = FeeMiss::bad_value;
                return false;
            }
            out_sum += static_cast<uint64_t>(vout.value);
        }
        if (in_sum < out_sum) {
            // Negative fee — invalid tx (spends more than its inputs hold);
            // mark unknown so we don't poison block templates with garbage
            // values. fee_fold_proven stays false → template-excluded even if
            // a DSTX force later flips fee_known (the money-creating hole).
            entry.fee_known = false;
            entry.fee_fold_proven = false;
            entry.fee = 0;
            why = FeeMiss::in_below_out;
            return false;
        }
        entry.fee = in_sum - out_sum;
        entry.fee_known = true;
        // Every vin priced from our own UTXO view / in-pool parent and
        // in_sum >= out_sum → the fee is fold-exact and inputs are proven
        // present. This is the ONE bit the template selector trusts.
        entry.fee_fold_proven = true;
        entry.sigops = sigops;
        return true;
    }
};

} // namespace coin
} // namespace dash