// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// BCH Mempool — Phase 2 + UTXO fee computation
///
/// In-memory transaction pool receiving transactions from P2P peers.
/// When a UTXOViewCache is available, computes per-transaction fees
/// (sum_inputs - sum_outputs) and maintains a feerate-sorted index
/// for optimal block template building.
///
/// BCH divergences from the BTC/LTC source (see transaction.hpp banner):
///  - No SegWit: transactions have no witness data. There is no BIP141
///    weight and no vsize. Block/template budgeting is in raw BYTES, and
///    feerate is sat/byte (not sat/vbyte). MempoolEntry tracks `byte_size`
///    only — `weight`/`witness_size` are removed, not zeroed.
///  - txid = SHA256d of the (only) legacy serialization. wtxid == txid;
///    BCH has no separate witness txid. all_txs_map_wtxid() is retained
///    purely for the compact-block call site and is identical to
///    all_txs_map() — BCH BIP152 short IDs are computed over the txid.
///
/// Thread-safe via internal mutex.

#include "block.hpp"
#include "transaction.hpp"
#include "tx_admission.hpp"

#include <core/uint256.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/tx_announce_quorum.hpp>

#include <algorithm>
#include <atomic>
#include <deque>
#include <functional>
#include <iterator>
#include <limits>
#include <map>
#include <mutex>
#include <random>
#include <set>
#include <string>
#include <vector>
#include <ctime>
#include <cstdint>
#include <optional>

namespace bch {
namespace coin {

/// BCH money/maturity limits.
/// 21M * 1e8 sat max value, 100-block coinbase maturity, no pegout (no MWEB).
/// Defined coin-local (not in core/coin/utxo.hpp) to keep the BCH module off
/// the shared-base path — BCH is standalone parent in V36.
/// Reference: bitcoin-cash-node/src/consensus/amount.h MAX_MONEY,
///            bitcoin-cash-node/src/consensus/consensus.h COINBASE_MATURITY
static constexpr core::coin::ChainLimits BCH_LIMITS = {2'100'000'000'000'000LL, 100, 0};

/// Unpriced entries (an input in neither the UTXO view nor the pool, so no
/// fee) are bounded as BCHN bounds its orphans: at most kMaxUnpricedTxs
/// (DEFAULT_MAX_ORPHAN_TRANSACTIONS), a random one evicted past it
/// (LimitOrphans), and each dropped kUnpricedExpirySecs after it became
/// unpriced (ORPHAN_TX_EXPIRE_TIME), with its in-pool descendants. A template
/// never selects one: get_sorted_txs_with_fees walks the feerate index, which
/// holds priced entries only, and leaves out a child whose parent it left out.
inline constexpr size_t kMaxUnpricedTxs     = 100;
inline constexpr time_t kUnpricedExpirySecs = 20 * 60;
/// Txids a relayed transaction was refused under (tx_admission.hpp rules, the
/// fee floor): at most kMaxRefusedTxids (BCHN net_processing recentRejects,
/// 120000), the oldest dropped past it; all of them dropped at each new tip.
inline constexpr size_t kMaxRefusedTxids = 120'000;

/// add_relayed_tx's outcome.
enum class RelayAdmit {
    added,       // in the pool
    duplicate,   // the pool already holds it
    refused,     // a rule refused it; its txid is in the refusal cache
    known_refused,  // its txid is in the refusal cache already
    pool_full,   // it went in the trim (the pool is full)
};

// ─── MempoolEntry ────────────────────────────────────────────────────────────

struct MempoolEntry {
    MutableTransaction tx;
    uint256  txid;
    uint32_t byte_size{0};      // serialized bytes (BCH has a single, witness-free encoding)
    uint64_t fee{0};            // satoshi (computed from UTXO when available)
    bool     fee_known{false};  // true when fee was computed from UTXO lookups
    time_t   time_added{0};
    /// Its feerate-index node, if it has one, and the key it went in under.
    /// Kept apart from fee_known so the node can always be found and erased.
    bool     indexed{false};
    double   index_key{0.0};
    time_t   unpriced_since{0};  // when it joined the unpriced set; 0: not in it
    bool     relayed{false};     // came in through add_relayed_tx (the fee floor applies)

    /// Feerate in sat/byte (BCH has no vsize — block budget is raw bytes).
    double feerate() const {
        return (fee_known && byte_size > 0) ? static_cast<double>(fee) / byte_size : 0.0;
    }
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Compute txid = SHA256d of the BCH (witness-free) serialization.
/// wtxid == txid in BCH; there is no separate witness serialization.
inline uint256 compute_txid(const MutableTransaction& tx) {
    auto packed = pack(tx);
    return Hash(packed.get_span());
}

/// Compute the serialized byte size of a transaction (BCH block budget unit).
inline uint32_t compute_tx_byte_size(const MutableTransaction& tx) {
    return static_cast<uint32_t>(pack(tx).size());
}

// ─── Mempool ─────────────────────────────────────────────────────────────────

class Mempool {
public:
    /// Maximum total bytes (serialized) in the pool.
    static constexpr size_t DEFAULT_MAX_BYTES = 300ULL * 1024 * 1024;  // 300 MB

    /// Transaction expiry window.
    static constexpr time_t DEFAULT_EXPIRY_SECS = 14 * 24 * 3600;  // 14 days

    explicit Mempool(core::coin::ChainLimits limits = BCH_LIMITS,
                     size_t max_bytes  = DEFAULT_MAX_BYTES,
                     time_t expiry_sec = DEFAULT_EXPIRY_SECS)
        : m_limits(limits)
        , m_max_bytes(max_bytes)
        , m_expiry_sec(expiry_sec)
    {}

    /// Update the current chain tip height (for coinbase maturity checks).
    /// Call after each block connection.
    void set_tip_height(uint32_t h) { m_tip_height = h; }
    void set_utxo(core::coin::UTXOViewCache* u) { m_utxo.store(u); }
    /// The clock add_tx and the expiries read (tests set one; default the
    /// wall clock).
    void set_clock(std::function<time_t()> clock) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_clock = std::move(clock);
    }
    /// Which unpriced entry goes past kMaxUnpricedTxs: an index below the
    /// argument into the unpriced set, oldest first (tests set one; default
    /// uniform random).
    void set_unpriced_pick(std::function<size_t(size_t)> pick) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_unpriced_pick = std::move(pick);
    }

    // Disable copy
    Mempool(const Mempool&) = delete;
    Mempool& operator=(const Mempool&) = delete;

    // ─── Mutation ────────────────────────────────────────────────────────

    /// Add a transaction to the pool (no fee computation).
    /// Returns false if already known or if the tx is malformed.
    bool add_tx(const MutableTransaction& tx) {
        return add_tx(tx, nullptr);
    }

    /// Add a transaction to the pool with optional UTXO-based fee computation.
    /// When utxo is non-null, computes fee = sum(input_values) - sum(output_values).
    /// Falls back to fee_known=false if any input is missing from the UTXO set
    /// or from a parent mempool transaction (chain-of-unconfirmed / CPFP).
    bool add_tx(const MutableTransaction& tx, core::coin::UTXOViewCache* utxo) {
        uint256 txid = compute_txid(tx);

        std::lock_guard<std::mutex> lock(m_mutex);
        const time_t now = now_locked();
        expire_unpriced_locked(now);

        // Reject duplicates
        if (m_pool.count(txid))
            return false;

        MempoolEntry entry;
        entry.tx        = tx;
        entry.txid      = txid;
        entry.byte_size = compute_tx_byte_size(tx);
        entry.time_added = now;

        // Compute fee from UTXO + mempool parent lookups
        compute_fee_locked(entry, utxo);

        // The pool, the spent-output index, and the feerate index (priced)
        // or the unpriced set.
        auto& stored = insert_locked(std::move(entry), now);
        const uint32_t stored_size = stored.byte_size;
        const bool stored_priced = stored.fee_known;
        const uint64_t stored_fee = stored.fee;

        // The bounds, after the add (BCHN LimitOrphans, TrimToSize): the
        // new tx, or a parent it would go with, may be the one that goes.
        const size_t evicted = trim_locked();
        if (!m_pool.count(txid)) {
            LOG_DEBUG_COIND << "[EMB-BCH] Mempool: refused " << txid.GetHex().substr(0, 16)
                            << " (it went in the trim: mempool full)";
            return false;
        }

        // Periodic mempool stats (every 100 txs)
        if (m_pool.size() % 100 == 0 || m_pool.size() <= 5) {
            LOG_INFO << "[EMB-BCH] Mempool: size=" << m_pool.size()
                     << " bytes=" << m_total_bytes << "/" << m_max_bytes
                     << " unpriced=" << m_unpriced.size()
                     << " txid=" << txid.GetHex().substr(0, 16)
                     << " sz=" << stored_size
                     << " fee=" << (stored_priced ? std::to_string(stored_fee) : "?")
                     << (evicted > 0 ? " evict=" + std::to_string(evicted) : "");
        }
        return true;
    }

    /// Add a transaction with a KNOWN fee supplied by an authoritative source
    /// (BCHN GBT transactions[].fee). Used by the embedded-daemon RPC mempool
    /// sync: BCHN already validated the tx and computed its exact fee, so we set
    /// fee_known=true and index it for template selection. Without this the tx
    /// lands with fee_known=false and get_sorted_txs_with_fees() excludes it
    /// (empty template -> coinbase-only won blocks, nTx=1). Fee accuracy matches
    /// p2pool, which sources fees from the same daemon GBT.
    bool add_tx_with_known_fee(const MutableTransaction& tx, uint64_t fee) {
        uint256 txid = compute_txid(tx);
        std::lock_guard<std::mutex> lock(m_mutex);
        const time_t now = now_locked();
        expire_unpriced_locked(now);
        if (m_pool.count(txid))
            return false;
        MempoolEntry entry;
        entry.tx         = tx;
        entry.txid       = txid;
        entry.byte_size  = compute_tx_byte_size(tx);
        entry.time_added = now;
        entry.fee        = fee;
        entry.fee_known  = true;
        insert_locked(std::move(entry), now);
        trim_locked();
        return m_pool.count(txid) > 0;
    }

    /// Add a transaction a coin peer relayed. Refused, with its txid kept in
    /// the refusal cache, when it breaks a rule of tx_admission.hpp
    /// (relay_refusal) or, priced, pays less than min_relay_fee (BCHN "min
    /// relay fee not met"); a txid in the cache is not taken again until the
    /// next tip. Fee from `utxo` and pool parents as add_tx; unpriced, it is
    /// bounded as add_tx bounds it, and the floor applies once it is priced
    /// (recompute_unknown_fees).
    RelayAdmit add_relayed_tx(const MutableTransaction& tx, core::coin::UTXOViewCache* utxo,
                              const char** reason = nullptr) {
        auto packed = pack(tx);
        const uint256 txid = Hash(packed.get_span());
        const uint32_t bytes = static_cast<uint32_t>(packed.size());
        if (reason)
            *reason = nullptr;
        if (refused(txid))
            return RelayAdmit::known_refused;
        if (const char* why = relay_refusal(tx, bytes)) {
            refuse(txid);
            if (reason)
                *reason = why;
            return RelayAdmit::refused;
        }

        std::lock_guard<std::mutex> lock(m_mutex);
        const time_t now = now_locked();
        expire_unpriced_locked(now);
        if (m_pool.count(txid))
            return RelayAdmit::duplicate;
        MempoolEntry entry;
        entry.tx         = tx;
        entry.txid       = txid;
        entry.byte_size  = bytes;
        entry.time_added = now;
        entry.relayed    = true;
        compute_fee_locked(entry, utxo);
        if (entry.fee_known && entry.fee < min_relay_fee(bytes)) {
            refuse(txid);
            if (reason)
                *reason = "min relay fee not met";
            return RelayAdmit::refused;
        }
        insert_locked(std::move(entry), now);
        trim_locked();
        return m_pool.count(txid) ? RelayAdmit::added : RelayAdmit::pool_full;
    }

    /// Whether `txid` is in the refusal cache.
    bool refused(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_ids_mutex);
        return m_refused.count(txid) > 0;
    }
    size_t refused_count() const {
        std::lock_guard<std::mutex> lock(m_ids_mutex);
        return m_refused.size();
    }
    /// Whether an announced transaction is worth asking for: not in the
    /// pool and not in the refusal cache. Takes only a short lock of its own
    /// (the coin peer pool asks on its io thread).
    bool tx_wanted(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_ids_mutex);
        return !m_ids.count(txid) && !m_refused.count(txid);
    }

    /// Remove a single transaction by txid.
    void remove_tx(const uint256& txid) {
        std::lock_guard<std::mutex> lock(m_mutex);
        remove_tx_locked(txid);
    }

    /// Manually set a transaction's fee (for testing without a UTXO set).
    void set_tx_fee(const uint256& txid, uint64_t fee) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pool.find(txid);
        if (it == m_pool.end()) return;
        unmark_unpriced_locked(txid, it->second);
        it->second.fee = fee;
        it->second.fee_known = true;
        index_locked(txid, it->second);
    }

    /// Remove confirmed txs + double-spend conflicts from mempool.
    /// Called from the full_block callback when a new block arrives via P2P.
    ///
    /// Phase 1: remove txs whose txid appears in the block.
    /// Phase 2: remove mempool txs that spend the same outputs as block txs
    ///          (double-spend / conflict detection via m_spent_outputs).
    void remove_for_block(const BlockType& block) {
        std::lock_guard<std::mutex> lock(m_mutex);
        int removed = 0, conflicts = 0;
        clear_refused();   // a new tip: refused txids may be asked again (BCHN recentRejects)

        // Phase 1: remove confirmed txs by txid
        for (const auto& mtx : block.m_txs) {
            uint256 txid = compute_txid(mtx);
            if (m_pool.count(txid)) ++removed;
            remove_tx_locked(txid);
        }

        // Phase 2: remove mempool txs that conflict with block txs
        // (spend the same input as a confirmed tx)
        std::set<uint256> conflict_removed;
        for (const auto& mtx : block.m_txs) {
            for (const auto& vin : mtx.vin) {
                auto key = std::make_pair(vin.prevout.hash, vin.prevout.index);
                // Every mempool tx spending the same output is now invalid.
                std::vector<uint256> spenders;
                for (auto it = m_spent_outputs.lower_bound(std::make_pair(key, uint256()));
                     it != m_spent_outputs.end() && it->first == key; ++it)
                    spenders.push_back(it->second);
                for (const auto& conflict_txid : spenders) {
                    if (m_pool.count(conflict_txid)) {
                        LOG_INFO << "[EMB-BCH] Mempool: removing conflict tx "
                                 << conflict_txid.GetHex().substr(0, 16)
                                 << " (spends same input as confirmed tx)";
                        ++conflicts;
                        conflict_removed.insert(conflict_txid);
                    }
                    remove_tx_locked(conflict_txid);
                }
            }
        }

        // Phase 3: the in-pool descendants of the txs Phase 2 removed spend an
        // output that no longer exists, so they can never confirm on this
        // chain: they go too, at any depth.
        // Reference: bitcoin-cash-node txmempool.cpp removeForBlock ->
        // removeConflicts -> removeRecursive.
        // A tx spending a confirmed coin is not a descendant: it keeps its fee
        // and its index node. The walk reads m_spent_outputs, which holds every
        // spender of every outpoint, so it visits only the descendants.
        std::set<uint256> doomed;
        for (const auto& root : conflict_removed)
            collect_descendants_locked(root, doomed);
        for (const auto& txid : doomed)
            remove_tx_locked(txid);
        const size_t descendants = doomed.size();

        if (removed > 0 || conflicts > 0) {
            LOG_INFO << "[EMB-BCH] Mempool: block cleanup removed=" << removed
                     << " conflicts=" << conflicts
                     << " descendants=" << descendants
                     << " remaining=" << m_pool.size();
        }
    }

    /// Evict entries older than expiry_sec, with their in-pool descendants
    /// (BCHN's Expire); the count removed. The post-block hook runs it.
    size_t evict_expired() {
        std::lock_guard<std::mutex> lock(m_mutex);
        const time_t cutoff = now_locked() - m_expiry_sec;
        std::set<uint256> roots;
        for (auto it = m_time_index.begin(); it != m_time_index.end() && it->first < cutoff; ++it)
            roots.insert(it->second);
        return remove_with_descendants_locked(roots);
    }

    /// Drop the unpriced entries kUnpricedExpirySecs old, with their in-pool
    /// descendants; the count removed. add_tx and the post-block hook run it.
    size_t expire_unpriced() {
        std::lock_guard<std::mutex> lock(m_mutex);
        return expire_unpriced_locked(now_locked());
    }

    /// Clear the entire mempool.
    void clear() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_pool.clear();
        m_time_index.clear();
        m_feerate_index.clear();
        m_spent_outputs.clear();
        m_total_bytes = 0;
        m_unpriced.clear();
        m_relay_quorum.clear();
        std::lock_guard<std::mutex> ids(m_ids_mutex);
        m_ids.clear();
        m_refused.clear();
        m_refused_order.clear();
    }

    // ─── Relay eligibility ───────────────────────────────────────────────
    //
    // With the quorum on, a relayed tx joins a template only once its txid is
    // eligible (core::coin::TxAnnounceQuorum): the protected peer (the
    // configured local daemon) sent it, or peers in at least 2 distinct
    // network groups announced or delivered it. A BCH txid covers every byte
    // of the transaction, so a txid names one exact copy. A tx not eligible
    // stays in the pool and out of every template (and its children with it:
    // a child is selected only after its parents). Off by default.

    void enable_relay_quorum(bool on) { m_relay_quorum_on.store(on, std::memory_order_relaxed); }
    bool relay_quorum_enabled() const { return m_relay_quorum_on.load(std::memory_order_relaxed); }
    /// A peer announced the tx `txid`, or delivered it on the connection it
    /// was asked of. The record is marked pooled when the pool holds the tx.
    void note_relay(const uint256& txid, const std::string& peer_key) {
        m_relay_quorum.note(txid, peer_key);
        bool pooled = false;
        {
            std::lock_guard<std::mutex> lock(m_ids_mutex);
            pooled = m_ids.count(txid) > 0;
        }
        if (pooled)
            m_relay_quorum.set_pooled(txid, true);
    }
    /// The protected peer's key (the configured local daemon), or nullopt.
    void set_relay_protected(std::optional<std::string> peer_key) { m_relay_quorum.set_protected(std::move(peer_key)); }
    /// Whether a pooled tx may join a template.
    bool relay_eligible(const uint256& txid) const {
        return !relay_quorum_enabled() || m_relay_quorum.eligible(txid);
    }
    /// Txs a selection left out as not eligible, summed over selections.
    uint64_t relay_ineligible_skipped() const { return m_relay_ineligible_skipped.load(std::memory_order_relaxed); }
    /// The quorum itself (tests, stats).
    const core::coin::TxAnnounceQuorum& relay_quorum() const { return m_relay_quorum; }

    // ─── Queries ─────────────────────────────────────────────────────────

    bool contains(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_pool.count(txid) > 0;
    }

    size_t size() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_pool.size();
    }

    size_t byte_size() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_total_bytes;
    }

    /// Sum of all known fees across mempool transactions.
    uint64_t total_fees() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        uint64_t sum = 0;
        for (const auto& [txid, entry] : m_pool) {
            if (entry.fee_known)
                sum += entry.fee;
        }
        return sum;
    }

    /// Nodes in the feerate index: one per priced entry.
    size_t feerate_index_size() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_feerate_index.size();
    }
    /// Unpriced entries now (at most kMaxUnpricedTxs once an unpriced tx is
    /// admitted).
    size_t unpriced_count() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_unpriced.size();
    }
    /// Unpriced entries dropped at kUnpricedExpirySecs, and evicted for room.
    uint64_t unpriced_expired() const { return m_unpriced_expired.load(std::memory_order_relaxed); }
    uint64_t unpriced_evicted() const { return m_unpriced_evicted.load(std::memory_order_relaxed); }

    std::optional<MempoolEntry> get_entry(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pool.find(txid);
        if (it == m_pool.end()) return std::nullopt;
        return it->second;
    }

    /// Return up to max_bytes serialized bytes worth of transactions,
    /// in FIFO order (oldest first — fair ordering without feerate data).
    /// Legacy method for backward compatibility.
    ///
    /// Note: the BCH template builder is responsible for re-ordering the
    /// selected set into canonical (CTOR / lexical-txid) order; the mempool
    /// returns a selection, not a block-ready ordering.
    std::vector<MutableTransaction> get_sorted_txs(uint32_t max_bytes) const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<MutableTransaction> result;
        uint32_t total_bytes = 0;

        // Iterate by arrival time (oldest first)
        for (auto& [ts, txid] : m_time_index) {
            auto it = m_pool.find(txid);
            if (it == m_pool.end()) continue;

            const auto& entry = it->second;
            if (!relay_eligible(txid)) continue;
            if (total_bytes + entry.byte_size > max_bytes) continue;

            total_bytes += entry.byte_size;
            result.push_back(entry.tx);
        }
        return result;
    }

    /// Result struct for fee-aware transaction selection.
    struct SelectedTx {
        MutableTransaction tx;
        uint64_t fee{0};
        bool     fee_known{false};
    };

    /// Return transactions sorted by feerate (highest first), up to max_bytes.
    /// Transactions with known fees are prioritized; unknown-fee txs fill remaining space.
    /// Returns total_fees across all selected transactions (known fees only).
    ///
    /// #1437 — template validity: the selected set MUST be a self-consistent
    /// block body or the daemon rejects the whole template
    /// (bad-txns-inputs-missingorspent) and the found block is LOST. Two hazards
    /// the naive highest-feerate-first pass admits:
    ///   (a) child-without-parent — an input funded by another MEMPOOL tx (the
    ///       parent) selected AFTER the child, or not selected at all. A block
    ///       must place every parent before its children; a CPFP child normally
    ///       out-feerates its parent, so pure feerate order emits the child
    ///       first. Fix: a tx is admissible only once every one of its in-
    ///       mempool parents is already selected (parents-before-children), and
    ///       a fixed-point re-scan lets the high-feerate child still land in a
    ///       later pass — never dropped, never mis-ordered. (BCH block order is
    ///       canonical txid, but parent-PRESENCE is still required.)
    ///   (b) intra-template double-spend — the pool may hold two txs spending
    ///       the same outpoint (m_spent_outputs records both), and both stay
    ///       selectable. An outpoint may be spent by at most one tx in
    ///       a block. Fix: a per-template consumed-outpoint set refuses the
    ///       second spender (the lower-feerate one, visited later).
    /// Reward-neutral: total_fees sums only INCLUDED txs' known fees, so
    /// coinbasevalue tracks exactly the txs that ship — excluding an invalid tx
    /// correctly excludes its fee (an invalid tx could never have paid it).
    std::pair<std::vector<SelectedTx>, uint64_t>
    get_sorted_txs_with_fees(uint32_t max_bytes) const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<SelectedTx> result;
        uint64_t total_fees = 0;
        uint32_t total_bytes = 0;
        std::set<uint256> selected;
        // Per-template consumed outpoints — (a) prevents intra-template
        // double-spend (b). One entry per input of every already-selected tx.
        std::set<std::pair<uint256, uint32_t>> consumed;
        std::set<uint256> ineligible;   // counted once per selection

        auto* utxo = m_utxo.load();

        // Can `entry` join the template given the current selection state?
        //   - refuse if any input outpoint is already consumed (double-spend)
        //   - if an input is funded by another MEMPOOL tx (parent), that parent
        //     must already be selected (topological: parents before children);
        //     otherwise defer — a later fixed-point pass admits it once the
        //     parent lands.
        //   - with a UTXO view: an input in neither the UTXO set nor a mempool
        //     parent is stale/orphan — refuse (unchanged pre-#1437 guard).
        //   - without a UTXO view: an input with no mempool parent is assumed a
        //     confirmed coin we cannot see (unchanged legacy behaviour; the fee
        //     was computable, so the input resolved at add time).
        auto admissible = [&](const MempoolEntry& entry) -> bool {
            for (const auto& vin : entry.tx.vin) {
                std::pair<uint256, uint32_t> op(vin.prevout.hash, vin.prevout.index);
                if (consumed.count(op)) return false;  // intra-template double-spend

                auto parent = m_pool.find(vin.prevout.hash);
                const bool has_mempool_parent =
                    parent != m_pool.end() &&
                    vin.prevout.index < parent->second.tx.vout.size();

                if (has_mempool_parent) {
                    if (!selected.count(vin.prevout.hash))
                        return false;  // parent not yet in template — defer
                } else if (utxo) {
                    core::coin::Outpoint uop(vin.prevout.hash, vin.prevout.index);
                    core::coin::Coin coin;
                    if (!utxo->get_coin(uop, coin))
                        return false;  // absent from UTXO and mempool — stale
                }
            }
            return true;
        };

        // Fixed-point selection over the feerate index (highest first). Each
        // pass admits every currently-admissible fee-known tx; passes repeat
        // until one adds nothing, so a high-feerate CPFP child admitted only
        // after its lower-feerate parent still lands — parent first, never
        // dropped. Bounded by the tx count (each pass adds ≥1 or terminates).
        bool progress = true;
        while (progress) {
            progress = false;
            for (auto it = m_feerate_index.begin(); it != m_feerate_index.end(); ++it) {
                if (selected.count(it->second)) continue;  // already in template
                auto pit = m_pool.find(it->second);
                if (pit == m_pool.end()) continue;
                const auto& entry = pit->second;
                if (!entry.fee_known) continue;
                if (!relay_eligible(entry.txid)) {   // not eligible (relay_eligible)
                    if (ineligible.insert(entry.txid).second)
                        m_relay_ineligible_skipped.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                if (total_bytes + entry.byte_size > max_bytes) continue;
                if (!admissible(entry)) continue;

                total_bytes += entry.byte_size;
                total_fees += entry.fee;
                result.push_back({entry.tx, entry.fee, true});
                selected.insert(entry.txid);
                for (const auto& vin : entry.tx.vin)
                    consumed.emplace(vin.prevout.hash, vin.prevout.index);
                progress = true;
            }
        }

        // Unknown-fee txs excluded from template — they'll be included
        // after fee revalidation once UTXO processes their input blocks.
        // Including them with fee=0 would cause coinbasevalue mismatch
        // vs p2pool (which gets accurate fees from daemon GBT).

        return {std::move(result), total_fees};
    }

    /// Re-attempt fee computation for all transactions with fee_known=false.
    /// Call after a new block is connected (new UTXOs may resolve missing inputs).
    /// Returns the number of transactions whose fees were successfully computed.
    int recompute_unknown_fees(core::coin::UTXOViewCache* utxo) {
        if (!utxo) return 0;
        std::lock_guard<std::mutex> lock(m_mutex);
        int resolved = 0;
        int still_unknown = 0;
        uint64_t resolved_total_fee = 0;
        std::set<uint256> below_floor;
        for (auto& [txid, entry] : m_pool) {
            if (entry.fee_known) continue;
            if (compute_fee_locked(entry, utxo)) {
                unmark_unpriced_locked(txid, entry);
                index_locked(txid, entry);
                resolved_total_fee += entry.fee;
                ++resolved;
                if (entry.relayed && entry.fee < min_relay_fee(entry.byte_size))
                    below_floor.insert(txid);
            } else {
                ++still_unknown;
            }
        }
        // A relayed tx priced below the floor goes, with its in-pool
        // descendants, and its txid is refused until the next tip.
        for (const auto& txid : below_floor)
            refuse(txid);
        if (!below_floor.empty())
            remove_with_descendants_locked(below_floor);
        if (resolved > 0 || still_unknown > 0) {
            LOG_INFO << "[EMB-BCH] Mempool fee revalidation: resolved=" << resolved
                     << " still_unknown=" << still_unknown
                     << " resolved_fees=" << resolved_total_fee << " sat"
                     << " pool_size=" << m_pool.size();
        }
        return resolved;
    }

    /// Re-validate all fee-known mempool transactions against the UTXO set.
    /// Evicts any transaction whose inputs are no longer in the UTXO set
    /// (i.e., were spent by a confirmed block but not caught by remove_for_block's
    /// conflict detection — e.g., when the spending tx wasn't tracked in m_spent_outputs).
    /// Call after remove_for_block() + UTXO connect to catch stale transactions.
    /// Returns the number of evicted transactions.
    int revalidate_inputs(core::coin::UTXOViewCache* utxo) {
        if (!utxo) return 0;
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<uint256> to_remove;
        for (const auto& [txid, entry] : m_pool) {
            if (!entry.fee_known) continue;  // already quarantined
            for (const auto& vin : entry.tx.vin) {
                core::coin::Outpoint op(vin.prevout.hash, vin.prevout.index);
                core::coin::Coin coin;
                if (!utxo->get_coin(op, coin)) {
                    // Input not in UTXO — check if parent is in mempool (CPFP)
                    if (m_pool.count(vin.prevout.hash) &&
                        vin.prevout.index < m_pool.at(vin.prevout.hash).tx.vout.size())
                        continue;  // parent still in mempool, tx is valid
                    to_remove.push_back(txid);
                    break;
                }
            }
        }

        for (const auto& txid : to_remove)
            remove_tx_locked(txid);

        if (!to_remove.empty()) {
            LOG_INFO << "[EMB-BCH] Mempool revalidate: evicted " << to_remove.size()
                     << " stale txs (inputs spent), remaining=" << m_pool.size();
        }
        return static_cast<int>(to_remove.size());
    }

    /// Snapshot of all txids currently in the pool.
    std::vector<uint256> all_txids() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<uint256> out;
        out.reserve(m_pool.size());
        for (auto& [txid, _] : m_pool)
            out.push_back(txid);
        return out;
    }

    /// Snapshot of all transactions as a txid→tx map (for compact block reconstruction).
    std::map<uint256, MutableTransaction> all_txs_map() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::map<uint256, MutableTransaction> out;
        for (const auto& [txid, entry] : m_pool)
            out[txid] = entry.tx;
        return out;
    }

    /// Return all transactions keyed by wtxid for compact-block reconstruction.
    /// BCH has no SegWit: wtxid == txid, so this is identical to all_txs_map().
    /// Retained under this name only to satisfy the compact-block call site;
    /// BCH BIP152 short IDs are derived from the txid.
    std::map<uint256, MutableTransaction> all_txs_map_wtxid() const {
        return all_txs_map();
    }

    // ─── Lightweight snapshot for explorer API ───────────────────────────

    /// Lightweight entry metadata (no MutableTransaction copy).
    struct MempoolEntrySummary {
        uint256  txid;
        uint32_t byte_size{0};
        uint64_t fee{0};
        bool     fee_known{false};
        time_t   time_added{0};
        uint32_t n_vin{0};
        uint32_t n_vout{0};
        double feerate() const {
            return (fee_known && byte_size > 0) ? static_cast<double>(fee) / byte_size : 0.0;
        }
    };

    /// Aggregate mempool statistics + sorted entry list.
    struct MempoolSummary {
        size_t   tx_count{0};
        size_t   total_bytes{0};
        uint64_t total_fees{0};
        size_t   fee_known_count{0};
        size_t   feerate_index_nodes{0};  // == fee_known_count (one node each)
        double   min_feerate{0};
        double   max_feerate{0};
        double   median_feerate{0};
        double   avg_feerate{0};
        time_t   oldest_time{0};
        std::vector<MempoolEntrySummary> entries;  // sorted by feerate descending
    };

    /// Build a lightweight snapshot: copies only metadata (no tx bodies),
    /// computes aggregates, sorts by feerate descending.  Single lock hold.
    MempoolSummary get_summary() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        MempoolSummary s;
        s.tx_count = m_pool.size();
        s.total_bytes = m_total_bytes;
        s.feerate_index_nodes = m_feerate_index.size();
        s.entries.reserve(m_pool.size());

        std::vector<double> feerates;  // for median computation
        double feerate_sum = 0;
        s.oldest_time = std::numeric_limits<time_t>::max();

        for (const auto& [id, e] : m_pool) {
            MempoolEntrySummary es;
            es.txid       = e.txid;
            es.byte_size  = e.byte_size;
            es.fee        = e.fee;
            es.fee_known  = e.fee_known;
            es.time_added = e.time_added;
            es.n_vin      = static_cast<uint32_t>(e.tx.vin.size());
            es.n_vout     = static_cast<uint32_t>(e.tx.vout.size());
            if (e.fee_known) {
                s.total_fees += e.fee;
                ++s.fee_known_count;
                double fr = es.feerate();
                feerates.push_back(fr);
                feerate_sum += fr;
                if (fr < s.min_feerate || s.min_feerate == 0) s.min_feerate = fr;
                if (fr > s.max_feerate) s.max_feerate = fr;
            }
            if (e.time_added < s.oldest_time) s.oldest_time = e.time_added;
            s.entries.push_back(std::move(es));
        }

        // Sort by feerate descending
        std::sort(s.entries.begin(), s.entries.end(),
            [](const MempoolEntrySummary& a, const MempoolEntrySummary& b) {
                return a.feerate() > b.feerate();
            });

        // Median + average feerate
        if (!feerates.empty()) {
            std::sort(feerates.begin(), feerates.end());
            s.median_feerate = feerates[feerates.size() / 2];
            s.avg_feerate = feerate_sum / feerates.size();
        }
        if (s.tx_count == 0) s.oldest_time = 0;

        return s;
    }

private:
    // ─── Internal (caller holds mutex) ───────────────────────────────────

    /// Compute fee for a mempool entry using UTXO + parent mempool lookups.
    /// Includes MoneyRange overflow checks and coinbase maturity.
    /// Reference: bitcoin-cash-node consensus/tx_verify.cpp CheckTxInputs()
    /// Returns true if fee was successfully computed.
    bool compute_fee_locked(MempoolEntry& entry, core::coin::UTXOViewCache* utxo) {
        if (!utxo) {
            entry.fee = 0;
            entry.fee_known = false;
            return false;
        }

        int64_t value_in = 0;
        bool all_found = true;

        for (const auto& vin : entry.tx.vin) {
            core::coin::Outpoint op(vin.prevout.hash, vin.prevout.index);
            core::coin::Coin coin;

            if (utxo->get_coin(op, coin)) {
                // MoneyRange check on individual coin value
                if (!core::coin::money_range(coin.value, m_limits)) {
                    entry.fee = 0; entry.fee_known = false;
                    return false;
                }
                // Coinbase maturity check
                if (m_tip_height > 0 && !coin.is_mature(m_tip_height, m_limits)) {
                    entry.fee = 0; entry.fee_known = false;
                    return false;  // premature spend
                }
                value_in += coin.value;
                // MoneyRange check on accumulated value_in
                if (!core::coin::money_range(value_in, m_limits)) {
                    entry.fee = 0; entry.fee_known = false;
                    return false;
                }
            } else {
                // Not in UTXO — check parent mempool tx (CPFP)
                auto parent_it = m_pool.find(vin.prevout.hash);
                if (parent_it != m_pool.end()
                    && vin.prevout.index < parent_it->second.tx.vout.size()) {
                    int64_t parent_val = parent_it->second.tx.vout[vin.prevout.index].value;
                    if (!core::coin::money_range(parent_val, m_limits)) {
                        entry.fee = 0; entry.fee_known = false;
                        return false;
                    }
                    value_in += parent_val;
                    if (!core::coin::money_range(value_in, m_limits)) {
                        entry.fee = 0; entry.fee_known = false;
                        return false;
                    }
                } else {
                    all_found = false;
                    break;
                }
            }
        }

        if (!all_found) {
            entry.fee = 0;
            entry.fee_known = false;
            return false;
        }

        // Sum outputs with overflow check
        int64_t value_out = 0;
        for (const auto& vout : entry.tx.vout) {
            value_out += vout.value;
            if (!core::coin::money_range(value_out, m_limits)) {
                entry.fee = 0; entry.fee_known = false;
                return false;
            }
        }

        int64_t fee = value_in - value_out;
        if (fee < 0 || !core::coin::money_range(fee, m_limits)) {
            entry.fee = 0;
            entry.fee_known = false;
            return false;
        }

        entry.fee = static_cast<uint64_t>(fee);
        entry.fee_known = true;
        return true;
    }

    void remove_tx_locked(const uint256& txid) {
        auto it = m_pool.find(txid);
        if (it == m_pool.end()) return;

        m_total_bytes -= it->second.byte_size;

        // Clean up spent outputs index
        for (const auto& vin : it->second.tx.vin) {
            m_spent_outputs.erase(
                std::make_pair(std::make_pair(vin.prevout.hash, vin.prevout.index), txid));
        }

        // Remove from time index
        auto range = m_time_index.equal_range(it->second.time_added);
        for (auto ti = range.first; ti != range.second; ++ti) {
            if (ti->second == txid) {
                m_time_index.erase(ti);
                break;
            }
        }

        // Remove from feerate index, whether or not the fee is still known
        unindex_locked(txid, it->second);
        unmark_unpriced_locked(txid, it->second);

        {
            std::lock_guard<std::mutex> ids(m_ids_mutex);
            m_ids.erase(txid);
        }
        m_relay_quorum.forget(txid);   // its record goes with it
        m_pool.erase(it);
    }

    /// Put `e` in the pool (caller holds m_mutex; its txid is not in the
    /// pool): the time index, the spent-output index, then the feerate index
    /// (priced) or the unpriced set; the id set and the quorum's pooled mark.
    MempoolEntry& insert_locked(MempoolEntry&& e, time_t now) {
        const uint256 txid = e.txid;
        auto& stored = (m_pool[txid] = std::move(e));
        m_time_index.emplace(stored.time_added, txid);
        m_total_bytes += stored.byte_size;
        // Track spent outputs for conflict detection
        for (const auto& vin : stored.tx.vin)
            m_spent_outputs.emplace(std::make_pair(vin.prevout.hash, vin.prevout.index), txid);
        if (stored.fee_known)
            index_locked(txid, stored);
        else
            mark_unpriced_locked(txid, stored, now);
        {
            std::lock_guard<std::mutex> ids(m_ids_mutex);
            m_ids.insert(txid);
        }
        m_relay_quorum.set_pooled(txid, true);
        return stored;
    }

    /// Keep `txid` in the refusal cache (any lock or none held but
    /// m_ids_mutex): the oldest goes past kMaxRefusedTxids.
    void refuse(const uint256& txid) {
        std::lock_guard<std::mutex> lock(m_ids_mutex);
        if (!m_refused.insert(txid).second)
            return;
        m_refused_order.push_back(txid);
        while (m_refused_order.size() > kMaxRefusedTxids) {
            m_refused.erase(m_refused_order.front());
            m_refused_order.pop_front();
        }
    }
    void clear_refused() {
        std::lock_guard<std::mutex> lock(m_ids_mutex);
        m_refused.clear();
        m_refused_order.clear();
    }

    /// Index a priced entry under its current feerate, replacing any node it
    /// already has: at most one node per entry.
    void index_locked(const uint256& txid, MempoolEntry& e) {
        unindex_locked(txid, e);
        if (!e.fee_known)
            return;
        e.index_key = e.feerate();
        m_feerate_index.emplace(e.index_key, txid);
        e.indexed = true;
    }

    /// Erase the entry's index node, if it has one, by the key it went in
    /// under.
    void unindex_locked(const uint256& txid, MempoolEntry& e) {
        if (!e.indexed)
            return;
        auto fr_range = m_feerate_index.equal_range(e.index_key);
        for (auto fi = fr_range.first; fi != fr_range.second; ++fi) {
            if (fi->second == txid) {
                m_feerate_index.erase(fi);
                break;
            }
        }
        e.indexed = false;
    }

    time_t now_locked() const { return m_clock ? m_clock() : std::time(nullptr); }

    void mark_unpriced_locked(const uint256& txid, MempoolEntry& e, time_t t) {
        if (e.unpriced_since != 0)
            return;
        e.unpriced_since = t > 0 ? t : 1;
        m_unpriced.emplace(e.unpriced_since, txid);
    }
    void unmark_unpriced_locked(const uint256& txid, MempoolEntry& e) {
        if (e.unpriced_since == 0)
            return;
        m_unpriced.erase({e.unpriced_since, txid});
        e.unpriced_since = 0;
    }

    /// The in-pool descendants of `txid` (which need not be pooled itself),
    /// through m_spent_outputs, which holds every spender of every outpoint.
    void collect_descendants_locked(const uint256& txid, std::set<uint256>& out) const {
        std::vector<uint256> stack{txid};
        while (!stack.empty()) {
            const uint256 h = stack.back();
            stack.pop_back();
            for (auto so = m_spent_outputs.lower_bound(
                     std::make_pair(std::make_pair(h, uint32_t{0}), uint256()));
                 so != m_spent_outputs.end() && so->first.first == h; ++so) {
                if (m_pool.count(so->second) && out.insert(so->second).second)
                    stack.push_back(so->second);
            }
        }
    }
    /// Remove `roots` and their in-pool descendants; the count removed.
    size_t remove_with_descendants_locked(const std::set<uint256>& roots) {
        std::set<uint256> gone;
        for (const auto& r : roots) {
            if (m_pool.count(r))
                gone.insert(r);
            collect_descendants_locked(r, gone);
        }
        for (const auto& h : gone)
            remove_tx_locked(h);
        return gone.size();
    }
    /// Remove the unpriced entry `key` names, with its descendants; the key
    /// leaves the set even if the pool no longer holds it.
    size_t remove_unpriced_locked(std::pair<time_t, uint256> key) {
        const size_t n = remove_with_descendants_locked({key.second});
        m_unpriced.erase(key);
        return n;
    }
    size_t expire_unpriced_locked(time_t now) {
        size_t n = 0;
        while (!m_unpriced.empty() && m_unpriced.begin()->first + kUnpricedExpirySecs <= now) {
            n += remove_unpriced_locked(*m_unpriced.begin());
            m_unpriced_expired.fetch_add(1, std::memory_order_relaxed);
        }
        if (n > 0)
            LOG_DEBUG_COIND << "[EMB-BCH] Mempool: " << n << " tx(s) dropped with expired unpriced entries";
        return n;
    }
    size_t evict_random_unpriced_locked() {
        if (m_unpriced.empty())
            return 0;
        const size_t size = m_unpriced.size();
        const size_t k = m_unpriced_pick ? m_unpriced_pick(size)
                                         : std::uniform_int_distribution<size_t>(0, size - 1)(m_rng);
        auto it = m_unpriced.begin();
        std::advance(it, std::min(k, size - 1));
        m_unpriced_evicted.fetch_add(1, std::memory_order_relaxed);
        return remove_unpriced_locked(*it);
    }
    /// One eviction for the size cap: the oldest unpriced entry first; once
    /// none is left, the priced entry with the lowest feerate (the last node
    /// of the index). Each goes with its in-pool descendants.
    size_t evict_for_room_locked() {
        if (!m_unpriced.empty()) {
            m_unpriced_evicted.fetch_add(1, std::memory_order_relaxed);
            return remove_unpriced_locked(*m_unpriced.begin());
        }
        if (!m_feerate_index.empty())
            return remove_with_descendants_locked({std::prev(m_feerate_index.end())->second});
        // Not reached: every entry is priced (indexed) or unpriced (in the set).
        evict_one_locked(m_time_index.begin()->second);
        return 1;
    }
    /// The bounds after an add: past kMaxUnpricedTxs a random unpriced entry
    /// goes; past the size cap, evict_for_room_locked evicts. The count
    /// removed.
    size_t trim_locked() {
        size_t n = 0;
        while (m_unpriced.size() > kMaxUnpricedTxs)
            n += evict_random_unpriced_locked();
        while (m_total_bytes > m_max_bytes && !m_time_index.empty())
            n += evict_for_room_locked();
        return n;
    }

    void evict_one_locked(const uint256& txid) {
        remove_tx_locked(txid);
    }

    // ─── State ───────────────────────────────────────────────────────────

    mutable std::mutex m_mutex;

    std::map<uint256, MempoolEntry>  m_pool;        // txid → entry
    std::multimap<time_t, uint256>   m_time_index;  // arrival time → txid (FIFO)

    /// Feerate index: feerate (sat/byte, descending) → txid.
    /// Only contains entries with fee_known=true.
    /// Used by get_sorted_txs_with_fees() for optimal block template building.
    std::multimap<double, uint256, std::greater<double>> m_feerate_index;

    /// Conflict detection: (prev_txid, prev_n) → spending mempool txid.
    /// Mirrors Bitcoin Cash Node's mapNextTx for O(1) double-spend detection.
    // Every pooled spender of each outpoint (the pool may hold two spenders of
    // one outpoint), keyed by (outpoint, spender txid): a removal erases its
    // own record in O(log n), and the spenders of an outpoint, or of every
    // output of a txid, are one ordered range.
    std::set<std::pair<std::pair<uint256, uint32_t>, uint256>> m_spent_outputs;

    size_t m_total_bytes{0};    // sum of byte_size across all entries
    // The unpriced entries, (unpriced since, txid), oldest first.
    std::set<std::pair<time_t, uint256>> m_unpriced;
    std::function<time_t()>       m_clock;
    std::function<size_t(size_t)> m_unpriced_pick;
    std::mt19937_64               m_rng{std::random_device{}()};
    std::atomic<uint64_t> m_unpriced_expired{0};
    std::atomic<uint64_t> m_unpriced_evicted{0};
    size_t m_max_bytes;
    time_t m_expiry_sec;
    core::coin::ChainLimits m_limits;   // MoneyRange + maturity constants
    uint32_t m_tip_height{0};           // current chain tip (for maturity checks)
    std::atomic<core::coin::UTXOViewCache*> m_utxo{nullptr};  // for template-time input validation

    // Relay quorum (enable_relay_quorum) and refusal cache (add_relayed_tx).
    // m_ids mirrors m_pool's keys under its own short lock, read on the coin
    // peer pool's io thread (tx_wanted, note_relay). Lock order: m_mutex,
    // then m_ids_mutex; the quorum has its own lock.
    core::coin::TxAnnounceQuorum  m_relay_quorum;
    std::atomic<bool>             m_relay_quorum_on{false};
    mutable std::atomic<uint64_t> m_relay_ineligible_skipped{0};
    mutable std::mutex            m_ids_mutex;
    std::set<uint256>             m_ids;
    std::set<uint256>             m_refused;
    std::deque<uint256>           m_refused_order;   // oldest first
};

} // namespace coin
} // namespace bch