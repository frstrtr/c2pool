// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// LTC Mempool — Phase 2 + UTXO fee computation
///
/// In-memory transaction pool receiving transactions from P2P peers.
/// When a UTXOViewCache is available, computes per-transaction fees
/// (sum_inputs - sum_outputs) and maintains a feerate-sorted index
/// for optimal block template building.
///
/// Thread-safe via internal mutex.

#include "block.hpp"
#include "transaction.hpp"
#include "sigops.hpp"
#include "check_transaction.hpp"

#include <core/uint256.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/tx_announce_quorum.hpp>
#include <core/coin/tx_finality.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <vector>
#include <ctime>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace btc {
namespace coin {

// ─── MempoolEntry ────────────────────────────────────────────────────────────

/// Core policy/policy.h DEFAULT_BYTES_PER_SIGOP: a tx's size for the package
/// limits and its feerate is GetVirtualTransactionSize(weight, sigop cost,
/// 20) = ceil(max(weight, sigop cost x 20) / 4).
inline constexpr int64_t kBytesPerSigop = 20;

struct MempoolEntry {
    MutableTransaction tx;
    uint256  txid;
    uint256  wtxid;             // the stored copy's (relay eligibility is keyed on it)
    uint32_t base_size{0};      // legacy serialized bytes (no witness)
    uint32_t witness_size{0};   // extra bytes for witness data
    uint32_t weight{0};         // base_size*4 + witness_size  (BIP 141)
    uint64_t fee{0};            // satoshi (computed from UTXO when available)
    bool     fee_known{false};  // true when fee was computed from UTXO lookups
    time_t   time_added{0};
    // Its sigop cost (Core GetTransactionSigOpCost); sigops_known false: a
    // prevout resolved in neither the pool nor the UTXO view, so this is its
    // legacy cost only, a lower bound (Mempool::price_sigops_locked).
    int64_t  sigop_cost{0};
    bool     sigops_known{false};
    // Its in-pool package, itself included (Core CTxMemPoolEntry): the
    // ancestors and descendants in the pool, counted and in sigop-adjusted
    // vbytes. Kept exact on every add, removal and re-pricing. Admission
    // judges the limits from its own walks; these are read by the tests
    // (replace-by-fee will read them for Core's eviction count, rule 5).
    uint32_t ancestor_count{1};
    uint64_t ancestor_vsize{0};
    uint32_t descendant_count{1};
    uint64_t descendant_vsize{0};

    /// Core's sigop-adjusted virtual size (CTxMemPoolEntry::GetTxSize): what
    /// the package limits count and the selection's feerate divides by. The
    /// block's budget stays its weight.
    uint32_t vsize() const {
        const int64_t adjusted = std::max<int64_t>(weight, sigop_cost * kBytesPerSigop);
        return static_cast<uint32_t>((adjusted + 3) / 4);
    }

    double feerate() const {
        const uint32_t v = vsize();
        return (fee_known && v > 0) ? static_cast<double>(fee) / v : 0.0;
    }
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

/// Bitcoin Core policy/policy.h: a mempool tx's in-pool package limits, the tx
/// itself included (DEFAULT_ANCESTOR_LIMIT, DEFAULT_ANCESTOR_SIZE_LIMIT_KVB,
/// DEFAULT_DESCENDANT_LIMIT, DEFAULT_DESCENDANT_SIZE_LIMIT_KVB); sizes in
/// vbytes (ceil(weight / 4)). They also bound the template selection's
/// fixed-point passes (get_sorted_txs_with_fees) by the chain depth.
inline constexpr uint32_t kMaxAncestorCount   = 25;
inline constexpr uint64_t kMaxAncestorVsize   = 101'000;
inline constexpr uint32_t kMaxDescendantCount = 25;
inline constexpr uint64_t kMaxDescendantVsize = 101'000;
/// Core's CPFP carve-out (policy.h EXTRA_DESCENDANT_TX_SIZE_LIMIT): a tx of at
/// most this many vbytes with exactly one in-pool ancestor may take that
/// ancestor one descendant (and this many vbytes) past the limits.
inline constexpr uint64_t kExtraDescendantTxVsize = 10'000;

/// The wtxid of a copy: SHA256d of its serialization with witness (BIP 141).
inline uint256 relay_wtxid_of(const MutableTransaction& tx) {
    auto packed = pack(TX_WITH_WITNESS(tx));
    return Hash(packed.get_span());
}

/// Compute txid = SHA256d of legacy (non-witness) serialization.
inline uint256 compute_txid(const MutableTransaction& tx) {
    auto packed = pack(TX_NO_WITNESS(tx));
    return Hash(packed.get_span());
}

/// Compute BIP 141 weight: base_size*4 + witness_size.
/// base_size = legacy serialized bytes; full_size = with-witness bytes.
inline void compute_tx_weight(const MutableTransaction& tx,
                               uint32_t& base_size,
                               uint32_t& witness_size,
                               uint32_t& weight)
{
    auto legacy = pack(TX_NO_WITNESS(tx));
    auto full   = pack(TX_WITH_WITNESS(tx));
    base_size    = static_cast<uint32_t>(legacy.size());
    uint32_t full_sz = static_cast<uint32_t>(full.size());
    witness_size = full_sz > base_size ? full_sz - base_size : 0;
    weight = base_size * 4 + witness_size;
}

// ─── Mempool ─────────────────────────────────────────────────────────────────

struct MempoolTestAccess;   // tests: state admission never produces

class Mempool {
    friend struct MempoolTestAccess;

public:
    /// Maximum total bytes (legacy serialized) in the pool.
    static constexpr size_t DEFAULT_MAX_BYTES = 300ULL * 1024 * 1024;  // 300 MB

    /// Transaction expiry window.
    static constexpr time_t DEFAULT_EXPIRY_SECS = 14 * 24 * 3600;  // 14 days

    explicit Mempool(core::coin::ChainLimits limits = BTC_LIMITS,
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
    /// The node sets a UTXO view (main_btc, before the work source is built)
    /// and requires it: a selection that finds none serves a coinbase-only
    /// template (logged once) rather than txs whose inputs and P2SH / witness
    /// sigops it cannot check. Not required (tests): no view selects as the
    /// legacy path does.
    void set_require_utxo(bool r) { m_require_utxo.store(r); }
    /// Selections refused for want of a required UTXO view.
    uint64_t selections_without_view() const { return m_selections_without_view.load(); }

    /// Monotonic mutation counter, bumped on every add/remove/clear that
    /// could change the selected tx set. Readers (e.g. the stratum work
    /// template cache) compare it across calls to skip rebuilding when the
    /// mempool is unchanged. Value-invariant: changes IFF the tx set could.
    uint64_t epoch() const { return m_epoch.load(std::memory_order_relaxed); }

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

        // Structural validity first (Core CheckTransaction + the mempool
        // coinbase rejection; check_transaction.hpp): reads only the tx, so it
        // runs before the mutex. A tx that fails is never priced or stored.
        // It stays ahead of every other admission rule (a conflict or package
        // check reads only structurally valid txs).
        {
            std::string reason;
            if (!check_transaction(tx, m_limits, reason)) {
                // Counted; logged at debug (peers relay such txs).
                m_refused_structural.fetch_add(1, std::memory_order_relaxed);
                LOG_DEBUG_OTHER << "[EMB-BTC] Mempool REJECT structural " << reason
                                << " txid=" << txid.GetHex().substr(0, 16);
                return false;
            }
        }

        std::lock_guard<std::mutex> lock(m_mutex);

        // Reject duplicates
        if (m_pool.count(txid))
            return false;

        // First seen wins: a tx spending an outpoint a pool tx already claims
        // is refused, before anything else is judged. Each claimed outpoint
        // keeps one spender in m_spent_outputs, which every descendant walk
        // reads (the package limits, the counters, the removals). Full
        // replace-by-fee replaces this rule later.
        for (const auto& vin : tx.vin) {
            auto so = m_spent_outputs.find(std::make_pair(vin.prevout.hash, vin.prevout.index));
            if (so != m_spent_outputs.end() && m_pool.count(so->second)) {
                m_refused_conflict.fetch_add(1, std::memory_order_relaxed);
                LOG_DEBUG_OTHER << "[EMB-BTC] Mempool REJECT txn-mempool-conflict txid="
                                << txid.GetHex().substr(0, 16) << " spends "
                                << vin.prevout.hash.GetHex().substr(0, 16) << ":" << vin.prevout.index
                                << " claimed by " << so->second.GetHex().substr(0, 16);
                return false;
            }
        }

        MempoolEntry entry;
        entry.tx    = tx;
        entry.txid  = txid;
        entry.wtxid = relay_wtxid_of(tx);
        compute_tx_weight(tx, entry.base_size, entry.witness_size, entry.weight);
        entry.time_added  = std::time(nullptr);
        price_sigops_locked(entry, utxo ? utxo : m_utxo.load());

        // Core's package limits (policy.h), exact in any arrival order: X's own
        // ancestry and descendants (itself included) within kMaxAncestorCount /
        // kMaxAncestorVsize and kMaxDescendantCount / kMaxDescendantVsize; every
        // ancestor's descendants with X and X's descendants within the
        // descendant limits; and every in-pool descendant's ancestry with X and
        // X's ancestors within the ancestor limits (a tx can arrive after its
        // children, whose parents were missing then).
        std::set<uint256> ancestors, descendants;
        auto vsize_of = [&](const std::set<uint256>& set) {
            uint64_t v = 0;
            for (const auto& h : set)
                v += m_pool.at(h).vsize();
            return v;
        };
        auto refuse = [&](bool chain, const uint256& at, size_t count, uint64_t vsize) {
            (chain ? m_refused_too_long_chain : m_refused_too_long_descendants)
                .fetch_add(1, std::memory_order_relaxed);
            // Counted; logged at debug (a relayed chain past the limits
            // refuses many links, and a walk stopped past the count has no
            // vsize: logged as 0).
            LOG_DEBUG_OTHER << "[EMB-BTC] Mempool REJECT "
                            << (chain ? "too-long-mempool-chain" : "too-long-mempool-descendants")
                            << " txid=" << txid.GetHex().substr(0, 16) << " at=" << at.GetHex().substr(0, 16)
                            << " count=" << count << " vsize=" << vsize;
            return false;
        };
        const uint64_t vx = entry.vsize();
        if (!collect_ancestors_locked(tx, ancestors, kMaxAncestorCount - 1))
            return refuse(true, txid, ancestors.size() + 1, 0);
        const uint64_t ancestors_vsize = vsize_of(ancestors);
        if (ancestors.size() + 1 > kMaxAncestorCount || ancestors_vsize + vx > kMaxAncestorVsize)
            return refuse(true, txid, ancestors.size() + 1, ancestors_vsize + vx);
        collect_descendants_locked(txid, descendants, kMaxDescendantCount);
        const uint64_t descendants_vsize = vsize_of(descendants);
        if (descendants.size() + 1 > kMaxDescendantCount || descendants_vsize + vx > kMaxDescendantVsize)
            return refuse(false, txid, descendants.size() + 1, descendants_vsize + vx);
        // The CPFP carve-out: one in-pool ancestor, no in-pool descendants and
        // a small tx may take that ancestor one descendant past the limits.
        const bool carve_out = ancestors.size() == 1 && descendants.empty() && vx <= kExtraDescendantTxVsize;
        const size_t desc_limit = kMaxDescendantCount + (carve_out ? 1 : 0);
        const uint64_t desc_vsize_limit = kMaxDescendantVsize + (carve_out ? kExtraDescendantTxVsize : 0);
        for (const auto& a : ancestors) {
            std::set<uint256> after;
            collect_descendants_locked(a, after, desc_limit);
            after.insert(descendants.begin(), descendants.end());
            const uint64_t v = vsize_of(after) + vx + m_pool.at(a).vsize();
            if (after.size() + 2 > desc_limit || v > desc_vsize_limit)   // + X + a itself
                return refuse(false, a, after.size() + 2, v);
        }
        for (const auto& d : descendants) {
            std::set<uint256> after;
            collect_ancestors_locked(m_pool.at(d).tx, after, kMaxAncestorCount);
            after.insert(ancestors.begin(), ancestors.end());
            const uint64_t v = vsize_of(after) + vx + m_pool.at(d).vsize();
            if (after.size() + 2 > kMaxAncestorCount || v > kMaxAncestorVsize)   // + X + d itself
                return refuse(true, d, after.size() + 2, v);
        }

        // Compute fee from UTXO + mempool parent lookups
        compute_fee_locked(entry, utxo);

        // Enforce size cap: evict oldest entries until we have room
        int evicted = 0;
        while (m_total_bytes + entry.base_size > m_max_bytes && !m_time_index.empty()) {
            auto oldest = m_time_index.begin();
            evict_one_locked(oldest->second);
            ++evicted;
        }
        // And the tx-count cap (set_max_txs).
        while (m_pool.size() >= m_max_txs && !m_time_index.empty()) {
            auto oldest = m_time_index.begin();
            evict_one_locked(oldest->second);
            ++evicted;
        }

        m_pool[txid] = std::move(entry);
        auto& stored = m_pool[txid];
        m_time_index.emplace(stored.time_added, txid);
        m_total_bytes += stored.base_size;

        // Track spent outputs for conflict detection
        for (const auto& vin : stored.tx.vin) {
            m_spent_outputs[std::make_pair(vin.prevout.hash, vin.prevout.index)] = txid;
        }

        // Its package and every package it joins (after its inputs are in
        // the spent-output index, through which its ancestors find it).
        recompute_package_locked(txid);
        for (const auto& a : ancestors)
            recompute_package_locked(a);
        for (const auto& d : descendants)
            recompute_package_locked(d);

        // Add to feerate index if fee is known
        if (stored.fee_known) {
            m_feerate_index.emplace(stored.feerate(), txid);
        }
        m_pool_wtxids.insert(stored.wtxid);
        m_relay_quorum.set_pooled(stored.wtxid, true);

        // Periodic mempool stats (every 100 txs)
        if (m_pool.size() % 100 == 0 || m_pool.size() <= 5) {
            LOG_INFO << "[EMB] Mempool: size=" << m_pool.size()
                     << " bytes=" << m_total_bytes << "/" << m_max_bytes
                     << " txid=" << txid.GetHex().substr(0, 16)
                     << " w=" << stored.weight
                     << " fee=" << (stored.fee_known ? std::to_string(stored.fee) : "?")
                     << (evicted > 0 ? " evict=" + std::to_string(evicted) : "");
        }
        m_epoch.fetch_add(1, std::memory_order_relaxed);
        return true;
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
        it->second.fee = fee;
        it->second.fee_known = true;
        m_feerate_index.emplace(it->second.feerate(), txid);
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

        // Phase 1: remove confirmed txs by txid
        for (const auto& mtx : block.m_txs) {
            uint256 txid = compute_txid(mtx);
            if (m_pool.count(txid)) ++removed;
            remove_tx_locked(txid);
        }

        // Phase 2: remove mempool txs that conflict with block txs
        // (spend the same input as a confirmed tx)
        for (const auto& mtx : block.m_txs) {
            for (const auto& vin : mtx.vin) {
                auto key = std::make_pair(vin.prevout.hash, vin.prevout.index);
                auto it = m_spent_outputs.find(key);
                if (it != m_spent_outputs.end()) {
                    // A mempool tx spends the same output — it's now invalid
                    auto conflict_txid = it->second;
                    if (m_pool.count(conflict_txid)) {
                        LOG_INFO << "[EMB-BTC] Mempool: removing conflict tx "
                                 << conflict_txid.GetHex().substr(0, 16)
                                 << " (spends same input as confirmed tx)";
                        ++conflicts;
                    }
                    remove_tx_locked(conflict_txid);
                }
            }
        }

        // Phase 3: remove orphaned children of conflict-removed txs.
        // When a mempool tx is removed due to double-spend conflict (Phase 2),
        // any child mempool tx that spends its outputs becomes orphaned.
        // Reference: LTC txmempool.cpp removeRecursive()
        int orphans = 0;
        if (conflicts > 0) {
            // Collect orphaned children: mempool txs whose inputs reference
            // a txid that was just removed (no longer in m_pool).
            std::vector<uint256> orphan_txids;
            for (auto& [txid, entry] : m_pool) {
                for (const auto& vin : entry.tx.vin) {
                    // If input references a tx NOT in UTXO and NOT in mempool,
                    // then this tx is orphaned (parent was conflict-removed).
                    // Quick check: if prevout.hash was a conflict victim.
                    if (!m_pool.count(vin.prevout.hash)) {
                        // Parent not in mempool — check if it was a removed conflict
                        // by testing if this output is in m_spent_outputs
                        // (it won't be, since the parent was erased from m_spent_outputs
                        // during Phase 2). So just check: is the parent hash absent?
                        // This is conservative — could false-positive for confirmed txs,
                        // but those are fine (child remains valid, input is in UTXO).
                        // We only mark as orphan if fee computation would fail.
                        if (entry.fee_known) {
                            // Fee was known → inputs were valid before this block.
                            // Re-check by attempting fee recompute next cycle.
                            entry.fee_known = false;
                        }
                    }
                }
            }
        }

        if (removed > 0 || conflicts > 0) {
            LOG_INFO << "[EMB] Mempool: block cleanup removed=" << removed
                     << " conflicts=" << conflicts
                     << " remaining=" << m_pool.size();
        }
    }

    /// Evict entries older than expiry_sec.
    void evict_expired() {
        time_t cutoff = std::time(nullptr) - m_expiry_sec;
        std::lock_guard<std::mutex> lock(m_mutex);
        while (!m_time_index.empty() && m_time_index.begin()->first < cutoff) {
            evict_one_locked(m_time_index.begin()->second);
        }
    }

    /// Clear the entire mempool.
    void clear() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_pool.clear();
        m_time_index.clear();
        m_feerate_index.clear();
        m_spent_outputs.clear();
        m_total_bytes = 0;
        m_pool_wtxids.clear();
        m_relay_quorum.clear();
        m_epoch.fetch_add(1, std::memory_order_relaxed);
    }

    // ─── Relay eligibility ───────────────────────────────────────────────
    //
    // With the quorum on, a relayed tx joins a template only once its stored
    // copy's wtxid is eligible (core::coin::TxAnnounceQuorum): the protected
    // peer (the configured local daemon) sent it, or peers in at least 2
    // distinct network groups announced it by wtxid or delivered that copy. A tx not eligible
    // stays in the pool and out of every template (and its children with it:
    // a child is selected only after its parents). Off by default.

    void enable_relay_quorum(bool on) { m_relay_quorum_on.store(on, std::memory_order_relaxed); }
    bool relay_quorum_enabled() const { return m_relay_quorum_on.load(std::memory_order_relaxed); }
    /// A peer announced the tx `id` by wtxid (BIP 339), or delivered the copy
    /// whose wtxid it is, on the connection it was asked of. A txid (MSG_TX)
    /// announcement is never noted. The record is marked pooled when the
    /// pool holds that copy, and a pooled copy that turns eligible bumps the
    /// epoch (a cached template is built again).
    void note_relay(const uint256& id, const std::string& peer_key) {
        const bool was_eligible = m_relay_quorum.eligible(id);
        m_relay_quorum.note(id, peer_key);
        bool pooled = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            pooled = m_pool_wtxids.count(id) > 0;
        }
        if (pooled) {
            m_relay_quorum.set_pooled(id, true);
            if (!was_eligible && m_relay_quorum.eligible(id))
                m_epoch.fetch_add(1, std::memory_order_relaxed);
        }
    }
    /// At most this many txs in the pool (the oldest go first): no more than
    /// the relay quorum keeps records, so every pooled tx can keep its own.
    void set_max_txs(size_t n) { m_max_txs = n; }
    size_t max_txs() const { return m_max_txs; }
    /// The protected peer's key (the configured local daemon), or nullopt.
    void set_relay_protected(std::optional<std::string> peer_key) { m_relay_quorum.set_protected(std::move(peer_key)); }
    /// Whether a pooled tx's copy (its wtxid) may join a template.
    bool relay_eligible(const uint256& wtxid) const
    {
        return !relay_quorum_enabled() || m_relay_quorum.eligible(wtxid);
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

    /// Transactions refused by check_transaction (structurally invalid).
    uint64_t refused_structural() const { return m_refused_structural.load(std::memory_order_relaxed); }
    /// Transactions refused because they spend an outpoint a pool tx claims.
    uint64_t refused_conflict() const { return m_refused_conflict.load(std::memory_order_relaxed); }
    /// Transactions refused for Core's package limits (too-long-mempool-chain:
    /// their ancestry; too-long-mempool-descendants: an ancestor's descendants).
    uint64_t refused_too_long_chain() const { return m_refused_too_long_chain.load(std::memory_order_relaxed); }
    uint64_t refused_too_long_descendants() const {
        return m_refused_too_long_descendants.load(std::memory_order_relaxed);
    }
    /// The fixed-point passes the last get_sorted_txs_with_fees made (tests).
    size_t last_selection_passes() const { return m_last_selection_passes.load(std::memory_order_relaxed); }
    /// An entry's package counters (tests); nullopt when not in the pool.
    std::optional<std::array<uint64_t, 4>> package_of(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pool.find(txid);
        if (it == m_pool.end())
            return std::nullopt;
        const auto& e = it->second;
        return std::array<uint64_t, 4>{e.ancestor_count, e.ancestor_vsize, e.descendant_count, e.descendant_vsize};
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

    std::optional<MempoolEntry> get_entry(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pool.find(txid);
        if (it == m_pool.end()) return std::nullopt;
        return it->second;
    }

    /// Result struct for fee-aware transaction selection.
    struct SelectedTx {
        MutableTransaction tx;
        uint64_t fee{0};
        bool     fee_known{false};
        uint32_t weight{0};       // BIP141 weight
        int64_t  sigop_cost{0};   // GetTransactionSigOpCost
    };

    /// Return transactions sorted by feerate (highest first), up to max_weight.
    /// Transactions with known fees are prioritized; unknown-fee txs fill remaining space.
    /// Returns total_fees across all selected transactions (known fees only).
    ///
    /// #1437 — template validity: the selected set MUST be a self-consistent
    /// block body or bitcoind rejects the whole template
    /// (bad-txns-inputs-missingorspent) and the found block is LOST. Two hazards
    /// the naive highest-feerate-first pass admits:
    ///   (a) child-without-parent — an input funded by another MEMPOOL tx (the
    ///       parent) selected AFTER the child, or not selected at all. A block
    ///       must place every parent before its children; a CPFP child normally
    ///       out-feerates its parent, so pure feerate order emits the child
    ///       first. Fix: a tx is admissible only once every one of its in-
    ///       mempool parents is already selected (parents-before-children), and
    ///       a fixed-point re-scan lets the high-feerate child still land in a
    ///       later pass — never dropped, never mis-ordered.
    ///   (b) intra-template double-spend — m_spent_outputs keeps only the LAST
    ///       writer per outpoint, so two mempool txs spending the same outpoint
    ///       both stay selectable. An outpoint may be spent by at most one tx in
    ///       a block. Fix: a per-template consumed-outpoint set refuses the
    ///       second spender (the lower-feerate one, visited later).
    /// Reward-neutral: total_fees sums only INCLUDED txs' known fees, so
    /// coinbasevalue tracks exactly the txs that ship — excluding an invalid tx
    /// correctly excludes its fee (an invalid tx could never have paid it).
    ///
    /// With `final_at` (the block being built: its height, its parent's median
    /// time past and mtp_at for the heights below) a tx not final in that block
    /// is left out (Core BlockAssembler::TestPackageTransactions: IsFinalTx at
    /// the height and the median time past, BIP113), and so is a tx whose BIP68
    /// relative lock-times that block does not satisfy (ConnectBlock
    /// SequenceLocks; CSV is active on every BTC network). A coin from the UTXO
    /// view counts at its height, a parent in this template at the template's
    /// height; a locking input whose height or time is unknown is not
    /// satisfied (core/coin/tx_finality.hpp). A child of a tx left out is left
    /// out with it (its parent is never selected).
    std::pair<std::vector<SelectedTx>, uint64_t>
    get_sorted_txs_with_fees(uint32_t max_weight,
                             int64_t max_sigop_cost = sigops::BTC_SIGOP_RULES.max_block_cost
                                                      - sigops::COINBASE_SIGOP_RESERVE,
                             std::optional<core::coin::LockTimeCutoff> final_at = std::nullopt) const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<SelectedTx> result;
        uint64_t total_fees = 0;
        uint32_t total_weight = 0;
        std::set<uint256> selected;
        // Per-template consumed outpoints — (a) prevents intra-template
        // double-spend (b). One entry per input of every already-selected tx.
        std::set<std::pair<uint256, uint32_t>> consumed;

        auto* utxo = m_utxo.load();
        if (!utxo && m_require_utxo.load()) {
            m_selections_without_view.fetch_add(1);
            if (!m_logged_no_view.exchange(true))
                LOG_ERROR << "[BTC-MEMPOOL] no UTXO view on a node that requires one: the block template "
                             "is coinbase-only until it is set";
            return {std::move(result), total_fees};
        }
        // One UTXO lookup per outpoint per selection: the coin, or nullopt
        // when it is not in the view (admissible, the sigop count and the
        // BIP68 coin heights share it).
        std::map<std::pair<uint256, uint32_t>, std::optional<core::coin::Coin>> utxo_coin_of;
        auto utxo_coin = [&](const uint256& hash, uint32_t index) -> const std::optional<core::coin::Coin>& {
            auto [it, inserted] = utxo_coin_of.try_emplace(std::make_pair(hash, index));
            if (inserted) {
                core::coin::Coin coin;
                if (utxo->get_coin(core::coin::Outpoint(hash, index), coin))
                    it->second = std::move(coin);
            }
            return it->second;
        };

        // The block being built, for IsFinalTx and BIP68: its median times
        // past looked up once per height in this selection.
        std::optional<core::coin::LockTimeCutoff> block;
        std::map<uint32_t, std::optional<int64_t>> mtp_memo;
        if (final_at && final_at->height != 0) {
            block = core::coin::LockTimeCutoff{final_at->height, final_at->mtp, {}};
            if (final_at->mtp_at)
                block->mtp_at = [&mtp_memo, f = final_at->mtp_at](uint32_t h) -> std::optional<int64_t> {
                    auto it = mtp_memo.find(h);
                    if (it == mtp_memo.end())
                        it = mtp_memo.emplace(h, f(h)).first;
                    return it->second;
                };
        }
        std::map<uint256, bool> final_of;
        auto final_here = [&](const MempoolEntry& entry) -> bool {
            if (!block)
                return true;
            auto it = final_of.find(entry.txid);
            if (it != final_of.end())
                return it->second;
            const bool ok = core::coin::final_in_block(entry.tx, [&](size_t i) -> std::optional<uint32_t> {
                const auto& prevout = entry.tx.vin[i].prevout;
                if (m_pool.count(prevout.hash))
                    return block->height;   // a parent in this template
                if (utxo)
                    if (const auto& coin = utxo_coin(prevout.hash, prevout.index))
                        return coin->height;
                return std::nullopt;
            }, *block);
            return final_of.emplace(entry.txid, ok).first->second;
        };

        // Sigop cost (Core GetTransactionSigOpCost): the selected txs' total
        // stays within `max_sigop_cost` (the block's MAX_BLOCK_SIGOPS_COST less
        // what the coinbase needs). A tx whose cost cannot be computed (a
        // prevout script neither a UTXO coin nor a mempool parent's output) is
        // left out.
        int64_t total_sigop_cost = 0;
        std::map<uint256, std::optional<int64_t>> sigop_cost_of;
        auto prevout_script = [&](const uint256& hash, uint32_t index)
            -> std::optional<std::vector<unsigned char>> {
            auto parent = m_pool.find(hash);
            if (parent != m_pool.end()) {
                if (index < parent->second.tx.vout.size())
                    return parent->second.tx.vout[index].scriptPubKey.m_data;
                return std::nullopt;
            }
            if (utxo) {
                if (const auto& coin = utxo_coin(hash, index))
                    return coin->scriptPubKey.m_data;
                return std::nullopt;
            }
            // No UTXO view (the node always sets one; this is the legacy
            // test path, as `admissible` below): a confirmed coin we cannot
            // see, its P2SH/witness sigops uncounted.
            return std::vector<unsigned char>{};
        };
        auto sigop_cost = [&](const MempoolEntry& entry) -> std::optional<int64_t> {
            auto it = sigop_cost_of.find(entry.txid);
            if (it == sigop_cost_of.end())
                it = sigop_cost_of.emplace(entry.txid, sigops::tx_sigop_cost(entry.tx, prevout_script)).first;
            return it->second;
        };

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
            // A tx spending one outpoint twice (Core bad-txns-inputs-duplicate,
            // refused at admission by check_transaction) never joins a
            // template, however it reached the pool.
            {
                std::set<std::pair<uint256, uint32_t>> own;
                for (const auto& vin : entry.tx.vin)
                    if (!own.emplace(vin.prevout.hash, vin.prevout.index).second)
                        return false;
            }
            if (!final_here(entry))
                return false;   // not final, or its relative lock-times unmet, in this block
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
                    if (!utxo_coin(vin.prevout.hash, vin.prevout.index))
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
        std::set<uint256> ineligible;   // counted once per selection
        bool progress = true;
        size_t passes = 0;
        while (progress) {
            progress = false;
            ++passes;
            for (auto it = m_feerate_index.begin(); it != m_feerate_index.end(); ++it) {
                if (selected.count(it->second)) continue;  // already in template
                auto pit = m_pool.find(it->second);
                if (pit == m_pool.end()) continue;
                const auto& entry = pit->second;
                if (!entry.fee_known) continue;
                if (!relay_eligible(entry.wtxid)) {   // not eligible (relay_eligible)
                    if (ineligible.insert(entry.txid).second)
                        m_relay_ineligible_skipped.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                if (total_weight + entry.weight > max_weight) continue;
                if (!admissible(entry)) continue;
                const auto cost = sigop_cost(entry);
                if (!cost || total_sigop_cost + *cost > max_sigop_cost) continue;

                total_sigop_cost += *cost;
                total_weight += entry.weight;
                total_fees += entry.fee;
                result.push_back({entry.tx, entry.fee, true, entry.weight, *cost});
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

        m_last_selection_passes.store(passes, std::memory_order_relaxed);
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
        std::vector<uint256> resized;   // its sigop cost resolved with its fee
        for (auto& [txid, entry] : m_pool) {
            if (entry.fee_known) continue;
            if (compute_fee_locked(entry, utxo)) {
                if (!entry.sigops_known) {
                    price_sigops_locked(entry, utxo);
                    resized.push_back(txid);
                }
                m_feerate_index.emplace(entry.feerate(), txid);
                resolved_total_fee += entry.fee;
                ++resolved;
            } else {
                ++still_unknown;
            }
        }
        // Their sizes changed: so did their packages' and every package
        // they are in.
        if (!resized.empty()) {
            // Each one walked on its own (a walk does not expand an entry a
            // shared set already holds), then merged.
            std::set<uint256> affected(resized.begin(), resized.end());
            for (const auto& h : resized) {
                std::set<uint256> mine;
                collect_ancestors_locked(m_pool.at(h).tx, mine, SIZE_MAX);
                collect_descendants_locked(h, mine);
                affected.insert(mine.begin(), mine.end());
            }
            for (const auto& h : affected)
                recompute_package_locked(h);
        }
        if (resolved > 0 || still_unknown > 0) {
            LOG_INFO << "[EMB] Mempool fee revalidation: resolved=" << resolved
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
            LOG_INFO << "[EMB] Mempool revalidate: evicted " << to_remove.size()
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

    /// Return all transactions keyed by wtxid (BIP 152 v2 compact block reconstruction).
    std::map<uint256, MutableTransaction> all_txs_map_wtxid() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::map<uint256, MutableTransaction> out;
        for (const auto& [txid, entry] : m_pool) {
            auto packed = pack(TX_WITH_WITNESS(entry.tx));
            uint256 wtxid = Hash(packed.get_span());
            out[wtxid] = entry.tx;
        }
        return out;
    }

    // ─── Lightweight snapshot for explorer API ───────────────────────────

    /// Lightweight entry metadata (no MutableTransaction copy).
    struct MempoolEntrySummary {
        uint256  txid;
        uint32_t base_size{0};
        uint32_t weight{0};
        uint64_t fee{0};
        bool     fee_known{false};
        time_t   time_added{0};
        uint32_t n_vin{0};
        uint32_t n_vout{0};
        double feerate() const {
            uint32_t vsize = (weight + 3) / 4;
            return (fee_known && vsize > 0) ? static_cast<double>(fee) / vsize : 0.0;
        }
    };

    /// Aggregate mempool statistics + sorted entry list.
    struct MempoolSummary {
        size_t   tx_count{0};
        size_t   total_bytes{0};
        uint64_t total_fees{0};
        uint32_t total_weight{0};
        size_t   fee_known_count{0};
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
        s.entries.reserve(m_pool.size());

        std::vector<double> feerates;  // for median computation
        double feerate_sum = 0;
        s.oldest_time = std::numeric_limits<time_t>::max();

        for (const auto& [id, e] : m_pool) {
            MempoolEntrySummary es;
            es.txid       = e.txid;
            es.base_size  = e.base_size;
            es.weight     = e.weight;
            es.fee        = e.fee;
            es.fee_known  = e.fee_known;
            es.time_added = e.time_added;
            es.n_vin      = static_cast<uint32_t>(e.tx.vin.size());
            es.n_vout     = static_cast<uint32_t>(e.tx.vout.size());
            s.total_weight += e.weight;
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
    /// Includes MoneyRange overflow checks and coinbase/pegout maturity.
    /// Reference: LTC consensus/tx_verify.cpp CheckTxInputs()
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
                // Coinbase/pegout maturity check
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

        // Its in-pool ancestors and descendants: their package counters are
        // recomputed once it is gone (they no longer reach each other through
        // it).
        std::set<uint256> affected;
        collect_ancestors_locked(it->second.tx, affected, SIZE_MAX);
        collect_descendants_locked(txid, affected);
        affected.erase(txid);

        m_total_bytes -= it->second.base_size;

        // Clean up spent outputs index
        for (const auto& vin : it->second.tx.vin) {
            auto key = std::make_pair(vin.prevout.hash, vin.prevout.index);
            auto so = m_spent_outputs.find(key);
            if (so != m_spent_outputs.end() && so->second == txid)
                m_spent_outputs.erase(so);
        }

        // Remove from time index
        auto range = m_time_index.equal_range(it->second.time_added);
        for (auto ti = range.first; ti != range.second; ++ti) {
            if (ti->second == txid) {
                m_time_index.erase(ti);
                break;
            }
        }

        // Remove from feerate index
        if (it->second.fee_known) {
            auto fr_range = m_feerate_index.equal_range(it->second.feerate());
            for (auto fi = fr_range.first; fi != fr_range.second; ++fi) {
                if (fi->second == txid) {
                    m_feerate_index.erase(fi);
                    break;
                }
            }
        }

        m_pool_wtxids.erase(it->second.wtxid);
        m_relay_quorum.forget(it->second.wtxid);   // its record goes with it
        m_pool.erase(it);
        for (const auto& a : affected)
            recompute_package_locked(a);
        m_epoch.fetch_add(1, std::memory_order_relaxed);
    }

    /// The in-pool ancestors of `tx` (parents found in the pool, their parents,
    /// ...) into `out`; false as soon as more than `limit` are found.
    bool collect_ancestors_locked(const MutableTransaction& tx, std::set<uint256>& out, size_t limit) const {
        std::vector<uint256> stack;
        auto visit = [&](const MutableTransaction& t) {
            for (const auto& vin : t.vin)
                if (m_pool.count(vin.prevout.hash) && out.insert(vin.prevout.hash).second)
                    stack.push_back(vin.prevout.hash);
        };
        visit(tx);
        while (!stack.empty()) {
            if (out.size() > limit)
                return false;
            const uint256 h = stack.back();
            stack.pop_back();
            visit(m_pool.at(h).tx);
        }
        return out.size() <= limit;
    }

    /// The in-pool descendants of `txid` (the pool's spenders of its outputs,
    /// their spenders, ...) into `out`, stopping once more than `limit`.
    void collect_descendants_locked(const uint256& txid, std::set<uint256>& out,
                                    size_t limit = SIZE_MAX) const {
        std::vector<uint256> stack{txid};
        while (!stack.empty() && out.size() <= limit) {
            const uint256 h = stack.back();
            stack.pop_back();
            for (auto so = m_spent_outputs.lower_bound({h, 0}); so != m_spent_outputs.end() && so->first.first == h;
                 ++so)
                if (so->second != txid && m_pool.count(so->second) && out.insert(so->second).second)
                    stack.push_back(so->second);
        }
    }

    /// Its sigop cost (Core GetTransactionSigOpCost) for its sigop-adjusted
    /// size: each prevout script from a pool parent or the UTXO view. A tx
    /// with a prevout in neither is counted at its legacy cost, a lower bound
    /// (its P2SH and witness sigops need the prevout): such a tx has no fee
    /// either, so it never reaches a template, and when recompute_unknown_fees
    /// prices it its cost and its packages are counted again, exactly. The
    /// package limits were judged at its admission on that lower bound and
    /// are not judged again after the re-pricing; only the counters follow.
    void price_sigops_locked(MempoolEntry& e, core::coin::UTXOViewCache* view) const {
        auto prevout = [&](const uint256& hash, uint32_t index) -> std::optional<std::vector<unsigned char>> {
            auto parent = m_pool.find(hash);
            if (parent != m_pool.end()) {
                if (index < parent->second.tx.vout.size())
                    return parent->second.tx.vout[index].scriptPubKey.m_data;
                return std::nullopt;
            }
            core::coin::Coin coin;
            if (view && view->get_coin(core::coin::Outpoint(hash, index), coin))
                return coin.scriptPubKey.m_data;
            return std::nullopt;
        };
        if (const auto cost = sigops::tx_sigop_cost(e.tx, prevout)) {
            e.sigop_cost   = *cost;
            e.sigops_known = true;
            return;
        }
        auto legacy_only = [](const uint256&, uint32_t) -> std::optional<std::vector<unsigned char>> {
            return std::vector<unsigned char>{};
        };
        e.sigop_cost   = sigops::tx_sigop_cost(e.tx, legacy_only).value_or(0);
        e.sigops_known = false;
    }

    /// Recompute an entry's package counters from the pool as it is.
    void recompute_package_locked(const uint256& txid) {
        auto it = m_pool.find(txid);
        if (it == m_pool.end())
            return;
        auto& e = it->second;
        std::set<uint256> anc, desc;
        collect_ancestors_locked(e.tx, anc, SIZE_MAX);
        collect_descendants_locked(txid, desc);
        e.ancestor_count = static_cast<uint32_t>(anc.size() + 1);
        e.ancestor_vsize = e.vsize();
        for (const auto& a : anc)
            e.ancestor_vsize += m_pool.at(a).vsize();
        e.descendant_count = static_cast<uint32_t>(desc.size() + 1);
        e.descendant_vsize = e.vsize();
        for (const auto& d : desc)
            e.descendant_vsize += m_pool.at(d).vsize();
    }

    void evict_one_locked(const uint256& txid) {
        remove_tx_locked(txid);
    }

    // ─── State ───────────────────────────────────────────────────────────

    mutable std::mutex m_mutex;
    // Relay eligibility (thread-safe on its own).
    core::coin::TxAnnounceQuorum m_relay_quorum;
    std::set<uint256>            m_pool_wtxids;   // the stored copies' wtxids (under m_mutex)
    size_t m_max_txs{core::coin::TxAnnounceQuorum::Config{}.max_entries};   // set_max_txs
    std::atomic<bool>            m_relay_quorum_on{false};
    mutable std::atomic<uint64_t> m_relay_ineligible_skipped{0};
    // Monotonic tx-set mutation counter; see epoch().
    std::atomic<uint64_t> m_epoch{0};
    std::atomic<uint64_t> m_refused_structural{0};   // txs check_transaction refused

    std::map<uint256, MempoolEntry>  m_pool;        // txid → entry
    std::multimap<time_t, uint256>   m_time_index;  // arrival time → txid (FIFO)

    /// Feerate index: feerate (sat/vbyte, descending) → txid.
    /// Only contains entries with fee_known=true.
    /// Used by get_sorted_txs_with_fees() for optimal block template building.
    std::multimap<double, uint256, std::greater<double>> m_feerate_index;

    /// Conflict detection: (prev_txid, prev_n) → spending mempool txid.
    /// Mirrors Litecoin Core's mapNextTx for O(1) double-spend detection.
    std::map<std::pair<uint256, uint32_t>, uint256> m_spent_outputs;

    std::atomic<uint64_t> m_refused_conflict{0};              // a claimed outpoint spent again
    std::atomic<uint64_t> m_refused_too_long_chain{0};        // ancestors past Core's limits
    std::atomic<uint64_t> m_refused_too_long_descendants{0};  // an ancestor's descendants past them
    mutable std::atomic<size_t> m_last_selection_passes{0};   // get_sorted_txs_with_fees' passes

    size_t m_total_bytes{0};    // sum of base_size across all entries
    size_t m_max_bytes;
    time_t m_expiry_sec;
    core::coin::ChainLimits m_limits;   // MoneyRange + maturity constants
    uint32_t m_tip_height{0};           // current chain tip (for maturity checks)
    std::atomic<core::coin::UTXOViewCache*> m_utxo{nullptr};  // for template-time input validation
    std::atomic<bool>             m_require_utxo{false};
    mutable std::atomic<bool>     m_logged_no_view{false};
    mutable std::atomic<uint64_t> m_selections_without_view{0};
};

} // namespace coin
} // namespace btc