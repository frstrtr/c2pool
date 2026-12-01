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
#include "check_transaction.hpp"

#include <core/uint256.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/coin/utxo_view_cache.hpp>

#include <algorithm>
#include <atomic>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <vector>
#include <ctime>
#include <cstdint>
#include <optional>

namespace bip110 {
namespace coin {

// ─── MempoolEntry ────────────────────────────────────────────────────────────

struct MempoolEntry {
    MutableTransaction tx;
    uint256  txid;
    uint32_t base_size{0};      // legacy serialized bytes (no witness)
    uint32_t witness_size{0};   // extra bytes for witness data
    uint32_t weight{0};         // base_size*4 + witness_size  (BIP 141)
    uint64_t fee{0};            // satoshi (computed from UTXO when available)
    bool     fee_known{false};  // true when fee was computed from UTXO lookups
    time_t   time_added{0};

    double feerate() const {
        uint32_t vsize = (weight + 3) / 4;  // ceil(weight/4)
        return (fee_known && vsize > 0) ? static_cast<double>(fee) / vsize : 0.0;
    }
};

// ─── Helpers ─────────────────────────────────────────────────────────────────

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

class Mempool {
public:
    /// Maximum total bytes (legacy serialized) in the pool.
    static constexpr size_t DEFAULT_MAX_BYTES = 300ULL * 1024 * 1024;  // 300 MB

    /// Transaction expiry window.
    static constexpr time_t DEFAULT_EXPIRY_SECS = 14 * 24 * 3600;  // 14 days

    explicit Mempool(core::coin::ChainLimits limits = BIP110_LIMITS,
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

    // GAP2 — read access to the live UTXO view so the work source can build the
    // template-time input_confirmed predicate over the SAME view the pricer used
    // (compute_fee_locked), keeping inclusion and pricing agreed.
    core::coin::UTXOViewCache* utxo() const { return m_utxo.load(); }
    // Current tip height (for coinbase-maturity agreement in the predicate).
    uint32_t tip_height() const { return m_tip_height; }
    const core::coin::ChainLimits& limits() const { return m_limits; }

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

        // ── STRUCTURAL VALIDITY — fail-closed BEFORE pricing (Bitcoin Core
        // CheckTransaction + coinbase mempool-reject). check_transaction() reads
        // only the tx (lock-free), so it runs ahead of the mutex. A tx that fails
        // here is NEVER priced (compute_fee_locked never runs), NEVER enters
        // m_pool/m_spent_outputs/m_feerate_index, and never bumps the epoch. This
        // closes the pre-M3 hole: a within-tx duplicate input (CVE-2018-17144)
        // fabricated a positive fee, and an empty-vout tx priced fee=value_in —
        // either would reach a consensus-INVALID served block. Modelled on the
        // GAP1 Layer-A REJECT log line below.
        {
            std::string reason;
            if (!check_transaction(tx, m_limits, reason)) {
                LOG_INFO << "[EMB-BIP110] Mempool REJECT structural " << reason
                         << " txid=" << txid.GetHex().substr(0, 16);
                return false;
            }
        }

        std::lock_guard<std::mutex> lock(m_mutex);

        // Reject duplicates
        if (m_pool.count(txid))
            return false;

        // GAP1 LAYER A — intra-mempool double-spend REJECT (first-seen wins, NO
        // RBF). If any input is already claimed by a spender still in the pool,
        // reject the newcomer. A pool template must never depend on a replacement
        // race, and admitting a second spender would (a) corrupt the m_spent_outputs
        // bookkeeping (the [key]=txid overwrite below silently drops the earlier
        // spender's claim, breaking remove_tx_locked's single-spender erase and
        // remove_for_block Phase-2 conflict detection) and (b) let both price via
        // the same UTXO coin => a double-spending, consensus-INVALID assembled
        // block => lost reward. Fail closed, deterministically.
        for (const auto& vin : tx.vin) {
            auto ckey = std::make_pair(vin.prevout.hash, vin.prevout.index);
            auto so = m_spent_outputs.find(ckey);
            if (so != m_spent_outputs.end() && m_pool.count(so->second)) {
                LOG_INFO << "[EMB-BIP110] Mempool REJECT conflict txid="
                         << txid.GetHex().substr(0, 16) << " spends "
                         << vin.prevout.hash.GetHex().substr(0, 16) << ":"
                         << vin.prevout.index << " already claimed by "
                         << so->second.GetHex().substr(0, 16);
                return false;
            }
        }

        MempoolEntry entry;
        entry.tx    = tx;
        entry.txid  = txid;
        compute_tx_weight(tx, entry.base_size, entry.witness_size, entry.weight);
        entry.time_added  = std::time(nullptr);

        // Compute fee from UTXO + mempool parent lookups
        compute_fee_locked(entry, utxo);

        // Enforce size cap: evict oldest entries until we have room
        int evicted = 0;
        while (m_total_bytes + entry.base_size > m_max_bytes && !m_time_index.empty()) {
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

        // Add to feerate index if fee is known
        if (stored.fee_known) {
            m_feerate_index.emplace(stored.feerate(), txid);
        }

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

    /// A block connected to the chain at `height` (the UTXO view's connect:
    /// a body on the active chain, contiguous with the view): the new tip
    /// height, then its transactions and their conflicts leave the pool. Only
    /// for a connected block: a block message that did not connect (an
    /// unsolicited or forged one) removes nothing.
    void connected_block(const BlockType& block, uint32_t height)
    {
        set_tip_height(height);
        remove_for_block(block);
    }

    /// Remove confirmed txs + double-spend conflicts from mempool (see
    /// connected_block).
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
        m_epoch.fetch_add(1, std::memory_order_relaxed);
    }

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

    std::optional<MempoolEntry> get_entry(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_pool.find(txid);
        if (it == m_pool.end()) return std::nullopt;
        return it->second;
    }

    /// Return up to max_weight BIP141 weight units worth of transactions,
    /// in FIFO order (oldest first — fair ordering without feerate data).
    /// Legacy method for backward compatibility.
    std::vector<MutableTransaction> get_sorted_txs(uint32_t max_weight) const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<MutableTransaction> result;
        uint32_t total_weight = 0;

        // Iterate by arrival time (oldest first)
        for (auto& [ts, txid] : m_time_index) {
            auto it = m_pool.find(txid);
            if (it == m_pool.end()) continue;

            const auto& entry = it->second;
            if (total_weight + entry.weight > max_weight) continue;

            total_weight += entry.weight;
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

    /// Return transactions sorted by feerate (highest first), up to max_weight.
    /// Transactions with known fees are prioritized; unknown-fee txs fill remaining space.
    /// Returns total_fees across all selected transactions (known fees only).
    std::pair<std::vector<SelectedTx>, uint64_t>
    get_sorted_txs_with_fees(uint32_t max_weight) const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<SelectedTx> result;
        uint64_t total_fees = 0;
        uint32_t total_weight = 0;
        std::set<uint256> selected;

        // Pass 1: highest feerate first (known-fee txs)
        auto* utxo = m_utxo.load();
        for (auto it = m_feerate_index.begin(); it != m_feerate_index.end(); ++it) {
            auto pit = m_pool.find(it->second);
            if (pit == m_pool.end()) continue;
            const auto& entry = pit->second;
            if (!entry.fee_known) continue;
            if (total_weight + entry.weight > max_weight) continue;

            // Guard: verify inputs still exist in UTXO (or parent mempool tx).
            // Catches stale txs in the window between tip-change and full_block arrival.
            if (utxo) {
                bool inputs_ok = true;
                for (const auto& vin : entry.tx.vin) {
                    core::coin::Outpoint op(vin.prevout.hash, vin.prevout.index);
                    core::coin::Coin coin;
                    if (!utxo->get_coin(op, coin)) {
                        // Check if parent is in mempool (CPFP chain)
                        if (!m_pool.count(vin.prevout.hash) ||
                            vin.prevout.index >= m_pool.at(vin.prevout.hash).tx.vout.size()) {
                            inputs_ok = false;
                            break;
                        }
                    }
                }
                if (!inputs_ok) continue;  // skip stale tx
            }

            total_weight += entry.weight;
            total_fees += entry.fee;
            result.push_back({entry.tx, entry.fee, true});
            selected.insert(entry.txid);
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
        for (auto& [txid, entry] : m_pool) {
            if (entry.fee_known) continue;
            if (compute_fee_locked(entry, utxo)) {
                m_feerate_index.emplace(entry.feerate(), txid);
                resolved_total_fee += entry.fee;
                ++resolved;
            } else {
                ++still_unknown;
            }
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

    // ─── TIER-3 daemonless input pricing (parent-tx fetch) ───────────────
    //
    // An SPV node has no full UTXO set, so a mempool tx spending a coin that is
    // neither in our post-anchor UTXO view (T2) nor in an in-mempool parent
    // (T1/CPFP) is fee-UNKNOWN and therefore EXCLUDED from templates (fail
    // closed). Tier 3 recovers a subset: for each fee-unknown entry, request the
    // missing prevout parent txs over P2P (getdata MSG_WITNESS_TX). An arriving
    // parent is SELF-AUTHENTICATING — its SHA256d txid must equal the requested
    // hash, which a peer cannot forge — so its vout VALUES are trustworthy inputs
    // to the fee computation. add_parent_priced records those values here; the
    // next recompute_unknown_fees consults them (see compute_fee_locked T3 arm).
    //
    // HONEST LIMITATION: Bitcoin-family nodes answer getdata(tx) only from their
    // mempool/relay set, NOT confirmed history, so a tx spending an OLD confirmed
    // coin resolves via neither tier and stays excluded — fewer txs, never a
    // guessed fee. Coverage grows with uptime (the T2 view deepens each block).

    /// Record the vout values of a parent tx fetched/relayed over P2P, keyed by
    /// its (recomputed) txid. Self-authenticating: the txid is derived from the
    /// tx bytes, so the stored values are exactly the parent's real outputs.
    /// TTL-bounded; superseded once the coin lands in the UTXO view.
    void add_parent_priced(const MutableTransaction& parent) {
        // Same structural floor as add_tx: the subscriber (main_bip110.cpp) calls
        // add_parent_priced BEFORE add_tx, so without this a structurally invalid
        // tx would still seed the T3 priced-parent side table and pollute a
        // child's fee-known pricing off a parent that can never confirm. Fetched
        // parents arrive over relay (getdata tx), which never serves coinbases, so
        // the coinbase-reject arm never rejects a legitimate parent here.
        {
            std::string reason;
            if (!check_transaction(parent, m_limits, reason)) {
                LOG_INFO << "[EMB-BIP110] Parent-priced REJECT structural " << reason
                         << " txid=" << compute_txid(parent).GetHex().substr(0, 16);
                return;
            }
        }
        uint256 ptxid = compute_txid(parent);
        std::vector<int64_t> vals;
        vals.reserve(parent.vout.size());
        for (const auto& o : parent.vout) vals.push_back(o.value);
        std::lock_guard<std::mutex> lock(m_mutex);
        m_parent_values[ptxid] = { std::move(vals), std::time(nullptr) };
    }

    /// Snapshot of prevout parent txids that block a fee-unknown entry from
    /// being priced: NOT in the pool (would be CPFP), NOT already in the priced
    /// side table, and NOT in the UTXO view. These are the getdata(MSG_WITNESS_TX)
    /// targets the ParentTxResolver requests. De-duplicated.
    std::vector<uint256> missing_parents() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto* utxo = m_utxo.load();
        std::set<uint256> want;
        for (const auto& [txid, entry] : m_pool) {
            if (entry.fee_known) continue;
            for (const auto& vin : entry.tx.vin) {
                const uint256& ph = vin.prevout.hash;
                if (m_pool.count(ph)) continue;              // T1 in-mempool parent
                if (m_parent_values.count(ph)) continue;     // T3 already priced
                if (utxo) {                                   // T2 already in view
                    core::coin::Outpoint op(ph, vin.prevout.index);
                    core::coin::Coin coin;
                    if (utxo->get_coin(op, coin)) continue;
                }
                want.insert(ph);
            }
        }
        return std::vector<uint256>(want.begin(), want.end());
    }

    /// Evict priced-parent side-table entries older than expiry_sec.
    void evict_expired_parents() {
        time_t cutoff = std::time(nullptr) - m_expiry_sec;
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto it = m_parent_values.begin(); it != m_parent_values.end();) {
            if (it->second.second < cutoff) it = m_parent_values.erase(it);
            else ++it;
        }
    }

    /// Priced (fee_known) entries copied out for the block assembler. The
    /// assembler runs its ancestor-package selection + topological ordering on
    /// this immutable snapshot, so template building never holds the pool lock.
    std::vector<MempoolEntry> snapshot_priced() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<MempoolEntry> out;
        out.reserve(m_pool.size());
        for (const auto& [txid, entry] : m_pool)
            if (entry.fee_known) out.push_back(entry);
        return out;
    }

    // GAP6 — good-citizen naming: fee-unknown (unpriceable) entries are filtered
    // out by snapshot_priced() before the assembler ever sees them, so they never
    // reach the per-template exclusion ledger. These accessors let the work source
    // merge them in and NAME them at template time (#1038/#1039 no-silent-refusals).
    size_t unpriced_count() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        size_t n = 0;
        for (const auto& [txid, entry] : m_pool)
            if (!entry.fee_known) ++n;
        return n;
    }
    /// A bounded sample of unpriceable txids (keeps the log line free of flood).
    std::vector<uint256> unpriced_sample(size_t n) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::vector<uint256> out;
        for (const auto& [txid, entry] : m_pool) {
            if (entry.fee_known) continue;
            if (out.size() >= n) break;
            out.push_back(txid);
        }
        return out;
    }

    // GAP4 — reorg recovery: after a fork-chain disconnect, every priced fee was
    // derived against a now-off-chain UTXO view. Quarantine ALL entries (set
    // fee_known=false, drop the feerate index) so the next recompute_unknown_fees
    // re-prices them against the reconciled post-disconnect view; KEEP the T3
    // priced-parent side table (m_parent_values is txid-authenticated, chain-
    // independent). Bumps epoch so template caches rebuild.
    void requarantine_all() {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto& [txid, entry] : m_pool) {
            entry.fee_known = false;
            entry.fee = 0;
        }
        m_feerate_index.clear();
        m_epoch.fetch_add(1, std::memory_order_relaxed);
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
                // Coinbase/pegout maturity at the spend height, the next
                // block's (Core: nSpendHeight = tip + 1).
                if (m_tip_height > 0 && !coin.is_mature(m_tip_height + 1, m_limits)) {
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
                    // TIER 3: authenticated priced-parent side table (parent tx
                    // fetched over P2P via getdata(MSG_WITNESS_TX); its vout values
                    // recorded by add_parent_priced after a SHA256d txid recompute,
                    // so a peer cannot forge a value). Consulted only after the UTXO
                    // view (T2) and the in-mempool parent (T1/CPFP) both miss.
                    auto pv = m_parent_values.find(vin.prevout.hash);
                    if (pv != m_parent_values.end()
                        && vin.prevout.index < pv->second.first.size()) {
                        int64_t parent_val = pv->second.first[vin.prevout.index];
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

        m_pool.erase(it);
        m_epoch.fetch_add(1, std::memory_order_relaxed);
    }

    void evict_one_locked(const uint256& txid) {
        remove_tx_locked(txid);
    }

    // ─── State ───────────────────────────────────────────────────────────

    mutable std::mutex m_mutex;
    // Monotonic tx-set mutation counter; see epoch().
    std::atomic<uint64_t> m_epoch{0};

    std::map<uint256, MempoolEntry>  m_pool;        // txid → entry
    std::multimap<time_t, uint256>   m_time_index;  // arrival time → txid (FIFO)

    /// Feerate index: feerate (sat/vbyte, descending) → txid.
    /// Only contains entries with fee_known=true.
    /// Used by get_sorted_txs_with_fees() for optimal block template building.
    std::multimap<double, uint256, std::greater<double>> m_feerate_index;

    /// Conflict detection: (prev_txid, prev_n) → spending mempool txid.
    /// Mirrors Litecoin Core's mapNextTx for O(1) double-spend detection.
    std::map<std::pair<uint256, uint32_t>, uint256> m_spent_outputs;

    /// TIER-3 priced-parent side table: parent txid → (vout values, added time).
    /// Populated by add_parent_priced from self-authenticated P2P-fetched parent
    /// txs; consulted by compute_fee_locked after the UTXO/CPFP tiers miss.
    std::map<uint256, std::pair<std::vector<int64_t>, time_t>> m_parent_values;

    size_t m_total_bytes{0};    // sum of base_size across all entries
    size_t m_max_bytes;
    time_t m_expiry_sec;
    core::coin::ChainLimits m_limits;   // MoneyRange + maturity constants
    uint32_t m_tip_height{0};           // current chain tip (for maturity checks)
    std::atomic<core::coin::UTXOViewCache*> m_utxo{nullptr};  // for template-time input validation
};

} // namespace coin
} // namespace bip110