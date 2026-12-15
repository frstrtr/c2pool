// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// DGB embedded mempool. 1:1 mirror of src/impl/btc/coin/mempool.hpp (NON-MWEB).

/// LTC Mempool — Phase 2 + UTXO fee computation
///
/// In-memory transaction pool receiving transactions from P2P peers.
/// When a UTXOViewCache is available, computes per-transaction fees
/// (sum_inputs - sum_outputs) and maintains a feerate-sorted index
/// for optimal block template building.
///
/// Thread-safe via internal mutex.
///
/// Bounds (DigiByte Core v9.26.7 numbers):
///   - a relayed tx passes Core's CheckTransaction and the standard size
///     rules before it is stored (accept_relayed_tx);
///   - the byte cap counts each tx's full serialized size, witness included;
///   - at most max_txs() entries;
///   - an entry whose fee cannot be proved (an input in neither the UTXO view
///     nor the pool) is "unpriced": at most MAX_UNPRICED_TXS of them, a random
///     one evicted past that, each dropped UNPRICED_EXPIRY_SECS after it became
///     unpriced, with its in-pool descendants. No template selects an unpriced
///     entry or a child of one.

#include "block.hpp"
#include "consensus_limits.hpp"
#include "transaction.hpp"

#include <core/uint256.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/coin/check_transaction.hpp>
#include <core/coin/tx_announce_quorum.hpp>
#include <core/coin/utxo_view_cache.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <functional>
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

namespace dgb {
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

/// A pool entry held without its transaction: its txid, its fee status and
/// its output count.
struct MempoolEntryStub {
    uint256  txid;
    uint64_t fee{0};
    bool     fee_known{false};
    uint32_t n_vout{0};
};

/// Every pool entry, taken under one lock (select_mempool_body's input):
/// `entries` holds a full copy of each priced entry whose
/// fee * 1000 >= min_feerate_sat_per_kvb * vsize (vsize = ceil(weight / 4)),
/// or whose fee * 1000 or min_feerate_sat_per_kvb * vsize exceeds 2^64 - 1;
/// `stubs` holds every other entry.
struct MempoolSnapshot {
    std::vector<MempoolEntry>     entries;
    std::vector<MempoolEntryStub> stubs;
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
    /// Maximum total bytes in the pool: each tx's full serialized size,
    /// witness included.
    static constexpr size_t DEFAULT_MAX_BYTES = 300ULL * 1024 * 1024;  // 300 MiB

    /// Transaction expiry window (DigiByte DEFAULT_MEMPOOL_EXPIRY_HOURS 336).
    static constexpr time_t DEFAULT_EXPIRY_SECS = 14 * 24 * 3600;  // 14 days

    /// A relayed tx's weight bound (DigiByte policy.h MAX_STANDARD_TX_WEIGHT).
    static constexpr uint32_t MAX_STANDARD_TX_WEIGHT = 400'000;
    /// A relayed tx's smallest non-witness size (policy.h
    /// MIN_STANDARD_TX_NONWITNESS_SIZE).
    static constexpr uint32_t MIN_STANDARD_TX_NONWITNESS_SIZE = 65;
    /// CheckTransaction's base-size bound: MAX_BLOCK_WEIGHT / WITNESS_SCALE_FACTOR.
    static constexpr uint64_t MAX_TX_BASE_SIZE = kDgbMaxBlockWeight / kDgbWitnessScaleFactor;
    /// Unpriced entries held at most (net_processing.h
    /// DEFAULT_MAX_ORPHAN_TRANSACTIONS).
    static constexpr size_t MAX_UNPRICED_TXS = 100;
    /// An unpriced entry's lifetime (txorphanage.cpp ORPHAN_TX_EXPIRE_TIME).
    static constexpr time_t UNPRICED_EXPIRY_SECS = 20 * 60;

    /// Bucket upper edges, in sat/kvB, of priced_feerate_histogram(); the
    /// last bucket holds the rest.
    static constexpr std::array<uint64_t, 4> FEERATE_BUCKET_EDGES{1'000, 10'000, 100'000, 1'000'000};

    explicit Mempool(core::coin::ChainLimits limits = core::coin::LTC_LIMITS,
                     size_t max_bytes  = DEFAULT_MAX_BYTES,
                     time_t expiry_sec = DEFAULT_EXPIRY_SECS)
        : m_limits(limits)
        , m_max_bytes(max_bytes)
        , m_expiry_sec(expiry_sec)
        , m_rng(std::random_device{}())
    {}

    /// Update the current chain tip height (for coinbase maturity checks).
    /// Call after each block connection.
    void set_tip_height(uint32_t h) { m_tip_height = h; }
    void set_utxo(core::coin::UTXOViewCache* u) { m_utxo.store(u); }

    /// The entry count cap (default: the announce quorum's entry bound).
    void set_max_txs(size_t n) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_max_txs = n;
    }
    size_t max_txs() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_max_txs;
    }

    /// Tests: the clock (seconds) and the random pick (an index in [0, n)).
    void set_clock(std::function<time_t()> now) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_now = std::move(now);
    }
    void set_random_pick(std::function<size_t(size_t)> pick) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_pick = std::move(pick);
    }

    // Disable copy
    Mempool(const Mempool&) = delete;
    Mempool& operator=(const Mempool&) = delete;

    // ─── Mutation ────────────────────────────────────────────────────────

    /// The relay entry (wire_mempool_ingest): Core's CheckTransaction plus the
    /// mempool coinbase refusal, then DigiByte Core's standard size rules
    /// (`tx-size` above MAX_STANDARD_TX_WEIGHT, `tx-size-small` below
    /// MIN_STANDARD_TX_NONWITNESS_SIZE), then add_tx. A refused tx is counted
    /// by its reason (refusals()) and never priced or stored.
    bool accept_relayed_tx(const MutableTransaction& tx, core::coin::UTXOViewCache* utxo) {
        uint32_t base_size = 0, witness_size = 0, weight = 0;
        compute_tx_weight(tx, base_size, witness_size, weight);
        std::string reason;
        if (!core::coin::check_transaction(tx, m_limits, MAX_TX_BASE_SIZE,
                                           [base_size](const MutableTransaction&) { return base_size; },
                                           reason)) {
        } else if (weight > MAX_STANDARD_TX_WEIGHT) {
            reason = "tx-size";
        } else if (base_size < MIN_STANDARD_TX_NONWITNESS_SIZE) {
            reason = "tx-size-small";
        } else {
            return add_tx(tx, utxo);
        }
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            ++m_refused[reason];
        }
        LOG_DEBUG_OTHER << "[EMB-DGB] Mempool refused a relayed tx: " << reason
                        << " w=" << weight << " base=" << base_size;
        return false;
    }

    /// Add a transaction to the pool (no fee computation).
    /// Returns false if already known.
    bool add_tx(const MutableTransaction& tx) {
        return add_tx(tx, nullptr);
    }

    /// Add a transaction to the pool with optional UTXO-based fee computation.
    /// When utxo is non-null, computes fee = sum(input_values) - sum(output_values).
    /// Falls back to fee_known=false if any input is missing from the UTXO set
    /// or from a parent mempool transaction (chain-of-unconfirmed / CPFP).
    /// Returns true when the tx is in the pool afterwards (an unpriced tx can
    /// be the one the unpriced bound evicts).
    bool add_tx(const MutableTransaction& tx, core::coin::UTXOViewCache* utxo) {
        uint256 txid = compute_txid(tx);

        std::lock_guard<std::mutex> lock(m_mutex);

        // Reject duplicates
        if (m_pool.count(txid))
            return false;

        const time_t now = now_locked();
        expire_unpriced_locked(now);

        MempoolEntry entry;
        entry.tx    = tx;
        entry.txid  = txid;
        compute_tx_weight(tx, entry.base_size, entry.witness_size, entry.weight);
        entry.time_added  = now;

        // Compute fee from UTXO + mempool parent lookups
        compute_fee_locked(entry, utxo);

        // Enforce the count and byte caps: unpriced entries go first, then
        // the oldest.
        const size_t entry_bytes = size_t(entry.base_size) + entry.witness_size;
        int evicted = 0;
        while (!m_pool.empty()
               && (m_pool.size() >= m_max_txs || m_total_bytes + entry_bytes > m_max_bytes)) {
            evict_for_room_locked();
            ++evicted;
        }
        m_cap_evicted += evicted;

        m_pool[txid] = std::move(entry);
        auto& stored = m_pool[txid];
        m_time_index.emplace(stored.time_added, txid);
        m_total_bytes += entry_bytes;
        m_base_bytes += stored.base_size;

        // Track spent outputs for conflict detection
        for (const auto& vin : stored.tx.vin) {
            m_spent_outputs[std::make_pair(vin.prevout.hash, vin.prevout.index)] = txid;
        }

        // Add to feerate index if fee is known, else to the unpriced set
        if (stored.fee_known) {
            m_feerate_index.emplace(stored.feerate(), txid);
        } else {
            add_unpriced_locked(txid, entry_bytes, now);
        }

        // Periodic mempool stats (every 100 txs)
        if (m_pool.size() % 100 == 0 || m_pool.size() <= 5) {
            LOG_INFO << "[EMB] Mempool: size=" << m_pool.size()
                     << " bytes=" << m_base_bytes
                     << " total=" << m_total_bytes << "/" << m_max_bytes
                     << " unpriced=" << m_unpriced.size()
                     << " txid=" << txid.GetHex().substr(0, 16)
                     << " w=" << stored.weight
                     << " fee=" << (stored.fee_known ? std::to_string(stored.fee) : "?")
                     << (evicted > 0 ? " evict=" + std::to_string(evicted) : "");
        }

        limit_unpriced_locked();
        return m_pool.count(txid) > 0;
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
        if (it->second.fee_known)
            erase_feerate_locked(it->second);
        else
            leave_unpriced_locked(txid);
        it->second.fee = fee;
        it->second.fee_known = true;
        m_feerate_index.emplace(it->second.feerate(), txid);
    }

    /// Post-block maintenance, under one lock: drop mined and conflicting
    /// txs, price newly provable txs, drop priced txs whose inputs the block
    /// spent, then the 14-day expiry, the unpriced expiry and the unpriced
    /// bound. Call once the UTXO view is at `block` (`utxo` may be null).
    void on_block_connected(const BlockType& block, uint32_t height,
                            core::coin::UTXOViewCache* utxo) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_tip_height = height;
        remove_for_block_locked(block);
        recompute_unknown_fees_locked(utxo);
        revalidate_inputs_locked(utxo);
        const time_t now = now_locked();
        evict_expired_locked(now);
        expire_unpriced_locked(now);
        limit_unpriced_locked();
        const auto h = priced_feerate_histogram_locked();
        LOG_INFO << "[EMB] Mempool: h=" << height << " size=" << m_pool.size()
                 << " total=" << m_total_bytes << " base=" << m_base_bytes
                 << " unpriced=" << m_unpriced.size() << "/" << m_unpriced_bytes
                 << " unpriced_expired=" << m_unpriced_expired
                 << " unpriced_evicted=" << m_unpriced_evicted
                 << " cap_evicted=" << m_cap_evicted
                 << " refused=" << refused_total_locked()
                 << " feerate_kvb=" << h[0] << "/" << h[1] << "/" << h[2] << "/" << h[3] << "/" << h[4];
    }

    /// Remove confirmed txs + double-spend conflicts from mempool.
    /// Called from the full_block callback when a new block arrives via P2P.
    ///
    /// Phase 1: remove txs whose txid appears in the block.
    /// Phase 2: remove mempool txs that spend the same outputs as block txs
    ///          (double-spend / conflict detection via m_spent_outputs).
    void remove_for_block(const BlockType& block) {
        std::lock_guard<std::mutex> lock(m_mutex);
        remove_for_block_locked(block);
    }

    /// Evict entries older than expiry_sec.
    void evict_expired() {
        std::lock_guard<std::mutex> lock(m_mutex);
        evict_expired_locked(now_locked());
    }

    /// Clear the entire mempool.
    void clear() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_pool.clear();
        m_time_index.clear();
        m_feerate_index.clear();
        m_spent_outputs.clear();
        m_unpriced.clear();
        m_total_bytes = 0;
        m_base_bytes = 0;
        m_unpriced_bytes = 0;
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

    /// Sum of the entries' base (no-witness) sizes.
    size_t byte_size() const { return base_bytes(); }
    size_t base_bytes() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_base_bytes;
    }

    /// Sum of the entries' full serialized sizes (witness included): the
    /// quantity the byte cap bounds.
    size_t total_bytes() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_total_bytes;
    }

    /// The unpriced set: its entry count and its total serialized bytes.
    size_t unpriced_count() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_unpriced.size();
    }
    size_t unpriced_bytes() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_unpriced_bytes;
    }
    bool is_unpriced(const uint256& txid) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_unpriced.count(txid) > 0;
    }

    /// Unpriced entries dropped at UNPRICED_EXPIRY_SECS, and those evicted
    /// past MAX_UNPRICED_TXS (descendants included in both).
    uint64_t unpriced_expired() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_unpriced_expired;
    }
    uint64_t unpriced_evicted() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_unpriced_evicted;
    }

    /// Entries evicted to make room under the count or byte cap.
    uint64_t cap_evicted() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_cap_evicted;
    }

    /// Relayed txs refused by accept_relayed_tx, by reason.
    std::map<std::string, uint64_t> refusals() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_refused;
    }

    /// Priced entries by feerate (sat/kvB): bucket i < 4 counts those below
    /// FEERATE_BUCKET_EDGES[i] and at or above the edge before it; bucket 4
    /// counts the rest.
    std::array<size_t, 5> priced_feerate_histogram() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return priced_feerate_histogram_locked();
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
    ///       later pass — never dropped, never mis-ordered.
    ///   (b) intra-template double-spend — m_spent_outputs keeps only the LAST
    ///       writer per outpoint, so two mempool txs spending the same outpoint
    ///       both stay selectable. An outpoint may be spent by at most one tx in
    ///       a block. Fix: a per-template consumed-outpoint set refuses the
    ///       second spender (the lower-feerate one, visited later).
    /// Reward-neutral: total_fees sums only INCLUDED txs' known fees, so
    /// coinbasevalue tracks exactly the txs that ship — excluding an invalid tx
    /// correctly excludes its fee (an invalid tx could never have paid it).
    std::pair<std::vector<SelectedTx>, uint64_t>
    get_sorted_txs_with_fees(uint32_t max_weight) const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::vector<SelectedTx> result;
        uint64_t total_fees = 0;
        uint32_t total_weight = 0;
        std::set<uint256> selected;
        // Per-template consumed outpoints — (a) prevents intra-template
        // double-spend (b). One entry per input of every already-selected tx.
        std::set<std::pair<uint256, uint32_t>> consumed;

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
                if (total_weight + entry.weight > max_weight) continue;
                if (!admissible(entry)) continue;

                total_weight += entry.weight;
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
        std::lock_guard<std::mutex> lock(m_mutex);
        return recompute_unknown_fees_locked(utxo);
    }

    /// Re-validate all fee-known mempool transactions against the UTXO set.
    /// Evicts any transaction whose inputs are no longer in the UTXO set
    /// (i.e., were spent by a confirmed block but not caught by remove_for_block's
    /// conflict detection — e.g., when the spending tx wasn't tracked in m_spent_outputs).
    /// Call after remove_for_block() + UTXO connect to catch stale transactions.
    /// Returns the number of evicted transactions.
    int revalidate_inputs(core::coin::UTXOViewCache* utxo) {
        std::lock_guard<std::mutex> lock(m_mutex);
        return revalidate_inputs_locked(utxo);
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

    /// Snapshot of every entry (select_mempool_body's input): a full copy of
    /// each priced entry at or above `min_feerate_sat_per_kvb`, a stub of
    /// every other entry (MempoolSnapshot).
    MempoolSnapshot snapshot_entries(uint64_t min_feerate_sat_per_kvb) const {
        constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();
        std::lock_guard<std::mutex> lock(m_mutex);
        MempoolSnapshot out;
        for (const auto& [txid, entry] : m_pool) {
            const uint64_t vsize = (static_cast<uint64_t>(entry.weight) + 3) / 4;
            const bool fits = entry.fee <= kMax / 1000
                           && (vsize == 0 || min_feerate_sat_per_kvb <= kMax / vsize);
            if (entry.fee_known
                && (!fits || entry.fee * 1000 >= min_feerate_sat_per_kvb * vsize))
                out.entries.push_back(entry);
            else
                out.stubs.push_back({entry.txid, entry.fee, entry.fee_known,
                                     static_cast<uint32_t>(entry.tx.vout.size())});
        }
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
        s.total_bytes = m_base_bytes;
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

    int recompute_unknown_fees_locked(core::coin::UTXOViewCache* utxo) {
        if (!utxo) return 0;
        int resolved = 0;
        int still_unknown = 0;
        uint64_t resolved_total_fee = 0;
        for (auto& [txid, entry] : m_pool) {
            if (entry.fee_known) continue;
            if (compute_fee_locked(entry, utxo)) {
                m_feerate_index.emplace(entry.feerate(), txid);
                leave_unpriced_locked(txid);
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

    int revalidate_inputs_locked(core::coin::UTXOViewCache* utxo) {
        if (!utxo) return 0;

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

    void remove_for_block_locked(const BlockType& block) {
        const time_t now = now_locked();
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
                            // Re-check by attempting fee recompute next cycle
                            // (on_block_connected re-prices before it bounds
                            // the unpriced set).
                            unprice_locked(entry, now);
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

        m_total_bytes -= size_t(it->second.base_size) + it->second.witness_size;
        m_base_bytes -= it->second.base_size;
        leave_unpriced_locked(txid);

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
        if (it->second.fee_known)
            erase_feerate_locked(it->second);

        m_pool.erase(it);
    }

    void evict_one_locked(const uint256& txid) {
        remove_tx_locked(txid);
    }

    void erase_feerate_locked(const MempoolEntry& e) {
        auto fr_range = m_feerate_index.equal_range(e.feerate());
        for (auto fi = fr_range.first; fi != fr_range.second; ++fi) {
            if (fi->second == e.txid) {
                m_feerate_index.erase(fi);
                break;
            }
        }
    }

    // ─── The unpriced set (caller holds mutex) ──────────────────────────

    time_t now_locked() const { return m_now ? m_now() : std::time(nullptr); }

    /// An index in [0, n), n > 0.
    size_t pick_locked(size_t n) {
        if (m_pick)
            return m_pick(n) % n;
        return std::uniform_int_distribution<size_t>(0, n - 1)(m_rng);
    }

    void add_unpriced_locked(const uint256& txid, size_t bytes, time_t since) {
        if (m_unpriced.emplace(txid, Unpriced{since, bytes}).second)
            m_unpriced_bytes += bytes;
    }

    void leave_unpriced_locked(const uint256& txid) {
        auto it = m_unpriced.find(txid);
        if (it == m_unpriced.end()) return;
        m_unpriced_bytes -= it->second.bytes;
        m_unpriced.erase(it);
    }

    /// A priced entry whose fee no longer holds becomes unpriced at `since`.
    void unprice_locked(MempoolEntry& e, time_t since) {
        if (!e.fee_known) return;
        erase_feerate_locked(e);
        e.fee = 0;
        e.fee_known = false;
        add_unpriced_locked(e.txid, size_t(e.base_size) + e.witness_size, since);
    }

    /// Remove `txid` and every in-pool tx that spends its outputs, at any
    /// depth. Returns how many entries were removed.
    size_t remove_with_descendants_locked(const uint256& txid) {
        size_t n = 0;
        std::vector<uint256> todo{txid};
        while (!todo.empty()) {
            const uint256 id = todo.back();
            todo.pop_back();
            if (!m_pool.count(id)) {
                leave_unpriced_locked(id);
                continue;
            }
            for (auto so = m_spent_outputs.lower_bound({id, 0});
                 so != m_spent_outputs.end() && so->first.first == id; ++so)
                todo.push_back(so->second);
            remove_tx_locked(id);
            ++n;
        }
        return n;
    }

    /// Room for one entry under the caps: a random unpriced entry (with its
    /// descendants) when there is one, else the oldest entry.
    void evict_for_room_locked() {
        if (!m_unpriced.empty()) {
            auto it = std::next(m_unpriced.begin(), static_cast<std::ptrdiff_t>(pick_locked(m_unpriced.size())));
            remove_with_descendants_locked(it->first);
        } else if (!m_time_index.empty()) {
            evict_one_locked(m_time_index.begin()->second);
        }
    }

    /// Drop each unpriced entry UNPRICED_EXPIRY_SECS after it became unpriced.
    void expire_unpriced_locked(time_t now) {
        std::vector<uint256> due;
        for (const auto& [id, u] : m_unpriced)
            if (u.since + UNPRICED_EXPIRY_SECS <= now)
                due.push_back(id);
        for (const auto& id : due)
            m_unpriced_expired += remove_with_descendants_locked(id);
    }

    /// Past MAX_UNPRICED_TXS, evict random unpriced entries (DigiByte Core
    /// LimitOrphans: "Evict a random orphan").
    void limit_unpriced_locked() {
        while (m_unpriced.size() > MAX_UNPRICED_TXS) {
            auto it = std::next(m_unpriced.begin(), static_cast<std::ptrdiff_t>(pick_locked(m_unpriced.size())));
            m_unpriced_evicted += remove_with_descendants_locked(it->first);
        }
    }

    /// The 14-day expiry, by arrival time.
    void evict_expired_locked(time_t now) {
        const time_t cutoff = now - m_expiry_sec;
        while (!m_time_index.empty() && m_time_index.begin()->first < cutoff)
            evict_one_locked(m_time_index.begin()->second);
    }

    std::array<size_t, 5> priced_feerate_histogram_locked() const {
        std::array<size_t, 5> h{};
        for (const auto& [txid, e] : m_pool) {
            if (!e.fee_known) continue;
            const uint64_t vsize = std::max<uint64_t>(1, (uint64_t(e.weight) + 3) / 4);
            const long double kvb = static_cast<long double>(e.fee) * 1000 / vsize;
            size_t b = 0;
            while (b < FEERATE_BUCKET_EDGES.size() && kvb >= FEERATE_BUCKET_EDGES[b])
                ++b;
            ++h[b];
        }
        return h;
    }

    uint64_t refused_total_locked() const {
        uint64_t n = 0;
        for (const auto& [reason, count] : m_refused)
            n += count;
        return n;
    }

    // ─── State ───────────────────────────────────────────────────────────

    mutable std::mutex m_mutex;

    std::map<uint256, MempoolEntry>  m_pool;        // txid → entry
    std::multimap<time_t, uint256>   m_time_index;  // arrival time → txid (FIFO)

    /// Feerate index: feerate (sat/vbyte, descending) → txid.
    /// Only contains entries with fee_known=true.
    /// Used by get_sorted_txs_with_fees() for optimal block template building.
    std::multimap<double, uint256, std::greater<double>> m_feerate_index;

    /// Conflict detection: (prev_txid, prev_n) → spending mempool txid.
    /// Mirrors Litecoin Core's mapNextTx for O(1) double-spend detection.
    std::map<std::pair<uint256, uint32_t>, uint256> m_spent_outputs;

    /// The unpriced set: each fee_known=false entry, when it became unpriced
    /// and its serialized bytes.
    struct Unpriced {
        time_t since{0};
        size_t bytes{0};
    };
    std::map<uint256, Unpriced> m_unpriced;

    size_t m_total_bytes{0};    // sum of base_size + witness_size across all entries
    size_t m_base_bytes{0};     // sum of base_size across all entries
    size_t m_unpriced_bytes{0}; // sum of bytes across m_unpriced
    size_t m_max_bytes;
    time_t m_expiry_sec;
    core::coin::ChainLimits m_limits;   // MoneyRange + maturity constants
    uint32_t m_tip_height{0};           // current chain tip (for maturity checks)
    std::atomic<core::coin::UTXOViewCache*> m_utxo{nullptr};  // for template-time input validation

    /// The entry count cap: the announce quorum's entry bound
    /// (tx_announce_quorum.hpp), as btc's mempool carries it.
    size_t m_max_txs{core::coin::TxAnnounceQuorum::Config{}.max_entries};
    uint64_t m_unpriced_expired{0};
    uint64_t m_unpriced_evicted{0};
    uint64_t m_cap_evicted{0};
    std::map<std::string, uint64_t> m_refused;  // accept_relayed_tx refusals by reason
    std::function<time_t()> m_now;              // tests: the clock
    std::function<size_t(size_t)> m_pick;       // tests: the random pick
    std::mt19937_64 m_rng;
};

} // namespace coin
} // namespace dgb