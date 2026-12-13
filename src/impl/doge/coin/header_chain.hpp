// SPDX-License-Identifier: AGPL-3.0-or-later
// DOGE HeaderChain — Phase 5.2
// Copy of LTC header_chain.hpp with DOGE-specific difficulty (DigiShield v3)
// and chain parameters. Reuses scrypt PoW, LevelDB persistence, and P2P sync.

#pragma once

/// DOGE Header Chain — Phase 5.2
///
/// Validated header-only chain for Dogecoin. Reuses LTC scrypt PoW
/// and block format. Difficulty: DigiShield v3 (per-block retarget).

#include <core/core_util.hpp>
#include <impl/doge/coin/store_fds.hpp>
#include <impl/ltc/coin/block.hpp>
#include <impl/doge/coin/chain_params.hpp>
#include <core/coin/header_time_rules.hpp>
#include <core/coin/header_work_floor.hpp>
#include <core/coin/utxo.hpp>  // DEFAULT_MAX_TIP_AGE

#include <core/uint256.hpp>
#include <core/leveldb_store.hpp>
#include <core/log.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>

#include <btclibs/crypto/scrypt.h>
#include <core/coin/peer_height_gate.hpp>
#include <impl/doge/coin/auxpow.hpp>
#include <impl/doge/coin/auxpow_check.hpp>

#include <algorithm>
#include <atomic>
#include <ctime>
#include <map>
#include <mutex>
#include <optional>
#include <deque>
#include <set>
#include <thread>
#include <functional>
#include <iomanip>
#include <string>
#include <vector>

namespace doge {
namespace coin {

// Reuse LTC block types — DOGE uses identical Bitcoin wire format
using ltc::coin::BlockHeaderType;
using ltc::coin::BlockType;
// PoW functions (scrypt_hash, check_pow, block_hash, get_block_proof) are
// defined inline below — copied from LTC since they're header-local.

// ─── Index Entry ────────────────────────────────────────────────────────────

/// Status flags for header validation state
enum HeaderStatus : uint32_t {
    HEADER_VALID_UNKNOWN  = 0,
    HEADER_VALID_HEADER   = 1,  // Header parsed and PoW valid
    HEADER_VALID_TREE     = 2,  // Connected to genesis via prev_hash chain
    HEADER_VALID_CHAIN    = 3,  // Difficulty validated
};

/// A validated header with chain metadata.
///
/// MEMORY / OOM-residency invariant (embedded DGB-as-DOGE-parent aux chain,
/// SLICE 2): this resident entry is HEADERS-ONLY. It carries the 80-byte base
/// header + a handful of uint256 digests + status — and DELIBERATELY never the
/// AuxPoW proof blob (parent coinbase tx + two merkle branches + parent header,
/// ~1-3 KB). DOGE has been AuxPoW-mined since 2014, so a ~5M+ header IBD would
/// balloon RSS by that per-header proof if it were kept resident. It is not: the
/// P2P 'headers' feed is decoded by doge::coin::parse_doge_headers_message,
/// which parses the AuxPoW proof and DROPS it, handing add_headers only the
/// 80-byte base header. RSS therefore plateaus at the ~200 B/entry headers-only
/// floor across the full DOGE history instead of the OOM balloon the NMC arm hit
/// (#1414 — mirrored here at the PARSE boundary rather than a post-persist drop,
/// because the blob never reaches this struct). Any future edit that adds an
/// AuxPow / proof / std::vector<uint8_t> member REINTRODUCES that balloon; the
/// DogeAuxResidency KAT in the dgb test suite pins the headers-only size floor.
struct IndexEntry {
    BlockHeaderType header;
    uint256         hash;           // scrypt(header) for PoW check, SHA256d for identification
    uint256         block_hash;     // SHA256d(header) — the "real" block hash used for getdata/inv
    uint32_t        height{0};
    uint256         chain_work;     // cumulative work up to this header
    uint256         prev_hash;
    HeaderStatus    status{HEADER_VALID_UNKNOWN};

    // Serialization for LevelDB persistence
    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, header);
        ::Serialize(s, hash);
        ::Serialize(s, block_hash);
        ::Serialize(s, height);
        ::Serialize(s, chain_work);
        ::Serialize(s, prev_hash);
        ::Serialize(s, static_cast<uint32_t>(status));
    }
    template<typename Stream>
    void Unserialize(Stream& s) {
        ::Unserialize(s, header);
        ::Unserialize(s, hash);
        ::Unserialize(s, block_hash);
        ::Unserialize(s, height);
        ::Unserialize(s, chain_work);
        ::Unserialize(s, prev_hash);
        uint32_t st;
        ::Unserialize(s, st);
        status = static_cast<HeaderStatus>(st);
    }
};

// DOGEChainParams is defined in chain_params.hpp (included above)

// ─── PoW Functions ──────────────────────────────────────────────────────────

/// Compute scrypt hash of an 80-byte block header (for PoW validation).
inline uint256 scrypt_hash(const BlockHeaderType& header) {
    auto packed = pack(header);
    char pow_hash_bytes[32];
    scrypt_1024_1_1_256(reinterpret_cast<const char*>(packed.data()), pow_hash_bytes);
    uint256 result;
    memcpy(result.data(), pow_hash_bytes, 32);
    return result;
}

/// Compute SHA256d hash of an 80-byte block header (block identification).
inline uint256 block_hash(const BlockHeaderType& header) {
    auto packed = pack(header);
    return Hash(packed.get_span());
}

/// Compute the target from compact nBits representation.
inline uint256 target_from_bits(uint32_t bits) {
    uint256 target;
    target.SetCompact(bits);
    return target;
}

/// Check that a scrypt hash meets the target specified by nBits.
inline bool check_pow(const uint256& scrypt_hash_val, uint32_t bits, const uint256& pow_limit) {
    bool negative, overflow;
    uint256 target;
    target.SetCompact(bits, &negative, &overflow);

    if (negative || target.IsNull() || overflow || target > pow_limit)
        return false;

    return scrypt_hash_val <= target;
}

/// Compute work represented by a compact target.
/// Work = 2^256 / (target + 1)
inline uint256 get_block_proof(uint32_t bits) {
    bool negative, overflow;
    uint256 target;
    target.SetCompact(bits, &negative, &overflow);

    if (negative || target.IsNull() || overflow)
        return uint256::ZERO;

    // work = ~target / (target + 1) + 1
    return (~target / (target + uint256::ONE)) + uint256::ONE;
}

// ─── LTC Difficulty Retarget ────────────────────────────────────────────────
// Adapted from Litecoin Core pow.cpp (MIT license).
// Litecoin uses Bitcoin's original 2016-block retarget with:
//   nPowTargetTimespan = 3.5 days (302400 s)
//   nPowTargetSpacing  = 2.5 min (150 s)
//   DifficultyAdjustmentInterval = 302400 / 150 = 2016

// DOGE difficulty calculation is in chain_params.hpp: calculate_doge_next_work()
// DigiShield v3 for height >= 145000, standard retarget for earlier blocks.

// ─── HeaderChain ────────────────────────────────────────────────────────────

class HeaderChain {
public:
    HeaderChain(const DOGEChainParams& params, const std::string& db_path = "")
        : m_params(params)
        , m_db_path(db_path)
    {
    }

    ~HeaderChain() = default;

    /// The store's fd share (FdPlan::doge_headers), before init(). Unset:
    /// StoreFds::header_store of the raised limit, read with pread.
    void set_store_share(const StoreFds::Share& share) { m_store_share = share; }

    // Disable copy
    HeaderChain(const HeaderChain&) = delete;
    HeaderChain& operator=(const HeaderChain&) = delete;

    /// Initialize: open LevelDB (if path given), load persisted state.
    /// Returns false if LevelDB open fails.
    bool init() {
        if (!m_db_path.empty()) {
            core::LevelDBOptions opts;
            opts.write_buffer_size = 2 * 1024 * 1024;  // 2MB
            opts.block_cache_size = 4 * 1024 * 1024;    // 4MB
            // pread, not mmap: the store also holds the full UTXO set's hash
            // schedule (6.16 M heights, ~300 MB), read once to prove it and
            // then a height per block; through mmap every page read stayed
            // in RSS (282 MB on a fresh node once the schedule was proven).
            opts.mmap_reads = false;
            // One fd per open table with pread (no mmap to close it after),
            // drawn from the process's fd limit with the full set's DB
            // (doge::coin::StoreFds; VERIFY7 B3, VERIFY8 C2), or the share
            // the node planned (FdPlan: mapped tables under a tight limit).
            opts.max_open_files = StoreFds::header_store(core::raise_nofile_limit(65536));
            if (m_store_share.max_open_files > 0) {
                opts.max_open_files = m_store_share.max_open_files;
                opts.mmap_reads = m_store_share.mmap_reads;
            }
            m_db = std::make_unique<core::LevelDBStore>(m_db_path, opts);
            if (!m_db->open())
                return false;
            load_from_db();
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                maybe_reroot_locked();
            }
        }
        if (m_params.fast_start_checkpoint.has_value()) {
            std::lock_guard<std::mutex> lock(m_mutex);
            pin_checkpoint_locked(m_params.fast_start_checkpoint->height, m_params.fast_start_checkpoint->hash);
        }
        // Fast-start checkpoint: if chain is empty and a checkpoint is configured,
        // seed it as the starting point.  All headers before this height are
        // implicitly trusted.  The chain will sync forward from this point.
        if (m_tip.IsNull() && m_params.fast_start_checkpoint.has_value()) {
            auto& cp = m_params.fast_start_checkpoint.value();
            IndexEntry entry;
            entry.block_hash = cp.hash;
            entry.height = cp.height;
            entry.chain_work = uint256::ONE;  // minimal non-zero work
            entry.prev_hash = uint256::ZERO;  // no parent (checkpoint is trusted root)
            entry.status = HEADER_VALID_CHAIN;
            // Minimal header — we don't have the actual header data, but we
            // have the hash.  Peers will send headers AFTER this point.
            entry.header.m_previous_block.SetNull();

            m_headers[cp.hash] = entry;
            m_height_index[cp.height] = cp.hash;
            m_tip = cp.hash;
            m_tip_height = cp.height;
            m_best_work = entry.chain_work;
            persist_header(entry);
            persist_tip();
            LOG_INFO << "HeaderChain: fast-start from checkpoint height="
                     << cp.height << " hash=" << cp.hash.GetHex().substr(0, 16) << "...";
        }
        return true;
    }

    /// Current chain tip (best header).
    std::optional<IndexEntry> tip() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull()) return std::nullopt;
        auto it = m_headers.find(m_tip);
        if (it == m_headers.end()) return std::nullopt;
        return it->second;
    }

    /// Current chain tip height. Returns 0 if empty.
    uint32_t height() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_tip_height;
    }

    /// Cumulative work of the best chain.
    uint256 cumulative_work() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_best_work;
    }

    /// The lowest height the chain holds a header for: 0 from genesis, else
    /// the fast-start checkpoint it is rooted at (nothing below it).
    uint32_t lowest_height() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_height_index.empty() ? 0 : m_height_index.begin()->first;
    }

    /// The LevelDB the chain persists to (null: in memory only). Other
    /// per-chain records (doge::coin::HashSchedule, 'H') share it.
    core::LevelDBStore* store() { return m_db.get(); }

    /// Number of headers stored.
    size_t size() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_headers.size();
    }

    /// Check if we have a header by its SHA256d block hash.
    bool has_header(const uint256& block_hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_headers.count(block_hash) > 0;
    }

    /// Get header by SHA256d block hash.
    std::optional<IndexEntry> get_header(const uint256& block_hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_headers.find(block_hash);
        if (it == m_headers.end()) return std::nullopt;
        return it->second;
    }

    /// Get header by height (only works for headers on the best chain).
    std::optional<IndexEntry> get_header_by_height(uint32_t h) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_height_index.find(h);
        if (it == m_height_index.end()) return std::nullopt;
        auto hit = m_headers.find(it->second);
        if (hit == m_headers.end()) return std::nullopt;
        return hit->second;
    }

    /// The clock of the header time rules, in seconds since the epoch; the
    /// system clock unless set.
    void set_clock(std::function<int64_t()> clock) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_clock = std::move(clock);
    }

    /// Batches with headers not stored because their branch has too little work.
    uint64_t low_work_batches() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_low_work_batches;
    }

    /// Add a single header. Returns true if accepted (new + valid). `proof`:
    /// the AuxPoW proof that came with this header in its message (required
    /// for a header with the AuxPoW flag; see add_header_internal).
    bool add_header(const BlockHeaderType& header, const CAuxPow<>* proof = nullptr) {
        PendingTipChange ptc;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            bool ok = add_header_internal(header, proof);
            if (ok) persist_tip();
            ptc = m_pending_tip_change;
            m_pending_tip_change.fired = false;
            if (!ok) return false;
        }
        // Fire tip-changed callback OUTSIDE the mutex to avoid deadlock
        if (ptc.fired && m_on_tip_changed)
            m_on_tip_changed(ptc.old_tip, ptc.old_height, ptc.new_tip, ptc.new_height);
        return true;
    }

    /// A network tip height a peer reported (its version message). It
    /// switches no check (a pre-AuxPoW header's scrypt is always verified;
    /// an AuxPoW header's proof is verified where it is parsed,
    /// auxpow_check.hpp); it sizes the header batches and the progress line
    /// (core::coin::PeerHeightGate: the median of the reports, bounded by the
    /// growth our tip allows).
    void set_peer_tip_height(uint32_t height) { m_peer_heights.report(height); }

    uint32_t peer_tip_height() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return bounded_peer_tip_locked();
    }

    /// Dynamically seed a checkpoint at runtime (e.g., from RPC getblockhash).
    /// Only applied if the chain is still at or below the hardcoded checkpoint.
    /// This allows an accessible daemon to provide a more recent starting point.
    /// The checkpoint is pinned whether or not it seeds the chain: a header
    /// at its height must be it.
    /// Whether a flagged header needs a verified AuxPoW proof (on in
    /// production; a test not exercising this rule turns it off).
    void set_require_auxpow_proof(bool on) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_require_auxpow_proof = on;
    }

    void set_dynamic_checkpoint(uint32_t height, const uint256& hash) {
        std::lock_guard<std::mutex> lock(m_mutex);
        pin_checkpoint_locked(height, hash);
        if (height > m_tip_height) {
            IndexEntry entry;
            entry.block_hash = hash;
            entry.height = height;
            entry.chain_work = uint256::ONE;
            entry.prev_hash = uint256::ZERO;
            entry.status = HEADER_VALID_CHAIN;
            entry.header.m_previous_block.SetNull();
            m_headers[hash] = entry;
            m_height_index[height] = hash;
            m_tip = hash;
            m_tip_height = height;
            m_best_work = entry.chain_work;
            persist_header(entry);
            persist_tip();
            LOG_INFO << "HeaderChain: dynamic checkpoint at height="
                     << height << " hash=" << hash.GetHex().substr(0, 16) << "...";
        }
    }

    /// Add a batch of headers (from a `headers` P2P message).
    /// Returns the number of new headers accepted.
    /// Processes in sub-batches to avoid holding the mutex for the entire batch.
    /// With fast-sync (scrypt skipped for old headers), structural validation
    /// is microseconds per header, so large batches are fine.  Near the tip
    /// (scrypt active), each header takes ~20ms, so we use smaller batches.
    /// `proofs`: aligned with `headers`, each header's AuxPoW proof from the
    /// same 'headers' message (null: none came with the batch).
    int add_headers(const std::vector<BlockHeaderType>& headers,
                    const std::vector<std::optional<CAuxPow<>>>* proofs = nullptr) {
        // The batch is sized by the headers' own checks, not a peer's claim.
        // A branch that claims too little work (core/coin/header_work_floor.hpp)
        // is refused before its proofs; the proofs of the others are checked
        // before the lock.
        const size_t BATCH_SIZE = 100;
        int accepted = 0;
        PendingTipChange last_ptc;
        // A headers message is one linked chain (Core refuses any other): what
        // follows a break is ignored.
        const size_t n = headers.size();
        const auto proof_at = [&](size_t i) -> const CAuxPow<>* {
            return (proofs && i < proofs->size() && (*proofs)[i]) ? &*(*proofs)[i] : nullptr;
        };
        std::vector<uint256> hashes(n);
        size_t linked = 0;
        for (; linked < n; ++linked) {
            hashes[linked] = block_hash(headers[linked]);
            if (linked > 0 && headers[linked].m_previous_block != hashes[linked - 1])
                break;
        }
        // Proofs are checked outside the mutex. Set by worked_range: the first new
        // header, the height it connects at, and whether an AuxPoW proof is needed.
        std::vector<std::optional<uint256>> pow(n);
        size_t first = linked;
        uint32_t base = 0;
        bool require_proof = true;
        const auto pow_ok = [&](size_t k) {
            if (!pow[k])
                pow[k] = header_pow(headers[k], proof_at(k), base + static_cast<uint32_t>(k - first), require_proof);
            return pow[k].has_value();
        };
        const size_t last = worked_range(headers, hashes, linked, pow_ok, first, base, require_proof);
        // Stored in steps, each step's proofs first; the first header refused
        // ends the batch.
        bool refused = false;
        for (size_t offset = first; !refused && offset < last; offset += BATCH_SIZE) {
            size_t end = std::min(offset + BATCH_SIZE, last);
            for (size_t i = offset; i < end; ++i)
                if (!headers[i].m_previous_block.IsNull() && !pow_ok(i)) {   // genesis is matched by its hash
                    end = i;
                    refused = true;
                }
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                for (size_t i = offset; i < end; ++i) {
                    if (m_headers.count(hashes[i]))
                        continue;
                    if (!add_header_internal(headers[i], proof_at(i), pow[i] ? &*pow[i] : nullptr,
                                             /*work_checked=*/true)) {
                        refused = true;
                        break;
                    }
                    ++accepted;
                }
                // Capture any pending tip change from this batch
                if (m_pending_tip_change.fired)
                    last_ptc = m_pending_tip_change;
                m_pending_tip_change.fired = false;
            }
            // Yield between batches so ioc-thread callers (get_height,
            // is_synced, get_tip) can acquire the mutex.
            if (!refused && offset + BATCH_SIZE < last)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (accepted > 0) {
            std::lock_guard<std::mutex> lock(m_mutex);
            persist_tip();
            // Progress indicator for header sync
            uint32_t peer_tip = bounded_peer_tip_locked();
            if (peer_tip > 0 && m_tip_height > 0) {
                double pct = 100.0 * m_tip_height / peer_tip;
                // Log every 1% or every 2000 blocks
                static uint32_t s_last_logged = 0;
                if (m_tip_height - s_last_logged >= 2000 || pct >= 99.9) {
                    s_last_logged = m_tip_height;
                    LOG_INFO << "[DOGE] Header sync: " << m_tip_height << "/" << peer_tip
                             << " (" << std::fixed << std::setprecision(1) << pct << "%)";
                }
            }
        }
        // Fire tip-changed callback OUTSIDE the mutex to avoid deadlock
        if (last_ptc.fired && m_on_tip_changed)
            m_on_tip_changed(last_ptc.old_tip, last_ptc.old_height, last_ptc.new_tip, last_ptc.new_height);
        return accepted;
    }

    /// Build a block locator for getheaders (BIP 31-style exponential backoff).
    /// Returns a list of block hashes from tip back to genesis.
    std::vector<uint256> get_locator() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return get_locator_internal();
    }

    /// Check if a prev_hash connects to our chain.
    bool is_connected(const uint256& prev_hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_headers.count(prev_hash) > 0;
    }

    /// Dogecoin Core refuses a header dated more than 7200 s after its
    /// adjusted time, the local clock plus the peers' median offset
    /// ("time-too-new").
    /// Reference: dogecoin/src/validation.cpp ContextualCheckBlockHeader,
    /// block.GetBlockTime() > nAdjustedTime + 2 * 60 * 60.
    static constexpr int64_t MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60;

    /// Whether a tip timed `tip_time` is synced at `wall_clock`, the local
    /// clock: the tip-age part of Dogecoin Core's IsInitialBlockDownload. The
    /// tip is synced unless its timestamp is more than DEFAULT_MAX_TIP_AGE
    /// (86400 s) before `wall_clock`; the age is signed, so a tip exactly
    /// 86400 s behind is synced. A tip dated more than MAX_FUTURE_BLOCK_TIME
    /// (7200 s) after `wall_clock` is not synced (Core refuses such a header
    /// against its adjusted time); a tip up to 7200 s ahead is.
    /// Reference: dogecoin/src/validation.cpp IsInitialBlockDownload,
    /// dogecoin/src/validation.h DEFAULT_MAX_TIP_AGE = 24 * 60 * 60.
    static bool synced_at(int64_t wall_clock, uint32_t tip_time) {
        return int64_t{tip_time} <= wall_clock + MAX_FUTURE_BLOCK_TIME
            && wall_clock - int64_t{tip_time} <= int64_t{core::coin::DEFAULT_MAX_TIP_AGE};
    }

    /// Whether the chain is synced: synced_at(wall clock, tip timestamp).
    bool is_synced() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull()) return false;
        auto it = m_headers.find(m_tip);
        if (it == m_headers.end()) return false;
        const int64_t wall_clock = static_cast<int64_t>(std::time(nullptr));
        const uint32_t tip_time = it->second.header.m_timestamp;
        const bool synced = synced_at(wall_clock, tip_time);
        // Log state changes (throttled via static)
        static bool s_last_synced = false;
        if (synced != s_last_synced) {
            LOG_INFO << "[EMB-DOGE] Sync state changed: synced=" << synced
                     << " tip_age=" << (wall_clock - int64_t{tip_time}) << "s height=" << m_tip_height;
            s_last_synced = synced;
        }
        return synced;
    }

    /// Get params (for external difficulty validation tests).
    const DOGEChainParams& params() const { return m_params; }

    /// Register a callback fired when the chain tip changes (reorg or equal-work switch).
    /// Signature: void(old_tip_hash, old_height, new_tip_hash, new_height)
    using TipChangedCallback = std::function<void(const uint256&, uint32_t, const uint256&, uint32_t)>;
    void set_on_tip_changed(TipChangedCallback cb) { m_on_tip_changed = std::move(cb); }

private:
    /// Add a single header (caller holds mutex). `pow_checked`: header_pow's
    /// answer, computed outside the mutex (add_headers); null: computed here.
    /// `work_checked`: the batch's work was judged against the floor.
    bool add_header_internal(const BlockHeaderType& header, const CAuxPow<>* proof = nullptr,
                             const uint256* pow_checked = nullptr, bool work_checked = false) {
        // Compute hashes
        uint256 bhash = block_hash(header);
        
        // Skip if already known
        if (m_headers.count(bhash))
            return false;

        // Genesis block special case: accept if it matches known genesis
        if (header.m_previous_block.IsNull()) {
            if (bhash != m_params.genesis_hash)
                return false; // wrong genesis
            // The genesis header is accepted only while the store has no tip
            // (the check is on the tip, not on the entries).
            if (!m_tip.IsNull())
                return false;
            
            IndexEntry entry;
            entry.header = header;
            entry.block_hash = bhash;
            entry.hash = scrypt_hash(header);
            entry.height = 0;
            entry.chain_work = get_block_proof(header.m_bits);
            entry.prev_hash = uint256::ZERO;
            entry.status = HEADER_VALID_CHAIN;

            m_headers[bhash] = entry;
            m_height_index[0] = bhash;
            m_tip = bhash;
            m_tip_height = 0;
            m_best_work = entry.chain_work;
            persist_header(entry);
            return true;
        }

        // Must connect to an existing header
        auto prev_it = m_headers.find(header.m_previous_block);
        if (prev_it == m_headers.end())
            return false; // orphan — not connected

        const auto& prev = prev_it->second;
        uint32_t new_height = prev.height + 1;

        // A pinned checkpoint's height takes only the checkpoint's block.
        for (const auto& [pin_height, pin_hash] : m_pins) {
            // A header that forks below a stored checkpoint is refused.
            if (new_height < pin_height && m_headers.count(pin_hash)) {
                LOG_DEBUG_COIND << "[EMB-DOGE] REJECT header at height " << new_height
                                << ": forks below the checkpoint at " << pin_height;
                return false;
            }
            if (new_height == pin_height && bhash != pin_hash) {
                LOG_WARNING << "[EMB-DOGE] REJECT header at the checkpoint height " << new_height
                            << ": hash=" << bhash.GetHex().substr(0, 16)
                            << " checkpoint=" << pin_hash.GetHex().substr(0, 16);
                return false;
            }
        }

        // Dogecoin Core ContextualCheckBlockHeader (validation.cpp): after
        // merge-mining activation a legacy block is refused (late-legacy),
        // and before it an AuxPoW block is refused (early-auxpow). IsLegacy:
        // version 1, or version 2 with chain id 0.
        const int32_t version = static_cast<int32_t>(header.m_version);
        const bool is_legacy = version == 1 || (version == 2 && (version >> 16) == 0);
        const bool flagged = is_auxpow_version(version);
        if (m_params.is_auxpow(new_height)) {
            if (is_legacy) {
                LOG_WARNING << "[EMB-DOGE] REJECT late-legacy header at h=" << new_height;
                return false;
            }
        } else if (flagged) {
            LOG_WARNING << "[EMB-DOGE] REJECT early-auxpow header at h=" << new_height;
            return false;
        }

        // The time rules, and the work rule for a header that comes alone,
        // before its proof of work.
        if (const char* why = core::coin::header_time_refusal(header, prev, m_headers, m_clock())) {
            LOG_DEBUG_COIND << "[EMB-DOGE] REJECT " << why << " header at h=" << new_height
                            << ": time=" << header.m_timestamp;
            return false;
        }
        if (!work_checked && prev.chain_work + get_block_proof(header.m_bits) < work_floor()) {
            LOG_DEBUG_COIND << "[EMB-DOGE] REJECT low-work header at h=" << new_height;
            return false;
        }

        const std::optional<uint256> pow_hash = pow_checked
            ? std::optional<uint256>(*pow_checked)
            : header_pow(header, proof, new_height, m_require_auxpow_proof);
        if (!pow_hash)
            return false;

        // Validate difficulty
        if (!validate_difficulty(header, new_height))
            return false;

        // Build index entry
        IndexEntry entry;
        entry.header = header;
        entry.block_hash = bhash;
        entry.hash = *pow_hash;
        entry.height = new_height;
        entry.chain_work = prev.chain_work + get_block_proof(header.m_bits);
        entry.prev_hash = header.m_previous_block;
        entry.status = HEADER_VALID_CHAIN;

        m_headers[bhash] = entry;
        persist_header(entry);

        // Update tip if this chain has more work, or equal-work competing block
        // at the same height (peer represents network consensus).
        bool dominated    = entry.chain_work > m_best_work;
        bool equal_at_tip = entry.chain_work == m_best_work
                         && new_height == m_tip_height
                         && bhash != m_tip;
        if (dominated || equal_at_tip) {
            uint32_t old_height = m_tip_height;
            uint256  old_tip    = m_tip;
            m_best_work = entry.chain_work;
            m_tip = bhash;
            m_tip_height = new_height;
            // Incremental height index update: if this header extends the
            // previous tip (common case during sync), just add one entry.
            // Only do a full rebuild on reorgs (tip changed branch).
            if (new_height == old_height + 1 && entry.prev_hash == m_height_index[old_height]) {
                m_height_index[new_height] = bhash;
            } else {
                rebuild_height_index(bhash);
                if (equal_at_tip) {
                    LOG_WARNING << "[EMB-DOGE] EQUAL-WORK REORG at height " << new_height
                                << ": old_tip=" << old_tip.GetHex().substr(0, 16)
                                << " new_tip=" << bhash.GetHex().substr(0, 16);
                } else if (new_height <= old_height && old_height > 0) {
                    LOG_WARNING << "[EMB-DOGE] REORG detected: old_height=" << old_height
                                << " new_height=" << new_height << " hash=" << bhash.GetHex().substr(0, 16);
                }
            }
            // Defer reorg callback — will fire AFTER mutex is released by caller.
            m_pending_tip_change.fired = true;
            m_pending_tip_change.old_tip = old_tip;
            m_pending_tip_change.old_height = old_height;
            m_pending_tip_change.new_tip = bhash;
            m_pending_tip_change.new_height = new_height;
        }

        return true;
    }

    /// The proof of work of a header at `new_height`; the hash to store with
    /// it, or nullopt when it fails (logged). Takes no lock: it reads the
    /// parameters only.
    std::optional<uint256> header_pow(const BlockHeaderType& header, const CAuxPow<>* proof,
                                      uint32_t new_height, bool require_proof) const {
        // Proof of work (Dogecoin Core CheckAuxPowProofOfWork):
        //   - a header without the AuxPoW flag meets its own bits (scrypt);
        //   - a flagged header's work is on its parent, demonstrated by its
        //     AuxPoW proof, which comes with the header in its own message
        //     (Core AcceptBlockHeader checks the copy it was given). The chain
        //     stores only the 80-byte base header; the proof is checked here
        //     (CAuxPow::check), off the io thread, and a flagged header given
        //     no proof, or one that fails, is refused. m_require_auxpow_proof
        //     is on in production and off only in tests not exercising it.
        const bool flagged = is_auxpow_version(static_cast<int32_t>(header.m_version));
        if (flagged && m_params.is_auxpow(new_height)) {
            if (require_proof) {
                std::optional<std::string> why = proof
                    ? check_auxpow_header(header, proof, auxpow_rules(m_params))
                    : std::optional<std::string>("no AuxPoW proof came with this header");
                if (why) {
                    LOG_WARNING << "[EMB-DOGE] REJECT flagged header at h=" << new_height << ": " << *why;
                    return std::nullopt;
                }
            }
            return block_hash(header);
        }
        const uint256 h = scrypt_hash(header);
        if (!check_pow(h, header.m_bits, m_params.pow_limit))
            return std::nullopt;
        return h;
    }

    /// The least chain work a stored branch may end with (0: none). Caller
    /// holds the mutex.
    uint256 work_floor() const {
        const auto tip = m_headers.find(m_tip);
        // Min-difficulty networks: the tip's own work can be tiny, and a
        // real chain switch may end below a 144-block floor.
        if (tip == m_headers.end() || tip->second.header.m_bits == 0 || m_params.allow_min_difficulty)
            return uint256();
        // The pinned total counts from genesis; a chain rooted at a checkpoint
        // counts from there. A re-rooted chain may keep a genesis entry.
        const bool genesis_root = m_height_index.count(0) != 0
            && m_height_index.size() == static_cast<size_t>(m_tip_height) + 1;
        const uint256 min_work = genesis_root ? m_params.min_chain_work : uint256();
        return core::coin::header_work_floor(m_best_work, get_block_proof(tip->second.header.m_bits), min_work);
    }

    /// Where a linked batch's headers to store end: those from `first` on, not
    /// stored yet, on a branch with enough work (core/coin/header_work_floor.hpp);
    /// `first` itself when there are none. Sets `first`, the height `base` it
    /// connects at and `require_proof` before any proof is asked for. The claims
    /// are proven outside the mutex, which this takes only to read the chain;
    /// the proofs of the rest are checked as they are stored.
    template <class PowOk>
    size_t worked_range(const std::vector<BlockHeaderType>& headers, const std::vector<uint256>& hashes,
                        size_t linked, PowOk&& pow_ok, size_t& first, uint32_t& base, bool& require_proof) {
        uint256 parent_work, floor;
        bool start = false;   // the genesis header of an empty chain
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            require_proof = m_require_auxpow_proof;
            first = 0;
            while (first < linked && m_headers.count(hashes[first]))
                ++first;
            if (first == linked)
                return linked;
            const uint256& parent = headers[first].m_previous_block;
            if (parent.IsNull()) {
                start = m_tip.IsNull() && hashes[first] == m_params.genesis_hash;
                if (!start)
                    return first;
            } else {
                const auto it = m_headers.find(parent);
                if (it == m_headers.end())
                    return first;
                parent_work = it->second.chain_work;
                base = it->second.height + 1;
            }
            floor = work_floor();
        }
        if (!start) {
            const auto hash_of = [&](const BlockHeaderType& h) -> const uint256& {
                return hashes[&h - headers.data()];
            };
            const auto proof_of = [](const BlockHeaderType& h) { return get_block_proof(h.m_bits); };
            core::coin::HeaderBatchWork<std::vector<BlockHeaderType>> gate(headers, floor);
            if (!gate.allows(first, parent_work, hash_of, proof_of, pow_ok)) {
                std::lock_guard<std::mutex> lock(m_mutex);
                if (++m_low_work_batches <= 3 || m_low_work_batches % 1000 == 0)
                    LOG_INFO << "[EMB-DOGE] " << headers.size() << " headers from a peer: a branch has too little"
                             << " work to be stored (" << m_low_work_batches << " such batches)";
                return first;
            }
        }
        return linked;
    }

    /// Whether the target of `bits` lies between those of `lo` and `hi`.
    static bool bits_between(uint32_t lo, uint32_t bits, uint32_t hi) {
        uint256 l, t, h;
        l.SetCompact(lo);
        t.SetCompact(bits);
        h.SetCompact(hi);
        return l <= t && t <= h;
    }

    /// Validate DOGE difficulty using DigiShield v3 (or pre-DigiShield for early blocks).
    bool validate_difficulty(const BlockHeaderType& header, uint32_t new_height) {
        if (new_height < 2) return true;

        // Skip validation after checkpoint until we have enough ancestor headers
        if (m_params.fast_start_checkpoint.has_value()) {
            uint32_t cp_h = m_params.fast_start_checkpoint->height;
            if (new_height > cp_h && new_height < cp_h + 250)
                return true; // trust first 250 blocks after checkpoint
        }
        if (m_headers.size() < 250)
            return true; // not enough history yet

        auto prev_it = m_headers.find(header.m_previous_block);
        if (prev_it == m_headers.end()) return false;
        const auto& prev = prev_it->second;
        if (prev.header.m_bits == 0)
            return true;   // a checkpoint root without its header: nothing to compare with

        // DigiShield: retarget every block using previous block's data
        if (m_params.is_digishield(new_height)) {
            // For DigiShield, "first_time" is the timestamp of the block
            // one interval before prev (i.e., the grandparent for 1-block interval)
            int64_t first_time = prev.header.m_timestamp - DOGEChainParams::TARGET_SPACING;
            // If we have the grandparent, use its actual timestamp
            if (prev.prev_hash != uint256::ZERO) {
                auto gp_it = m_headers.find(prev.prev_hash);
                if (gp_it == m_headers.end() || gp_it->second.header.m_bits == 0) {
                    // The grandparent is a checkpoint root without its header:
                    // any bits one retarget could give are taken.
                    const int64_t max_span = int64_t{1} << 40;
                    return bits_between(
                        calculate_doge_next_work(prev.header.m_bits, 0, max_span, new_height, m_params),
                        header.m_bits,
                        calculate_doge_next_work(prev.header.m_bits, max_span, 0, new_height, m_params));
                }
                first_time = gp_it->second.header.m_timestamp;
            }
            uint32_t expected = calculate_doge_next_work(
                prev.header.m_bits, prev.header.m_timestamp,
                first_time, new_height, m_params);
            return header.m_bits == expected;
        }

        // Pre-DigiShield: standard retarget every 240 blocks
        int64_t interval = DOGEChainParams::PRE_DIGISHIELD_INTERVAL;
        if ((new_height % interval) != 0)
            return header.m_bits == prev.header.m_bits; // no retarget

        // Select the retarget's first block per Dogecoin Core's
        // GetNextWorkRequired lookback (genesis at the 240 boundary, else
        // new_height-interval-1). Using new_height-interval is off by one and
        // wedged from-genesis sync at the first unclamped boundary (960).
        auto first_entry = get_header_by_height_internal(
            doge_pre_digishield_first_height(new_height));
        if (!first_entry.has_value())
            return true; // can't validate without ancestor

        uint32_t expected = calculate_doge_next_work(
            prev.header.m_bits, prev.header.m_timestamp,
            first_entry->header.m_timestamp, new_height, m_params);
        return header.m_bits == expected;
    }

    /// Internal get_header_by_height (caller holds mutex).
    std::optional<IndexEntry> get_header_by_height_internal(uint32_t h) const {
        auto it = m_height_index.find(h);
        if (it == m_height_index.end()) return std::nullopt;
        auto hit = m_headers.find(it->second);
        if (hit == m_headers.end()) return std::nullopt;
        return hit->second;
    }

    /// Rebuild height index from a new tip back to genesis.
    void rebuild_height_index(const uint256& new_tip) {
        m_height_index.clear();
        uint256 current = new_tip;
        while (!current.IsNull()) {
            auto it = m_headers.find(current);
            if (it == m_headers.end()) break;
            m_height_index[it->second.height] = current;
            current = it->second.prev_hash;
        }
    }

    /// Block locator: exponential backoff from tip (caller holds mutex).
    std::vector<uint256> get_locator_internal() const {
        std::vector<uint256> locator;
        if (m_tip.IsNull()) {
            // Chain is empty — send EMPTY locator so the peer responds with
            // headers starting from genesis (height 0).  If we included the
            // genesis hash, the peer would skip genesis and start from height 1,
            // but height 1's prev_hash wouldn't connect to any stored header.
            return locator;
        }

        int64_t step = 1;
        int64_t h = static_cast<int64_t>(m_tip_height);

        while (h >= 0) {
            auto it = m_height_index.find(static_cast<uint32_t>(h));
            if (it != m_height_index.end())
                locator.push_back(it->second);

            if (h == 0) break;
            h -= step;
            if (h < 0) h = 0;
            if (locator.size() > 10)
                step *= 2;
        }
        return locator;
    }

    // ─── LevelDB persistence ──────────────────────────────────────────────
    // Schema:
    //   "h" + block_hash(32 bytes) → IndexEntry (serialized)
    //   "H" + height(4 bytes BE)   → block_hash(32 bytes)
    //   "tip"                      → block_hash(32 bytes)
    //   "height"                   → uint32_t

    void persist_header(const IndexEntry& entry) {
        if (!m_db || !m_db->is_open()) return;

        auto packed = pack(entry);
        std::vector<uint8_t> data(
            reinterpret_cast<const uint8_t*>(packed.data()),
            reinterpret_cast<const uint8_t*>(packed.data()) + packed.size());

        std::string key = "h";
        key.append(reinterpret_cast<const char*>(entry.block_hash.data()), 32);
        m_db->put(key, data);
    }

    void persist_tip() {
        if (!m_db || !m_db->is_open()) return;

        // Store tip hash
        std::vector<uint8_t> tip_data(m_tip.data(), m_tip.data() + 32);
        m_db->put("tip", tip_data);

        // Store height
        uint32_t h = m_tip_height;
        std::vector<uint8_t> height_data(4);
        height_data[0] = (h >> 24) & 0xFF;
        height_data[1] = (h >> 16) & 0xFF;
        height_data[2] = (h >> 8) & 0xFF;
        height_data[3] = h & 0xFF;
        m_db->put("height", height_data);
    }

    void load_from_db() {
        if (!m_db || !m_db->is_open()) return;

        // Load all headers
        auto keys = m_db->list_keys("h", 10000000);
        int loaded = 0;
        int total_keys = static_cast<int>(keys.size());
        for (auto& key : keys) {
            if (key.size() != 33) continue; // 'h' + 32-byte hash
            std::vector<uint8_t> data;
            if (!m_db->get(key, data)) continue;

            try {
                PackStream ps(data);
                IndexEntry entry;
                ps >> entry;
                m_headers[entry.block_hash] = entry;
                ++loaded;
                if (loaded % 500000 == 0)
                    LOG_INFO << "[EMB-DOGE] load_from_db: " << loaded << "/" << total_keys
                             << " headers (" << (100 * loaded / total_keys) << "%)";
            } catch (...) {
                // skip corrupt entries
            }
        }

        // Load tip
        std::vector<uint8_t> tip_data;
        if (m_db->get("tip", tip_data) && tip_data.size() == 32) {
            memcpy(m_tip.data(), tip_data.data(), 32);
            auto it = m_headers.find(m_tip);
            if (it != m_headers.end()) {
                m_tip_height = it->second.height;
                m_best_work = it->second.chain_work;
                rebuild_height_index(m_tip);
            } else {
                m_tip.SetNull();
            }
        }
    }

    // ─── State ────────────────────────────────────────────────────────────

    DOGEChainParams m_params;
    std::string    m_db_path;
    StoreFds::Share m_store_share{0, false};   // set_store_share; 0: unset

    mutable std::mutex m_mutex;

    std::map<uint256, IndexEntry>  m_headers;       // block_hash → entry
    std::function<int64_t()>       m_clock = [] { return static_cast<int64_t>(std::time(nullptr)); };
    uint64_t                       m_low_work_batches{0};
    std::map<uint32_t, uint256>    m_height_index;  // height → block_hash (best chain only)

    uint256    m_tip;                                // best chain tip hash
    uint32_t   m_tip_height{0};
    uint256    m_best_work;

    // Peer-reported tip heights: batch sizing and the progress line only.
    core::coin::PeerHeightGate m_peer_heights;

    // Pinned checkpoints (height, hash): a header at the height must be it.
    std::vector<std::pair<uint32_t, uint256>> m_pins;

    void pin_checkpoint_locked(uint32_t height, const uint256& hash) {
        if (std::find(m_pins.begin(), m_pins.end(), std::make_pair(height, hash)) == m_pins.end())
            m_pins.emplace_back(height, hash);
        auto at = m_height_index.find(height);
        if (at != m_height_index.end() && at->second != hash) {
            LOG_ERROR << "[EMB-DOGE] The header chain holds " << at->second.GetHex().substr(0, 16)
                      << " at the checkpoint height " << height << ", not the checkpoint "
                      << hash.GetHex().substr(0, 16) << ": it and its descendants are dropped";
            drop_branches_locked({at->second});
        }
    }

    /// Drop `roots` and every descendant from the index and the store; a tip
    /// among them moves to its nearest remaining ancestor.
    void drop_branches_locked(const std::set<uint256>& roots) {
        if (roots.empty())
            return;
        std::vector<std::pair<uint32_t, uint256>> by_height;
        by_height.reserve(m_headers.size());
        for (const auto& [h, e] : m_headers)
            by_height.emplace_back(e.height, h);
        std::sort(by_height.begin(), by_height.end());
        std::set<uint256> bad;
        for (const auto& [height, h] : by_height) {
            const auto& e = m_headers.at(h);
            if (roots.count(h) || bad.count(e.prev_hash))
                bad.insert(h);
        }
        uint256 tip = m_tip;
        while (!tip.IsNull() && bad.count(tip)) {
            auto it = m_headers.find(tip);
            tip = it == m_headers.end() ? uint256() : it->second.prev_hash;
        }
        for (const auto& h : bad) {
            m_headers.erase(h);
            if (m_db && m_db->is_open()) {
                std::string key = "h";
                key.append(reinterpret_cast<const char*>(h.data()), 32);
                m_db->remove(key);
            }
        }
        m_tip = tip;
        if (auto it = m_headers.find(m_tip); it != m_headers.end()) {
            m_tip_height = it->second.height;
            m_best_work = it->second.chain_work;
        } else {
            m_tip.SetNull();
            m_tip_height = 0;
            m_best_work = uint256();
        }
        rebuild_height_index(m_tip);
        persist_tip();
        LOG_WARNING << "[EMB-DOGE] Dropped " << bad.size() << " headers; tip h=" << m_tip_height;
    }

    bool m_require_auxpow_proof{true};  // a flagged header needs its AuxPoW proof

    // The store format this build writes. A store from an older format kept
    // base headers that were accepted before their AuxPoW proof was checked,
    // and they cannot be re-checked (the proof is not stored). At load, before
    // any checkpoint is applied, every stored header ('h') is dropped once and
    // the format marker written; the root the startup path applies next (the
    // parameters' fast-start checkpoint in init, or main_ltc's
    // set_dynamic_checkpoint, or genesis) re-seeds the chain, and the headers
    // above it are fetched again with their proofs checked. The hash schedule
    // ('H') below the checkpoint is kept (pinned by the checkpoint hash).
    static constexpr uint32_t STORE_FORMAT = 2;

    void maybe_reroot_locked() {
        if (!m_db || !m_db->is_open())
            return;
        uint32_t fmt = 0;
        std::vector<uint8_t> v;
        if (m_db->get("fmt", v) && v.size() == 4)
            fmt = (uint32_t(v[0]) << 24) | (uint32_t(v[1]) << 16) | (uint32_t(v[2]) << 8) | v[3];
        if (fmt >= STORE_FORMAT)
            return;
        const size_t dropped = m_headers.size();
        if (dropped > 0) {
            LOG_WARNING << "[EMB-DOGE] Header store format " << fmt << " < " << STORE_FORMAT
                        << ": dropping the " << dropped << " stored headers once; the chain is re-seeded"
                        << " at its root and the headers above it fetched again with their AuxPoW proofs checked";
            for (const auto& [h, e] : m_headers) {
                std::string key = "h";
                key.append(reinterpret_cast<const char*>(h.data()), 32);
                m_db->remove(key);
            }
            m_headers.clear();
            m_height_index.clear();
            m_tip.SetNull();
            m_tip_height = 0;
            m_best_work = uint256();
            m_db->remove("tip");
            m_db->remove("height");
        }
        const uint32_t f = STORE_FORMAT;
        m_db->put("fmt", std::vector<uint8_t>{uint8_t(f >> 24), uint8_t(f >> 16), uint8_t(f >> 8), uint8_t(f)});
    }


    uint32_t bounded_peer_tip_locked() const {
        uint64_t tip_time = 0;
        if (auto it = m_headers.find(m_tip); it != m_headers.end())
            tip_time = it->second.header.m_timestamp;
        return m_peer_heights.bounded(m_tip_height, tip_time, static_cast<uint64_t>(std::time(nullptr)),
                                      static_cast<uint64_t>(DOGEChainParams::TARGET_SPACING));
    }

    std::unique_ptr<core::LevelDBStore> m_db;

    /// Callback fired on tip change (reorg / equal-work switch).
    TipChangedCallback m_on_tip_changed;

    /// Deferred tip change — fired OUTSIDE mutex to avoid deadlock.
    struct PendingTipChange {
        bool fired{false};
        uint256 old_tip, new_tip;
        uint32_t old_height{0}, new_height{0};
    };
    PendingTipChange m_pending_tip_change;
};

/// The DOGE network's genesis header (Dogecoin Core chainparams.cpp
/// CreateGenesisBlock: merkle 5b2a3f53..., version 1, bits 0x1e0ffff0).
inline BlockHeaderType doge_genesis_header(bool testnet, bool testnet4alpha)
{
    BlockHeaderType g;
    g.m_previous_block.SetNull();
    g.m_version = 1;
    g.m_merkle_root.SetHex("5b2a3f53f605d62c53e62932dac6925e3d74afa5a4b459745c36d42d0ed26a69");
    g.m_bits = 0x1e0ffff0;
    if (testnet4alpha) {
        g.m_timestamp = 1737907200;
        g.m_nonce = 1812121;
    } else if (testnet) {
        g.m_timestamp = 1391503289;
        g.m_nonce = 997879;
    } else {
        g.m_timestamp = 1386325540;
        g.m_nonce = 99943;
    }
    return g;
}

/// main_ltc's and main_dgb's start of the DOGE header chain after init()
/// (which loaded the store and, on an older store format, dropped its
/// headers): the checkpoint "HEIGHT:HASH" applied (pinned; seeded as the root
/// when above the tip), then `genesis` when the chain is still empty.
inline void start_doge_chain(HeaderChain& chain, const std::string& checkpoint, const BlockHeaderType& genesis)
{
    if (!checkpoint.empty()) {
        const auto colon = checkpoint.find(':');
        if (colon != std::string::npos) {
            uint256 cp_hash;
            cp_hash.SetHex(checkpoint.substr(colon + 1));
            if (!cp_hash.IsNull())
                chain.set_dynamic_checkpoint(static_cast<uint32_t>(std::stoul(checkpoint.substr(0, colon))), cp_hash);
        }
    }
    if (chain.size() == 0) {
        if (chain.add_header(genesis))
            LOG_INFO << "[DOGE] HeaderChain: genesis block seeded (height 0)";
        else
            LOG_WARNING << "[DOGE] HeaderChain: genesis seed rejected — wrong genesis hash?";
    } else {
        LOG_INFO << "DOGE HeaderChain: " << chain.size() << " headers (height=" << chain.height() << ")";
    }
}

} // namespace coin
} // namespace doge