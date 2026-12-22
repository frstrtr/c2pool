// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// LTC Header Chain — Phase 1
///
/// Validated header-only chain for Litecoin, implementing headers-first
/// sync from P2P peers. Tracks chain tip, height, and cumulative work.
/// Persistence via LevelDB for fast restarts.

#include "block.hpp"
#include <impl/bitcoin_family/coin/chain_params.hpp>
#include <core/coin/utxo.hpp>  // DEFAULT_MAX_TIP_AGE

#include <core/uint256.hpp>
#include <core/leveldb_store.hpp>
#include <core/log.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>
#include <core/pow.hpp>
#include <core/coin/header_time_rules.hpp>
#include <core/coin/header_work_floor.hpp>
#include <core/coin/peer_height_gate.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <ctime>
#include <map>
#include <mutex>
#include <limits>
#include <optional>
#include <set>
#include <thread>
#include <utility>
#include <functional>
#include <iomanip>
#include <string>
#include <vector>

namespace ltc {
namespace coin {

// ─── Index Entry ────────────────────────────────────────────────────────────

/// Status flags for header validation state
enum HeaderStatus : uint32_t {
    HEADER_VALID_UNKNOWN  = 0,
    HEADER_VALID_HEADER   = 1,  // Header parsed and PoW valid
    HEADER_VALID_TREE     = 2,  // Connected to genesis via prev_hash chain
    HEADER_VALID_CHAIN    = 3,  // Difficulty validated
};

/// A validated header with chain metadata.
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

// ─── LTC Chain Parameters ───────────────────────────────────────────────────

// LTCChainParams is now an alias for the generic bitcoin_family::coin::ChainParams.
// The PoW function, block hash function, and all constants are injected at construction.
using LTCChainParams = bitcoin_family::coin::ChainParams;

// LTC-specific factory functions for creating ChainParams with scrypt PoW.
inline LTCChainParams make_ltc_chain_params_mainnet() {
    LTCChainParams p;
    p.target_timespan = 302400;     // 3.5 days
    p.target_spacing  = 150;        // 2.5 minutes
    p.allow_min_difficulty = false;
    p.no_retargeting = false;
    p.pow_limit.SetHex("00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    p.genesis_hash.SetHex("12a765e31ffd4059bada1e25190f6e98c99d9714d334efa41a195a7e7e04bfe2");
    // MWEB (LIP-0002/3/4): nStartHeight 2217600, active from 2217600 + 6 x 8064.
    // Block 2265984 is the first mainnet block whose last tx is a HogEx.
    p.mweb_activation_height = 2265984;
    p.halving_interval = 840000;
    p.initial_subsidy = 5000000000ULL;
    p.pow_func = core::pow::scrypt;
    p.block_hash_func = core::pow::sha256d;
    return p;
}

inline LTCChainParams make_ltc_chain_params_testnet() {
    LTCChainParams p;
    p.target_timespan = 302400;
    p.target_spacing  = 150;
    p.allow_min_difficulty = true;
    p.no_retargeting = false;
    p.pow_limit.SetHex("00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    p.genesis_hash.SetHex("4966625a4b2851d9fdee139e56211a0d88575f59ed816ff5e6a63deb4e3e29a0");
    // MWEB: nStartHeight 2209536, active from 2209536 + 3 x 2016. Block 2215584
    // is the first testnet4 block whose last tx is a HogEx.
    p.mweb_activation_height = 2215584;
    p.halving_interval = 840000;
    p.initial_subsidy = 5000000000ULL;
    p.pow_func = core::pow::scrypt;
    p.block_hash_func = core::pow::sha256d;
    return p;
}

// ─── PoW Functions ──────────────────────────────────────────────────────────

/// Compute PoW hash of an 80-byte block header using the coin's PoW function.
/// For LTC: scrypt, for Dash: X11, for BTC: SHA256d.
inline uint256 pow_hash(const BlockHeaderType& header, const core::PowFunc& pow_func) {
    auto packed = pack(header);
    auto sp = std::span<const unsigned char>(
        reinterpret_cast<const unsigned char*>(packed.data()), packed.size());
    return pow_func(sp);
}

/// Compute SHA256d hash of an 80-byte block header (block identification).
/// This is the "real" block hash used for getdata/inv/prev_block references.
/// Same for all Bitcoin-family coins.
inline uint256 block_hash(const BlockHeaderType& header) {
    auto packed = pack(header);
    return Hash(packed.get_span());
}

// Legacy alias — callers that used scrypt_hash() now use pow_hash() with scrypt func.
inline uint256 scrypt_hash(const BlockHeaderType& header) {
    return pow_hash(header, core::pow::scrypt);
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

/// Core retarget calculation: adjust difficulty based on actual vs target timespan.
inline uint32_t calculate_next_work_required(
    uint32_t tip_bits,
    int64_t tip_time,
    int64_t first_block_time,
    const bitcoin_family::coin::ChainParams& params)
{
    if (params.no_retargeting)
        return tip_bits;

    int64_t actual_timespan = tip_time - first_block_time;

    // Clamp to [timespan/4, timespan*4]
    if (actual_timespan < params.target_timespan / 4)
        actual_timespan = params.target_timespan / 4;
    if (actual_timespan > params.target_timespan * 4)
        actual_timespan = params.target_timespan * 4;

    // Retarget
    uint256 bn_new;
    bn_new.SetCompact(tip_bits);
    const uint256 bn_pow_limit = params.pow_limit;

    // Litecoin: intermediate uint256 can overflow by 1 bit
    bool shift = bn_new.bits() > bn_pow_limit.bits() - 1;
    if (shift)
        bn_new >>= 1;
    bn_new *= static_cast<uint32_t>(actual_timespan);
    bn_new /= uint256(static_cast<uint64_t>(params.target_timespan));
    if (shift)
        bn_new <<= 1;

    if (bn_new > bn_pow_limit)
        bn_new = bn_pow_limit;

    return bn_new.GetCompact();
}

/// Calculate next work required at a given height.
/// @param get_ancestor  Function to look up ancestor header by height.
/// @param tip_height    Height of the current tip (the block we're building on).
/// @param tip_bits      nBits of the current tip.
/// @param tip_time      Timestamp of the current tip.
/// @param new_time      Timestamp of the new block being validated.
/// @param params        Chain parameters.
inline uint32_t get_next_work_required(
    std::function<std::optional<IndexEntry>(uint32_t)> get_ancestor,
    uint32_t tip_height,
    uint32_t tip_bits,
    uint32_t tip_time,
    uint32_t new_time,
    const bitcoin_family::coin::ChainParams& params)
{
    uint256 pow_limit_compact;
    pow_limit_compact = params.pow_limit;
    uint32_t pow_limit_bits = pow_limit_compact.GetCompact();

    // Next block height
    uint32_t new_height = tip_height + 1;
    int64_t interval = params.difficulty_adjustment_interval();

    // Only change once per difficulty adjustment interval
    if (new_height % interval != 0) {
        if (params.allow_min_difficulty) {
            // Testnet special rule: if >2x target spacing since last block,
            // allow min-difficulty block.
            if (static_cast<int64_t>(new_time) > static_cast<int64_t>(tip_time) + params.target_spacing * 2)
                return pow_limit_bits;
            
            // Return the last non-special-min-difficulty-rules-block
            uint32_t h = tip_height;
            uint32_t last_bits = tip_bits;
            while (h > 0 && (h % interval) != 0 && last_bits == pow_limit_bits) {
                auto ancestor = get_ancestor(h - 1);
                if (!ancestor) break;
                last_bits = ancestor->header.m_bits;
                h--;
            }
            return last_bits;
        }
        return tip_bits;
    }

    if (params.no_retargeting)
        return tip_bits;

    // Go back the full period unless it's the first retarget after genesis.
    // Code courtesy of Art Forz (Litecoin fix for 51% attack difficulty manipulation).
    int64_t blocks_to_go_back = interval - 1;
    if (new_height != interval)
        blocks_to_go_back = interval;

    // Get the first block of the retarget period
    uint32_t first_height = static_cast<uint32_t>(tip_height - blocks_to_go_back);
    auto first_entry = get_ancestor(first_height);
    if (!first_entry)
        return tip_bits; // shouldn't happen for a connected chain

    int64_t first_time = first_entry->header.m_timestamp;

    return ltc::coin::calculate_next_work_required(tip_bits, tip_time, first_time, params);
}

// ─── HeaderChain ────────────────────────────────────────────────────────────

class HeaderChain {
public:
    HeaderChain(const LTCChainParams& params, const std::string& db_path = "")
        : m_params(params)
        , m_db_path(db_path)
    {
    }

    ~HeaderChain() = default;

    // Disable copy
    HeaderChain(const HeaderChain&) = delete;
    HeaderChain& operator=(const HeaderChain&) = delete;

    /// Initialize: open LevelDB (if path given), load persisted state.
    /// Returns false if LevelDB open fails.
    bool init() {
        LOG_INFO << "[EMB-LTC] HeaderChain::init() db_path=" << (m_db_path.empty() ? "(in-memory)" : m_db_path)
                 << " genesis=" << m_params.genesis_hash.GetHex().substr(0, 16) << "..."
                 << " pow_limit=" << m_params.pow_limit.GetHex().substr(0, 16) << "..."
                 << " timespan=" << m_params.target_timespan << "s spacing=" << m_params.target_spacing << "s"
                 << " allow_min_diff=" << m_params.allow_min_difficulty;
        if (!m_db_path.empty()) {
            core::LevelDBOptions opts;
            opts.write_buffer_size = 2 * 1024 * 1024;  // 2MB
            opts.block_cache_size = 4 * 1024 * 1024;    // 4MB
            m_db = std::make_unique<core::LevelDBStore>(m_db_path, opts);
            if (!m_db->open()) {
                LOG_WARNING << "[EMB-LTC] HeaderChain LevelDB open FAILED at " << m_db_path;
                return false;
            }
            LOG_INFO << "[EMB-LTC] HeaderChain LevelDB opened at " << m_db_path;
            load_from_db();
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

    /// The lowest height the best chain holds a header for: 0 from genesis,
    /// else the fast-start checkpoint it is rooted at (nothing below it).
    /// Read-only (doge::coin::HeaderChain has the same accessor).
    uint32_t lowest_height() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_height_index.empty() ? 0 : m_height_index.begin()->first;
    }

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

    /// The nBits a block on top of `prev_hash` must carry at `block_time`
    /// (Litecoin Core GetNextWorkRequired(pindexPrev, pblock), as
    /// get_next_work_required ports it) for any `prev_hash` on our best
    /// chain, not only the tip. nullopt when `prev_hash` is unknown, off the
    /// best chain, a fast-start anchor without a header, or any header the
    /// rule reads is missing (a retarget window or a testnet min-difficulty
    /// walk reaching below an anchor): get_next_work_required would fall back
    /// to the parent's bits or powLimit there, which is no network target to
    /// check against. Share-chain head scoring uses it (never share validity).
    /// `max_depth` bounds how far below our tip the parent may be (0: the
    /// parent is the tip): head scoring passes a small bound, since an old
    /// best-chain parent answers its own, possibly far easier, historic bits.
    std::optional<uint32_t> expected_bits_after(
        const uint256& prev_hash, int64_t block_time,
        uint32_t max_depth = std::numeric_limits<uint32_t>::max()) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_headers.find(prev_hash);
        if (it == m_headers.end()) return std::nullopt;
        const IndexEntry& prev = it->second;
        const uint32_t h = prev.height;
        auto at = m_height_index.find(h);
        if (at == m_height_index.end() || at->second != prev_hash) return std::nullopt;
        if (m_tip_height < h || m_tip_height - h > max_depth) return std::nullopt;
        if (prev.header.m_bits == 0) return std::nullopt;   // fast-start anchor: no header

        const int64_t interval = m_params.difficulty_adjustment_interval();
        const uint32_t new_height = h + 1;
        if (interval <= 0) return std::nullopt;
        auto real_header_at = [this](uint32_t hh) {
            auto e = get_header_by_height_internal(hh);
            return e && e->header.m_bits != 0;
        };
        if (new_height % interval == 0) {
            if (!m_params.no_retargeting) {
                // Litecoin: the full interval back, interval-1 only for the
                // first retarget after genesis (Art Forz's fix).
                const uint32_t back = (static_cast<int64_t>(new_height) == interval)
                    ? static_cast<uint32_t>(interval - 1) : static_cast<uint32_t>(interval);
                if (h < back || !real_header_at(h - back)) return std::nullopt;
            }
        } else if (m_params.allow_min_difficulty
                   && block_time <= static_cast<int64_t>(prev.header.m_timestamp) + m_params.target_spacing * 2) {
            // Testnet: the last block not at the min-difficulty limit, walked
            // back to the retarget boundary; every header on the way is read.
            uint256 limit = m_params.pow_limit;
            const uint32_t limit_bits = limit.GetCompact();
            uint32_t hh = h;
            uint32_t bits = prev.header.m_bits;
            while (hh > 0 && (hh % interval) != 0 && bits == limit_bits) {
                auto a = get_header_by_height_internal(hh - 1);
                if (!a || a->header.m_bits == 0) return std::nullopt;
                bits = a->header.m_bits;
                --hh;
            }
        }
        auto get_ancestor = [this](uint32_t hh) -> std::optional<IndexEntry> {
            return this->get_header_by_height_internal(hh);
        };
        return get_next_work_required(get_ancestor, h, prev.header.m_bits, prev.header.m_timestamp,
                                      static_cast<uint32_t>(block_time), m_params);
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

    /// Add a single header. Returns true if accepted (new + valid).
    bool add_header(const BlockHeaderType& header) {
        PendingTipChange ptc;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            bool ok = add_header_internal(header);
            if (ok) {
                persist_tip();
                LOG_INFO << "[EMB-LTC] Single header accepted: height=" << m_tip_height
                         << " hash=" << m_tip.GetHex().substr(0, 16) << "..."
                         << " bits=0x" << std::hex << header.m_bits << std::dec
                         << " ts=" << header.m_timestamp;
            }
            ptc = m_pending_tip_change;
            m_pending_tip_change.fired = false;
            if (!ok) return false;
        }
        // Fire tip-changed callback OUTSIDE the mutex to avoid deadlock
        if (ptc.fired && m_on_tip_changed)
            m_on_tip_changed(ptc.old_tip, ptc.old_height, ptc.new_tip, ptc.new_height);
        return true;
    }

    /// Would `header` pass add_header's checks: it connects to a known
    /// header, its PoW meets its bits, and its bits are the expected
    /// difficulty? Nothing is stored. Screens announced headers (compact
    /// blocks) before acting on them; the scrypt runs outside the lock.
    bool check_header(const BlockHeaderType& header) const {
        uint32_t new_height = 0;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto prev_it = m_headers.find(header.m_previous_block);
            if (prev_it == m_headers.end())
                return false;
            new_height = prev_it->second.height + 1;
        }
        if (!check_pow(pow_hash(header, m_params.pow_func), header.m_bits, m_params.pow_limit))
            return false;
        std::lock_guard<std::mutex> lock(m_mutex);
        return validate_difficulty(header, new_height);
    }

    /// A network tip height a peer reported (its version message). It
    /// switches no check: every header above the checkpoint has its PoW
    /// verified whatever a peer claims. It only sizes the header batches
    /// and the sync progress line (core::coin::PeerHeightGate).
    void set_peer_tip_height(uint32_t height) { m_peer_heights.report(height); }

    /// The peers' reported height: the median of the last reports, at most
    /// what the chain can have grown to since our best-work tip.
    uint32_t peer_tip_height() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return bounded_peer_tip_locked();
    }

    /// Dynamically seed a checkpoint at runtime (e.g., from RPC getblockhash).
    /// Only applied if the chain is still at or below the hardcoded checkpoint.
    /// This allows an accessible daemon to provide a more recent starting point.
    /// Pin a checkpoint without seeding the chain from it (a header chain
    /// from genesis, the full UTXO set's): a header at its height must be it.
    void pin_checkpoint(uint32_t height, const uint256& hash) {
        std::lock_guard<std::mutex> lock(m_mutex);
        pin_checkpoint_locked(height, hash);
    }

    /// The checkpoint is pinned whether or not it seeds the chain: a header
    /// at its height must be it (pin_checkpoint_locked).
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
    /// A batch whose last header is known has nothing new (its headers are
    /// that header's ancestors) and returns at once; a sub-batch that
    /// accepted nothing ran no scrypt and is followed by no yield. Before, a
    /// known 2,000-header batch at the tip slept 39 x 10 ms.
    int add_headers(const std::vector<BlockHeaderType>& headers) {
        if (headers.empty())
            return 0;
        const uint256 last_hash = block_hash(headers.back());
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_headers.count(last_hash))
                return 0;
        }
        // Every header's PoW is verified. The scrypt hashes of a batch are
        // computed on the caller's thread before the lock is taken (a pure
        // function of each header), so the lock is held for the index work
        // only; batches of HEADER_BATCH, a 1 ms yield between them. A branch
        // that claims too little work (core/coin/header_work_floor.hpp) costs
        // no scrypt.
        const size_t BATCH_SIZE = HEADER_BATCH;
        int accepted = 0;
        PendingTipChange last_ptc;
        // A headers message is one linked chain (Core refuses any other): what
        // follows a break is ignored.
        std::vector<uint256> hashes(headers.size());
        size_t linked = 0;
        for (; linked < headers.size(); ++linked) {
            hashes[linked] = block_hash(headers[linked]);
            if (linked > 0 && headers[linked].m_previous_block != hashes[linked - 1])
                break;
        }
        std::vector<std::optional<uint256>> pow(headers.size());
        const auto pow_ok = [&](size_t k) {
            if (!pow[k])
                pow[k] = pow_hash(headers[k], m_params.pow_func);
            return check_pow(*pow[k], headers[k].m_bits, m_params.pow_limit);
        };
        const auto [first, last] = worked_range(headers, hashes, linked, pow_ok);
        // Stored in steps, each step's proofs first; the first header refused
        // ends the batch.
        bool refused = false;
        for (size_t offset = first; !refused && offset < last; offset += BATCH_SIZE) {
            int sub_accepted = 0;
            const size_t end = std::min(offset + BATCH_SIZE, last);
            for (size_t i = offset; i < end; ++i)
                if (!pow[i])
                    pow[i] = pow_hash(headers[i], m_params.pow_func);
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                for (size_t i = offset; i < end; ++i) {
                    if (m_headers.count(hashes[i]))
                        continue;
                    if (!add_header_internal(headers[i], &*pow[i], /*work_checked=*/true)) {
                        refused = true;
                        break;
                    }
                    ++sub_accepted;
                }
                accepted += sub_accepted;
                // Capture any pending tip change from this batch
                if (m_pending_tip_change.fired)
                    last_ptc = m_pending_tip_change;
                m_pending_tip_change.fired = false;
            }
            // Yield between batches so ioc-thread callers (get_height,
            // is_synced, get_tip) can acquire the mutex. Only after a
            // sub-batch that accepted headers: a run of known ones held the
            // lock for look-ups only.
            if (sub_accepted > 0 && offset + BATCH_SIZE < headers.size())
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (accepted > 0) {
            std::lock_guard<std::mutex> lock(m_mutex);
            persist_tip();
            // Progress indicator for header sync
            const uint32_t peer_tip = bounded_peer_tip_locked();
            if (peer_tip > 0 && m_tip_height > 0) {
                double pct = 100.0 * m_tip_height / peer_tip;
                // Log every 1% or every 2000 blocks
                static uint32_t s_last_logged = 0;
                if (m_tip_height - s_last_logged >= 2000 || pct >= 99.9) {
                    s_last_logged = m_tip_height;
                    LOG_INFO << "[LTC] Header sync: " << m_tip_height << "/" << peer_tip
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

    /// Litecoin Core refuses a header dated more than MAX_FUTURE_BLOCK_TIME
    /// (7200 s) after its adjusted time, the local clock plus the peers'
    /// median offset ("time-too-new").
    /// Reference: litecoin/src/chain.h MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60.
    static constexpr int64_t MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60;

    /// Whether a tip timed `tip_time` is synced at `wall_clock`, the local
    /// clock: the tip-age part of Litecoin Core's IsInitialBlockDownload. The
    /// tip is synced unless its timestamp is more than DEFAULT_MAX_TIP_AGE
    /// (86400 s) before `wall_clock`; the age is signed, so a tip exactly
    /// 86400 s behind is synced. A tip dated more than MAX_FUTURE_BLOCK_TIME
    /// (7200 s) after `wall_clock` is not synced (Core refuses such a header
    /// against its adjusted time); a tip up to 7200 s ahead is.
    /// Reference: litecoin/src/validation.cpp IsInitialBlockDownload,
    /// litecoin/src/validation.h DEFAULT_MAX_TIP_AGE = 24 * 60 * 60.
    static bool synced_at(int64_t wall_clock, uint32_t tip_time) {
        return int64_t{tip_time} <= wall_clock + MAX_FUTURE_BLOCK_TIME
            && wall_clock - int64_t{tip_time} <= int64_t{core::coin::DEFAULT_MAX_TIP_AGE};
    }

    /// Whether the chain is synced: synced_at(wall clock, tip timestamp).
    /// p2pool uses the same gate implicitly: getblocktemplate() fails until
    /// litecoind considers itself synced.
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
            LOG_INFO << "[EMB-LTC] Sync state changed: synced=" << synced
                     << " tip_age=" << (wall_clock - int64_t{tip_time}) << "s height=" << m_tip_height;
            s_last_synced = synced;
        }
        return synced;
    }

    /// Get params (for external difficulty validation tests).
    const LTCChainParams& params() const { return m_params; }

    /// Register a callback fired when the chain tip changes (reorg or equal-work switch).
    /// Signature: void(old_tip_hash, old_height, new_tip_hash, new_height)
    using TipChangedCallback = std::function<void(const uint256&, uint32_t, const uint256&, uint32_t)>;
    void set_on_tip_changed(TipChangedCallback cb) { m_on_tip_changed = std::move(cb); }

private:
    /// Add a single header (caller holds mutex).
    /// `pow_precomputed`: the header's scrypt hash, computed before the lock
    /// (add_headers); null: computed here. `work_checked`: the batch's work
    /// was judged against the floor.
    bool add_header_internal(const BlockHeaderType& header, const uint256* pow_precomputed = nullptr,
                             bool work_checked = false) {
        // Compute hashes
        uint256 bhash = block_hash(header);
        
        // Skip if already known
        if (m_headers.count(bhash))
            return false;

        // Genesis block special case: accept if it matches known genesis
        if (header.m_previous_block.IsNull()) {
            if (bhash != m_params.genesis_hash) {
                LOG_WARNING << "[EMB-LTC] REJECT genesis: hash=" << bhash.GetHex().substr(0, 16)
                            << " expected=" << m_params.genesis_hash.GetHex().substr(0, 16);
                return false; // wrong genesis
            }
            // The genesis header is accepted only while the store has no tip
            // (the check is on the tip, not on the entries).
            if (!m_tip.IsNull()) {
                const uint64_t n = ++m_genesis_not_taken;
                if (n <= GENESIS_NOT_TAKEN_LOG_FIRST || n % GENESIS_NOT_TAKEN_LOG_EVERY == 0)
                    LOG_INFO << "[EMB-LTC] Genesis header not taken: the header chain has a tip at height "
                             << m_tip_height << " (" << n << " so far)";
                return false;
            }

            IndexEntry entry;
            entry.header = header;
            entry.block_hash = bhash;
            entry.hash = pow_hash(header, m_params.pow_func);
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
            LOG_INFO << "[EMB-LTC] Genesis accepted: hash=" << bhash.GetHex()
                     << " scrypt=" << entry.hash.GetHex().substr(0, 16)
                     << " bits=0x" << std::hex << header.m_bits << std::dec;
            return true;
        }

        // Must connect to an existing header
        auto prev_it = m_headers.find(header.m_previous_block);
        if (prev_it == m_headers.end()) {
            LOG_DEBUG_COIND << "[EMB-LTC] ORPHAN header: hash=" << bhash.GetHex().substr(0, 16)
                      << " prev=" << header.m_previous_block.GetHex().substr(0, 16)
                      << " — not connected to chain";
            return false; // orphan — not connected
        }

        const auto& prev = prev_it->second;
        uint32_t new_height = prev.height + 1;

        // A pinned checkpoint's height takes only the checkpoint's block.
        for (const auto& [pin_height, pin_hash] : m_pins) {
            // A header that forks below a stored checkpoint is refused.
            if (new_height < pin_height && m_headers.count(pin_hash)) {
                LOG_DEBUG_COIND << "[EMB-LTC] REJECT header at height " << new_height << ": forks below the checkpoint at "
                                << pin_height;
                return false;
            }
            if (new_height == pin_height && bhash != pin_hash) {
                LOG_WARNING << "[EMB-LTC] REJECT header at the checkpoint height " << new_height
                            << ": hash=" << bhash.GetHex().substr(0, 16)
                            << " checkpoint=" << pin_hash.GetHex().substr(0, 16);
                return false;
            }
        }

        // The time rules, and the work rule for a header that comes alone,
        // before the scrypt.
        if (const char* why = core::coin::header_time_refusal(header, prev, m_headers, m_clock())) {
            LOG_DEBUG_COIND << "[EMB-LTC] REJECT " << why << " header at height " << new_height
                            << ": time=" << header.m_timestamp;
            return false;
        }
        if (!work_checked && prev.chain_work + get_block_proof(header.m_bits) < work_floor()) {
            LOG_DEBUG_COIND << "[EMB-LTC] REJECT low-work header at height " << new_height;
            return false;
        }

        // PoW (scrypt) for every header above the checkpoint, whatever
        // height a peer reported.
        const uint256 pow_hash_val = pow_precomputed ? *pow_precomputed : pow_hash(header, m_params.pow_func);
        if (!check_pow(pow_hash_val, header.m_bits, m_params.pow_limit)) {
            LOG_WARNING << "[EMB-LTC] PoW FAIL at height=" << new_height
                        << " hash=" << bhash.GetHex().substr(0, 16)
                        << " pow=" << pow_hash_val.GetHex().substr(0, 16)
                        << " bits=0x" << std::hex << header.m_bits << std::dec;
            return false;
        }

        // Validate difficulty
        if (!validate_difficulty(header, new_height)) {
            LOG_WARNING << "[EMB-LTC] Difficulty FAIL at height=" << new_height
                        << " hash=" << bhash.GetHex().substr(0, 16)
                        << " bits=0x" << std::hex << header.m_bits << std::dec
                        << " prev_bits=0x" << prev.header.m_bits << std::dec;
            return false;
        }

        // Build index entry
        IndexEntry entry;
        entry.header = header;
        entry.block_hash = bhash;
        entry.hash = pow_hash_val;
        entry.height = new_height;
        entry.chain_work = prev.chain_work + get_block_proof(header.m_bits);
        entry.prev_hash = header.m_previous_block;
        entry.status = HEADER_VALID_CHAIN;

        m_headers[bhash] = entry;
        persist_header(entry);

        // Update tip if this chain has more work, OR if a competing block
        // at the same height has equal work (equal-work reorg).
        //
        // On testnet (min-difficulty), ALL blocks have identical per-block work.
        // When our miner and the network both find a block at the same height,
        // the `>` check alone never fires — the chain permanently diverges.
        // The peer sending us this header represents network consensus (litecoind
        // accepted their block), so we switch to it.
        //
        // Flip-flop is impossible: once both headers are stored, re-receiving
        // either is a no-op (line 551 skips known hashes).  After switching,
        // our mining builds on the new tip, so no new blocks appear on the
        // old fork.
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
                    LOG_WARNING << "[EMB-LTC] EQUAL-WORK REORG at height " << new_height
                                << ": old_tip=" << old_tip.GetHex().substr(0, 16)
                                << " new_tip=" << bhash.GetHex().substr(0, 16);
                } else if (new_height <= old_height && old_height > 0) {
                    LOG_WARNING << "[EMB-LTC] REORG detected: old_height=" << old_height
                                << " new_height=" << new_height << " hash=" << bhash.GetHex().substr(0, 16);
                }
            }
            // Defer reorg callback — will fire AFTER mutex is released by caller.
            // Firing inside the lock causes deadlock (callback → getwork → get_header → lock).
            m_pending_tip_change.fired = true;
            m_pending_tip_change.old_tip = old_tip;
            m_pending_tip_change.old_height = old_height;
            m_pending_tip_change.new_tip = bhash;
            m_pending_tip_change.new_height = new_height;
        }

        return true;
    }

    /// Whether the best chain runs back to genesis: every height is indexed.
    /// A chain re-rooted at a checkpoint may keep a genesis entry. Caller holds
    /// the mutex.
    bool rooted_at_genesis() const {
        return m_height_index.count(0) != 0 && m_height_index.size() == static_cast<size_t>(m_tip_height) + 1;
    }

    /// The total work of a chain rooted at genesis on a network Core pins one
    /// for (the value Litecoin Core v0.21.4 pins); 0 for a chain rooted at a
    /// checkpoint, whose work is counted from there. Caller holds the mutex.
    uint256 min_chain_work() const {
        static const uint256 mainnet = make_ltc_chain_params_mainnet().genesis_hash;
        static const uint256 testnet = make_ltc_chain_params_testnet().genesis_hash;
        uint256 w;
        if (!rooted_at_genesis())
            return w;
        if (m_params.genesis_hash == mainnet)
            w.SetHex("00000000000000000000000000000000000000000000146878abee06fa883e0a");
        else if (m_params.genesis_hash == testnet)
            w.SetHex("000000000000000000000000000000000000000000000000004260a1758f04aa");
        return w;
    }

    /// The least chain work a stored branch may end with (0: none). Caller
    /// holds the mutex.
    uint256 work_floor() const {
        const auto tip = m_headers.find(m_tip);
        // Min-difficulty networks: the tip's own work can be tiny, and a
        // real chain switch may end below a 144-block floor.
        if (tip == m_headers.end() || tip->second.header.m_bits == 0 || m_params.allow_min_difficulty)
            return uint256();
        return core::coin::header_work_floor(m_best_work, get_block_proof(tip->second.header.m_bits),
                                             min_chain_work());
    }

    /// The headers of a linked batch to store, [first, second): those not stored
    /// yet, on a branch with enough work (core/coin/header_work_floor.hpp). The
    /// claims are proven outside the mutex, which this takes only to read the
    /// chain; the proofs of the rest are checked as they are stored.
    template <class PowOk>
    std::pair<size_t, size_t> worked_range(const std::vector<BlockHeaderType>& headers,
                                           const std::vector<uint256>& hashes, size_t linked, PowOk&& pow_ok) {
        const std::pair<size_t, size_t> none{linked, linked};
        size_t first = 0;
        uint256 parent_work, floor;
        bool start = false;   // the genesis header of an empty chain
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            while (first < linked && m_headers.count(hashes[first]))
                ++first;
            if (first == linked)
                return none;
            const uint256& parent = headers[first].m_previous_block;
            if (parent.IsNull()) {
                start = m_tip.IsNull() && hashes[first] == m_params.genesis_hash;
                if (!start)
                    return none;
            } else {
                const auto it = m_headers.find(parent);
                if (it == m_headers.end())
                    return none;
                parent_work = it->second.chain_work;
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
                    LOG_INFO << "[EMB-LTC] " << headers.size() << " headers from a peer: a branch has too little"
                             << " work to be stored (" << m_low_work_batches << " such batches)";
                return none;
            }
        }
        return {first, linked};
    }

    /// Whether the target of `bits` lies between those of `lo` and `hi`.
    static bool bits_between(uint32_t lo, uint32_t bits, uint32_t hi) {
        uint256 l, t, h;
        l.SetCompact(lo);
        t.SetCompact(bits);
        h.SetCompact(hi);
        return l <= t && t <= h;
    }

    /// Validate that the header's nBits matches the expected difficulty.
    bool validate_difficulty(const BlockHeaderType& header, uint32_t new_height) const {
        int64_t interval = m_params.difficulty_adjustment_interval();
        if (new_height < 2) return true; // genesis + first block

        // After a fast-start checkpoint, skip difficulty validation until we have
        // enough headers for the retarget lookback (interval = 2016).
        // Without this, get_ancestor() fails because the checkpoint doesn't have
        // the previous 2016 headers needed for difficulty calculation.
        if (m_params.fast_start_checkpoint.has_value()) {
            uint32_t cp_h = m_params.fast_start_checkpoint->height;
            if (new_height > cp_h && new_height < cp_h + static_cast<uint32_t>(interval) + 10)
                return true; // trust difficulty within first retarget window after checkpoint
        }
        // Also skip when we have a dynamic checkpoint (no fast_start_checkpoint set
        // but chain started at a non-zero height)
        if (m_headers.size() < static_cast<size_t>(interval + 10))
            return true;

        // Get tip (the block we're building on)
        auto prev_it = m_headers.find(header.m_previous_block);
        if (prev_it == m_headers.end()) return false;
        const auto& tip = prev_it->second;
        if (tip.header.m_bits == 0)
            return true;   // a checkpoint root without its header: nothing to compare with

        // A retarget reads the first block of the period. When it is below the
        // chain's root, any bits one retarget could give are taken: the rule
        // for the parent's bits would refuse the real header.
        if (new_height % interval == 0 && !m_params.no_retargeting) {
            const int64_t back = new_height == interval ? interval - 1 : interval;
            const auto period_first = get_header_by_height_internal(static_cast<uint32_t>(new_height - 1 - back));
            if (!period_first || period_first->header.m_bits == 0)
                return bits_between(
                    ltc::coin::calculate_next_work_required(tip.header.m_bits, m_params.target_timespan / 4, 0, m_params),
                    header.m_bits,
                    ltc::coin::calculate_next_work_required(tip.header.m_bits, m_params.target_timespan * 4, 0, m_params));
        }

        auto get_ancestor = [this](uint32_t h) -> std::optional<IndexEntry> {
            return this->get_header_by_height_internal(h);
        };

        uint32_t expected_bits = get_next_work_required(
            get_ancestor, tip.height, tip.header.m_bits, tip.header.m_timestamp,
            header.m_timestamp, m_params);

        return header.m_bits == expected_bits;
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
    /// Pin a checkpoint: a header at `height` must be `hash` (add_header
    /// refuses any other). A best chain already holding another block there
    /// loses it and its descendants (drop_branches_locked).
    void pin_checkpoint_locked(uint32_t height, const uint256& hash) {
        if (std::find(m_pins.begin(), m_pins.end(), std::make_pair(height, hash)) == m_pins.end())
            m_pins.emplace_back(height, hash);
        auto at = m_height_index.find(height);
        if (at != m_height_index.end() && at->second != hash) {
            LOG_ERROR << "[EMB-LTC] The header chain holds " << at->second.GetHex().substr(0, 16)
                      << " at the checkpoint height " << height << ", not the checkpoint "
                      << hash.GetHex().substr(0, 16) << ": it and its descendants are dropped";
            drop_branches_locked({at->second});
        }
    }

    /// The peer-reported height, bounded by the growth our best-work tip
    /// allows (caller holds the mutex).
    uint32_t bounded_peer_tip_locked() const {
        uint64_t tip_time = 0;
        if (auto it = m_headers.find(m_tip); it != m_headers.end())
            tip_time = it->second.header.m_timestamp;
        return m_peer_heights.bounded(m_tip_height, tip_time, static_cast<uint64_t>(std::time(nullptr)),
                                      static_cast<uint64_t>(m_params.target_spacing));
    }

    /// Drop the headers `roots` and every descendant from the index and the
    /// store; a tip among them moves to its nearest remaining ancestor.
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
            m_dirty_headers.erase(h);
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
        LOG_WARNING << "[EMB-LTC] Dropped " << bad.size() << " headers; tip h=" << m_tip_height;
    }

    /// Headers a store written before every header's PoW was verified holds
    /// unverified: their stored PoW hash is the placeholder (the block hash).
    /// Each is verified once at load; one that fails is dropped with its
    /// descendants, one that passes is stored with its scrypt hash.
    void verify_loaded_pow_locked() {
        const auto t0 = std::chrono::steady_clock::now();
        std::set<uint256> failed;
        size_t verified = 0;
        for (auto& [h, e] : m_headers) {
            if (e.height == 0 || e.prev_hash.IsNull() || e.hash != e.block_hash)
                continue;  // genesis, a checkpoint root, or verified when added
            const uint256 p = pow_hash(e.header, m_params.pow_func);
            if (!check_pow(p, e.header.m_bits, m_params.pow_limit)) {
                failed.insert(h);
                continue;
            }
            e.hash = p;
            m_dirty_headers.insert(h);
            ++verified;
        }
        if (verified == 0 && failed.empty())
            return;
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        LOG_INFO << "[EMB-LTC] load_from_db: PoW verified for " << verified << " headers stored unverified ("
                 << ms << " ms); " << failed.size() << " failed";
        if (!failed.empty())
            drop_branches_locked(failed);
        else
            persist_tip();
    }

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
        if (m_tip.IsNull()) return locator;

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
        // Write-back model (matches Litecoin Core's setDirtyBlockIndex):
        // Mark header as dirty — actual DB write happens in flush_dirty().
        m_dirty_headers.insert(entry.block_hash);
    }

    /// Flush all dirty headers + tip to LevelDB in a single atomic WriteBatch
    /// with sync=true (fsync).  Matches Litecoin Core's FlushStateToDisk() pattern.
    /// Caller must hold m_mutex.
    void flush_dirty() {
        if (!m_db || !m_db->is_open() || m_dirty_headers.empty()) return;

        auto batch = m_db->create_batch();
        int count = 0;

        for (const auto& hash : m_dirty_headers) {
            auto it = m_headers.find(hash);
            if (it == m_headers.end()) continue;

            auto packed = pack(it->second);
            std::vector<uint8_t> data(
                reinterpret_cast<const uint8_t*>(packed.data()),
                reinterpret_cast<const uint8_t*>(packed.data()) + packed.size());

            std::string key = "h";
            key.append(reinterpret_cast<const char*>(hash.data()), 32);
            batch.put(key, data);
            ++count;
        }

        // Include tip in the same atomic batch
        {
            std::vector<uint8_t> tip_data(m_tip.data(), m_tip.data() + 32);
            batch.put("tip", tip_data);

            uint32_t h = m_tip_height;
            std::vector<uint8_t> height_data(4);
            height_data[0] = (h >> 24) & 0xFF;
            height_data[1] = (h >> 16) & 0xFF;
            height_data[2] = (h >> 8) & 0xFF;
            height_data[3] = h & 0xFF;
            batch.put("height", height_data);
        }

        if (batch.commit_sync()) {
            m_dirty_headers.clear();
            LOG_DEBUG_COIND << "[EMB-LTC] flush_dirty: wrote " << count << " headers to LevelDB (synced)";
        } else {
            LOG_ERROR << "[EMB-LTC] flush_dirty: WriteBatch FAILED for " << count << " headers";
        }
    }

    void persist_tip() {
        // Write-back: flush all dirty headers + tip atomically.
        flush_dirty();
    }

    void load_from_db() {
        if (!m_db || !m_db->is_open()) return;

        LOG_INFO << "[EMB-LTC] load_from_db: scanning LevelDB for headers...";
        auto t0 = std::chrono::steady_clock::now();

        // Load all headers
        auto keys = m_db->list_keys("h", 10000000);
        int loaded = 0, corrupt = 0;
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
                // Progress every 500k headers
                if (loaded % 500000 == 0)
                    LOG_INFO << "[EMB-LTC] load_from_db: " << loaded << "/" << total_keys
                             << " headers (" << (100 * loaded / total_keys) << "%)";
            } catch (const std::exception& e) {
                ++corrupt;
                LOG_WARNING << "[EMB-LTC] Corrupt header entry in DB: " << e.what();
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
                LOG_WARNING << "[EMB-LTC] Tip hash in DB not found among loaded headers — resetting";
                m_tip.SetNull();
            }
        }
        verify_loaded_pow_locked();

        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        LOG_INFO << "[EMB-LTC] load_from_db: loaded " << loaded << " headers"
                 << (corrupt > 0 ? ", " + std::to_string(corrupt) + " corrupt" : "")
                 << " in " << elapsed << "ms"
                 << " tip_height=" << m_tip_height
                 << " tip=" << (m_tip.IsNull() ? "(null)" : m_tip.GetHex().substr(0, 16) + "...");
    }

    // ─── State ────────────────────────────────────────────────────────────

    LTCChainParams m_params;
    std::string    m_db_path;

    mutable std::mutex m_mutex;

    std::map<uint256, IndexEntry>  m_headers;       // block_hash → entry
    std::function<int64_t()>       m_clock = [] { return static_cast<int64_t>(std::time(nullptr)); };
    uint64_t                       m_low_work_batches{0};
    std::map<uint32_t, uint256>    m_height_index;  // height → block_hash (best chain only)

    uint256    m_tip;                                // best chain tip hash
    uint32_t   m_tip_height{0};
    uint256    m_best_work;

    // Peer-reported tip heights (version messages): batch sizing and the
    // progress line only, bounded (bounded_peer_tip_locked); no check.
    core::coin::PeerHeightGate m_peer_heights;

    // Pinned checkpoints (height, hash): a header at the height must be it.
    std::vector<std::pair<uint32_t, uint256>> m_pins;

    // Genesis headers not taken while the chain has a tip (m_mutex).
    uint64_t m_genesis_not_taken{0};
    // First 3 refusals logged in full, then 1 in 100.
    static constexpr uint64_t GENESIS_NOT_TAKEN_LOG_FIRST = 3;
    static constexpr uint64_t GENESIS_NOT_TAKEN_LOG_EVERY = 100;

public:
    /// Headers added per lock hold in add_headers (each runs scrypt).
    static constexpr size_t HEADER_BATCH = 100;

private:

    std::unique_ptr<core::LevelDBStore> m_db;

    /// Dirty set: headers modified since last flush (write-back model).
    std::set<uint256> m_dirty_headers;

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

/// --header-checkpoint "HEIGHT:HASH" (nullopt: empty, malformed, or a null hash).
inline std::optional<std::pair<uint32_t, uint256>> parse_header_checkpoint(const std::string& s)
{
    const auto colon = s.find(':');
    if (s.empty() || colon == std::string::npos)
        return std::nullopt;
    uint256 hash;
    hash.SetHex(s.substr(colon + 1));
    if (hash.IsNull())
        return std::nullopt;
    try {
        return std::make_pair(static_cast<uint32_t>(std::stoul(s.substr(0, colon))), hash);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

} // namespace coin
} // namespace ltc