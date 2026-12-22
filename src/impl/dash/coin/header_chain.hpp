// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Dash Header Chain — SPV header-only chain with X11 PoW validation.
/// DarkGravityWave v3 per-block difficulty retarget (24-block lookback).
/// Persistence via LevelDB for fast restarts.
///
/// A header is stored when (in this order):
///   * its parent is held and it is not;
///   * the chain it starts in its headers message has the total work
///     core/coin/header_work_floor.hpp asks for (no floor on testnet);
///   * its parent is the fast-start anchor or lies above it: the anchor is the
///     store's checkpoint (Dash Core v24.0.2 validation.cpp:4506-4516), and the
///     pre-anchor span is held for lookups only, never as a parent;
///   * its X11 hash meets its bits, and on mainnet the bits are the DGW bits of
///     its own fully held window from anchor+25 on, or within 3x the easiest
///     known target at anchor+1 .. anchor+24;
///   * its time is above the median time past of its parent and at most two
///     hours ahead of the clock (validation.cpp:4518-4525, chain.h:24).

#include "block.hpp"
#include "lane_diag.hpp"        // ProgressReporter / LogSuppressor (backfill telemetry)
#include <impl/bitcoin_family/coin/chain_params.hpp>
#include <impl/dash/crypto/hash_x11.hpp>

#include <core/coin/header_work_floor.hpp>
#include <core/uint256.hpp>
#include <core/leveldb_store.hpp>
#include <core/log.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <ctime>
#include <functional>
#include <iomanip>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace dash {
namespace coin {

// ─── Index Entry ────────────────────────────────────────────────────────────

enum HeaderStatus : uint32_t {
    HEADER_VALID_UNKNOWN  = 0,
    HEADER_VALID_HEADER   = 1,
    HEADER_VALID_TREE     = 2,
    HEADER_VALID_CHAIN    = 3,
};

struct IndexEntry {
    BlockHeaderType header;
    uint256         hash;           // X11(header) — both PoW and block identity for Dash
    uint32_t        height{0};
    uint256         chain_work;
    uint256         prev_hash;
    HeaderStatus    status{HEADER_VALID_UNKNOWN};

    template<typename Stream>
    void Serialize(Stream& s) const {
        ::Serialize(s, header);
        ::Serialize(s, hash);
        ::Serialize(s, height);
        ::Serialize(s, chain_work);
        ::Serialize(s, prev_hash);
        ::Serialize(s, static_cast<uint32_t>(status));
    }
    template<typename Stream>
    void Unserialize(Stream& s) {
        ::Unserialize(s, header);
        ::Unserialize(s, hash);
        ::Unserialize(s, height);
        ::Unserialize(s, chain_work);
        ::Unserialize(s, prev_hash);
        uint32_t st;
        ::Unserialize(s, st);
        status = static_cast<HeaderStatus>(st);
    }
};

// ─── Dash Chain Parameters ──────────────────────────────────────────────────

using DashChainParams = bitcoin_family::coin::ChainParams;

inline DashChainParams make_dash_chain_params_mainnet() {
    DashChainParams p;
    p.target_timespan = 3600;       // 1 hour (not used by DGW, but kept for interface compat)
    p.target_spacing  = 150;        // 2.5 minutes
    p.allow_min_difficulty = false;
    p.no_retargeting = false;
    p.pow_limit.SetHex("00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    p.genesis_hash.SetHex("00000ffd590b1485b3caadc19b22e6379c733355108f107a430458cdf3407ab6");
    p.halving_interval = 210240;
    p.initial_subsidy = 500000000ULL; // 5 DASH (after early high-emission phase)
    // Dash: X11 for both PoW validation AND block identity hash
    p.pow_func = [](std::span<const unsigned char> data) -> uint256 {
        return dash::crypto::hash_x11(data);
    };
    p.block_hash_func = p.pow_func;

    // Fast-start checkpoint: PINNED TO COINCIDE WITH THE MN-SET BRIDGE
    // ANCHOR (dash_mn_checkpoint_mainnet.inc, height 2563800). Cold start
    // seeds the header tip AT the anchor, skipping ~2.5M headers of
    // validation from genesis.
    //
    // WHY IT MUST EQUAL THE MN ANCHOR (2026-08-16 cold-cut incident). The
    // MN-set fold (mn_checkpoint_lane) cannot begin until the header tip
    // REACHES its anchor height -- until then it reports
    // waiting_for()=="header-tip-to-reach-anchor@h=2513000". When this
    // checkpoint sat 113k blocks BELOW the anchor (the old 2400000 pin), a
    // fresh --coin-rpc-removed data-dir spent ~113000/~60 hdr/s ~= 31 min
    // crawling headers forward BEFORE the first fold could start, so every
    // stratum rig timed out before the first embedded template was served
    // (have_tip=0 / populated=0 for >14 min). Coinciding the two collapses
    // that gap: hdr_tip >= anchor at t~=0, and only the residual
    // anchor->tip folds. See test_dash_header_checkpoint_coincide.cpp.
    //
    // This mints NO new consensus data: the height/hash below are the SAME
    // release-pinned trust anchor the MN checkpoint already commits to and
    // cross-checks the header chain against (mn_checkpoint_lane position
    // verify). The coincidence is machine-enforced by that KAT, so the two
    // pins can never silently drift apart again.
    p.fast_start_checkpoint = DashChainParams::Checkpoint{};
    p.fast_start_checkpoint->height = 2563800;
    p.fast_start_checkpoint->hash.SetHex(
        "0000000000000016a129aa626ea761e08a389af18b4a64a2f8556596edd08e22");
    // The FULL header of the anchor block (mainnet 2563800), so the cold seed
    // populates entry.header — not just entry.hash. Without it the seeded
    // IndexEntry carries a default (all-zero) hashMerkleRoot, and the DIP-4
    // historical-snapshot authentication in the MN-set bridge fails closed at
    // step (b) ("block header not held"): the base=ZERO anchor snapshot is
    // consumed but never APPLIED, the payee cursor never leaves the anchor,
    // have_mn stays 0, and the embedded arm never serves a template on a
    // --coin-rpc-removed binary (2026-08-16 cold-cut park). Pre-#1250 this
    // root arrived by crawling headers in from the older 2400000 pin; #1250's
    // fast-start seed dropped it. These six fields are the consensus header of
    // the SAME release-pinned block `hash` above; init() REFUSES them unless
    // X11(header) == hash (self-verifying, fail closed) — so no new trust is
    // minted. Machine-checked by test_dash_anchor_header_merkle_root.cpp.
    p.fast_start_checkpoint->has_header = true;
    p.fast_start_checkpoint->hdr_version = 536870912u;   // 0x20000000
    p.fast_start_checkpoint->hdr_prev_block.SetHex(
        "000000000000001152bacae0c99708a0d092fb289b7aef9d605845ef5fbf8cb7");
    p.fast_start_checkpoint->hdr_merkle_root.SetHex(
        "ca996896c66729694de8ec1bf488011b7105e50ada2b965ab982e7023bc76197");
    p.fast_start_checkpoint->hdr_time  = 1793344433u;
    p.fast_start_checkpoint->hdr_bits  = 0x191f7d6cu;
    p.fast_start_checkpoint->hdr_nonce = 1038440354u;
    return p;
}

inline DashChainParams make_dash_chain_params_testnet() {
    DashChainParams p;
    p.target_timespan = 3600;
    p.target_spacing  = 150;
    p.allow_min_difficulty = true;
    p.no_retargeting = false;
    p.pow_limit.SetHex("00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    p.genesis_hash.SetHex("00000bafbc94add76cb75e2ec92894837288a481e5c005f6563d91623bf8bc2c");
    p.halving_interval = 210240;
    p.initial_subsidy = 500000000ULL;
    p.pow_func = [](std::span<const unsigned char> data) -> uint256 {
        return dash::crypto::hash_x11(data);
    };
    p.block_hash_func = p.pow_func;
    return p;
}

// ─── PoW / Hash Functions ──────────────────────────────────────────────────

inline uint256 x11_hash(const BlockHeaderType& header) {
    auto packed = pack(header);
    return dash::crypto::hash_x11(packed.get_span());
}

inline uint256 target_from_bits(uint32_t bits) {
    uint256 target;
    target.SetCompact(bits);
    return target;
}

inline bool check_pow(const uint256& pow_hash, uint32_t bits, const uint256& pow_limit) {
    bool negative, overflow;
    uint256 target;
    target.SetCompact(bits, &negative, &overflow);
    if (negative || target.IsNull() || overflow || target > pow_limit)
        return false;
    return pow_hash <= target;
}

/// Dash Core GetNetworkHashPS arithmetic (rpc/mining.cpp): the chain work
/// between the window's base and tip divided by the span between the earliest
/// and latest block time in the window. 0 when the work does not grow or the
/// span is not positive (dashd returns 0 for minTime == maxTime).
inline double network_hashps_from(const uint256& tip_work, const uint256& base_work,
                                  int64_t min_time, int64_t max_time)
{
    if (tip_work <= base_work || max_time <= min_time) return 0.0;
    return (tip_work - base_work).getdouble() / static_cast<double>(max_time - min_time);
}

inline uint256 get_block_proof(uint32_t bits) {
    bool negative, overflow;
    uint256 target;
    target.SetCompact(bits, &negative, &overflow);
    if (negative || target.IsNull() || overflow)
        return uint256::ZERO;
    return (~target / (target + uint256::ONE)) + uint256::ONE;
}

// ─── DarkGravityWave v3 ────────────────────────────────────────────────────
// Reference: dashcore/src/pow.cpp DarkGravityWave()
// Per-block difficulty retarget using 24-block lookback window.

static constexpr int64_t DGW_PAST_BLOCKS = 24;

inline uint32_t dark_gravity_wave(
    std::function<std::optional<IndexEntry>(uint32_t)> get_ancestor,
    uint32_t tip_height,
    const DashChainParams& params)
{
    const uint256 pow_limit = params.pow_limit;
    uint32_t pow_limit_bits = pow_limit.GetCompact();

    if (tip_height < DGW_PAST_BLOCKS)
        return pow_limit_bits;

    uint256 past_target_avg;
    int64_t last_time = 0;
    int64_t first_time = 0;

    // Reference: dashcore pow.cpp DarkGravityWave()
    // nCountBlocks is 1-based: 1 for first block, 2 for second, etc.
    for (uint32_t n = 1; n <= static_cast<uint32_t>(DGW_PAST_BLOCKS); ++n)
    {
        auto entry = get_ancestor(tip_height - (n - 1));
        if (!entry) return pow_limit_bits;

        uint256 target = target_from_bits(entry->header.m_bits);

        if (n == 1) {
            past_target_avg = target;
        } else {
            past_target_avg = (past_target_avg * n + target) / (n + 1);
        }

        if (n == 1)
            last_time = entry->header.m_timestamp;
        if (n == static_cast<uint32_t>(DGW_PAST_BLOCKS))
            first_time = entry->header.m_timestamp;
    }

    uint256 bn_new = past_target_avg;

    int64_t actual_timespan = last_time - first_time;
    int64_t target_timespan = DGW_PAST_BLOCKS * params.target_spacing;

    if (actual_timespan < target_timespan / 3)
        actual_timespan = target_timespan / 3;
    if (actual_timespan > target_timespan * 3)
        actual_timespan = target_timespan * 3;

    bn_new *= static_cast<uint32_t>(actual_timespan);
    bn_new /= uint256(static_cast<uint64_t>(target_timespan));

    if (bn_new > pow_limit)
        bn_new = pow_limit;

    return bn_new.GetCompact();
}

/// Dash Core pow.cpp DarkGravityWave, the fPowAllowMinDifficultyBlocks rules
/// (testnet): the next block's bits depend on ITS OWN time. More than two hours
/// after its parent it may be mined at powLimit; more than 4 x nPowTargetSpacing
/// (10 minutes) after, at ten times the parent's target (capped at powLimit);
/// otherwise the DGW bits. Mainnet has no such rule (allow_min_difficulty is
/// false), so this returns dgw_bits there.
inline uint32_t dgw_bits_for_block_time(uint32_t dgw_bits, uint32_t prev_bits, int64_t prev_time,
                                        int64_t block_time, const DashChainParams& params)
{
    if (!params.allow_min_difficulty) return dgw_bits;
    const uint256 pow_limit = params.pow_limit;
    if (block_time > prev_time + 2 * 60 * 60) return pow_limit.GetCompact();
    if (block_time > prev_time + params.target_spacing * 4) {
        uint256 bn = target_from_bits(prev_bits);
        bn *= 10u;
        if (bn > pow_limit) return pow_limit.GetCompact();
        return bn.GetCompact();
    }
    return dgw_bits;
}

// ─── HeaderChain ────────────────────────────────────────────────────────────

class HeaderChain {
public:
    HeaderChain(const DashChainParams& params, const std::string& db_path = "")
        : m_params(params), m_db_path(db_path) {}

    ~HeaderChain() = default;
    HeaderChain(const HeaderChain&) = delete;
    HeaderChain& operator=(const HeaderChain&) = delete;

    bool init() {
        LOG_INFO << "[EMB-DASH] HeaderChain::init() db_path=" << (m_db_path.empty() ? "(in-memory)" : m_db_path)
                 << " genesis=" << m_params.genesis_hash.GetHex().substr(0, 16);
        if (!m_db_path.empty()) {
            core::LevelDBOptions opts;
            opts.write_buffer_size = 2 * 1024 * 1024;
            opts.block_cache_size = 4 * 1024 * 1024;
            m_db = std::make_unique<core::LevelDBStore>(m_db_path, opts);
            if (!m_db->open()) {
                LOG_WARNING << "[EMB-DASH] LevelDB open FAILED at " << m_db_path;
                return false;
            }
            load_from_db();
            reselect_anchored_tip();
        }
        // Prefer fast-start checkpoint over genesis when chain is empty.
        // Matches c2pool-ltc init order: an anchor block jumps us past
        // millions of irrelevant headers, saving ~30s of cold-sync time.
        // (A CLI --dash-header-checkpoint may further bump this via
        // set_dynamic_checkpoint() after init returns.)
        if (m_tip.IsNull() && m_params.fast_start_checkpoint.has_value()) {
            auto& cp = m_params.fast_start_checkpoint.value();
            IndexEntry entry;
            entry.hash = cp.hash;
            entry.height = cp.height;
            entry.chain_work = uint256::ONE;
            entry.prev_hash = uint256::ZERO;
            entry.status = HEADER_VALID_CHAIN;

            // When the checkpoint carries its full header, adopt ONLY its
            // self-verified hashMerkleRoot into entry.header — the single field
            // the DIP-4 historical-snapshot auth in the MN-set bridge reads
            // (main_dash set_merkle_root_at_fn). SELF-VERIFY first: X11 over the
            // FULL pinned header must equal the release-pinned block hash; a
            // mismatch means the pin is corrupt, so fail closed (adopt nothing)
            // rather than feed a merkleRoot that could authenticate a forged SML.
            //
            // HONESTY RECONCILIATION (Plan A). We deliberately DO NOT copy the
            // whole header. m_bits / m_timestamp / m_version / ... stay at their
            // synthetic-anchor defaults (0), so chain_rpc::is_synthetic_anchor()
            // (keyed on m_bits==0) stays TRUE and the node keeps WITHHOLDING the
            // daemon-tip fields difficulty / mediantime / bestblockhash until it
            // is genuinely synced to the LIVE tip. The pinned header exists for
            // INTERNAL DIP-4 auth only; a single lone checkpoint anchor must
            // never masquerade as a daemon tip. Mints no new trust: the merkle
            // root is adopted only once proven to X11-hash to the pinned block
            // hash. Machine-checked by test_dash_anchor_header_merkle_root (root
            // present) and test_dash_header_chain's *SyntheticAnchor* guards
            // (daemon-tip fields still withheld at the anchor).
            if (cp.has_header) {
                BlockHeaderType hdr;
                hdr.m_version        = cp.hdr_version;
                hdr.m_previous_block = cp.hdr_prev_block;
                hdr.m_merkle_root    = cp.hdr_merkle_root;
                hdr.m_timestamp      = cp.hdr_time;
                hdr.m_bits           = cp.hdr_bits;
                hdr.m_nonce          = cp.hdr_nonce;
                const uint256 computed = x11_hash(hdr);
                if (computed == cp.hash) {
                    // Adopt the merkle root ALONE; leave every other header
                    // field synthetic (0) so is_synthetic_anchor() stays true
                    // and the daemon-tip honesty guards keep withholding.
                    entry.header.m_merkle_root = hdr.m_merkle_root;
                    LOG_INFO << "[EMB-DASH] Fast-start checkpoint merkleRoot"
                                " VERIFIED (X11==hash) merkleRoot="
                             << hdr.m_merkle_root.GetHex().substr(0, 16)
                             << " (anchor kept synthetic: bits/time withheld)";
                } else {
                    LOG_ERROR << "[EMB-DASH] Fast-start checkpoint header X11 "
                                 "MISMATCH — refusing to seed merkleRoot (fail "
                                 "closed); computed="
                              << computed.GetHex().substr(0, 16) << " pinned="
                              << cp.hash.GetHex().substr(0, 16);
                    // entry.header stays default (null merkleRoot) — unproven.
                }
            }

            m_headers[cp.hash] = entry;
            m_height_index[cp.height] = cp.hash;
            m_tip = cp.hash;
            m_tip_height = cp.height;
            m_best_work = entry.chain_work;
            persist_header(entry);
            persist_tip();
            LOG_INFO << "[EMB-DASH] Fast-start checkpoint: height=" << cp.height
                     << " hash=" << cp.hash.GetHex().substr(0, 16)
                     << " merkleRoot="
                     << (entry.header.m_merkle_root.IsNull() ? "null" : "seeded");
        }
        // Fall back to genesis as stub when no checkpoint is configured
        // (so block 1's prev_hash resolves).
        if (m_tip.IsNull() && !m_params.genesis_hash.IsNull()) {
            IndexEntry genesis;
            genesis.hash = m_params.genesis_hash;
            genesis.height = 0;
            genesis.chain_work = uint256::ONE;
            genesis.prev_hash = uint256::ZERO;
            genesis.status = HEADER_VALID_CHAIN;
            m_headers[m_params.genesis_hash] = genesis;
            m_height_index[0] = m_params.genesis_hash;
            m_tip = m_params.genesis_hash;
            m_tip_height = 0;
            m_best_work = genesis.chain_work;
            persist_header(genesis);
            persist_tip();
            LOG_INFO << "[EMB-DASH] Genesis seeded: " << m_params.genesis_hash.GetHex().substr(0, 16);
        }
        LOG_INFO << "[EMB-DASH] header store rules: " << store_rules_text();
        return true;
    }

    /// The header store rules this chain applies, as init() logs them once per
    /// start: the work floor (off on testnet), the anchor parent rule, the DGW
    /// window rule (logged only on testnet, or with set_refuse_dgw_mismatch(false)
    /// for a mismatch), and the two time rules.
    std::string store_rules_text() const {
        std::string s;
        if (m_params.allow_min_difficulty)
            s += "work floor off";
        else
            s += "work floor " + std::to_string(core::coin::HEADER_WORK_BUFFER_BLOCKS)
                 + " blocks (min_chain_work 0)";
        if (m_params.fast_start_checkpoint.has_value())
            s += ", parent at or above the anchor h="
                 + std::to_string(m_params.fast_start_checkpoint->height);
        else
            s += ", no anchor";
        if (m_params.allow_min_difficulty)
            s += ", DGW logged only";
        else if (m_refuse_dgw_mismatch)
            s += ", DGW window fully held";
        else
            s += ", DGW window fully held, mismatch logged only";
        s += ", time > MTP and <= now+" + std::to_string(MAX_TIME_AHEAD) + " s";
        return s;
    }

    std::optional<IndexEntry> tip() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull()) return std::nullopt;
        auto it = m_headers.find(m_tip);
        return it != m_headers.end() ? std::optional{it->second} : std::nullopt;
    }

    uint32_t height() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_tip_height;
    }

    uint256 cumulative_work() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_best_work;
    }

    /// Dash Core getnetworkhashps(lookup): the chain work of the last `lookup`
    /// blocks divided by the span between the earliest and latest timestamp in
    /// that window (rpc/mining.cpp GetNetworkHashPS). The tip difficulty alone
    /// is a poor estimate on Dash: DarkGravityWave follows rented hashrate, so
    /// difficulty swings ~2x within hours. 0 when fewer than `lookup` headers
    /// sit above the fast-start anchor (the caller falls back), or the span is
    /// not positive.
    double network_hashps(uint32_t lookup = 576) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull() || lookup == 0 || m_tip_height <= lookup) return 0.0;
        const auto tip = get_header_by_height_internal(m_tip_height);
        const auto base = get_header_by_height_internal(m_tip_height - lookup);
        if (!tip || !base || tip->chain_work <= base->chain_work) return 0.0;
        int64_t min_time = tip->header.m_timestamp, max_time = min_time;
        for (uint32_t h = m_tip_height - lookup; h < m_tip_height; ++h) {   // base included, as dashd
            const auto e = get_header_by_height_internal(h);
            if (!e) return 0.0;   // a hole in the window: no estimate
            const int64_t t = e->header.m_timestamp;
            if (t < min_time) min_time = t;
            if (t > max_time) max_time = t;
        }
        return network_hashps_from(tip->chain_work, base->chain_work, min_time, max_time);
    }

    // Phase C-TEMPLATE step 9: bits the next block must satisfy.
    // Wraps DarkGravityWave3 over the current tip + 24-block window.
    // Returns 0 when we don't yet have enough headers to retarget
    // (caller should fall back to RPC / not produce a template).
    uint32_t next_work_required() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull() || m_tip_height < DGW_PAST_BLOCKS) return 0;
        auto get_ancestor = [this](uint32_t h) -> std::optional<IndexEntry> {
            return this->get_header_by_height_internal(h);
        };
        return dark_gravity_wave(get_ancestor, m_tip_height, m_params);
    }

    /// The bits the next block must carry when its time is `block_time`, on
    /// top of the tip `prev_hash` (Dash Core GetNextWorkRequired(pindexLast,
    /// pblock)). Only testnet's min-difficulty rules make the time matter.
    /// 0 when the tip is not `prev_hash` or there are too few headers.
    uint32_t next_work_required_at(const uint256& prev_hash, int64_t block_time) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull() || m_tip != prev_hash || m_tip_height < DGW_PAST_BLOCKS) return 0;
        auto get_ancestor = [this](uint32_t h) -> std::optional<IndexEntry> {
            return this->get_header_by_height_internal(h);
        };
        const uint32_t dgw = dark_gravity_wave(get_ancestor, m_tip_height, m_params);
        const auto tip = get_header_by_height_internal(m_tip_height);
        if (!tip) return 0;
        return dgw_bits_for_block_time(dgw, tip->header.m_bits, tip->header.m_timestamp,
                                       block_time, m_params);
    }

    /// The bits a block on top of `prev_hash` must carry at `block_time`
    /// (Dash Core GetNextWorkRequired(pindexPrev, pblock)) for any `prev_hash`
    /// on our best chain, not only the tip. nullopt when `prev_hash` is
    /// unknown, off the best chain, below height DGW_PAST_BLOCKS (Core
    /// answers powLimit there), or any of the DGW_PAST_BLOCKS headers ending
    /// at it is missing (below a fast-start anchor) or is the synthetic
    /// anchor itself (bits 0, time 0: dark_gravity_wave would average a zero
    /// target into the window). None of those is a network target to check
    /// against. `max_depth`: nullopt also when `prev_hash` is more than this
    /// many blocks below our tip, so a caller can refuse an old parent whose
    /// historic bits are easier than today's.
    std::optional<uint32_t> expected_bits_after(const uint256& prev_hash, int64_t block_time,
                                                uint32_t max_depth = UINT32_MAX) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_headers.find(prev_hash);
        if (it == m_headers.end()) return std::nullopt;
        const uint32_t h = it->second.height;
        auto at = m_height_index.find(h);
        if (at == m_height_index.end() || at->second != prev_hash) return std::nullopt;
        if (h > m_tip_height || m_tip_height - h > max_depth) return std::nullopt;
        if (h < static_cast<uint32_t>(DGW_PAST_BLOCKS)) return std::nullopt;
        for (uint32_t n = 0; n < static_cast<uint32_t>(DGW_PAST_BLOCKS); ++n) {
            const auto e = get_header_by_height_internal(h - n);
            if (!e || e->header.m_bits == 0) return std::nullopt;
        }
        auto get_ancestor = [this](uint32_t hh) -> std::optional<IndexEntry> {
            return this->get_header_by_height_internal(hh);
        };
        const uint32_t dgw = dark_gravity_wave(get_ancestor, h, m_params);
        return dgw_bits_for_block_time(dgw, it->second.header.m_bits, it->second.header.m_timestamp,
                                       block_time, m_params);
    }

    size_t size() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_headers.size();
    }

    // Median-time-past of the tip: median of the last 11 block timestamps
    // (dashcore GetMedianTimePast / BIP113). build_embedded_workdata() uses
    // mtp_at_tip+1 as the template mintime, so the embedded arm needs a real
    // MTP off the header chain to match dashd's GBT. Falls back to the tip
    // timestamp when fewer than 11 headers are indexed (cold start).
    uint32_t median_time_past() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull()) return 0;
        static constexpr int MEDIAN_SPAN = 11;
        std::vector<uint32_t> times;
        times.reserve(MEDIAN_SPAN);
        int64_t h = static_cast<int64_t>(m_tip_height);
        for (int i = 0; i < MEDIAN_SPAN && h >= 0; ++i, --h) {
            auto e = get_header_by_height_internal(static_cast<uint32_t>(h));
            if (!e) break;
            times.push_back(e->header.m_timestamp);
        }
        if (times.empty()) {
            auto it = m_headers.find(m_tip);
            return it != m_headers.end() ? it->second.header.m_timestamp : 0;
        }
        std::sort(times.begin(), times.end());
        return times[times.size() / 2];
    }

    /// Median-time-past of the block `hash` (Dash Core GetMedianTimePast: the
    /// median of its own and its 10 ancestors' timestamps). A block built on
    /// `hash` is valid only with a time above it ("time-too-old" otherwise).
    /// nullopt when `hash` is unknown, off our best chain, more than
    /// `max_depth` blocks below our tip, below height 10, or any of the 11
    /// headers is missing (below a fast-start anchor) or synthetic (time 0).
    std::optional<uint32_t> median_time_past_at(const uint256& hash,
                                                uint32_t max_depth = UINT32_MAX) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_headers.find(hash);
        if (it == m_headers.end()) return std::nullopt;
        const uint32_t h = it->second.height;
        auto at = m_height_index.find(h);
        if (at == m_height_index.end() || at->second != hash) return std::nullopt;
        if (h > m_tip_height || m_tip_height - h > max_depth) return std::nullopt;
        static constexpr uint32_t MEDIAN_SPAN = 11;
        if (h + 1 < MEDIAN_SPAN) return std::nullopt;
        std::vector<uint32_t> times;
        times.reserve(MEDIAN_SPAN);
        for (uint32_t n = 0; n < MEDIAN_SPAN; ++n) {
            const auto e = get_header_by_height_internal(h - n);
            if (!e || e->header.m_timestamp == 0) return std::nullopt;
            times.push_back(e->header.m_timestamp);
        }
        std::sort(times.begin(), times.end());
        return times[MEDIAN_SPAN / 2];
    }

    bool has_header(const uint256& hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_headers.count(hash) > 0;
    }

    std::optional<IndexEntry> get_header(const uint256& hash) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_headers.find(hash);
        return it != m_headers.end() ? std::optional{it->second} : std::nullopt;
    }

    std::optional<IndexEntry> get_header_by_height(uint32_t h) const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return get_header_by_height_internal(h);
    }

    /// One header, as a headers message of one (the same rules as add_headers).
    bool add_header(const BlockHeaderType& header) {
        PendingTipChange ptc;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            const std::vector<BlockHeaderType> one{header};
            HeaderMessage msg(one, header_work_floor_locked());
            if (!admit_locked(msg, 0)) return false;
            persist_tip();
            ptc = m_pending_tip_change;
            m_pending_tip_change.fired = false;
        }
        if (ptc.fired && m_on_tip_changed)
            m_on_tip_changed(ptc.old_tip, ptc.old_height, ptc.new_tip, ptc.new_height, ptc.was_reorg);
        return true;
    }

    /// One headers message. The work floor is read once, from the tip the
    /// message arrives on; a header refused by it is not stored and is not
    /// misbehaviour.
    int add_headers(const std::vector<BlockHeaderType>& headers) {
        int accepted = 0;
        PendingTipChange last_ptc;
        uint256 floor;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            floor = header_work_floor_locked();
        }
        HeaderMessage msg(headers, floor);
        // X11 is fast (~0.1ms per header) so large batches are fine
        static constexpr size_t BATCH_SIZE = 500;
        // The lock is released between slices. The slice merge below assumes
        // one writer (the io-thread header feed, live_feed.hpp): an add_header
        // from another thread between two slices would fire its own callback
        // from a tip this batch then reports past.
        for (size_t offset = 0; offset < headers.size(); offset += BATCH_SIZE) {
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                size_t end = std::min(offset + BATCH_SIZE, headers.size());
                for (size_t i = offset; i < end; ++i) {
                    if (admit_locked(msg, i))
                        ++accepted;
                }
                if (m_pending_tip_change.fired) {
                    // Merge this slice's change into the batch's: first old
                    // tip kept, newest tip taken, was_reorg recomputed against
                    // the first old tip on the current height index.
                    if (!last_ptc.fired) {
                        last_ptc = m_pending_tip_change;
                    } else {
                        last_ptc.step_reorg_seen = last_ptc.step_reorg_seen
                            || m_pending_tip_change.step_reorg_seen;
                        last_ptc.new_tip = m_pending_tip_change.new_tip;
                        last_ptc.new_height = m_pending_tip_change.new_height;
                        last_ptc.was_reorg = tip_change_is_reorg_locked(
                            last_ptc.old_tip, last_ptc.old_height);
                    }
                }
                m_pending_tip_change.fired = false;
            }
            if (offset + BATCH_SIZE < headers.size())
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        // WIRE BYTES. Each entry in a DASH `headers` message is an 80-byte
        // header plus a CompactSize(0) tx-count byte, so this is the exact
        // payload size for the batch (the message's own count varint aside) —
        // not an estimate. Counted for RECEIVED, not accepted: bytes are what
        // came off the wire whether or not the header was new.
        static constexpr uint64_t kWireBytesPerHeader = 81;
        m_hdr_wire_bytes += static_cast<uint64_t>(headers.size())
                            * kWireBytesPerHeader;
        m_hdr_received   += static_cast<uint64_t>(headers.size());
        m_hdr_accepted   += static_cast<uint64_t>(accepted);
        if (accepted > 0) {
            std::lock_guard<std::mutex> lock(m_mutex);
            persist_tip();
            uint32_t peer_tip = m_peer_tip_height.load(std::memory_order_relaxed);
            if (peer_tip > 0 && m_tip_height > 0) {
                // ── THE HEADER-BACKFILL PROGRESS LINE ────────────────────
                // Replaces the old `[DASH] Header sync: N/M (P%)`, which had
                // three defects that each cost time on 2026-08-04: no RATE and
                // no ETA (both had to be reconstructed by diffing log
                // timestamps by hand), no BYTES, and a throttle on height
                // ALONE — so a backfill that slowed to a crawl went quiet for
                // as long as it took to cover 2000 blocks, which is exactly
                // when an operator most needs a line. The new throttle is
                // 2000 headers OR 15 s, whichever comes FIRST.
                //
                // The old throttle also used a function-local `static`, i.e.
                // ONE counter shared by every HeaderChain in the process; the
                // member below is per-instance.
                const int64_t now = diag::steady_now_ms();
                if (!m_hdr_progress.started())
                    m_hdr_progress.start(m_tip_height, now);
                auto s = m_hdr_progress.sample(m_tip_height, now);
                const bool finishing = (100.0 * m_tip_height / peer_tip) >= 99.9;
                if (!s && finishing) s = m_hdr_progress.flush(m_tip_height, now);
                if (s) {
                    const uint64_t remaining =
                        peer_tip > m_tip_height ? (peer_tip - m_tip_height) : 0;
                    LOG_INFO
                        << "[REPLAY-PROGRESS] lane=hdr-backfill"
                        << " cursor=" << m_tip_height
                        << " target=" << peer_tip
                        << " done="
                        << diag::fmt1(diag::ProgressReporter::done_pct(
                               m_tip_height, peer_tip))
                        << "%"
                        << " rate=" << diag::fmt1(s->rate_per_s) << "hdr/s"
                        << " eta="
                        << diag::fmt_eta(diag::ProgressReporter::eta_s(
                               *s, remaining))
                        << " fetched=" << diag::fmt_bytes(m_hdr_wire_bytes)
                        << " received=" << m_hdr_received
                        << " accepted=" << m_hdr_accepted
                        << " elapsed=" << (s->total_ms / 1000) << "s";
                }
            }
        }
        if (last_ptc.fired && last_ptc.step_reorg_seen && !last_ptc.was_reorg)
            LOG_INFO << "[EMB-DASH] header batch passed through tips that left the"
                        " final chain; final tip "
                     << last_ptc.new_tip.GetHex().substr(0, 16) << "@"
                     << last_ptc.new_height << " still extends the previous tip "
                     << last_ptc.old_tip.GetHex().substr(0, 16) << "@"
                     << last_ptc.old_height << ", reported as no reorg";
        if (last_ptc.fired && m_on_tip_changed)
            m_on_tip_changed(last_ptc.old_tip, last_ptc.old_height, last_ptc.new_tip, last_ptc.new_height, last_ptc.was_reorg);
        // CP2 validate: received vs accepted. accepted==0 on a non-empty batch
        // is the Q3 silent-reject corner — with a checkpoint configured the
        // genesis stub is not seeded, so headers served from block 1 orphan-
        // reject invisibly. Log the first header's prev hash so orphan-vs-PoW
        // is distinguishable.
        // THROTTLED (was one line per message, unbounded). During tip-follow
        // this fires per header message forever and buries everything else;
        // the suppressor collapses it to one line per 30 s and CARRIES the
        // dropped count, so a storm is summarised rather than silently lost.
        // The accepted==0 corner below is deliberately NOT suppressed: it is
        // the diagnostic, not the noise.
        {
            const int64_t now = diag::steady_now_ms();
            static const std::string kKey = "hdr-cp2";
            if (m_hdr_cp2_log.allow(kKey, now))
                LOG_INFO << "[DASH] CP2 validate add_headers: received="
                         << headers.size() << " accepted=" << accepted
                         << " below_work_floor=" << msg.gate.refused()
                         << " suppressed=" << m_hdr_cp2_log.take_suppressed(kKey);
        }
        if (accepted == 0 && !headers.empty())
            LOG_INFO << "[DASH] CP2 validate: accepted==0 first_prev_block="
                     << headers.front().m_previous_block.GetHex();
        return accepted;
    }

    // Feature macro: the cold-start pre-anchor header backfill primitive
    // below exists. Guards the KAT so it still compiles on a pre-fix tree.
#ifndef C2POOL_PREANCHOR_SPAN_BACKFILL
#define C2POOL_PREANCHOR_SPAN_BACKFILL 1
#endif
    /// Install a PRE-ANCHOR header span that links DOWNWARD from a trusted,
    /// already-held block (the fast-start anchor). The forward add_header path
    /// cannot do this: a pre-anchor header's parent is not held, so it
    /// orphan-rejects (add_header_internal :660-661). At cold fast-start the
    /// chain holds a LONE anchor and none of the work-block headers BELOW it
    /// that the DIP-4 historical-snapshot auth (leg (b), historical_sml.hpp)
    /// must consult — so getqrinfo rotated-quarter snapshots fail closed with
    /// "block header not held". This walks DOWN from `anchor_hash` (which MUST
    /// be held) through the supplied getheaders batch, authenticating each
    /// parent by (1) X11(header) == the prev-hash its already-trusted child
    /// commits to, and (2) check_pow against pow_limit — exactly the two legs
    /// dashd requires of any header it stores. Headers that do not chain
    /// downward from the trusted anchor are IGNORED (fail closed). Does NOT
    /// move the tip / best-work: pre-anchor headers never compete for the tip,
    /// and the synthetic-anchor daemon-tip honesty guards stay intact. Nor are
    /// they ever a parent: add_header refuses a header whose parent lies below
    /// the anchor.
    ///
    /// REWARD-SAFETY: every installed header is bound to the release-pinned
    /// anchor by an unbroken X11 prev-hash chain AND is independently
    /// PoW-verified, so a wrong/forged header can never enter the view leg (b)
    /// consults. A lying peer that returns garbage produces no linkage → zero
    /// installs → leg (b) still fails closed.
    ///
    /// Returns the number of headers newly installed. A header the walk
    /// links that is ALREADY held (loaded from the header DB after a restart:
    /// the index rebuilt at load stops at the synthetic anchor) is re-entered
    /// into the height index — the same
    /// downward proof that installs a header also dates it — and counted in
    /// `*reindexed` when given. Without that, after a restart every
    /// pre-anchor HEIGHT lookup stayed empty for good while the hashes were
    /// held (measured live, 2026-10-28: an 896-header backfill reply landed
    /// and installed 0).
    size_t install_preanchor_span(const uint256& anchor_hash,
                                  const std::vector<BlockHeaderType>& batch,
                                  size_t* reindexed = nullptr)
    {
        if (reindexed) *reindexed = 0;
        std::lock_guard<std::mutex> lock(m_mutex);
        // The anchor is the trust root of the downward walk; it must be held.
        auto anchor_it = m_headers.find(anchor_hash);
        if (anchor_it == m_headers.end()) return 0;
        const uint32_t anchor_height = anchor_it->second.height;

        // Index the batch by X11 identity so prev-hash pointers can be
        // followed. A header's presence here means it hashes to a specific
        // block id; whether that id is TRUSTED is decided only by the walk.
        std::map<uint256, const BlockHeaderType*> by_hash;
        for (const auto& h : batch)
            by_hash[x11_hash(h)] = &h;

        // Bootstrap: the stored anchor entry keeps a SYNTHETIC prev (ZERO) so
        // it never masquerades as a daemon tip, so read the anchor's REAL
        // previous-block hash from the batch's own copy of the anchor header
        // (getheaders with hash_stop=anchor returns it as the terminal entry).
        // That copy is trusted the instant X11(copy) == the release-pinned
        // anchor hash — which is exactly its key in by_hash.
        auto anchor_hdr = by_hash.find(anchor_hash);
        if (anchor_hdr == by_hash.end()) return 0;   // span never reached the anchor

        uint32_t child_height = anchor_height;
        uint256  parent_hash  = anchor_hdr->second->m_previous_block;

        size_t installed = 0;
        while (!parent_hash.IsNull() && child_height > 0) {
            auto pit = by_hash.find(parent_hash);
            if (pit == by_hash.end()) break;   // bottom of the supplied span
            const BlockHeaderType& ph = *pit->second;
            const uint32_t parent_height = child_height - 1;
            // (1) X11 identity: pit was keyed by X11==parent_hash, and
            //     parent_hash is the value the trusted child commits to — the
            //     link is cryptographic. (2) PoW must be real.
            if (!check_pow(parent_hash, ph.m_bits, m_params.pow_limit)) {
                LOG_WARNING << "[EMB-DASH] pre-anchor backfill PoW FAIL at h="
                            << parent_height << " hash="
                            << parent_hash.GetHex().substr(0, 24)
                            << " — stop (fail closed)";
                break;
            }
            if (!m_headers.count(parent_hash)) {
                IndexEntry e;
                e.header     = ph;
                e.hash       = parent_hash;
                e.height     = parent_height;
                // Pre-anchor cumulative work is unknown (genesis..anchor not
                // held) and never consulted: these entries never enter tip
                // selection. Zero keeps them strictly below m_best_work.
                e.chain_work = uint256::ZERO;
                e.prev_hash  = ph.m_previous_block;
                e.status     = HEADER_VALID_CHAIN;
                m_headers[parent_hash] = e;
                // Bonus: back-fill the height index so get_header_by_height
                // resolves pre-anchor heights too (harmless — forward entries
                // at >= anchor are untouched; a later reorg rebuild walks from
                // the synthetic anchor and simply drops these again, which
                // leg (b)'s by-HASH lookup does not depend on).
                m_height_index[parent_height] = parent_hash;
                persist_header(e);
                ++installed;
            } else {
                auto hi = m_height_index.find(parent_height);
                if (hi == m_height_index.end() || hi->second != parent_hash) {
                    m_height_index[parent_height] = parent_hash;
                    if (reindexed) ++*reindexed;
                }
            }
            child_height = parent_height;
            parent_hash  = ph.m_previous_block;
        }
        if (installed)
            LOG_INFO << "[EMB-DASH] pre-anchor backfill INSTALLED " << installed
                     << " header(s) down to h=" << child_height
                     << " (X11-linked + PoW-verified from trusted anchor h="
                     << anchor_height << "); DIP-4 leg (b) can now consult them.";
        return installed;
    }

    std::vector<uint256> get_locator() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return get_locator_internal();
    }

    bool is_synced() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_tip.IsNull()) return false;
        auto it = m_headers.find(m_tip);
        if (it == m_headers.end()) return false;
        // A tip that does not run through the fast-start anchor is never a
        // synced tip, however fresh its timestamp.
        if (!descends_from_anchor_locked(it->second)) return false;
        // Signed tip age, as chain_rpc::sync_status computes it. Admission
        // takes a header up to MAX_TIME_AHEAD past the clock; such a tip has
        // a negative age and counts as synced.
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        const int64_t age = now - static_cast<int64_t>(it->second.header.m_timestamp);
        return age < 86400; // 24 hours
    }

    /// Dash Core max_tip_age default: DEFAULT_MAX_TIP_AGE{6h} (v24.0.2
    /// src/kernel/chainstatemanager_opts.h:18).
    static constexpr int64_t IBD_MAX_TIP_AGE_SEC = 6 * 60 * 60;

    /// Dash Core Chainstate::IsInitialBlockDownload (validation.cpp:1981-2003)
    /// on the header tip. True while there is no tip, while the tip does not
    /// run through the fast-start anchor, or while the tip time is more than
    /// IBD_MAX_TIP_AGE_SEC before this chain's clock (set_clock). The anchor
    /// rule stands in for Core's minimum chain work term (validation.cpp:
    /// 1995-1997): Dash sets nMinimumChainWork (v24.0.2 chainparams.cpp:231
    /// mainnet, :443 testnet), but this header chain is rooted at the
    /// fast-start anchor and holds no total work below it to compare.
    /// is_synced() uses the same anchor rule. The first false is latched and
    /// returned from then on, as Core latches m_cached_finished_ibd. Core's
    /// LoadingBlocks() case has no counterpart here.
    bool is_initial_block_download() const {
        if (m_cached_finished_ibd.load(std::memory_order_relaxed)) return false;
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_cached_finished_ibd.load(std::memory_order_relaxed)) return false;
        if (m_tip.IsNull()) return true;
        auto it = m_headers.find(m_tip);
        if (it == m_headers.end()) return true;
        if (!descends_from_anchor_locked(it->second)) return true;
        if (static_cast<int64_t>(it->second.header.m_timestamp) < m_now() - IBD_MAX_TIP_AGE_SEC)
            return true;
        LOG_INFO << "[EMB-DASH] Leaving InitialBlockDownload (latching to false)";
        m_cached_finished_ibd.store(true, std::memory_order_relaxed);
        return false;
    }

    void set_peer_tip_height(uint32_t height) { m_peer_tip_height.store(height); }

    /// The PEER-ADVERTISED best height, lock-free. Distinct from height(),
    /// which is OUR OWN tip behind m_mutex: this is the only height in the
    /// class that comes from outside this process, which is what makes it
    /// usable as an independent reference by the serve-staleness sentinel
    /// (coin/serve_staleness.hpp). Read-only accessor over an atomic that
    /// already existed and is already written on the io thread
    /// (main_dash.cpp: the coin-p2p peer-height callback) — it adds no new
    /// synchronisation and takes no lock the serve path holds. 0 = never
    /// advertised, which is "unknown", NOT "we are current".
    uint32_t peer_tip_height() const
    { return m_peer_tip_height.load(std::memory_order_relaxed); }

    /// Refuse (default) or log-and-accept a header whose bits are not the DGW
    /// bits of its own window. The mismatch is logged either way; testnet
    /// always accepts (its min-difficulty rules are not modelled). A window
    /// that is not fully held is refused on mainnet either way.
    void set_refuse_dgw_mismatch(bool refuse) { m_refuse_dgw_mismatch = refuse; }
    bool refuse_dgw_mismatch() const { return m_refuse_dgw_mismatch; }

    /// The clock the two-hour future limit reads, in seconds since the epoch.
    /// The system clock unless set (tests set a fixed one).
    void set_clock(std::function<int64_t()> now) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_now = now ? std::move(now) : std::function<int64_t()>(system_now);
    }

    /// Headers the work floor refused (each refused chain counts once), and of
    /// those the ones refused because a proof of work missed its bits.
    uint64_t headers_below_work_floor() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_below_work_floor;
    }
    uint64_t headers_bad_proof() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_work_bad_proof;
    }

    /// Backfill progress line throttle: at most one line per `headers` of
    /// forward progress OR per `ms` of wall clock, whichever comes first.
    /// Telemetry only; exposed so a KAT can prove the line fires without
    /// mining 2000 headers, and so an operator can tighten it during a debug
    /// session without a rebuild-and-redeploy.
    void set_progress_throttle(uint64_t headers, int64_t ms)
    {
        m_hdr_progress = diag::ProgressReporter(headers, ms);
    }

    /// The block a ChainLock locks: its height and hash.
    struct LockedBlock {
        uint32_t height{0};
        uint256  hash;
    };

    /// A ChainLock the caller has BLS-verified (main_dash: the maintainer's
    /// on_new_chainlock, after its verifier accepted the signature; nothing
    /// here checks a signature). Dash Core keeps the locked block on its
    /// active chain (its ChainLock handler, EnforceBestChainLock): a header at
    /// or above the locked height that is not on the locked block's chain
    /// does not compete for the tip, and a tip off that chain moves to the
    /// header with the most work held on it, also when that is less work than
    /// the tip had. A lock below the one held, or another block at its
    /// height, changes nothing. A lock whose header is not held yet is kept
    /// and applied when the header arrives. Returns true when the tip moved;
    /// the tip-changed callback then fires as for a headers message.
    bool apply_verified_chainlock(uint32_t height, const uint256& hash) {
        if (hash.IsNull()) return false;
        PendingTipChange ptc;
        bool moved = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_chainlock
                && (height < m_chainlock->height
                    || (height == m_chainlock->height && hash != m_chainlock->hash)))
                return false;
            m_chainlock = LockedBlock{height, hash};
            moved = enforce_chainlock_locked();
            if (!moved) return false;
            persist_tip();
            ptc = m_pending_tip_change;
            m_pending_tip_change.fired = false;
        }
        if (ptc.fired && m_on_tip_changed)
            m_on_tip_changed(ptc.old_tip, ptc.old_height, ptc.new_tip, ptc.new_height, ptc.was_reorg);
        return moved;
    }

    /// The ChainLock held (the newest verified one given), if any.
    std::optional<LockedBlock> chainlock() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_chainlock;
    }

    void set_dynamic_checkpoint(uint32_t height, const uint256& hash) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (height > m_tip_height) {
            IndexEntry entry;
            entry.hash = hash;
            entry.height = height;
            entry.chain_work = uint256::ONE;
            entry.prev_hash = uint256::ZERO;
            entry.status = HEADER_VALID_CHAIN;
            m_headers[hash] = entry;
            m_height_index[height] = hash;
            m_tip = hash;
            m_tip_height = height;
            m_best_work = entry.chain_work;
            persist_header(entry);
            persist_tip();
            LOG_INFO << "[EMB-DASH] Dynamic checkpoint: height=" << height
                     << " hash=" << hash.GetHex().substr(0, 16);
        }
    }

    const DashChainParams& params() const { return m_params; }

    // (old_tip, old_height, new_tip, new_height, was_reorg). was_reorg lets the
    // SML axis wipe + cold-resync when the tip jumped branches (see PendingTipChange).
    using TipChangedCallback = std::function<void(const uint256&, uint32_t, const uint256&, uint32_t, bool)>;
    void set_on_tip_changed(TipChangedCallback cb) { m_on_tip_changed = std::move(cb); }

private:
    /// Take up the stored headers under THIS build's fast-start anchor.
    ///
    /// Two things a store may hold do not fit it: a tip that is on no chain
    /// through the anchor, and headers at or above the anchor on no chain
    /// through it. Both come from a build without this anchor or with another
    /// one, for example a newer build that started from a later block.
    ///
    ///  - The tip is re-selected: the highest-work stored header that descends
    ///    from the anchor, at least the anchor itself. If the anchor is not
    ///    held, init() starts from it as with an empty store.
    ///  - Those headers are removed. A header the store holds is refused as a
    ///    duplicate, so the chain would end below the first of them. The network
    ///    sends them again, and they are judged on their real parent.
    ///
    /// Headers below the anchor stay, for lookups.
    void reselect_anchored_tip()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_params.fast_start_checkpoint.has_value() || m_headers.empty()) return;
        const auto& cp = m_params.fast_start_checkpoint.value();
        const auto anchor_it = m_headers.find(cp.hash);

        // Descent by height order: an entry descends iff it is the anchor or
        // its parent descends. One pass over the entries at or above it.
        std::vector<const IndexEntry*> above;
        for (const auto& [h, e] : m_headers)
            if (e.height >= cp.height) above.push_back(&e);
        std::sort(above.begin(), above.end(),
                  [](const IndexEntry* a, const IndexEntry* b) { return a->height < b->height; });
        std::set<uint256> desc;
        std::vector<uint256> off;
        const IndexEntry* best = anchor_it != m_headers.end() ? &anchor_it->second : nullptr;
        for (const IndexEntry* e : above) {
            if (e->hash != cp.hash && desc.count(e->prev_hash) == 0) { off.push_back(e->hash); continue; }
            desc.insert(e->hash);
            if (e->chain_work > best->chain_work
                || (e->chain_work == best->chain_work && e->height > best->height))
                best = e;
        }

        if (best == nullptr) {
            // A store written before this anchor existed (its tip below the
            // anchor, or on no chain through it). Start from the anchor exactly
            // as an empty store does: init() seeds it and selects it as the tip
            // right after this returns.
            if (!m_tip.IsNull())
                LOG_WARNING << "[EMB-DASH] stored tip h=" << m_tip_height << " "
                            << m_tip.GetHex().substr(0, 16)
                            << " is not on a chain through the fast-start anchor h="
                            << cp.height << " (not held); starting from the anchor";
            m_tip.SetNull();
            m_tip_height = 0;
            m_best_work = uint256::ZERO;
            m_height_index.clear();
        } else if (desc.count(m_tip) == 0) {
            LOG_WARNING << "[EMB-DASH] stored tip h=" << m_tip_height << " "
                        << m_tip.GetHex().substr(0, 16)
                        << " does not run through the fast-start anchor; tip re-selected"
                           " at h=" << best->height << " " << best->hash.GetHex().substr(0, 16);
            m_tip = best->hash;
            m_tip_height = best->height;
            m_best_work = best->chain_work;
            rebuild_height_index(m_tip);
            m_dirty_headers.insert(m_tip);   // flush_dirty() writes the tip only with a dirty entry
            persist_tip();
        }
        if (off.empty()) return;
        LOG_WARNING << "[EMB-DASH] " << off.size() << " stored header(s) from the fast-start"
                       " anchor h=" << cp.height << " up are on no chain through it (another"
                       " build's anchor); removed, the network sends them again";
        for (const auto& h : off) m_headers.erase(h);
        if (!m_db || !m_db->is_open()) return;
        auto batch = m_db->create_batch();
        for (const auto& h : off) batch.remove(header_key(h));
        // A header that is still on disk is found and removed at the next start.
        if (!batch.commit_sync())
            LOG_WARNING << "[EMB-DASH] removing them from the store on disk FAILED";
    }

    /// Does `e` lie on a chain through the fast-start anchor? Always true for
    /// a store without one (it syncs from genesis). Caller holds m_mutex.
    ///
    /// The walk stops at the first ancestor that is on the current best chain
    /// at its height, provided that chain itself runs through the anchor: the
    /// tip only moves to descendants (this rule), so that is the usual case
    /// and a linear extension costs one lookup. A side branch costs its depth.
    ///
    /// INVARIANT the shortcut relies on: at heights between the anchor and the
    /// tip, m_height_index holds the best chain (reindex_from_fork_point on
    /// every non-linear tip change), and it holds no entry above the tip
    /// (reindex_from_fork_point drops them; a linear extension adds only the
    /// new tip's height). Anything that moves the tip without these breaks
    /// it (e.g. set_dynamic_checkpoint, not used by the Dash node: it keeps
    /// the heights below its stub). tip_change_is_reorg_locked relies on the
    /// same invariant.
    bool descends_from_anchor_locked(const IndexEntry& e) const
    {
        if (!m_params.fast_start_checkpoint.has_value()) return true;
        const auto& cp = m_params.fast_start_checkpoint.value();
        if (e.height < cp.height) return false;
        if (e.height == cp.height) return e.hash == cp.hash;
        auto anchor_at = m_height_index.find(cp.height);
        const bool best_runs_through_anchor =
            m_tip_height >= cp.height && anchor_at != m_height_index.end()
            && anchor_at->second == cp.hash;
        uint256  h  = e.prev_hash;
        uint32_t ht = e.height - 1;
        while (true) {
            if (ht < cp.height) return false;
            if (ht == cp.height) return h == cp.hash;
            if (best_runs_through_anchor && ht <= m_tip_height) {
                auto at = m_height_index.find(ht);
                if (at != m_height_index.end() && at->second == h) return true;
            }
            auto it = m_headers.find(h);
            if (it == m_headers.end()) return false;
            h = it->second.prev_hash;
            --ht;
        }
    }

    static int64_t system_now() { return static_cast<int64_t>(std::time(nullptr)); }

    /// How far ahead of the clock a header's time may be (chain.h:24).
    static constexpr int64_t MAX_TIME_AHEAD = 2 * 60 * 60;

    /// Is `prev` the fast-start anchor or above it? Always true for a store
    /// without one. Caller holds m_mutex.
    bool parent_on_anchor_locked(const IndexEntry& prev) const {
        if (!m_params.fast_start_checkpoint.has_value()) return true;
        const auto& cp = m_params.fast_start_checkpoint.value();
        if (prev.height != cp.height) return prev.height > cp.height;
        return prev.hash == cp.hash;
    }

    /// The time a header on `prev` must be above: the median time past of
    /// `prev`, i.e. the median of its own and its 10 ancestors' times
    /// (chain.h:281-295; fewer only near genesis, where the chain has fewer).
    ///
    /// Within 10 blocks above the fast-start anchor (or above a genesis stub)
    /// some of those times are not held: the anchor entry is synthetic (bits 0,
    /// time 0) and nothing below it is linked. The rule then takes the least
    /// value that median can have, whatever the missing times are: with u of
    /// the n times missing, the (n/2 - u)-th smallest held time (0-based), and
    /// no floor (-1) when n/2 < u, i.e. fewer than 6 of 11 held. That never
    /// refuses a header the full rule accepts, and it is the full rule once all
    /// 11 are held (from anchor+12 on). The near-anchor DGW bound is of the
    /// same kind. Caller holds m_mutex.
    int64_t median_time_floor_locked(const IndexEntry& prev) const {
        static constexpr uint32_t MEDIAN_SPAN = 11;
        const uint32_t n = std::min<uint32_t>(MEDIAN_SPAN, prev.height + 1);
        std::vector<int64_t> times;
        times.reserve(n);
        const IndexEntry* e = &prev;
        while (times.size() < n && e->header.m_bits != 0) {
            times.push_back(e->header.m_timestamp);
            if (e->prev_hash.IsNull()) break;
            auto it = m_headers.find(e->prev_hash);
            if (it == m_headers.end()) break;
            e = &it->second;
        }
        const std::size_t missing = n - times.size();
        const std::size_t mid = n / 2;
        if (mid < missing) return -1;
        std::sort(times.begin(), times.end());
        return times[mid - missing];
    }

    /// One headers message: each header's X11 hash (its block id and its proof
    /// of work), computed at most once, and the work rule over the message.
    struct HeaderMessage {
        /// A header as the work rule reads it: its parent link and position.
        struct Link {
            uint256     m_previous_block;
            std::size_t index{0};
        };

        HeaderMessage(const std::vector<BlockHeaderType>& hs, const uint256& floor)
            : headers(hs), ids(hs.size()), links(make_links(hs)), gate(links, floor) {}
        HeaderMessage(const HeaderMessage&) = delete;
        HeaderMessage& operator=(const HeaderMessage&) = delete;

        const uint256& id(std::size_t k) {
            if (!ids[k]) ids[k] = x11_hash(headers[k]);
            return *ids[k];
        }

        const std::vector<BlockHeaderType>&  headers;
        std::vector<std::optional<uint256>>  ids;
        const std::vector<Link>              links;   // before gate: gate reads it
        core::coin::HeaderBatchWork<std::vector<Link>> gate;

    private:
        static std::vector<Link> make_links(const std::vector<BlockHeaderType>& hs) {
            std::vector<Link> out;
            out.reserve(hs.size());
            for (std::size_t k = 0; k < hs.size(); ++k)
                out.push_back(Link{hs[k].m_previous_block, k});
            return out;
        }
    };

    /// The total work a chain of headers needs to be stored: the tip's work
    /// less 144 tip blocks (core/coin/header_work_floor.hpp). No minimum chain
    /// work: the chain is rooted at the fast-start anchor. None on a network
    /// with minimum-difficulty blocks (testnet). Caller holds m_mutex.
    uint256 header_work_floor_locked() const {
        if (m_params.allow_min_difficulty || m_tip.IsNull()) return uint256::ZERO;
        auto it = m_headers.find(m_tip);
        if (it == m_headers.end()) return uint256::ZERO;
        return core::coin::header_work_floor(m_best_work, get_block_proof(it->second.header.m_bits),
                                             uint256::ZERO);
    }

    /// headers[i] of `msg`: stored when its parent is held, it is not stored
    /// yet, the work rule allows it and add_header_internal's rules pass.
    /// Caller holds m_mutex.
    bool admit_locked(HeaderMessage& msg, std::size_t i) {
        const BlockHeaderType& header = msg.headers[i];
        if (header.m_previous_block.IsNull())
            return add_genesis_locked(header, msg.id(i));
        auto prev_it = m_headers.find(header.m_previous_block);
        if (prev_it == m_headers.end())
            return false; // orphan
        const uint256 bhash = msg.id(i);
        if (m_headers.count(bhash))
            return false;

        // The work rule comes before the proof-of-work check, and asks for a
        // header's proof of work only when its claimed work is needed.
        const auto hash_of = [&msg](const HeaderMessage::Link& l) { return msg.id(l.index); };
        const auto proof_of = [&msg](const HeaderMessage::Link& l) {
            return get_block_proof(msg.headers[l.index].m_bits);
        };
        const auto pow_ok = [this, &msg](std::size_t k) {
            return check_pow(msg.id(k), msg.headers[k].m_bits, m_params.pow_limit);
        };
        const std::size_t bad_before = msg.gate.bad_proof();
        if (!msg.gate.allows(i, prev_it->second.chain_work, hash_of, proof_of, pow_ok)) {
            ++m_below_work_floor;
            if (msg.gate.bad_proof() != bad_before) ++m_work_bad_proof;
            if (m_below_work_floor <= 5 || m_below_work_floor % 1000 == 0)
                LOG_INFO << "[EMB-DASH] header h=" << (prev_it->second.height + 1) << " "
                         << bhash.GetHex().substr(0, 16)
                         << " starts a chain below the work floor; not stored (#"
                         << m_below_work_floor << ")";
            return false;
        }
        return add_header_internal(header, bhash, prev_it->second);
    }

    bool add_genesis_locked(const BlockHeaderType& header, const uint256& bhash) {
        if (m_headers.count(bhash))
            return false;
        if (bhash != m_params.genesis_hash) return false;
        // Only an EMPTY store starts from the genesis header: the branch
        // below sets the tip, its height and the best work. A store that
        // already has a tip (a fast-start anchor, or any chain) keeps it.
        // Pre-anchor history is the backfill walk's.
        if (!m_tip.IsNull()) return false;
        IndexEntry entry;
        entry.header = header;
        entry.hash = bhash;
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
        LOG_INFO << "[EMB-DASH] Genesis: hash=" << bhash.GetHex().substr(0, 16);
        return true;
    }

    /// Log a refused header: the first five of each kind, then every 1000th.
    static void note_refused(uint64_t& count, uint32_t height, const uint256& bhash, const char* why) {
        ++count;
        if (count <= 5 || count % 1000 == 0)
            LOG_WARNING << "[EMB-DASH] header h=" << height << " " << bhash.GetHex().substr(0, 16)
                        << " refused: " << why << " (#" << count << ")";
    }

    /// `header` (X11 hash `bhash`) on its held parent `prev`.
    bool add_header_internal(const BlockHeaderType& header, const uint256& bhash, const IndexEntry& prev) {
        uint32_t new_height = prev.height + 1;

        // The fast-start anchor is the store's checkpoint (validation.cpp:
        // 4506-4516): a header's parent is the anchor or lies above it. The
        // pre-anchor span is held for lookups only and is never a parent.
        if (!parent_on_anchor_locked(prev)) {
            note_refused(m_below_anchor_logs, new_height, bhash,
                         "its parent lies below the fast-start anchor");
            return false;
        }

        // X11 PoW check (X11 is fast — no need for skip optimization like scrypt)
        if (!check_pow(bhash, header.m_bits, m_params.pow_limit)) {
            static int pow_fail_count = 0;
            if (pow_fail_count++ < 5)
                LOG_WARNING << "[EMB-DASH] PoW FAIL at height=" << new_height
                            << " hash=" << bhash.GetHex().substr(0, 24)
                            << " bits=0x" << std::hex << header.m_bits << std::dec;
            return false;
        }

        // DarkGravityWave v3 difficulty validation
        if (!validate_difficulty(header, new_height)) {
            static int diff_fail_count = 0;
            if (diff_fail_count++ < 5)
                LOG_WARNING << "[EMB-DASH] Difficulty FAIL at height=" << new_height
                            << " bits=0x" << std::hex << header.m_bits << std::dec;
            return false;
        }

        // Time (validation.cpp:4518-4525): above the median time past of the
        // parent, and at most two hours (chain.h:24) ahead of the clock.
        if (static_cast<int64_t>(header.m_timestamp) <= median_time_floor_locked(prev)) {
            note_refused(m_time_old_logs, new_height, bhash,
                         "its time is not above the median time past of its parent");
            return false;
        }
        if (static_cast<int64_t>(header.m_timestamp) > m_now() + MAX_TIME_AHEAD) {
            note_refused(m_time_new_logs, new_height, bhash,
                         "its time is more than two hours ahead of the clock");
            return false;
        }

        IndexEntry entry;
        entry.header = header;
        entry.hash = bhash;
        entry.height = new_height;
        entry.chain_work = prev.chain_work + get_block_proof(header.m_bits);
        entry.prev_hash = header.m_previous_block;
        entry.status = HEADER_VALID_CHAIN;

        m_headers[bhash] = entry;
        persist_header(entry);

        // The tip moves only to a header with strictly more work than the
        // tip (Dash Core: the first header seen of equal work stays,
        // validation.cpp CBlockIndexWorkComparator). A second header of equal
        // work at the tip's height is stored and does not take the tip; a
        // verified ChainLock decides between the two (apply_verified_chainlock).
        bool dominated = entry.chain_work > m_best_work;
        // A store that started from the fast-start anchor keeps a best chain
        // that runs through the anchor. A header that does not descend from
        // it is stored (lookups keep working) but never competes for the tip,
        // whatever its work: below the anchor the store holds no cumulative
        // work to compare against.
        if (dominated && !descends_from_anchor_locked(entry)) {
            const uint64_t n_nd = ++m_not_descending_logs;
            if (n_nd <= 5 || n_nd % 1000 == 0)
                LOG_INFO << "[EMB-DASH] header h=" << new_height << " "
                         << bhash.GetHex().substr(0, 16)
                         << " does not descend from the fast-start anchor; it"
                            " does not compete for the tip (#"
                         << n_nd << ")";
            dominated = false;
        }
        // A header that is not on the chain of a verified ChainLock does not
        // compete for the tip, whatever its work (Dash Core's ChainLock
        // handler keeps the locked block on the active chain).
        if (dominated && conflicts_with_chainlock_locked(entry)) {
            const uint64_t n_cl = ++m_chainlock_conflict_logs;
            if (n_cl <= 5 || n_cl % 1000 == 0)
                LOG_INFO << "[EMB-DASH] header h=" << new_height << " "
                         << bhash.GetHex().substr(0, 16)
                         << " is not on the chain of the ChainLock at h="
                         << m_chainlock->height << " "
                         << m_chainlock->hash.GetHex().substr(0, 16)
                         << "; it does not compete for the tip (#" << n_cl << ")";
            dominated = false;
        }
        if (dominated) {
            move_tip_locked(entry);
        } else if (m_chainlock && bhash == m_chainlock->hash) {
            // The header of a ChainLock that arrived before it.
            enforce_chainlock_locked();
        }

        return true;
    }

    // Dash difficulty algorithm activation heights (from chainparams.cpp)
    static constexpr uint32_t MAINNET_DGW_HEIGHT = 34140;
    static constexpr uint32_t TESTNET_DGW_HEIGHT = 4002;

    bool validate_difficulty(const BlockHeaderType& header, uint32_t new_height) {
        // The first DGW window above the fast-start anchor reaches below it,
        // where the store holds no headers, so full DGW cannot be computed
        // there. Bound it instead by the DGW clamp: a DGW target is at most 3x
        // the average target of its window. This bound assumes the window's
        // pre-anchor blocks are not easier than the easiest known target (the
        // pinned anchor and this header's own ancestors above it); it must be
        // re-checked at every re-pin of the anchor. (Testnet's min-difficulty
        // blocks are exempt, as below.)
        if (m_params.fast_start_checkpoint.has_value()) {
            const auto& cp = m_params.fast_start_checkpoint.value();
            if (new_height > cp.height && new_height <= cp.height + DGW_PAST_BLOCKS) {
                const bool min_diff_block = m_params.allow_min_difficulty
                    && header.m_bits == m_params.pow_limit.GetCompact();
                if (cp.has_header && !min_diff_block) {
                    uint256 easiest = target_from_bits(cp.hdr_bits);
                    auto it = m_headers.find(header.m_previous_block);
                    while (it != m_headers.end() && it->second.height > cp.height) {
                        const uint256 t = target_from_bits(it->second.header.m_bits);
                        if (t > easiest) easiest = t;
                        it = m_headers.find(it->second.prev_hash);
                    }
                    uint256 bound = easiest;
                    bound *= 3u;
                    if (bound > m_params.pow_limit) bound = m_params.pow_limit;
                    if (target_from_bits(header.m_bits) > bound) {
                        const uint64_t n_na = ++m_near_anchor_logs;
                        if (n_na <= 5 || n_na % 1000 == 0)
                            LOG_WARNING << "[EMB-DASH] header h=" << new_height
                                        << " bits=0x" << std::hex << header.m_bits
                                        << std::dec << " is easier than 3x the"
                                           " anchor window allows (#"
                                        << n_na << ")";
                        return false;
                    }
                }
                return true;
            }
        }
        uint32_t dgw_height = m_params.allow_min_difficulty ? TESTNET_DGW_HEIGHT : MAINNET_DGW_HEIGHT;
        if (new_height <= dgw_height + DGW_PAST_BLOCKS + 2) return true;

        auto prev_it = m_headers.find(header.m_previous_block);
        if (prev_it == m_headers.end()) return false;

        // DGW over THIS header's own ancestors (prev links), not the best
        // chain's height index: a header on a side branch is judged by the
        // window it actually extends. A synthetic root (the fast-start anchor,
        // a genesis stub: bits 0) holds no bits, so the window stops there.
        std::vector<IndexEntry> window;
        window.reserve(static_cast<size_t>(DGW_PAST_BLOCKS));
        for (auto it = prev_it;
             it != m_headers.end() && window.size() < static_cast<size_t>(DGW_PAST_BLOCKS);
             it = m_headers.find(it->second.prev_hash)) {
            if (it->second.header.m_bits == 0) break;
            window.push_back(it->second);
            if (it->second.prev_hash.IsNull()) break;
        }
        const uint32_t top = prev_it->second.height;
        // A window that is not fully held is not judged as valid: mainnet
        // refuses the header. Above a fast-start anchor the window is held from
        // anchor+25 on (anchor+1 .. anchor+24 take the bound above). Testnet
        // accepts it, as it accepts a DGW mismatch below.
        if (window.size() < static_cast<size_t>(DGW_PAST_BLOCKS)) {
            if (m_params.allow_min_difficulty) return true;
            const uint64_t n_wh = ++m_window_not_held_logs;
            if (n_wh <= 5 || n_wh % 1000 == 0)
                LOG_WARNING << "[EMB-DASH] header h=" << new_height
                            << " refused: its DGW window is not fully held ("
                            << window.size() << " of " << DGW_PAST_BLOCKS << ", #"
                            << n_wh << ")";
            return false;
        }
        auto get_ancestor = [&window, top](uint32_t h) -> std::optional<IndexEntry> {
            if (h > top || top - h >= window.size()) return std::nullopt;
            return window[top - h];
        };

        uint32_t expected_bits = dark_gravity_wave(
            get_ancestor, prev_it->second.height, m_params);

        if (m_params.allow_min_difficulty) {
            uint32_t pow_limit_bits = m_params.pow_limit.GetCompact();
            if (header.m_bits == pow_limit_bits)
                return true;
        }

        if (header.m_bits != expected_bits) {
            static int mismatch_count = 0;
            mismatch_count++;
            if (mismatch_count <= 10 || mismatch_count % 10000 == 0)
                LOG_WARNING << "[EMB-DASH] DGW mismatch #" << mismatch_count
                            << " at height=" << new_height
                            << " actual=0x" << std::hex << header.m_bits
                            << " expected=0x" << expected_bits << std::dec;
            // Mainnet refuses a header whose bits are not the DGW bits of its
            // own window. Testnet has min-difficulty rules this port does not
            // model, so there a mismatch is logged and accepted as before;
            // set_refuse_dgw_mismatch(false) does the same on mainnet.
            return m_params.allow_min_difficulty || !m_refuse_dgw_mismatch;
        }

        return true;
    }

    std::optional<IndexEntry> get_header_by_height_internal(uint32_t h) const {
        auto it = m_height_index.find(h);
        if (it == m_height_index.end()) return std::nullopt;
        auto hit = m_headers.find(it->second);
        return hit != m_headers.end() ? std::optional{hit->second} : std::nullopt;
    }

    /// Make `entry` (held, on a chain through the anchor) the tip, from any
    /// tip: a linear extension adds one height-index entry, anything else
    /// re-points the index from the fork point up (reindex_from_fork_point).
    /// The change is recorded for the tip-changed
    /// callback, which fires once per message after the mutex is released.
    /// m_best_work becomes the new tip's work, also when that is less (a
    /// ChainLock moved the tip). Caller holds m_mutex.
    void move_tip_locked(const IndexEntry& entry) {
        uint32_t old_height = m_tip_height;
        uint256  old_tip = m_tip;
        m_best_work = entry.chain_work;
        m_tip = entry.hash;
        m_tip_height = entry.height;
        bool linear_extension =
            entry.height == old_height + 1
            && entry.prev_hash == m_height_index[old_height];
        if (linear_extension) {
            m_height_index[entry.height] = entry.hash;
        } else {
            reindex_from_fork_point(entry);
            // SPV B4 (parity audit): alert on deep reorgs — operator
            // visibility for serious network events. Threshold 3 blocks
            // since Dash ChainLocks make anything deeper very rare.
            int32_t depth = static_cast<int32_t>(old_height)
                          - static_cast<int32_t>(entry.height) + 1;
            if (old_height > entry.height && depth >= 3) {
                LOG_WARNING << "[EMB-DASH] DEEP REORG: old_tip="
                            << old_tip.GetHex().substr(0, 16)
                            << "@" << old_height << " → new_tip="
                            << entry.hash.GetHex().substr(0, 16)
                            << "@" << entry.height
                            << " (depth=" << depth << ")";
            } else if (old_height > 0) {
                LOG_INFO << "[EMB-DASH] reorg: old_tip="
                         << old_tip.GetHex().substr(0, 16)
                         << "@" << old_height << " → new_tip="
                         << entry.hash.GetHex().substr(0, 16)
                         << "@" << entry.height;
            }
        }
        // While a change is pending (not yet delivered to the consumers),
        // later tip moves keep its FIRST old tip: the consumers still hold
        // state up to that tip, so the reported transition is first old
        // tip -> current tip. was_reorg is then exactly "the current tip
        // does not descend from the first old tip". A flip and back inside
        // one batch is not a reorg for them; a flip followed by a linear
        // extension still is.
        const bool step_reorg = !linear_extension && old_height > 0;
        if (!m_pending_tip_change.fired) {
            m_pending_tip_change.old_tip = old_tip;
            m_pending_tip_change.old_height = old_height;
            m_pending_tip_change.step_reorg_seen = step_reorg;
        } else {
            m_pending_tip_change.step_reorg_seen =
                m_pending_tip_change.step_reorg_seen || step_reorg;
        }
        m_pending_tip_change.fired = true;
        m_pending_tip_change.new_tip = entry.hash;
        m_pending_tip_change.new_height = entry.height;
        m_pending_tip_change.was_reorg = tip_change_is_reorg_locked(
            m_pending_tip_change.old_tip, m_pending_tip_change.old_height);
    }

    /// The hash of `e`'s ancestor at height `h` (`e` itself at its own
    /// height); null when `h` is above `e` or the walk leaves the store.
    /// Caller holds m_mutex.
    uint256 ancestor_at_locked(const IndexEntry& e, uint32_t h) const {
        if (h > e.height) return uint256();
        if (h == e.height) return e.hash;
        uint256  cur = e.prev_hash;
        uint32_t ht  = e.height - 1;
        while (ht > h) {
            auto it = m_headers.find(cur);
            if (it == m_headers.end()) return uint256();
            cur = it->second.prev_hash;
            --ht;
        }
        return cur;
    }

    /// Is `e` at or above the ChainLock height and off the locked block's
    /// chain? A header below the lock height is not judged here, and so is a
    /// header whose ancestry leaves the store. Caller holds m_mutex.
    bool conflicts_with_chainlock_locked(const IndexEntry& e) const {
        if (!m_chainlock || e.height < m_chainlock->height) return false;
        const uint256 at = ancestor_at_locked(e, m_chainlock->height);
        return !at.IsNull() && at != m_chainlock->hash;
    }

    /// Keep the tip on the chain of the ChainLock held: when the locked
    /// header is held, descends from the anchor and the tip's chain does not
    /// hold it, the tip moves to the header with the most work on the locked
    /// block's chain (the locked block itself when it has no held child).
    /// Returns true when the tip moved. Caller holds m_mutex.
    bool enforce_chainlock_locked() {
        if (!m_chainlock) return false;
        const uint32_t lh = m_chainlock->height;
        const uint256  lhash = m_chainlock->hash;
        auto it = m_headers.find(lhash);
        if (it == m_headers.end() || it->second.height != lh) return false;
        if (!descends_from_anchor_locked(it->second)) return false;
        if (lh <= m_tip_height) {
            auto at = m_height_index.find(lh);
            if (at != m_height_index.end() && at->second == lhash) return false;
        }
        const IndexEntry* best = &it->second;
        for (const auto& [h, e] : m_headers) {
            if (e.height <= lh || e.chain_work <= best->chain_work) continue;
            if (ancestor_at_locked(e, lh) == lhash) best = &e;
        }
        LOG_WARNING << "[EMB-DASH] ChainLock h=" << lh << " "
                    << lhash.GetHex().substr(0, 16)
                    << " is not on our chain (tip h=" << m_tip_height << " "
                    << m_tip.GetHex().substr(0, 16) << "); the tip moves to h="
                    << best->height << " " << best->hash.GetHex().substr(0, 16);
        move_tip_locked(*best);
        return true;
    }

    // True when the current best chain does not run through (old_tip,
    // old_height): the old tip is not an ancestor of the current tip. A
    // current tip lower than old_height has no index entry there, which is
    // "does not descend". old_height == 0 (no previous chain) is never a
    // reorg. Caller holds m_mutex; the height index is current.
    bool tip_change_is_reorg_locked(const uint256& old_tip, uint32_t old_height) const {
        if (old_height == 0) return false;
        auto it = m_height_index.find(old_height);
        return it == m_height_index.end() || it->second != old_tip;
    }

    /// Point the height index at the chain of `new_tip` after a tip move
    /// that is not a one-block extension. The heights above the new tip
    /// leave the index. Then the walk goes down from the new tip and writes
    /// each header at its height, until it reaches a header the index already
    /// holds at that height: the fork point. From there down the old chain
    /// and the new one are the same. The cost is the depth of the fork plus
    /// the heights dropped above the new tip, not the length of the chain.
    ///
    /// Each height the index holds is the tip's ancestor at that height, or a
    /// header below the fast-start anchor that install_preanchor_span dated.
    /// So the result equals rebuild_height_index(new_tip), except that the
    /// dated heights below the anchor stay dated: every tip runs through the
    /// anchor, so they are on the new chain too. (set_dynamic_checkpoint, not
    /// used by the Dash node, keeps the heights below its stub; a later move
    /// above the stub keeps them too, where a rebuild drops them.) Caller
    /// holds m_mutex.
    void reindex_from_fork_point(const IndexEntry& new_tip) {
        m_height_index.erase(m_height_index.upper_bound(new_tip.height),
                             m_height_index.end());
        const IndexEntry* e = &new_tip;
        while (true) {
            auto [at, added] = m_height_index.try_emplace(e->height, e->hash);
            if (!added) {
                if (at->second == e->hash) return;   // the fork point
                at->second = e->hash;
            }
            if (e->prev_hash.IsNull()) return;
            auto it = m_headers.find(e->prev_hash);
            if (it == m_headers.end()) return;
            e = &it->second;
        }
    }

    /// The height index from scratch: the chain of `new_tip` down to the
    /// first header whose parent is not held (or null). Used at load.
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
            if (locator.size() > 10) step *= 2;
        }
        return locator;
    }

    // ─── LevelDB persistence ──────────────────────────────────────────────

    static std::string header_key(const uint256& hash)
    {
        std::string key = "h";
        key.append(reinterpret_cast<const char*>(hash.data()), 32);
        return key;
    }

    void persist_header(const IndexEntry& entry) {
        m_dirty_headers.insert(entry.hash);
    }

    void flush_dirty() {
        if (!m_db || !m_db->is_open() || m_dirty_headers.empty()) return;
        auto batch = m_db->create_batch();
        for (const auto& hash : m_dirty_headers) {
            auto it = m_headers.find(hash);
            if (it == m_headers.end()) continue;
            auto packed = pack(it->second);
            std::vector<uint8_t> data(
                reinterpret_cast<const uint8_t*>(packed.data()),
                reinterpret_cast<const uint8_t*>(packed.data()) + packed.size());
            batch.put(header_key(hash), data);
        }
        std::vector<uint8_t> tip_data(m_tip.data(), m_tip.data() + 32);
        batch.put("tip", tip_data);
        uint32_t h = m_tip_height;
        std::vector<uint8_t> height_data = {
            uint8_t((h >> 24) & 0xFF), uint8_t((h >> 16) & 0xFF),
            uint8_t((h >> 8) & 0xFF), uint8_t(h & 0xFF)};
        batch.put("height", height_data);
        size_t written = m_dirty_headers.size();
        bool ok = batch.commit_sync();
        // CP3 persist: entries written + LevelDB write status, so a flush that
        // silently fails (headers accepted but never durable across restart)
        // becomes visible.
        LOG_INFO << "[EMB-DASH] CP3 persist flush_dirty: entries=" << written
                 << " leveldb_status=" << (ok ? "OK" : "FAILED");
        if (ok)
            m_dirty_headers.clear();
    }

    void persist_tip() { flush_dirty(); }

    void load_from_db() {
        if (!m_db || !m_db->is_open()) return;
        LOG_INFO << "[EMB-DASH] Loading headers from LevelDB...";
        auto t0 = std::chrono::steady_clock::now();
        auto keys = m_db->list_keys("h", 10000000);
        int loaded = 0;
        for (auto& key : keys) {
            if (key.size() != 33) continue;
            std::vector<uint8_t> data;
            if (!m_db->get(key, data)) continue;
            try {
                PackStream ps(data);
                IndexEntry entry;
                ps >> entry;
                m_headers[entry.hash] = entry;
                ++loaded;
            } catch (...) {}
        }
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
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - t0).count();
        LOG_INFO << "[EMB-DASH] Loaded " << loaded << " headers in " << ms << "ms"
                 << " tip_height=" << m_tip_height;
    }

    // ─── State ────────────────────────────────────────────────────────────

    DashChainParams m_params;
    std::string     m_db_path;
    mutable std::mutex m_mutex;

    std::map<uint256, IndexEntry> m_headers;
    std::map<uint32_t, uint256>   m_height_index;

    uint256  m_tip;
    uint32_t m_tip_height{0};
    uint256  m_best_work;

    std::atomic<uint32_t> m_peer_tip_height{0};
    mutable std::atomic<bool> m_cached_finished_ibd{false};   // see is_initial_block_download()
    bool m_refuse_dgw_mismatch{true};   // see set_refuse_dgw_mismatch()
    std::function<int64_t()> m_now{system_now};   // see set_clock()
    uint64_t m_below_work_floor{0};     // see headers_below_work_floor()
    uint64_t m_work_bad_proof{0};
    uint64_t m_not_descending_logs{0};  // log throttles, per instance
    uint64_t m_chainlock_conflict_logs{0};
    uint64_t m_near_anchor_logs{0};
    uint64_t m_below_anchor_logs{0};
    uint64_t m_window_not_held_logs{0};
    uint64_t m_time_old_logs{0};
    uint64_t m_time_new_logs{0};
    std::unique_ptr<core::LevelDBStore> m_db;
    std::set<uint256> m_dirty_headers;

    TipChangedCallback m_on_tip_changed;

    /// The newest verified ChainLock given (apply_verified_chainlock).
    std::optional<LockedBlock> m_chainlock;

    // ─── Backfill telemetry (no lock: touched only on the ingest thread) ──
    /// 2000 headers OR 15 s, whichever comes first. Per-INSTANCE, unlike the
    /// function-local `static` this replaced.
    diag::ProgressReporter m_hdr_progress{2000, 15000};
    /// One CP2 line per 30 s, with the dropped count carried on the next.
    diag::LogSuppressor    m_hdr_cp2_log{30000};
    uint64_t m_hdr_wire_bytes{0};
    uint64_t m_hdr_received{0};
    uint64_t m_hdr_accepted{0};

    struct PendingTipChange {
        bool fired{false};
        // was_reorg: the new tip does not descend from old_tip, the tip the
        // consumers last saw (the first old tip of a coalesced change). The
        // SML axis wipes + cold-resyncs on it; the mined-commitment index and
        // the live fold run their undo walk.
        bool was_reorg{false};
        // Trace only: some tip move inside this pending change was a branch
        // switch, even if the final tip extends the first old tip.
        bool step_reorg_seen{false};
        uint256 old_tip, new_tip;
        uint32_t old_height{0}, new_height{0};
    };
    PendingTipChange m_pending_tip_change;
};

} // namespace coin
} // namespace dash