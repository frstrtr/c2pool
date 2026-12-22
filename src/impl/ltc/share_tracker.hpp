// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Portable 128-bit multiply-shift: (a * b) >> shift
// GCC/Clang have __uint128_t; MSVC uses _umul128 intrinsic.
// shift must be in [1, 63] to avoid undefined behavior from 64-bit shifts.
#ifdef _MSC_VER
#include <intrin.h>
inline uint64_t mul128_shift(uint64_t a, uint64_t b, unsigned shift) {
    uint64_t hi;
    uint64_t lo = _umul128(a, b, &hi);
    if (shift == 0)  return lo;   // (a*b) >> 0 — just the low 64 bits
    if (shift >= 64) return hi >> (shift - 64);
    return (hi << (64 - shift)) | (lo >> shift);
}
#else
inline uint64_t mul128_shift(uint64_t a, uint64_t b, unsigned shift) {
    return static_cast<uint64_t>((static_cast<__uint128_t>(a) * b) >> shift);
}
#endif

#include "share.hpp"
#include <impl/doge/coin/chain_params.hpp>  // DOGEChainParams::AUXPOW_CHAIN_ID (aux payout diag SSOT)
#include <impl/nmc/coin/aux_id.hpp>          // nmc::coin::NMC_AUXPOW_CHAIN_ID (v37 bucket-2)
#include "share_check.hpp"
#include "config_pool.hpp"
#include "head_retention.hpp"   // head GC: head_dead(), kHeadGcDepth, kHeadGcAge

#include <core/target_utils.hpp>
#include <core/coin_params.hpp>
#include <core/uint256.hpp>
#include <core/netaddress.hpp>
#include <sharechain/merged_payout_hash_memo.hpp>
#include <sharechain/weights_skiplist.hpp>
#include <c2pool/merged/payout_source.hpp>  // PayoutOrigins (merged_payout_origins)
#include <btclibs/base58.h>
#include <btclibs/bech32.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <iomanip>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <vector>

namespace ltc
{

struct StaleCounts
{
    uint64_t orphan_count = 0;
    uint64_t doa_count = 0;
    uint64_t total = 0;
};

// --- Scoring types ---

struct TailScore
{
    int32_t chain_len{};
    uint288 hashrate;
    uint288 best_head_work;  // tiebreak: raw chain work of best head

    friend bool operator<(const TailScore& a, const TailScore& b)
    {
        return std::tie(a.chain_len, a.hashrate, a.best_head_work)
             < std::tie(b.chain_len, b.hashrate, b.best_head_work);
    }
};

// p2pool think() Phase 4 (p2pool-merged-v36 data.py:2933-2947) sorts the
// heads ascending as tuples ((score...), h) and takes the last (data.py:2956).
// h is the share hash as an integer, so on a full tie of the score the
// numerically larger hash wins. `hash` is that trailing element: uint256
// operator< is CompareTo (arithmetic, most significant word first), the same
// order as p2pool's ints. It decides only when the three p2pool keys tie.
struct HeadScore
{
    // p2pool: ((work - min(punish,1)*ata(target), -punish, -time_seen), h)
    // Sorted ascending, .back() = best. Standard < comparison.
    uint288 adjusted_work;  // work - min(punish,1)*ata(target)
    int32_t neg_reason{};   // -punish (a block solution is -(-1) = +1: better)
    int64_t neg_time_seen{}; // -time_seen (higher = seen earlier = better)
    uint256 hash;           // p2pool's trailing h: larger wins a full tie

    friend bool operator<(const HeadScore& a, const HeadScore& b)
    {
        if (a.adjusted_work < b.adjusted_work) return true;
        if (b.adjusted_work < a.adjusted_work) return false;
        if (std::tie(a.neg_reason, a.neg_time_seen) != std::tie(b.neg_reason, b.neg_time_seen))
            return std::tie(a.neg_reason, a.neg_time_seen) < std::tie(b.neg_reason, b.neg_time_seen);
        return a.hash < b.hash;
    }
};

struct TraditionalScore
{
    // p2pool: ((work, -time_seen, -punish), h)
    // No is_local. Sorted ascending, .back() = best.
    uint288 work;
    int64_t neg_time_seen{};
    int32_t neg_reason{};
    uint256 hash;           // p2pool's trailing h

    friend bool operator<(const TraditionalScore& a, const TraditionalScore& b)
    {
        if (a.work < b.work) return true;
        if (b.work < a.work) return false;
        if (std::tie(a.neg_time_seen, a.neg_reason) != std::tie(b.neg_time_seen, b.neg_reason))
            return std::tie(a.neg_time_seen, a.neg_reason) < std::tie(b.neg_time_seen, b.neg_reason);
        return a.hash < b.hash;
    }
};

/// p2pool Share.should_punish_reason as head scoring sees it
/// (p2pool-merged-v36 data.py:1690-1696). A block solution (the share's PoW
/// hash at or below its header's block target: is_block_solution) is -1,
/// checked FIRST, before naughty. A naughty share is 1 and a descendant of
/// one its naughty depth (> 1). Anything else is 0. Phase 5 walks back only
/// while the punish is > 0, so a block-solution head is never walked back.
///
/// LTC: p2pool tests self.pow_hash <= self.header['bits'].target, and
/// self.header is the share's PARENT (LTC) block header (data.py:1432
/// header = dict(min_header, merkle_root=...), pow_hash data.py:1440). A
/// merged-only (DOGE) solution, meeting the aux target but not the LTC one,
/// is therefore 0 here, as in p2pool. ShareIndex::is_block_solution is
/// exactly the LTC test (pow_hash <= bits_to_target(m_min_header.m_bits));
/// merged finds go to m_on_merged_block_check and never set it. p2pool's
/// VERSION < 34 tx-size punish after these lines is not ported (pre-V34
/// shares are not part of the current LTC share chain).
inline int32_t head_punish_reason(bool is_block_solution, int32_t naughty)
{
    if (is_block_solution) return -1;
    if (naughty > 0) return naughty;
    return 0;
}

/// The block-solution credit (head_punish_reason's -1) is granted only for a
/// share whose header bits ARE the network target for its parent block:
/// expected_bits is that target as our coin header chain computes it
/// (HeaderChain::expected_bits_after), nullopt when the parent is unknown,
/// off our best chain, more than BLOCK_CREDIT_MAX_PARENT_DEPTH below our tip,
/// or the retarget window is incomplete. p2pool takes the
/// share's own header bits on trust (data.py:1691), so a share claiming an
/// easy block target would win every same-parent race and tie a one-share-
/// longer branch; here it gets no credit and scores as a plain share.
inline bool block_solution_credit(bool is_block_solution, uint32_t header_bits,
                                  std::optional<uint32_t> expected_bits)
{
    return is_block_solution && expected_bits.has_value() && *expected_bits == header_bits;
}

/// How far below our LTC header-chain tip a block-solution share's parent
/// may be and still be credited (0: the parent is the tip). Share
/// verification never checks a share's header previous_block, and an old
/// best-chain parent answers its own historic bits, possibly far easier
/// than today's (genesis-era bits with a header chain from genesis): an
/// unbounded oracle would credit any share naming an old parent. A real
/// solution's parent is the tip when it is mined, one below once its block
/// connects; 6 blocks (~15 min) also covers a late share or a lagging
/// header chain. The coin-side oracle (main_ltc) applies it.
inline constexpr uint32_t BLOCK_CREDIT_MAX_PARENT_DEPTH = 6;

/// p2pool Phase 4 head key. work is the verified work up to the head's 5th
/// parent; attempts is ata(target) of the head itself (its index `work`).
/// work - min(punish,1)*attempts: a punished head (punish > 0) is one share
/// behind, a block solution (punish -1) one share ahead.
inline HeadScore make_head_score(const uint288& work, const uint288& attempts,
                                 int32_t punish, int64_t time_seen, const uint256& hash)
{
    uint288 adjusted = work;
    if (punish > 0) adjusted = adjusted - attempts;
    else if (punish < 0) adjusted = adjusted + attempts;
    return {adjusted, -punish, -time_seen, hash};
}

/// p2pool Phase 4 traditional key: ((work, -time_seen, -punish), h).
/// punish_aggressively = traditional_sort[-1][0][2] (data.py:2947).
inline TraditionalScore make_traditional_score(const uint288& work, int32_t punish,
                                               int64_t time_seen, const uint256& hash)
{
    return {work, -time_seen, -punish, hash};
}

template <typename ScoreT>
struct DecoratedData
{
    ScoreT score;
    uint256 hash;

    friend bool operator<(const DecoratedData& a, const DecoratedData& b)
    {
        return a.score < b.score;
    }
};

// ── Restart-reorg supersede hint ─────────────────────────────────────────
// Computed by NodeImpl before each think() cycle (compute_supersede_hint()).
//
// Live evidence (contabo LTC, warm restart on the shared v36 sharechain): a
// node that loads its persisted, fully-verified sharechain then peers with a
// higher-work v36 network STICKS on the old head — [FORK-DIAG] heads=2
// verified=12279 chain=20920 gap=8648 with best VERIFIED head frozen while the
// node RECEIVES the higher-work chain to height 20920. The incumbent enjoys a
// structural, permanent privilege: TailScore compares chain_len FIRST and
// score() short-circuits to {verified_height,0} for any tail below CHAIN_LENGTH,
// so a warm-loaded full-CL verified tail beats any challenger whose VERIFIED
// height is still below CHAIN_LENGTH — and the challenger never verifies to
// CHAIN_LENGTH because think() only ever extends an unrooted segment ~8 shares
// deep and never backfills it to the ~2*CHAIN_LENGTH depth a CHAIN_LENGTH-tall
// verified tail needs. A fresh re-seed only converges because an EMPTY start has
// no incumbent and downloads to 2*CL+10 under the bootstrap budget.
//
// This hint makes the EXISTING think() argmax able to actually see the
// challenger, mirroring p2pool's re-pick-best-after-download, WITHOUT adding a
// reorg code path or weakening verified-only selection: when a chain head's
// RECEIVED cumulative work is STRICTLY greater than the incumbent best's
// VERIFIED work AND that head is a genuine fork (not an extension of the
// incumbent) AND its verified height is still below CHAIN_LENGTH, think()
// (a) deepens Phase-2 backfill for that segment to 2*CL+10 and (b) spends a
// BOUNDED elevated verification budget on it through the ordinary Phase-2
// attempt_verify loop. Over successive 5s ticks the challenger verifies to
// CHAIN_LENGTH, the Phase-3 TailScore comparison flips on its own, and the head
// moves. It NEVER bypasses attempt_verify, never scores unverified work, and is
// a no-op when the incumbent already IS the best head (no strictly-higher-work
// fork exists) — so a healthy node is unaffected.
struct SupersedeHint
{
    bool     active{false};
    uint256  target_head;          // challenger chain head (highest received work)
    uint256  target_segment_last;  // chain.get_last(target_head): its missing parent —
                                   // the stable identity of the whole challenger segment
    int      budget{0};            // bounded elevated per-tick verify budget for the segment
    uint288  challenger_work;      // received cumulative work of the challenger (diagnostics)
    uint288  incumbent_work;       // verified cumulative work of the incumbent best (diagnostics)
};

// --- Result types ---

struct TrackerThinkResult
{
    uint256 best;
    std::vector<std::pair<NetService, uint256>> desired;
    std::set<NetService> bad_peer_addresses;
    bool punish_aggressively{false};
    // Top-5 scored heads from Phase 4 — used by clean_tracker() to protect
    // the best chains from head pruning (p2pool node.py:363).
    std::vector<uint256> top5_heads;
    // Head GC (c2pool, local only): the Phase-4 heads that are dead
    // (head_dead), with the figures clean_tracker logs when it removes one.
    struct DeadHead {
        double work_below{0};   // work(R's N-th parent) − work(h), in that parent's own share work
        int64_t age_ts{0};      // min(now, R.ts) − h.ts
        int64_t age_seen{0};    // now − h.time_seen
    };
    std::map<uint256, DeadHead> dead_heads;
};

struct CumulativeWeights
{
    std::map<std::vector<unsigned char>, uint288> weights;
    uint288 total_weight;
    uint288 total_donation_weight;
};

/// The PPLNS weights a merged (aux) chain's payouts are split by, with each
/// key resolved to its merged script. Taken under the tracker lock
/// (ShareTracker::get_merged_payout_weights); the amounts for ANY coinbase
/// value then follow from them alone (ShareTracker::merged_payouts_from_weights),
/// exactly as get_merged_expected_payouts computes them.
struct MergedPayoutWeights
{
    uint256 best;
    uint32_t chain_id{0};
    int32_t chain_len{0};      // min(height(best), real_chain_length)
    uint288 total_weight;
    uint288 donation_weight;
    // (merged script, summed weight of the keys resolving to it), by script.
    std::vector<std::pair<std::vector<unsigned char>, uint288>> resolved;
    uint288 accepted_total;    // sum of the resolved weights

    // Where each resolved script's weight came from, one entry per weight key
    // (display only: the amounts never read it). Their weights sum to the
    // script's resolved weight.
    struct Source {
        std::vector<unsigned char> script;   // the merged payout script (as in resolved)
        std::vector<unsigned char> parent;   // the parent (LTC) payout script of the shares
        bool explicit_address{false};        // the shares' merged address (Tier 1 / 1.5), else derived from parent
        uint288 weight;
    };
    std::vector<Source> sources;
};

// ── Dense PPLNS Ring Buffer ──────────────────────────────────────────────
// Stores PPLNS-relevant data for each share in the sliding window as a
// contiguous array. Eliminates hash map pointer-chasing during PPLNS walks:
// 8640 sequential reads over ~500KB (fits L2 cache) vs 8640 random hash map
// lookups. ~10x faster per PPLNS computation.
//
// The precomputed decay table guarantees bit-exact results: it uses the same
// iterative truncation as the walk-based code (decay_fp[d+1] = (decay_fp[d]
// * decay_per) >> PRECISION), just stored in a table instead of recomputed.

struct PPLNSEntry {
    uint288 att;                            // target_to_average_attempts(bits_to_target(bits))
    uint32_t donation{0};                   // share donation field
    std::vector<unsigned char> script;      // payout script (variable-length)
};

class DensePPLNSWindow {
public:
    static constexpr uint64_t DECAY_PRECISION = 40;
    static constexpr uint64_t DECAY_SCALE = uint64_t(1) << DECAY_PRECISION;
    static constexpr uint64_t LN2_MICRO = 693147;

    // Precomputed decay table: decay_table[d] = iterative decay factor at depth d.
    // Computed once, reused for every PPLNS walk. Thread-safe after init.
    static std::vector<uint64_t> s_decay_table;
    static uint64_t s_decay_per;
    static bool s_table_initialized;

    static void init_decay_table(uint32_t chain_len) {
        if (s_table_initialized && s_decay_table.size() == chain_len)
            return;
        uint32_t half_life = std::max(chain_len / 4, uint32_t(1));
        s_decay_per = DECAY_SCALE - (DECAY_SCALE * LN2_MICRO) / (uint64_t(1000000) * half_life);
        s_decay_table.resize(chain_len);
        s_decay_table[0] = DECAY_SCALE;
        for (uint32_t d = 1; d < chain_len; ++d)
            s_decay_table[d] = mul128_shift(s_decay_table[d-1], s_decay_per, DECAY_PRECISION);
        s_table_initialized = true;
    }

    // Deque of share entries: index 0 = depth 0 (shallowest/newest in window).
    // Deque gives O(1) push/pop at both ends for forward and backward slides.
    std::deque<PPLNSEntry> m_entries;
    uint256 m_tip_hash;     // hash of the share whose prev_hash starts this window
    int32_t m_chain_len{0}; // target window size

    // Build ring from chain data. O(chain_len) hash map lookups — done once.
    // After rebuild, m_entries[0] = share at start (depth 0),
    //                 m_entries[n-1] = deepest share in window.
    template <typename ChainT>
    void rebuild(ChainT& chain, const uint256& start, int32_t chain_len) {
        init_decay_table(static_cast<uint32_t>(chain_len));
        m_entries.clear();
        m_tip_hash = start;
        m_chain_len = chain_len;

        auto cur = start;
        while (!cur.IsNull() && chain.contains(cur)
               && static_cast<int32_t>(m_entries.size()) < chain_len)
        {
            PPLNSEntry entry;
            chain.get_share(cur).invoke([&](auto* obj) {
                entry.att = chain::target_to_average_attempts(
                    chain::bits_to_target(obj->m_bits));
                entry.donation = obj->m_donation;
                entry.script = get_share_script(obj);
            });
            m_entries.push_back(std::move(entry));

            auto* idx = chain.get_index(cur);
            cur = idx ? idx->tail : uint256();
        }
    }

    // Slide window forward: new share enters at front (depth 0), oldest drops.
    // Used when extending verification toward the chain tip.
    void slide_forward(PPLNSEntry entering) {
        m_entries.push_front(std::move(entering));
        if (static_cast<int32_t>(m_entries.size()) > m_chain_len)
            m_entries.pop_back();
    }

    // Slide window backward: shallowest share drops, new deeper share added.
    // Used by think() Phase 2 which walks backward via get_chain(last, N).
    // Each successive share to verify needs PPLNS shifted 1 step deeper.
    void slide_backward(PPLNSEntry deeper_entry) {
        if (!m_entries.empty())
            m_entries.pop_front();
        m_entries.push_back(std::move(deeper_entry));
    }

    // Compute V36 decayed PPLNS weights from ring buffer.
    // Bit-exact with the walk-based code: uses precomputed s_decay_table.
    // Sequential-ish memory access (deque blocks) — ~80μs vs ~500μs hash map.
    CumulativeWeights compute_v36_weights() const {
        CumulativeWeights result;
        int32_t n = static_cast<int32_t>(m_entries.size());
        for (int32_t d = 0; d < n; ++d) {
            auto& e = m_entries[d];
            uint288 decayed_att = (e.att * uint288(s_decay_table[d])) >> DECAY_PRECISION;
            auto addr_w = decayed_att * static_cast<uint32_t>(65535 - e.donation);
            auto don_w  = decayed_att * e.donation;
            auto this_total = addr_w + don_w;
            result.weights[e.script] += addr_w;
            result.total_weight += this_total;
            result.total_donation_weight += don_w;
        }
        return result;
    }

    bool empty() const { return m_entries.empty(); }
    int32_t size() const { return static_cast<int32_t>(m_entries.size()); }
};

// ── Head-Level Incremental PPLNS ─────────────────────────────────────────
// Maintains a DensePPLNSWindow + cached CumulativeWeights per active head.
// When verifying consecutive shares along a chain:
//   1. rebuild() at first share's parent: O(chain_len) — one hash map walk
//   2. extend() for each subsequent share: O(1) ring push + O(chain_len) dense recompute
// Total for N shares: O(chain_len + N × chain_len) sequential ops
// vs current: O(N × chain_len) random hash map ops — ~10x faster per op.

class HeadPPLNS {
    DensePPLNSWindow m_ring;
    CumulativeWeights m_cached;
    bool m_dirty{true};

public:
    // Cold start: build ring from chain. O(chain_len) hash map lookups.
    template <typename ChainT>
    void rebuild(ChainT& chain, const uint256& start, int32_t chain_len) {
        m_ring.rebuild(chain, start, chain_len);
        m_dirty = true;
    }

    // Extend forward: new share enters at depth 0. O(1) ring update.
    // Used when verifying toward chain tip (new shares extending verified head).
    template <typename ChainT>
    void extend_forward(ChainT& chain, const uint256& new_share_hash) {
        PPLNSEntry entry;
        chain.get_share(new_share_hash).invoke([&](auto* obj) {
            entry.att = chain::target_to_average_attempts(
                chain::bits_to_target(obj->m_bits));
            entry.donation = obj->m_donation;
            entry.script = get_share_script(obj);
        });
        m_ring.slide_forward(std::move(entry));
        m_dirty = true;
    }

    // Extend backward: depth-0 drops, new deeper share added. O(1) ring update.
    // Used by think() Phase 2 which walks backward via get_chain(last, N).
    template <typename ChainT>
    void extend_backward(ChainT& chain, const uint256& deeper_share_hash) {
        PPLNSEntry entry;
        chain.get_share(deeper_share_hash).invoke([&](auto* obj) {
            entry.att = chain::target_to_average_attempts(
                chain::bits_to_target(obj->m_bits));
            entry.donation = obj->m_donation;
            entry.script = get_share_script(obj);
        });
        m_ring.slide_backward(std::move(entry));
        m_dirty = true;
    }

    // Get cached weights. Recomputes from ring if dirty.
    // O(chain_len) dense sequential reads, ~50μs.
    const CumulativeWeights& weights() {
        if (m_dirty) {
            m_cached = m_ring.compute_v36_weights();
            m_dirty = false;
        }
        return m_cached;
    }

    bool valid() const { return !m_ring.empty(); }
    int32_t window_size() const { return m_ring.size(); }
    const DensePPLNSWindow& ring() const { return m_ring; }
};

// --- ShareTracker ---

class ShareTracker
{
public:
    ShareChain chain;
    ShareChain verified;

    // Coin parameters (non-owning). Set by the owning ltc::NodeImpl right
    // after construction (m_tracker.m_params = &m_coin_params). Drives the
    // parameterized verify_share() and protocol-version lookups (PR-0 S1).
    const core::CoinParams* m_params = nullptr;


    // Set by think() Phase 2 when verification budget is exhausted.
    // Checked by run_think() to schedule a deferred continuation.
    bool m_think_needs_continue{false};

private:
    // Retry counter for log throttling only — p2pool retries every think()
    // with no limit.  Counter is cleared on successful verification or
    // when the share is removed from the chain (on_removed signal).
    std::unordered_map<uint256, int, ShareHasher> m_verify_fail_count;

    static int64_t now_seconds()
    {
        return std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }

public:
    // Callback fired when a share passes verification (for LevelDB persistence)
    std::function<void(const uint256&)> m_on_share_verified;
    // Callback fired when a verified share meets the block target (found block)
    std::function<void(const uint256&)> m_on_block_found;
    // Callback fired when a verified share meets a merged chain target (DOGE block)
    // Args: share_hash, pow_hash (for target comparison by caller)
    std::function<void(const uint256&, const uint256&)> m_on_merged_block_check;
    // Head scoring's block-solution credit: the bits a block on top of
    // `prev_block` at `block_time` must carry, from the coin header chain
    // (HeaderChain::expected_bits_after); nullopt when unknown. Unset (tests,
    // tools, a node with no header chain: --no-embedded-ltc) =>
    // no block-solution credit at all. Head selection only, never validity:
    // a share's header bits are self-declared, nothing in share verification
    // binds them to the LTC network.
    std::function<std::optional<uint32_t>(const uint256& prev_block, int64_t block_time)>
        m_expected_block_bits;
    // Callback fired for every verified share with its difficulty + miner script.
    // Used to track best share difficulty for dashboard display.
    std::function<void(double difficulty, const std::string& miner)> m_on_share_difficulty;

    // Scan the verified best chain for block solutions after startup.
    // Uses cached pow_hash from index (stored during original attempt_verify).
    // No scrypt recomputation needed — O(1) per share.
    void scan_chain_for_blocks(const uint256& tip, int max_shares)
    {
        if (tip.IsNull() || max_shares <= 0) return;
        int scanned = 0, found_ltc = 0, found_merged = 0, no_pow = 0;
        uint256 pos = tip;
        for (int i = 0; i < max_shares && !pos.IsNull(); ++i) {
            if (!chain.contains(pos)) break;
            auto* idx = chain.get_index(pos);
            if (!idx) break;

            chain.get(pos).share.invoke([&](auto* s) {
                ++scanned;
                uint256 pow = idx->pow_hash;
                if (pow.IsNull()) { ++no_pow; pos = s->m_prev_hash; return; }

                // Check LTC block target
                uint256 block_target = chain::bits_to_target(s->m_min_header.m_bits);
                if (!block_target.IsNull() && pow <= block_target) {
                    idx->is_block_solution = true;
                    if (m_on_block_found) { m_on_block_found(pos); ++found_ltc; }
                }
                // Check merged targets (V36 shares carry exact data in m_merged_coinbase_info)
                if (m_on_merged_block_check)
                    m_on_merged_block_check(pos, pow);

                pos = s->m_prev_hash;
            });
        }
        LOG_INFO << "[BLOCK-SCAN] Scanned " << scanned << "/" << max_shares
                 << " shares: " << found_ltc << " LTC block(s), "
                 << no_pow << " without cached pow_hash";
    }

    // Block detection for a share attempt_verify has just verified: its PoW
    // hash against the BLOCK target of its own header (min_header.m_bits from
    // GBT — far harder than the share target), the test p2pool's
    // should_punish_reason makes (data.py:1691). Sets the index flag, which
    // think() head scoring reads (head_punish_reason -1, credited only with
    // header bits at the network target: block_solution_credit), whether or
    // not a found-block hook is bound; the hook, when bound, fires as p2pool's
    // tracker.verified.added watcher (node.py:289) — detects blocks from ANY
    // pool participant. Merged (DOGE) targets are not tested here.
    // Returns whether the share is a block solution.
    bool mark_block_solution(const uint256& share_hash, const uint256& pow_hash)
    {
        if (pow_hash.IsNull() || !chain.contains(share_hash))
            return false;
        bool is_block = false;
        chain.get_share(share_hash).invoke([&](auto* s) {
            uint256 block_target = chain::bits_to_target(s->m_min_header.m_bits);
            is_block = !block_target.IsNull() && pow_hash <= block_target;
        });
        if (!is_block)
            return false;
        if (auto* idx = chain.get_index(share_hash))
            idx->is_block_solution = true;
        if (m_on_block_found)
            m_on_block_found(share_hash);
        return true;
    }

    ShareTracker() {
        // p2pool SubsetTracker pattern: verified shares navigation
        // through the MAIN tracker's skip list.
        // SubsetTracker.get_nth_parent_hash = subset_of.get_nth_parent_hash
        verified.set_parent_chain(&chain);

        // Connect weight skip list invalidation to chain's removed signal.
        // p2pool: WeightsSkipList subscribes to tracker.removed via watch_weakref.
        // Without this, pruned shares leave stale entries in weight caches.
        chain.on_removed([this](const uint256& hash) {
            invalidate_weight_caches(hash);
            m_verify_fail_count.erase(hash);
        });
    }
    ~ShareTracker()
    {
        // verified borrows raw share pointers from chain — free its
        // indexes only, then let chain's destructor free the share data.
        verified.clear_unowned();
    }

    // -- Add share to the main chain --
    template <typename ShareT>
    void add(ShareT* share)
    {
        if (!chain.contains(share->m_hash))
        {
            try_register_merged_addr(share);
            chain.add(share);
        }
    }

    void add(ShareType share)
    {
        auto h = share.hash();
        if (!chain.contains(h))
        {
            // Register before chain.add() which may move the variant
            share.invoke([this](auto* obj) { try_register_merged_addr(obj); });
            chain.add(share);
        }
    }

    // -- Attempt to verify a share --
    // Returns true if share is verified (already or newly).
    // P2: share.check() will be wired here; for now we accept shares
    // that have sufficient chain depth.
    bool attempt_verify(const uint256& share_hash)
    {
        if (verified.contains(share_hash))
            return true;

        // p2pool has NO permanently-unverifiable concept — it retries
        // share.check() every think() call.  Shares that failed during a
        // temporary fork may succeed once the fork resolves and the PPLNS
        // walk changes.  Skipping re-verification created permanent gaps
        // in the verified chain → fragmentation (52 verified_tails).

        // NO parent-in-verified filter. p2pool doesn't have one.
        // p2pool's attempt_verify has only the guard (height < CL+1 && unrooted).
        // score() uses verified for height/work/chain (matching p2pool),
        // so fragmentation in the raw chain tracker doesn't affect scoring.

        // p2pool: height, last = self.get_height_and_last(share.hash)
        // p2pool's get_height uses get_delta_to_last() which walks through
        // SubsetTracker's cached deltas — equivalent to our acc cache.
        // Using acc cache height (not O(n) walk) matches p2pool's pattern
        // and gives correct height after pruning.
        auto acc_height = chain.get_acc_height(share_hash);
        auto last = chain.get_last(share_hash);

        // p2pool: if height < self.net.CHAIN_LENGTH + 1 and last is not None:
        //             raise AssertionError()
        // Chain too short and unrooted — cannot verify yet.
        // The share isn't bad; its parents haven't arrived to fill the gap.
        // DO NOT bypass this guard even if the parent is verified —
        // generate_share_transaction needs CHAIN_LENGTH ancestors for correct
        // PPLNS. Verifying with 3 ancestors produces wrong coinbase → GENTX-MISMATCH.
        // Phase 2 naturally extends verification when parents arrive.
        if (acc_height < static_cast<int32_t>(PoolConfig::chain_length()) + 1 && !last.IsNull())
        {
            return false;
        }

        // P2: init-phase verification (hash-link, merkle, PoW) + check-phase
        try
        {
            auto t0 = std::chrono::steady_clock::now();
            auto& share_var = chain.get_share(share_hash);
            share_var.ACTION({
                auto computed_hash = verify_share(*obj, *this, *m_params);
                (void)computed_hash;
            });
            {
                auto dt = std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - t0).count();
                static int64_t total_us = 0, count = 0;
                total_us += dt; ++count;
                if (count % 50 == 0)
                    LOG_INFO << "[VERIFY-PERF] last=" << dt << "us avg="
                             << (total_us/count) << "us count=" << count;
            }
        }
        catch (const std::exception& e)
        {
            // Counter for log throttling only — p2pool retries every think().
            auto& cnt = m_verify_fail_count[share_hash];
            ++cnt;
            // Log first 3 failures verbosely, then every 10th to avoid spam.
            if (cnt <= 3 || cnt % 10 == 0)
                LOG_WARNING << "attempt_verify FAILED (" << cnt
                            << ") for " << share_hash.ToString().substr(0,16)
                            << " acc_height=" << acc_height << " last=" << (last.IsNull() ? "null" : last.ToString().substr(0,16))
                            << " error: " << e.what();
            return false;
        }

        // Success — clear any previous fail count
        m_verify_fail_count.erase(share_hash);

        // Resolve this share's PoW hash WITHOUT trusting thread_locals across
        // threads. Priority:
        //   1. m_pow_hash carried on the share — set during phase-1 reception
        //      (verify pool) or local creation; survives thread hops;
        //   2. g_last_pow_hash IF verify_share() above just recomputed PoW on
        //      THIS thread (share_init_verify resets it on entry, so non-null
        //      here always refers to THIS share);
        //   3. idx->pow_hash cached from LevelDB metadata at startup load.
        // The old code read only the thread_local: phase-1 scrypt runs on
        // verify-pool workers while attempt_verify runs on the compute thread,
        // so peer shares that met the block target NEVER fired m_on_block_found
        // or m_on_merged_block_check — peer-found blocks (parent LTC and merged
        // DOGE) were invisible to the found-blocks store and the dashboard.
        auto& share_var = chain.get_share(share_hash);
        auto* idx = chain.get_index(share_hash);
        uint256 pow_hash;
        share_var.invoke([&](auto* s) { pow_hash = s->m_pow_hash; });
        if (pow_hash.IsNull())
            pow_hash = g_last_pow_hash;
        if (pow_hash.IsNull() && idx)
            pow_hash = idx->pow_hash;

        // Cache pow_hash on the index (for restart block scan — avoids recomputing scrypt)
        if (idx && !pow_hash.IsNull())
            idx->pow_hash = pow_hash;

        // Add to verified chain
        if (!verified.contains(share_hash))
            verified.add(share_var);

        // Notify LevelDB persistence layer
        if (m_on_share_verified)
            m_on_share_verified(share_hash);

        // Block detection: derive from the share's PoW hash vs the BLOCK target,
        // not from a cross-thread flag. Sets the index flag head scoring reads
        // with or without a found-block hook bound (mark_block_solution).
        mark_block_solution(share_hash, pow_hash);

        // Report share difficulty for best-share dashboard tracking
        if (m_on_share_difficulty) {
            share_var.invoke([&](auto* s) {
                double diff = chain::target_to_difficulty(chain::bits_to_target(s->m_bits));
                // Payout address, so the hashrate ring (keyed by address in
                // /pplns/current and /pplns/miner) matches. Raw bytes only
                // when the script has no address form.
                std::string miner = core::script_to_address(
                    get_share_script(s), /*is_litecoin=*/true, PoolConfig::is_testnet);
                if (miner.empty()) {
                    if constexpr (requires { s->m_pubkey_hash; })
                        miner = s->m_pubkey_hash.GetHex();
                    else if constexpr (requires { s->m_address; })
                        miner = HexStr(s->m_address.m_data);
                }
                m_on_share_difficulty(diff, miner);
            });
        }

        // Merged block detection: check ALL verified shares against DOGE target.
        // A share can meet the DOGE target without meeting the LTC target
        // (DOGE difficulty is much lower). Uses the resolved pow_hash above —
        // NOT the thread_local, which is unset on the compute thread.
        if (m_on_merged_block_check && !pow_hash.IsNull()) {
            m_on_merged_block_check(share_hash, pow_hash);
        }

        // Naughty propagation: if parent is naughty, increment (up to 6 generations)
        // Python data.py:1432-1438 — ancestor punishment for invalid block shares
        {
            uint256 prev_hash;
            share_var.invoke([&](auto* obj) { prev_hash = obj->m_prev_hash; });
            if (!prev_hash.IsNull() && chain.contains(prev_hash)) {
                auto* parent_idx = chain.get_index(prev_hash);
                if (parent_idx && parent_idx->naughty > 0) {
                    auto* my_idx = chain.get_index(share_hash);
                    if (my_idx) {
                        my_idx->naughty = parent_idx->naughty + 1;
                        if (my_idx->naughty > 6) my_idx->naughty = 0; // reset after 6 generations
                    }
                }
            }
        }

        // Block weight/size check: Python data.py:1508-1511 checks gentx + txs
        // against BLOCK_MAX_WEIGHT/SIZE, but only when other_txs is available.
        // For V34+ (including V36), other_txs is always None (shares use
        // transaction_hash_refs, not embedded txs), so Python SKIPS this check.
        // Therefore this is intentionally not computed for V36 shares.
        // The coinbase correctness is already verified by share_check() via
        // generate_share_transaction comparison.

        return true;
    }

    // -- Score a chain from share_hash to CHAIN_LENGTH*15/16 ancestor --
    // Returns (chain_len, hashrate_score) — higher is better.
    // p2pool data.py:2335-2347 — uses self.verified for ALL operations.
    // May throw if the chain is concurrently modified.
    TailScore score(const uint256& share_hash,
                    const std::function<int32_t(uint256)>& block_rel_height_func)
    {
        uint288 score_res;

        // p2pool: head_height = self.verified.get_height(share_hash)
        // Must use VERIFIED height — using chain inflates height with
        // unverified shares, causing short verified chains to tie on
        // chain_len with long chains and win on hashrate tiebreak.
        auto head_height = verified.get_acc_height(share_hash);
        if (head_height < static_cast<int32_t>(PoolConfig::chain_length()))
            return {head_height, score_res};

        // p2pool: end_point = self.verified.get_nth_parent_hash(
        //     share_hash, self.net.CHAIN_LENGTH*15//16)
        // SubsetTracker delegates to parent's skip list (shared navigation).
        auto end_point = verified.get_nth_parent_via_skip(share_hash,
            (PoolConfig::chain_length() * 15) / 16);

        // p2pool: self.verified.get_chain(end_point, self.net.CHAIN_LENGTH//16)
        std::optional<int32_t> block_height;
        auto tail_count = std::min(
            static_cast<int32_t>(PoolConfig::chain_length() / 16),
            verified.get_acc_height(end_point));
        if (tail_count <= 0)
            return {static_cast<int32_t>(PoolConfig::chain_length()), score_res};

        auto tail_view = verified.get_chain(end_point, tail_count);
        for (auto [hash, data] : tail_view)
        {
            uint256 prev_block;
            data.share.invoke([&](auto* obj) {
                prev_block = obj->m_min_header.m_previous_block;
            });

            auto bh = block_rel_height_func(prev_block);
            if (!block_height.has_value() || bh > block_height.value())
                block_height = bh;
        }

        // c2pool returns confirmations (1=tip, 0=unknown, -1=off-main-chain).
        // p2pool returns relative height (0=tip, -N=behind, -1e9=unknown).
        // When p2pool can't resolve a block, it computes score = work / (1e9 * 150)
        // — tiny but non-zero, so both chains get similar scores and the one
        // with more work wins (stable).  c2pool must match: use a very large
        // confirmation count so the score is tiny but non-zero, preventing
        // oscillation where short chains beat long chains simply because the
        // long chain's old blocks are unresolvable.
        if (!block_height.has_value() || block_height.value() <= 0)
            block_height = 1000000;  // ~1M confirmations → time_span ≈ 150M seconds

        // p2pool: self.verified.get_delta(share_hash, end_point).work
        auto total_work = verified.get_delta_work(share_hash, end_point);

        // p2pool: (0 - block_height + 1) * BLOCK_PERIOD
        // c2pool confirmations: 1=tip → 150s, 4 → 600s (matches p2pool).
        auto time_span = block_height.value() * 150; // LTC BLOCK_PERIOD = 150s
        if (time_span <= 0)
            time_span = 1;

        score_res = total_work / static_cast<uint32_t>(time_span);
        return {static_cast<int32_t>(PoolConfig::chain_length()), score_res};
    }

    /// Is `possible_child` equal to `item` or a descendant of it? The same
    /// answer as chain.is_child_of(item, possible_child) on a consistent share
    /// forest (one parent per share, no cycles, lines shorter than get_last's
    /// 100,000-step guard; an LTC chain is pruned to 2*CHAIN_LENGTH+10): walk
    /// from `possible_child` along the parent links; reaching `item` (also when
    /// `item` is the segment's missing parent, as is_child_of counts it) is
    /// true, running off the chain is false. Costs the distance walked instead
    /// of is_child_of's four full-chain walks (get_height and get_last of both
    /// ends) (KAT: supersede_hint_equivalence_test.cpp, every pair of a forest).
    bool descends_from(const uint256& item, const uint256& possible_child)
    {
        uint256 cur = possible_child;
        const size_t guard = chain.size() + 1;   // a consistent forest never needs more
        for (size_t steps = 0; steps <= guard; ++steps) {
            if (cur == item) return true;
            if (cur.IsNull() || !chain.contains(cur)) return false;
            cur = chain.get_index(cur)->tail;
        }
        return false;
    }

    // -- Restart-reorg supersede detector (see SupersedeHint) --
    // Returns an ACTIVE hint iff a genuine competing fork exists whose RECEIVED
    // cumulative work is STRICTLY greater than the incumbent best's VERIFIED
    // work and whose verified height is still below CHAIN_LENGTH. Pure read over
    // chain + verified (no mutation); safe to call under the exclusive lock just
    // before think(). Guardrails baked in here:
    //   * strictly-greater only (incumbent_work < challenger_work) — a tie or
    //     lower-work fork can never trigger;
    //   * genuine-fork only (descends_from(incumbent, head) skips extensions of
    //     our own chain, so freshly-mined-but-unverified local shares that merely
    //     extend the best head never masquerade as a challenger);
    //   * verified-height < CHAIN_LENGTH only — once the challenger is full-length
    //     verified the ordinary Phase-3 argmax owns the decision and the hint
    //     deactivates (no perpetual trigger, no oscillation).
    // No-op (inactive) when the incumbent best already carries the most work —
    // the healthy single-head case.
    SupersedeHint compute_supersede_hint(const uint256& incumbent_best, int budget)
    {
        SupersedeHint hint;
        if (incumbent_best.IsNull() || !verified.contains(incumbent_best))
            return hint;  // bootstrap / no incumbent — bootstrap budget path applies
        const auto CL = static_cast<int32_t>(PoolConfig::chain_length());
        const uint288 incumbent_work = verified.get_work(incumbent_best);

        uint256 best_ch;
        uint288 best_ch_work;
        bool found = false;
        // Cheapest filters first, the descendant check LAST (X1 A2, ported
        // from DASH). It used to be chain.is_child_of, four chain walks per
        // head; descends_from gives the same answer walking only from the head
        // back. Every filter is a `continue` whose only side effect is
        // value-transparent memoisation (the TrackerView height/work memo), so
        // their order does not change the candidate set; the argmax runs over
        // the candidates in the same head order with the same strict `>`, so
        // the hint is identical. The work pre-check cannot change the result
        // either: the hint only goes active for a candidate with STRICTLY more
        // work than the incumbent, and every such candidate is kept (KAT:
        // supersede_hint_equivalence_test.cpp).
        for (auto& [head, tail] : chain.get_heads())
        {
            if (head == incumbent_best) continue;
            if (!chain.contains(head)) continue;
            uint288 w;
            try { w = chain.get_work(head); } catch (...) { continue; }
            // Cannot out-work the incumbent: can never be the active target.
            if (!(incumbent_work < w)) continue;
            // Already a full-length verified chain — Phase-3 scoring handles it.
            if (verified.get_acc_height(head) >= CL) continue;
            // Extension of our own best chain (not a fork) — the ordinary
            // budgeted Phase-2 verifies it; never treat it as a challenger.
            try { if (descends_from(incumbent_best, head)) continue; }
            catch (...) { /* defensive: treat as fork candidate (as before) */ }
            if (!found || w > best_ch_work) { best_ch_work = w; best_ch = head; found = true; }
        }

        if (found && incumbent_work < best_ch_work)  // STRICTLY higher received work
        {
            // No segment key, no hint: an active hint always carries the key
            // its exemptions and Phase-2 priority match on (#2263).
            uint256 segment_last;
            try { segment_last = chain.get_last(best_ch); }
            catch (...) { return hint; }
            hint.active = true;
            hint.target_head = best_ch;
            hint.target_segment_last = segment_last;
            hint.budget = budget;
            hint.challenger_work = best_ch_work;
            hint.incumbent_work = incumbent_work;
        }
        return hint;
    }

    // -- Restart-reorg liveness: challenger-first Phase-2 scheduling --
    // The challenger segment's VERIFIED frontier is short, so it sorts LOW in
    // the work-descending Phase-2 head order. Left there, a shorter non-
    // challenger verified head that outranks it by verified work can spend the
    // whole normal per-tick verify budget first and trip the outer per-head
    // budget gate, breaking the loop before the challenger's iteration is ever
    // entered — so its bounded elevated pool is never drawn and the higher-work
    // fork can never verify to CHAIN_LENGTH (the stuck-on-persisted-head bug).
    // Moving the challenger-segment heads to the FRONT (stable_partition, so the
    // work-descending order is preserved within each group) guarantees the
    // challenger is reached every tick regardless of non-challenger contention.
    // Challenger identity is the segment-last (shared missing parent), matched
    // by chain.get_last so it survives the frontier advancing tick to tick —
    // exactly the Phase-2 is_challenger test. Pure read over chain (get_last);
    // no mutation, no PoW. Inactive supersede => predicate is always false =>
    // stable_partition is a no-op and the healthy-node order is byte-identical.
    // Returns the number of challenger heads moved to the front (priority prefix
    // length). Selection (Phase 3/4 argmax) is untouched — this only orders the
    // Phase-2 verify sweep so the challenger's elevated budget is actually drawn.
    size_t prioritize_challenger_heads(
        std::vector<std::pair<uint256, uint256>>& heads,
        const SupersedeHint& supersede)
    {
        if (!supersede.active)
            return 0;
        auto is_challenger_head = [&](const std::pair<uint256, uint256>& hv) -> bool {
            try { return chain.get_last(hv.first) == supersede.target_segment_last; }
            catch (...) { return false; }
        };
        auto mid = std::stable_partition(heads.begin(), heads.end(), is_challenger_head);
        return static_cast<size_t>(std::distance(heads.begin(), mid));
    }

    // -- Best-chain selection with verification and punishment --
    // bootstrap_mode: when true, removes verification budget limit so the
    // entire chain is verified in one call.  Used during initial sync when
    // stratum isn't serving work — no IO needs the tracker lock.
    // Matches p2pool where think() runs synchronously on the reactor and
    // blocks everything else until verification completes.
    // supersede: restart-reorg hint (see SupersedeHint). Default-inactive, so
    // every other coin/caller and the healthy-node path are byte-unchanged.
    TrackerThinkResult think(const std::function<int32_t(uint256)>& block_rel_height_func,
                             const uint256& previous_block,
                             uint32_t bits,
                             bool bootstrap_mode = false,
                             const SupersedeHint& supersede = SupersedeHint{})
    {
        // p2pool: desired is a set of (peer_addr, hash, max_timestamp, min_target)
        // The timestamp is used to filter stale requests at return time.
        struct DesiredEntry {
            NetService peer;
            uint256 hash;
            uint32_t max_timestamp{0};  // max timestamp from chain head's recent shares
        };
        std::vector<DesiredEntry> desired;
        std::set<uint256> desired_hashes;  // p2pool: desired = set() — dedup by hash
        std::set<NetService> bad_peer_addresses;

        // Phase 1: Verify unverified heads, remove bad shares.
        // C++ implementation of the p2pool think() unverified-head walk.
        // For each unverified head: walk backward, try to verify.
        // If verification fails: remove the share (it's bad).
        // If no verification possible and chain unrooted: request parents.
        std::vector<uint256> bads;

        // Reset the cross-phase verification-continuation flag once per think()
        // cycle. Both Phase 1 and Phase 2 set it when their budget is exhausted;
        // run_think() then reposts a continuation that releases+reacquires the
        // exclusive lock between chunks (the lock-segmentation seam).
        m_think_needs_continue = false;

        // Wall-clock bound on a single think() cycle (tip-freeze livelock fix).
        // The exclusive tracker lock is held for the whole of think(); while it
        // is held the IO serve path (handle_get_share, send_shares) uses
        // try_to_lock and returns EMPTY, so a multi-second — in the livelock,
        // multi-MINUTE — hold degenerates a behind peer's bulk download to empty
        // replies and back-pressures inbound shares. Cap the per-cycle hold;
        // m_think_needs_continue makes run_think() repost the remainder next tick
        // (releasing+reacquiring the lock between chunks). Bootstrap is exempt:
        // there is no verified chain to serve yet and stratum is not serving real
        // work, so the initial full verify runs uncapped (matches p2pool's
        // synchronous initial sync).
        const auto think_wall_t0 = std::chrono::steady_clock::now();
        constexpr int64_t THINK_MAX_WALL_MS = 2000;
        // Boot backfill on a large persisted sharechain must ALSO yield. An
        // uncapped bootstrap think() walks the full chain x PPLNS under the
        // exclusive tracker lock and freezes the io_context past the ~40s
        // producer-dispatch watchdog -> abort() -> :8080 503 (contabo LTC boot,
        // 2026-09-08; #1533 chunked steady-state only, left boot uncapped).
        // Give bootstrap a larger-but-FINITE wall bound, well under the
        // watchdog, so cold-start sync completes over several run_think()
        // continuations (m_think_needs_continue) instead of one unbounded wedge.
        // The SET of shares verified is unchanged -- only the scheduling is
        // chunked across more ticks -- so GENTX parity is preserved. The
        // steady-state (non-bootstrap) path is byte-identical to before.
        constexpr int64_t THINK_BOOTSTRAP_WALL_MS = 8000;
        auto think_wall_exceeded = [&]() -> bool {
            const int64_t cap = bootstrap_mode ? THINK_BOOTSTRAP_WALL_MS
                                               : THINK_MAX_WALL_MS;
            return std::chrono::duration_cast<std::chrono::milliseconds>(
                       std::chrono::steady_clock::now() - think_wall_t0).count()
                       >= cap;
        };

        // Phase-1 verification budget — async-model adaptation mirroring the
        // Phase-2 THINK_VERIFY_BUDGET below. p2pool walks walk_count=head_height
        // for rooted heads (last is None, data.py:2131) but prunes aggressively
        // so `last` is the prune boundary -> walk <=5. c2pool can hold a large
        // rooted chain unpruned (last.IsNull(), head_height ~= chain.size()); a
        // backward reorg that makes every head's tip fail attempt_verify then
        // walks the FULL chain x PPLNS under the exclusive tracker lock ->
        // multi-minute wedge (.157 2026-06-19 19:53). Budgeting bounds the
        // per-cycle lock hold; the remainder verifies on the next run_think()
        // continuation. The SET of shares verified is identical to p2pool --
        // only the scheduling is chunked, so GENTX parity is preserved.
        constexpr int THINK_P1_VERIFY_BUDGET = 100;
        // Bootstrap draws an elevated but FINITE per-tick budget (not INT_MAX):
        // cold-start sync verifies in large chunks yet still yields between
        // run_think() continuations, bounding the exclusive-lock hold below the
        // io_context watchdog. Verified status persists across ticks (heads
        // already in `verified` are skipped), so the remainder makes forward
        // progress each tick rather than re-walking.
        constexpr int THINK_P1_BOOTSTRAP_BUDGET = 20000;
        int p1_budget_remaining = bootstrap_mode ? THINK_P1_BOOTSTRAP_BUDGET
                                                 : THINK_P1_VERIFY_BUDGET;
        {
            // Snapshot heads — we'll modify chain during iteration
            auto heads_snapshot = chain.get_heads();
            int p1_skipped = 0, p1_walk0 = 0, p1_walked = 0, p1_verified = 0, p1_caught = 0;
            {
                static int p1_log = 0;
                if (p1_log++ % 10 == 0)
                    LOG_INFO << "[think-P1] raw_heads=" << heads_snapshot.size()
                             << " verified_heads=" << verified.get_heads().size();
            }
            for (auto& [head_hash, tail_hash] : heads_snapshot)
            {
                // Phase-1 budget exhausted — defer the remaining heads to the
                // next run_think() continuation (lock released between chunks).
                if (p1_budget_remaining <= 0) { m_think_needs_continue = true; break; }

                if (verified.get_heads().contains(head_hash)) {
                    ++p1_skipped;
                    continue;
                }

                if (!chain.contains(head_hash)) continue;

                auto [head_height, last] = chain.get_height_and_last(head_hash);

                // get_height now returns accumulated height (including parent
                // chain for new_fork shares). get_last follows segments to
                // the true last. No special fork detection needed.
                auto walk_count = last.IsNull()
                    ? head_height
                    : std::min(5, std::max(0, head_height - static_cast<int32_t>(PoolConfig::chain_length())));

                if (walk_count <= 0) {
                    ++p1_walk0;
                    // p2pool: when walk_count=0, get_chain returns nothing,
                    // no shares added to bads.  for/else requests parents.
                    // Do NOT remove height-1 unrooted heads as "stumps" —
                    // they're new peer shares whose parents haven't arrived yet.
                    // clean_tracker() eats truly stale heads after 300s.
                    if (!last.IsNull()) {
                        // Option A: skip parent requests for chains already in the
                        // pruning zone (height >= 2*CHAIN_LENGTH+10). These parents
                        // would be immediately re-pruned by clean_tracker.
                        auto CL_prune = static_cast<int32_t>(PoolConfig::chain_length());
                        if (head_height >= 2 * CL_prune + 10) {
                            static int prune_skip_log = 0;
                            if (prune_skip_log++ % 20 == 0)
                                LOG_INFO << "[think-P1] pruning-zone skip: head="
                                         << head_hash.GetHex().substr(0,16)
                                         << " height=" << head_height
                                         << " threshold=" << (2*CL_prune+10);
                        } else if (!desired_hashes.count(last)) {
                            // Option C: dedup by hash (p2pool: desired = set())
                            NetService peer;
                            uint32_t head_ts = 0;
                            chain.get_share(head_hash).invoke([&](auto* obj) {
                                peer = obj->peer_addr;
                                head_ts = obj->m_timestamp;
                            });
                            desired_hashes.insert(last);
                            desired.push_back({peer, last, head_ts});
                        }
                    }
                    continue;
                }

                ++p1_walked;
                bool verified_one = false;
                try {
                    auto chain_view = chain.get_chain(head_hash, walk_count);
                    for (auto [hash, data] : chain_view)
                    {
                        bool verify_ok = attempt_verify(hash);
                        --p1_budget_remaining;  // bound the per-cycle verify storm
                        if (verify_ok)
                        {
                            verified_one = true;
                            ++p1_verified;
                            break;
                        }
                        // p2pool data.py:2215: bads.append(share.hash)
                        // ALL failing shares go into bads — p2pool has no
                        // permanently-unverifiable filter.  remove() returns
                        // false for mid-chain shares (NotImplementedError in
                        // p2pool), which is caught below.
                        bads.push_back(hash);
                        // Budget spent mid-walk: stop here, resume next cycle so
                        // the exclusive lock is released and IO can progress.
                        if (p1_budget_remaining <= 0) { m_think_needs_continue = true; break; }
                    }
                } catch (const std::exception& ex) {
                    ++p1_caught;
                    LOG_WARNING << "[think-P1] exception walking head " << head_hash.GetHex().substr(0,16)
                                << " height=" << head_height << " walk=" << walk_count
                                << ": " << ex.what();
                    continue;
                }

                // Python for/else: if loop completed without break AND unrooted
                if (!verified_one && !last.IsNull())
                {
                    // Option A: skip if chain already in pruning zone
                    auto CL_prune = static_cast<int32_t>(PoolConfig::chain_length());
                    if (head_height >= 2 * CL_prune + 10) {
                        static int prune_skip2_log = 0;
                        if (prune_skip2_log++ % 20 == 0)
                            LOG_INFO << "[think-P1] pruning-zone skip (for/else): head="
                                     << head_hash.GetHex().substr(0,16)
                                     << " height=" << head_height;
                    } else if (!desired_hashes.count(last)) {
                        // Option C: dedup by hash
                        NetService peer;
                        uint32_t head_ts = 0;
                        chain.get_share(head_hash).invoke([&](auto* obj) {
                            peer = obj->peer_addr;
                            head_ts = obj->m_timestamp;
                        });
                        desired_hashes.insert(last);
                        desired.push_back({peer, last, head_ts});
                    }
                }
            }

            // Diagnostic: per-cycle summary
            {
                static int p1_sum_log = 0;
                if (p1_sum_log++ % 5 == 0)
                    LOG_INFO << "[think-P1-summary] heads=" << heads_snapshot.size()
                             << " skipped_verified=" << p1_skipped
                             << " walk0=" << p1_walk0
                             << " walked=" << p1_walked
                             << " verified=" << p1_verified
                             << " caught=" << p1_caught
                             << " bads=" << bads.size();
            }
        }

        // Phase 1.5 removed — was NOT in p2pool and caused GENTX-MISMATCH.
        // It tried to forward-propagate verification from verified parents to
        // unverified children, but children on stub forks (chain_len < CHAIN_LENGTH)
        // got verified with truncated PPLNS → wrong coinbase.
        // p2pool's Phase 2 naturally handles forward extension via rooted chains.

        // Remove bad shares (p2pool data.py:2224-2236).
        // p2pool tries self.remove(bad) for ALL bads — catches
        // NotImplementedError for mid-chain shares (have dependents).
        // c2pool's chain.remove() returns false for that case.
        // NO leaf-only filter — p2pool doesn't have one.
        {
            int removed_count = 0;
            for (const auto& bad : bads)
            {
                if (verified.contains(bad))
                    continue; // p2pool: raise ValueError (should never happen)
                if (!chain.contains(bad)) continue;

                NetService bad_peer;
                try {
                    chain.get_share(bad).invoke([&](auto* obj) {
                        bad_peer = obj->peer_addr;
                    });
                } catch (...) {}
                if (bad_peer.port() != 0)
                    bad_peer_addresses.insert(bad_peer);

                // p2pool data.py:2233-2236:
                //   try: self.remove(bad)
                //   except NotImplementedError: pass
                // chain.remove() returns false for mid-chain shares
                // (equivalent to NotImplementedError).
                try {
                    invalidate_weight_caches(bad);
                    // #1131 double-free guard: `verified` is a BORROWING view —
                    // it holds the same raw share pointers `chain` OWNS (every
                    // node.cpp removal already pairs verified.remove(h, false)
                    // with chain.remove(h)). Removing from the borrowing view
                    // must NOT destroy; only the owning chain.remove() below
                    // may. Omitting owns_data here defaults it to true, so if
                    // the `verified.contains(bad) -> continue` guard 20 lines up
                    // is ever loosened (e.g. wiring the mint path) this would
                    // destroy() the share and chain.remove() would destroy() the
                    // same pointer again -> the exact tcache/double-free abort.
                    if (verified.contains(bad))
                        verified.remove(bad, /*owns_data=*/false);
                    if (chain.remove(bad))
                        ++removed_count;
                } catch (...) {}
            }
            if (removed_count > 0) {
                LOG_INFO << "[think-P1] removed " << removed_count
                         << " shares (bads=" << bads.size() << " + descendants)";
            }
        }

        // Phase 2: Extend verification from verified heads.
        // Budget-limited: verify up to THINK_VERIFY_BUDGET shares per call to
        // prevent blocking the io_context for tens of seconds. Remaining shares
        // are picked up by the next run_think() call (deferred via post()).
        // p2pool avoids this problem by persisting verified status — we do too
        // now, so budgeting is a safety net for cold starts only.
        constexpr int THINK_VERIFY_BUDGET = 100;
        // Bootstrap: elevated but FINITE (see Phase-1). With the wall guard now
        // active under bootstrap too, Phase-2 defers its remainder across ticks.
        constexpr int THINK_BOOTSTRAP_VERIFY_BUDGET = 20000;
        int budget_remaining = bootstrap_mode ? THINK_BOOTSTRAP_VERIFY_BUDGET
                                              : THINK_VERIFY_BUDGET;
        // Restart-reorg elevated budget (SupersedeHint): a BOUNDED extra pool
        // that ONLY the challenger segment may draw from, after the normal
        // budget is spent. Bounds the per-tick lock hold (ref #1343 serve-path
        // contention) while still letting a strictly-higher-work fork verify to
        // CHAIN_LENGTH over ~CL/budget ticks. Inactive → identical to before.
        int elevated_remaining = supersede.active ? supersede.budget : 0;
        if (supersede.active) {
            LOG_INFO << "[SUPERSEDE] elevated verify armed: target="
                     << supersede.target_head.GetHex().substr(0,16)
                     << " segment_last=" << supersede.target_segment_last.GetHex().substr(0,16)
                     << " budget=" << supersede.budget
                     << " challenger_work>" << "incumbent_work (strictly greater)";
        }
        // NOTE: m_think_needs_continue is reset once at the top of think();
        // Phase 1 may have already requested a continuation, so do NOT clear
        // it here — either phase having remaining work must keep the loop going.
        {
            static int p2_skip_log = 0;
            if (p2_skip_log++ % 20 == 0)
                LOG_INFO << "[think-P2-iter] verified_heads=" << verified.get_heads().size()
                         << " chain=" << chain.size() << " verified=" << verified.size();
        }
        // Sort verified heads by work (descending) so the best chain gets
        // budget priority.  p2pool iterates in arbitrary order but has no
        // budget — with our budget, a low-scored side chain can starve the
        // best chain if it goes first.
        std::vector<std::pair<uint256, uint256>> sorted_vheads(
            verified.get_heads().begin(), verified.get_heads().end());
        std::sort(sorted_vheads.begin(), sorted_vheads.end(),
            [this](const auto& a, const auto& b) {
                auto wa = verified.contains(a.first) ? verified.get_work(a.first) : uint288{};
                auto wb = verified.contains(b.first) ? verified.get_work(b.first) : uint288{};
                return wa > wb;  // highest work first
            });
        // Restart-reorg liveness: move challenger-segment heads to the FRONT of
        // the work-descending order so a shorter non-challenger head that
        // outranks the challenger by verified work can never spend the normal
        // budget and trip the outer per-head gate before the challenger's
        // iteration is entered (which would leave its elevated pool undrawn this
        // tick — the starvation the fix closes). No-op when supersede is
        // inactive: the healthy-node order is byte-identical.
        prioritize_challenger_heads(sorted_vheads, supersede);
        for (auto& [head_hash, tail_hash] : sorted_vheads)
        {
            // Wall-clock bound (tip-freeze fix): stop the per-head sweep once this
            // cycle has held the exclusive lock long enough; the remainder resumes
            // next tick. No-op under bootstrap.
            if (think_wall_exceeded()) {
                m_think_needs_continue = true;
                LOG_INFO << "[think-P2] wall-clock cap hit between heads, deferring remainder";
                break;
            }

            // Restart-reorg: is this verified head the frontier of the challenger
            // segment named by the hint? Matched by segment identity (the shared
            // missing-parent), so it survives the frontier advancing tick to tick.
            // Hoisted above the per-head budget gate so the gate can be
            // elevated-budget-aware (below).
            bool is_challenger = false;
            if (supersede.active) {
                try {
                    is_challenger = (chain.get_last(head_hash) == supersede.target_segment_last);
                } catch (...) { is_challenger = false; }
            }

            // Per-head budget gate. The normal budget bounds work per tick; only
            // a challenger head may additionally draw the bounded elevated pool.
            // Do NOT break while THIS head is a challenger that can still draw
            // elevated budget — challengers are ordered first, so once a budget-
            // spent non-challenger head is reached, no challenger remains behind
            // it and stopping is correct. When supersede is inactive is_challenger
            // is always false, so this reduces to the original `budget_remaining
            // <= 0` break (healthy-node path byte-identical).
            if (budget_remaining <= 0 && !(is_challenger && elevated_remaining > 0)) {
                m_think_needs_continue = true;
                break;
            }

            if (!chain.contains(head_hash)) {
                static int skip1 = 0;
                if (skip1++ < 5) LOG_WARNING << "[think-P2] skip: head not in chain " << head_hash.GetHex().substr(0,16);
                continue;
            }

            auto [head_height, last_hash] = verified.get_height_and_last(head_hash);
            if (!chain.contains(last_hash)) {
                static int skip2 = 0;
                if (skip2++ < 5) LOG_WARNING << "[think-P2] skip: last not in chain " << last_hash.GetHex().substr(0,16)
                                             << " head_height=" << head_height;
                continue;
            }

            auto [last_height, last_last_hash] = chain.get_height_and_last(last_hash);

            // (is_challenger computed above, before the per-head budget gate.)

            // Bounded backfill window: request as many shares as the chain is
            // short of CHAIN_LENGTH (want), capped by how many the rooted peer
            // can actually supply (can); to_get = min(want, can).
            auto CL = static_cast<int32_t>(PoolConfig::chain_length());
            // For an UNROOTED challenger segment a CHAIN_LENGTH-tall VERIFIED tail
            // needs ~2*CL depth (each of the top CL shares needs CHAIN_LENGTH
            // ancestors to pass attempt_verify's acc_height>=CL+1 guard on an
            // unrooted chain). Target the fresh-bootstrap load depth 2*CL+10 so
            // the segment can actually reach CHAIN_LENGTH verified shares — the
            // core of the stuck-on-persisted-head bug. Rooted / non-challenger
            // tails keep the original CL target (byte-unchanged).
            auto want_depth = is_challenger ? (2 * CL + 10) : CL;
            auto want = std::max(want_depth - head_height, 0);
            auto can = last_last_hash.IsNull()
                ? last_height
                : std::max(last_height - 1 - CL, 0);
            auto to_get = std::min(want, can);

            {
                static int p2_log = 0;
                if (p2_log++ % 20 == 0)
                    LOG_INFO << "[think-P2] head_height=" << head_height
                             << " last_height=" << last_height
                             << " last_rooted=" << last_last_hash.IsNull()
                             << " to_get=" << to_get;
            }

            if (to_get > 0)
            {
                // ── Carry-forward verification with HeadPPLNS ──────────
                // Build the PPLNS ring buffer once at the first share's
                // prev_hash, then slide backward for each subsequent share.
                // The ring buffer result is primed into the decayed cache so
                // attempt_verify() → generate_share_transaction() →
                // get_v36_decayed_cumulative_weights() hits O(1) cache
                // instead of O(chain_len) hash map walk.
                HeadPPLNS head_pplns;
                bool pplns_active = false;
                auto CL_i32 = static_cast<int32_t>(PoolConfig::chain_length());

                auto chain_view = chain.get_chain(last_hash, to_get);
                int p2_verified_count = 0;
                for (auto [hash, data] : chain_view)
                {
                    // Normal budget for everyone; the challenger segment may draw
                    // from the bounded elevated pool AFTER the normal budget is
                    // spent. A non-challenger head can never touch elevated_remaining.
                    bool can_spend = budget_remaining > 0
                                     || (is_challenger && elevated_remaining > 0);
                    if (!can_spend) {
                        m_think_needs_continue = true;
                        LOG_INFO << "[think-P2] budget exhausted after " << p2_verified_count
                                 << " verifications, deferring remainder"
                                 << (is_challenger ? " (challenger elevated pool spent)" : "");
                        break;
                    }
                    // Wall-clock bound (tip-freeze fix): even with budget left, do
                    // not hold the exclusive lock past THINK_MAX_WALL_MS — each
                    // scrypt verify is ~20ms, so a large elevated pool could pin
                    // the lock for many seconds. Resume next tick. Checked every
                    // 8 verifies to keep the steady_clock reads cheap.
                    if ((p2_verified_count & 7) == 0 && think_wall_exceeded()) {
                        m_think_needs_continue = true;
                        LOG_INFO << "[think-P2] wall-clock cap hit after " << p2_verified_count
                                 << " verifications, deferring remainder";
                        break;
                    }

                    // Prime PPLNS cache from ring buffer (if V36 and chain long enough)
                    // Derive from share version (matches p2pool check(): VERSION >= 36),
                    // not the removed mutable global.
                    uint256 prev_hash;
                    int share_ver = 0;
                    data.share.invoke([&](auto* obj) {
                        prev_hash = obj->m_prev_hash;
                        share_ver = obj->version;
                    });
                    if (share_ver >= 36) {

                        if (!prev_hash.IsNull() && chain.contains(prev_hash)) {
                            if (!pplns_active) {
                                // First share: full ring build — O(chain_len) hash map lookups
                                auto ring_t0 = std::chrono::steady_clock::now();
                                head_pplns.rebuild(chain, prev_hash, CL_i32);
                                auto ring_us = std::chrono::duration_cast<std::chrono::microseconds>(
                                    std::chrono::steady_clock::now() - ring_t0).count();
                                pplns_active = true;
                                LOG_INFO << "[PPLNS-RING] built: window=" << head_pplns.window_size()
                                         << " chain_len=" << CL_i32 << " build_time=" << ring_us << "us";
                            } else {
                                // Subsequent shares: slide PPLNS window one step deeper.
                                // The new window drops the shallowest entry and adds the
                                // share at depth (chain_len - 1) from the new start.
                                //
                                // FIX: deep_hash IS the correct new tail entry (at depth
                                // chain_len-1 from new start). The previous code took
                                // deep_hash.tail (one step FURTHER), causing an off-by-one
                                // that shifted the tail entry one position too deep each
                                // extension — accumulating PPLNS weight errors and causing
                                // GENTX mismatches for all V36 shares.
                                auto ring_depth = head_pplns.window_size();
                                if (ring_depth > 0) {
                                    auto deep_hash = chain.get_nth_parent_via_skip(
                                        prev_hash, std::min(ring_depth - 1, CL_i32 - 1));
                                    if (!deep_hash.IsNull() && chain.contains(deep_hash)) {
                                        head_pplns.extend_backward(chain, deep_hash);
                                    } else {
                                        // Can't extend — rebuild from scratch
                                        head_pplns.rebuild(chain, prev_hash, CL_i32);
                                    }
                                }
                            }

                            // Prime the existing decayed cache with ring buffer result
                            if (pplns_active && head_pplns.valid()) {
                                auto prime_t0 = std::chrono::steady_clock::now();
                                auto& w = const_cast<HeadPPLNS&>(head_pplns).weights();
                                prime_pplns_cache(prev_hash, CL_i32, w);
                                auto prime_us = std::chrono::duration_cast<std::chrono::microseconds>(
                                    std::chrono::steady_clock::now() - prime_t0).count();
                                static int prime_log = 0;
                                if (prime_log++ % 20 == 0)
                                    LOG_INFO << "[PPLNS-RING] cache primed: addrs=" << w.weights.size()
                                             << " total_weight=" << w.total_weight.GetLow64()
                                             << " compute=" << prime_us << "us"
                                             << " share=" << p2_verified_count;
                            }
                        }
                    }

                    // p2pool has no budget — it verifies all shares synchronously.
                    // With our budget, don't count already-verified shares against it.
                    // Head B's walk through Head A's verified territory should be free.
                    bool was_already_verified = verified.contains(hash);
                    if (!attempt_verify(hash))
                        break;
                    ++p2_verified_count;
                    if (!was_already_verified) {
                        // Spend the normal budget first; only the challenger may
                        // then draw from the bounded elevated pool.
                        if (budget_remaining > 0) --budget_remaining;
                        else if (is_challenger && elevated_remaining > 0) --elevated_remaining;
                    }
                    // Throttled progress log: contabo freeze-diag (2026-05-24) caught
                    // this loop wedging the io_context for 2-7.5s at a time when emit
                    // was every 50 entries (173 lines per think cycle on an 8639-share
                    // chain). Boost::log internal mutex starves the io_context handler
                    // that runs the same think cycle. Bumped to every 1000 (~9 lines/
                    // cycle); the loop runs at >1 verify/ms so a line/sec cadence is
                    // plenty for diagnostics.
                    if (p2_verified_count % 1000 == 0)
                        LOG_INFO << "[think-P2] verifying: " << p2_verified_count << "/" << to_get
                                 << " new=" << (was_already_verified ? "no" : "yes")
                                 << " budget=" << budget_remaining
                                 << " verified_total=" << verified.size();
                }
            }

            // Request more shares if verified chain is short.
            // Non-challenger: request until the MAIN chain reaches CHAIN_LENGTH
            // (original behaviour). Challenger (restart-reorg): keep requesting
            // parents until the segment reaches 2*CL+10 depth — the depth needed
            // for a CHAIN_LENGTH-tall verified tail on an unrooted chain — so it
            // is no longer pinned at ~CL+8 (the observed gap=8648 stuck state).
            auto main_ht_req = chain.get_height(head_hash);
            auto CL_req = static_cast<int32_t>(PoolConfig::chain_length());
            bool want_more_parents = is_challenger
                ? (main_ht_req < 2 * CL_req + 10)
                : (head_height < CL_req);
            if (want_more_parents && !last_last_hash.IsNull())
            {
                // Option A: check MAIN chain height (not verified height).
                // If main chain is already in pruning zone, the unverified
                // shares exist — they just need verification, not more parents.
                auto main_ht = chain.get_height(head_hash);
                auto CL_prune = static_cast<int32_t>(PoolConfig::chain_length());
                if (main_ht >= 2 * CL_prune + 10) {
                    static int p2_prune_log = 0;
                    if (p2_prune_log++ % 20 == 0)
                        LOG_INFO << "[think-P2] pruning-zone skip: head="
                                 << head_hash.GetHex().substr(0,16)
                                 << " verified_ht=" << head_height
                                 << " main_ht=" << main_ht;
                } else if (!desired_hashes.count(last_last_hash)) {
                    // Option C: dedup by hash
                    NetService peer;
                    uint32_t head_ts = 0;
                    chain.get_share(head_hash).invoke([&](auto* obj) {
                        peer = obj->peer_addr;
                        head_ts = obj->m_timestamp;
                    });
                    desired_hashes.insert(last_last_hash);
                    desired.push_back({peer, last_last_hash, head_ts});
                }
            }
        }

        // Phase 3: Score tails — pick the best tail
        // p2pool: decorated_tails = sorted((self.score(
        //   max(self.verified.tails[tail_hash], key=self.verified.get_work), ...
        // Uses VERIFIED.get_work (verified TrackerView), NOT chain.get_work.
        // SubsetTracker.get_work walks verified items only.
        std::vector<DecoratedData<TailScore>> decorated_tails;
        for (auto& [tail_hash, head_hashes] : verified.get_tails())
        {
            // p2pool: max(verified.tails[tail_hash], key=verified.get_work)
            uint256 best_head;
            uint288 best_work;
            bool first = true;
            for (const auto& hh : head_hashes)
            {
                if (!verified.contains(hh)) continue;
                auto w = verified.get_work(hh);
                if (first || w > best_work)
                {
                    best_work = w;
                    best_head = hh;
                    first = false;
                }
            }

            if (!best_head.IsNull())
            {
                try {
                    auto s = score(best_head, block_rel_height_func);
                    s.best_head_work = best_work;  // tiebreak by total work
                    decorated_tails.push_back({s, tail_hash});
                } catch (const std::exception&) {
                    // Chain was concurrently modified (trim removed an
                    // ancestor).  Skip this tail — will be scored next cycle.
                }
            }
        }
        std::sort(decorated_tails.begin(), decorated_tails.end());

        uint256 best_tail;
        TailScore best_tail_score{};
        if (!decorated_tails.empty())
        {
            best_tail = decorated_tails.back().hash;
            best_tail_score = decorated_tails.back().score;
        }

        // Debug: log scoring when multiple tails compete
        if (decorated_tails.size() > 1) {
            static int score_log = 0;
            if (score_log++ % 10 == 0) {
                for (auto& dt : decorated_tails) {
                    LOG_INFO << "[SCORE-TAIL] tail=" << dt.hash.GetHex().substr(0,16)
                             << " chain_len=" << dt.score.chain_len
                             << " hashrate=" << dt.score.hashrate.IsNull()
                             << (dt.hash == best_tail ? " ← WINNER" : "");
                }
            }
        }

        // The block-solution credit of a share, checked against the network
        // target once per think() cycle (Phase 4 heads, Phase 5 walk-back).
        std::map<uint256, bool> block_credit_cache;
        auto block_credit_of = [&](const uint256& h, const auto* idx) -> bool {
            if (!idx || !idx->is_block_solution || !m_expected_block_bits) return false;
            auto it = block_credit_cache.find(h);
            if (it != block_credit_cache.end()) return it->second;
            uint256 prev_block;
            uint32_t bits = 0, ts = 0;
            chain.get_share(h).invoke([&](auto* obj) {
                prev_block = obj->m_min_header.m_previous_block;
                bits = obj->m_min_header.m_bits;
                ts = obj->m_min_header.m_timestamp;
            });
            const bool ok = block_solution_credit(true, bits,
                m_expected_block_bits(prev_block, static_cast<int64_t>(ts)));
            block_credit_cache.emplace(h, ok);
            return ok;
        };

        // Phase 4: Score heads within the best tail — pick the best head
        std::vector<DecoratedData<HeadScore>> decorated_heads;
        std::vector<DecoratedData<TraditionalScore>> traditional_sort;

        if (verified.get_tails().contains(best_tail))
        {
            const auto& head_hashes = verified.get_tails().at(best_tail);
            for (const auto& hh : head_hashes)
            {
                if (!verified.contains(hh))
                    continue;

                try {
                    // p2pool Phase 4:
                    // self.verified.get_work(self.verified.get_nth_parent_hash(h, min(5, self.verified.get_height(h))))
                    // verified.get_height uses verified TrackerView
                    // verified.get_nth_parent_hash uses SHARED skip list (main tracker)
                    // verified.get_work uses verified TrackerView
                    auto v_height = verified.get_acc_height(hh);
                    auto recent_ancestor = verified.get_nth_parent_via_skip(hh, std::min(5, v_height));
                    uint288 work_score = verified.get_work(recent_ancestor);

                    auto* head_idx = chain.get_index(hh);
                    if (!head_idx) continue;
                    int64_t ts = head_idx->time_seen;

                    // p2pool should_punish_reason (head_punish_reason): a
                    // block solution is -1, ahead of a naughty head (> 0), but
                    // only with header bits bound to the network target
                    // (block_credit_of). F10/(b): the non-canonical
                    // 95%-version-obsolescence punish is dropped — the version
                    // gate is the check() 60% weighted switch rule
                    // (share_check), not head-scoring.
                    const int32_t reason =
                        head_punish_reason(block_credit_of(hh, head_idx), head_idx->naughty);

                    // p2pool: sort key = ((work - min(punish,1)*ata(target), -punish, -time_seen), h)
                    // peer_addr is None is COMMENTED OUT in p2pool — no is_local dimension.
                    decorated_heads.push_back(
                        {make_head_score(work_score, head_idx->work, reason, ts, hh), hh});
                    traditional_sort.push_back(
                        {make_traditional_score(work_score, reason, ts, hh), hh});
                } catch (const std::exception&) {
                    // Chain concurrently modified — skip this head, retry next cycle
                }
            }
            std::sort(decorated_heads.begin(), decorated_heads.end());
            std::sort(traditional_sort.begin(), traditional_sort.end());
        }

        // p2pool data.py:2947: punish_aggressively = traditional_sort[-1][0][2]
        // (-punish of the traditional best: truthy for naughty or block solution)
        bool punish_aggressively = !traditional_sort.empty() && traditional_sort.back().score.neg_reason != 0;

        // Phase 5: Determine best share — p2pool-merged-v36 data.py:2956-2981
        // Walk back through punished shares, then find best non-naughty descendent.
        // punish = should_punish_reason (head_punish_reason): a block-solution
        // head (-1) is never walked back (data.py:2962 `while punish > 0`).
        uint256 best;
        int32_t punish_val = 0;
        if (!decorated_heads.empty())
            best = decorated_heads.back().hash;

        if (!best.IsNull() && chain.contains(best))
        {
            // Check if best share should be punished
            auto* best_idx = chain.get_index(best);
            auto punish_of = [&](const uint256& h) -> int32_t {
                auto* idx = chain.get_index(h);
                if (!idx) return 0;
                return head_punish_reason(block_credit_of(h, idx), idx->naughty);
            };
            if (punish_of(best) > 0)
            {
                // Walk back through punished shares (p2pool: while punish > 0)
                while (punish_of(best) > 0)
                {
                    uint256 prev;
                    chain.get_share(best).invoke([&](auto* obj) {
                        prev = obj->m_prev_hash;
                    });
                    if (prev.IsNull() || !chain.contains(prev)) break;
                    best = prev;
                    best_idx = chain.get_index(best);

                    // p2pool: `if not punish:` find best descendent
                    // (data.py:2967). Only punish == 0 descends: a block
                    // solution (-1) is truthy in Python, so the walk stops
                    // AT a block-solving ancestor without descending.
                    if (best_idx && punish_of(best) == 0)
                    {
                        // Find deepest non-naughty child via reverse map
                        std::function<std::pair<int,uint256>(const uint256&, int)> best_desc;
                        best_desc = [&](const uint256& h, int limit) -> std::pair<int,uint256> {
                            if (limit < 0) return {0, h};
                            auto& rev = chain.get_reverse();
                            auto rit = rev.find(h);
                            if (rit == rev.end() || rit->second.empty())
                                return {0, h};
                            std::pair<int,uint256> best_kid = {-1, h};
                            for (const auto& child : rit->second) {
                                auto* cidx = chain.get_index(child);
                                if (cidx && cidx->naughty > 0) continue;
                                auto [gen, hash] = best_desc(child, limit - 1);
                                if (gen + 1 > best_kid.first)
                                    best_kid = {gen + 1, hash};
                            }
                            return best_kid.first >= 0 ? best_kid : std::pair<int,uint256>{0, h};
                        };
                        auto [gens, desc_hash] = best_desc(best, 20);
                        best = desc_hash;
                        break;
                    }
                }
            }
            punish_val = punish_of(best);
        }

        // Head GC (c2pool, a deliberate divergence from p2pool's head
        // retention, local only; DESIGN-LTC-HEAD-GC.md rule v3). R is the
        // top-scored head before the walk-back. A head of decorated_heads is
        // dead when it has less work than R's N-th parent and is older than T
        // by consensus time and by receipt (head_dead). Cached TrackerView
        // works: one per decorated head, and R's N-th parent via the skip list.
        std::map<uint256, TrackerThinkResult::DeadHead> dead_heads;
        if (decorated_heads.size() > 1)
        {
            try {
                const uint256 R = decorated_heads.back().hash;
                const int64_t now = now_seconds();
                auto ts_of = [&](const uint256& h) -> int64_t {
                    int64_t ts = 0;
                    chain.get_share(h).invoke([&](auto* obj) { ts = obj->m_timestamp; });
                    return ts;
                };
                std::optional<uint288> nth_work;
                double nth_unit = 0;
                if (verified.get_acc_height(R) >= kHeadGcDepth) {
                    const uint256 nth = verified.get_nth_parent_via_skip(R, kHeadGcDepth);
                    if (!nth.IsNull() && verified.contains(nth)) {
                        nth_work = verified.get_work(nth);
                        if (auto* nidx = chain.get_index(nth))
                            nth_unit = nidx->work.getdouble();
                    }
                }
                if (nth_work) {
                    const int64_t ref_ts = ts_of(R);
                    for (size_t i = 0; i < decorated_heads.size(); ++i) {
                        const uint256& h = decorated_heads[i].hash;
                        auto* hidx = chain.get_index(h);
                        if (!hidx) continue;
                        HeadGcDeadInput in;
                        in.is_reference = (h == R);
                        in.is_best = (h == best);
                        in.nth_parent_work = nth_work;
                        in.head_work = verified.get_work(h);
                        in.now = now;
                        in.ref_timestamp = ref_ts;
                        in.head_timestamp = ts_of(h);
                        in.head_time_seen = hidx->time_seen;
                        if (!head_dead(in)) continue;
                        TrackerThinkResult::DeadHead d;
                        d.work_below = nth_unit > 0
                            ? (*nth_work - in.head_work).getdouble() / nth_unit : 0;
                        d.age_ts = std::min(now, ref_ts) - in.head_timestamp;
                        d.age_seen = now - in.head_time_seen;
                        dead_heads.emplace(h, d);
                    }
                }
            } catch (const std::exception&) {
                dead_heads.clear();   // the chain changed under the scoring: no GC this cycle
            }
        }

        // Phase 6: Compute cutoffs for desired shares filtering
        uint32_t timestamp_cutoff;
        if (!best.IsNull() && chain.contains(best))
        {
            uint32_t best_ts = 0;
            chain.get_share(best).invoke([&](auto* obj) {
                best_ts = obj->m_timestamp;
            });
            timestamp_cutoff = std::min(static_cast<uint32_t>(now_seconds()), best_ts) - 3600;
        }
        else
        {
            timestamp_cutoff = static_cast<uint32_t>(now_seconds()) - 24 * 60 * 60;
        }

        // Filter the desired list by timestamp cutoff: keep only entries whose
        // timestamp is at or after the cutoff.
        // This prevents requesting shares from stale/pruned chain tails that
        // peers no longer have. Without this, we hammer peers with unanswerable
        // requests and they eventually drop us.
        std::vector<std::pair<NetService, uint256>> desired_result;
        for (auto& d : desired) {
            if (d.max_timestamp >= timestamp_cutoff) {
                desired_result.emplace_back(d.peer, d.hash);
            } else {
                static int filter_log = 0;
                if (filter_log++ % 10 == 0)
                    LOG_INFO << "[think-DESIRED] filtered stale request: hash="
                             << d.hash.GetHex().substr(0,16)
                             << " ts=" << d.max_timestamp
                             << " cutoff=" << timestamp_cutoff
                             << " age=" << (timestamp_cutoff - d.max_timestamp + 3600) << "s";
            }
        }

        // Extract top-5 scored heads for clean_tracker (p2pool node.py:363)
        std::vector<uint256> top5;
        {
            size_t start = decorated_heads.size() > 5 ? decorated_heads.size() - 5 : 0;
            for (size_t i = start; i < decorated_heads.size(); ++i)
                top5.push_back(decorated_heads[i].hash);
        }

        return {best, desired_result, bad_peer_addresses, punish_aggressively, std::move(top5),
                std::move(dead_heads)};
    }

    // -- Pool hashrate estimation --
    /// Pool hashrate estimation — matches p2pool get_pool_attempts_per_second exactly.
    /// Uses skip list O(log n) for ancestor lookup + TrackerView delta cache O(1) for work sum.
    ///
    /// p2pool (data.py:2489-2499):
    ///   near = tracker.items[previous_share_hash]
    ///   far  = tracker.items[tracker.get_nth_parent_hash(previous_share_hash, dist - 1)]
    ///   attempts = tracker.get_delta(near.hash, far.hash).min_work   (if min_work)
    ///            = tracker.get_delta(near.hash, far.hash).work        (otherwise)
    ///   time = near.timestamp - far.timestamp
    ///   return attempts // time   (integer=True in generate_transaction)
    uint288 get_pool_attempts_per_second(const uint256& share_hash, int32_t dist, bool use_min_work = false)
    {
        if (dist < 2 || !chain.contains(share_hash))
            return uint288(0);

        // p2pool: far = tracker.items[tracker.get_nth_parent_hash(share_hash, dist - 1)]
        auto far_hash = chain.get_nth_parent_via_skip(share_hash, dist - 1);
        if (far_hash.IsNull() || !chain.contains(far_hash))
            return uint288(0);

        // Verify skip list vs naive walk (periodic — detect stale pointers)
        {
            static int skip_verify = 0;
            if (skip_verify++ % 100 == 0) {
                try {
                    auto naive_far = chain.get_nth_parent_key(share_hash, dist - 1);
                    if (naive_far != far_hash) {
                        LOG_ERROR << "[SKIP-MISMATCH] dist=" << dist
                                  << " skip=" << far_hash.GetHex().substr(0,16)
                                  << " naive=" << naive_far.GetHex().substr(0,16)
                                  << " near=" << share_hash.GetHex().substr(0,16);
                    }
                } catch (...) {}
            }
        }

        // p2pool: tracker.get_delta(near.hash, far.hash)  — O(1) via TrackerView
        auto delta = chain.get_delta(share_hash, far_hash);
        uint288 attempts = use_min_work ? delta.min_work : delta.work;

        // p2pool: time = near.timestamp - far.timestamp; if time <= 0: time = 1
        uint32_t near_ts = 0, far_ts = 0;
        chain.get_share(share_hash).invoke([&](auto* obj) { near_ts = obj->m_timestamp; });
        chain.get_share(far_hash).invoke([&](auto* obj) { far_ts = obj->m_timestamp; });

        int32_t time_span = static_cast<int32_t>(near_ts) - static_cast<int32_t>(far_ts);
        if (time_span <= 0) time_span = 1;

        return attempts / uint288(time_span);
    }

    // Saturating left-shift of a share target, used by the death-spiral
    // emergency decay (Step 3 of compute_share_target).
    //
    // BUG GUARDED: a bare `prev << shift` overflows the 256-bit target and
    // WRAPS to a tiny value (= HARDER difficulty), which accelerates the very
    // death spiral the emergency decay exists to arrest. The old `halvings <
    // 256` guard only bounded the shift width, not whether the shifted value
    // stayed <= max_target (MAX_TARGET is 2^236-1 on mainnet, so even modest
    // halvings overflow). We saturate to max_target whenever the shift would
    // exceed it; otherwise the result is provably <= max_target < 2^256.
    static uint256 emergency_decay_shl(const uint256& prev, unsigned int shift,
                                       const uint256& max_target)
    {
        // prev << shift > max_target  <=>  prev > (max_target >> shift)
        if (shift >= 256 || prev > (max_target >> shift))
            return max_target;
        uint256 r = prev;
        r <<= shift;            // result <= max_target < 2^256: no overflow
        return r;
    }

    // -- Share target computation --
    // Computes max_bits and bits for a new share, matching p2pool-v36
    // BaseShare.generate_transaction():
    //   1. Derive pre_target from pool hashrate estimate
    //   2. Clamp to ±10% of previous share's max_target
    //   3. Apply emergency time-based decay (death spiral prevention)
    //   4. Clamp to [MIN_TARGET, MAX_TARGET]
    // Returns {max_bits, bits}.
    struct ShareTarget {
        uint32_t max_bits;
        uint32_t bits;
    };

    ShareTarget compute_share_target(
        const uint256& prev_share_hash,
        uint32_t desired_timestamp,
        const uint256& desired_target)
    {
        // MAX_TARGET: network-specific share difficulty floor
        // Mainnet: 2^236 - 1, Testnet: 2^256/20 - 1  (from PoolConfig)
        const uint256 MAX_TARGET = PoolConfig::max_target();

        if (prev_share_hash.IsNull() || !chain.contains(prev_share_hash))
        {
            // Genesis or unknown prev: use MAX_TARGET for max_bits,
            // clip desired_target to [MAX_TARGET/30, MAX_TARGET] for bits.
            // Matches p2pool generate_transaction (data.py:746-774).
            auto pre_target3 = MAX_TARGET;
            auto max_bits = chain::target_to_bits_upper_bound(pre_target3);
            // No round-up guard needed — truncation matches p2pool's actual behavior
            uint256 bits_lo = pre_target3 / 30;
            if (bits_lo.IsNull()) bits_lo = uint256(1);
            uint256 bits_target = desired_target;
            if (bits_target < bits_lo) bits_target = bits_lo;
            if (bits_target > pre_target3) bits_target = pre_target3;
            auto bits = chain::target_to_bits_upper_bound(bits_target);
            // No round-up guard needed — truncation matches p2pool's actual behavior
            return {max_bits, bits};
        }

        // Use accumulated height from skip list cache — O(1) and correct
        // even after pruning (get_height walks until chain end, stops at
        // pruned tail → returns short value → triggers MAX_TARGET fallback).
        auto acc_height = chain.get_acc_height(prev_share_hash);

        // Not enough chain depth for proper difficulty calculation.
        if (acc_height < static_cast<int32_t>(PoolConfig::TARGET_LOOKBEHIND))
        {
            // Collapse detection: many shares exist but best chain is short
            auto total_shares = chain.size();
            if (total_shares > 2 * PoolConfig::chain_length()
                && acc_height < static_cast<int32_t>(PoolConfig::TARGET_LOOKBEHIND)) {
                static int collapse_warn = 0;
                if (collapse_warn++ < 20) {
                    // Walk raw chain to find actual contiguous height
                    int32_t walked = 0;
                    auto cur = prev_share_hash;
                    while (!cur.IsNull() && chain.contains(cur) && walked < 1000) {
                        ++walked;
                        auto* idx = chain.get_index(cur);
                        cur = idx ? idx->tail : uint256();
                    }
                    LOG_WARNING << "[COLLAPSE-DETECT] Chain structurally broken:"
                                << " total_shares=" << total_shares
                                << " acc_height=" << acc_height
                                << " walked_height=" << walked
                                << " tails=" << chain.get_tails().size()
                                << " heads=" << chain.get_heads().size()
                                << " TARGET_LOOKBEHIND=" << PoolConfig::TARGET_LOOKBEHIND
                                << " prev=" << prev_share_hash.GetHex().substr(0,16);
                }
            }
            auto pre_target3 = MAX_TARGET;
            auto max_bits = chain::target_to_bits_upper_bound(pre_target3);
            // No round-up guard needed — truncation matches p2pool's actual behavior
            uint256 bits_lo = pre_target3 / 30;
            if (bits_lo.IsNull()) bits_lo = uint256(1);
            uint256 bits_target = desired_target;
            if (bits_target < bits_lo) bits_target = bits_lo;
            if (bits_target > pre_target3) bits_target = pre_target3;
            auto bits = chain::target_to_bits_upper_bound(bits_target);
            // No round-up guard needed — truncation matches p2pool's actual behavior
            return {max_bits, bits};
        }

        // Step 1: Derive target from pool hashrate.
        // Use prev_share_hash directly — all shares counted equally.
        // p2pool's algorithm: aps from the entire chain, no filtering.
        auto aps = get_pool_attempts_per_second(prev_share_hash,
            PoolConfig::TARGET_LOOKBEHIND, /*min_work=*/true);

        // Full APS diagnostic for cross-implementation comparison.
        // Dumps all inputs so p2pool's values can be compared.
        {
            static int cst_diag = 0;
            if (cst_diag++ % 50 == 0) {
                auto far_hash = chain.get_nth_parent_via_skip(prev_share_hash,
                    static_cast<int32_t>(PoolConfig::TARGET_LOOKBEHIND) - 1);
                uint32_t near_ts = 0, far_ts = 0;
                chain.get_share(prev_share_hash).invoke([&](auto* obj) { near_ts = obj->m_timestamp; });
                if (!far_hash.IsNull() && chain.contains(far_hash))
                    chain.get_share(far_hash).invoke([&](auto* obj) { far_ts = obj->m_timestamp; });
                auto delta = (!far_hash.IsNull() && chain.contains(far_hash))
                    ? chain.get_delta(prev_share_hash, far_hash)
                    : decltype(chain.get_delta(prev_share_hash, prev_share_hash)){};
                LOG_INFO << "[CST-APS] aps=" << aps.GetLow64()
                         << " height=" << acc_height
                         << " prev=" << prev_share_hash.GetHex().substr(0,16)
                         << " far=" << (far_hash.IsNull() ? "null" : far_hash.GetHex().substr(0,16))
                         << " near_ts=" << near_ts << " far_ts=" << far_ts
                         << " timespan=" << (int32_t(near_ts) - int32_t(far_ts))
                         << " delta_h=" << delta.height
                         << " delta_min_work=" << delta.min_work.GetLow64()
                         << " delta_work=" << delta.work.GetLow64();
            }
        }

        uint256 pre_target;
        if (aps.IsNull())
        {
            pre_target = MAX_TARGET;
        }
        else
        {
            // pre_target = 2^256 / (SHARE_PERIOD * aps) - 1
            uint288 two_256;
            two_256.SetHex("10000000000000000000000000000000000000000000000000000000000000000");
            uint288 divisor = aps * static_cast<uint32_t>(PoolConfig::share_period());
            if (divisor.IsNull())
                divisor = uint288(1);
            uint288 result = two_256 / divisor;
            if (result > uint288(1))
                result = result - uint288(1);
            // Clamp to 256-bit range
            uint288 max_288;
            max_288.SetHex(MAX_TARGET.GetHex());
            if (result > max_288)
            {
                pre_target = MAX_TARGET;
            }
            else
            {
                pre_target.SetHex(result.GetHex());
            }
        }

        // Step 2: Get previous share's max_target
        uint256 prev_max_target;
        chain.get_share(prev_share_hash).invoke([&](auto* obj) {
            prev_max_target = chain::bits_to_target(obj->m_max_bits);
        });

        // Step 3: Emergency time-based decay (death spiral prevention)
        // Phase 1b from p2pool-v36: doubles target every SHARE_PERIOD * 10
        // seconds past the threshold of SHARE_PERIOD * 20 seconds since last share.
        uint256 clamp_ref_target = prev_max_target;
        uint32_t prev_ts = 0;
        chain.get_share(prev_share_hash).invoke([&](auto* obj) {
            prev_ts = obj->m_timestamp;
        });

        if (prev_ts > 0 && desired_timestamp > prev_ts)
        {
            auto time_since_share = desired_timestamp - prev_ts;
            auto emergency_threshold = PoolConfig::share_period() * 20;
            if (time_since_share > emergency_threshold)
            {
                auto half_life = PoolConfig::share_period() * 10;
                auto excess = time_since_share - emergency_threshold;
                auto halvings = excess / half_life;
                auto remainder = excess % half_life;
                // 2^halvings with linear interpolation for fractional part
                // Saturating shift: guards against uint256 overflow that
                // would otherwise wrap the eased target to a tiny value.
                uint256 eased = emergency_decay_shl(
                    prev_max_target, static_cast<unsigned int>(halvings), MAX_TARGET);
                // Linear interpolation: eased = eased * (half_life + remainder) / half_life
                uint288 eased_288;
                eased_288.SetHex(eased.GetHex());
                eased_288 = eased_288 * static_cast<uint32_t>(half_life + remainder);
                eased_288 = eased_288 / static_cast<uint32_t>(half_life);
                uint288 max_288;
                max_288.SetHex(MAX_TARGET.GetHex());
                if (eased_288 > max_288)
                    clamp_ref_target = MAX_TARGET;
                else
                    clamp_ref_target.SetHex(eased_288.GetHex());
            }
        }

        // Step 4: Clamp pre_target to ±10% of clamp_ref_target
        // pre_target2 = clip(pre_target, (clamp_ref * 9/10, clamp_ref * 11/10))
        // p2pool: target * 9 // 10 (multiply first, then divide)
        uint256 lo;
        {
            uint288 lo_288;
            lo_288.SetHex(clamp_ref_target.GetHex());
            lo_288 = lo_288 * 9 / 10;
            uint288 max_288;
            max_288.SetHex(MAX_TARGET.GetHex());
            if (lo_288 > max_288)
                lo = MAX_TARGET;
            else
                lo.SetHex(lo_288.GetHex());
        }
        uint256 hi;
        {
            uint288 hi_288;
            hi_288.SetHex(clamp_ref_target.GetHex());
            hi_288 = hi_288 * 11;
            hi_288 = hi_288 / 10;
            uint288 max_288;
            max_288.SetHex(MAX_TARGET.GetHex());
            if (hi_288 > max_288)
                hi = MAX_TARGET;
            else
                hi.SetHex(hi_288.GetHex());
        }

        uint256 pre_target2 = pre_target;
        if (pre_target2 < lo) pre_target2 = lo;
        if (pre_target2 > hi) pre_target2 = hi;

        // Step 5: Clamp to network limits [MIN_TARGET, MAX_TARGET]
        // Ensure target is never zero (would produce bits=0 → "share target is zero" error)
        uint256 pre_target3 = pre_target2;
        if (pre_target3.IsNull()) pre_target3 = uint256(1);
        if (pre_target3 > MAX_TARGET) pre_target3 = MAX_TARGET;

        auto max_bits = chain::target_to_bits_upper_bound(pre_target3);

        // No round-up guard needed — truncation matches p2pool's actual behavior

        // Apply 1.67% share cap: desired_target cannot be easier than
        // pool_target / 0.0167 ≈ pool_target * 60. This ensures no single
        // miner can produce more than ~1.67% of all shares (anti-spam).
        // P2pool ref: work.py line 2402: hashrate * SHARE_PERIOD / 0.0167
        uint256 cap_target = pre_target3; // default: pool target (1 share/period)
        // cap_target represents the easiest target a single miner should use.
        // At pool target difficulty, a miner with all pool hashrate produces
        // 1 share/period. At pre_target3 (the pool target), that's 100%.
        // desired_target is already clipped to [pre_target3//30, pre_target3]
        // so the cap is inherently enforced by the upper clamp to pre_target3.

        // DUST threshold: if the pool share target is too hard for tiny miners,
        // allow shares at up to 30x easier difficulty (pre_target3 * 30 would be
        // out of bounds, so the 30x range [pre_target3//30, pre_target3] is the
        // full allowed range — this is already how p2pool works).
        // The key fix is that desired_target = MAX_TARGET (from caller), which
        // gets clipped to pre_target3 here — shares at pool difficulty.
        // Tiny miners simply find them less often, proportional to hashrate.

        // bits = from_target_upper_bound(clip(desired_target, (pre_target3/30, pre_target3)))
        uint256 bits_lo = pre_target3 / 30;
        if (bits_lo.IsNull()) bits_lo = uint256(1);
        uint256 bits_target = desired_target;
        if (bits_target < bits_lo) bits_target = bits_lo;
        if (bits_target > pre_target3) bits_target = pre_target3;
        auto bits = chain::target_to_bits_upper_bound(bits_target);

        // Periodic full-chain diagnostic for cross-implementation comparison.
        // Dumps all intermediate values so p2pool's computation can be matched.
        {
            static int cst_full = 0;
            if (cst_full++ % 200 == 0) {
                LOG_INFO << "[CST-FULL] max_bits=0x" << std::hex << max_bits
                         << " bits=0x" << bits << std::dec
                         << " aps=" << aps.GetLow64()
                         << " pre_target_bits=0x" << std::hex
                         << chain::target_to_bits_upper_bound(pre_target)
                         << " clamp_ref_bits=0x"
                         << chain::target_to_bits_upper_bound(clamp_ref_target)
                         << " lo_bits=0x" << chain::target_to_bits_upper_bound(lo)
                         << " hi_bits=0x" << chain::target_to_bits_upper_bound(hi)
                         << " pre2_bits=0x" << chain::target_to_bits_upper_bound(pre_target2)
                         << " pre3_bits=0x" << chain::target_to_bits_upper_bound(pre_target3)
                         << std::dec
                         << " height=" << acc_height
                         << " prev=" << prev_share_hash.GetHex().substr(0,16);
            }
        }
        return {max_bits, bits};
    }

    // -- Minimum viable hashrate for dashboard display --
    // Returns the minimum hashrate (H/s) needed to produce at least 1 share
    // per PPLNS window. With DUST (30x range), tiny miners get easier shares.
    struct MinerThresholds {
        double min_hashrate_normal;  // H/s at pool share difficulty
        double min_hashrate_dust;    // H/s at 30x easier (DUST)
        double min_payout_ltc;       // LTC per share at pool difficulty
        double pool_hashrate;        // current pool H/s estimate
    };

    MinerThresholds get_miner_thresholds(const uint256& prev_share_hash,
                                          uint64_t block_subsidy_sat)
    {
        MinerThresholds t{};
        if (prev_share_hash.IsNull() || !chain.contains(prev_share_hash))
            return t;

        auto [height, last] = chain.get_height_and_last(prev_share_hash);
        if (height < 2) return t;

        auto lookback = std::min(height,
            static_cast<int32_t>(PoolConfig::TARGET_LOOKBEHIND));
        auto aps = get_pool_attempts_per_second(prev_share_hash,
            lookback, /*min_work=*/true);

        double pool_hr = 0;
        {
            uint288 aps_288 = aps;
            // Convert uint288 to double (approximate)
            for (int i = uint288::WIDTH - 1; i >= 0; --i) {
                pool_hr = pool_hr * 4294967296.0 + aps_288.pn[i];
            }
        }
        t.pool_hashrate = pool_hr;

        double share_period = static_cast<double>(PoolConfig::share_period());
        double chain_length = static_cast<double>(PoolConfig::real_chain_length());

        // min_hashrate = pool_share_att / window = pool_hr / chain_length
        t.min_hashrate_normal = pool_hr / chain_length;
        t.min_hashrate_dust = t.min_hashrate_normal / 30.0; // 30x DUST range

        // min_payout = block_subsidy / chain_length (one share in full window)
        t.min_payout_ltc = static_cast<double>(block_subsidy_sat) / 1e8 / chain_length;

        return t;
    }

    // -- PPLNS cumulative weights computation (O(log n) via skip list) --
    CumulativeWeights get_cumulative_weights(const uint256& start, int32_t max_shares, const uint288& desired_weight)
    {
        if (start.IsNull())
            return {};

        // The lock covers the lazy skip list only; its own mutex serializes
        // the walk (see m_weights_cache_mutex).
        chain::WeightsSkipList* sl = nullptr;
        {
            std::lock_guard<std::mutex> cache_lock(m_weights_cache_mutex);
            ensure_weights_skiplist();
            sl = &*m_weights_skiplist;
        }
        auto sl_result = sl->query(start, max_shares, desired_weight);
        return CumulativeWeights{
            std::move(sl_result.weights),
            sl_result.total_weight,
            sl_result.total_donation_weight
        };
    }

    // -- V36 PPLNS with exponential depth-decay --
    // Matches Python: get_decayed_cumulative_weights()
    // half_life = CHAIN_LENGTH // 4
    // Each share's weight is multiplied by 2^(-depth/half_life)
    // Fixed-point arithmetic with 40-bit precision.
    //
    // Result is cached keyed by (start_hash, max_shares) — invalidated
    // when the chain head changes.  This makes repeated calls for the
    // same share (e.g. during verify_share + get_expected_payouts) O(1).
    CumulativeWeights get_v36_decayed_cumulative_weights(
        const uint256& start, int32_t max_shares, const uint288& desired_weight)
    {
        if (start.IsNull())
            return {};

        // The result cache below is read here and written at the end.
        std::lock_guard<std::mutex> cache_lock(m_weights_cache_mutex);

        // Cache: keyed by (start_hash, max_shares, desired_weight).
        // Same inputs always produce same outputs (deterministic walk).
        // Invalidated when chain head changes (new shares added/removed).
        // No consensus risk — cached result is byte-identical to fresh computation.
        if (m_decayed_cache_valid && m_decayed_cache_start == start
            && m_decayed_cache_shares == max_shares
            && m_decayed_cache_desired == desired_weight)
            return m_decayed_cache_result;

        static constexpr uint64_t DECAY_PRECISION = 40;
        static constexpr uint64_t DECAY_SCALE = uint64_t(1) << DECAY_PRECISION;
        static constexpr uint64_t LN2_MICRO = 693147;

        uint32_t half_life = std::max(PoolConfig::chain_length() / 4, uint32_t(1));
        uint64_t decay_per = DECAY_SCALE - (DECAY_SCALE * LN2_MICRO) / (uint64_t(1000000) * half_life);

        CumulativeWeights result;
        int32_t share_count = 0;
        uint64_t decay_fp = DECAY_SCALE; // starts at 1.0

        // Single-pass walk matching p2pool's while loop in
        // get_decayed_cumulative_weights. No pre-collection needed.
        auto cur = start;
        while (!cur.IsNull() && chain.contains(cur) && share_count < max_shares)
        {
            chain.get_share(cur).invoke([&](auto* obj) {
                auto att = chain::target_to_average_attempts(
                    chain::bits_to_target(obj->m_bits));
                uint32_t don = obj->m_donation;

                uint288 decayed_att = (att * uint288(decay_fp)) >> DECAY_PRECISION;

                auto addr_w = decayed_att * static_cast<uint32_t>(65535 - don);
                auto don_w  = decayed_att * don;
                auto this_total = addr_w + don_w; // = decayed_att * 65535

                if (result.total_weight + this_total > desired_weight) {
                    auto remaining = desired_weight - result.total_weight;
                    if (!this_total.IsNull()) {
                        addr_w = addr_w * remaining / this_total;
                        don_w  = don_w * remaining / this_total;
                    }
                    this_total = remaining;
                }

                auto script = get_share_script(obj);
                result.weights[script] += addr_w;
                result.total_weight += this_total;
                result.total_donation_weight += don_w;
            });

            ++share_count;
            if (result.total_weight >= desired_weight)
                break;

            decay_fp = mul128_shift(decay_fp, decay_per, DECAY_PRECISION);

            auto* idx = chain.get_index(cur);
            cur = idx ? idx->tail : uint256();
        }

        // Cache result (single-entry, invalidated on chain change)
        m_decayed_cache_start = start;
        m_decayed_cache_shares = max_shares;
        m_decayed_cache_desired = desired_weight;
        m_decayed_cache_result = result;
        m_decayed_cache_valid = true;

        return result;
    }

    // -- Diagnostic: per-share V36 PPLNS walk dump --
    // Walks from start_hash backward, logging every share's contribution.
    // Output matches p2pool's [PARENT-PPLNS] stderr format for diff comparison.
    // Call only from GENTX mismatch handler — never on the hot path.
    void dump_v36_pplns_walk(const uint256& start_hash, int32_t max_shares)
    {
        if (start_hash.IsNull() || !chain.contains(start_hash))
        {
            LOG_WARNING << "[PPLNS-WALK] start=" << start_hash.GetHex().substr(0,16)
                        << " NOT IN CHAIN — walk aborted";
            return;
        }

        static constexpr uint64_t DECAY_PRECISION = 40;
        static constexpr uint64_t DECAY_SCALE = uint64_t(1) << DECAY_PRECISION;
        static constexpr uint64_t LN2_MICRO = 693147;

        uint32_t half_life = std::max(PoolConfig::chain_length() / 4, uint32_t(1));
        uint64_t decay_per = DECAY_SCALE - (DECAY_SCALE * LN2_MICRO) / (uint64_t(1000000) * half_life);

        int32_t share_count = 0;
        uint64_t decay_fp = DECAY_SCALE;
        uint288 running_total;
        uint288 running_donation;
        std::map<std::vector<unsigned char>, uint288> per_addr_weight;

        auto height = chain.get_height(start_hash);
        auto last = chain.get_last(start_hash);

        LOG_WARNING << "[PPLNS-WALK] start=" << start_hash.GetHex().substr(0, 16)
                    << " max_shares=" << max_shares
                    << " height=" << height
                    << " last=" << (last.IsNull() ? "null" : last.GetHex().substr(0, 16))
                    << " half_life=" << half_life
                    << " decay_per=" << decay_per;

        auto cur = start_hash;
        while (!cur.IsNull() && chain.contains(cur) && share_count < max_shares)
        {
            chain.get_share(cur).invoke([&](auto* obj) {
                auto target = chain::bits_to_target(obj->m_bits);
                auto att = chain::target_to_average_attempts(target);
                uint32_t don = obj->m_donation;

                uint288 decayed_att = (att * uint288(decay_fp)) >> DECAY_PRECISION;
                auto addr_w = decayed_att * static_cast<uint32_t>(65535 - don);
                auto don_w  = decayed_att * don;

                auto script = get_share_script(obj);
                per_addr_weight[script] += addr_w;
                running_total += addr_w + don_w;
                running_donation += don_w;

                // Script hex prefix (first 10 bytes, like p2pool's key.encode('hex')[:40])
                static const char* HX = "0123456789abcdef";
                std::string sh;
                for (size_t i = 0; i < std::min(script.size(), size_t(20)); ++i) {
                    sh += HX[script[i] >> 4];
                    sh += HX[script[i] & 0xf];
                }

                LOG_WARNING << "[PPLNS-WALK]   #" << share_count
                            << " hash=" << cur.GetHex().substr(0, 16)
                            << " script=" << sh
                            << " bits=0x" << std::hex << obj->m_bits << std::dec
                            << " don=" << don
                            << " att=" << att.GetLow64()
                            << " decay_fp=" << decay_fp
                            << " decayed=" << decayed_att.GetLow64()
                            << " addr_w=" << addr_w.GetLow64()
                            << " running=" << running_total.GetLow64();
            });

            ++share_count;

            decay_fp = mul128_shift(decay_fp, decay_per, DECAY_PRECISION);
            auto* idx = chain.get_index(cur);
            cur = idx ? idx->tail : uint256();
        }

        // Summary matching p2pool's [PARENT-PPLNS] format
        LOG_WARNING << "[PPLNS-WALK] SUMMARY: shares=" << share_count
                    << " addrs=" << per_addr_weight.size()
                    << " total_w=" << running_total.GetLow64()
                    << " don_w=" << running_donation.GetLow64();
        for (const auto& [script, weight] : per_addr_weight)
        {
            static const char* HX = "0123456789abcdef";
            std::string sh;
            for (size_t i = 0; i < std::min(script.size(), size_t(20)); ++i) {
                sh += HX[script[i] >> 4];
                sh += HX[script[i] & 0xf];
            }
            double pct = running_total.IsNull() ? 0.0 :
                static_cast<double>(weight.GetLow64()) / static_cast<double>(running_total.GetLow64()) * 100.0;
            LOG_WARNING << "[PPLNS-WALK]   " << sh
                        << " w=" << weight.GetLow64()
                        << " pct=" << std::fixed << std::setprecision(2) << pct << "%";
        }

        // Chain gap detection: check if walk terminated early (not at chain bottom)
        if (share_count < max_shares && !cur.IsNull()) {
            LOG_WARNING << "[PPLNS-WALK] CHAIN GAP: walk stopped at share #" << share_count
                        << " — next hash " << cur.GetHex().substr(0, 16)
                        << " is " << (chain.contains(cur) ? "IN chain (walk bug)" : "NOT IN chain (missing share)")
                        << ". Expected " << max_shares << " shares.";
        }
    }

    // -- Expected payouts from PPLNS weights --
    // Uses exact integer arithmetic matching generate_share_transaction():
    //   V36: amount = (uint288(subsidy) * weight / total_weight).GetLow64()
    //   donation = subsidy - sum(amounts)
    std::map<std::vector<unsigned char>, double>
    get_expected_payouts(const uint256& best_share_hash, const uint256& block_target, uint64_t subsidy,
                         const std::vector<unsigned char>& donation_script)
    {
        // Pass REAL_CHAIN_LENGTH as max_shares — the walk naturally stops
        // when the chain ends, matching p2pool's direct iteration pattern.
        // Do NOT use cached get_height() which can be stale in multi-threaded context.
        auto chain_len = static_cast<int32_t>(PoolConfig::real_chain_length());
        // V36: remove desired_weight cap — exponential decay handles windowing.
        // See generate_share_transaction() for detailed rationale.
        uint288 unlimited_weight;
        unlimited_weight.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        {
            static int ep_log = 0;
            if (ep_log++ % 20 == 0) {
                LOG_DEBUG_DIAG << "[EP-PPLNS] v36 start=" << best_share_hash.GetHex().substr(0, 16)
                         << " chain_len=" << chain_len
                         << " subsidy=" << subsidy;
            }
        }
        auto [weights, total_weight, donation_weight] = get_v36_decayed_cumulative_weights(best_share_hash, chain_len, unlimited_weight);

        std::map<std::vector<unsigned char>, double> result;
        uint64_t sum = 0;

        if (!total_weight.IsNull())
        {
            for (const auto& [script, weight] : weights)
            {
                // Exact integer division matching generate_share_transaction (V36)
                uint64_t amount = (uint288(subsidy) * weight / total_weight).GetLow64();
                if (amount > 0)
                {
                    result[script] = static_cast<double>(amount);
                    sum += amount;
                }
            }
        }

        // Remainder goes to donation (matches generate_share_transaction)
        uint64_t donation_amount = (subsidy > sum) ? (subsidy - sum) : 0;

        // V36 consensus: donation output must carry >= 1 satoshi (a60f7f7f)
        if (donation_amount < 1 && subsidy > 0 && !result.empty()) {
            // Deterministic tiebreak: (amount, script) — largest script wins when equal
            auto largest = std::max_element(result.begin(), result.end(),
                [](const auto& a, const auto& b) {
                    if (a.second != b.second) return a.second < b.second;
                    return a.first < b.first;
                });
            if (largest != result.end() && largest->second >= 1.0) {
                largest->second -= 1.0;
                sum -= 1;
                donation_amount = subsidy - sum;
            }
        }

        result[donation_script] = (result.contains(donation_script) ? result[donation_script] : 0.0)
                                  + static_cast<double>(donation_amount);

        return result;
    }

    // -- V35 PPLNS expected payouts --
    // Flat (non-decayed) weights, GRANDPARENT start, height-1 window.
    // Returns amounts WITHOUT finder fee — caller adds subsidy/200 to the
    // share creator's script.  Donation absorbs the remainder.
    // Reference: p2pool data.py lines 878-965
    std::map<std::vector<unsigned char>, double>
    get_v35_expected_payouts(const uint256& best_share_hash, const uint256& block_target, uint64_t subsidy,
                             const std::vector<unsigned char>& donation_script)
    {
        // V35: PPLNS starts from the GRANDPARENT (prev_share.prev_hash)
        // Reference: data.py line 884
        uint256 pplns_start;
        if (!best_share_hash.IsNull() && chain.contains(best_share_hash)) {
            chain.get(best_share_hash).share.invoke([&](auto* s) {
                pplns_start = s->m_prev_hash;  // grandparent
            });
        }

        if (pplns_start.IsNull()) {
            // No grandparent: all subsidy to donation
            std::map<std::vector<unsigned char>, double> result;
            result[donation_script] = static_cast<double>(subsidy);
            return result;
        }

        // V35: max_shares = max(0, min(height, REAL_CHAIN_LENGTH) - 1)
        // Reference: data.py line 885
        auto height = chain.get_height(best_share_hash);
        int32_t max_shares = std::max(0, std::min(height, static_cast<int32_t>(PoolConfig::real_chain_length())) - 1);

        // V35: desired_weight = 65535 * SPREAD * target_to_average_attempts(block_target)
        // Reference: data.py line 886
        uint288 desired_weight = chain::target_to_average_attempts(block_target)
                                 * uint288(PoolConfig::SPREAD) * uint288(65535);

        {
            static int ep35_log = 0;
            if (ep35_log++ % 20 == 0) {
                LOG_DEBUG_DIAG << "[EP-PPLNS] v35 start=" << pplns_start.GetHex().substr(0, 16)
                         << " max_shares=" << max_shares
                         << " desired_w=" << desired_weight.GetLow64()
                         << " subsidy=" << subsidy
                         << " best=" << best_share_hash.GetHex().substr(0, 16);
            }
        }
        // Flat weight accumulation with hard cap (existing get_cumulative_weights)
        auto [weights, total_weight, donation_weight] = get_cumulative_weights(pplns_start, max_shares, desired_weight);

        std::map<std::vector<unsigned char>, double> result;
        uint64_t sum = 0;

        if (!total_weight.IsNull())
        {
            for (const auto& [script, weight] : weights)
            {
                // V35: 99.5% to PPLNS — subsidy * 199 * weight / (200 * total_weight)
                // Reference: data.py line 924
                uint64_t amount = (uint288(subsidy) * uint288(199) * weight / (uint288(200) * total_weight)).GetLow64();
                if (amount > 0)
                {
                    result[script] = static_cast<double>(amount);
                    sum += amount;
                }
            }
        }

        // Remainder goes to donation (includes the ~0.5% finder fee portion;
        // caller subtracts subsidy/200 for the finder and assigns it per-connection)
        // V35: NO minimum donation enforcement (unlike v36)
        uint64_t donation_amount = (subsidy > sum) ? (subsidy - sum) : 0;
        result[donation_script] = (result.contains(donation_script) ? result[donation_script] : 0.0)
                                  + static_cast<double>(donation_amount);

        // Periodic diagnostic dump for cross-impl comparison
        {
            static int v35_dump = 0;
            if (v35_dump++ < 10 || v35_dump % 60 == 0) {
                LOG_DEBUG_DIAG << "[V35-PPLNS] subsidy=" << subsidy << " addrs=" << weights.size()
                         << " total_w=" << total_weight.GetLow64()
                         << " max_shares=" << max_shares << " sum=" << sum
                         << " donation=" << donation_amount
                         << " prev=" << best_share_hash.GetHex().substr(0, 16)
                         << " grandparent=" << pplns_start.GetHex().substr(0, 16);
            }
        }

        return result;
    }

    // -- Stale share proportion --
    float get_average_stale_prop(const uint256& share_hash, uint64_t lookbehind)
    {
        auto height = chain.get_height(share_hash);
        auto actual_lookbehind = std::min(static_cast<int32_t>(lookbehind), height);
        if (actual_lookbehind <= 0)
            return 0.0f;

        float stale_count = 0;
        auto view = chain.get_chain(share_hash, actual_lookbehind);
        for (auto [hash, data] : view)
        {
            StaleInfo si = StaleInfo::none;
            data.share.invoke([&](auto* obj) { si = obj->m_stale_info; });
            if (si != StaleInfo::none)
                stale_count += 1.0f;
        }

        return stale_count / (stale_count + static_cast<float>(actual_lookbehind));
    }

    // -- Stale share counts by type --
    StaleCounts get_stale_counts(const uint256& share_hash, uint64_t lookbehind)
    {
        StaleCounts counts;
        auto height = chain.get_height(share_hash);
        auto actual_lookbehind = std::min(static_cast<int32_t>(lookbehind), height);
        if (actual_lookbehind <= 0)
            return counts;

        auto view = chain.get_chain(share_hash, actual_lookbehind);
        for (auto [hash, data] : view)
        {
            StaleInfo si = StaleInfo::none;
            data.share.invoke([&](auto* obj) { si = obj->m_stale_info; });
            if (si == StaleInfo::orphan)
                counts.orphan_count++;
            else if (si == StaleInfo::doa)
                counts.doa_count++;
        }
        counts.total = counts.orphan_count + counts.doa_count;
        return counts;
    }

    // -- Stale change callback registration --
    using stale_callback_t = std::function<void(const uint256& /*share_hash*/, StaleInfo /*new_stale_info*/)>;

    void subscribe_stale_change(stale_callback_t cb)
    {
        m_stale_callbacks.push_back(std::move(cb));
    }

    void notify_stale_change(const uint256& share_hash, StaleInfo info)
    {
        for (auto& cb : m_stale_callbacks)
            cb(share_hash, info);
    }

    // -- Version counting for AutoRatchet upgrade coordination --
    // Walks back `lookbehind` shares from `share_hash` and counts
    // how many desire each version. Returns map of version → count.
    // Python ref: tracker.get_desired_version_counts(...)
    std::map<uint64_t, int32_t> get_desired_version_counts(const uint256& share_hash, int32_t lookbehind)
    {
        std::map<uint64_t, int32_t> counts;
        if (!chain.contains(share_hash))
            return counts;
        auto height = chain.get_height(share_hash);
        auto actual = std::min(lookbehind, height);
        if (actual <= 0)
            return counts;

        auto view = chain.get_chain(share_hash, actual);
        for (auto [hash, data] : view)
        {
            uint64_t dv = 0;
            data.share.invoke([&](auto* obj) { dv = obj->m_desired_version; });
            counts[dv]++;
        }
        return counts;
    }

    // -- PPLNS-weighted version counting for the consensus 60% switch rule --
    // Canonical p2pool get_desired_version_counts (data.py:2651) weights each
    // share by target_to_average_attempts(share.target) — NOT a flat count.
    // The check()-phase 60% switch rule (share_check step 2) is a consensus gate
    // and MUST use these weights to stay byte-identical with p2pool. The
    // AutoRatchet VOTING tail guard ALSO uses these work-weights (auto_ratchet.hpp
    // calls get_desired_version_weights), coupling activation to the check()-phase
    // 60% accept gate so a minted boundary share can never be rejected. There is
    // no flat-count tail-guard codepath. Weight = ShareIndex::work (share.hpp).
    std::map<uint64_t, uint288> get_desired_version_weights(const uint256& share_hash, int32_t lookbehind)
    {
        std::map<uint64_t, uint288> weights;
        if (!chain.contains(share_hash))
            return weights;
        auto height = chain.get_height(share_hash);
        auto actual = std::min(lookbehind, height);
        if (actual <= 0)
            return weights;

        auto view = chain.get_chain(share_hash, actual);
        for (auto [hash, data] : view)
        {
            uint64_t dv = 0;
            data.share.invoke([&](auto* obj) { dv = obj->m_desired_version; });
            auto* idx = chain.get_index(hash);
            if (idx)
                weights[dv] = weights[dv] + idx->work;
        }
        return weights;
    }

    // -- Merged mining: per-chain PPLNS weights --
    // For a specific aux chain_id, walk the share chain and accumulate PPLNS
    // weights for V36-signaling shares.  Uses O(log n) skip list.
    CumulativeWeights get_merged_cumulative_weights(
        const uint256& start, int32_t max_shares,
        const uint288& desired_weight, uint32_t target_chain_id,
        bool log_breakdown = true)
    {
        if (start.IsNull())
            return {};

        chain::WeightsSkipList* sl = nullptr;
        {
            std::lock_guard<std::mutex> cache_lock(m_weights_cache_mutex);
            sl = &ensure_merged_skiplist(target_chain_id);
        }
        auto result = sl->query(start, max_shares, desired_weight);

        // [DOGE-PPLNS] Per-address breakdown — shows whether autoconverted
        // addresses appear in merged PPLNS weights.  Log once per new height
        // (not for the share check: log_breakdown false).
        if (log_breakdown) {
            static std::atomic<int32_t> s_last_doge_height{-1};
            auto h = chain.get_height(start);
            if (s_last_doge_height.exchange(h) != h) {
                auto to_dec = [](const uint288& val) -> std::string {
                    if (val.IsNull()) return "0";
                    uint288 tmp = val; std::string r;
                    while (!tmp.IsNull()) {
                        uint32_t rem = 0;
                        for (int i = uint288::WIDTH - 1; i >= 0; --i) {
                            uint64_t cur = (static_cast<uint64_t>(rem) << 32) | tmp.pn[i];
                            tmp.pn[i] = static_cast<uint32_t>(cur / 10);
                            rem = static_cast<uint32_t>(cur % 10);
                        }
                        r.push_back('0' + static_cast<char>(rem));
                    }
                    std::reverse(r.begin(), r.end());
                    return r;
                };
                auto to_hex = [](const std::vector<unsigned char>& s) -> std::string {
                    static const char* H = "0123456789abcdef";
                    std::string r; r.reserve(s.size() * 2);
                    for (auto b : s) { r += H[b >> 4]; r += H[b & 0xf]; }
                    return r;
                };
                // Classify script type for diagnostics
                auto classify = [](const std::vector<unsigned char>& s) -> const char* {
                    if (is_merged_key(s)) return "MERGED";
                    if (s.size() == 25 && s[0] == 0x76 && s[1] == 0xa9) return "P2PKH";
                    if (s.size() == 23 && s[0] == 0xa9) return "P2SH";
                    if (s.size() == 22 && s[0] == 0x00 && s[1] == 0x14) return "P2WPKH-RAW";
                    if (s.size() == 34 && s[0] == 0x00 && s[1] == 0x20) return "P2WSH-RAW";
                    if (s.size() == 34 && s[0] == 0x51 && s[1] == 0x20) return "P2TR-RAW";
                    return "OTHER";
                };
                LOG_INFO << "[DOGE-PPLNS] chain_id=" << target_chain_id
                         << " height=" << h
                         << " max_shares=" << max_shares
                         << " addrs=" << result.weights.size()
                         << " total_w=" << to_dec(result.total_weight)
                         << " don_w=" << to_dec(result.total_donation_weight)
                         << " start=" << start.GetHex().substr(0, 16);
                for (const auto& [key, w] : result.weights) {
                    double pct = 0;
                    if (!result.total_weight.IsNull())
                        pct = (w * 10000 / result.total_weight).GetLow64() / 100.0;
                    auto hex = to_hex(key);
                    LOG_INFO << "[DOGE-PPLNS]   " << classify(key)
                             << " " << hex.substr(0, 40)
                             << " w=" << to_dec(w)
                             << " pct=" << std::fixed << std::setprecision(2) << pct << "%";
                }
            }
        }

        return {std::move(result.weights), result.total_weight, result.total_donation_weight};
    }

    // -- V36-only unified merged weights (no chain_id) --
    // Accumulates PPLNS weights for V36-signaling shares ONLY, keyed by
    // parent chain address.  Uses O(log n) skip list.
    CumulativeWeights get_v36_merged_weights(
        const uint256& start, int32_t max_shares, const uint288& desired_weight)
    {
        if (start.IsNull())
            return {};

        chain::WeightsSkipList* sl = nullptr;
        {
            std::lock_guard<std::mutex> cache_lock(m_weights_cache_mutex);
            ensure_v36_skiplist();
            sl = &*m_v36_weights_skiplist;
        }
        auto result = sl->query(start, max_shares, desired_weight);
        return {std::move(result.weights), result.total_weight, result.total_donation_weight};
    }

    // -- merged_weights_delta (F2: single source of truth) --
    // Unified per-share merged-mining PPLNS weight delta.  Replaces the three
    // formerly-divergent variants (the compute_merged_payout_hash inline walk,
    // ensure_v36_skiplist, and per-chain ensure_merged_skiplist).  Mirrors
    // p2pool MergedWeightsSkipList.get_delta (data.py:1864).
    //
    //   chain_id == nullopt : hash / v36 path — no merged-address resolution.
    //   chain_id has value  : per-chain path, by the share's version
    //                         (share_check.hpp, above MERGED_KEY_PREFIX):
    //                         V36  — Tier 1 explicit merged_addresses, Tier 1.5
    //                                retroactive miner→merged lookup (normalize
    //                                used only as a lookup PROBE), else the
    //                                default key;
    //                         3601 — Tier 1, else the default key (its own
    //                                parent script). Never another share's
    //                                address.
    //
    // Pre-V36 shares count toward window sizing but contribute zero weight
    // (p2pool returns (1, {}, 0, 0)); total_weight/donation are only set once a
    // weight key resolves, so unconvertible scripts never inflate the denominator.
    template <class ShareT>
    chain::WeightsDelta merged_weights_delta(ShareT* obj, std::optional<uint32_t> chain_id)
    {
        chain::WeightsDelta delta;
        delta.share_count = 1;
        if (obj->m_desired_version < 36)
            return delta;

        auto target = chain::bits_to_target(obj->m_bits);
        auto att = chain::target_to_average_attempts(target);
        auto parent_script = get_share_script(obj);
        if (parent_script.empty())
            return delta;

        std::vector<unsigned char> weight_key;
        // Tier 1 / 1.5 merged-address resolution — only for chain-keyed skiplists
        // whose share type carries explicit merged_addresses.
        if (chain_id.has_value())
        {
            if constexpr (requires { obj->m_merged_addresses; })
            {
                // Tier 1: explicit merged_addresses for this chain.
                for (const auto& entry : obj->m_merged_addresses)
                {
                    if (entry.m_chain_id == *chain_id)
                    {
                        weight_key = make_merged_key(entry.m_script.m_data, parent_script);
                        break;
                    }
                }
                // Tier 1.5 (V36 shares): retroactive lookup of the same miner's explicit merged
                // address from their other shares.  Try the raw parent script, then
                // its normalized P2PKH form (normalize is a lookup PROBE only here).
                if constexpr (ShareT::version < FLAG_DAY_SHARE_VERSION)
                {
                    if (weight_key.empty())
                    {
                        auto table_it = m_miner_merged_addr.find(*chain_id);
                        if (table_it != m_miner_merged_addr.end())
                        {
                            auto miner_it = table_it->second.find(parent_script);
                            if (miner_it == table_it->second.end())
                            {
                                auto norm = normalize_script_for_merged(parent_script);
                                if (!norm.empty() && norm != parent_script)
                                    miner_it = table_it->second.find(norm);
                            }
                            if (miner_it != table_it->second.end())
                                weight_key = make_merged_key(miner_it->second, parent_script);
                        }
                    }
                }
                // 3601 shares: no Tier 1.5 — the share's own parent script
                // (the default key below).
            }
        }

        // Default key: RAW parent script, matching p2pool's
        // address_key = share.new_script.  normalize_script_for_merged stays a
        // Tier-1.5 lookup PROBE only (above); keying emission by the normalized
        // P2PKH form was the merged-payout accounting divergence (F1, Option A).
        if (weight_key.empty())
            weight_key = parent_script;
        if (weight_key.empty())
            return delta;

        delta.total_weight = att * 65535;
        delta.total_donation_weight = att * static_cast<uint32_t>(obj->m_donation);
        // [v36-audit C2] INTENTIONAL DIVERGENCE: merged-chain weights are FLAT
        // (att-weighted, no time-decay). Only the parent/LTC chain applies decay.
        // Mirrors p2pool get_v36_merged_weights (flat + cap, data.py:2657) vs the
        // parent decayed-cumulative skiplist. Verified intentional, not a bug.
        delta.weights[weight_key] = att * static_cast<uint32_t>(65535 - obj->m_donation);
        return delta;
    }

    // Per-hash wrapper: the boilerplate shared by every merged-weight skiplist
    // lambda — bounds-check the raw chain, then dispatch to merged_weights_delta.
    chain::WeightsDelta merged_weights_delta_for_hash(
        const uint256& hash, std::optional<uint32_t> chain_id)
    {
        chain::WeightsDelta delta;
        if (!chain.contains(hash)) return delta;
        chain.get_share(hash).invoke([&](auto* obj) {
            delta = merged_weights_delta(obj, chain_id);
        });
        return delta;
    }

    // True when merged_weights_delta(obj, chain_id) may key the share through
    // the Tier 1.5 table (m_miner_merged_addr): a V36 share with a weight key
    // and no merged address of its own for the chain. Whether it does, and to
    // which script, depends on the table this node built (first seen, and
    // after a restart only from the reloaded shares), so a window holding
    // such a share has no node-independent merged coinbase. Reads the share
    // alone, never the table.
    template <class ShareT>
    static bool merged_key_may_be_node_local(ShareT* obj, uint32_t chain_id)
    {
        if constexpr (requires { obj->m_merged_addresses; }) {
            if constexpr (ShareT::version < FLAG_DAY_SHARE_VERSION) {
                if (obj->m_desired_version < 36 || get_share_script(obj).empty())
                    return false;
                for (const auto& entry : obj->m_merged_addresses)
                    if (entry.m_chain_id == chain_id)
                        return false;
                return true;
            }
        }
        return false;
    }

    // The shares of the merged window at best_share_hash (the chain_len
    // shares get_merged_payout_weights walks) whose key for chain_id may be
    // node-local (merged_key_may_be_node_local). Same locking as
    // get_merged_cumulative_weights.
    uint64_t count_merged_node_local_keys(const uint256& best_share_hash, uint32_t chain_id)
    {
        if (best_share_hash.IsNull() || !chain.contains(best_share_hash))
            return 0;
        const int32_t chain_len = std::min(chain.get_height(best_share_hash),
                                           static_cast<int32_t>(PoolConfig::real_chain_length()));
        if (chain_len <= 0)
            return 0;
        uint288 unlimited_weight;
        unlimited_weight.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        chain::WeightsSkipList* sl = nullptr;
        {
            std::lock_guard<std::mutex> cache_lock(m_weights_cache_mutex);
            sl = &ensure_merged_node_local_skiplist(chain_id);
        }
        return sl->query(best_share_hash, chain_len, unlimited_weight).total_weight.GetLow64();
    }

    // -- compute_merged_payout_hash --
    // Deterministic hash of V36-only PPLNS weight distribution.
    // Committed into V36 shares so peers can verify that the share creator's
    // merged mining payouts match the expected distribution.
    //
    // Memoized: the result is a pure function of (prev_share_hash, chain_len,
    // PoolConfig::is_testnet), chain_len = min(get_height(prev), REAL_CHAIN_LENGTH)
    // (sharechain/merged_payout_hash_memo.hpp lists what the computation
    // reads). block_target is not read.
    //
    // Invariants the memo relies on:
    //   - the hash path reads only the share fields and the walk (chain_id =
    //     nullopt: never the Tier-1.5 m_miner_merged_addr table, never the
    //     verified set);
    //   - the caller holds the tracker lock, shared or exclusive, for the
    //     whole call; the chain is only changed under the exclusive lock.
    // chain_len is derived once here and the hash is computed for that
    // chain_len, so the stored value is the one for the key.
    uint256 compute_merged_payout_hash(
        const uint256& prev_share_hash, const uint256& block_target)
    {
        if (prev_share_hash.IsNull() || !chain.contains(prev_share_hash))
            return uint256{};
        // has_depth(h, n) == !(n > get_height(h)), so this is
        // min(get_height(prev), rcl), walking at most rcl shares when the
        // chain is that deep. prev is present: chain_len >= 1.
        const uint32_t rcl = PoolConfig::real_chain_length();
        const int32_t chain_len = chain.has_depth(prev_share_hash, rcl)
            ? static_cast<int32_t>(rcl)
            : chain.get_height(prev_share_hash);
        if (!m_merged_payout_hash_memo_on.load(std::memory_order_relaxed))
            return compute_merged_payout_hash_at(prev_share_hash, chain_len);
        const chain::MergedPayoutHashMemo::Key key{prev_share_hash, chain_len, PoolConfig::is_testnet};
        if (auto hit = m_merged_payout_hash_memo.find(key))
            return *hit;
        const uint256 result = compute_merged_payout_hash_at(prev_share_hash, chain_len);
        m_merged_payout_hash_memo.insert(key, result);
        return result;
    }

    // Test-only: the memo off (every call computes), and the memo itself.
    void set_merged_payout_hash_memo_for_test(bool on)
    {
        m_merged_payout_hash_memo_on.store(on, std::memory_order_relaxed);
        m_merged_payout_hash_memo.clear();
    }
    chain::MergedPayoutHashMemo& merged_payout_hash_memo_for_test() { return m_merged_payout_hash_memo; }

    // The computation, uncached (chain_len from get_height, the form before
    // the memo; the KATs compare the memo with it).
    // Format: sorted "addr_hex:weight|...|T:total|D:donation" → SHA256d
    // Returns zero uint256 if no V36 shares in window.
    //
    // Python ref: p2pool/data.py compute_merged_payout_hash()
    uint256 compute_merged_payout_hash_uncached(
        const uint256& prev_share_hash, const uint256& block_target)
    {
        if (prev_share_hash.IsNull())
            return uint256{};

        // Use RAW chain — matches p2pool's compute_merged_payout_hash()
        // which uses tracker (raw), not tracker.verified.
        // Using verified chain caused zero returns when prev_share wasn't
        // yet verified → ref_hash mismatch → GENTX-FAIL.
        if (!chain.contains(prev_share_hash))
            return uint256{};

        auto height = chain.get_height(prev_share_hash);
        if (height == 0)
            return uint256{};
        return compute_merged_payout_hash_at(
            prev_share_hash, std::min(height, static_cast<int32_t>(PoolConfig::real_chain_length())));
    }

    // The hash of the merged PPLNS weights of the first chain_len shares of
    // the walk from prev_share_hash (present, chain_len >= 1, at most its
    // height). Both compute_merged_payout_hash and the uncached form above
    // call it.
    uint256 compute_merged_payout_hash_at(const uint256& prev_share_hash, int32_t chain_len)
    {
        // No chain depth guard — p2pool computes merged_payout_hash for ANY
        // height > 0 using chain_length = min(height, REAL_CHAIN_LENGTH).
        // The previous guard (height < CHAIN_LENGTH → return zero) caused
        // ref_hash mismatch because p2pool computed a real hash while c2pool
        // returned zero.

        // Unlimited desired_weight — V36 exponential decay handles windowing.
        uint288 unlimited_weight;
        unlimited_weight.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        // Walk RAW chain (not verified) — matches p2pool's compute_merged_payout_hash
        // which uses tracker (raw). Using verified chain causes hash mismatch when
        // the verified chain is shorter (during sync or with missing ancestors).
        auto raw_prev_fn = [this](const uint256& hash) -> uint256 {
            if (!chain.contains(hash)) return uint256{};
            return chain.get_index(hash)->tail;
        };
        chain::WeightsSkipList raw_sl(
            [this](const uint256& hash) -> chain::WeightsDelta {
                // F2: unified merged-weight delta, hash/v36 path (no chain_id).
                return merged_weights_delta_for_hash(hash, std::nullopt);
            },
            std::move(raw_prev_fn)
        );
        auto result = raw_sl.query(prev_share_hash, chain_len, unlimited_weight);
        auto weights = std::move(result.weights);
        auto total_weight = result.total_weight;
        auto donation_weight = result.total_donation_weight;

        if (weights.empty() || total_weight.IsNull())
            return uint256{};

        // Convert uint288 to decimal string, matching Python's '%d' formatting
        auto to_decimal = [](const uint288& val) -> std::string {
            if (val.IsNull()) return "0";
            uint288 tmp = val;
            std::string result;
            while (!tmp.IsNull()) {
                uint32_t rem = 0;
                for (int i = uint288::WIDTH - 1; i >= 0; --i) {
                    uint64_t cur = (static_cast<uint64_t>(rem) << 32) | tmp.pn[i];
                    tmp.pn[i] = static_cast<uint32_t>(cur / 10);
                    rem = static_cast<uint32_t>(cur % 10);
                }
                result.push_back('0' + static_cast<char>(rem));
            }
            std::reverse(result.begin(), result.end());
            return result;
        };

        // Convert script bytes to hex string for deterministic serialization.
        // V36 consensus: sort and serialize by script hex (not address string).
        // Matches p2pool's compute_merged_payout_hash() which uses script.encode('hex').
        auto script_to_hex = [](const std::vector<unsigned char>& script) -> std::string {
            static const char digits[] = "0123456789abcdef";
            std::string hex;
            hex.reserve(script.size() * 2);
            for (unsigned char c : script) {
                hex.push_back(digits[c >> 4]);
                hex.push_back(digits[c & 0xf]);
            }
            return hex;
        };

        // Deterministic serialization: sorted by script hex (V36 consensus)
        // Format: "script_hex1:weight1|script_hex2:weight2|...|T:total|D:donation"
        std::map<std::string, uint288> sorted_by_script;
        for (const auto& [script, w] : weights)
            sorted_by_script[script_to_hex(script)] += w;

        std::string payload;
        for (const auto& [script_hex, w] : sorted_by_script)
        {
            if (!payload.empty())
                payload.push_back('|');
            payload += script_hex;
            payload.push_back(':');
            payload += to_decimal(w);
        }
        // Append total and donation
        payload += "|T:";
        payload += to_decimal(total_weight);
        payload += "|D:";
        payload += to_decimal(donation_weight);

        // SHA256d (hash256 in p2pool)
        auto span = std::span<const unsigned char>(
            reinterpret_cast<const unsigned char*>(payload.data()), payload.size());
        auto hash_result = Hash(span);

        // Per-address merged PPLNS breakdown — log once per new chain height
        // for death valley comparison between p2pool and c2pool.
        {
            // The chain height labels these lines and gates them (once per
            // new height); the hash above reads chain_len only.
            const int32_t height = chain.get_height(prev_share_hash);
            static std::atomic<int32_t> s_last_log_height{-1};
            if (s_last_log_height.exchange(height) != height) {
                LOG_INFO << "[MERGED-PPLNS] height=" << height
                         << " chain_len=" << chain_len
                         << " addrs=" << sorted_by_script.size()
                         << " total_w=" << to_decimal(total_weight)
                         << " don_w=" << to_decimal(donation_weight);
                for (const auto& [script_hex, w] : sorted_by_script) {
                    double pct = 0;
                    if (!total_weight.IsNull()) {
                        pct = (w * 10000 / total_weight).GetLow64() / 100.0;
                    }
                    LOG_INFO << "[MERGED-PPLNS]   " << script_hex.substr(0, 40)
                             << " w=" << to_decimal(w)
                             << " pct=" << std::fixed << std::setprecision(2) << pct << "%";
                }
                LOG_INFO << "[MERGED-PPLNS]   hash=" << hash_result.GetHex();

                // Per-aux-chain payout weights (Tier 1/1.5/2 resolution) -- the
                // distribution that drives each merged child's coinbase outputs.
                // During death valley, compare address count and keys vs
                // [MERGED-PPLNS]. chain_id is sourced from each backend's own
                // params (v37 bucket-2 standardization, note #2): no hardcoded
                // chain_id literal lives in this shared path.
                struct AuxPayoutChain { const char* name; uint32_t chain_id; };
                static constexpr AuxPayoutChain kAuxPayoutChains[] = {
                    { "DOGE", doge::coin::DOGEChainParams::AUXPOW_CHAIN_ID }, // 0x0062
                    { "NMC",  nmc::coin::NMC_AUXPOW_CHAIN_ID },               // 0x0001
                };
                uint288 aux_unlimited;
                aux_unlimited.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
                auto classify_aux = [](const std::vector<unsigned char>& s) -> const char* {
                    if (is_merged_key(s)) return "MERGED";
                    if (s.size() == 25 && s[0] == 0x76 && s[1] == 0xa9) return "P2PKH";
                    if (s.size() == 23 && s[0] == 0xa9) return "P2SH";
                    if (s.size() == 22 && s[0] == 0x00 && s[1] == 0x14) return "P2WPKH-RAW";
                    if (s.size() == 34 && s[0] == 0x00 && s[1] == 0x20) return "P2WSH-RAW";
                    if (s.size() == 34 && s[0] == 0x51 && s[1] == 0x20) return "P2TR-RAW";
                    return "OTHER";
                };
                for (const auto& aux : kAuxPayoutChains) {
                    auto aux_result = get_merged_cumulative_weights(
                        prev_share_hash, chain_len, aux_unlimited, aux.chain_id);
                    auto aux_miner_w = aux_result.total_weight - aux_result.total_donation_weight;
                    LOG_INFO << "[" << aux.name << "-PAYOUT] height=" << height
                             << " chain_id=" << aux.chain_id
                             << " addrs=" << aux_result.weights.size()
                             << " total_w=" << to_decimal(aux_result.total_weight)
                             << " don_w=" << to_decimal(aux_result.total_donation_weight);
                    for (const auto& [script, w] : aux_result.weights) {
                        double pct = 0;
                        if (!aux_miner_w.IsNull())
                            pct = (w * 10000 / aux_miner_w).GetLow64() / 100.0;
                        LOG_INFO << "[" << aux.name << "-PAYOUT]   " << classify_aux(script)
                                 << " " << script_to_hex(script).substr(0, 50)
                                 << " w=" << to_decimal(w)
                                 << " pct=" << std::fixed << std::setprecision(2) << pct << "%";
                    }
                }
            }
        }

        return hash_result;
    }

    // -- Merged mining: per-chain expected payouts --
    // Given an aux chain's subsidy and chain_id, computes the expected payout
    // distribution using merged PPLNS weights.
    // Uses INTEGER arithmetic matching p2pool's build_canonical_merged_coinbase
    // exactly — no floating point anywhere.
    //
    // p2pool algorithm:
    //   grand_total = total_weight (already includes donation_weight)
    //   donation_amount = coinbase_value * donation_weight // grand_total
    //   miners_reward = coinbase_value - donation_amount
    //   accepted_total = sum of convertible miner weights (== total_weight - donation_weight here)
    //   per_miner = miners_reward * w // accepted_total
    //   rounding_remainder = miners_reward - sum(per_miner)
    //   final_donation = donation_amount + rounding_remainder
    // The DOGE aux-coinbase payout split this node mints (the MM
    // payout_provider). It is consensus: peers rebuild the merged coinbase
    // from the same weights and split (merged_payouts_from_weights, in
    // share_check.hpp verify_merged_coinbase_commitment) and refuse a share
    // whose merged block commits to another, so a change to the split, the
    // key resolution or the output order splits the share chain.
    std::map<std::vector<unsigned char>, uint64_t>
    get_merged_expected_payouts(const uint256& best_share_hash,
                                const uint256& block_target,
                                uint64_t subsidy,
                                uint32_t chain_id,
                                const std::vector<unsigned char>& donation_script)
    {
        (void)block_target;
        return merged_payouts_from_weights(get_merged_payout_weights(best_share_hash, chain_id),
                                           subsidy, donation_script);
    }

    // The tracker half of get_merged_expected_payouts: the PPLNS weights from
    // best_share_hash, keys resolved to merged scripts exactly as p2pool's
    // build_canonical_merged_coinbase does (no node-local redirect: peers
    // rebuild this coinbase from the share chain alone). Needs the tracker;
    // the amounts do not (merged_payouts_from_weights).
    MergedPayoutWeights
    get_merged_payout_weights(const uint256& best_share_hash, uint32_t chain_id,
                              bool log_breakdown = true)
    {
        MergedPayoutWeights out;
        out.best = best_share_hash;
        out.chain_id = chain_id;
        out.chain_len = std::min(chain.get_height(best_share_hash),
                                 static_cast<int32_t>(PoolConfig::real_chain_length()));
        // Unlimited desired_weight — exponential decay handles windowing.
        uint288 unlimited_weight;
        unlimited_weight.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");

        auto [weights, total_weight, donation_weight] =
            get_merged_cumulative_weights(best_share_hash, out.chain_len, unlimited_weight, chain_id,
                                          log_breakdown);
        out.total_weight = total_weight;
        out.donation_weight = donation_weight;

        // p2pool data.py:220-269: accepted_total_weight is the sum of ONLY
        // convertible weights (after filtering unconvertible P2WSH/P2TR).
        // NOT total_weight - donation_weight (which includes unconvertible).
        // First pass: resolve scripts and compute accepted_total.
        // Keys resolving to the same merged script (a miner's P2PKH and P2WPKH
        // shares, an explicit merged address equal to an autoconverted one)
        // are summed BEFORE the split, as p2pool's
        // build_canonical_merged_coinbase does (script_weights): one
        // floor(miners_reward * sum / accepted) per script, not a sum of
        // per-key floors. V36 peers re-derive this coinbase and compare.
        std::map<std::vector<unsigned char>, uint288> script_weights;
        out.sources.reserve(weights.size());
        for (const auto& [key, weight] : weights) {
            std::vector<unsigned char> script = resolve_merged_payout_script(key);
            if (script.empty()) continue;  // Unconvertible (P2WSH, P2TR) — skip
            script_weights[script] = script_weights[script] + weight;
            out.accepted_total = out.accepted_total + weight;
            const bool expl = is_merged_key(key);
            out.sources.push_back({script, expl ? merged_key_parent(key) : key, expl, weight});
        }
        for (auto& [script, weight] : script_weights)
            out.resolved.emplace_back(script, weight);
        return out;
    }

    // For each merged payout script, the parent scripts whose shares it is
    // paid for and how (explicit merged address or derived from the parent
    // key), with each one's fraction of the script's weight: from the same
    // weights as the amounts (merged_payouts_from_weights), no walk. The
    // donation script's own share (donation weight + rounding) has no source.
    static c2pool::merged::PayoutOrigins
    merged_payout_origins(const MergedPayoutWeights& w)
    {
        c2pool::merged::PayoutOrigins out;
        out.reserve(w.sources.size());
        for (const auto& src : w.sources) {
            const auto it = std::lower_bound(
                w.resolved.begin(), w.resolved.end(), src.script,
                [](const auto& e, const std::vector<unsigned char>& s) { return e.first < s; });
            double fraction = 0;
            if (it != w.resolved.end() && it->first == src.script && !it->second.IsNull())
                fraction = static_cast<double>((src.weight * 1000000000u / it->second).GetLow64()) / 1e9;
            out.push_back({src.script, src.parent, src.explicit_address, fraction});
        }
        return out;
    }

    // The amounts half of get_merged_expected_payouts: a pure function of the
    // weights and the coinbase value (no tracker access).
    static std::map<std::vector<unsigned char>, uint64_t>
    merged_payouts_from_weights(const MergedPayoutWeights& w,
                                uint64_t subsidy,
                                const std::vector<unsigned char>& donation_script)
    {
        const uint288& total_weight = w.total_weight;
        const uint288& donation_weight = w.donation_weight;
        const uint288& accepted_total = w.accepted_total;

        std::map<std::vector<unsigned char>, uint64_t> result;

        if (total_weight.IsNull() || subsidy == 0)
            return result;

        // Integer division matching p2pool's payout arithmetic (using uint288 throughout
        // to avoid uint64 truncation — total_weight routinely exceeds 2^64):
        // donation_amount = subsidy * donation_weight // total_weight
        uint288 subsidy288(subsidy);
        uint64_t donation_amount = 0;
        if (!donation_weight.IsNull()) {
            donation_amount = (subsidy288 * donation_weight / total_weight).GetLow64();
        }

        // finder_fee = 0 (CANONICAL_MERGED_FINDER_FEE_PER_MILLE = 0 in p2pool)
        uint64_t miners_reward = subsidy - donation_amount;

        // Second pass: distribute miners_reward proportionally (uint288 arithmetic)
        uint64_t total_distributed = 0;
        uint288 miners_reward288(miners_reward);
        for (const auto& [script, weight] : w.resolved) {
            uint64_t amount = !accepted_total.IsNull()
                ? (miners_reward288 * weight / accepted_total).GetLow64()
                : 0;
            if (amount > 0) {
                result[script] += amount;
                total_distributed += amount;
            }
        }

        // Rounding remainder → donation (integer division truncates)
        // Guard against uint64 underflow: total_distributed can exceed miners_reward
        // when per-miner rounding accumulates beyond the pool (rare with many miners).
        uint64_t remainder = (total_distributed <= miners_reward) ? (miners_reward - total_distributed) : 0;
        uint64_t final_donation = donation_amount + remainder;

        // V36 CONSENSUS RULE: Donation must be >= 1 satoshi
        if (final_donation < 1 && static_cast<int64_t>(subsidy) > 0 && !result.empty()) {
            // Deduct from largest miner (deterministic tiebreak by script)
            auto largest = std::max_element(result.begin(), result.end(),
                [](const auto& a, const auto& b) {
                    if (a.second != b.second) return a.second < b.second;
                    return a.first < b.first;
                });
            if (largest != result.end()) {
                largest->second -= 1;
                final_donation += 1;
            }
        }

        result[donation_script] = (result.contains(donation_script) ? result[donation_script] : 0ULL)
                                  + static_cast<uint64_t>(final_donation);

        return result;
    }

    // merged_payouts_from_weights as the merged coinbase takes them: the
    // outputs of at least 1 satoshi, sorted by (script, amount).
    static std::vector<std::pair<std::vector<unsigned char>, uint64_t>>
    merged_payout_outputs(const MergedPayoutWeights& w,
                          uint64_t subsidy,
                          const std::vector<unsigned char>& donation_script)
    {
        std::vector<std::pair<std::vector<unsigned char>, uint64_t>> out;
        for (auto& [script, amount] : merged_payouts_from_weights(w, subsidy, donation_script))
            if (amount >= 1)
                out.emplace_back(script, amount);
        std::sort(out.begin(), out.end());
        return out;
    }

    // F10/(b): should_punish_version (the 95%-obsolescence punish) was removed.
    // It was non-canonical — canonical p2pool check() has no 95% obsolescence
    // rule; the count-based AutoRatchet plus the 60% weighted switch rule
    // (share_check step 2) are the only version gates. Keeping it would
    // punish/score-down shares canonical accepts, breaking the #81 zero-
    // divergence gate. Head-scoring (Phase 4) now punishes only naughty heads.

private:
    std::vector<stale_callback_t> m_stale_callbacks;

    // -- Skip list caches for O(log n) weight queries --
    std::optional<chain::WeightsSkipList> m_weights_skiplist;
    std::optional<chain::WeightsSkipList> m_v36_weights_skiplist;
    std::unordered_map<uint32_t, chain::WeightsSkipList> m_merged_skiplists;
    // Per chain: total_weight 1 for each share merged_key_may_be_node_local.
    // Its deltas read the share alone, so a new Tier 1.5 mapping leaves it as
    // it is (only removal forgets).
    std::unordered_map<uint32_t, chain::WeightsSkipList> m_merged_node_local_skiplists;

    // -- Lock for the lazily-filled weight caches --
    // The skip lists above and the decayed-walk result cache below are memo
    // caches that READERS fill: get_cumulative_weights,
    // get_v36_decayed_cumulative_weights, get_merged_cumulative_weights and
    // get_v36_merged_weights (with everything built on them: the merged payout
    // weights, compute_merged_payout_hash's per-chain log, the expected
    // payouts) are called under the SHARED tracker lock (read_tracker), so two
    // threads can fill the same cache at once -- the merged-mining RPC thread
    // rebuilding the merged block and the IO thread caching the tip payouts,
    // both in get_merged_payout_weights (SIGSEGV in WeightsSkipList::query on
    // the LTC+DOGE canary, 2026-11-06). Every access to these caches holds
    // m_weights_cache_mutex; writers (forget on removal, the skip-list reset
    // on a new merged address, the cache priming) take it as well. A walk
    // (WeightsSkipList::query) runs under the skip list's OWN mutex only, so
    // a cold walk of one skip list does not hold up a warm query of another:
    // the reader takes the skip list's address under m_weights_cache_mutex
    // and keeps it valid by holding the tracker lock, because a skip list is
    // only ever dropped (try_register_merged_addr, under add) while the
    // tracker lock is held exclusively. The decayed cache's walk stays under
    // m_weights_cache_mutex (one entry, read at the top, written at the end).
    // Lock order: tracker lock -> m_weights_cache_mutex -> the skip list's own
    // mutex. The skip lists' delta / previous callbacks read the chain only
    // and never take it; no function holding it calls another that does.
    mutable std::mutex m_weights_cache_mutex;

    // -- compute_merged_payout_hash memo (own leaf lock, see the header) --
    chain::MergedPayoutHashMemo m_merged_payout_hash_memo;
    std::atomic<bool> m_merged_payout_hash_memo_on{true};

    // -- Retroactive merged address lookup table --
    // Maps (chain_id) → (parent_script → explicit_merged_script).
    // Populated incrementally as V36 shares with explicit merged_addresses
    // are added.  Used as "Tier 1.5" in the merged skip list lambda:
    // when a V36 share has empty merged_addresses (activation-boundary race),
    // look up the same miner's explicit address from their other shares.
    std::unordered_map<uint32_t,
        std::map<std::vector<unsigned char>, std::vector<unsigned char>>> m_miner_merged_addr;

    // Register explicit merged addresses from a share into the lookup table.
    // If a NEW miner→address mapping is discovered, invalidates the merged
    // skip list for that chain_id so affected shares get recomputed.
    template <typename ShareT>
    void try_register_merged_addr(ShareT* share)
    {
        if constexpr (requires { share->m_merged_addresses; })
        {
            // V36 shares only: a 3601 share neither feeds nor uses Tier 1.5.
            if constexpr (ShareT::version >= FLAG_DAY_SHARE_VERSION) return;
            if (share->m_desired_version < 36) return;
            if (share->m_merged_addresses.empty()) return;
            auto parent_script = get_share_script(share);
            if (parent_script.empty()) return;
            for (const auto& entry : share->m_merged_addresses)
            {
                if (entry.m_script.m_data.empty()) continue;
                auto& lookup = m_miner_merged_addr[entry.m_chain_id];
                bool any_new = false;
                // Register under raw script (primary key)
                // p2pool v0.14.5: lookup[item.new_script] = script
                auto [it, inserted] = lookup.emplace(parent_script, entry.m_script.m_data);
                if (inserted) any_new = true;
                // Also register under normalized P2PKH form so
                // Tier 1.5 catches shares with different script encoding.
                // p2pool v0.14.5: lookup[normalized] = script
                auto normalized = normalize_script_for_merged(parent_script);
                if (!normalized.empty() && normalized != parent_script) {
                    auto [it2, ins2] = lookup.emplace(normalized, entry.m_script.m_data);
                    if (ins2) any_new = true;
                }
                if (any_new)
                {
                    // New mapping — stale skip list entries used auto-convert
                    // for this miner; recreate to use the explicit address.
                    {
                        std::lock_guard<std::mutex> cache_lock(m_weights_cache_mutex);
                        m_merged_skiplists.erase(entry.m_chain_id);
                    }
                    auto to_hex_short = [](const std::vector<unsigned char>& s, size_t n = 20) {
                        static const char* H = "0123456789abcdef";
                        std::string r; for (size_t i = 0; i < std::min(s.size(), n); ++i) { r += H[s[i]>>4]; r += H[s[i]&0xf]; }
                        return r;
                    };
                    LOG_INFO << "[MERGED-REG] NEW chain_id=" << entry.m_chain_id
                             << " parent=" << to_hex_short(parent_script)
                             << " merged=" << to_hex_short(entry.m_script.m_data)
                             << " — skiplist invalidated";
                }
            }
        }
    }

    // Previous-share lambda for RAW chain (work templates, general PPLNS)
    auto make_previous_fn()
    {
        return [this](const uint256& hash) -> uint256 {
            if (!chain.contains(hash)) return uint256{};
            return chain.get_index(hash)->tail;
        };
    }

    // Previous-share lambda for VERIFIED chain (consensus hash computation).
    // Ensures compute_merged_payout_hash only walks shares that all peers
    // agree on — prevents c2pool's own unverified shares from polluting
    // the weight distribution and causing consensus divergence.
    auto make_verified_previous_fn()
    {
        return [this](const uint256& hash) -> uint256 {
            if (!verified.contains(hash)) return uint256{};
            return verified.get_index(hash)->tail;
        };
    }

    void ensure_weights_skiplist()
    {
        if (m_weights_skiplist)
            return;
        m_weights_skiplist.emplace(
            [this](const uint256& hash) -> chain::WeightsDelta {
                chain::WeightsDelta delta;
                if (!chain.contains(hash)) return delta;
                delta.share_count = 1;
                chain.get_share(hash).invoke([&](auto* obj) {
                    auto target = chain::bits_to_target(obj->m_bits);
                    auto att = chain::target_to_average_attempts(target);
                    delta.total_weight = att * 65535;
                    delta.total_donation_weight = att * static_cast<uint32_t>(obj->m_donation);
                    auto addr_bytes = get_share_script(obj);
                    delta.weights[addr_bytes] = att * static_cast<uint32_t>(65535 - obj->m_donation);
                });
                return delta;
            },
            make_previous_fn()
        );
    }

    void ensure_v36_skiplist()
    {
        if (m_v36_weights_skiplist)
            return;
        m_v36_weights_skiplist.emplace(
            [this](const uint256& hash) -> chain::WeightsDelta {
                // F2: unified merged-weight delta, hash/v36 path (no chain_id).
                return merged_weights_delta_for_hash(hash, std::nullopt);
            },
            make_previous_fn()
        );
    }

    chain::WeightsSkipList& ensure_merged_skiplist(uint32_t chain_id)
    {
        auto it = m_merged_skiplists.find(chain_id);
        if (it != m_merged_skiplists.end())
            return it->second;

        auto [new_it, _] = m_merged_skiplists.emplace(
            chain_id,
            chain::WeightsSkipList(
                [this, chain_id](const uint256& hash) -> chain::WeightsDelta {
                    // F2: unified merged-weight delta, per-chain path.
                    return merged_weights_delta_for_hash(hash, chain_id);
                },
                make_previous_fn()
            )
        );
        return new_it->second;
    }

    chain::WeightsSkipList& ensure_merged_node_local_skiplist(uint32_t chain_id)
    {
        auto it = m_merged_node_local_skiplists.find(chain_id);
        if (it != m_merged_node_local_skiplists.end())
            return it->second;

        auto [new_it, _] = m_merged_node_local_skiplists.emplace(
            chain_id,
            chain::WeightsSkipList(
                [this, chain_id](const uint256& hash) -> chain::WeightsDelta {
                    chain::WeightsDelta delta;
                    if (!chain.contains(hash)) return delta;
                    delta.share_count = 1;
                    chain.get_share(hash).invoke([&](auto* obj) {
                        if (merged_key_may_be_node_local(obj, chain_id))
                            delta.total_weight = uint288(1);
                    });
                    return delta;
                },
                make_previous_fn()
            )
        );
        return new_it->second;
    }

    void invalidate_weight_caches(const uint256& hash)
    {
        std::lock_guard<std::mutex> cache_lock(m_weights_cache_mutex);
        if (m_weights_skiplist) m_weights_skiplist->forget(hash);
        if (m_v36_weights_skiplist) m_v36_weights_skiplist->forget(hash);
        for (auto& [_, sl] : m_merged_skiplists) sl.forget(hash);
        for (auto& [_, sl] : m_merged_node_local_skiplists) sl.forget(hash);
        m_decayed_cache_valid = false; // chain changed — decayed cache stale
    }

    // ── Dense PPLNS cache priming ─────────────────────────────────────
    // Pre-populate the decayed weights cache from a HeadPPLNS ring buffer.
    // Called before each attempt_verify() in think() Phase 2 so that
    // generate_share_transaction() → get_v36_decayed_cumulative_weights()
    // hits the O(1) cache instead of doing an O(chain_len) walk.
    //
    // The ring buffer uses the precomputed decay table which is BIT-EXACT
    // with the iterative walk (same truncation at each step). This is NOT
    // an approximation — it produces identical CumulativeWeights.
    void prime_pplns_cache(const uint256& start, int32_t max_shares,
                           const CumulativeWeights& weights) {
        std::lock_guard<std::mutex> cache_lock(m_weights_cache_mutex);
        m_decayed_cache_start = start;
        m_decayed_cache_shares = max_shares;
        // Verification always uses unlimited desired_weight
        m_decayed_cache_desired.SetHex(
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        m_decayed_cache_result = weights;
        m_decayed_cache_valid = true;
    }

    // -- Decayed weights result cache --
    // Avoids recomputing the O(chain_length) walk when the same
    // (start, max_shares) is queried multiple times between chain changes
    // (e.g. verify_share + get_expected_payouts for the same share).
    bool m_decayed_cache_valid{false};
    uint256 m_decayed_cache_start;
    int32_t m_decayed_cache_shares{0};
    uint288 m_decayed_cache_desired;
    CumulativeWeights m_decayed_cache_result;
};

} // namespace ltc