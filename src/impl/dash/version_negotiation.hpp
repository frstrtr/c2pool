// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Dash desired-version tallies and share-version switch rules.
//
// Share admission does not use the switch rules in this header. It applies the
// share-type rule (share_check.hpp verify_version_transition, share_tracker.hpp
// Phase 2): a share is admitted only on a parent of the same share type, and
// desired_version is not read. The public DASH sharechain is share type 16; the
// isolated v36 network is share type 36 from genesis.
//
// Conforms to frstrtr/p2pool-dash (OLDER oracle) — Option A, not a c2pool
// reinterpretation. Two distinct tallies, deliberately kept apart (the F10
// version-gate trap):
//
//   * get_desired_version_counts() — a PLAIN tally (one vote per share) over a
//     chain window. Reference: p2pool-dash data.py get_desired_version_counts.
//     It is NOT weighted in place. No src caller; tests compare it with the
//     weighted tally.
//
//   * get_desired_version_weights() — the SEPARATE WEIGHTED variant
//     (weight = target_to_average_attempts(target), i.e. expected hashes). Read
//     by the accept-floor ratchet (node.cpp apply_min_protocol_ratchet, which
//     runs only on a best share of share type >= 36) and by the dashboard
//     sampling window (main_dash.cpp). The 60% successor rule and the 95% v36
//     rule below take this tally. Reference: p2pool data.py:1396-1414 (60%
//     switch, PPLNS-weighted) + p2pool-merged-v36 work.py v36_active =
//     weight[36] / Sum(weight) >= 0.95.
//
// The switch-rule functions below (successor_switch_allowed, v36_active,
// negotiation_window, classify_switch, switch_accepted) take a tally, a chain
// position or a version pair and express the p2pool Share.check switch rule:
// a SUCCESSOR-version share may follow its predecessor only if the new version
// holds >= 60% of the WEIGHTED desired-version tally in the [9/10 .. 10/10]
// tail of the CHAIN_LENGTH window; a switch with fewer than CHAIN_LENGTH
// ancestors is rejected ("without enough history"). No src caller; tests pin
// their values.

#include "auto_ratchet.hpp"  // dash::VoteOrigin (the ratchet's origin window)
#include "share_chain.hpp"   // dash::ShareChain, dash::DashShare, dash::DashV36Share

#include <core/target_utils.hpp>  // chain::target_to_average_attempts, bits_to_target
#include <core/uint256.hpp>       // uint256, uint288

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

namespace dash::version_negotiation
{

// -- v36-native switch-rule thresholds (NAMED, single-sourced within DASH) ----
// The successor-switch and v36-activation percentages are v36-native SHARED
// shapes (Bucket-2): semantically identical across btc/dgb/dash. Naming them
// here lets the gates below read ONE definition instead of re-spelling bare
// 60 / 95 literals at each call site -- the same dialect-drift #533 removed for
// the donation script. Hoisting these into core::version_gate as the cross-coin
// SSOT is a coordinated follow-up (touches btc/dgb call sites); this keeps DASH
// internally single-sourced now. Values byte-unchanged: 60/95/85 as before.
inline constexpr unsigned UNIFIED_SUCCESSOR_PCT        = 60; // v36-native successor gate
inline constexpr unsigned V36_SIGNAL_ACTIVATION_PCT    = 95; // v36 weighted-signal activation
inline constexpr unsigned CROSSING_SUCCESSOR_FLOOR_PCT = 85; // p2pool-dash oracle switch floor (Bucket-3)

// PLAIN desired-version tally over the `dist` shares ending at `start_hash`
// (inclusive, walking back via prev_hash). One vote per share. Mirrors the
// older p2pool-dash get_desired_version_counts — do NOT add work weighting
// here (F10 trap).
inline std::map<uint64_t, uint64_t>
get_desired_version_counts(ShareChain& chain, const uint256& start_hash, uint64_t dist)
{
    std::map<uint64_t, uint64_t> res;
    if (!chain.contains(start_hash)) return res;
    const uint64_t n = std::min<uint64_t>(dist,
        static_cast<uint64_t>(chain.get_height(start_hash)));
    for (auto&& [h, data] : chain.get_chain(start_hash, n)) {
        (void)h;
        data.share.invoke([&](auto* obj) {
            using S = std::remove_pointer_t<decltype(obj)>;
            if constexpr (dash::is_live_share<S>)   // DashShare, DashV36Share
                res[obj->m_desired_version] += 1;
        });
    }
    return res;
}

// The window walk behind the WEIGHTED tally: the min(dist, height(start_hash))
// shares ending at `start_hash` (inclusive, walking back via prev_hash), live
// share types only. fn(share, work) runs once per share, in walk order. The
// weighted tally and the auto-ratchet origin list both read through this walk,
// so they cover the same shares.
template <typename Fn>
inline void
for_each_weighted_window_share(ShareChain& chain, const uint256& start_hash,
                               uint64_t dist, Fn&& fn)
{
    if (!chain.contains(start_hash)) return;
    const uint64_t n = std::min<uint64_t>(dist,
        static_cast<uint64_t>(chain.get_height(start_hash)));
    for (auto&& [h, data] : chain.get_chain(start_hash, n)) {
        (void)h;
        // D5: consume the cached per-share work (ShareIndex::work, set at add()
        // to target_to_average_attempts(bits_to_target(m_bits)) -- share_chain.hpp:227)
        // instead of recomputing it live. The two are equal by construction; sourcing
        // the cached accessor removes recompute-drift risk and standardizes on the
        // shared F10 work metric (divergence-map row D5).
        const uint288 w = data.index->work;
        data.share.invoke([&](auto* obj) {
            using S = std::remove_pointer_t<decltype(obj)>;
            if constexpr (dash::is_live_share<S>)   // DashShare, DashV36Share
                fn(*obj, w);
        });
    }
}

// WEIGHTED desired-version tally: each share contributes its expected hash
// count (target_to_average_attempts of its target), matching ShareIndex::work.
// This is the variant the accept-floor ratchet (node.cpp
// apply_min_protocol_ratchet) reads — kept separate from the plain count above.
inline std::map<uint64_t, uint288>
get_desired_version_weights(ShareChain& chain, const uint256& start_hash, uint64_t dist)
{
    std::map<uint64_t, uint288> res;
    for_each_weighted_window_share(chain, start_hash, dist,
        [&](const auto& share, const uint288& w) { res[share.m_desired_version] += w; });
    return res;
}

// The auto-ratchet origin list (#920, auto_ratchet.hpp count_distinct_yes_origins):
// each share's desired version and reception peer_addr, over exactly the shares
// get_desired_version_weights tallies for the same (start_hash, dist).
inline std::vector<VoteOrigin>
get_desired_version_origins(ShareChain& chain, const uint256& start_hash, uint64_t dist)
{
    std::vector<VoteOrigin> res;
    for_each_weighted_window_share(chain, start_hash, dist,
        [&](const auto& share, const uint288&) {
            res.push_back({static_cast<int64_t>(share.m_desired_version), share.peer_addr});
        });
    return res;
}

// 60% switch rule (canonical v36-native shape; p2pool data.py:1396-1414). The
// 2-arg successor_switch_allowed is true for a SUCCESSOR version when the
// new version holds >= 60% of the PPLNS-WEIGHTED desired-version tally (weight =
// target_to_average_attempts per share), with the threshold written as the oracle
// writes it (p2pool-merged-v36 data.py:1492):
//   if counts.get(self.VERSION, 0) < sum(counts.itervalues())*60//100: raise
// i.e. accept iff have >= floor(total*60/100), integer uint288, no IEEE-double.
// The cross-multiplied have*100 >= total*60 is NOT the same rule: when total*60
// is not a multiple of 100 it rejects have == floor(total*60/100), which the
// oracle accepts (T=7: oracle accepts have=4, cross-multiplied rejects 400 < 420).
// The same floor form is used by core/LTC/DGB/BCH (#1737, #1743, #1744) and by
// dash::auto_ratchet. D1 standardization: the input is the weighted tally
// (get_desired_version_weights), not the PLAIN count (get_desired_version_counts).
// F10 deleted the old flat-count validate_version_switch precisely because
// flat-count diverges. No src caller: share admission applies the share-type
// rule (share_check.hpp verify_version_transition), not this function.
inline bool
successor_switch_allowed(const std::map<uint64_t, uint288>& weights,
                         uint64_t successor_version)
{
    uint288 total(0);
    for (const auto& [v, w] : weights) total += w;
    // An empty tally rejects. The oracle would accept it (0 < 0*60//100 is
    // false). A window from negotiation_window is never empty: it is
    // CHAIN_LENGTH/10 >= 1 shares, and every share weighs
    // target_to_average_attempts(target) >= 1. Kept as a guard.
    if (total == uint288(0)) return false;
    auto it = weights.find(successor_version);
    const uint288 have = (it == weights.end()) ? uint288(0) : it->second;
    return have >= (total * uint288(UNIFIED_SUCCESSOR_PCT)) / uint288(100);
}

// -- Bucket-3 85% switch FLOOR (p2pool-dash oracle threshold; dash-only) --------
// The unified v36-native successor rule above is 60%. The p2pool-dash oracle
// writes its successor rule at 85%. The 3-arg overload below applies 85% when
// `crossing_active` is true and the 2-arg 60% rule when it is false.
//
// 3-bucket rule (operator 2026-06-17): this is Bucket-3 PRE-V36 TRANSITION
// COMPAT -- per-coin; NOT a standardization target. The unified 60% rule is the
// 2-arg successor_switch_allowed() above. integrator ruling (B), 2026-06-26.
// No src caller: share admission
// applies the share-type rule (share_check.hpp verify_version_transition), and
// neither the public DASH sharechain (share type 16) nor the isolated v36
// network (share type 36) has a version switch.
// (UNIFIED_SUCCESSOR_PCT / CROSSING_SUCCESSOR_FLOOR_PCT are defined once at the
// top of this namespace -- see the named-threshold block above.)

// Additive overload. When `crossing_active` the successor must hold >= 85% of the
// weighted tally; otherwise it delegates to the unified 60% rule. Same floor form as
// the legacy oracle (p2pool-dash data.py:392):
//   if counts.get(self.VERSION, 0) < sum(counts.itervalues())*85//100: raise
// i.e. accept iff have >= floor(total*85/100), uint288, no IEEE-double.
inline bool
successor_switch_allowed(const std::map<uint64_t, uint288>& weights,
                         uint64_t successor_version,
                         bool crossing_active)
{
    if (!crossing_active)
        return successor_switch_allowed(weights, successor_version);
    uint288 total(0);
    for (const auto& [v, w] : weights) total += w;
    if (total == uint288(0)) return false;   // empty tally; see the 2-arg gate
    auto it = weights.find(successor_version);
    const uint288 have = (it == weights.end()) ? uint288(0) : it->second;
    return have >= (total * uint288(CROSSING_SUCCESSOR_FLOOR_PCT)) / uint288(100);
}

// v36 activation rule (p2pool-merged-v36 work.py): true once v36's WEIGHTED
// signaling reaches >= 95% of total work. Evaluated as the exact rational
// w36*100 >= total*95 — integer uint288, no IEEE-double fragility. No src
// caller; the accept-floor ratchet applies its own 95% rule
// (auto_ratchet.hpp ratchet_min_protocol_version).
inline bool
v36_active(const std::map<uint64_t, uint288>& weights, uint64_t v36_version = 36)
{
    uint288 total(0);
    for (const auto& [v, w] : weights) total += w;
    if (total == uint288(0)) return false;
    auto it = weights.find(v36_version);
    uint288 w36 = (it == weights.end()) ? uint288(0) : it->second;
    return w36 * uint288(100) >= total * uint288(V36_SIGNAL_ACTIVATION_PCT);
}

// Window helper mirroring Share.check: negotiation looks at the [9/10 .. 10/10]
// tail of the CHAIN_LENGTH ancestry behind `prev_hash`. Returns nullopt when
// fewer than `chain_length` ancestors exist ("switch without enough history").
struct Window { uint256 start_hash; uint64_t dist; };
inline std::optional<Window>
negotiation_window(ShareChain& chain, const uint256& prev_hash, uint64_t chain_length)
{
    if (chain.get_height(prev_hash) < static_cast<int64_t>(chain_length))
        return std::nullopt;
    const uint64_t back = (chain_length * 9) / 10;
    const uint64_t dist = chain_length / 10;
    uint256 start = chain.get_nth_parent_key(prev_hash, static_cast<int32_t>(back));
    return Window{start, dist};
}

// ── D2: unified 5-case version-switch classifier (p2pool-dash Share.check) ────
// successor_switch_allowed() answers ONLY the 60% upgrade threshold. The
// canonical v36-native shape (p2pool-dash data.py Share.check) classifies a
// proposed predecessor->desired version transition
// into five cases -- the threshold gate is just the body of ONE of them:
//
//   Same                desired == prev          -> always allowed (continuation)
//   SuccessorGated      desired == prev + 1      -> allowed IFF the 60% weighted
//                                                   gate (successor_switch_allowed)
//                                                   clears over the window
//   PredecessorAllowed  desired == prev - 1      -> always allowed (downgrade-by-one
//                                                   rollback; needs no support window)
//   InvalidJump         |desired - prev| > 1     -> rejected (no version skipping)
//   NoHistory           a +1 switch is proposed  -> rejected ("switch without enough
//                       with < CHAIN_LENGTH         history"): the support window
//                       ancestors                   cannot be evaluated
//
// no-history applies ONLY to the +1 successor case -- it is the one transition
// that needs the support window; Same/Predecessor need no window, an InvalidJump
// is rejected on structure regardless of history. Pure; no src caller. Share
// admission applies the share-type rule (share_check.hpp
// verify_version_transition), not this classifier.
enum class SwitchClass : uint8_t {
    Same               = 0,  // desired == prev               -- allow
    SuccessorGated     = 1,  // desired == prev + 1           -- allow iff 60% gate clears
    PredecessorAllowed = 2,  // desired == prev - 1           -- allow (rollback)
    InvalidJump        = 3,  // |desired - prev| > 1          -- reject
    NoHistory          = 4,  // +1 switch, < CHAIN_LENGTH anc -- reject (no support window)
};

// Classify the predecessor->desired transition. `has_history` is whether the
// support window exists (>= CHAIN_LENGTH ancestors), i.e. negotiation_window()
// returned a value; it only changes the verdict for the +1 successor case.
inline SwitchClass
classify_switch(uint64_t prev_version, uint64_t desired_version, bool has_history)
{
    if (desired_version == prev_version)     return SwitchClass::Same;
    if (desired_version == prev_version - 1) return SwitchClass::PredecessorAllowed;
    if (desired_version == prev_version + 1)
        return has_history ? SwitchClass::SuccessorGated : SwitchClass::NoHistory;
    return SwitchClass::InvalidJump;  // |delta| > 1
}

// Final accept decision for a classified transition. SuccessorGated defers to the
// 60% weighted gate result (`gate_cleared` = successor_switch_allowed over the
// window); every other case is decided structurally. Pure; no src caller.
inline bool
switch_accepted(SwitchClass cls, bool gate_cleared)
{
    switch (cls) {
        case SwitchClass::Same:
        case SwitchClass::PredecessorAllowed: return true;
        case SwitchClass::SuccessorGated:     return gate_cleared;
        case SwitchClass::InvalidJump:
        case SwitchClass::NoHistory:          return false;
    }
    return false;
}

} // namespace dash::version_negotiation