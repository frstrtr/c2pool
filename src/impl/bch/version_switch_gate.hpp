// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The 60%-by-work version-switch accept predicate that bch::check_share applies
// to an upgrade boundary share (share.version == parent.version + 1). Lifted out
// of share_check.hpp so the exact rounding can be pinned by a pure KAT
// (test/version_switch_floor_kat_test.cpp).
//
// Oracle (p2pool-merged-v36 data.py check()):
//
//     if counts.get(self.VERSION, 0) < sum(counts.itervalues())*60//100:
//         raise p2p.PeerMisbehavingError('switch without enough hash power upgraded')
//
// The threshold is FLOORED (Python //) before the comparison. The previous
// inline form `new_ver_weight*100 < total_weight*60` compares against the exact
// rational 0.6*T instead, so when 0.6*T is not a whole number and
// new_ver_weight == floor(0.6*T) it rejected a share the oracle admits.
//
// Overflow: total_weight is a sum of target_to_average_attempts (each < 2^257)
// over at most CHAIN_LENGTH/10 shares, so total_weight*60 stays far below 2^288.
//
// Empty window (total_weight == 0) evaluates 0 < 0 == false -> admitted, same as
// the oracle. The v37 predicate below rejects it instead (#906,
// version_switch_rejects); every switch up to V36 keeps the oracle's answer.
// The v37 predicate and its dispatch have NO caller yet: check_share keeps
// calling version_switch_underweight until the v37 activation PR wires
// version_switch_rejects in (a KAT pins that no production file names them).

#pragma once

#include <cstdint>

#include <core/uint256.hpp>   // uint288

namespace bch {

// true  <=> the boundary share must be REJECTED ("switch without enough hash
// power upgraded"): the desiring weight is below floor(total_weight*60/100).
inline bool version_switch_underweight(const uint288& new_ver_weight,
                                       const uint288& total_weight)
{
    const uint288 threshold = (total_weight * static_cast<uint32_t>(60)) / uint288(100);
    return new_ver_weight < threshold;
}

// The v37 share version. The v37 activation defines this number and adds the
// successor entry 36 -> it in successor_version(); until then no share reaches
// the v37 predicate below.
inline constexpr int64_t kV37ShareVersion = 37;

// v37 (#906): true <=> a boundary share switching to a v37 version must be
// REJECTED. An empty window (total_weight == 0) rejects; otherwise the v36
// floored 60% rule above.
inline bool version_switch_underweight_v37(const uint288& new_ver_weight,
                                           const uint288& total_weight)
{
    return total_weight.IsNull() || version_switch_underweight(new_ver_weight, total_weight);
}

// The predicate a boundary share (share_version == the parent's successor)
// meets, picked by the SHARE's version, never the parent's: v37 and above ->
// version_switch_underweight_v37, up to V36 -> version_switch_underweight.
inline bool version_switch_rejects(int64_t parent_version, int64_t share_version,
                                   const uint288& new_ver_weight,
                                   const uint288& total_weight)
{
    (void)parent_version;   // the share's version decides (#906)
    return share_version >= kV37ShareVersion
        ? version_switch_underweight_v37(new_ver_weight, total_weight)
        : version_switch_underweight(new_ver_weight, total_weight);
}

// Which share version may follow which.
//
// The successor of each version (the version a share may switch up to):
//     17, 32, 33, 34 -> 35        35 -> 36        36 -> none
// Matches the reference implementation: p2poolBCH@154df0b47 data.py:635-661
// (17, 32, 33, 34 -> 35; 35 -> none) and p2pool-merged-v36@3c96a7935
// data.py:2400-2403 (35 -> 36).
//
// With CHAIN_LENGTH shares of history behind the parent (p2poolBCH
// data.py:499-508, merged-v36 data.py:1486-1499):
//     the parent's version      -> ok
//     the parent's successor    -> needs 60% of the window's weight
//                                  (version_switch_underweight above)
//     V35 after V36             -> ok
//     any other version         -> refused ("can't follow")
// Without that history (p2poolBCH data.py:509-510):
//     the parent's successor    -> refused ("switch without enough history")
//     any other version         -> ok

// The version a share of `version` may switch up to; 0 when there is none.
constexpr int64_t successor_version(int64_t version)
{
    switch (version) {
    case 17: case 32: case 33: case 34:
        return 35;
    case 35:
        return 36;
    default:
        return 0;
    }
}

enum class VersionFollow { Ok, NeedsMajority, NoHistory, Refused };

constexpr VersionFollow version_follow(int64_t parent_version, int64_t share_version, bool have_history)
{
    const bool switch_up = successor_version(parent_version) != 0 && share_version == successor_version(parent_version);
    if (!have_history)
        return switch_up ? VersionFollow::NoHistory : VersionFollow::Ok;
    if (share_version == parent_version)
        return VersionFollow::Ok;
    if (switch_up)
        return VersionFollow::NeedsMajority;
    if (parent_version >= 36 && successor_version(share_version) == parent_version)
        return VersionFollow::Ok;
    return VersionFollow::Refused;
}

} // namespace bch
