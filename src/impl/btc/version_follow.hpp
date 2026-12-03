// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// Which share version may follow which on the BTC sharechain.
//
// The successor of each version (the version a share may switch up to):
//     17, 32, 33, 34 -> 35        35 -> 36        36 -> none
// Matches the reference implementation: jtoomim/p2pool@ece15b03f
// data.py:635-661 (17, 32, 33, 34 -> 35; 35 -> none) and
// p2pool-merged-v36@3c96a7935 data.py:2400-2403 (35 -> 36).
//
// With CHAIN_LENGTH shares of history behind the parent
// (data.py:499-508 there; merged-v36 data.py:1486-1499):
//     the parent's version      -> ok
//     the parent's successor    -> needs 60% of the window's weight
//                                  ("switch without enough hash power upgraded")
//     V35 after V36             -> ok
//     any other version         -> refused ("can't follow")
// Without that history (data.py:509-510 there):
//     the parent's successor    -> refused ("switch without enough history")
//     any other version         -> ok
// ---------------------------------------------------------------------------

#include <cstdint>
#include <map>
#include <stdexcept>
#include <string>
#include <type_traits>

namespace btc {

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

// Throws std::invalid_argument when a share of share_version may not follow a
// share of parent_version. window_weights() is called only for a switch with
// history; it returns the PPLNS-weighted desired-version tally of the window
// [CHAIN_LENGTH*9/10, CHAIN_LENGTH] behind the parent. The switch needs the
// weight desiring share_version to reach floor(total * 60 / 100).
template <typename WindowWeightsFn>
void verify_version_follow(int64_t parent_version, int64_t share_version, bool have_history,
                           WindowWeightsFn&& window_weights)
{
    switch (version_follow(parent_version, share_version, have_history)) {
    case VersionFollow::Ok:
        return;
    case VersionFollow::NoHistory:
        throw std::invalid_argument("switch without enough history");
    case VersionFollow::Refused:
        throw std::invalid_argument("a V" + std::to_string(share_version) + " share can't follow a V"
                                    + std::to_string(parent_version) + " share");
    case VersionFollow::NeedsMajority:
        break;
    }
    const auto weights = window_weights();
    using W = typename std::remove_cvref_t<decltype(weights)>::mapped_type;
    W desiring{};
    W total{};
    for (const auto& [ver, w] : weights) {
        total = total + w;
        if (static_cast<int64_t>(ver) == share_version)
            desiring = desiring + w;
    }
    if (desiring < (total * static_cast<uint32_t>(60)) / W(100))
        throw std::invalid_argument("switch without enough hash power upgraded");
}

} // namespace btc
