// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// bch::coin::headers_caught_up -- the "header IBD is over" rule of the embedded
// BCH daemon, shared by the ABLA backfill and the stratum work source:
//   * the header chain is synced (tip time within DEFAULT_MAX_TIP_AGE, i.e.
//     HeaderChain::is_synced);
//   * a peer-reported height counts only when it is plausible: at most
//     tip + MAX_HEADERS_BEHIND + 2 * ceil((now - tip_time) / 600) +
//     MAX_HEADERS_BEHIND. A larger claim is ignored. A plausible claim more
//     than MAX_HEADERS_BEHIND above the tip means the headers are still
//     catching up. No claim (0) never holds.
// Tip-follow bodies do not use this rule (they depend on the node's own header
// tip only). Pure; no PoW / share surface.

#include <cstdint>

namespace bch {
namespace coin {

inline constexpr uint32_t MAX_HEADERS_BEHIND = 6;
inline constexpr int64_t  TARGET_SPACING_SEC = 600;

inline bool headers_caught_up(bool synced, uint32_t header_tip, uint32_t tip_time,
                              int64_t now, uint32_t peer_tip)
{
    if (!synced)
        return false;
    const int64_t elapsed = now > static_cast<int64_t>(tip_time)
                                ? now - static_cast<int64_t>(tip_time) : 0;
    const uint64_t plausible = static_cast<uint64_t>(header_tip) + 2u * MAX_HEADERS_BEHIND
        + 2u * static_cast<uint64_t>((elapsed + TARGET_SPACING_SEC - 1) / TARGET_SPACING_SEC);
    if (static_cast<uint64_t>(peer_tip) > plausible)
        return true;                       // implausible claim: ignored
    return static_cast<uint64_t>(peer_tip) <= static_cast<uint64_t>(header_tip) + MAX_HEADERS_BEHIND;
}

/// Same rule over a header chain (HeaderChain or anything with is_synced(),
/// height(), tip() and peer_tip_height()); `now` is unix seconds.
template <typename Chain>
bool headers_caught_up(const Chain& chain, int64_t now)
{
    const auto tip = chain.tip();
    if (!tip)
        return false;
    return headers_caught_up(chain.is_synced(), chain.height(), tip->header.m_timestamp,
                             now, chain.peer_tip_height());
}

} // namespace coin
} // namespace bch
