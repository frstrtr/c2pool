// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// The two time rules of a header chain:
///   time-too-old  a header is later than the median time of its parent and up
///                 to 10 ancestors on its own branch;
///   time-too-new  a header is at most 7200 s after the clock. A temporary
///                 refusal: the same header is taken once the clock reaches it.

#include <algorithm>
#include <cstdint>
#include <vector>

namespace core::coin {

/// How far ahead of the clock a header may be, seconds.
inline constexpr int64_t MAX_HEADER_FUTURE_S = 2 * 60 * 60;

/// Why a header on the branch `prev` ends is refused, or null.
/// `index`: the chain's headers by block hash (header, prev_hash, height).
/// A median that reaches below the chain's root (a checkpoint start) has no
/// time-too-old rule: its ancestors are not stored.
template <class Header, class Entry, class Index>
const char* header_time_refusal(const Header& header, const Entry& prev, const Index& index, int64_t clock_s)
{
    const int64_t t = header.m_timestamp;
    if (t > clock_s + MAX_HEADER_FUTURE_S)
        return "time-too-new";
    std::vector<int64_t> times;
    times.reserve(11);
    for (const Entry* e = &prev;;) {
        if (e->header.m_bits == 0)
            return nullptr;   // a checkpoint root without its header
        times.push_back(e->header.m_timestamp);
        if (times.size() == 11)
            break;
        if (e->prev_hash.IsNull()) {
            if (e->height != 0)
                return nullptr;   // a checkpoint root
            break;                // genesis: the median of fewer times
        }
        const auto it = index.find(e->prev_hash);
        if (it == index.end())
            return nullptr;
        e = &it->second;
    }
    std::sort(times.begin(), times.end());
    return t <= times[times.size() / 2] ? "time-too-old" : nullptr;
}

} // namespace core::coin
