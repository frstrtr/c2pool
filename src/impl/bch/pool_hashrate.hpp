// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// bch::pool_hashrate_hps -- the pool hashrate the dashboard shows
// (/global_stats pool_hash_rate, the hashrate graph, local_stats): p2pool's
// get_pool_attempts_per_second over TARGET_LOOKBEHIND shares back from the best
// share think() chose, else from the tallest head (the BTC lane's
// publish_snapshot does the same). Display-only. The caller holds the tracker
// lock (NodeImpl::publish_snapshot runs on the compute thread under it).

#include "config_pool.hpp"
#include "share_tracker.hpp"

#include <core/uint256.hpp>

#include <algorithm>
#include <cstdint>

namespace bch {

inline double pool_hashrate_hps(ShareTracker& tracker, const uint256& best_hint)
{
    try {
        uint256 best;
        int32_t best_h = -1;
        if (!best_hint.IsNull() && tracker.chain.contains(best_hint)) {
            best = best_hint;
            best_h = tracker.chain.get_height(best);
        } else {
            for (const auto& [head_hash, tail_hash] : tracker.chain.get_heads()) {
                (void)tail_hash;
                const auto h = tracker.chain.get_height(head_hash);
                if (h > best_h) { best = head_hash; best_h = h; }
            }
        }
        if (best.IsNull() || best_h < 2)
            return 0.0;
        const auto lookback = std::min(best_h, static_cast<int32_t>(PoolConfig::TARGET_LOOKBEHIND));
        const uint288 aps = tracker.get_pool_attempts_per_second(best, lookback, /*use_min_work=*/false);
        double hr = 0;
        for (int i = uint288::WIDTH - 1; i >= 0; --i)
            hr = hr * 4294967296.0 + aps.pn[i];
        return hr;
    } catch (...) {
        return 0.0;   // display-only; 0 on any transient
    }
}

} // namespace bch
