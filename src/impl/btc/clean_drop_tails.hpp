// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// clean_drop_tails.hpp: clean_tracker's "drop tails" step (node.cpp Step 3,
// p2pool node.py Node.clean_tracker).
//
// Up to 1000 layers per pass. Each layer removes every child of a tail all of
// whose heads are at least 2*chain_length+10 deep.
//
// While the supersede hint is active, the tail whose key equals
// hint.target_segment_last is not trimmed. get_tails() is keyed by each
// segment's missing parent, and that value is what compute_supersede_hint
// stores (chain.get_last(target_head)), so the tail key is the segment id.
// Every other tail trims as before.

#include <cstdint>
#include <cstdio>
#include <vector>

#include <core/log.hpp>
#include <core/uint256.hpp>

namespace btc {

struct DropTailsResult
{
    int total_dropped{0};   // shares removed
    int layers{0};          // layers that found something to remove
    int exempted{0};        // tail checks the supersede exemption skipped (per tail, per layer)
};

template <typename Tracker, typename Hint>
DropTailsResult drop_tails(Tracker& tracker, const Hint& supersede_hint, int32_t chain_length)
{
    DropTailsResult res;
    const int32_t CL = chain_length;
    for (int iter = 0; iter < 1000; ++iter)
    {
        std::vector<uint256> to_remove;
        auto tails_copy = tracker.chain.get_tails();
        for (auto& [tail_hash, head_hashes] : tails_copy)
        {
            if (supersede_hint.active && tail_hash == supersede_hint.target_segment_last) {
                ++res.exempted;
                continue;
            }

            int32_t min_height = 0;  // default 0 -> skip if no valid heads
            for (auto& hh : head_hashes) {
                if (!tracker.chain.contains(hh)) continue;
                auto h = tracker.chain.get_height(hh);
                if (min_height == 0 || h < min_height)
                    min_height = h;
            }
            if (min_height < 2 * CL + 10) continue;

            if (iter == 0) {
                LOG_WARNING << "[drop-tails-QUALIFY] tail=" << tail_hash.GetHex().substr(0,16)
                            << " min_height=" << min_height << " threshold=" << (2*CL+10)
                            << " n_heads=" << head_hashes.size()
                            << " chain_size=" << tracker.chain.size();
            }

            // p2pool node.py:386: to_remove.update(tracker.reverse.get(tail, set()))
            auto& rev = tracker.chain.get_reverse();
            auto rev_it = rev.find(tail_hash);
            if (rev_it != rev.end()) {
                for (const auto& child : rev_it->second)
                    to_remove.push_back(child);
            }
        }

        if (to_remove.empty()) break;
        ++res.layers;

        // p2pool node.py:392-398
        size_t drop_idx = 0;
        for (const auto& aftertail : to_remove)
        {
            try {
                // DIAG: a node froze 40s on 2026-04-21 inside
                // unordered_map::contains() on an aftertail at bucket 2332.
                // If we spin here again this is the last line flushed --
                // gives us the iter index, which aftertail triggered it,
                // and the queue size to correlate with the freeze.
                std::fprintf(stderr,
                    "[drop-tails-PRE] iter=%d drop_idx=%zu/%zu aftertail=%.16s "
                    "chain_size=%zu\n",
                    iter, drop_idx, to_remove.size(),
                    aftertail.GetHex().c_str(),
                    tracker.chain.size());
                std::fflush(stderr);
                ++drop_idx;

                if (!tracker.chain.contains(aftertail)) continue;
                // p2pool node.py:393: if items[aftertail].previous_hash not in tails: continue
                auto* idx = tracker.chain.get_index(aftertail);
                if (!idx) continue;
                if (!tracker.chain.get_tails().count(idx->tail)) {
                    continue;
                }
                if (tracker.verified.contains(aftertail))
                    tracker.verified.remove(aftertail, /*owns_data=*/false);
                tracker.chain.remove(aftertail);
                ++res.total_dropped;
            } catch (...) {}
        }
    }
    return res;
}

} // namespace btc
