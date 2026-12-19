// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// ============================================================================
// node_share_stats.hpp -- two display objects of the LTC /local_stats.
//
// node_shares: this node's own shares since it started, with the meaning of
// p2pool get_stale_counts (work.py:1152-1165 @3c96a7935538):
//   total             every share this node minted (len(my_share_hashes));
//   orphan            minted shares not on the best chain, less the DOA ones;
//   dead              minted DOA shares not on the best chain;
//   orphan_announced  this node's on-chain shares whose stale_info is orphan
//                     (orphans_recorded_in_chain);
//   dead_announced    the same for doa (doas_recorded_in_chain);
//   stale_rate        (orphan + dead) / total, the "Stale rate" of p2pool's
//                     status line (main.py:667-669 @3c96a7935538); null
//                     while total is 0.
// The counts come from the stale ledger that also picks the stale_info byte
// of each job (stale_report.hpp), so the page and the shares agree.
//
// pplns_window: the V36 payout window and its decay. A block pays the
// REAL_CHAIN_LENGTH shares walking back from the parent of the share that
// found it, with no work cap, and a share's weight halves every
// CHAIN_LENGTH / 4 shares of depth (share_check.hpp
// generate_share_transaction; share_tracker.hpp DensePPLNSWindow and
// get_v36_decayed_cumulative_weights). The object is published only when
// the best share is version 36 or later: below 36 the window is capped by
// work and carries no decay, so these figures would not describe it.
//
// Neither object feeds any consensus, payout or share-content path.
// KAT: test/node_share_stats_test.cpp (rides share_test).
// ============================================================================

#include "stale_report.hpp"  // StaleTally, stale_counts

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>

namespace ltc::mint {

/// /local_stats node_shares from a stale-ledger tally.
inline nlohmann::json node_shares_json(const StaleTally& t)
{
    const auto [orphan, dead] = stale_counts(t);
    nlohmann::json j = {
        {"total", t.my_shares},
        {"orphan", orphan},
        {"dead", dead},
        {"orphan_announced", t.orphans_recorded_in_chain},
        {"dead_announced", t.doas_recorded_in_chain},
    };
    if (t.my_shares > 0)
        j["stale_rate"] = static_cast<double>(orphan + dead) / static_cast<double>(t.my_shares);
    else
        j["stale_rate"] = nullptr;
    return j;
}

/// The V36 decay half-life in shares: CHAIN_LENGTH / 4, at least 1.
inline uint32_t v36_half_life_shares(uint32_t chain_length)
{
    return std::max(chain_length / 4, uint32_t(1));
}

/// /local_stats pplns_window for a best share of version `best_version`;
/// null below version 36 or without a window.
inline nlohmann::json pplns_window_json(int64_t best_version, uint32_t real_chain_length,
                                        uint32_t chain_length, uint32_t share_period)
{
    if (best_version < 36 || real_chain_length == 0 || share_period == 0)
        return nullptr;
    const uint32_t half_life = v36_half_life_shares(chain_length);
    return {
        {"window_shares", real_chain_length},
        {"share_period", share_period},
        {"window_seconds", static_cast<uint64_t>(real_chain_length) * share_period},
        {"half_life_shares", half_life},
        {"half_life_seconds", static_cast<uint64_t>(half_life) * share_period},
    };
}

} // namespace ltc::mint
