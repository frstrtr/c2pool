// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The chain-position fields of a stratum job's ref hash: absheight, the
// clipped timestamp, max_bits/bits, abswork, far_share_hash and the merged
// payout hash, at the job's frozen prev share.
//
// Lifted verbatim from main_ltc's ref_hash_fn so the KATs run the real
// derivation; the lambda keeps the tracker guard, the AutoRatchet ask, the
// desired share target and everything after (MM coinbase info, the ref hash,
// the RefHashResult).
//
// Caller holds the tracker guard (shared) for the whole call.
// ---------------------------------------------------------------------------

#include <impl/ltc/share_check.hpp>   // RefHashParams

#include <core/target_utils.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <exception>

namespace ltc {

// params.prev_share, params.timestamp (the job's ntime) and params.bits (the
// genesis branch) are read; `bits` is the template's block bits.
template <typename TrackerT>
void ref_hash_chain_position(TrackerT& tracker, RefHashParams& params, const uint256& desired_target,
                             uint32_t bits, int64_t share_version)
{
    // Chain position from tracker
    LOG_TRACE << "[ref_hash_fn] looking up chain position...";
    if (!params.prev_share.IsNull() && tracker.chain.contains(params.prev_share)) {
        // Timestamp: clip to at least previous_share.timestamp + 1 (matches Python)
        tracker.chain.get(params.prev_share).share.invoke([&](auto* prev) {
            params.absheight = prev->m_absheight + 1;
            if (params.timestamp <= prev->m_timestamp)
                params.timestamp = prev->m_timestamp + 1;
        });

        // Recompute share target with the clipped timestamp
        // Must use same desired_target as the initial computation
        {
            auto [sm, sb] = tracker.compute_share_target(
                params.prev_share, params.timestamp, desired_target);
            params.max_bits = sm;
            params.bits = sb;
        }

        // abswork: prev_abswork + target_to_average_attempts(THIS share's bits)
        tracker.chain.get(params.prev_share).share.invoke([&](auto* prev) {
            auto attempts = chain::target_to_average_attempts(
                chain::bits_to_target(params.bits));
            params.abswork = prev->m_abswork + uint128(attempts.GetLow64());
        });

        // far_share_hash: 99th ancestor (matches Python: get_nth_parent_hash(prev, 99))
        LOG_TRACE << "[ref_hash_fn] getting far_share (99th parent)...";
        {
            auto [prev_height, last] = tracker.chain.get_height_and_last(params.prev_share);
            if (prev_height < 99) {
                // Chain too short (cold-start, fragmented) — no 99th ancestor
                params.far_share_hash = uint256();
            } else {
                try {
                    params.far_share_hash = tracker.chain.get_nth_parent_key(params.prev_share, 99);
                } catch (const std::exception&) {
                    params.far_share_hash = uint256();
                }
            }
        }

        // Merged payout hash: deterministic V36 PPLNS commitment (V36 only).
        if (share_version >= 36) {
            LOG_TRACE << "[ref_hash_fn] computing merged_payout_hash...";
            params.merged_payout_hash = tracker.compute_merged_payout_hash(
                params.prev_share, chain::bits_to_target(bits));
            LOG_TRACE << "[ref_hash_fn] merged_payout_hash done";
        }
    } else {
        // Genesis: p2pool always does (0 + 1) for absheight, (0 + aps) for abswork
        params.absheight = 1;
        params.abswork = uint128(chain::target_to_average_attempts(
            chain::bits_to_target(params.bits)).GetLow64());
    }
}

}  // namespace ltc
