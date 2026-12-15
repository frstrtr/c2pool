#pragma once
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The one stepping entry of the LTC AutoRatchet.
//
// The ratchet steps only at the node's current best share, read under the
// tracker guard it steps with: never at a job's previous share, a hash a
// caller passes, or a historical share. In ACTIVATED, confirm_count grows
// only with depth the best actually gained.
//
//   ratchet_step:     a sample. Guard not taken (the tracker is busy): no
//                     step, the ratchet's pending flag is set, nullopt.
//   ratchet_job_pair: a job's pair. One step, then the 3601 flag day at the
//                     job's timestamp and its previous share's (the share
//                     timestamp rule, share_check.hpp job_share_version).
//                     The previous share is read for its timestamp only.
//
// `on_changed` is called, after the guard is released, when the step's pair
// (the ratchet's own pair, before the flag day) differs from the pair before
// it. Lock order: tracker guard, then the ratchet's mutex.

#include "auto_ratchet.hpp"
#include "config_pool.hpp"
#include "share_check.hpp"
#include "share_tracker.hpp"

#include <core/uint256.hpp>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace ltc {

// What a job mints: its effective share version, the version it votes for,
// and the donation script of that version.
struct RatchetJobPair {
    int64_t share_version{0};
    int64_t desired_version{0};
    std::vector<unsigned char> donation_script;
    bool operator==(const RatchetJobPair&) const = default;
};

// The timestamp of `hash` in the chain, if it is there.
inline std::optional<uint32_t> chain_share_timestamp(ShareTracker& tracker, const uint256& hash)
{
    std::optional<uint32_t> ts;
    if (!hash.IsNull() && tracker.chain.contains(hash))
        tracker.chain.get(hash).share.invoke([&](auto* s) { ts = s->m_timestamp; });
    return ts;
}

// The job's pair from a step's pair: the 3601 flag day decides the version by
// the share's timestamp (the job's, clipped to its parent's + 1); a 3601
// share votes as the ratchet does, at least 36.
inline RatchetJobPair job_pair_from_step(AutoRatchet::Pair step, uint32_t job_timestamp,
                                         std::optional<uint32_t> parent_timestamp)
{
    RatchetJobPair p;
    p.share_version = step.first;
    p.desired_version = step.second;
    const int64_t effective = job_share_version(step.first, job_timestamp, parent_timestamp);
    if (effective != p.share_version) {
        p.share_version = effective;
        p.desired_version = std::max<int64_t>(p.desired_version, 36);
    }
    p.donation_script = PoolConfig::get_donation_script(p.share_version);
    return p;
}

// The version a READER uses at a share of the chain (the PPLNS
// pre-computation for the dashboards): the ratchet's last pair with the 3601
// flag day at that share's own timestamp. Never a step.
inline int64_t reader_share_version(const AutoRatchet& ar, ShareTracker& tracker, const uint256& share)
{
    int64_t v = ar.last_pair().first;
    if (const auto ts = chain_share_timestamp(tracker, share))
        v = flag_day_share_version(v, *ts);
    return v;
}

// One step at the node's best. `under_guard(tracker)` runs after the step,
// under the same guard; it reads only.
template <class Node, class OnChanged, class UnderGuard>
std::optional<AutoRatchet::Pair> ratchet_step(Node& node, AutoRatchet& ar, OnChanged&& on_changed,
                                              UnderGuard&& under_guard)
{
    AutoRatchet::StepResult r;
    {
        auto guard = node.read_tracker();
        if (!guard) {
            ar.set_step_pending();
            return std::nullopt;
        }
        // The best under this guard; a failed guard never gets here, so this
        // is never the published fallback.
        const uint256 best = node.best_share_hash(guard);
        r = ar.step(*guard, best);
        under_guard(*guard);
    }
    if (r.changed)
        on_changed();
    return r.pair;
}

template <class Node, class OnChanged>
std::optional<AutoRatchet::Pair> ratchet_step(Node& node, AutoRatchet& ar, OnChanged&& on_changed)
{
    return ratchet_step(node, ar, on_changed, [](ShareTracker&) {});
}

// The pair of a job on `prev_share_hash` with header time `job_timestamp`.
// nullopt: no step (the tracker is busy); the job is held.
template <class Node, class OnChanged>
std::optional<RatchetJobPair> ratchet_job_pair(Node& node, AutoRatchet& ar, OnChanged&& on_changed,
                                               const uint256& prev_share_hash, uint32_t job_timestamp)
{
    std::optional<uint32_t> parent_timestamp;
    const auto step = ratchet_step(node, ar, on_changed, [&](ShareTracker& tracker) {
        parent_timestamp = chain_share_timestamp(tracker, prev_share_hash);
    });
    if (!step)
        return std::nullopt;
    return job_pair_from_step(*step, job_timestamp, parent_timestamp);
}

} // namespace ltc
