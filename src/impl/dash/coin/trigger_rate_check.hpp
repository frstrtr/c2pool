// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Per-masternode superblock trigger rate check, as in Dash Core v24.0.7:
/// CRateCheckBuffer (governance/governance.h) and
/// CGovernanceManager::MasternodeRateCheck / MasternodeRateUpdate
/// (governance/governance.cpp).
///
/// For each masternode collateral outpoint dashd keeps the creation times of
/// the last RATE_BUFFER_SIZE (5) triggers it took from that masternode. A new
/// trigger passes only if:
///   - its creation time is not more than two superblock cycles (in seconds)
///     before the node's time, and not more than MAX_TIME_FUTURE_DEVIATION
///     (1 h) after it;
///   - the rate of that masternode's buffer with the new time added is below
///     2 * 1.1 / cycle seconds (about one trigger per cycle). The rate is
///     count / (max - min). It is 0 while fewer than 5 times are held, and
///     1e10 when all the times are equal.
/// A masternode with no buffer yet passes once the time checks pass.
///
/// Since 24.0.6 the check also runs while dashd is still syncing
/// (governance.cpp:760; 24.0.5 skipped it until the node was synced).
///
/// Since v24.0.7 (3313adc4e) a trigger is added to its masternode's buffer
/// only once the trigger store keeps it (AddGovernanceObjectInternal runs
/// MasternodeRateUpdate after AddTrigger). Whether a trigger can be kept is
/// settled before its signature is checked (CheckTrigger): one that cannot be
/// parsed, or is not live at the tip (event height not a superblock height,
/// more than two cycles ahead, or past its expiry), is dropped and not
/// counted. CoinStateMaintainer calls check() and note() in that order.
///
/// Since v24.0.7 (c5b9fda3c) a trigger over the rate limit is still accepted
/// when its orphan YES-FUNDING votes reach the funding threshold. Only the
/// rate comparison is lifted: a creation time out of range is still refused.
/// CoinStateMaintainer::orphan_votes_reach_funding_threshold decides that.
///
/// dashd also keeps a per-masternode status flag (fStatusOK). It only decides
/// whether the check runs before or after the signature check, so the verdict
/// is the same without it, and it is not kept here.
///
/// The buffers are in memory only (dashd keeps them in governance.dat). After
/// a restart they start empty, as on a dashd with a fresh data directory.
/// There is one buffer per masternode that had a trigger with a valid
/// signature taken, so the masternode list bounds them.
///
/// dashd processes an object once: a trigger it keeps stays known, so
/// delivering it again changes nothing. Here a trigger can be ingested again
/// (held for a signature, or refused for the store being full), so the
/// limiter remembers which objects it counted and counts each one once. That
/// set keeps the last COUNTED_CAP objects.

#include <core/uint256.hpp>

#include <array>
#include <cstdint>
#include <deque>
#include <limits>
#include <map>
#include <set>
#include <utility>

namespace dash {
namespace coin {

/// chainparams nPowTargetSpacing: 2.5 minutes on every Dash network.
inline constexpr int64_t DASH_TARGET_SPACING_SECS = 150;
/// governance.cpp MAX_TIME_FUTURE_DEVIATION.
inline constexpr int64_t GOV_TRIGGER_MAX_TIME_FUTURE_DEVIATION_SECS = 3600;

/// Superblock cycle in seconds: nSuperblockCycle * PowTargetSpacing.
inline constexpr int64_t superblock_cycle_seconds(int cycle_blocks)
{
    return int64_t{cycle_blocks} * DASH_TARGET_SPACING_SECS;
}

/// CRateCheckBuffer: the last SIZE creation times, oldest dropped first.
class TriggerRateBuffer {
public:
    static constexpr int SIZE = 5;   // RATE_BUFFER_SIZE

    /// AddTimestamp: when the buffer is full the oldest time is dropped.
    void add(int64_t t)
    {
        m_times[static_cast<size_t>(m_next)] = t;
        m_next = (m_next + 1) % SIZE;
        if (m_count < SIZE) ++m_count;
    }

    int count() const { return m_count; }   // GetCount

    /// GetMinTimestamp: INT64_MAX when empty.
    int64_t min_time() const
    {
        int64_t mn = std::numeric_limits<int64_t>::max();
        for (int i = 0; i < m_count; ++i)
            if (m_times[static_cast<size_t>(i)] < mn) mn = m_times[static_cast<size_t>(i)];
        return mn;
    }

    /// GetMaxTimestamp: starts from 0, as dashd does.
    int64_t max_time() const
    {
        int64_t mx = 0;
        for (int i = 0; i < m_count; ++i)
            if (m_times[static_cast<size_t>(i)] > mx) mx = m_times[static_cast<size_t>(i)];
        return mx;
    }

    /// GetRate.
    double rate() const
    {
        const int n = count();
        if (n < SIZE) return 0.0;
        const int64_t mn = min_time();
        const int64_t mx = max_time();
        if (mn == mx) return 1.0e10;   // all times equal
        return static_cast<double>(n) / static_cast<double>(mx - mn);
    }

private:
    // Slots [0, m_count) hold times. Once full, m_next is the oldest slot.
    std::array<int64_t, SIZE> m_times{};
    int m_next{0};
    int m_count{0};
};

enum class TriggerRateVerdict : uint8_t { Ok, TooOld, TooNew, RateTooHigh };

inline const char* trigger_rate_verdict_name(TriggerRateVerdict v)
{
    switch (v) {
    case TriggerRateVerdict::Ok:          return "ok";
    case TriggerRateVerdict::TooOld:      return "creation time more than two superblock cycles old";
    case TriggerRateVerdict::TooNew:      return "creation time more than 1 h ahead";
    case TriggerRateVerdict::RateTooHigh: return "masternode trigger rate too high";
    }
    return "?";
}

/// The per-masternode buffers (dashd mapLastMasternodeObject), keyed by the
/// trigger's masternode collateral outpoint.
class TriggerRateLimiter {
public:
    using Key = std::pair<uint256, uint32_t>;

    /// MasternodeRateCheck. `now` is the node's time and `cycle_secs` the
    /// superblock cycle in seconds (superblock_cycle_seconds). Read only.
    TriggerRateVerdict check(const Key& mn, int64_t time, int64_t now, int64_t cycle_secs) const
    {
        if (time < now - 2 * cycle_secs) return TriggerRateVerdict::TooOld;
        if (time > now + GOV_TRIGGER_MAX_TIME_FUTURE_DEVIATION_SECS) return TriggerRateVerdict::TooNew;
        auto it = m_by_mn.find(mn);
        if (it == m_by_mn.end()) return TriggerRateVerdict::Ok;
        // "Allow 1 trigger per mn per cycle, with a small fudge factor."
        const double max_rate = 2 * 1.1 / static_cast<double>(cycle_secs);
        TriggerRateBuffer with_new = it->second;   // the stored buffer is unchanged
        with_new.add(time);
        return with_new.rate() < max_rate ? TriggerRateVerdict::Ok
                                          : TriggerRateVerdict::RateTooHigh;
    }

    static constexpr size_t COUNTED_CAP = 4096;

    /// True when `object_hash` was counted by note() (within the last
    /// COUNTED_CAP counted objects).
    bool counted(const uint256& object_hash) const { return m_counted.count(object_hash) != 0; }

    /// MasternodeRateUpdate: count a kept trigger with a valid signature. An
    /// object already counted is not counted again.
    void note(const Key& mn, int64_t time, const uint256& object_hash)
    {
        if (!m_counted.insert(object_hash).second) return;
        m_counted_order.push_back(object_hash);
        while (m_counted_order.size() > COUNTED_CAP) {
            m_counted.erase(m_counted_order.front());
            m_counted_order.pop_front();
        }
        m_by_mn[mn].add(time);
    }

    size_t size() const { return m_by_mn.size(); }
    const TriggerRateBuffer* find(const Key& mn) const
    {
        auto it = m_by_mn.find(mn);
        return it == m_by_mn.end() ? nullptr : &it->second;
    }

private:
    std::map<Key, TriggerRateBuffer> m_by_mn;
    std::set<uint256> m_counted;
    std::deque<uint256> m_counted_order;   // oldest first
};

} // namespace coin
} // namespace dash
