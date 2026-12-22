// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// The tx hashes a coin P2P driver asked a peer for (getdata), so a `tx`
/// message nobody asked for can be told apart and dropped. A hash is taken
/// once (take); unanswered requests expire. Bounded. Single-threaded (the
/// driver's io thread).

#include <core/uint256.hpp>

#include <chrono>
#include <cstddef>
#include <map>
#include <set>
#include <utility>

namespace ltc::coin {

class RequestedTxs {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr size_t kMaxEntries = 50000;
    static constexpr std::chrono::seconds kExpiry{120};

    void add(const uint256& hash, Clock::time_point now = Clock::now())
    {
        expire(now);
        if (m_at.count(hash))
            return;
        while (m_at.size() >= kMaxEntries && !m_order.empty())
            erase(m_order.begin()->second);
        m_at.emplace(hash, now);
        m_order.emplace(now, hash);
    }

    /// True (and forgotten) if `hash` was asked for and has not expired.
    bool take(const uint256& hash, Clock::time_point now = Clock::now())
    {
        expire(now);
        auto it = m_at.find(hash);
        if (it == m_at.end())
            return false;
        erase(hash);
        return true;
    }

    size_t size() const { return m_at.size(); }

private:
    void erase(const uint256& hash)
    {
        auto it = m_at.find(hash);
        if (it == m_at.end())
            return;
        m_order.erase({it->second, hash});
        m_at.erase(it);
    }
    void expire(Clock::time_point now)
    {
        while (!m_order.empty() && now - m_order.begin()->first >= kExpiry)
            erase(m_order.begin()->second);
    }

    std::map<uint256, Clock::time_point> m_at;
    std::set<std::pair<Clock::time_point, uint256>> m_order;
};

} // namespace ltc::coin
