// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// dgb::coin::TxRequestTracker -- the transactions this node asked one peer
// connection for (getdata), so that a `tx` message is taken only as the
// answer to a request of ours on that connection (NodeP2P's `tx` handler).
//   - note(hash, now): a getdata for `hash` goes out (the inv's hash: a txid,
//     or a wtxid for MSG_WTX). Requests older than kExpiry are dropped
//     first; false when kMaxTracked requests are still pending (the caller
//     sends no getdata for it).
//   - take(txid, wtxid, now): the tx answers a pending request for its txid
//     or its wtxid, at most kExpiry old; that request is consumed.
//   - clear(): the connection ended.
// One instance per connection; not thread-safe (the connection's io thread).
// ---------------------------------------------------------------------------

#include <core/uint256.hpp>

#include <chrono>
#include <cstddef>
#include <initializer_list>
#include <map>

namespace dgb::coin
{

class TxRequestTracker
{
public:
    using Clock = std::chrono::steady_clock;
    /// Pending requests per connection at most.
    static constexpr std::size_t kMaxTracked = 50'000;
    /// A request's answer is taken at most this long after it.
    static constexpr std::chrono::seconds kExpiry{120};

    bool note(const uint256& hash, Clock::time_point now)
    {
        prune(now);
        const auto it = m_at.find(hash);
        if (it != m_at.end()) {
            erase_order(it->second, hash);
            it->second = now;
            m_by_time.emplace(now, hash);
            return true;
        }
        if (m_at.size() >= kMaxTracked)
            return false;
        m_at.emplace(hash, now);
        m_by_time.emplace(now, hash);
        return true;
    }

    bool take(const uint256& txid, const uint256& wtxid, Clock::time_point now)
    {
        prune(now);
        for (const uint256* h : {&txid, &wtxid}) {
            const auto it = m_at.find(*h);
            if (it == m_at.end())
                continue;
            erase_order(it->second, *h);
            m_at.erase(it);
            return true;
        }
        return false;
    }

    void clear()
    {
        m_at.clear();
        m_by_time.clear();
    }

    std::size_t size() const { return m_at.size(); }

private:
    void erase_order(Clock::time_point at, const uint256& hash)
    {
        auto [lo, hi] = m_by_time.equal_range(at);
        for (auto o = lo; o != hi; ++o) {
            if (o->second == hash) {
                m_by_time.erase(o);
                return;
            }
        }
    }

    void prune(Clock::time_point now)
    {
        while (!m_by_time.empty() && now - m_by_time.begin()->first >= kExpiry) {
            m_at.erase(m_by_time.begin()->second);
            m_by_time.erase(m_by_time.begin());
        }
    }

    std::map<uint256, Clock::time_point> m_at;             // hash -> when requested
    std::multimap<Clock::time_point, uint256> m_by_time;   // request order
};

} // namespace dgb::coin
