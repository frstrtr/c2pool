// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Embedded NMC: when the header chain asks the merged-mining broadcaster's
/// peers for headers, as Namecoin/Bitcoin Core does it (net_processing.cpp
/// ProcessHeadersMessage, MaybeSendGetHeaders) and as the LTC lane's
/// embedded DOGE arm does (impl/doge/coin/header_sync.hpp):
///   - after a headers batch has been taken (verified and stored), more are
///     asked only of the peer that sent new ones, with the chain's locator;
///     a batch with nothing new asks nothing;
///   - while the chain catches up, the periodic tick asks ONE peer (round
///     robin), and only when no ask is unanswered; once synced, every peer;
///   - an ask stays unanswered until its batch has been taken, so the tick
///     never adds a second peer while the first one's batch is processed.
///     An ask with no answer for RESPONSE_TIME frees the tick.
/// Before, every full batch asked every peer again (an accepted one with its
/// last hash, an all-known one with the locator), so each continuation came
/// back from every peer and every duplicate asked every peer once more: on
/// btc.voidbind (2026-11-30) ~5 getheaders a second to 10 peers, ~20 MB/s of
/// AuxPoW headers, peers dropping the node, and ~1 core spent re-verifying
/// headers already stored.
///
/// Broadcaster: request_headers(locator, stop) (every peer) and
/// request_headers_targeted(locator, stop, peer_idx, peer_key) -> the peer
/// asked ("" = none), as c2pool::merged::CoinBroadcaster. Thread safety:
/// every method takes the internal mutex; the broadcaster is called outside it.

#include <core/uint256.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <iterator>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace nmc {
namespace coin {

template <class Broadcaster>
class HeaderSync {
public:
    using Clock = std::chrono::steady_clock;
    using LocatorFn = std::function<std::vector<uint256>()>;
    static constexpr std::chrono::seconds RESPONSE_TIME{60};

    explicit HeaderSync(Broadcaster* broadcaster) : m_b(broadcaster) {}

    /// The periodic tick. Returns the peer asked while catching up, "*" for
    /// every peer once synced, "" for none (an ask is unanswered, or no peer).
    std::string tick(const LocatorFn& locator, bool synced, Clock::time_point now)
    {
        if (!m_b)
            return {};
        if (synced) {
            m_b->request_headers(locator(), uint256::ZERO);
            return "*";
        }
        size_t rr = 0;
        {
            std::lock_guard<std::mutex> lock(m_mu);
            if (outstanding_locked(now))
                return {};
            rr = m_rr++;
        }
        const std::string peer = m_b->request_headers_targeted(locator(), uint256::ZERO, rr);
        sent(peer, now);
        return peer;
    }

    /// `peer`'s headers batch has been taken, `accepted` of them new. Returns
    /// the peer asked for more ("" = none).
    std::string taken(const std::string& peer, int accepted, const LocatorFn& locator, Clock::time_point now)
    {
        size_t rr = 0;
        {
            std::lock_guard<std::mutex> lock(m_mu);
            m_sent.erase(peer);
            rr = m_rr;
        }
        if (accepted <= 0 || !m_b)
            return {};
        const std::string asked = m_b->request_headers_targeted(locator(), uint256::ZERO, rr, peer);
        sent(asked, now);
        return asked;
    }

    /// Asks sent and not yet answered, within RESPONSE_TIME.
    size_t outstanding(Clock::time_point now) const
    {
        std::lock_guard<std::mutex> lock(m_mu);
        size_t n = 0;
        for (const auto& [_, at] : m_sent)
            if (now - at < RESPONSE_TIME)
                ++n;
        return n;
    }

private:
    static constexpr size_t MAX_PEERS = 512;

    bool outstanding_locked(Clock::time_point now) const
    {
        for (const auto& [_, at] : m_sent)
            if (now - at < RESPONSE_TIME)
                return true;
        return false;
    }

    void sent(const std::string& peer, Clock::time_point now)
    {
        if (peer.empty())
            return;
        std::lock_guard<std::mutex> lock(m_mu);
        if (m_sent.size() >= MAX_PEERS) {
            for (auto it = m_sent.begin(); it != m_sent.end();)
                it = now - it->second >= RESPONSE_TIME ? m_sent.erase(it) : std::next(it);
            if (m_sent.size() >= MAX_PEERS)
                m_sent.clear();
        }
        m_sent[peer] = now;
    }

    Broadcaster* m_b;
    mutable std::mutex m_mu;
    std::map<std::string, Clock::time_point> m_sent;  // peer -> its unanswered getheaders
    size_t m_rr{0};                                   // the tick's round robin
};

} // namespace coin
} // namespace nmc
