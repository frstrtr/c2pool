// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Embedded NMC: when the header chain asks the merged-mining broadcaster's
/// peers for headers, as Namecoin/Bitcoin Core does it (net_processing.cpp
/// ProcessHeadersMessage, MaybeSendGetHeaders) and as the LTC lane's
/// embedded DOGE arm does (impl/doge/coin/header_sync.hpp):
///   - after a FULL headers batch (MAX_HEADERS) has been taken (verified and
///     stored) with new headers in it, more are asked of the peer that sent
///     it, with the chain's locator; a short batch (the peer has no more) or
///     one with nothing new asks nothing;
///   - while the chain catches up, the periodic tick asks ONE peer (round
///     robin over the connected peers), and only when no ask to a connected
///     peer is unanswered; once synced, every peer;
///   - an ask stays unanswered until its batch has been taken, so the tick
///     never adds a second peer while the first one's batch is processed. An
///     ask with no answer for RESPONSE_TIME, or to a peer that is gone, frees
///     the tick;
///   - stall rule: while catching up, when the chain's height has not grown
///     for STALL_TIME with asks out, the peers asked are set aside for
///     STALL_BAN (no follow-up to them, not picked by the tick) and the tick
///     asks another peer. A sender that keeps answering, slowly or with
///     headers that do not extend the best chain, cannot hold the sync.
/// Before, every full batch asked every peer again (an accepted one with its
/// last hash, an all-known one with the locator), so each continuation came
/// back from every peer and every duplicate asked every peer once more: on
/// btc.voidbind (2026-11-30) ~5 getheaders a second to 10 peers, ~20 MB/s of
/// AuxPoW headers, peers dropping the node, and ~1 core spent re-verifying
/// headers already stored.
///
/// Broadcaster: request_headers(locator, stop) (every peer),
/// request_headers_targeted(locator, stop, peer_idx, peer_key) -> the peer
/// asked ("" = none) and ready_peers(services) -> the connected peers, as
/// c2pool::merged::CoinBroadcaster.
/// Threading: main_btc calls tick and taken on its io_context, which runs on
/// one thread. The mutex guards the state, but a check and the ask it leads
/// to are not one atomic step, so concurrent callers could both ask.

#include <core/uint256.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <map>
#include <mutex>
#include <set>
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
    static constexpr std::chrono::seconds STALL_TIME{30};
    static constexpr std::chrono::minutes STALL_BAN{10};
    static constexpr size_t MAX_HEADERS = 2000;   // a full 'headers' message

    explicit HeaderSync(Broadcaster* broadcaster) : m_b(broadcaster) {}

    /// The periodic tick, `height` the chain's best height. Returns the peer
    /// asked while catching up, "*" for every peer once synced, "" for none
    /// (an ask is unanswered and the chain is moving, or no peer).
    std::string tick(const LocatorFn& locator, bool synced, uint32_t height, Clock::time_point now)
    {
        if (!m_b)
            return {};
        if (synced) {
            {
                std::lock_guard<std::mutex> lock(m_mu);
                note_height_locked(height, now);
            }
            m_b->request_headers(locator(), uint256::ZERO);
            return "*";
        }
        const auto ready = m_b->ready_peers(0);
        std::string pick;
        {
            std::lock_guard<std::mutex> lock(m_mu);
            note_height_locked(height, now);
            const std::set<std::string> connected(ready.begin(), ready.end());
            // Asks to peers that are gone or timed out free the tick.
            for (auto it = m_sent.begin(); it != m_sent.end();)
                it = (!connected.count(it->first) || now - it->second >= RESPONSE_TIME)
                         ? m_sent.erase(it) : std::next(it);
            if (!m_sent.empty()) {
                if (now - m_progress_at < STALL_TIME)
                    return {};
                // Stalled: set the peers asked aside and ask another.
                for (const auto& [p, _] : m_sent)
                    m_stalled[p] = now;
                m_sent.clear();
                m_progress_at = now;
                ++m_stalls;
            }
            pick = pick_locked(ready, now);
        }
        if (pick.empty())
            return {};
        const std::string asked = m_b->request_headers_targeted(locator(), uint256::ZERO, 0, pick);
        sent(asked, now);
        return asked;
    }

    /// `peer`'s headers batch of `total` headers has been taken, `accepted`
    /// of them new, the chain now at `height`. Returns the peer asked for
    /// more ("" = none).
    std::string taken(const std::string& peer, int accepted, size_t total, const LocatorFn& locator,
                      uint32_t height, Clock::time_point now)
    {
        {
            std::lock_guard<std::mutex> lock(m_mu);
            m_sent.erase(peer);
            note_height_locked(height, now);
            if (accepted <= 0 || total < MAX_HEADERS || !m_b || stalled_locked(peer, now))
                return {};
        }
        const std::string asked = m_b->request_headers_targeted(locator(), uint256::ZERO, 0, peer);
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

    /// Times the stall rule set the peers asked aside.
    uint64_t stalls() const
    {
        std::lock_guard<std::mutex> lock(m_mu);
        return m_stalls;
    }

private:
    static constexpr size_t MAX_PEERS = 512;

    void note_height_locked(uint32_t height, Clock::time_point now)
    {
        if (height > m_progress_height || m_progress_at == Clock::time_point{}) {
            m_progress_height = height;
            m_progress_at = now;
        }
    }

    bool stalled_locked(const std::string& peer, Clock::time_point now)
    {
        auto it = m_stalled.find(peer);
        if (it == m_stalled.end())
            return false;
        if (now - it->second >= STALL_BAN) {
            m_stalled.erase(it);
            return false;
        }
        return true;
    }

    /// The tick's next peer: round robin over the connected peers, skipping
    /// the ones set aside; when every peer is set aside, round robin over all.
    std::string pick_locked(const std::vector<std::string>& ready, Clock::time_point now)
    {
        if (ready.empty())
            return {};
        for (size_t i = 0; i < ready.size(); ++i) {
            const std::string& p = ready[(m_rr + i) % ready.size()];
            if (!stalled_locked(p, now)) {
                m_rr += i + 1;
                return p;
            }
        }
        return ready[m_rr++ % ready.size()];
    }

    void sent(const std::string& peer, Clock::time_point now)
    {
        if (peer.empty())
            return;
        std::lock_guard<std::mutex> lock(m_mu);
        if (m_sent.size() >= MAX_PEERS)
            m_sent.clear();
        if (m_stalled.size() >= MAX_PEERS)
            m_stalled.clear();
        m_sent[peer] = now;
    }

    Broadcaster* m_b;
    mutable std::mutex m_mu;
    std::map<std::string, Clock::time_point> m_sent;     // peer -> its unanswered getheaders
    std::map<std::string, Clock::time_point> m_stalled;  // peer -> when the stall rule set it aside
    size_t m_rr{0};                                      // the tick's round robin
    uint32_t m_progress_height{0};                       // the best height last seen growing
    Clock::time_point m_progress_at{};                   // when it last grew
    uint64_t m_stalls{0};
};

} // namespace coin
} // namespace nmc
