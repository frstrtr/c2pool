// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Which peers we asked for which getmnlistd target, so a tip mnlistdiff
/// reply can be classified as solicited (an answer to an ask we sent to that
/// peer) or unsolicited.
///
/// Only asks made for the tip feed are recorded (AskPurpose::Tip). The caller
/// does not record a historical ask (a member-set, fold or anchor snapshot):
/// its reply belongs to a historical consumer, and a copy of it that reaches
/// the tip feed is unsolicited.
///
/// Rules:
///   * note_ask(target, peer, now) records one ask. Asking the same peer for
///     the same target again while that ask is outstanding refreshes its time;
///     it does not add a second reply credit.
///   * consume(target, peer, now) is true only when that peer was asked for
///     that target within kMaxAskAgeSec, and erases that one ask: each ask
///     covers one reply, so a second reply from the same peer for the same
///     target is unsolicited, and so is a reply to an ask older than 10 min.
///   * prune(now) drops asks older than kMaxAskAgeSec (10 min); note_ask and
///     consume prune first.
///   * At most kMaxTargets targets and kMaxPeersPerTarget asks per target.
///     When full, the oldest goes first: the target whose newest ask is the
///     oldest, and within a target the oldest ask.
///
/// Pure: no I/O, no clock of its own (the caller passes `now` in seconds).

#include <core/uint256.hpp>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace dash {
namespace coin {

/// What a getmnlistd is sent for. Every send states it; there is no default.
///   * Tip: the ask feeds the tip SML (the handshake ask, the header-tip ask
///     and its second peer, the full-list ask, the timeout and refusal
///     re-asks). Recorded in the tip ask book.
///   * Historical: a snapshot of an older block for another consumer (quorum
///     member sets, the per-height fold, the anchor list). Not recorded.
enum class AskPurpose : uint8_t { Tip, Historical };

/// Who sent the tip diff being handled, and whether we asked that peer for
/// that target. Default: no peer, not solicited.
struct TipDiffContext {
    std::string peer_key;
    bool        solicited{false};
};

class TipMnlistAskBook {
public:
    static constexpr size_t  kMaxTargets        = 32;
    static constexpr size_t  kMaxPeersPerTarget = 8;
    static constexpr int64_t kMaxAskAgeSec      = 600;

    void note_ask(const uint256& target, const std::string& peer_key, int64_t now)
    {
        if (peer_key.empty()) return;   // a reply is always keyed by a peer
        prune(now);
        Target* t = find(target);
        if (!t) {
            if (m_targets.size() >= kMaxTargets) evict_oldest_target();
            m_targets.push_back(Target{target, {}});
            t = &m_targets.back();
        }
        for (auto& a : t->asks) {
            if (a.peer == peer_key) { a.at = now; return; }
        }
        if (t->asks.size() >= kMaxPeersPerTarget) {
            size_t oldest = 0;
            for (size_t i = 1; i < t->asks.size(); ++i)
                if (t->asks[i].at < t->asks[oldest].at) oldest = i;
            t->asks.erase(t->asks.begin() + static_cast<std::ptrdiff_t>(oldest));
        }
        t->asks.push_back(Ask{peer_key, now});
    }

    bool consume(const uint256& target, const std::string& peer_key, int64_t now)
    {
        prune(now);   // consume: an expired ask never makes a reply solicited
        for (size_t ti = 0; ti < m_targets.size(); ++ti) {
            Target& t = m_targets[ti];
            if (t.hash != target) continue;
            for (size_t ai = 0; ai < t.asks.size(); ++ai) {
                if (t.asks[ai].peer != peer_key) continue;
                t.asks.erase(t.asks.begin() + static_cast<std::ptrdiff_t>(ai));
                if (t.asks.empty())
                    m_targets.erase(m_targets.begin() + static_cast<std::ptrdiff_t>(ti));
                return true;
            }
            return false;
        }
        return false;
    }

    void prune(int64_t now)
    {
        for (size_t ti = 0; ti < m_targets.size();) {
            auto& asks = m_targets[ti].asks;
            for (size_t ai = 0; ai < asks.size();) {
                if (now - asks[ai].at > kMaxAskAgeSec)
                    asks.erase(asks.begin() + static_cast<std::ptrdiff_t>(ai));
                else
                    ++ai;
            }
            if (asks.empty())
                m_targets.erase(m_targets.begin() + static_cast<std::ptrdiff_t>(ti));
            else
                ++ti;
        }
    }

    bool has_ask(const uint256& target, const std::string& peer_key) const
    {
        for (const auto& t : m_targets) {
            if (t.hash != target) continue;
            for (const auto& a : t.asks)
                if (a.peer == peer_key) return true;
        }
        return false;
    }

    size_t target_count() const { return m_targets.size(); }
    size_t ask_count() const
    {
        size_t n = 0;
        for (const auto& t : m_targets) n += t.asks.size();
        return n;
    }

private:
    struct Ask {
        std::string peer;
        int64_t     at{0};
    };
    struct Target {
        uint256          hash;
        std::vector<Ask> asks;
        int64_t newest_at() const
        {
            int64_t n = asks.empty() ? 0 : asks.front().at;
            for (const auto& a : asks) if (a.at > n) n = a.at;
            return n;
        }
    };

    Target* find(const uint256& target)
    {
        for (auto& t : m_targets) if (t.hash == target) return &t;
        return nullptr;
    }

    void evict_oldest_target()
    {
        if (m_targets.empty()) return;
        size_t oldest = 0;
        for (size_t i = 1; i < m_targets.size(); ++i)
            if (m_targets[i].newest_at() < m_targets[oldest].newest_at()) oldest = i;
        m_targets.erase(m_targets.begin() + static_cast<std::ptrdiff_t>(oldest));
    }

    std::vector<Target> m_targets;   // insertion order
};

} // namespace coin
} // namespace dash
