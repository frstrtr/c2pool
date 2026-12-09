// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// TIP-BODY FAN-OUT: the body of a new tip block is requested from up to K
/// peers at once; the first complete body that binds to its header is used.
///
/// Header-only pure policy (standard library only, no I/O, no clock of its
/// own, no coin state): the coin-P2P client
/// (p2p_client.hpp) feeds it facts and timestamps and does the sending.
///
/// THE RULE. When a new best-chain tip header is known and its body is
/// wanted (a tracked tip-body request exists), getdata(MSG_BLOCK) for that
/// hash goes to up to K peers other than the ones already asked, in parallel
/// with the existing request to the announcer (usually MSG_CMPCT_BLOCK). The
/// node does not wait for the first request to fail before asking others.
///
/// BOUNDS.
///   * Only the current tip body: the header's height equals the best header
///     height and is at most one above the best body held. No fan-out while
///     bodies are behind headers (catch-up, cold start) and none for the
///     ordered fold cursor (head-of-line) or for any untracked bulk request.
///   * At most K peers asked by the fan-out per block hash. A peer asked
///     before it was known to hold the block is asked once more when it
///     announces it (dashd drops a getdata for a block it does not hold yet);
///     that second request does not take another of the K places.
///   * A global cap on fan-out requests outstanding across every tip body
///     still wanted; a request stops counting when its peer delivers, when
///     the body is folded, or kTipBodyFanoutActiveMs after it was sent.
///   * Never for a body that is already held.
///   * K = 0 turns the whole lane off: no ledger entry, no extra request, no
///     change to how a body is handled.
///
/// FIRST BODY WINS. The ledger marks an entry won when a body for its hash is
/// handed to the ingest legs; every later copy of that body (full block or a
/// completed compact block) is dropped before the ingest legs, so the block
/// is folded once. Copies are answers to our own requests: they are never
/// counted as unsolicited and never cost the peer anything. A body that does
/// not bind to its header is not a win; the copies still in flight remain
/// eligible to fold.

#include <algorithm>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace dash {
namespace coin {

// ─────────────────────────────────────────────────────────────────────────────
// K (--coin-p2p-tip-body-fanout N): default 3, 0 = off, at most 8.
// ─────────────────────────────────────────────────────────────────────────────

inline constexpr int kTipBodyFanoutDefaultK = 3;
inline constexpr int kTipBodyFanoutMaxK     = 8;
/// Fan-out requests that may be outstanding across all tip bodies.
inline constexpr int kTipBodyFanoutGlobalCap = 2 * kTipBodyFanoutMaxK;
/// A fan-out request counts toward the global cap for this long after it was
/// sent (the lost-body watchdog owns the body after its stall window anyway).
inline constexpr int64_t kTipBodyFanoutActiveMs = 10'000;
/// When the peer carrying the tip body answers with a body that does not
/// bind, a peer asked by the fan-out is waited for instead of asking another
/// peer at once only if it was a known holder of the block when asked and was
/// asked at most this long ago. Otherwise the next peer is asked at once.
inline constexpr int64_t kTipBodyFanoutAwaitMs = 500;
/// Entries remembered for duplicate handling and the latency line.
inline constexpr std::size_t kTipBodyFanoutLedgerCap = 16;
/// The latency line waits this long after the first body for the copies
/// still in flight, so their count is in it.
inline constexpr int64_t kTipBodyFanoutSettleMs = 3'000;
/// A won entry whose first template was never reported is logged this long
/// after the win.
inline constexpr int64_t kTipBodyFanoutReportAfterMs = 30'000;
/// An entry whose body never came is logged this long after it started.
inline constexpr int64_t kTipBodyFanoutGiveUpMs = 120'000;
/// Reported entries are kept this long after they started, so a late copy
/// is still recognised as one.
inline constexpr int64_t kTipBodyFanoutRetainMs = 300'000;

inline int& tip_body_fanout_k_ref() { static int k = kTipBodyFanoutDefaultK; return k; }
inline int  tip_body_fanout_k() { return tip_body_fanout_k_ref(); }
/// Clamped to [0, kTipBodyFanoutMaxK].
inline void set_tip_body_fanout_k(long k)
{
    tip_body_fanout_k_ref() =
        static_cast<int>(std::clamp<long>(k, 0, kTipBodyFanoutMaxK));
}

// ─────────────────────────────────────────────────────────────────────────────
// ELIGIBILITY — is this body a tip body the lane may fan out for?
// ─────────────────────────────────────────────────────────────────────────────

struct TipFanoutFacts
{
    bool     header_known{false};    ///< the header is in the header chain
    uint32_t height{0};              ///< its height
    uint32_t best_header_height{0};  ///< height of the best header
    bool     have_body_tip{false};   ///< a body has been delivered (not a cold start)
    uint32_t body_tip_height{0};     ///< height of the best body held
    bool     have_body{false};       ///< this body is already held
    bool     tracked{false};         ///< a tracked tip-body request exists for it
    bool     head_of_line{false};    ///< it is the ordered fold cursor (bulk catch-up)
};

enum class TipFanoutSkip
{
    None,           ///< eligible
    Off,            ///< K == 0
    NoHeader,       ///< header not in the chain yet
    NotBestHeight,  ///< not at the best header height
    NoBodyTip,      ///< no body delivered yet (cold start)
    CatchUp,        ///< more than one block above the best body held
    HaveBody,       ///< body already held
    Untracked,      ///< nobody asked for this body as a tip body
    HeadOfLine,     ///< the fold cursor: its own re-home path owns it
};

inline const char* tip_fanout_skip_name(TipFanoutSkip s)
{
    switch (s) {
    case TipFanoutSkip::None:          return "none";
    case TipFanoutSkip::Off:           return "off";
    case TipFanoutSkip::NoHeader:      return "no-header";
    case TipFanoutSkip::NotBestHeight: return "not-best-height";
    case TipFanoutSkip::NoBodyTip:     return "no-body-tip";
    case TipFanoutSkip::CatchUp:       return "catch-up";
    case TipFanoutSkip::HaveBody:      return "have-body";
    case TipFanoutSkip::Untracked:     return "untracked";
    case TipFanoutSkip::HeadOfLine:    return "head-of-line";
    }
    return "?";
}

inline TipFanoutSkip tip_fanout_eligible(const TipFanoutFacts& f, int k)
{
    if (k <= 0)                                  return TipFanoutSkip::Off;
    if (!f.header_known)                         return TipFanoutSkip::NoHeader;
    if (f.height != f.best_header_height)        return TipFanoutSkip::NotBestHeight;
    if (!f.have_body_tip)                        return TipFanoutSkip::NoBodyTip;
    if (f.height > f.body_tip_height + 1)        return TipFanoutSkip::CatchUp;
    if (f.have_body)                             return TipFanoutSkip::HaveBody;
    if (!f.tracked)                              return TipFanoutSkip::Untracked;
    if (f.head_of_line)                          return TipFanoutSkip::HeadOfLine;
    return TipFanoutSkip::None;
}

// ─────────────────────────────────────────────────────────────────────────────
// PEER CHOICE — peers known to hold the block first, then the best responders.
// ─────────────────────────────────────────────────────────────────────────────

struct TipFanoutCandidate
{
    std::string key;
    bool     usable{false};      ///< handshaked, not flagged, serves blocks
    bool     asked{false};       ///< already asked for this body (announcer included)
    bool     holds{false};       ///< announced this block (inv) or sent its header
    bool     has_latency{false}; ///< a tip-body delivery latency sample exists
    int64_t  latency_ms{0};      ///< smoothed tip-body delivery latency
    uint64_t delivered{0};       ///< bodies this address has delivered
};

/// Up to `want` keys, best first: holders, then peers with a measured
/// tip-body latency (lowest first), then by bodies delivered, then by key.
inline std::vector<std::string>
select_tip_fanout_peers(std::vector<TipFanoutCandidate> cands, int want)
{
    std::vector<std::string> out;
    if (want <= 0) return out;
    std::vector<TipFanoutCandidate> pool;
    pool.reserve(cands.size());
    for (auto& c : cands)
        if (c.usable && !c.asked) pool.push_back(std::move(c));
    std::stable_sort(pool.begin(), pool.end(),
        [](const TipFanoutCandidate& a, const TipFanoutCandidate& b) {
            if (a.holds != b.holds) return a.holds;
            if (a.has_latency != b.has_latency) return a.has_latency;
            if (a.has_latency && a.latency_ms != b.latency_ms)
                return a.latency_ms < b.latency_ms;
            if (a.delivered != b.delivered) return a.delivered > b.delivered;
            return a.key < b.key;
        });
    for (auto& c : pool) {
        if (static_cast<int>(out.size()) >= want) break;
        out.push_back(c.key);
    }
    return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// LEDGER — one entry per tip body fetched by fan-out.
// ─────────────────────────────────────────────────────────────────────────────

/// The per-hash request budget left, given the per-hash cap `k`, the fan-out
/// requests already sent for this hash, and the global headroom.
inline int tip_fanout_budget(int k, int sent_for_hash, int global_outstanding,
                             int global_cap)
{
    const int per_hash = k - sent_for_hash;
    const int global   = global_cap - global_outstanding;
    return std::max(0, std::min(per_hash, global));
}

template <class Key>
class TipBodyFanoutLedger
{
public:
    /// One peer asked by the fan-out.
    struct Ask
    {
        std::string key;
        int64_t     sent_ms{0};     ///< the latest request to this peer (ms clock)
        int64_t     sent_sec{0};    ///< the same, on the lost-body watchdog's clock
        bool        holder{false};  ///< it was a known holder of the block when asked
        bool        reasked{false}; ///< asked once more after it announced the block
    };

    struct Entry
    {
        Key         hash{};
        uint32_t    height{0};
        int64_t     started_ms{0};   ///< tip header known and the body wanted
        std::vector<Ask> fanout;     ///< peers asked by the fan-out (at most K)
        bool        won{false};
        int64_t     won_ms{0};
        bool        won_compact{false};
        std::string won_peer;
        bool        won_by_fanout{false};
        uint32_t    duplicates{0};   ///< copies after the win (dropped)
        bool        closed{false};   ///< a later explicit request reopened delivery
        // Bodies that did not bind (N1): the distinct peers that answered so,
        // before the fold (copied from the tracked slot) and after it, and
        // whether the slot had latched SELF-BIND-FAULT at the fold.
        std::vector<std::string> unbound_peers;
        bool        latched{false};
        bool        template_seen{false};
        int64_t     template_ms{0};
        bool        reported{false};
    };

    Entry* find(const Key& h)
    {
        auto it = m_entries.find(h);
        return it == m_entries.end() ? nullptr : &it->second;
    }
    const Entry* find(const Key& h) const
    {
        auto it = m_entries.find(h);
        return it == m_entries.end() ? nullptr : &it->second;
    }

    /// Start an entry for `h`. Returns it and, when the ledger is full,
    /// hands the oldest entry to `evicted` first (so its line can be logged).
    template <class OnEvict>
    Entry& begin(const Key& h, uint32_t height, int64_t now_ms, OnEvict&& evicted)
    {
        if (Entry* e = find(h)) return *e;
        while (m_order.size() >= kTipBodyFanoutLedgerCap) {
            auto it = m_entries.find(m_order.front());
            if (it != m_entries.end()) {
                evicted(it->second);
                m_entries.erase(it);
            }
            m_order.erase(m_order.begin());
        }
        Entry e;
        e.hash = h;
        e.height = height;
        e.started_ms = now_ms;
        m_order.push_back(h);
        return m_entries.emplace(h, std::move(e)).first->second;
    }

    /// Entries whose body is still wanted (not won, not closed); the caller
    /// counts their requests sent less than kTipBodyFanoutActiveMs ago.
    template <class Fn>
    void for_each_open(Fn&& fn) const
    {
        for (const auto& [h, e] : m_entries)
            if (!e.won && !e.closed) fn(e);
    }

    static Ask* find_ask(Entry& e, const std::string& key)
    {
        for (auto& a : e.fanout) if (a.key == key) return &a;
        return nullptr;
    }

    template <class Fn>
    void for_each(Fn&& fn)
    {
        for (auto& [h, e] : m_entries) fn(e);
    }

    /// Remove entries `done` says are finished, oldest first.
    template <class Done>
    void retire_if(Done&& done)
    {
        for (auto it = m_order.begin(); it != m_order.end();) {
            auto e = m_entries.find(*it);
            if (e == m_entries.end()) { it = m_order.erase(it); continue; }
            if (done(e->second)) { m_entries.erase(e); it = m_order.erase(it); }
            else ++it;
        }
    }

    std::size_t size() const { return m_entries.size(); }
    void clear() { m_entries.clear(); m_order.clear(); }

private:
    std::map<Key, Entry> m_entries;
    std::vector<Key>     m_order;   ///< insertion order (bounded by the cap)
};

}  // namespace coin
}  // namespace dash
