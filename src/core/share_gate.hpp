// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The share gate: a node that is still downloading shares takes no miners.
// Shared by every coin lane; header-only, no node, no tracker, no clock.
//
//   1. decide(): the rule on plain values. A node with a best share, or
//      without a share chain, serves. With no best share it holds while it
//      may not start a chain, while a connected peer names a best share it
//      still asks for, or while stored shares wait for a parent it still asks
//      for. Else it serves, and its first share starts the chain (two empty
//      nodes connected to each other name no best share: both serve).
//   2. ShareRecord: what the node still asks for, kept from the node's own
//      events. It gives the two "still asks for" inputs. Each wait ends when
//      the share is in the store, or after pool::download::MAX_EMPTY_RETRIES
//      requests for it ended without it.
//   3. WorkHold, HoldWatch and gate_tick(): the refusal, for any work source
//      (an IWorkSource of a coin lane, or core::MiningInterface): the login is
//      refused with the reason (error 24), no template is given (so no job is
//      sent), and the live sessions are closed once a hold has lasted
//      kDropHeldSessionsAfterSec. The texts and the time are those of the DGB
//      work gate (impl/dgb/stratum_work_gate.hpp).
//
// The mint asks the same rule (solve_makes_share): a solve on a job handed
// out before a hold starts no chain. A block found on it is submitted as any
// other: the gate says nothing about blocks.
// ---------------------------------------------------------------------------

#include <core/log.hpp>
#include <core/uint256.hpp>
#include <pool/share_download.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace core::share_gate {

// ── 1. The rule ─────────────────────────────────────────────────────────────

inline constexpr const char* kNoPeersReason = "p2pool is not connected to any peers";
inline constexpr const char* kDownloadingReason = "p2pool is downloading shares";

struct Inputs {
    bool has_share_chain = false;    // the node runs a share chain
    bool best_share_null = false;    // it has no best share
    bool may_start_chain = true;     // it may make the first share of a chain itself
    bool unverified_shares = false;  // ShareRecord: stored shares wait for a parent still asked for
    bool peer_claims_best = false;   // ShareRecord: a connected peer names a best share still asked for
    std::size_t peers = 0;           // connected share-chain peers: the wording only
};

struct Decision {
    const char* reason = "";         // empty: serve
    constexpr bool hold() const noexcept { return *reason != '\0'; }
};

constexpr Decision decide(const Inputs& in) noexcept
{
    if (!in.has_share_chain || !in.best_share_null)
        return {};
    if (in.may_start_chain && !in.unverified_shares && !in.peer_claims_best)
        return {};
    return {in.peers == 0 ? kNoPeersReason : kDownloadingReason};
}

/// Whether a solve may become a share now. `job_prev_null`: the job builds on
/// no share, so the solve would start a chain: only while the node still has
/// no best share and the gate serves. A solve on a job with a previous share
/// starts none: not this gate's question.
constexpr bool solve_makes_share(bool job_prev_null, const Inputs& now) noexcept
{
    if (!job_prev_null || !now.has_share_chain)
        return true;
    return now.best_share_null && !decide(now).hold();
}

// ── 2. The record ───────────────────────────────────────────────────────────

/// The shares the node still asks for while it has none to build on.
///
/// Claims, one per connected peer: named() opens it (the best share in the
/// peer's version message). It ends when that share is in the store, whoever
/// sent it, when the peer leaves, and when MAX_EMPTY_RETRIES requests for it
/// at that peer have failed. After that end the peer may claim again only once
/// it has delivered a share; a new name alone starts no new count. A peer that
/// connects again gets MAX_EMPTY_RETRIES new tries; a hold therefore lasts at
/// most until some peer delivers a share that verifies.
///
/// Parents, for the stored shares that are not verified: a share waits while
/// a parent think() still wants is being asked for. A parent's wait ends when
/// it is in the store, or after MAX_EMPTY_RETRIES failed requests for it at
/// any peer; the next missing one is counted from zero. From the moment
/// shares come in until think() has looked at the store they count as waiting
/// too, so there is no gap between one parent and the next.
///
/// PeerKeyT: what names a connected peer; NetService (Peer::addr()) in every
/// lane, the key of error(), close_connection() and the share requests.
///
/// Memory: one entry per connected peer that named a best share (left()
/// removes it, so a peer that connects again starts fresh), and the parents of
/// the last examined() only.
///
/// Threads: every method may be called from any thread; one mutex, a leaf
/// (`in_store` runs under it and must take no lock). In the lanes the IO
/// thread calls named, request_failed, delivered, left and to_ask, the
/// compute thread calls examined. delivered() and examined() are called with
/// the tracker lock held, right after the store or the best share changed and
/// was published, so the record never runs ahead of the store. waits() is one
/// atomic load: the mint, the stratum and the web threads read it freely.
template <typename PeerKeyT>
class ShareRecord {
public:
    static constexpr int kMaxFailed = ::pool::download::MAX_EMPTY_RETRIES;

    struct Waits {
        bool peer_claims_best = false;
        bool unverified_shares = false;
    };

    /// A request to make again: `hash` at `peer` for a claim (that peer, not
    /// another), at any peer when none is given.
    struct Ask {
        std::optional<PeerKeyT> peer;
        uint256 hash;
    };

    /// `peer` names `best` as its best share. Null: it names none.
    void named(const PeerKeyT& peer, const uint256& best)
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (best.IsNull()) {
            if (auto it = peers_.find(peer); it != peers_.end())
                it->second.open = false;
        } else {
            Claim& c = peers_[peer];
            if (c.failed >= kMaxFailed)
                return;
            c.best = best;
            c.open = true;
        }
        publish();
    }

    /// A request for `hash` at `peer` ended and the share is not in the store:
    /// an empty reply, a timeout, a closed link, or a reply without it.
    void request_failed(const PeerKeyT& peer, const uint256& hash)
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (auto it = peers_.find(peer); it != peers_.end() && it->second.open && it->second.best == hash)
            if (++it->second.failed >= kMaxFailed)
                it->second.open = false;
        if (auto it = parents_.find(hash); it != parents_.end() && it->second < kMaxFailed)
            ++it->second;
        publish();
    }

    /// The store took shares `peer` sent, asked for or not. `in_store(hash)`
    /// says whether the store holds a share.
    template <typename InStoreFn>
    void delivered(const PeerKeyT& peer, InStoreFn&& in_store)
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (auto it = peers_.find(peer); it != peers_.end() && it->second.failed >= kMaxFailed)
            it->second.failed = 0;   // it may claim again; an open claim keeps its count
        // What came in is news, to be looked at by think(), when it is a named
        // best share or a wanted parent, or when no parent is wanted. Any
        // other share changes nothing until the next examined().
        bool news = close_stored_claims(in_store) || parents_.empty();
        for (auto it = parents_.begin(); it != parents_.end();) {
            if (in_store(it->first)) {
                it = parents_.erase(it);
                news = true;
            } else {
                ++it;
            }
        }
        unexamined_ = unexamined_ || news;
        publish();
    }

    /// The connection to `peer` is gone.
    void left(const PeerKeyT& peer)
    {
        std::lock_guard<std::mutex> lk(mu_);
        peers_.erase(peer);
        publish();
    }

    /// Stored shares were loaded that are not verified (at the start).
    void loaded()
    {
        std::lock_guard<std::mutex> lk(mu_);
        unexamined_ = true;
        publish();
    }

    /// think() has looked at the store: `desired` is its list of (peer, hash)
    /// of the parents it still wants, empty included. `complete` is false when
    /// think() stopped at its budget and another pass follows: nothing that
    /// is waited for ends then.
    template <typename DesiredT, typename InStoreFn>
    void examined(const DesiredT& desired, bool complete, InStoreFn&& in_store)
    {
        std::lock_guard<std::mutex> lk(mu_);
        std::map<uint256, int> wanted;
        if (!complete)
            wanted = parents_;
        for (const auto& [reporter, hash] : desired) {
            if (hash.IsNull())
                continue;
            const auto it = parents_.find(hash);
            wanted.emplace(hash, it == parents_.end() ? 0 : it->second);
        }
        parents_ = std::move(wanted);
        if (complete) {
            close_stored_claims(in_store);
            unexamined_ = false;
        }
        publish();
    }

    /// What the node still asks for now. The caller requests each one again,
    /// about once a second while the gate holds, unless a request for that
    /// hash is in flight or its answer is not in the store yet. Without it a
    /// share whose request failed once may be asked for by nobody, and its
    /// wait has no end.
    std::vector<Ask> to_ask() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        std::vector<Ask> out;
        for (const auto& [peer, c] : peers_)
            if (c.open)
                out.push_back({peer, c.best});
        for (const auto& [hash, failed] : parents_)
            if (failed < kMaxFailed)
                out.push_back({std::nullopt, hash});
        return out;
    }

    Waits waits() const noexcept
    {
        const std::uint8_t b = waits_.load(std::memory_order_acquire);
        return {(b & kClaimBit) != 0, (b & kParentBit) != 0};
    }

    std::size_t tracked_peers() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return peers_.size();
    }
    std::size_t tracked_parents() const
    {
        std::lock_guard<std::mutex> lk(mu_);
        return parents_.size();
    }

private:
    struct Claim {
        uint256 best;
        int failed = 0;
        bool open = false;
    };
    static constexpr std::uint8_t kClaimBit = 1;
    static constexpr std::uint8_t kParentBit = 2;

    template <typename InStoreFn>
    bool close_stored_claims(InStoreFn& in_store)
    {
        bool closed = false;
        for (auto& [peer, c] : peers_)
            if (c.open && in_store(c.best)) {
                c.open = false;
                closed = true;
            }
        return closed;
    }

    // Both answers in one store: a reader never sees a claim ended by a share
    // whose own wait has not started yet.
    void publish()
    {
        std::uint8_t b = 0;
        for (const auto& [peer, c] : peers_)
            if (c.open)
                b |= kClaimBit;
        if (unexamined_)
            b |= kParentBit;
        for (const auto& [hash, failed] : parents_)
            if (failed < kMaxFailed)
                b |= kParentBit;
        waits_.store(b, std::memory_order_release);
    }

    mutable std::mutex mu_;
    std::map<PeerKeyT, Claim> peers_;    // under mu_
    std::map<uint256, int> parents_;     // under mu_: hash -> failed requests
    bool unexamined_ = false;            // under mu_: shares came in since the last examined()
    std::atomic<std::uint8_t> waits_{0};
};

/// The rule's inputs, read in the order that keeps them consistent: the record
/// first, the best share after it. The compute thread publishes a new best
/// share before it calls examined(), so a reader that finds nothing waited for
/// also finds the best share. `best_share_null()` is asked once.
template <typename RecordT, typename BestShareNullFn>
Inputs read_inputs(const RecordT& record, bool has_share_chain, bool may_start_chain, std::size_t peers,
                   BestShareNullFn&& best_share_null)
{
    Inputs in;
    const auto w = record.waits();
    in.unverified_shares = w.unverified_shares;
    in.peer_claims_best = w.peer_claims_best;
    in.has_share_chain = has_share_chain;
    in.may_start_chain = may_start_chain;
    in.peers = peers;
    in.best_share_null = best_share_null();
    return in;
}

// ── 3. The refusal ──────────────────────────────────────────────────────────

inline constexpr std::int64_t kDropHeldSessionsAfterSec = 15;

/// The hold a work source keeps. The work source answers with it:
///   set_work_hold(reason)        -> hold.set(reason)
///   authorize_refusal(login)     -> hold.reason() first, when not empty
///   get_current_work_template()  -> an empty object while hold.held()
/// Any thread.
class WorkHold {
public:
    explicit WorkHold(std::string log_tag = "Stratum") : log_tag_(std::move(log_tag)) {}

    /// The reason miners are refused; empty: serve.
    void set(const std::string& reason)
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (reason == reason_)
            return;
        if (!reason.empty())
            LOG_WARNING << "[" << log_tag_ << "] work held, miners refused: " << reason;
        else
            LOG_INFO << "[" << log_tag_ << "] work hold over (" << reason_ << "): serving work";
        reason_ = reason;
        held_.store(!reason_.empty(), std::memory_order_release);
    }

    bool held() const noexcept { return held_.load(std::memory_order_acquire); }

    std::string reason() const
    {
        if (!held())
            return {};
        std::lock_guard<std::mutex> lk(mu_);
        return reason_;
    }

private:
    const std::string log_tag_;
    mutable std::mutex mu_;
    std::string reason_;             // under mu_
    std::atomic<bool> held_{false};
};

/// Says, per tick, when a hold has lasted long enough to close the live
/// sessions: once per hold.
class HoldWatch {
public:
    bool close_sessions_now(bool hold, std::int64_t now_sec)
    {
        if (!hold) {
            held_since_.reset();
            closed_ = false;
            return false;
        }
        if (!held_since_)
            held_since_ = now_sec;
        if (closed_ || now_sec - *held_since_ < kDropHeldSessionsAfterSec)
            return false;
        closed_ = true;
        return true;
    }

private:
    std::optional<std::int64_t> held_since_;
    bool closed_ = false;
};

/// One tick, about once a second on the thread of the stratum server's
/// io_context, and once before the server starts: the work source's hold, and
/// the live sessions closed once a hold has lasted kDropHeldSessionsAfterSec.
/// `ws` has set_work_hold(reason); `srv` is a core::StratumServer (or has its
/// get_session_count and drop_sessions). `now_sec` is a steady clock.
template <typename WorkSourceT, typename ServerT>
void gate_tick(HoldWatch& watch, const Decision& d, std::int64_t now_sec, WorkSourceT& ws, ServerT& srv)
{
    ws.set_work_hold(d.reason);
    if (watch.close_sessions_now(d.hold(), now_sec))
        if (const std::size_t n = srv.drop_sessions(srv.get_session_count()); n != 0)
            LOG_WARNING << "[Stratum] closed " << n << " miner session(s): " << d.reason;
}

} // namespace core::share_gate
