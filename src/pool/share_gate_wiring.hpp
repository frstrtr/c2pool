// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// The share gate (core/share_gate.hpp) on a share-chain node: what every lane
// wires the same way.
//
//   - ShareGateFeed, a member of the lane's NodeImpl: the gate's record, and
//     which share requests have not ended yet. The node's own handlers feed
//     it: the peer's version message, the end of a share request, the store,
//     think(), and the end of a connection.
//   - JobGate (pool/job_gate.hpp), a member of the lane's work source: the
//     hold, and the question a job on no share asks when it is built.
//   - mint_makes_share() and log_chain_start(): the mint's.
//   - share_gate_step() and run_share_gate(): the node binary's side. Set
//     before the io_context first runs (so before the first login is read),
//     then once a second.
//
// A lane's NodeImpl has:
//   core::share_gate::Inputs share_gate_inputs()   the gate's inputs, any thread
//   void ask_waited_shares()                       IO thread
//   void share_gate_running()                      IO thread: ShareGateFeed::running()
// and its work source set_work_hold(reason) and set_chain_start_fn(fn), the
// two setters of its JobGate.
//
// These lanes may make the first share of a chain themselves
// (may_start_chain). With a peer connected only a verified share is a best
// share; with no peer the tallest stored head is one, so a node on its own is
// not held. A node that starts with an empty store and dials peers waits for
// the first of them (StartHold): until then it may not start a chain.
// ---------------------------------------------------------------------------

#include <core/log.hpp>
#include <core/netaddress.hpp>
#include <core/share_gate.hpp>
#include <core/uint256.hpp>
#include <pool/job_gate.hpp>
#include <pool/share_download.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/steady_timer.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

namespace pool {

/// One share request, from its send until it has ended: with an empty reply, a
/// timeout or a closed link, or with a reply whose shares have been through
/// the store. The request's callback holds it, then the reply's batch.
struct ShareAsk
{
    NetService peer;
    uint256 hash;
    std::chrono::steady_clock::time_point sent;
};
using ShareAskPtr = std::shared_ptr<const ShareAsk>;

/// The pace of the gate's requests, send to send: the request timeout, which is
/// SHARE_REQUEST_TIMEOUT_SEC (pool/share_download.hpp:65). A failed request
/// counts only when it was sent this long after the last one that counted (at
/// that peer for a claim, at any for a parent), and the gate asks again only
/// this long after the last request for the share was sent. A busy peer
/// answers empty at once: counted each time, a wait would end within seconds.
/// With MAX_EMPTY_RETRIES = 3 it ends after 30 s of empty answers at the
/// earliest, and after 45 s at a silent peer.
inline constexpr std::chrono::seconds kRequestPace{download::SHARE_REQUEST_TIMEOUT_SEC};

/// The start of a node with an empty store: it may not start a chain while it
/// waits for its first dial round, the addresses it dials when
/// start_outbound_connections() returns. It waits until the first of these:
///   - a peer has completed the handshake, dialled or not;
///   - every dial of the round has ended: it failed, or its link is gone;
///   - the store holds a share;
///   - as many times (connect timeout + handshake timeout) as the round has
///     addresses have passed since the first look inside the running
///     io_context: for a dial whose end nobody reports.
/// Then it is over for good: a later dial does not join the round.
/// on() and over(): any thread. The rest: the IO thread, or the start.
class StartHold
{
public:
    using clock = std::chrono::steady_clock;

    bool on() const { return on_.load(); }
    void over() { on_.store(false); }

    /// `dialled`: the round. `per_dial`: the longest a dial and the handshake
    /// on its link may take.
    template <typename AddrsT>
    void begin(const AddrsT& dialled, clock::duration per_dial)
    {
        round_.assign(dialled.begin(), dialled.end());
        limit_ = per_dial * static_cast<clock::duration::rep>(round_.size());
        since_.reset();
        on_.store(!round_.empty());
        if (on())
            LOG_INFO << "[Pool] empty share store: no work until one of " << round_.size()
                     << " dialled peer(s) has answered or all dials have ended, at most "
                     << std::chrono::duration_cast<std::chrono::seconds>(limit_).count() << " s";
    }
    /// The dial of `dialled` (HOST:PORT for a name) is now a link to `endpoint`.
    void linked(const NetService& dialled, const NetService& endpoint)
    {
        if (const auto it = std::find(round_.begin(), round_.end(), dialled); it != round_.end())
            *it = endpoint;
    }
    /// The dial of `addr`, or the link to it, has ended.
    void ended(const NetService& addr)
    {
        const auto it = std::find(round_.begin(), round_.end(), addr);
        if (it == round_.end())
            return;
        round_.erase(it);
        if (round_.empty())
            over();
    }
    /// A look from inside the running io_context.
    void running(clock::time_point now)
    {
        if (!since_)
            since_ = now;
        else if (now - *since_ >= limit_)
            over();
    }

private:
    std::atomic<bool> on_{false};
    std::vector<NetService> round_;        // the dials that have not ended
    clock::duration limit_{};
    std::optional<clock::time_point> since_;
};

/// The threads are those of core::share_gate::ShareRecord; the requests (open,
/// failed, stored, left, ask_again) are the IO thread's. `chain`: the tracker's store of
/// shares, verified or not (contains(), size()), read with the tracker lock
/// held.
class ShareGateFeed
{
public:
    using record_t = core::share_gate::ShareRecord<NetService>;
    using clock = StartHold::clock;
    const record_t& record() const { return record_; }

    /// The gate's inputs for a node that may start a chain, once its start hold
    /// is over. `peers`: the
    /// connected ones. `best_share()`: the node's best share, asked once. Any
    /// thread. With no peer connected a node that stores shares has a best
    /// one, its tallest head at least; best_share_hash() names that one only
    /// while the tracker is free.
    template <typename BestShareFn>
    core::share_gate::Inputs inputs(std::size_t peers, BestShareFn&& best_share) const
    {
        return core::share_gate::read_inputs(
            record_, /*has_share_chain=*/true, /*may_start_chain=*/!start_.on(), peers,
            [&] { return best_share().IsNull() && !(peers == 0 && has_shares_.load(std::memory_order_relaxed)); });
    }

    /// The node has dialled its first round of peers (StartHold::begin). Only a
    /// node with an empty store waits for it.
    template <typename AddrsT>
    void first_round(const AddrsT& dialled, clock::duration per_dial)
    {
        if (!has_shares_.load())
            start_.begin(dialled, per_dial);
    }
    /// The dial of `dialled` is now a link to `endpoint` (connected()).
    void linked(const NetService& dialled, const NetService& endpoint) { start_.linked(dialled, endpoint); }
    /// The dial of `addr` made no link: it failed, or connected() refused it.
    void dial_ended(const NetService& addr) { start_.ended(addr); }
    /// A peer has completed the handshake. Called after named().
    void handshake() { start_.over(); }
    /// A look from inside the running io_context, about once a second.
    void running() { start_.running(now_()); }
    bool starting() const { return start_.on(); }

    /// `peer`'s version message names `best`, a share this node lacks.
    void named(const NetService& peer, const uint256& best) { record_.named(peer, best); }

    /// A request for `hash` goes to `peer`.
    ShareAskPtr open(const NetService& peer, const uint256& hash)
    {
        const auto now = now_();
        std::erase_if(open_, [](const auto& a) { return a.expired(); });
        std::erase_if(sent_, [now](const ShareAsk& s) { return now >= s.sent + kRequestPace; });
        auto ask = std::make_shared<const ShareAsk>(ShareAsk{peer, hash, now});
        open_.push_back(ask);
        sent_.push_back(*ask);
        return ask;
    }

    /// The request ended without the share: an empty reply, a timeout, a closed
    /// link, a reply without it, or a reply dropped before the store. It counts
    /// for the claim of that peer and for a parent wanted of any peer, when it
    /// was sent kRequestPace after the last one that counted there: the lane's
    /// own requests may be faster than the gate's.
    void failed(const ShareAsk& ask)
    {
        const auto now = now_();
        // A request sent within the pace of a counted one has ended by then.
        std::erase_if(counted_, [now](const Counted& c) { return now >= c.sent + 2 * kRequestPace; });
        bool counts = false;
        for (const auto& want : record_.to_ask()) {
            if (want.hash != ask.hash || (want.peer && !(*want.peer == ask.peer)))
                continue;
            const auto last = std::find_if(counted_.begin(), counted_.end(), [&want](const Counted& c) {
                return c.hash == want.hash && c.peer == want.peer;
            });
            if (last == counted_.end())
                counted_.push_back({want.peer, want.hash, ask.sent});
            else if (ask.sent >= last->sent + kRequestPace)
                last->sent = ask.sent;
            else
                continue;
            counts = true;
        }
        if (counts)
            record_.request_failed(ask.peer, ask.hash);
    }

    /// A batch from `from` has been through the store. `added`: the store took
    /// shares of it. `ask`: the request it answers, null for shares nobody
    /// asked for. A reply without the share asked for (or with one that failed
    /// its checks) is a failed request.
    template <typename ChainT>
    void stored(const NetService& from, bool added, const ShareAskPtr& ask, ChainT& chain)
    {
        if (added) {
            set_has_shares(true);
            record_.delivered(from, [&chain](const uint256& h) { return chain.contains(h); });
        }
        if (ask && !chain.contains(ask->hash))
            failed(*ask);
    }

    /// The store was loaded at the start, `verified` of its shares verified.
    template <typename ChainT>
    void loaded(ChainT& chain, std::size_t verified)
    {
        set_has_shares(chain.size() > 0);
        if (chain.size() > verified)
            record_.loaded();
    }

    /// think() has looked at the store and published its best share.
    /// `desired`: the parents it wants. `complete` false: another pass follows.
    template <typename DesiredT, typename ChainT>
    void examined(const DesiredT& desired, bool complete, ChainT& chain)
    {
        set_has_shares(chain.size() > 0);
        record_.examined(desired, complete, [&chain](const uint256& h) { return chain.contains(h); });
    }

    /// The connection to `peer` is gone (after its requests were cancelled).
    void left(const NetService& peer)
    {
        record_.left(peer);
        start_.ended(peer);
        std::erase_if(counted_, [&peer](const Counted& c) { return c.peer && *c.peer == peer; });
    }

    /// Calls ask(peer, hash) for every share still waited for, except one
    /// whose request is in flight or whose answer is on its way to the store,
    /// and one whose last request was sent less than kRequestPace ago (to that
    /// peer for a claim). `peer`: the one that named it; none: any peer.
    template <typename AskFn>
    void ask_again(AskFn&& ask) const
    {
        const auto now = now_();
        const auto sent_lately = [this, now](const record_t::Ask& want) {
            return std::any_of(sent_.begin(), sent_.end(), [&want, now](const ShareAsk& s) {
                return s.hash == want.hash && (!want.peer || *want.peer == s.peer) && now < s.sent + kRequestPace;
            });
        };
        for (const auto& want : record_.to_ask())
            if (!in_flight(want.hash) && !sent_lately(want))
                ask(want.peer, want.hash);
    }

    bool in_flight(const uint256& hash) const
    {
        for (const auto& a : open_)
            if (const auto ask = a.lock(); ask && ask->hash == hash)
                return true;
        return false;
    }

    /// The clock of kRequestPace; a test gives its own. IO thread.
    void set_clock(std::function<clock::time_point()> now) { now_ = std::move(now); }

private:
    // The last failed request that counted for a claim (`peer`) or a parent
    // (none): when it was sent.
    struct Counted {
        std::optional<NetService> peer;
        uint256 hash;
        clock::time_point sent;
    };

    void set_has_shares(bool any)
    {
        has_shares_.store(any, std::memory_order_relaxed);
        if (any)
            start_.over();
    }

    record_t record_;
    StartHold start_;
    std::atomic<bool> has_shares_{false};               // the store holds shares
    std::vector<std::weak_ptr<const ShareAsk>> open_;   // an ended request is an expired pointer
    std::vector<ShareAsk> sent_;                        // the requests of the last kRequestPace
    std::vector<Counted> counted_;                      // at most one per share waited for
    std::function<clock::time_point()> now_ = [] { return clock::now(); };
};

/// The mint's side, asked with the tracker lock held right before a share is
/// made of a solve on a job that builds on `prev`. False: no share of it. A
/// block it solved is not this question: it was submitted before the mint.
inline bool mint_makes_share(const char* log_tag, const uint256& prev, const core::share_gate::Inputs& now)
{
    if (core::share_gate::solve_makes_share(prev.IsNull(), now))
        return true;
    static std::atomic<unsigned> declined{0};
    if (declined.fetch_add(1, std::memory_order_relaxed) % 20 == 0) {
        const auto d = core::share_gate::decide(now);
        LOG_WARNING << "[" << log_tag << "] a solve on no share makes no share: "
                    << (d.hold() ? d.reason : "this node has a best share by now");
    }
    return false;
}

/// One line when this node has made the first share of a chain (`prev` null)
/// beside `unverified` stored shares.
inline void log_chain_start(const char* log_tag, const uint256& prev, std::size_t unverified)
{
    if (prev.IsNull() && unverified > 0)
        LOG_WARNING << "[" << log_tag << "] Starting a share chain of this node: " << unverified
                    << " stored share(s) could not be verified, no peer gave their parents."
                       " They are verified as usual if the parents arrive.";
}

/// One look at the gate: the work source's hold, the sessions of a long hold
/// closed, and the shares still waited for asked for again. `server` may be
/// null (no stratum port). IO thread, about once a second.
template <typename NodeT, typename WorkSourceT, typename ServerT>
void share_gate_step(core::share_gate::HoldWatch& watch, NodeT& node, WorkSourceT& ws, ServerT* server,
                     std::int64_t now_sec)
{
    const auto d = core::share_gate::decide(node.share_gate_inputs());
    if (server)
        core::share_gate::gate_tick(watch, d, now_sec, ws, *server);
    else
        ws.set_work_hold(d.reason);
    if (d.hold())
        node.ask_waited_shares();
}

/// Wires the gate between `node` and its work source: a job on no share is
/// built only while the gate serves such a node, and share_gate_step() runs
/// now and then once a second on `ioc`. `server()`: the stratum server, or
/// null. Call it before `ioc` first runs, and after the node has dialled its
/// first round (start_outbound_connections()). `node` outlives `ioc`'s run.
template <typename NodeT, typename WorkSourceT, typename ServerFn>
void run_share_gate(boost::asio::io_context& ioc, NodeT& node, const std::shared_ptr<WorkSourceT>& ws,
                    ServerFn server)
{
    ws->set_chain_start_fn(
        [&node] { return core::share_gate::solve_makes_share(true, node.share_gate_inputs()); });

    struct Tick : std::enable_shared_from_this<Tick>
    {
        boost::asio::steady_timer timer;
        NodeT& node;
        std::weak_ptr<WorkSourceT> ws;
        ServerFn server;
        core::share_gate::HoldWatch watch;

        Tick(boost::asio::io_context& ioc, NodeT& n, std::weak_ptr<WorkSourceT> w, ServerFn s)
            : timer(ioc), node(n), ws(std::move(w)), server(std::move(s)) {}

        void run()
        {
            const auto source = ws.lock();
            if (!source)
                return;
            timer.expires_after(std::chrono::seconds(1));
            timer.async_wait([self = this->shared_from_this()](const boost::system::error_code& ec) {
                if (ec)
                    return;
                self->node.share_gate_running();
                self->run();
            });
            try {
                share_gate_step(watch, node, *source, server(),
                                std::chrono::duration_cast<std::chrono::seconds>(
                                    std::chrono::steady_clock::now().time_since_epoch()).count());
            } catch (const std::exception& e) {
                LOG_ERROR << "[Pool] share gate: " << e.what();
            }
        }
    };
    std::make_shared<Tick>(ioc, node, ws, std::move(server))->run();
}

} // namespace pool
