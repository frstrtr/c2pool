// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// bip110::coin::UtxoFollower -- keeps c2pool-bip110's own UTXO view on the
// header chain's active chain, block by block. main_bip110.cpp gives it the
// view, the chain, the connect / rollback / re-anchor of the view and the coin
// peer pool's body fetch (UtxoFollowHost); the KATs drive it with fakes.
//
//   - A body (the pool's on_body_in_order) connects only if it is the active
//     chain's block right after the view's best; while the view is empty, an
//     active block at or above tip - kInFlight anchors it (an older one, such
//     as a late catch-up body, does not: it would anchor behind the tip only
//     to be re-anchored). See utxo_connect_gate.
//   - One that does not connect is kept (SideBodies, the last kKeptMax): one
//     of a branch not followed yet, one above a gap, a competing block at or
//     below the view's height. An active block at or below the view's height
//     (the view holds it) and a too-old anchor are not kept.
//   - Kept bodies are offered again after every body, on every header tip
//     change (before anything else: a branch that just became active may
//     extend the view without a rollback) and on each catch-up step; one that
//     is the next block then connects.
//   - Tip change: if the view's best left the active chain, the view is rolled
//     back to the fork, then the kept bodies connect. If the rollback fails
//     (the host's rollback leaves the view as the backing DB had it, nothing
//     half-undone), the view is SUSPENDED -- no connect until it is re-anchored
//     -- and re-anchored at once; a failed re-anchor is retried every
//     kReanchorRetrySec (on_tick and tip changes, with no rollback attempt),
//     whatever the header sync.
//   - A re-anchor keeps the kept bodies at or above the anchor floor; an
//     active one anchors the emptied view at once, else the tip's body is
//     fetched.
//   - An active-chain body the view will not connect (at or below its height,
//     a stale anchor, a kept one dropped past kKeptMax or below the anchor
//     floor) goes to the host's `skipped` (the mempool drops its
//     transactions, which are confirmed).
//   - Catch-up step (the pool driver, every kCoinPoolPollSec, once header sync
//     is caught up):
//       * an empty view: the tip's body is fetched, to anchor the view;
//       * the view's best off the active chain (a view from another branch at
//         start): rolled back, else suspended and re-anchored;
//       * behind the tip by more than kReanchorGap blocks: re-anchored (wiped;
//         the tip's body is fetched to anchor it again): the view would need
//         more than kReanchorGap bodies (up to ~800 kB each under the RDTS cap)
//         and a rollback can never reach below the undo horizon
//         (BIP110_KEEP_DEPTH == kReanchorGap) anyway;
//       * behind, and its best has not moved for kStuckReanchorSec of
//         catch-up rounds (the next block's body did not come; the clock
//         restarts whenever a tick skips the catch-up): an ERROR and a
//         re-anchor at the tip, rather than the serve gate shut until the gap
//         passes kReanchorGap (~48 h);
//       * else the active chain's next kInFlight blocks after the view's best
//         that are not kept are fetched (the pool holds a body that arrives
//         before its parent, at most kCoinPoolMaxBodyGap of them; kInFlight
//         leaves room for the tip's).
//     A block is fetched again only after kRefetchSec.
//   - Headers below the view: while the header chain does not hold the
//     view's best and its tip is below the view's height (the headers are
//     still syncing, e.g. after the header store was cleared), the view is
//     neither rolled back nor re-anchored: it waits, and following resumes
//     once the chain reaches the view's best. headers_reached_view() is the
//     work gate's term for it. Once header sync reports caught up, the wait
//     is bounded, but only while the peers agree: below the view for
//     kBelowViewWaitSec of consecutive caught-up rounds in which the best
//     peer-reported height is below the view's height too
//     (below_view_deadline_counts), the view takes the reorg path (an ERROR,
//     the rollback, else the re-anchor). A WARNING every kBelowViewLogSec
//     meanwhile. A round while header sync is catching up, a round in which
//     a peer reports the view's height or more (or none reports a height),
//     or the view following again, restarts that clock. header_batch_more_follow
//     is main's header-sync term: only a full batch that extended the chain
//     to its last header keeps the sync catching up.
//   - fresh(): the serve gate's view term: the view's best is on the active
//     chain and at most kServeMaxLag blocks below the tip. kServeMaxLag is 0:
//     until the tip block's body is connected the mempool still holds the
//     transactions that block confirmed, so a template on the tip could carry
//     them again. A connect that makes fresh() true (the tip's body, a kept or
//     caught-up body reaching the tip, the first after a re-anchor) calls
//     on_fresh: main bumps the work generation, as the tip header did while
//     the gate was shut, so miners get the populated work.
// IO thread only, except fresh() (it reads only the host's view and chain).

#include "block.hpp"
#include "header_chain.hpp"   // block_hash
#include "utxo_side_bodies.hpp"

#include <core/log.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace bip110::coin {

/// Where a block body stands for the view's connect.
enum class UtxoConnectGate {
    Connect,         // the active chain's next block after the view's best (or the first anchor)
    Below,           // at or below the view's best height
    NotContiguous,   // its parent is not the view's best
    NotActive,       // not the active chain's block at its height
    StaleAnchor,     // the view is empty and the block is below the anchor floor
};

inline const char* utxo_connect_gate_name(UtxoConnectGate g)
{
    switch (g) {
    case UtxoConnectGate::Connect:       return "connect";
    case UtxoConnectGate::Below:         return "at or below the view's best";
    case UtxoConnectGate::NotContiguous: return "non-contiguous";
    case UtxoConnectGate::NotActive:     return "not on the active chain";
    case UtxoConnectGate::StaleAnchor:   return "too old to anchor the view";
    }
    return "?";
}

/// view_best / view_height: the view's best (a null hash: the view is empty);
/// id / prev / height: the block's identity, parent and height; active: the
/// active chain's block at that height (nullopt: none); anchor_floor: the
/// lowest height that may anchor an empty view.
inline UtxoConnectGate utxo_connect_gate(const uint256& view_best, uint32_t view_height,
                                         const uint256& id, const uint256& prev, uint32_t height,
                                         const std::optional<uint256>& active,
                                         uint32_t anchor_floor = 0)
{
    if (!view_best.IsNull()) {
        if (height <= view_height)
            return UtxoConnectGate::Below;
        if (prev != view_best)
            return UtxoConnectGate::NotContiguous;
    } else if (height < anchor_floor) {
        return UtxoConnectGate::StaleAnchor;
    }
    if (!active || *active != id)
        return UtxoConnectGate::NotActive;
    return UtxoConnectGate::Connect;
}

/// The view's best is on the active chain (`active_at`:
/// std::optional<uint256>(uint32_t)) and at most max_lag blocks below the tip.
template <typename ActiveAt>
inline bool utxo_view_fresh(const uint256& view_best, uint32_t view_height, uint32_t tip_height,
                            const ActiveAt& active_at, uint32_t max_lag)
{
    if (view_best.IsNull() || view_height > tip_height || tip_height - view_height > max_lag)
        return false;
    const std::optional<uint256> at = active_at(view_height);
    return at && *at == view_best;
}

/// After a 'headers' batch of `batch_size` headers: whether header sync is
/// still catching up (more headers follow). Only a full batch (2000) whose
/// last header the chain now holds -- the batch extended it -- says so; a full
/// batch that added nothing leaves the caught-up state as it was.
inline bool header_batch_more_follow(size_t batch_size, bool chain_holds_last)
{
    return batch_size >= 2000 && chain_holds_last;
}

/// While header sync is caught up below the view: does the round count
/// toward the view's deadline? Only if a peer reported a height
/// (`peer_best_height` > 0) and the best one is below the view's height too.
inline bool below_view_deadline_counts(uint32_t peer_best_height, uint32_t view_height)
{
    return peer_best_height > 0 && peer_best_height < view_height;
}

/// What the follower needs from main_bip110.cpp.
struct UtxoFollowHost {
    using Clock = std::chrono::steady_clock;

    /// The view's best (hash, height); a null hash: empty.
    std::function<std::pair<uint256, uint32_t>()> view;
    /// The header tip's height; the active chain's block at a height; the
    /// height of a header the chain holds.
    std::function<uint32_t()>                               tip_height;
    std::function<std::optional<uint256>(uint32_t)>         active_at;
    std::function<std::optional<uint32_t>(const uint256&)>  height_of;
    /// Connect a block utxo_connect_gate allows; true if connected.
    std::function<bool(const BlockType&, uint32_t height)>  connect;
    /// After kept bodies were connected (optional): the UTXO-based mempool
    /// passes.
    std::function<void()>                                   after_kept;
    /// A body of the active chain the view will not connect (optional): one
    /// at or below the view's height, a stale anchor, or a kept one dropped
    /// (the oldest past kKeptMax, or below the anchor floor at a re-anchor).
    /// Its transactions are confirmed: the mempool's cleanup.
    std::function<void(const BlockType&)>                   skipped;
    /// A connect made the view fresh (optional): the work bump.
    std::function<void()>                                   on_fresh;
    /// Roll the view back to its fork with the active chain; true if done.
    /// On false the view must be as the backing DB had it before the call
    /// (bip110::coin::reorg_disconnect_or_discard).
    std::function<bool()>                                   rollback;
    /// Wipe the view (the next connect anchors it); true if done.
    std::function<bool()>                                   reanchor;
    /// getdata for these bodies (the coin peer pool's fetch_bodies; optional).
    std::function<void(const std::vector<uint256>&)>       fetch;
    /// The clock (optional; tests drive it).
    std::function<Clock::time_point()>                      now;
    /// The best height the connected peers report (their version height; 0 =
    /// none reported). Optional; unset = 0, so the below-the-view wait never
    /// ends by its deadline.
    std::function<uint32_t()>                               peer_best_height;
};

class UtxoFollower {
public:
    using Clock = UtxoFollowHost::Clock;

    static constexpr size_t   kKeptMax          = 8;
    static constexpr size_t   kInFlight         = 4;
    static constexpr uint32_t kReanchorGap      = 288;
    static constexpr uint32_t kServeMaxLag      = 0;
    static constexpr int64_t  kRefetchSec       = 30;
    static constexpr int64_t  kReanchorRetrySec = 60;
    static constexpr int64_t  kStuckReanchorSec = 20 * 60;
    static constexpr int64_t  kBelowViewWaitSec = 2 * 60 * 60;
    static constexpr int64_t  kBelowViewLogSec  = 5 * 60;

    enum class Step { None, Anchor, Fetch, Rollback, Reanchor, ReanchorFailed };
    struct CatchUp {
        Step                 step{Step::None};
        uint32_t             lag{0};
        std::vector<uint256> fetched;
    };
    enum class TipChange { None, RolledBack, RollbackFailed };

    explicit UtxoFollower(UtxoFollowHost host) : m_host(std::move(host)), m_kept(kKeptMax) {}

    /// A body for the view: connected if the gate allows, else kept (see the
    /// header); then the kept bodies. True if `block` was connected.
    bool on_body(const BlockType& block)
    {
        const Tried r = try_connect(block, /*log_skip=*/true);
        if (!r.connected && !m_suspended && r.known && keep_worthy(r)) {
            if (auto dropped = m_kept.keep(block))
                skip_if_active(*dropped);
        } else if (!r.connected && r.known && r.active) {
            skipped(block);
        }
        connect_kept();
        return r.connected;
    }

    /// The header tip changed: the kept bodies first; then, if the view's
    /// best left the active chain, the rollback to the fork and the kept
    /// bodies again; a failed rollback suspends and re-anchors the view now.
    TipChange on_tip_changed()
    {
        if (m_suspended) {
            // No rollback of a suspended view: only the re-anchor (retried at
            // most every kReanchorRetrySec, so a burst of tip changes wipes the
            // view at most once per kReanchorRetrySec).
            CatchUp ignored;
            reanchor(tip(), "suspended after a failed rollback", ignored, /*error=*/true);
            return m_suspended ? TipChange::RollbackFailed : TipChange::None;
        }
        connect_kept();
        const auto [best, height] = view();
        if (best.IsNull() || on_active(best, height)) {
            reset_below_wait();
            return TipChange::None;
        }
        if (headers_below_view(best, height))
            return TipChange::None;   // wait for the headers to reach the view
        if (m_host.rollback && m_host.rollback()) {
            connect_kept();
            return TipChange::RolledBack;
        }
        m_suspended = true;
        CatchUp ignored;
        // The wipe runs here, on the IO thread inside the header chain's tip
        // callback; it is bounded by the view's size (the coins since its
        // anchor, at most kReanchorGap undo records and retained bodies).
        reanchor(tip(), "a rollback to the fork failed", ignored, /*error=*/true);
        return TipChange::RollbackFailed;
    }

    /// The pool driver's tick: a suspended view's re-anchor (whatever the
    /// header sync), else the catch-up step once header sync is caught up.
    CatchUp on_tick(bool header_sync_caught_up)
    {
        if (m_suspended) {
            // Also during header sync: a suspended view gets no connect, so it
            // is wiped (at most every kReanchorRetrySec) and stays empty until
            // header sync is caught up and the tip's body anchors it.
            reset_stuck();
            CatchUp out;
            out.step = reanchor(tip(), "suspended after a failed rollback", out, true)
                ? Step::Reanchor : Step::ReanchorFailed;
            return out;
        }
        if (!header_sync_caught_up) {
            // The stuck clock counts catch-up rounds only: the first one after
            // header sync gets its fetch before any stuck re-anchor. The
            // below-the-view deadline counts consecutive caught-up rounds only.
            reset_stuck();
            reset_below_clock();
            return CatchUp{};
        }
        return catch_up();
    }

    /// One catch-up step.
    CatchUp catch_up()
    {
        CatchUp out;
        if (m_suspended) {
            out.step = reanchor(tip(), "suspended after a failed rollback", out, true)
                ? Step::Reanchor : Step::ReanchorFailed;
            return out;
        }
        const uint32_t t_h = tip();
        auto [best, height] = view();
        if (best.IsNull()) {
            out.step = Step::Anchor;
            reset_stuck();
            reset_below_wait();
            connect_kept();
            std::tie(best, height) = view();
            if (best.IsNull())
                fetch_heights(t_h, t_h, out);
            return out;
        }
        if (!on_active(best, height)) {
            if (headers_below_view(best, height)) {
                reset_stuck();
                // Header sync is caught up and the chain is still below the
                // view: wait. The deadline counts only while the peers report
                // heights below the view too (a peer at the view's height or
                // above has the headers still to come).
                const auto t = now();
                if (m_below_logged == Clock::time_point{})
                    m_below_logged = t;
                const uint32_t peers = m_host.peer_best_height ? m_host.peer_best_height() : 0;
                const bool counts = below_view_deadline_counts(peers, height);
                if (!counts)
                    m_below_since = Clock::time_point{};
                else if (m_below_since == Clock::time_point{})
                    m_below_since = t;
                const int64_t waited = counts ? secs(t - m_below_since) : 0;
                if (waited < kBelowViewWaitSec) {
                    if (secs(t - m_below_logged) >= kBelowViewLogSec) {
                        m_below_logged = t;
                        LOG_WARNING << "[EMB-BIP110] UTXO view at h=" << height << " still waits: header sync is"
                                    << " caught up at h=" << tip() << ", below it; best peer height=" << peers
                                    << (counts ? ", below it too, for " : ", no deadline")
                                    << (counts ? std::to_string(waited) + "s" : std::string());
                    }
                    return out;   // wait for the headers to reach the view
                }
                LOG_ERROR << "[EMB-BIP110] UTXO view at h=" << height << ": header sync caught up at h=" << tip()
                          << " and every peer below it (best peer height=" << peers << ") for " << waited
                          << "s; the view takes the reorg path";
                reset_below_clock();
            }
            if (m_host.rollback && m_host.rollback()) {
                out.step = Step::Rollback;
                connect_kept();
                return out;
            }
            m_suspended = true;
            out.step = reanchor(t_h, "its best is off the active chain", out, true)
                ? Step::Reanchor : Step::ReanchorFailed;
            return out;
        }
        reset_below_wait();   // on the active chain: following
        if (height >= t_h) {
            reset_stuck();
            return out;
        }
        out.lag = t_h - height;
        if (out.lag > kReanchorGap) {
            out.step = reanchor(t_h, "too far behind the tip", out, false) ? Step::Reanchor
                                                                           : Step::ReanchorFailed;
            return out;
        }
        const auto t = now();
        if (best != m_stuck_best) {
            m_stuck_best = best;
            m_stuck_since = t;
        } else if (secs(t - m_stuck_since) >= kStuckReanchorSec) {
            LOG_ERROR << "[EMB-BIP110] UTXO view stuck at h=" << height << ": the body of block "
                      << (height + 1) << " has not come for " << secs(t - m_stuck_since)
                      << "s (" << out.lag << " behind the tip)";
            out.step = reanchor(t_h, "the next block's body is missing", out, true)
                ? Step::Reanchor : Step::ReanchorFailed;
            return out;
        }
        out.step = Step::Fetch;
        connect_kept();
        std::tie(best, height) = view();
        if (best.IsNull() || height >= t_h)
            return out;
        const uint64_t last = std::min<uint64_t>(t_h, static_cast<uint64_t>(height) + kInFlight);
        fetch_heights(height + 1, static_cast<uint32_t>(last), out);
        return out;
    }

    /// The serve gate's view term (any thread).
    bool fresh() const
    {
        const auto [best, height] = view();
        return utxo_view_fresh(best, height, tip(),
                               [this](uint32_t h) { return active_at(h); }, kServeMaxLag);
    }

    /// The work gate's view term (any thread, like fresh()): the header chain
    /// has reached the view -- an empty view, or a tip at or above the view's
    /// height. While it is false the headers are behind the view (syncing).
    bool headers_reached_view() const
    {
        const auto [best, height] = view();
        return best.IsNull() || tip() >= height;
    }

    size_t kept() const { return m_kept.size(); }
    bool keeps(const uint256& id) const { return m_kept.holds(id); }
    /// No connect until a re-anchor (a rollback failed).
    bool suspended() const { return m_suspended; }

private:
    struct Tried {
        UtxoConnectGate gate{UtxoConnectGate::NotActive};
        bool            connected{false};
        bool            known{false};    // its header is in the chain
        bool            active{false};   // it is the active chain's block at its height
    };

    Clock::time_point now() const { return m_host.now ? m_host.now() : Clock::now(); }

    static int64_t secs(Clock::duration d)
    {
        return static_cast<int64_t>(std::chrono::duration_cast<std::chrono::seconds>(d).count());
    }

    std::pair<uint256, uint32_t> view() const
    {
        return m_host.view ? m_host.view() : std::pair<uint256, uint32_t>{};
    }

    uint32_t tip() const { return m_host.tip_height ? m_host.tip_height() : 0; }

    std::optional<uint256> active_at(uint32_t h) const
    {
        return m_host.active_at ? m_host.active_at(h) : std::nullopt;
    }

    /// The headers are below the view: the chain does not hold the view's
    /// best and its tip is below the view's height. A view whose best the
    /// chain holds off its active branch, or whose height the tip has
    /// reached on another block, is a reorg (rolled back as before).
    bool headers_below_view(const uint256& best, uint32_t height)
    {
        const bool unknown = !m_host.height_of || !m_host.height_of(best).has_value();
        const uint32_t t = tip();
        if (!unknown || t >= height) {
            reset_below_wait();
            return false;
        }
        if (!m_waiting_logged) {
            m_waiting_logged = true;
            LOG_INFO << "[EMB-BIP110] UTXO view at h=" << height << " waits for the header chain (at h="
                     << t << ") to reach it: no rollback, no re-anchor meanwhile";
        }
        return true;
    }

    bool on_active(const uint256& best, uint32_t height) const
    {
        const auto at = active_at(height);
        return at && *at == best;
    }

    void skipped(const BlockType& block) const
    {
        if (m_host.skipped)
            m_host.skipped(block);
    }

    /// A dropped kept body: skipped() if it is on the active chain.
    void skip_if_active(const BlockType& block) const
    {
        const uint256 id = block_hash(block);
        const auto h = m_host.height_of ? m_host.height_of(id) : std::nullopt;
        if (h && on_active(id, *h))
            skipped(block);
    }

    static bool keep_worthy(const Tried& r)
    {
        switch (r.gate) {
        case UtxoConnectGate::NotContiguous:
        case UtxoConnectGate::NotActive:
            return true;
        case UtxoConnectGate::Below:
            return !r.active;   // a competing block; the active one is in the view
        case UtxoConnectGate::StaleAnchor:
        case UtxoConnectGate::Connect:
            return false;
        }
        return false;
    }

    static uint32_t anchor_floor(uint32_t tip_h)
    {
        return tip_h > kInFlight ? tip_h - static_cast<uint32_t>(kInFlight) : 0;
    }

    void reset_stuck()
    {
        m_stuck_best.SetNull();
        m_stuck_since = Clock::time_point{};
    }

    /// The below-the-view deadline's clock (consecutive caught-up rounds).
    void reset_below_clock()
    {
        m_below_since = Clock::time_point{};
        m_below_logged = Clock::time_point{};
    }

    /// The view follows again: a later wait starts afresh and logs again.
    void reset_below_wait()
    {
        m_waiting_logged = false;
        reset_below_clock();
    }

    Tried try_connect(const BlockType& block, bool log_skip)
    {
        Tried r;
        if (m_suspended)
            return r;
        const uint256 id = block_hash(block);
        const auto height = m_host.height_of ? m_host.height_of(id) : std::nullopt;
        if (!height)
            return r;   // header sync lagging
        r.known = true;
        const auto at = active_at(*height);
        r.active = at && *at == id;
        const auto [best, best_height] = view();
        r.gate = utxo_connect_gate(best, best_height, id, block.m_previous_block, *height, at,
                                   anchor_floor(tip()));
        if (r.gate != UtxoConnectGate::Connect) {
            if (log_skip && r.gate != UtxoConnectGate::Below)
                LOG_INFO << "[EMB-BIP110] utxo-connect deferred (" << utxo_connect_gate_name(r.gate)
                         << ") h=" << *height << " hash=" << id.GetHex().substr(0, 16)
                         << " view_best=" << best.GetHex().substr(0, 16) << " h=" << best_height;
            return r;
        }
        const bool fresh_before = fresh();
        r.connected = m_host.connect && m_host.connect(block, *height);
        if (r.connected && !fresh_before && fresh() && m_host.on_fresh)
            m_host.on_fresh();
        return r;
    }

    void connect_kept()
    {
        if (m_suspended)
            return;
        const size_t n = m_kept.connect_ready(
            [this](const BlockType& b) { return try_connect(b, /*log_skip=*/false).connected; });
        if (n > 0 && m_host.after_kept)
            m_host.after_kept();
    }

    /// Fetch the active chain's blocks [from, to] that are not kept and not
    /// asked within kRefetchSec.
    void fetch_heights(uint32_t from, uint32_t to, CatchUp& out)
    {
        const auto t = now();
        for (auto it = m_asked.begin(); it != m_asked.end();)
            it = secs(t - it->second) >= kRefetchSec ? m_asked.erase(it) : std::next(it);
        for (uint64_t h = from; h <= to; ++h) {
            const auto id = active_at(static_cast<uint32_t>(h));
            if (!id)
                break;
            if (m_kept.holds(*id) || m_asked.count(*id))
                continue;
            m_asked[*id] = t;
            out.fetched.push_back(*id);
        }
        if (!out.fetched.empty() && m_host.fetch)
            m_host.fetch(out.fetched);
    }

    /// Wipe the view and fetch the tip's body to anchor it again; a failure
    /// is retried after kReanchorRetrySec. error: log as an ERROR.
    bool reanchor(uint32_t tip_h, const char* why, CatchUp& out, bool error)
    {
        const auto t = now();
        if (m_last_reanchor_fail != Clock::time_point{}
            && secs(t - m_last_reanchor_fail) < kReanchorRetrySec)
            return false;
        const auto [best, height] = view();
        if (error)
            LOG_ERROR << "[EMB-BIP110] UTXO view re-anchor: " << why << " (view h=" << height
                      << " " << best.GetHex().substr(0, 16) << ", tip h=" << tip_h << ")";
        else
            LOG_WARNING << "[EMB-BIP110] UTXO view re-anchor: " << why << " (view h=" << height
                        << " " << best.GetHex().substr(0, 16) << ", tip h=" << tip_h << ")";
        if (!m_host.reanchor || !m_host.reanchor()) {
            m_last_reanchor_fail = t;
            LOG_ERROR << "[EMB-BIP110] UTXO view re-anchor failed; retried in "
                      << kReanchorRetrySec << "s" << (m_suspended ? " (no connect until then)" : "");
            return false;
        }
        m_suspended = false;
        m_last_reanchor_fail = Clock::time_point{};
        // Kept bodies at or above the anchor floor stay: an active one anchors
        // the emptied view at once (no wait for the tip's body); the rest go.
        const uint32_t floor = anchor_floor(tip_h);
        m_kept.retain([this, floor](const BlockType& b) {
            const auto h = m_host.height_of ? m_host.height_of(block_hash(b)) : std::nullopt;
            return h && *h >= floor;
        }, [this](const BlockType& b) { skip_if_active(b); });
        m_asked.clear();
        reset_stuck();
        connect_kept();
        if (view().first.IsNull())
            fetch_heights(tip_h, tip_h, out);
        return true;
    }

    UtxoFollowHost                       m_host;
    SideBodies                           m_kept;
    std::map<uint256, Clock::time_point> m_asked;
    Clock::time_point                    m_last_reanchor_fail{};
    bool                                 m_suspended{false};
    bool                                 m_waiting_logged{false};
    Clock::time_point                    m_below_since{};    // caught up and still below the view since
    Clock::time_point                    m_below_logged{};
    uint256                              m_stuck_best;
    Clock::time_point                    m_stuck_since{};
};

} // namespace bip110::coin
