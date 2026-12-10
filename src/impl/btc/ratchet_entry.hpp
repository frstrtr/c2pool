#pragma once

// The one stepping entry of the share-version ratchet (AutoRatchet).
//
// The ratchet is stepped only at the node's best share, read under the
// tracker guard the caller holds, as the reference steps it only at the
// node's current best (p2pool work.py: the best-change tick, the new-work
// prewarm and get_work). No step takes a share its caller names: a job built
// on an older share, a job on a branch the best has left, a historical share
// and a submit never feed the ratchet, so its ACTIVATED confirmation count
// follows the best's height samples alone.
//
// Callers:
//   - the job builds (PPLNS map, V35 outputs, share fields): step(guard) with
//     the guard they already hold, taking the returned {mint, vote} pair;
//   - the submit: no call; it mints with the pair frozen on the job when the
//     job was built;
//   - the node's share-chain sample hook (the best changed, or a clean pass
//     dropped tails): tick(). A tick the tracker lock refuses is kept
//     pending and retried (defer) until a step takes it;
//   - the dashboard: read(), which steps nothing.
//
// Lock order: the tracker lock, then the ratchet's own lock, then this
// entry's last-pair lock (a leaf). Nothing the ratchet runs under its lock
// (the mint-version callback) takes the tracker.

#include "auto_ratchet.hpp"

#include <core/uint256.hpp>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <utility>

namespace btc {

template <class NodeT>
class RatchetEntry : public std::enable_shared_from_this<RatchetEntry<NodeT>>
{
public:
    using Guard = typename NodeT::TrackerReadGuard;
    using Pair = std::pair<int64_t, int64_t>;   // {mint version, vote}
    /// Runs the given retry later, on a thread that holds no tracker lock
    /// (main_btc: a short timer on the node's io_context).
    using Defer = std::function<void(std::function<void()>)>;

    /// Hold it in a std::shared_ptr: a deferred retry keeps a weak reference.
    RatchetEntry(NodeT& node, std::shared_ptr<AutoRatchet> ratchet, Defer defer = {})
        : node_(node), ratchet_(std::move(ratchet)), defer_(std::move(defer)),
          last_{ratchet_->mint_version_peek(), ratchet_->target_version()}
    {
    }

    /// Steps the ratchet at the node's best share, read under `guard`, and
    /// returns {mint, vote}. A failed guard steps nothing and gets the last
    /// pair: best_share_hash() on a failed guard answers the published best,
    /// read with no lock held, which is not a best read under the guard.
    Pair step(Guard& guard)
    {
        if (!guard)
            return read();
        const uint256 best = node_.best_share_hash(guard);
        const Pair p = ratchet_->get_share_version(*guard, best);
        pending_.store(false, std::memory_order_relaxed);   // this step took any sample owed
        {
            std::lock_guard<std::mutex> lk(last_mu_);
            last_ = p;
        }
        return p;
    }

    /// A sample with no job: steps at the best if the tracker is free now.
    /// A busy tracker leaves the sample pending: the next step takes it (a
    /// job's, the next tick's, or the deferred retry's). A late sample sees
    /// the depth of that later moment, so a skipped one can only delay the
    /// count, never add to it.
    bool tick()
    {
        auto guard = node_.read_tracker();
        if (!guard) {
            if (!pending_.exchange(true, std::memory_order_relaxed))
                arm_retry();
            return false;
        }
        step(guard);
        return true;
    }

    /// The last pair a step returned (before any step: what the loaded state
    /// mints, and the vote). Steps nothing.
    Pair read() const
    {
        std::lock_guard<std::mutex> lk(last_mu_);
        return last_;
    }

    /// A sample is owed: a tick met a busy tracker and no step took it yet.
    bool pending() const { return pending_.load(std::memory_order_relaxed); }

    AutoRatchet& ratchet() { return *ratchet_; }

private:
    void arm_retry()
    {
        if (!defer_)
            return;   // no scheduler: the next tick or job step takes it
        std::weak_ptr<RatchetEntry> self = this->weak_from_this();
        defer_([self]() {
            if (auto entry = self.lock())
                entry->retry();
        });
    }

    // The deferred retry: once per arm, until a step takes the owed sample.
    void retry()
    {
        if (!pending_.load(std::memory_order_relaxed))
            return;   // a step since the tick took it
        auto guard = node_.read_tracker();
        if (!guard) {
            arm_retry();   // still busy: again later
            return;
        }
        step(guard);
    }

    NodeT& node_;
    std::shared_ptr<AutoRatchet> ratchet_;
    Defer defer_;
    std::atomic<bool> pending_{false};
    mutable std::mutex last_mu_;
    Pair last_;
};

} // namespace btc
