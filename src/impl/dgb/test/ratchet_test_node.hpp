// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
// ---------------------------------------------------------------------------
// A stand-in for the part of dgb::NodeImpl the share-version policy uses
// (dgb::DgbVersionPolicy::step_at_best / tick / after_clean_pass,
// dgb::chain_ratchet_samples):
//   read_tracker()             a guard over `tracker`: a shared try-lock of
//                              `mu`, falsy while `busy` (the tracker held by
//                              another thread) or while a writer waits;
//   best_share_hash(guard)     the node's best, read under the guard (ZERO
//                              for a failed guard), as NodeImpl's;
//   best_share_hash()          the best the jobs build on (the stratum
//                              best-share cell), read without the guard;
//   set_on_clean_pass(fn)      the node's clean-pass hook.
// A test changes the tracker and `best` under write_lock(), as think() and
// clean_tracker() do under the exclusive tracker lock.
// ---------------------------------------------------------------------------

#include <impl/dgb/share_tracker.hpp>
#include <core/uint256.hpp>

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <shared_mutex>
#include <utility>

namespace dgb_test {

struct RatchetTestNode
{
    class Guard
    {
        std::shared_lock<std::shared_mutex> lock_;
        dgb::ShareTracker& tracker_;
        bool ok_;

    public:
        Guard(std::shared_mutex& m, dgb::ShareTracker& t, bool busy)
            : lock_(m, std::defer_lock), tracker_(t)
        {
            ok_ = !busy && lock_.try_lock();
        }
        Guard(Guard&&) = default;
        explicit operator bool() const { return ok_; }
        bool guards(const dgb::ShareTracker& t) const { return ok_ && &tracker_ == &t; }
        dgb::ShareTracker& operator*() { return tracker_; }
        dgb::ShareTracker* operator->() { return &tracker_; }
    };

    explicit RatchetTestNode(dgb::ShareTracker& t) : tracker(t) {}

    Guard read_tracker() { return Guard(mu, tracker, busy.load() || writers.load() > 0); }

    /// The exclusive lock. A shared try-lock fails while a writer waits, so
    /// readers that follow each other cannot keep a writer out.
    std::unique_lock<std::shared_mutex> write_lock()
    {
        writers.fetch_add(1);
        std::unique_lock<std::shared_mutex> l(mu);
        writers.fetch_sub(1);
        return l;
    }
    uint256 best_share_hash(const Guard& g) const { return g.guards(tracker) ? best : uint256::ZERO; }
    uint256 best_share_hash() const
    {
        std::lock_guard<std::mutex> l(cell_mu);
        return published;
    }
    void publish(const uint256& h)
    {
        std::lock_guard<std::mutex> l(cell_mu);
        published = h;
    }
    void set_on_clean_pass(std::function<void(bool)> fn) { on_clean_pass = std::move(fn); }

    /// Sets the best under the exclusive lock (think()).
    void set_best(const uint256& h)
    {
        auto l = write_lock();
        best = h;
    }

    dgb::ShareTracker& tracker;
    std::shared_mutex mu;
    uint256 best;                       // under mu
    mutable std::mutex cell_mu;
    uint256 published;                  // under cell_mu
    std::atomic<bool> busy{false};
    std::atomic<int> writers{0};
    std::function<void(bool)> on_clean_pass;
};

/// One step of `policy` at `best` as the node's best (a single-threaded
/// test; the entry reads the best under the node's guard).
template <typename PolicyT>
std::pair<int64_t, int64_t> step_with_best(PolicyT& policy, dgb::ShareTracker& tracker, const uint256& best)
{
    RatchetTestNode node(tracker);
    node.set_best(best);
    auto guard = node.read_tracker();
    return policy.step_at_best(node, guard);
}

} // namespace dgb_test
