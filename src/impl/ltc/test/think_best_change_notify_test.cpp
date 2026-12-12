// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The LTC think/clean cycles tell the miners about every best-share change,
// once (rides share_test).
//
// Driven on a REAL ltc::NodeImpl with its real compute thread (m_think_pool)
// and a test-owned io_context standing in for the io thread: run_think() and
// clean_tracker() post their compute phase to the compute thread, which posts
// the IO-phase epilogue to the io_context; the test runs that io_context until
// the pipeline is idle. The sharechain is a hand-built verified trunk, so the
// REAL ShareTracker::think() elects its tip.
//
//   - clean_tracker() runs think() twice. Step 1 set the best share silently
//     and Step 4 compared its own result against Step 1's, so a best share
//     Step 1 moved never reached m_on_best_share_changed: no work refresh,
//     miners kept the old prev_share_hash (stale work, the #854 class).
//     RED before: zero notifications for a moved tip.
//   - A run_think() that finds a cycle in flight was dropped. The flag stays
//     set after the compute thread released the tracker lock, until the
//     epilogue runs. A run_think() skipped in that window is served by one
//     think posted from the epilogue, and a share minted in the window is
//     elected. The window tests mint on the io thread, as the stratum path
//     does (notify_local_share -> kick_think -> run_think inline, skipped):
//     a handler queued on the io_context ahead of the cycle's epilogue.
//   - A mint on a foreign thread (the HTTP JSON-RPC path) posts its kick to
//     the io_context, behind the cycle's epilogue; that share is elected too.
//   - The think path: a best change made by run_think() is notified exactly
//     once, and a cycle that changes nothing notifies nothing (GREEN before
//     and after; it pins that the fixes add no spurious refresh).
//   - The think watchdog is log-only. A cycle wedged under the tracker lock
//     past the overdue mark keeps the slot: no second cycle is dispatched
//     over it, so its release cannot clear a newer cycle's slot and its IO
//     phase cannot run while a newer cycle holds the tracker lock. RED
//     when the fire frees the slot: the next run_think() is dispatched. A
//     cycle that stays overdue is reported once per period.
//   - A clean_tracker() that loses the slot to a think is owed: the think's
//     epilogue runs one clean (for any number of lost attempts), inline,
//     ahead of every run_think() queued on the io thread; its work is done
//     on the compute thread. RED when a lost clean is dropped.
//   - A dispatch that throws after the slot was taken gives the slot back,
//     and an owed clean whose dispatch throws does not cancel the owed think.
//   - Peers learn a best share moved by a clean the way they learn one moved
//     by a think: the clean's IO phase re-pushes the head walk
//     (readvertise_best_share) to a connected peer, here a real loopback
//     socket. RED before: nothing reached the peer.
//   - Peers before miners: on a best change the head walk is on the peer's
//     socket before the work refresh runs, in the think and in the clean IO
//     phase (the oracle's watcher order: the P2P broadcast is registered at
//     P2P start, p2pool node.py:240 / main.py:376, ahead of the
//     WorkerBridge's new_work_event trigger, work.py:1099 / main.py:523).
//     The refresh callback reads the peer's socket: RED before, it ran first
//     and the peer had nothing. (The head walk is the first packet on an
//     idle socket here; behind a queued packet it is queued, not yet sent.)
//   - The push is advertise-only: when it throws (a throwing clock seam),
//     the work refresh after it still runs.
//
// Folded into the EXISTING allowlisted `share_test` target (the #769 trap).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <ctime>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <source_location>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <core/netaddress.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/node.hpp>
#include <impl/ltc/share.hpp>

#include "think_pipeline_settle.hpp"

namespace {

using ltc_test::settle;

uint256 H(uint64_t n) { return uint256(0x100000 + n); }

constexpr uint32_t kBits      = 0x1e0fffff;   // uniform per-share work
constexpr uint32_t kBlockBits = 0x1b0fffff;   // the LTC block target (header bits)

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// The default ltc::NodeImpl ctor opens no LevelDB and starts no timers; the
// io_context is the test's, so the cycles' epilogues run when the test says.
struct ThinkNode : public ltc::NodeImpl
{
    explicit ThinkNode(boost::asio::io_context& ioc) : ltc::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_context = &ioc;
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    // Runs just before a cycle is posted to the compute thread (io thread);
    // a test makes a dispatch throw from it.
    std::function<void(bool clean)> on_dispatch;
    void before_cycle_dispatch(bool clean) override
    {
        if (on_dispatch)
            on_dispatch(clean);
    }

    using ltc::NodeImpl::m_tracker;
    using ltc::NodeImpl::m_best_share_hash;
    using ltc::NodeImpl::m_think_running;
    using ltc::NodeImpl::m_clean_running;
    using ltc::NodeImpl::m_rethink_pending;
    using ltc::NodeImpl::m_think_generation;
    using ltc::NodeImpl::m_clean_owed;
    using ltc::NodeImpl::m_think_watchdog_timeout;
    using ltc::NodeImpl::m_think_watchdog_fired;
    using ltc::NodeImpl::m_think_deadline_ns;
    using ltc::NodeImpl::m_peers;

    /// While set, the clock seam throws: readvertise_best_share() reads it
    /// before its send loop, so the push to the peers throws.
    std::atomic<bool> clock_throws{false};
    std::chrono::steady_clock::time_point reject_mark_now() const override
    {
        if (clock_throws.load())
            throw std::runtime_error("clock seam");
        return ltc::NodeImpl::reject_mark_now();
    }

    /// A verified share on `prev` (the caller holds the tracker lock, or no
    /// cycle is running).
    void add_verified(const uint256& h, const uint256& prev)
    {
        const auto now = static_cast<uint32_t>(std::time(nullptr));
        auto* sh = new ltc::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = 36;
        sh->m_bits = kBits;
        sh->m_max_bits = kBits;
        sh->m_timestamp = now;
        sh->m_min_header.m_bits = kBlockBits;
        sh->m_min_header.m_timestamp = now;
        ltc::ShareType st;
        st = sh;
        m_tracker.add(st);
        m_tracker.chain.get_index(h)->time_seen = now;
        m_tracker.verified.add(m_tracker.chain.get_share(h));
    }

    /// A rooted verified trunk H(1)..H(n); returns its tip.
    uint256 build_trunk(int n)
    {
        uint256 prev;
        for (int i = 1; i <= n; ++i) {
            add_verified(H(i), prev);
            prev = H(i);
        }
        return prev;
    }

    uint256 best_locked()
    {
        std::shared_lock<std::shared_mutex> lk(tracker_mutex());
        return m_best_share_hash;
    }
};

// Wait (bounded) until `pred` holds, without running the io_context.
template <typename Pred>
bool wait_for(Pred pred)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (!pred()) {
        if (std::chrono::steady_clock::now() > deadline)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

struct Fixture {
    boost::asio::io_context ioc;        // outlives the node (declared first)
    std::unique_ptr<ThinkNode> node = std::make_unique<ThinkNode>(ioc);
    std::atomic<int> notified{0};
    Fixture()
    {
        node->set_on_best_share_changed([this] { notified.fetch_add(1); });
    }
};

} // namespace

// ── clean_tracker: a best share moved by Step 1 is notified ────────────────

// The node's best share is H(11); H(12) has joined the chain on top of it and
// no think has elected it yet. The periodic clean's Step 1 think() elects
// H(12), Step 4 re-elects H(12). The miners must hear about H(12) once.
TEST(LtcThinkBestChangeNotify, CleanStep1MoveNotifiesOnce)
{
    QuietLog quiet;
    Fixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->m_best_share_hash = H(11);

    f.node->clean_tracker();
    ASSERT_TRUE(settle(*f.node, f.ioc));

    EXPECT_EQ(f.node->best_locked(), tip) << "clean's think() elects the new tip";
    EXPECT_EQ(f.notified.load(), 1)
        << "a best share moved by clean_tracker Step 1 must fire m_on_best_share_changed "
           "exactly once (it fired 0 times: Step 4 compared against Step 1's own result)";

    // A clean that moves nothing notifies nothing.
    f.node->clean_tracker();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), tip);
    EXPECT_EQ(f.notified.load(), 1) << "no change, no work refresh";
}

// The first election of a node (null -> tip) made by a clean is a change too.
TEST(LtcThinkBestChangeNotify, CleanFirstElectionNotifiesOnce)
{
    QuietLog quiet;
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);

    f.node->clean_tracker();
    ASSERT_TRUE(settle(*f.node, f.ioc));

    EXPECT_EQ(f.node->best_locked(), tip);
    EXPECT_EQ(f.notified.load(), 1);
}

// A throwing work refresh in the clean epilogue must not leave the think slot
// held: the next run_think() still runs.
TEST(LtcThinkBestChangeNotify, CleanEpilogueThrowReleasesTheSlot)
{
    QuietLog quiet;
    Fixture f;
    std::atomic<int> threw{0};
    f.node->set_on_best_share_changed([&] {
        threw.fetch_add(1);
        throw std::runtime_error("work refresh failed");
    });
    f.node->build_trunk(10);

    f.node->clean_tracker();
    ASSERT_TRUE(settle(*f.node, f.ioc)) << "the slot stayed held after the epilogue threw";
    EXPECT_EQ(threw.load(), 1);
    EXPECT_FALSE(f.node->m_think_running.load());
    EXPECT_FALSE(f.node->m_clean_running.load());

    const auto gen = f.node->m_think_generation.load();
    f.node->run_think();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->m_think_generation.load(), gen + 1) << "run_think() ran after the throw";
}

// ── the think path: one notification per change ─────────────────────────────

TEST(LtcThinkBestChangeNotify, RunThinkMoveNotifiesOnceAndNoChangeNotifiesNothing)
{
    QuietLog quiet;
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);

    f.node->run_think();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), tip);
    EXPECT_EQ(f.notified.load(), 1);

    f.node->run_think();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.notified.load(), 1) << "an unchanged best share is not re-notified";

    // A new share on the tip, then a think: one more notification.
    {
        std::unique_lock<std::shared_mutex> lk(f.node->tracker_mutex());
        f.node->add_verified(H(11), tip);
    }
    f.node->run_think();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), H(11));
    EXPECT_EQ(f.notified.load(), 2);
}

// ── a run_think() skipped while a cycle is in flight runs once afterwards ──

// Three requests land while the first cycle holds the slot: exactly one more
// think runs for all of them (think() is a full re-election), not zero, not
// three.
TEST(LtcThinkBestChangeNotify, SkippedRunThinkRunsExactlyOnceAfterTheCycle)
{
    QuietLog quiet;
    Fixture f;
    f.node->build_trunk(10);
    const auto gen0 = f.node->m_think_generation.load();

    f.node->run_think();                 // owns the slot until its epilogue runs
    ASSERT_TRUE(f.node->m_think_running.load());
    f.node->run_think();                 // skipped
    f.node->run_think();                 // skipped
    f.node->run_think();                 // skipped
    ASSERT_TRUE(settle(*f.node, f.ioc));

    EXPECT_EQ(f.node->m_think_generation.load(), gen0 + 2)
        << "the skipped run_think() requests must be served by exactly one more think "
           "(it was dropped: 1 cycle ran)";
    EXPECT_FALSE(f.node->m_think_running.load());

    // Nothing is owed any more: an idle node runs nothing on its own.
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->m_think_generation.load(), gen0 + 2);
}

namespace {

// A local mint in the window, made the way the stratum path makes it: a
// handler on the io thread (notify_local_share -> kick_think -> run_think
// inline). It is queued while the cycle is held in the locked-best hook
// (compute thread, tracker lock held); it is ahead of the cycle's epilogue;
// it then blocks on the tracker lock until the compute phase releases it.
// Settles the pipeline; false if the handler did not run to its end.
bool mint_on_the_io_thread_in_the_window(ThinkNode& node, boost::asio::io_context& ioc,
                                         const uint256& tip, std::atomic<bool>& go)
{
    std::atomic<bool> minted{false};
    boost::asio::post(ioc, [&] {
        {
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
            node.add_verified(H(11), tip);
        }
        ASSERT_TRUE(node.m_think_running.load()) << "the epilogue must not have run yet";
        ASSERT_FALSE(node.m_rethink_pending.load());
        node.notify_local_share(H(11));   // the mint path's tail
        EXPECT_TRUE(node.m_rethink_pending.load())
            << "the mint's run_think() was not skipped and recorded: the window was not hit";
        minted = true;
    });
    go = true;   // the cycle goes on; its epilogue is queued behind the mint
    const ::testing::AssertionResult settled = settle(node, ioc);
    EXPECT_TRUE(settled);
    return settled && minted.load();
}

// The same mint on a foreign thread (the HTTP JSON-RPC path, mining.submit):
// the kick is posted to the io_context. Whether it runs before or after the
// cycle's epilogue is not fixed; either order elects the minted share.
void mint_on_a_foreign_thread_in_the_window(ThinkNode& node, const uint256& tip)
{
    std::thread http([&] {
        {
            // Blocks until the cycle's compute phase releases the lock; its
            // epilogue is then queued on the io_context, not run.
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
            node.add_verified(H(11), tip);
        }
        node.notify_local_share(H(11));
    });
    http.join();
    // Nothing has run the io_context yet: the epilogue and the kick wait there.
    EXPECT_TRUE(node.m_think_running.load()) << "the epilogue must not have run yet";
    EXPECT_EQ(node.think_kicks_posted_count(), 1u) << "a foreign thread's kick is posted";
}

} // namespace

// The production window: the compute thread has elected and released the
// tracker lock, the epilogue has not run yet, and a local share is minted on
// the new tip; its run_think() is skipped (the slot is held). The minted
// share must become the best share and the miners must hear about it.
TEST(LtcThinkBestChangeNotify, ShareMintedBetweenLockReleaseAndEpilogueIsElected)
{
    QuietLog quiet;
    std::atomic<int> decided{0};
    std::atomic<bool> go{false};   // outlive the node: its hook reads them
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    f.node->set_locked_best_hook([&](ltc::ShareTracker&, const uint256&) {
        decided.fetch_add(1);
        (void)wait_for([&] { return go.load(); });   // no epilogue is posted until go
    });

    f.node->run_think();
    ASSERT_TRUE(wait_for([&] { return decided.load() >= 1; })) << "cycle 1 never decided";
    ASSERT_TRUE(mint_on_the_io_thread_in_the_window(*f.node, f.ioc, tip, go));

    EXPECT_EQ(f.node->think_kicks_posted_count(), 0u) << "on the io thread the kick runs inline";
    EXPECT_EQ(f.node->best_locked(), H(11))
        << "the share minted in the window was never elected (its run_think was dropped)";
    EXPECT_EQ(f.notified.load(), 2) << "null -> H(10), then H(10) -> H(11)";
}

// The window on the HTTP path: the posted kick elects the minted share.
TEST(LtcThinkBestChangeNotify, ShareMintedOnTheHttpThreadInTheWindowIsElected)
{
    QuietLog quiet;
    std::atomic<int> decided{0};   // outlives the node: its hook reads it
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    f.node->set_locked_best_hook([&](ltc::ShareTracker&, const uint256&) { decided.fetch_add(1); });

    f.node->run_think();
    ASSERT_TRUE(wait_for([&] { return decided.load() >= 1; })) << "cycle 1 never decided";
    mint_on_a_foreign_thread_in_the_window(*f.node, tip);

    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), H(11)) << "the posted kick never elected the minted share";
    EXPECT_EQ(f.notified.load(), 2);
}

// A clean cycle holds the think slot too: a run_think() skipped during it is
// served when the clean releases.
TEST(LtcThinkBestChangeNotify, RunThinkSkippedDuringCleanRunsAfterIt)
{
    QuietLog quiet;
    std::atomic<int> decided{0};
    std::atomic<bool> go{false};   // outlive the node: its hook reads them
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    f.node->set_locked_best_hook([&](ltc::ShareTracker&, const uint256&) {
        // Step 4's publish is the clean's last decision under the lock: hold
        // the clean there only.
        if (decided.fetch_add(1) + 1 >= 2)
            (void)wait_for([&] { return go.load(); });
    });

    f.node->clean_tracker();
    ASSERT_TRUE(wait_for([&] { return decided.load() >= 2; })) << "clean never reached Step 4";
    ASSERT_TRUE(mint_on_the_io_thread_in_the_window(*f.node, f.ioc, tip, go));

    EXPECT_EQ(f.node->think_kicks_posted_count(), 0u);
    EXPECT_EQ(f.node->best_locked(), H(11));
    EXPECT_EQ(f.notified.load(), 2);
}

// The same on the HTTP path: the posted kick runs after the clean released.
TEST(LtcThinkBestChangeNotify, ShareMintedOnTheHttpThreadDuringCleanIsElected)
{
    QuietLog quiet;
    std::atomic<int> decided{0};   // outlives the node: its hook reads it
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    f.node->set_locked_best_hook([&](ltc::ShareTracker&, const uint256&) { decided.fetch_add(1); });

    f.node->clean_tracker();
    ASSERT_TRUE(wait_for([&] { return decided.load() >= 2; })) << "clean never reached Step 4";
    mint_on_a_foreign_thread_in_the_window(*f.node, tip);

    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), H(11));
    EXPECT_EQ(f.notified.load(), 2);
}

// ── the watchdog reports a wedged cycle and leaves it the slot ─────────────

// Cycle 1 is wedged under the tracker lock (held in the locked-best hook) past
// two overdue periods: the watchdog reports it once per period. The slot is
// still cycle 1's: a run_think() made then is recorded, not dispatched. When
// cycle 1 returns, its IO phase runs with no other cycle in existence (so
// none under the tracker lock), its release frees its own slot, the recorded
// think runs once, and the reports stop.
TEST(LtcThinkBestChangeNotify, WatchdogFireLeavesTheSlotToTheWedgedCycle)
{
    QuietLog quiet;
    std::atomic<int> decided{0};
    std::atomic<bool> go{false};   // outlive the node: its hook reads them
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    f.node->m_think_watchdog_timeout = std::chrono::milliseconds(20);
    f.node->set_locked_best_hook([&](ltc::ShareTracker&, const uint256&) {
        if (decided.fetch_add(1) == 0)
            (void)wait_for([&] { return go.load(); });   // cycle 1 only
    });
    // Cycle 1's IO phase (its work refresh): the cycles dispatched by then,
    // and whether cycle 1 still owned the slot.
    std::atomic<uint64_t> generation_at_io_phase{0};
    std::atomic<bool> slot_held_at_io_phase{false};
    f.node->set_on_best_share_changed([&] {
        if (f.notified.fetch_add(1) == 0) {
            generation_at_io_phase = f.node->m_think_generation.load();
            slot_held_at_io_phase = f.node->m_think_running.load();
        }
    });
    const auto gen0 = f.node->m_think_generation.load();

    f.node->run_think();
    ASSERT_TRUE(wait_for([&] { return decided.load() >= 1; })) << "cycle 1 never decided";

    // Only the watchdog timer can run here: cycle 1 posts no epilogue until go.
    ASSERT_TRUE(wait_for([&] {
        f.ioc.restart();
        f.ioc.poll();
        return f.node->m_think_watchdog_fired.load() >= 2;
    })) << "a cycle that stays overdue must be reported again every period "
           "(it was reported " << f.node->m_think_watchdog_fired.load() << " time(s))";
    EXPECT_EQ(f.node->m_think_generation.load(), gen0 + 1) << "both reports are cycle 1's";
    // The cycles that follow are not timed.
    f.node->m_think_watchdog_timeout = std::chrono::seconds(30);

    EXPECT_TRUE(f.node->m_think_running.load())
        << "the watchdog freed a slot its owner still holds: the next cycle is dispatched "
           "over the wedged one, whose release then clears that cycle's slot";
    f.node->run_think();
    EXPECT_EQ(f.node->m_think_generation.load(), gen0 + 1)
        << "a second cycle was dispatched while the wedged one holds the tracker lock";
    EXPECT_TRUE(f.node->m_rethink_pending.load()) << "the request is recorded for the owner";

    go = true;
    ASSERT_TRUE(settle(*f.node, f.ioc));

    EXPECT_EQ(generation_at_io_phase.load(), gen0 + 1)
        << "the wedged cycle's IO phase ran with a newer cycle dispatched";
    EXPECT_TRUE(slot_held_at_io_phase.load())
        << "the wedged cycle's IO phase ran without owning the slot";
    EXPECT_EQ(f.node->m_think_generation.load(), gen0 + 2)
        << "the recorded run_think() runs exactly once after the wedged cycle released";
    EXPECT_EQ(f.node->best_locked(), tip);
    EXPECT_EQ(f.notified.load(), 1);
    EXPECT_FALSE(f.node->m_think_running.load());

    // The reports stop when the cycle returns: its epilogue (and the recorded
    // think's) clears the deadline, so a fire still queued reports nothing.
    const auto fired = f.node->m_think_watchdog_fired.load();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->m_think_deadline_ns.load(), 0) << "a returned cycle left its deadline armed";
    EXPECT_EQ(f.node->m_think_watchdog_fired.load(), fired);
}

// ── a dispatch that throws gives the slot back ─────────────────────────────

// The slot (and m_clean_running for a clean) is taken before the cycle is
// posted to the compute thread. A throw in between leaves no epilogue to
// release it, and the watchdog is log-only: the dispatch itself gives the
// flags back, and the next request runs.
TEST(LtcThinkBestChangeNotify, DispatchThrowGivesTheSlotBack)
{
    QuietLog quiet;
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    int failures = 1;
    f.node->on_dispatch = [&](bool) {
        if (failures-- > 0)
            throw std::runtime_error("dispatch failed");
    };

    EXPECT_THROW(f.node->run_think(), std::runtime_error);
    ASSERT_FALSE(f.node->m_think_running.load())
        << "a run_think() whose dispatch threw kept the slot: no think or clean ever runs again";
    f.node->run_think();
    EXPECT_TRUE(f.node->m_think_running.load()) << "the next run_think() was not dispatched";
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), tip);
    EXPECT_EQ(f.notified.load(), 1);

    failures = 1;
    EXPECT_THROW(f.node->clean_tracker(), std::runtime_error);
    ASSERT_FALSE(f.node->m_think_running.load())
        << "a clean_tracker() whose dispatch threw kept the think slot";
    ASSERT_FALSE(f.node->m_clean_running.load())
        << "a clean_tracker() whose dispatch threw kept m_clean_running";
    f.node->clean_tracker();
    EXPECT_TRUE(f.node->m_clean_running.load()) << "the next clean_tracker() was not dispatched";
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_FALSE(f.node->m_think_running.load());
    EXPECT_FALSE(f.node->m_clean_running.load());
}

// ── a clean that loses the slot to a think runs when the think releases ────

namespace {

// Records every best-share decision: whether a clean cycle made it, and on
// which thread. A think decides once. A clean decides twice, at Step 1 and at
// Step 4: Step 1 runs the hook only when its think() elected a share, which a
// rooted verified trunk guarantees. Holds the first decision until `go`, and
// the first clean decision until `go_clean`.
struct CycleLog {
    std::atomic<bool> go{false};
    std::atomic<bool> go_clean{true};
    std::atomic<int> decided{0};
    std::atomic<int> clean_decided{0};
    std::mutex mutex;
    std::string kinds;   // 'T' a think's decision, 'C' a clean's
    std::vector<std::thread::id> threads;   // one per decision

    void attach(ThinkNode& node)
    {
        node.set_locked_best_hook([this, &node](ltc::ShareTracker&, const uint256&) {
            const bool clean = node.m_clean_running.load();
            {
                std::lock_guard<std::mutex> lk(mutex);
                kinds += clean ? 'C' : 'T';
                threads.push_back(std::this_thread::get_id());
            }
            if (decided.fetch_add(1) == 0)
                (void)wait_for([this] { return go.load(); });
            if (clean && clean_decided.fetch_add(1) == 0)
                (void)wait_for([this] { return go_clean.load(); });
        });
    }
    std::string seen()
    {
        std::lock_guard<std::mutex> lk(mutex);
        return kinds;
    }
    // Every decision was made on one thread, and it is not `io_thread`.
    bool all_on_one_thread_not(std::thread::id io_thread)
    {
        std::lock_guard<std::mutex> lk(mutex);
        for (const auto& id : threads)
            if (id != threads.front() || id == io_thread)
                return false;
        return !threads.empty();
    }
};

} // namespace

// Three clean_tracker() calls land while a think holds the slot. The think's
// epilogue runs exactly one clean for all of them; nothing else is owed. The
// clean's decisions are made on the thread the think's was (the compute
// thread), not on the thread that runs the io_context (this one).
TEST(LtcThinkBestChangeNotify, CleanLostToAThinkRunsOnceWhenTheThinkReleases)
{
    QuietLog quiet;
    CycleLog cycles;                 // outlives the node: its hook reads it
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    cycles.attach(*f.node);
    const auto gen0 = f.node->m_think_generation.load();

    f.node->run_think();
    ASSERT_TRUE(wait_for([&] { return cycles.decided.load() >= 1; })) << "the think never decided";
    f.node->clean_tracker();       // lost
    f.node->clean_tracker();       // lost
    f.node->clean_tracker();       // lost
    EXPECT_EQ(f.node->m_think_generation.load(), gen0 + 1) << "no clean while the think holds the slot";
    EXPECT_FALSE(f.node->m_clean_running.load());
    EXPECT_TRUE(f.node->m_clean_owed.load()) << "the lost clean was not recorded";

    cycles.go = true;
    ASSERT_TRUE(settle(*f.node, f.ioc));

    EXPECT_EQ(cycles.seen(), "TCC")
        << "one think, then one clean (Step 1 + Step 4) for the three lost attempts "
           "(\"T\": the lost clean was dropped)";
    EXPECT_TRUE(cycles.all_on_one_thread_not(std::this_thread::get_id()))
        << "the served clean's tracker work must run on the compute thread, as the think's does";
    EXPECT_EQ(f.node->m_think_generation.load(), gen0 + 2);
    EXPECT_FALSE(f.node->m_clean_owed.load());
    EXPECT_FALSE(f.node->m_think_running.load());
    EXPECT_FALSE(f.node->m_clean_running.load());
    EXPECT_EQ(f.node->best_locked(), tip);
    EXPECT_EQ(f.notified.load(), 1);
}

// The think's epilogue only DISPATCHES the owed clean: its decisions are
// made on the compute thread, not on this one (all_on_one_thread_not; a clean
// run inline would stall the poll in the hook and make its decisions here).
// With the clean held at its Step 1 decision, the io_context keeps returning
// from poll() on this thread and the clean keeps the slot.
TEST(LtcThinkBestChangeNotify, ServedCleanDoesNotRunOnTheIoThread)
{
    QuietLog quiet;
    CycleLog cycles;                 // outlives the node: its hook reads it
    cycles.go_clean = false;
    Fixture f;
    f.node->build_trunk(10);
    cycles.attach(*f.node);

    f.node->run_think();
    ASSERT_TRUE(wait_for([&] { return cycles.decided.load() >= 1; })) << "the think never decided";
    f.node->clean_tracker();       // lost
    cycles.go = true;

    // The epilogue runs in one of these polls, serves the clean and returns.
    ASSERT_TRUE(wait_for([&] {
        f.ioc.restart();
        f.ioc.poll();
        return cycles.clean_decided.load() >= 1;
    })) << "the owed clean never reached Step 1";
    EXPECT_TRUE(f.node->m_clean_running.load());
    EXPECT_TRUE(f.node->m_think_running.load()) << "the clean holds the think slot";
    f.ioc.restart();
    f.ioc.poll();                  // returns: the io thread is not in the clean
    EXPECT_TRUE(f.node->m_clean_running.load()) << "the clean is still held on the compute thread";

    cycles.go_clean = true;
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(cycles.seen(), "TCC");
    EXPECT_TRUE(cycles.all_on_one_thread_not(std::this_thread::get_id()));
}

// The think stream: a run_think() is already queued on the io thread when the
// cycle releases (here posted from the cycle's own work refresh, the way a
// kick is). The owed clean is run INLINE by the epilogue, so it takes the
// slot ahead of that queued think, which runs after it. A clean that was
// posted instead would queue behind the think and lose the slot again, cycle
// after cycle.
// The order of the two statements in serve_owed_cycles() is NOT pinned and
// cannot be: the think it owes is posted, the clean runs inline, so the clean
// takes the slot first in either order.
TEST(LtcThinkBestChangeNotify, OwedCleanTakesTheSlotAheadOfAQueuedThink)
{
    QuietLog quiet;
    CycleLog cycles;                 // outlives the node: its hook reads it
    Fixture f;
    f.node->build_trunk(10);
    cycles.attach(*f.node);
    f.node->set_on_best_share_changed([&] {
        if (f.notified.fetch_add(1) == 0)
            boost::asio::post(f.ioc, [&] { f.node->run_think(); });
    });
    const auto gen0 = f.node->m_think_generation.load();

    f.node->run_think();
    ASSERT_TRUE(wait_for([&] { return cycles.decided.load() >= 1; })) << "the think never decided";
    f.node->clean_tracker();       // lost

    cycles.go = true;
    ASSERT_TRUE(settle(*f.node, f.ioc));

    EXPECT_EQ(cycles.seen(), "TCCT")
        << "think, the owed clean, then the queued think (\"TTCC\": the queued think "
           "took the slot ahead of the owed clean)";
    EXPECT_EQ(f.node->m_think_generation.load(), gen0 + 3);
    EXPECT_FALSE(f.node->m_clean_owed.load());
    EXPECT_FALSE(f.node->m_rethink_pending.load());
}

// The epilogue owes a think and a clean, and the clean's dispatch throws. The
// clean gives its flags back and the owed think is still posted.
TEST(LtcThinkBestChangeNotify, OwedCleanDispatchThrowStillPostsTheOwedThink)
{
    QuietLog quiet;
    CycleLog cycles;                 // outlives the node: its hook reads it
    Fixture f;
    f.node->build_trunk(10);
    cycles.attach(*f.node);
    int failures = 1;
    f.node->on_dispatch = [&](bool clean) {
        if (clean && failures-- > 0)
            throw std::runtime_error("clean dispatch failed");
    };

    f.node->run_think();
    ASSERT_TRUE(wait_for([&] { return cycles.decided.load() >= 1; })) << "the think never decided";
    f.node->run_think();           // skipped: owed by the epilogue
    f.node->clean_tracker();       // lost: owed by the epilogue
    ASSERT_TRUE(f.node->m_rethink_pending.load());
    ASSERT_TRUE(f.node->m_clean_owed.load());

    cycles.go = true;
    ASSERT_TRUE(settle(*f.node, f.ioc));

    EXPECT_EQ(failures, 0) << "the owed clean was never dispatched";
    EXPECT_EQ(cycles.seen(), "TT")
        << "the think, then the think it owes; the owed clean's dispatch threw "
           "(\"T\": the throw cancelled the owed think)";
    EXPECT_FALSE(f.node->m_think_running.load());
    EXPECT_FALSE(f.node->m_clean_running.load());
    EXPECT_FALSE(f.node->m_rethink_pending.load());
}

// ── a clean best change re-advertises the head, as a think's does ──────────

namespace {

using boost::asio::ip::tcp;

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xfc}, std::byte{0xc1}, std::byte{0xb7}, std::byte{0xdc}};
    return prefix;
}

struct StubCommunicator : public core::ICommunicator
{
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override { return test_prefix(); }
};

// One connected peer on a real loopback socket (on the node's io_context);
// `theirs` is the far end, read to see what the node pushed.
struct PeerFixture {
    boost::asio::io_context ioc;
    StubCommunicator stub;
    std::unique_ptr<tcp::socket> theirs;
    std::unique_ptr<ThinkNode> node;      // destroyed first
    std::atomic<int> notified{0};

    PeerFixture()
    {
        tcp::acceptor acceptor(ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0));
        acceptor.listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor.local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor.accept());
        theirs->non_blocking(true);

        node = std::make_unique<ThinkNode>(ioc);
        node->set_on_best_share_changed([this] { notified.fetch_add(1); });
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        auto peer = std::make_shared<ltc::NodeImpl::peer_t>(sock);
        peer->m_other_version = ltc::PoolConfig::V3601_PROTOCOL_VERSION;
        peer->m_nonce = 0x5151;
        node->m_peers[0x5151] = peer;
    }

    // Everything the node wrote to the peer since the last call.
    std::string wire()
    {
        std::string out;
        char buf[65536];
        for (;;) {
            boost::system::error_code ec;
            const std::size_t n = theirs->read_some(boost::asio::buffer(buf), ec);
            if (ec || n == 0)
                break;
            out.append(buf, n);
        }
        return out;
    }
};

bool carries_shares(const std::string& wire) { return wire.find("shares") != std::string::npos; }

} // namespace

TEST(LtcThinkBestChangeNotify, CleanStep1MoveReadvertisesTheNewBest)
{
    QuietLog quiet;
    PeerFixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->m_best_share_hash = H(11);

    f.node->clean_tracker();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), tip);
    EXPECT_EQ(f.notified.load(), 1);
    EXPECT_TRUE(carries_shares(f.wire()))
        << "a best share moved by clean_tracker must be re-advertised to the peers, "
           "as run_think's IO phase does (nothing reached the peer)";

    // No change, no re-advertisement.
    f.node->clean_tracker();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.notified.load(), 1);
    EXPECT_EQ(f.wire(), std::string());
}

// The think path it mirrors (GREEN before and after).
TEST(LtcThinkBestChangeNotify, RunThinkMoveReadvertisesTheNewBest)
{
    QuietLog quiet;
    PeerFixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->m_best_share_hash = H(11);

    f.node->run_think();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), tip);
    EXPECT_EQ(f.notified.load(), 1);
    EXPECT_TRUE(carries_shares(f.wire()));
}

// Peers before miners. The refresh callback reads what the peer holds at
// the moment the miners' work is rebuilt: the head walk must be there.
TEST(LtcThinkBestChangeNotify, RunThinkPushesTheNewBestBeforeTheWorkRefresh)
{
    QuietLog quiet;
    PeerFixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->m_best_share_hash = H(11);
    std::string at_refresh;
    f.node->set_on_best_share_changed([&] {
        f.notified.fetch_add(1);
        at_refresh = f.wire();
    });

    f.node->run_think();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), tip);
    EXPECT_EQ(f.notified.load(), 1);
    EXPECT_TRUE(carries_shares(at_refresh))
        << "run_think's IO phase must push the new best share to the peers before "
           "the work refresh runs (the peer had nothing when the miners' work was rebuilt)";
}

// The push to the peers is advertise-only: when it throws, the work refresh
// after it still runs.
TEST(LtcThinkBestChangeNotify, CleanPushThatThrowsStillRunsTheWorkRefresh)
{
    QuietLog quiet;
    PeerFixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->m_best_share_hash = H(11);
    f.node->clock_throws = true;

    f.node->clean_tracker();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), tip);
    EXPECT_EQ(f.notified.load(), 1)
        << "the work refresh runs although the push to the peers threw";
    EXPECT_FALSE(carries_shares(f.wire()));
}

TEST(LtcThinkBestChangeNotify, CleanPushesTheNewBestBeforeTheWorkRefresh)
{
    QuietLog quiet;
    PeerFixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->m_best_share_hash = H(11);
    std::string at_refresh;
    f.node->set_on_best_share_changed([&] {
        f.notified.fetch_add(1);
        at_refresh = f.wire();
    });

    f.node->clean_tracker();
    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), tip);
    EXPECT_EQ(f.notified.load(), 1);
    EXPECT_TRUE(carries_shares(at_refresh))
        << "clean_tracker's IO phase must push the new best share to the peers before "
           "the work refresh runs (the peer had nothing when the miners' work was rebuilt)";
}
