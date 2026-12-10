// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The btc think slot (rides btc_share_test). The LTC lane's think_gate_test,
// think_kick_thread_test and think_best_change_notify_test (#2266, #2659) on
// the BTC node.
//
// btc::think (think_gate.hpp), the protocol run_think() and clean_tracker()
// use:
//   - a request that loses the slot is remembered and served once by the
//     owner's release; any number of lost requests collapse into one;
//   - clean_cycle_best_changed compares the tip at entry with the tip at exit;
//   - acquire_think_slot() is written for any thread: under contention the
//     slot is never held twice, and when everything is quiet the last cycle
//     started after the last request and nothing is left pending.
//
// kick_think(): notify_local_share() is called by the share-submit path,
// which may run on a thread other than the node's io thread. Its think()
// kick is posted to the io_context from a foreign thread and runs inline on
// the io thread.
//
// The node (a REAL btc::NodeImpl with its real compute thread and a
// test-owned io_context standing in for the io thread; a hand-built verified
// trunk, so the REAL ShareTracker::think() elects its tip):
//   - clean_tracker() runs think() twice. Step 1 set the best share silently
//     and Step 4 compared its own result against Step 1's, so a best share
//     Step 1 moved never reached m_on_best_share_changed: no work refresh,
//     miners kept the old prev_share_hash. RED before: zero notifications.
//   - A run_think() that finds a cycle in flight was dropped. The flag stays
//     set after the compute thread released the tracker lock, until the
//     epilogue runs. A run_think() skipped in that window is served by one
//     think posted from the epilogue, and a share minted in the window is
//     elected, whether the mint runs on the io thread or on another thread.
//   - A best change made by run_think() is notified exactly once, and a cycle
//     that changes nothing notifies nothing (GREEN before and after).
//   - Peers learn a best share moved by a clean the way they learn one moved
//     by a think: the clean's IO phase re-pushes the head walk to a
//     connected peer, here a real loopback socket.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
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
#include <impl/btc/node.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/think_gate.hpp>

// ── btc::think: the slot protocol ──────────────────────────────────────────

TEST(BtcThinkGate, LostRequestsAreServedOnceByTheRelease)
{
    using namespace btc::think;
    std::atomic<bool> running{false}, pending{false};

    ASSERT_TRUE(acquire_think_slot(running, pending));
    EXPECT_FALSE(acquire_think_slot(running, pending));
    EXPECT_FALSE(acquire_think_slot(running, pending));
    EXPECT_TRUE(pending.load());

    EXPECT_TRUE(release_think_slot(running, pending)) << "the owner must post one think";
    EXPECT_FALSE(running.load());
    EXPECT_FALSE(pending.load());

    // The posted think takes the slot; nothing else lost: its release owes nothing.
    ASSERT_TRUE(acquire_think_slot(running, pending));
    EXPECT_FALSE(release_think_slot(running, pending));
}

TEST(BtcThinkGate, CleanCycleBestChangedIsEntryAgainstExit)
{
    using namespace btc::think;
    const uint256 a(1), b(2);
    EXPECT_TRUE(clean_cycle_best_changed(a, b));             // Step 1 (or 4) moved it
    EXPECT_FALSE(clean_cycle_best_changed(a, a));            // moved and moved back, or never
    EXPECT_TRUE(clean_cycle_best_changed(uint256(), a));     // first election
    EXPECT_FALSE(clean_cycle_best_changed(uint256(), uint256()));  // nothing elected
}

// Requesters on several threads, each owner running its cycle and, when its
// release owes a think, taking the slot again for it (the posted run_think).
TEST(BtcThinkGate, ConcurrentRequestersNeverDoubleHoldAndNeverLoseARequest)
{
    using namespace btc::think;
    std::atomic<bool> running{false}, pending{false};
    std::atomic<uint64_t> tickets{0};
    std::atomic<uint64_t> last_start{0};   // tickets seen when the last cycle started
    std::atomic<int> in_cycle{0};
    std::atomic<int> double_held{0};
    std::atomic<uint64_t> cycles{0};

    auto run_cycles = [&] {   // the caller owns the slot
        for (;;) {
            if (in_cycle.fetch_add(1) != 0)
                double_held.fetch_add(1);
            last_start.store(tickets.load());
            cycles.fetch_add(1);
            in_cycle.fetch_sub(1);
            if (!release_think_slot(running, pending))
                return;
            if (!acquire_think_slot(running, pending))
                return;   // another thread took it: its release serves the debt
        }
    };

    constexpr int kThreads = 6;
    constexpr int kRequests = 20000;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
        threads.emplace_back([&] {
            for (int i = 0; i < kRequests; ++i) {
                tickets.fetch_add(1);
                if (acquire_think_slot(running, pending))
                    run_cycles();
            }
        });
    for (auto& th : threads)
        th.join();

    EXPECT_EQ(double_held.load(), 0) << "two cycles held the slot at once";
    EXPECT_FALSE(running.load());
    EXPECT_FALSE(pending.load()) << "a request was left pending with no cycle to serve it";
    EXPECT_EQ(last_start.load(), tickets.load())
        << "the last request was not followed by a cycle";
    EXPECT_GT(cycles.load(), 0u);
}

namespace {

uint256 H(uint64_t n) { return uint256(0x400000 + n); }

constexpr uint32_t kBits      = 0x1e0fffff;   // uniform per-share work
constexpr uint32_t kBlockBits = 0x1b0fffff;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// The default btc::NodeImpl ctor opens no LevelDB and starts no timers; the
// io_context is the test's, so the cycles' epilogues run when the test says.
struct ThinkNode : public btc::NodeImpl
{
    explicit ThinkNode(boost::asio::io_context& ioc) : btc::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_context = &ioc;
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    // Runs on the deciding thread with the exclusive tracker lock held, after
    // each best-share decision. Set before the cycle it watches is dispatched.
    std::function<void()> on_decision;
    void on_locked_best_decision() override
    {
        if (on_decision)
            on_decision();
    }

    using btc::NodeImpl::m_tracker;
    using btc::NodeImpl::m_best_share_hash;
    using btc::NodeImpl::m_think_running;
    using btc::NodeImpl::m_clean_running;
    using btc::NodeImpl::m_rethink_pending;
    using btc::NodeImpl::m_think_generation;
    using btc::NodeImpl::m_peers;

    /// A verified share on `prev` (the caller holds the tracker lock, or no
    /// cycle is running).
    void add_verified(const uint256& h, const uint256& prev)
    {
        const auto now = static_cast<uint32_t>(std::time(nullptr));
        auto* sh = new btc::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = 36;
        sh->m_bits = kBits;
        sh->m_max_bits = kBits;
        sh->m_timestamp = now;
        sh->m_min_header.m_bits = kBlockBits;
        sh->m_min_header.m_timestamp = now;
        btc::ShareType st;
        st = sh;
        m_tracker.add(st);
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

// Run the io_context until no cycle is in flight and nothing is left to run
// for a while: every compute phase has posted its epilogue, every epilogue
// ran, and every think an epilogue posted ran too.
template <typename Node>
::testing::AssertionResult settle(Node& node, boost::asio::io_context& ioc)
{
    using namespace std::chrono;
    const auto deadline = steady_clock::now() + seconds(60);
    int quiet = 0;
    while (steady_clock::now() < deadline) {
        ioc.restart();
        const std::size_t ran = ioc.poll();
        if (ran == 0 && !node.m_think_running.load() && !node.m_clean_running.load()) {
            if (++quiet >= 40)
                return ::testing::AssertionSuccess();
        } else {
            quiet = 0;
        }
        std::this_thread::sleep_for(milliseconds(5));
    }
    return ::testing::AssertionFailure() << "think/clean pipeline did not go idle in 60 s";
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

// ── kick_think: a foreign thread's think is posted to the io thread ────────

// The marker is m_think_generation: run_think() bumps it (arm_think_watchdog)
// once it holds the think slot; it shows on which thread run_think() ran.
TEST(BtcThinkKick, FromAForeignThreadTheKickIsPostedToTheIoContext)
{
    QuietLog quiet;
    Fixture f;

    std::thread submit_thread([&] { f.node->kick_think(); });
    submit_thread.join();

    EXPECT_EQ(f.node->think_kicks_posted_count(), 1u);
    EXPECT_EQ(f.node->m_think_generation.load(), 0u)
        << "run_think() ran on the caller's thread, touching io-owned state";
    EXPECT_FALSE(f.node->m_think_running.load());

    ASSERT_GE(f.ioc.poll_one(), 1u);   // the io thread runs the kick
    EXPECT_EQ(f.node->m_think_generation.load(), 1u) << "the posted kick did not run run_think()";
    ASSERT_TRUE(settle(*f.node, f.ioc));
}

TEST(BtcThinkKick, NotifyLocalShareFromAForeignThreadPostsItsKick)
{
    QuietLog quiet;
    Fixture f;

    // A share hash the chain does not hold: the inline verify is skipped and
    // only the think() kick remains, which is posted.
    std::thread submit_thread([&] { f.node->notify_local_share(uint256(42)); });
    submit_thread.join();

    EXPECT_EQ(f.node->think_kicks_posted_count(), 1u);
    EXPECT_EQ(f.node->m_think_generation.load(), 0u)
        << "run_think() ran on the caller's thread, touching io-owned state";

    ASSERT_GE(f.ioc.poll_one(), 1u);
    EXPECT_EQ(f.node->m_think_generation.load(), 1u) << "the posted kick did not run run_think()";
    ASSERT_TRUE(settle(*f.node, f.ioc));
}

// On the io thread the kick runs inline and nothing is posted.
TEST(BtcThinkKick, OnTheIoThreadTheKickRunsInline)
{
    QuietLog quiet;
    Fixture f;

    bool ran = false;
    uint64_t generation_after_kick = 0;
    boost::asio::post(f.ioc, [&] {
        f.node->kick_think();
        generation_after_kick = f.node->m_think_generation.load();
        ran = true;
    });
    ASSERT_EQ(f.ioc.poll_one(), 1u);
    ASSERT_TRUE(ran);

    EXPECT_EQ(generation_after_kick, 1u) << "on the io thread run_think() must run inline";
    EXPECT_EQ(f.node->think_kicks_posted_count(), 0u);
    ASSERT_TRUE(settle(*f.node, f.ioc));
}

TEST(BtcThinkKick, ANullShareHashKicksNothing)
{
    QuietLog quiet;
    Fixture f;

    std::thread submit_thread([&] { f.node->notify_local_share(uint256::ZERO); });
    submit_thread.join();

    EXPECT_EQ(f.node->think_kicks_posted_count(), 0u);
    EXPECT_EQ(f.ioc.poll(), 0u);
    EXPECT_EQ(f.node->m_think_generation.load(), 0u);
}

// ── clean_tracker: a best share moved by Step 1 is notified ────────────────

// The node's best share is H(11); H(12) has joined the chain on top of it and
// no think has elected it yet. The periodic clean's Step 1 think() elects
// H(12), Step 4 re-elects H(12). The miners must hear about H(12) once.
TEST(BtcThinkSlot, CleanStep1MoveNotifiesOnce)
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
TEST(BtcThinkSlot, CleanFirstElectionNotifiesOnce)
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
TEST(BtcThinkSlot, CleanEpilogueThrowReleasesTheSlot)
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

TEST(BtcThinkSlot, RunThinkMoveNotifiesOnceAndNoChangeNotifiesNothing)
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
TEST(BtcThinkSlot, SkippedRunThinkRunsExactlyOnceAfterTheCycle)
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

// A local mint in the window, made on the io thread (notify_local_share ->
// kick_think -> run_think inline, skipped). It is queued while the cycle is
// held after its decision (compute thread, tracker lock held); it is ahead of
// the cycle's epilogue; it then blocks on the tracker lock until the compute
// phase releases it. Settles the pipeline; false if the handler did not run
// to its end.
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

// The same mint on a foreign thread (a submit path off the io thread): the
// kick is posted to the io_context. Whether it runs before or after the
// cycle's epilogue is not fixed; either order elects the minted share.
void mint_on_a_foreign_thread_in_the_window(ThinkNode& node, const uint256& tip)
{
    std::thread submit([&] {
        {
            // Blocks until the cycle's compute phase releases the lock; its
            // epilogue is then queued on the io_context, not run.
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
            node.add_verified(H(11), tip);
        }
        node.notify_local_share(H(11));
    });
    submit.join();
    // Nothing has run the io_context yet: the epilogue and the kick wait there.
    EXPECT_TRUE(node.m_think_running.load()) << "the epilogue must not have run yet";
    EXPECT_EQ(node.think_kicks_posted_count(), 1u) << "a foreign thread's kick is posted";
}

} // namespace

// The production window: the compute thread has elected and released the
// tracker lock, the epilogue has not run yet, and a local share is minted on
// the new tip; its run_think() is skipped (the slot is held). The minted
// share must become the best share and the miners must hear about it.
TEST(BtcThinkSlot, ShareMintedBetweenLockReleaseAndEpilogueIsElected)
{
    QuietLog quiet;
    std::atomic<int> decided{0};
    std::atomic<bool> go{false};   // outlive the node: its hook reads them
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    f.node->on_decision = [&] {
        if (decided.fetch_add(1) == 0)
            (void)wait_for([&] { return go.load(); });   // no epilogue is posted until go
    };

    f.node->run_think();
    ASSERT_TRUE(wait_for([&] { return decided.load() >= 1; })) << "cycle 1 never decided";
    ASSERT_TRUE(mint_on_the_io_thread_in_the_window(*f.node, f.ioc, tip, go));

    EXPECT_EQ(f.node->think_kicks_posted_count(), 0u) << "on the io thread the kick runs inline";
    EXPECT_EQ(f.node->best_locked(), H(11))
        << "the share minted in the window was never elected (its run_think was dropped)";
    EXPECT_EQ(f.notified.load(), 2) << "null -> H(10), then H(10) -> H(11)";
}

// The window on a foreign thread: the posted kick elects the minted share.
TEST(BtcThinkSlot, ShareMintedOnAForeignThreadInTheWindowIsElected)
{
    QuietLog quiet;
    std::atomic<int> decided{0};   // outlives the node: its hook reads it
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    f.node->on_decision = [&] { decided.fetch_add(1); };

    f.node->run_think();
    ASSERT_TRUE(wait_for([&] { return decided.load() >= 1; })) << "cycle 1 never decided";
    mint_on_a_foreign_thread_in_the_window(*f.node, tip);

    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), H(11)) << "the posted kick never elected the minted share";
    EXPECT_EQ(f.notified.load(), 2);
}

// A clean cycle holds the think slot too: a run_think() skipped during it is
// served when the clean releases.
TEST(BtcThinkSlot, RunThinkSkippedDuringCleanRunsAfterIt)
{
    QuietLog quiet;
    std::atomic<int> decided{0};
    std::atomic<bool> go{false};   // outlive the node: its hook reads them
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    f.node->on_decision = [&] {
        // Step 4's publish is the clean's last decision under the lock: hold
        // the clean there only.
        if (decided.fetch_add(1) + 1 >= 2)
            (void)wait_for([&] { return go.load(); });
    };

    f.node->clean_tracker();
    ASSERT_TRUE(wait_for([&] { return decided.load() >= 2; })) << "clean never reached Step 4";
    ASSERT_TRUE(mint_on_the_io_thread_in_the_window(*f.node, f.ioc, tip, go));

    EXPECT_EQ(f.node->think_kicks_posted_count(), 0u);
    EXPECT_EQ(f.node->best_locked(), H(11));
    EXPECT_EQ(f.notified.load(), 2);
}

// The same with the mint on a foreign thread: the posted kick runs after the
// clean released.
TEST(BtcThinkSlot, ShareMintedOnAForeignThreadDuringCleanIsElected)
{
    QuietLog quiet;
    std::atomic<int> decided{0};   // outlives the node: its hook reads it
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    f.node->on_decision = [&] { decided.fetch_add(1); };

    f.node->clean_tracker();
    ASSERT_TRUE(wait_for([&] { return decided.load() >= 2; })) << "clean never reached Step 4";
    mint_on_a_foreign_thread_in_the_window(*f.node, tip);

    ASSERT_TRUE(settle(*f.node, f.ioc));
    EXPECT_EQ(f.node->best_locked(), H(11));
    EXPECT_EQ(f.notified.load(), 2);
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
        auto peer = std::make_shared<btc::NodeImpl::peer_t>(sock);
        peer->m_other_version = btc::PoolConfig::ADVERTISED_PROTOCOL_VERSION;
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

TEST(BtcThinkSlot, CleanStep1MoveReadvertisesTheNewBest)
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
TEST(BtcThinkSlot, RunThinkMoveReadvertisesTheNewBest)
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
