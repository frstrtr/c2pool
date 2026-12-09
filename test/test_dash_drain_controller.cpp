// SPDX-License-Identifier: AGPL-3.0-or-later
//
// KATs for src/impl/dash/drain_controller.hpp (#866 action 2, coin side):
// the DASH staged ramp-down controller over the core drain hooks (#1870).
//
//   1. SCHEDULE: target_after_step = floor(initial*(N-k)/N). It is
//      non-increasing, ends at exactly 0, and the step period is
//      step_share_periods * SHARE_PERIOD.
//   2. CONTROLLER: begin() turns accept off and snapshots the live count. Each
//      step() closes exactly live - target (10 live, 4 steps: 3, 2, 3, 2).
//      Step N leaves 0 live and accept still off. A second begin() is refused.
//   3. REFUSAL METRIC: refused_while_draining is the core counter's delta
//      since begin(), not the process-lifetime total.
//   4. IO-THREAD GUARD: off-thread begin()/step() never reach set_accepting or
//      drop_sessions, and each one bumps off_thread_rejects.
//   5. SCHEDULER: on a real io_context with the real running_in_this_thread()
//      predicate, start() runs all N steps on the timer. The same controller
//      called from the test thread (outside ioc.run) is refused.
//   6. The controller instantiates against core::StratumServer, so the fake's
//      method names match the real core API (compile-time check).
//   7. LIVE COUNT: begin() snapshots connected sessions only; closed sessions
//      waiting for core's lazy prune do not inflate step 1 (#2146 review F4).
//   8. A step whose server call throws is counted as done; the drain still
//      ends after N steps on the timer (F5).
//   9. ARMING: parse_drain_arg (flags) and apply_drain_file (settings file)
//      bounds, arming and refusals; main_dash wires both and stays default-off
//      (source text guard, F1/F3/F7).
//  10. begin() is all-or-nothing: a throwing server call switches accept back
//      on and leaves the state Idle; a later begin() works (re-review N2).
//  11. TRIGGER: armed, SIGUSR1 is ignored from construction; a signal sent
//      before the first run-loop turn after attach() is dropped, not queued;
//      the first live signal starts the drain, later ones are ignored; a
//      failed start is retried; SIGUSR1 stays ignored after the trigger goes
//      away. Unarmed leaves SIGUSR1 alone (re-review N1). Real signals via
//      raise() on a real io_context.
//
// No sockets, no coin daemon, no sharechain.

#include <gtest/gtest.h>

#include <impl/dash/drain_controller.hpp>
#include <core/stratum_server.hpp>

#include <boost/asio.hpp>

#include <chrono>
#include <csignal>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace dash::drain;
using namespace std::chrono_literals;

// Compile-time check that the core drain surface matches what the controller
// calls (test 6). main_dash instantiates the same specialization.
template class dash::drain::RampDownController<core::StratumServer>;
#if defined(SIGUSR1)
template class dash::drain::DrainSignalTrigger<
    dash::drain::RampDownScheduler<core::StratumServer>>;
#endif

namespace {

// Same four methods as core::StratumServer's drain surface. drop_sessions
// closes exactly min(n, live), like the core hook (KAT 8 in
// test_stratum_interim_hardening).
struct FakeServer {
    bool     accepting{true};
    size_t   live{0};
    uint64_t refused{0};
    std::vector<size_t> drop_calls;   // the n passed to each drop_sessions call
    int      set_accepting_calls{0};

    void set_accepting(bool a) { accepting = a; ++set_accepting_calls; }
    size_t get_live_session_count() const { return live; }
    uint64_t get_refused_draining() const { return refused; }
    size_t drop_sessions(size_t n)
    {
        drop_calls.push_back(n);
        const size_t k = n < live ? n : live;
        live -= k;
        return k;
    }
};

// core::StratumServer's real count semantics: get_session_count() is
// sessions_.size(), and a closed session stays in sessions_ until a lazy
// prune (notify_all, miner cap). get_live_session_count() counts connected
// sessions only. drop_sessions only closes connected ones.
struct LazyPruneServer {
    size_t   connected{0};
    size_t   listed{0};               // what get_session_count() reports
    uint64_t refused{0};
    std::vector<size_t> drop_calls;

    void set_accepting(bool) {}
    size_t get_session_count() const { return listed; }
    size_t get_live_session_count() const { return connected; }
    uint64_t get_refused_draining() const { return refused; }
    size_t drop_sessions(size_t n)
    {
        drop_calls.push_back(n);
        const size_t k = n < connected ? n : connected;
        connected -= k;               // listed stays until a prune
        return k;
    }
    void prune() { listed = connected; }
};

auto on_io = [] { return true; };
auto off_io = [] { return false; };

} // namespace

// ── 1. Schedule ─────────────────────────────────────────────────────────────
TEST(DashDrainSchedule, FloorTargetsEndAtZero)
{
    // 10 live over 4 steps: floor(30/4)=7, floor(20/4)=5, floor(10/4)=2, 0.
    EXPECT_EQ(target_after_step(10, 4, 0), 10u);
    EXPECT_EQ(target_after_step(10, 4, 1), 7u);
    EXPECT_EQ(target_after_step(10, 4, 2), 5u);
    EXPECT_EQ(target_after_step(10, 4, 3), 2u);
    EXPECT_EQ(target_after_step(10, 4, 4), 0u);
    EXPECT_EQ(target_after_step(10, 4, 9), 0u);
    // Fewer miners than steps: some steps close nobody, the last closes all.
    EXPECT_EQ(target_after_step(3, 4, 1), 2u);
    EXPECT_EQ(target_after_step(3, 4, 2), 1u);
    EXPECT_EQ(target_after_step(3, 4, 3), 0u);
    EXPECT_EQ(target_after_step(0, 4, 1), 0u);
    // steps == 0 is treated as one step.
    EXPECT_EQ(target_after_step(5, 0, 0), 5u);
    EXPECT_EQ(target_after_step(5, 0, 1), 0u);

    for (size_t initial : {0u, 1u, 2u, 7u, 64u, 1000u})
        for (uint32_t n : {1u, 2u, 4u, 5u, 13u}) {
            size_t prev = initial;
            for (uint32_t k = 1; k <= n; ++k) {
                const size_t t = target_after_step(initial, n, k);
                EXPECT_LE(t, prev) << initial << "/" << n << " k=" << k;
                prev = t;
            }
            EXPECT_EQ(prev, 0u) << initial << "/" << n;
        }
}

TEST(DashDrainSchedule, StepPeriodAndValidation)
{
    DrainConfig cfg;   // defaults: 4 x 25 share periods
    EXPECT_EQ(cfg.steps, 4u);
    EXPECT_EQ(cfg.step_share_periods, 25u);
    EXPECT_EQ(cfg.steps * cfg.step_share_periods, 100u)   // TARGET_LOOKBEHIND
        << "default drain spans one retarget window";
    EXPECT_EQ(step_period(cfg, 20), 500s);
    EXPECT_TRUE(validate(cfg).empty());

    EXPECT_FALSE(validate({0, 25}).empty());
    EXPECT_FALSE(validate({4, 0}).empty());
    EXPECT_FALSE(validate({kMaxSteps + 1, 25}).empty());
    EXPECT_FALSE(validate({4, kMaxStepSharePeriods + 1}).empty());
    EXPECT_TRUE(validate({kMaxSteps, kMaxStepSharePeriods}).empty());
}

// ── 2. Controller ───────────────────────────────────────────────────────────
TEST(DashDrainController, RefusesThenShedsInEqualSteps)
{
    FakeServer srv;
    srv.live = 10;
    RampDownController<FakeServer> ctl(srv, {4, 25}, on_io);

    EXPECT_EQ(ctl.state(), DrainState::Idle);
    EXPECT_TRUE(srv.accepting);

    ASSERT_TRUE(ctl.begin());
    EXPECT_FALSE(srv.accepting) << "begin() must refuse new connections";
    EXPECT_EQ(srv.live, 10u) << "begin() closes nobody";
    EXPECT_TRUE(srv.drop_calls.empty());
    EXPECT_EQ(ctl.status().initial_sessions, 10u);

    EXPECT_EQ(ctl.step(), 3u);  EXPECT_EQ(srv.live, 7u);
    EXPECT_EQ(ctl.step(), 2u);  EXPECT_EQ(srv.live, 5u);
    EXPECT_EQ(ctl.step(), 3u);  EXPECT_EQ(srv.live, 2u);
    EXPECT_FALSE(ctl.done());
    EXPECT_EQ(ctl.step(), 2u);  EXPECT_EQ(srv.live, 0u);
    EXPECT_TRUE(ctl.done());
    EXPECT_EQ(srv.drop_calls, (std::vector<size_t>{3, 2, 3, 2}));

    EXPECT_FALSE(srv.accepting) << "accept stays off after the last step";
    EXPECT_EQ(srv.set_accepting_calls, 1) << "the controller never re-enables accept";

    const DrainStatus s = ctl.status();
    EXPECT_EQ(s.state, DrainState::Done);
    EXPECT_EQ(s.step, 4u);
    EXPECT_EQ(s.steps, 4u);
    EXPECT_EQ(s.target_sessions, 0u);
    EXPECT_EQ(s.dropped_total, 10u);

    // After done: step() is a no-op and begin() is refused.
    EXPECT_EQ(ctl.step(), 0u);
    EXPECT_EQ(srv.drop_calls.size(), 4u);
    EXPECT_FALSE(ctl.begin());
    EXPECT_EQ(srv.set_accepting_calls, 1);
}

TEST(DashDrainController, StepBeforeBeginIsNoop)
{
    FakeServer srv;
    srv.live = 4;
    RampDownController<FakeServer> ctl(srv, {2, 1}, on_io);
    EXPECT_EQ(ctl.step(), 0u);
    EXPECT_EQ(srv.live, 4u);
    EXPECT_TRUE(srv.accepting);
    EXPECT_TRUE(srv.drop_calls.empty());
}

TEST(DashDrainController, SessionsThatLeaveOnTheirOwnAreNotDoubleCounted)
{
    // Rigs that disconnect by themselves between steps count toward the
    // target, so the controller closes only the remainder.
    FakeServer srv;
    srv.live = 8;
    RampDownController<FakeServer> ctl(srv, {4, 25}, on_io);
    ASSERT_TRUE(ctl.begin());
    srv.live = 5;                     // 3 left on their own; target is 6
    EXPECT_EQ(ctl.step(), 0u);
    EXPECT_TRUE(srv.drop_calls.empty());
    EXPECT_EQ(ctl.step(), 1u);        // target 4
    EXPECT_EQ(srv.live, 4u);
}

TEST(DashDrainController, UnprunedClosedSessionsDoNotInflateTheNextStep)
{
    // Seen live on c2pool-dash 2026-11-06: with no notify_all between steps
    // the core count still held the sessions step 1 closed. Each step must
    // still close only its share: 8 -> 6 -> 4 -> 2 -> 0, never 8 -> 6 -> 2.
    LazyPruneServer srv;
    srv.connected = srv.listed = 8;
    RampDownController<LazyPruneServer> ctl(srv, {4, 25}, on_io);
    ASSERT_TRUE(ctl.begin());
    const size_t want[] = {6, 4, 2, 0};
    for (size_t k = 0; k < 4; ++k) {
        EXPECT_EQ(ctl.step(), 2u) << "step " << k + 1;
        EXPECT_EQ(srv.connected, want[k]) << "step " << k + 1;
        EXPECT_EQ(srv.listed, 8u) << "no prune happened";
    }
    EXPECT_EQ(srv.drop_calls, (std::vector<size_t>{2, 2, 2, 2}));
    EXPECT_TRUE(ctl.done());
    EXPECT_EQ(ctl.status().dropped_total, 8u);

    // A prune in between changes nothing: the count is then exact.
    LazyPruneServer p;
    p.connected = p.listed = 8;
    RampDownController<LazyPruneServer> c2(p, {4, 25}, on_io);
    ASSERT_TRUE(c2.begin());
    for (size_t k = 0; k < 4; ++k) {
        EXPECT_EQ(c2.step(), 2u);
        p.prune();
        EXPECT_EQ(p.connected, want[k]);
    }
}

// ── 3. Refusal metric ───────────────────────────────────────────────────────
TEST(DashDrainController, RefusalsCountedFromBegin)
{
    FakeServer srv;
    srv.live = 4;
    srv.refused = 7;   // core counter is process-lifetime; 7 from an earlier drain
    RampDownController<FakeServer> ctl(srv, {2, 25}, on_io);
    ASSERT_TRUE(ctl.begin());
    EXPECT_EQ(ctl.status().refused_while_draining, 0u);

    srv.refused += 3;                 // 3 rigs tried to reconnect
    ctl.step();
    EXPECT_EQ(ctl.status().refused_while_draining, 3u);

    srv.refused += 2;
    ctl.step();
    EXPECT_EQ(ctl.status().refused_while_draining, 5u);
    EXPECT_TRUE(ctl.done());
}

// ── 4. io-thread guard ──────────────────────────────────────────────────────
TEST(DashDrainController, OffThreadCallsNeverReachTheServer)
{
    FakeServer srv;
    srv.live = 6;
    RampDownController<FakeServer> ctl(srv, {3, 25}, off_io);

    EXPECT_FALSE(ctl.begin());
    EXPECT_TRUE(srv.accepting);
    EXPECT_EQ(srv.set_accepting_calls, 0);
    EXPECT_EQ(ctl.state(), DrainState::Idle);

    EXPECT_EQ(ctl.step(), 0u);
    EXPECT_TRUE(srv.drop_calls.empty());
    EXPECT_EQ(srv.live, 6u);
    EXPECT_EQ(ctl.status().off_thread_rejects, 2u);

    // An empty predicate is treated as off-thread too.
    RampDownController<FakeServer> ctl2(srv, {3, 25}, {});
    EXPECT_FALSE(ctl2.begin());
    EXPECT_TRUE(srv.accepting);
}

// ── 5. Scheduler on a real io_context ───────────────────────────────────────
TEST(DashDrainScheduler, TimerRunsAllStepsOnTheIoThread)
{
    boost::asio::io_context ioc;
    FakeServer srv;
    srv.live = 10;
    RampDownController<FakeServer> ctl(
        srv, {4, 25},
        [&ioc] { return ioc.get_executor().running_in_this_thread(); });

    // Called from the test thread, outside ioc.run(): refused.
    EXPECT_FALSE(ctl.begin());
    EXPECT_EQ(ctl.status().off_thread_rejects, 1u);

    RampDownScheduler<FakeServer> sched(ioc, ctl, 2ms);
    bool started = false;
    boost::asio::post(ioc, [&] { started = sched.start(); });
    ioc.run_for(5s);   // returns once the last step stops re-arming

    EXPECT_TRUE(started);
    EXPECT_TRUE(ctl.done());
    EXPECT_EQ(srv.drop_calls, (std::vector<size_t>{3, 2, 3, 2}));
    EXPECT_EQ(srv.live, 0u);
    EXPECT_FALSE(srv.accepting);
    EXPECT_EQ(ctl.status().off_thread_rejects, 1u)
        << "every timer step ran on the io thread";
}

TEST(DashDrainScheduler, IocStopDropsThePendingStep)
{
    // Plain SIGTERM path: main calls ioc.stop(). The pending step never runs,
    // so a drain cannot delay shutdown.
    boost::asio::io_context ioc;
    FakeServer srv;
    srv.live = 10;
    RampDownController<FakeServer> ctl(
        srv, {4, 25},
        [&ioc] { return ioc.get_executor().running_in_this_thread(); });
    RampDownScheduler<FakeServer> sched(ioc, ctl, 1h);
    boost::asio::post(ioc, [&] { sched.start(); ioc.stop(); });
    ioc.run();
    EXPECT_EQ(ctl.state(), DrainState::Draining);
    EXPECT_TRUE(srv.drop_calls.empty());
    EXPECT_FALSE(srv.accepting);
}

// ── 7. Live count at begin() (#2146 review F4) ──────────────────────────────
TEST(DashDrainController, BeginCountsLiveSessionsOnly)
{
    // 10 listed, 6 connected (4 closed, not yet pruned). Step 1 must close
    // 6 - floor(6*3/4) = 2 (a third), not 3 of 6 (half) as a listed-count
    // snapshot (initial 10, target 7) would.
    LazyPruneServer srv;
    srv.listed = 10;
    srv.connected = 6;
    RampDownController<LazyPruneServer> ctl(srv, {4, 25}, on_io);
    ASSERT_TRUE(ctl.begin());
    EXPECT_EQ(ctl.status().initial_sessions, 6u);
    const size_t want_closed[] = {2, 1, 2, 1};   // targets 4, 3, 1, 0
    const size_t want_left[]   = {4, 3, 1, 0};
    for (size_t k = 0; k < 4; ++k) {
        EXPECT_EQ(ctl.step(), want_closed[k]) << "step " << k + 1;
        EXPECT_EQ(srv.connected, want_left[k]) << "step " << k + 1;
    }
    EXPECT_TRUE(ctl.done());
    EXPECT_EQ(srv.listed, 10u) << "no prune happened";
}

// ── 8. A throwing step does not stall the drain (F5) ────────────────────────
namespace {
struct ThrowOnceServer {
    size_t   live{0};
    int      throw_on_call{2};        // the drop_sessions call that throws
    int      calls{0};
    std::vector<size_t> drop_calls;

    void set_accepting(bool) {}
    size_t get_live_session_count() const { return live; }
    uint64_t get_refused_draining() const { return 0; }
    size_t drop_sessions(size_t n)
    {
        if (++calls == throw_on_call) throw std::runtime_error("drop failed");
        drop_calls.push_back(n);
        const size_t k = n < live ? n : live;
        live -= k;
        return k;
    }
};
} // namespace

TEST(DashDrainController, ThrowingStepIsCountedAndTheNextStepClosesTheRest)
{
    ThrowOnceServer srv;
    srv.live = 10;
    RampDownController<ThrowOnceServer> ctl(srv, {4, 25}, on_io);
    ASSERT_TRUE(ctl.begin());
    EXPECT_EQ(ctl.step(), 3u);                 // 10 -> 7
    size_t closed = 99;
    EXPECT_NO_THROW(closed = ctl.step());      // drop throws: counted, nothing closed
    EXPECT_EQ(closed, 0u);
    EXPECT_EQ(ctl.status().step, 2u);
    EXPECT_EQ(ctl.status().step_errors, 1u);
    EXPECT_EQ(ctl.step(), 5u);                 // target 2: 7 -> 2
    EXPECT_EQ(ctl.step(), 2u);                 // target 0
    EXPECT_TRUE(ctl.done());
    EXPECT_EQ(srv.live, 0u);
}

TEST(DashDrainScheduler, ThrowingStepStillEndsTheDrainOnTheTimer)
{
    boost::asio::io_context ioc;
    ThrowOnceServer srv;
    srv.live = 10;
    RampDownController<ThrowOnceServer> ctl(
        srv, {4, 25},
        [&ioc] { return ioc.get_executor().running_in_this_thread(); });
    RampDownScheduler<ThrowOnceServer> sched(ioc, ctl, 2ms);
    EXPECT_FALSE(sched.started());
    boost::asio::post(ioc, [&] { sched.start(); });
    ioc.run_for(5s);
    EXPECT_TRUE(sched.started());
    EXPECT_TRUE(ctl.done()) << "the drain stalled after the throwing step";
    EXPECT_EQ(ctl.status().step_errors, 1u);
    EXPECT_EQ(srv.live, 0u);
}

// ── 10. begin() is all-or-nothing (re-review N2) ────────────────────────────
namespace {
struct ThrowOnCountServer {
    bool   accepting{true};
    size_t live{5};
    bool   throw_count{true};

    void set_accepting(bool a) { accepting = a; }
    size_t get_live_session_count() const
    {
        if (throw_count) throw std::runtime_error("session mutex failed");
        return live;
    }
    uint64_t get_refused_draining() const { return 0; }
    size_t drop_sessions(size_t n)
    {
        const size_t k = n < live ? n : live;
        live -= k;
        return k;
    }
};
} // namespace

TEST(DashDrainController, ThrowingBeginRestoresAcceptAndCanRetry)
{
    ThrowOnCountServer srv;
    RampDownController<ThrowOnCountServer> ctl(srv, {4, 25}, on_io);
    bool ok = true;
    EXPECT_NO_THROW(ok = ctl.begin());
    EXPECT_FALSE(ok);
    EXPECT_TRUE(srv.accepting) << "a failed begin() must not leave stratum refusing";
    EXPECT_EQ(ctl.state(), DrainState::Idle);
    EXPECT_EQ(ctl.status().begin_errors, 1u);
    EXPECT_EQ(ctl.step(), 0u) << "nothing started, so a step does nothing";

    srv.throw_count = false;
    ASSERT_TRUE(ctl.begin()) << "begin() runs again after a failure";
    EXPECT_FALSE(srv.accepting);
    EXPECT_EQ(ctl.status().initial_sessions, 5u);
    EXPECT_EQ(ctl.status().begin_errors, 1u);
}

TEST(DashDrainScheduler, FailedBeginSchedulesNothing)
{
    boost::asio::io_context ioc;
    ThrowOnCountServer srv;
    RampDownController<ThrowOnCountServer> ctl(
        srv, {2, 25},
        [&ioc] { return ioc.get_executor().running_in_this_thread(); });
    RampDownScheduler<ThrowOnCountServer> sched(ioc, ctl, 2ms);
    bool started = true;
    boost::asio::post(ioc, [&] { started = sched.start(); });
    ioc.run_for(200ms);
    EXPECT_FALSE(started);
    EXPECT_FALSE(sched.started());
    EXPECT_TRUE(srv.accepting);
    EXPECT_EQ(srv.live, 5u) << "no step may run after a failed begin()";
}

// ── 11. SIGUSR1 trigger (re-review N1) ──────────────────────────────────────
#if defined(SIGUSR1)
namespace {
struct FakeSched {
    int  start_calls{0};
    bool fail_start{false};
    bool is_started{false};

    bool started() const { return is_started; }
    bool start()
    {
        ++start_calls;
        if (fail_start) return false;
        is_started = true;
        return true;
    }
};

using SigHandler = void (*)(int);

SigHandler sigusr1_handler()
{
    struct sigaction sa {};
    sigaction(SIGUSR1, nullptr, &sa);
    return sa.sa_handler;
}

// Puts the test process's SIGUSR1 disposition back after each test.
struct RestoreSigusr1 {
    struct sigaction old {};
    RestoreSigusr1() { sigaction(SIGUSR1, nullptr, &old); }
    ~RestoreSigusr1() { sigaction(SIGUSR1, &old, nullptr); }
};

// Runs ready handlers and the reactor without blocking until done() or the
// round budget runs out. raise() delivers to this thread before it returns,
// so a caught signal is already in boost's pipe when the pump starts.
template <class Done>
bool pump_until(boost::asio::io_context& ioc, Done done, int rounds = 500)
{
    for (int i = 0; i < rounds; ++i) {
        ioc.restart();
        ioc.poll();
        if (done()) return true;
        std::this_thread::sleep_for(2ms);
    }
    return done();
}

void pump(boost::asio::io_context& ioc)
{
    pump_until(ioc, [] { return false; }, 25);
}
} // namespace

TEST(DashDrainTrigger, SignalsBeforeTheRunLoopAreDroppedNotQueued)
{
    RestoreSigusr1 restore;
    boost::asio::io_context ioc;
    FakeSched sched;
    {
        DrainSignalTrigger<FakeSched> trig(ioc, /*armed=*/true);
        EXPECT_EQ(sigusr1_handler(), SIG_IGN)
            << "armed: SIGUSR1 must not take its default action during startup";
        ASSERT_EQ(std::raise(SIGUSR1), 0);     // startup: dropped
        trig.attach(&sched);
        EXPECT_FALSE(trig.live()) << "the trigger goes live on the run loop, not in attach()";
        ASSERT_EQ(std::raise(SIGUSR1), 0);     // attached, run loop not started: dropped
        ASSERT_TRUE(pump_until(ioc, [&] { return trig.live(); }));
        pump(ioc);
        EXPECT_EQ(sched.start_calls, 0)
            << "a SIGUSR1 sent before the run loop started the drain";

        ASSERT_EQ(std::raise(SIGUSR1), 0);     // live: starts the drain
        EXPECT_TRUE(pump_until(ioc, [&] { return sched.start_calls == 1; }));
        ASSERT_EQ(std::raise(SIGUSR1), 0);     // already started: ignored
        EXPECT_TRUE(pump_until(ioc, [&] { return trig.ignored() == 1u; }));
        EXPECT_EQ(sched.start_calls, 1);
    }
    EXPECT_EQ(sigusr1_handler(), SIG_IGN)
        << "SIGUSR1 must stay ignored after the trigger goes away (shutdown)";
}

TEST(DashDrainTrigger, AFailedStartIsRetriedByTheNextSignal)
{
    RestoreSigusr1 restore;
    boost::asio::io_context ioc;
    FakeSched sched;
    sched.fail_start = true;
    DrainSignalTrigger<FakeSched> trig(ioc, true);
    trig.attach(&sched);
    ASSERT_TRUE(pump_until(ioc, [&] { return trig.live(); }));
    ASSERT_EQ(std::raise(SIGUSR1), 0);
    ASSERT_TRUE(pump_until(ioc, [&] { return sched.start_calls == 1; }));
    EXPECT_FALSE(sched.started());
    EXPECT_EQ(trig.ignored(), 0u);
    sched.fail_start = false;
    ASSERT_EQ(std::raise(SIGUSR1), 0);
    ASSERT_TRUE(pump_until(ioc, [&] { return sched.start_calls == 2; }));
    EXPECT_TRUE(sched.started());
}

TEST(DashDrainTrigger, NotAttachedStaysIgnored)
{
    RestoreSigusr1 restore;
    boost::asio::io_context ioc;
    DrainSignalTrigger<FakeSched> trig(ioc, true);   // no stratum acceptor: no attach
    ASSERT_EQ(std::raise(SIGUSR1), 0);               // must not terminate the test
    pump(ioc);
    EXPECT_FALSE(trig.live());
    EXPECT_EQ(sigusr1_handler(), SIG_IGN);
}

TEST(DashDrainTrigger, UnarmedLeavesSigusr1Alone)
{
    RestoreSigusr1 restore;
    std::signal(SIGUSR1, SIG_DFL);
    boost::asio::io_context ioc;
    FakeSched sched;
    {
        DrainSignalTrigger<FakeSched> trig(ioc, false);
        EXPECT_EQ(sigusr1_handler(), SIG_DFL);
        trig.attach(&sched);
        pump(ioc);
        EXPECT_FALSE(trig.live());
        EXPECT_EQ(sigusr1_handler(), SIG_DFL);
    }
    EXPECT_EQ(sigusr1_handler(), SIG_DFL);
    EXPECT_EQ(sched.start_calls, 0);
}
#endif // SIGUSR1

// ── 9. Arming: flags, settings file, main wiring (F1/F3/F7) ─────────────────
namespace {
DrainArg run_arg(DrainSettings& d, std::vector<const char*> argv, int& i, std::string& err)
{
    return parse_drain_arg(d, static_cast<int>(argv.size()), argv.data(), i, err);
}
} // namespace

TEST(DashDrainArming, DefaultIsUnarmed)
{
    const DrainSettings d;
    EXPECT_FALSE(d.armed);
    EXPECT_EQ(d.cfg.steps, 4u);
    EXPECT_EQ(d.cfg.step_share_periods, 25u);
}

TEST(DashDrainArming, FlagParseBoundsAndArming)
{
    std::string err;
    {   // not a drain flag: untouched, i not moved
        DrainSettings d; int i = 1;
        EXPECT_EQ(run_arg(d, {"c2pool-dash", "--run"}, i, err), DrainArg::NotDrain);
        EXPECT_EQ(i, 1);
        EXPECT_FALSE(d.armed);
    }
    {   // the bare flag arms with the defaults
        DrainSettings d; int i = 1;
        EXPECT_EQ(run_arg(d, {"x", "--drain-on-sigusr1"}, i, err), DrainArg::Consumed);
        EXPECT_EQ(i, 1);
        EXPECT_TRUE(d.armed);
        EXPECT_EQ(d.cfg.steps, 4u);
    }
    {   // a value flag sets its value, arms, and consumes the value
        DrainSettings d; int i = 1;
        EXPECT_EQ(run_arg(d, {"x", "--drain-steps", "8"}, i, err), DrainArg::Consumed);
        EXPECT_EQ(i, 2);
        EXPECT_TRUE(d.armed);
        EXPECT_EQ(d.cfg.steps, 8u);
        i = 1;
        EXPECT_EQ(run_arg(d, {"x", "--drain-step-share-periods", "10"}, i, err), DrainArg::Consumed);
        EXPECT_EQ(d.cfg.step_share_periods, 10u);
        EXPECT_EQ(d.cfg.steps, 8u);
    }
    for (const char* ok : {"1", "1000"}) {
        DrainSettings d; int i = 1;
        EXPECT_EQ(run_arg(d, {"x", "--drain-steps", ok}, i, err), DrainArg::Consumed) << ok;
    }
    // Out of bounds or not a plain decimal: Bad, and d unchanged.
    for (const char* bad : {"0", "1001", "-1", "+5", " 5", "5 ", "5x", "", "0x10",
                            "4294967296", "99999999999"}) {
        DrainSettings d; int i = 1; err.clear();
        EXPECT_EQ(run_arg(d, {"x", "--drain-steps", bad}, i, err), DrainArg::Bad) << "'" << bad << "'";
        EXPECT_FALSE(d.armed) << "'" << bad << "'";
        EXPECT_EQ(d.cfg.steps, 4u) << "'" << bad << "'";
        EXPECT_FALSE(err.empty());
        DrainSettings p; i = 1;
        EXPECT_EQ(run_arg(p, {"x", "--drain-step-share-periods", bad}, i, err), DrainArg::Bad) << "'" << bad << "'";
        EXPECT_FALSE(p.armed);
    }
    {   // a missing value is Bad
        DrainSettings d; int i = 1; err.clear();
        EXPECT_EQ(run_arg(d, {"x", "--drain-steps"}, i, err), DrainArg::Bad);
        EXPECT_NE(err.find("requires a value"), std::string::npos);
        EXPECT_FALSE(d.armed);
    }
}

TEST(DashDrainArming, SettingsFileKeysApplyLikeTheFlags)
{
    using O = std::optional<std::string>;
    const O none;
    {   // no key in the file: nothing changes
        DrainSettings d;
        EXPECT_EQ(apply_drain_file(d, none, none, none), "");
        EXPECT_FALSE(d.armed);
    }
    {   // drain_on_sigusr1 = true arms with the defaults (the F1 case)
        DrainSettings d;
        EXPECT_EQ(apply_drain_file(d, O("true"), none, none), "");
        EXPECT_TRUE(d.armed);
        EXPECT_EQ(d.cfg.steps, 4u);
        EXPECT_EQ(d.cfg.step_share_periods, 25u);
    }
    {   // false leaves it unarmed
        DrainSettings d;
        EXPECT_EQ(apply_drain_file(d, O("false"), none, none), "");
        EXPECT_FALSE(d.armed);
    }
    {   // a value key sets its value and arms
        DrainSettings d;
        EXPECT_EQ(apply_drain_file(d, none, O("8"), O("10")), "");
        EXPECT_TRUE(d.armed);
        EXPECT_EQ(d.cfg.steps, 8u);
        EXPECT_EQ(d.cfg.step_share_periods, 10u);
    }
    {   // false never disarms a drain the command line armed
        DrainSettings d;
        d.armed = true;
        EXPECT_EQ(apply_drain_file(d, O("false"), none, none), "");
        EXPECT_TRUE(d.armed);
    }
    // Refusals: d unchanged, the reason names the key.
    struct Bad { O on, steps, periods; const char* key; };
    const Bad bads[] = {
        {O("false"), O("8"), none,     "drain_on_sigusr1"},   // contradiction
        {O("yes"),   none,   none,     "drain_on_sigusr1"},
        {none,       O("0"), none,     "steps"},
        {none,       O("1001"), none,  "steps"},
        {none,       O("-3"), none,    "stratum.drain_steps"},
        {none,       none,   O("0"),   "step length"},
        {none,       none,   O("abc"), "stratum.drain_step_share_periods"},
    };
    for (const Bad& b : bads) {
        DrainSettings d;
        const std::string why = apply_drain_file(d, b.on, b.steps, b.periods);
        EXPECT_NE(why.find(b.key), std::string::npos) << why;
        EXPECT_FALSE(d.armed) << why;
        EXPECT_EQ(d.cfg.steps, 4u) << why;
        EXPECT_EQ(d.cfg.step_share_periods, 25u) << why;
    }
}

// Source text guard over main_dash.cpp (comments stripped): the drain stays
// default-off and both arming surfaces are wired.
TEST(DashDrainArming, MainDashWiringIsDefaultOff)
{
    std::ifstream in(DASH_MAIN_SRC);
    ASSERT_TRUE(in.good()) << "cannot open " << DASH_MAIN_SRC;
    std::stringstream buf; buf << in.rdbuf();
    std::string code;
    std::istringstream lines(buf.str());
    for (std::string line; std::getline(lines, line);) {
        const auto c = line.find("//");
        code += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
    }
    auto count = [&code](const std::string& needle) {
        size_t n = 0;
        for (size_t p = code.find(needle); p != std::string::npos; p = code.find(needle, p + 1)) ++n;
        return n;
    };
    // One settings object, default-constructed (armed = false, test above).
    EXPECT_EQ(count("dash::drain::DrainSettings g_drain;"), 1u);
    // Both arming surfaces go through the pure, KAT-pinned functions.
    EXPECT_EQ(count("dash::drain::parse_drain_arg(g_drain,"), 1u);
    EXPECT_EQ(count("dash::drain::apply_drain_file("), 1u);
    EXPECT_NE(code.find("file_str(\"stratum.drain_on_sigusr1\")"), std::string::npos);
    EXPECT_NE(code.find("file_str(\"stratum.drain_steps\")"), std::string::npos);
    EXPECT_NE(code.find("file_str(\"stratum.drain_step_share_periods\")"), std::string::npos);
    // The three spellings parse_drain_arg accepts appear once each as strcmp
    // literals in main_dash, where the catalog tripwire
    // (ci/check_param_catalog.py) looks for them.
    EXPECT_EQ(count("std::strcmp(argv[i], \"--drain-on-sigusr1\")"), 1u);
    EXPECT_EQ(count("std::strcmp(argv[i], \"--drain-steps\")"), 1u);
    EXPECT_EQ(count("std::strcmp(argv[i], \"--drain-step-share-periods\")"), 1u);
    // SIGUSR1 is handled only by the KAT-pinned DrainSignalTrigger: no
    // signal_set or signal() call of main_dash's own touches it.
    EXPECT_EQ(count("(ioc, SIGUSR1)"), 0u);
    EXPECT_EQ(count("signal(SIGUSR1"), 0u);
    // One trigger, armed only by g_drain.armed, constructed right after the
    // SIGINT/SIGTERM set; attached once, after the scheduler exists and
    // before the run loop.
    EXPECT_EQ(count("drain_trigger(ioc, g_drain.armed);"), 1u);
    EXPECT_EQ(count("drain_trigger.attach(drain_sched.get());"), 1u);
    const size_t term_set   = code.find("io::signal_set signals(ioc, SIGINT, SIGTERM);");
    const size_t trig_make  = code.find("drain_trigger(ioc, g_drain.armed);");
    const size_t sched_make = code.find("drain_sched = std::make_unique<");
    const size_t trig_att   = code.find("drain_trigger.attach(drain_sched.get());");
    const size_t run_loop   = code.find("            ioc.run();");
    ASSERT_NE(term_set, std::string::npos);
    ASSERT_NE(trig_make, std::string::npos);
    ASSERT_NE(sched_make, std::string::npos);
    ASSERT_NE(trig_att, std::string::npos);
    ASSERT_NE(run_loop, std::string::npos);
    EXPECT_LT(term_set, trig_make);
    EXPECT_LT(trig_make, sched_make) << "SIGUSR1 must be ignored before the scheduler exists";
    EXPECT_LT(sched_make, trig_att);
    EXPECT_LT(trig_att, run_loop);
    // The settings-file drain keys are checked before the
    // --dump-resolved-config exit (re-review N3).
    const size_t file_apply = code.find("dash::drain::apply_drain_file(");
    const size_t dump_exit  = code.find("if (want_dump_config) { cs::dump_resolved(rc); return 0; }");
    ASSERT_NE(dump_exit, std::string::npos);
    EXPECT_LT(file_apply, dump_exit) << "--dump-resolved-config must not skip the drain checks";
    // The status route exists only when armed.
    EXPECT_EQ(count("g_drain.armed ? std::make_shared<DrainRoute>() : nullptr"), 1u);
}
