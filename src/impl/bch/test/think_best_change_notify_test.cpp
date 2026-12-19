// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The BCH think/clean cycles tell the miners about every best-share change,
// once. Port of src/impl/ltc/test/think_best_change_notify_test.cpp (LTC
// #2266) to the bch test tree.
//
// Driven on a REAL bch::NodeImpl (through bch::Legacy) with its real compute
// thread (m_think_pool) and a test-owned io_context standing in for the io
// thread: run_think() and clean_tracker() post their compute phase to the
// compute thread, which posts the IO-phase epilogue to the io_context; the
// test runs that io_context until the pipeline is idle. The sharechain is a
// hand-built verified trunk, so the REAL ShareTracker::think() elects its tip.
//
//   [1] clean_tracker() runs think() twice. Step 1 set the best share silently
//       and Step 4 compared its own result against Step 1's, so a best share
//       Step 1 moved never reached m_on_best_share_changed. Now it fires once,
//       and a clean that moves nothing fires nothing. The first election of a
//       node (null -> tip) made by a clean is a change too.
//   [2] A clean best change is re-advertised to a connected peer (a real
//       loopback socket), as a think's is.
//   [3] A run_think() that finds a cycle in flight was dropped. Three requests
//       made while a cycle holds the slot are served by exactly one think
//       posted from the cycle's epilogue.
//   [4] The window: the compute thread has elected and released the tracker
//       lock, the epilogue has not run. A share minted then (its
//       notify_local_share -> run_think is skipped) is elected by the
//       re-posted think. The same when the cycle that holds the slot is a
//       clean.
//   [5] A best-share handler that throws in the clean IO phase (std::exception
//       or not) still releases the think slot and the clean flag: the next
//       run_think() runs. One that throws in the run_think IO phase still
//       serves a skipped request.
//   [6] The think path itself: one notification per change, none without one,
//       and the re-advert (controls: they hold before and after).
//   [7] The think slot (port of LTC #2659). The think watchdog is log-only:
//       a cycle wedged under the tracker lock past the overdue mark keeps
//       the slot, no second cycle is dispatched over it, and it is reported
//       once per period. A clean_tracker() that loses the slot to a think is
//       owed: the think's epilogue runs one clean (for any number of lost
//       attempts), inline, ahead of every run_think() queued on the io
//       thread; its work runs on the compute thread. A dispatch that throws
//       after the slot was taken gives the slot back, and an owed clean whose
//       dispatch throws does not cancel the owed think.
//
// [7] uses the node's two test seams: before_cycle_dispatch (io thread, just
// before a cycle is posted; a case makes it throw) and on_cycle_locked
// (compute thread, right after a cycle took the exclusive lock; a case holds
// a cycle there or records which thread ran it).
//
// The window needs no hook in the node: the test thread is the io thread, so
// the slot stays held until the test runs the io_context. The compute phase is
// over once the test reads the elected best under the shared tracker lock.
// LTC's HTTP-thread cases are not ported: BCH has no posted think kick,
// notify_local_share calls run_think() inline on its caller.
//
// HARNESS: plain int main()/CHECK; runs from the already-allowlisted
// bch_embedded_block_broadcast_test executable
// (run_think_best_change_notify_checks()).
// ---------------------------------------------------------------------------

#include <impl/bch/node.hpp>
#include <impl/bch/share.hpp>

#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/socket.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <exception>
#include <filesystem>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <source_location>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

#include "think_pipeline_settle.hpp"

namespace {

using bch_test::settle;
using boost::asio::ip::tcp;

int g_failures = 0;
int g_case_failures = 0;

#define CHECK(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; } } while (0)
#define REQUIRE(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; return; } } while (0)

uint256 H(uint64_t n) { return uint256(0x100000 + n); }

std::string hex16(const uint256& h) { return h.GetHex().substr(48); }

constexpr uint32_t kBits = 0x1e0fffff;   // uniform per-share work

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// A private data dir per case, as the other NodeImpl KATs on this target.
class PrivateDataDir
{
public:
    PrivateDataDir()
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-bch-thinknotify-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
        std::filesystem::remove_all(m_dir);
        std::filesystem::create_directories(m_dir);
        core::filesystem::set_data_dir(m_dir);
    }
    ~PrivateDataDir()
    {
        core::filesystem::set_data_dir(m_prev);
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }

private:
    std::filesystem::path m_prev;
    std::filesystem::path m_dir;
};

// The real NodeImpl (through bch::Legacy, default-constructible: no LevelDB,
// no timers). The io_context is the test's, so the cycles' epilogues run when
// the test says.
class ThinkNode : public bch::Legacy
{
public:
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    explicit ThinkNode(boost::asio::io_context& ioc)
    {
        this->m_chain = &this->m_tracker.chain;
        this->m_context = &ioc;
    }

    bool think_running() const { return this->m_think_running.load(); }
    bool clean_running() const { return this->m_clean_running.load(); }

    // Runs on the io thread just before a cycle is posted to the compute
    // thread; a case makes a dispatch throw from it.
    std::function<void(bool clean)> on_dispatch;
    // Runs on the compute thread right after a cycle took the exclusive
    // tracker lock; a case holds a cycle there or records its thread.
    std::function<void(bool clean)> on_locked;
    std::atomic<uint64_t> think_dispatches{0};
    void before_cycle_dispatch(bool clean) override
    {
        if (on_dispatch)
            on_dispatch(clean);
        if (!clean)
            think_dispatches.fetch_add(1);
    }
    void on_cycle_locked(bool clean) override
    {
        if (on_locked)
            on_locked(clean);
    }

    /// run_think() cycles dispatched so far (cleans are not counted).
    uint64_t think_cycles() const { return think_dispatches.load(); }
    /// Cycles dispatched so far, think and clean (the watchdog generation).
    uint64_t generation() const { return this->m_think_generation.load(); }
    bool rethink_pending() const { return this->m_rethink_pending.load(); }
    bool clean_owed() const { return this->m_clean_owed.load(); }
    void set_watchdog_timeout(std::chrono::milliseconds t) { this->m_think_watchdog_timeout = t; }
    uint64_t watchdog_fired() const { return this->m_think_watchdog_fired.load(); }
    int64_t watchdog_deadline_ns() const { return this->m_think_deadline_ns.load(); }

    void set_best(const uint256& h) { this->m_best_share_hash = h; }
    void add_peer(uint64_t nonce, bch::NodeImpl::peer_ptr peer) { this->m_peers[nonce] = std::move(peer); }

    /// A verified share on `prev` (the caller holds the tracker lock, or no
    /// cycle is running).
    void add_verified(const uint256& h, const uint256& prev)
    {
        auto* sh = new bch::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = 36;
        sh->m_bits = kBits;
        sh->m_max_bits = kBits;
        sh->m_timestamp = static_cast<uint32_t>(std::time(nullptr));
        // The plain fields BaseShare leaves unset; the re-advert packs them.
        sh->m_nonce = 0;
        sh->m_subsidy = 0;
        sh->m_donation = 0;
        sh->m_absheight = 0;
        sh->m_last_txout_nonce = 0;
        bch::ShareType st;
        st = sh;
        this->m_tracker.add(st);
        this->m_tracker.verified.add(this->m_tracker.chain.get_share(h));
    }

    /// A rooted verified trunk H(1)..H(n); returns its tip.
    uint256 build_trunk(int n)
    {
        uint256 prev;
        for (int i = 1; i <= n; ++i) {
            add_verified(H(static_cast<uint64_t>(i)), prev);
            prev = H(static_cast<uint64_t>(i));
        }
        return prev;
    }

    uint256 best_locked()
    {
        std::shared_lock<std::shared_mutex> lk(this->tracker_mutex());
        return this->m_best_share_hash;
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
    QuietLog quiet;
    PrivateDataDir dir;
    boost::asio::io_context ioc;        // outlives the node (declared first)
    std::unique_ptr<ThinkNode> node = std::make_unique<ThinkNode>(ioc);
    std::atomic<int> notified{0};
    Fixture()
    {
        node->set_on_best_share_changed([this] { notified.fetch_add(1); });
    }
    // Join the compute thread before the node goes (a case may leave early).
    ~Fixture() { node->stop_for_teardown(); }
};

// -- [1] clean_tracker: a best share moved by Step 1 is notified --

// The node's best share is H(11); H(12) has joined the chain on top of it and
// no think has elected it yet. The periodic clean's Step 1 think() elects
// H(12), Step 4 re-elects H(12). The miners must hear about H(12) once.
void CleanStep1MoveNotifiesOnce()
{
    Fixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->set_best(H(11));

    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");

    CHECK(f.node->best_locked() == tip, "clean's think() elects the new tip, best " << hex16(f.node->best_locked()));
    CHECK(f.notified.load() == 1,
          "a best share moved by clean_tracker Step 1 fires the slot exactly once, fired "
          << f.notified.load() << " (0: Step 4 compared against Step 1's own result)");

    // A clean that moves nothing notifies nothing.
    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == tip, "the best share stays");
    CHECK(f.notified.load() == 1, "no change, no work refresh, fired " << f.notified.load());
    CHECK(f.node->think_cycles() == 0u,
          "no run_think() cycle ran: nothing was skipped");
}

// The first election of a node (null -> tip) made by a clean is a change too.
void CleanFirstElectionNotifiesOnce()
{
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);

    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");

    CHECK(f.node->best_locked() == tip, "the clean elects the tip");
    CHECK(f.notified.load() == 1, "the first election fires the slot once, fired " << f.notified.load());
}

// -- [5] a throwing best-share handler does not wedge the pipeline --

// A throwing work refresh in the clean epilogue must not leave the think slot
// or the clean flag held: the next run_think() and the next clean still run.
void CleanEpilogueThrowReleasesBothFlags()
{
    for (const bool std_exception : {true, false})
    {
        const char* kind = std_exception ? "std::exception" : "non-std throw";
        Fixture f;
        std::atomic<int> threw{0};
        f.node->set_on_best_share_changed([&threw, std_exception] {
            threw.fetch_add(1);
            if (std_exception)
                throw std::runtime_error("work refresh failed");
            throw 7;
        });
        const uint256 tip = f.node->build_trunk(10);

        f.node->clean_tracker();
        REQUIRE(settle(*f.node, f.ioc), kind << ": the slot stayed held after the epilogue threw");
        CHECK(threw.load() == 1, kind << ": the handler ran once, ran " << threw.load());
        CHECK(!f.node->think_running(), kind << ": the think slot is released");
        CHECK(!f.node->clean_running(), kind << ": the clean flag is released");

        const auto cycles = f.node->think_cycles();
        f.node->run_think();
        REQUIRE(settle(*f.node, f.ioc), kind << ": the pipeline did not go idle");
        CHECK(f.node->think_cycles() == cycles + 1, kind << ": run_think() ran after the throw");

        // The clean flag is free too: a share on the tip is elected by the next clean.
        {
            std::unique_lock<std::shared_mutex> lk(f.node->tracker_mutex());
            f.node->add_verified(H(11), tip);
        }
        f.node->clean_tracker();
        REQUIRE(settle(*f.node, f.ioc), kind << ": the pipeline did not go idle");
        CHECK(f.node->best_locked() == H(11), kind << ": the next clean ran");
        CHECK(threw.load() == 2, kind << ": and fired the slot for its change, ran " << threw.load());
        CHECK(!f.node->think_running() && !f.node->clean_running(), kind << ": both released again");
    }
}

// A throwing work refresh in the run_think epilogue releases the slot and
// still serves a run_think() skipped during the cycle.
void RunThinkEpilogueThrowStillServesTheSkippedRequest()
{
    for (const bool std_exception : {true, false})
    {
        const char* kind = std_exception ? "std::exception" : "non-std throw";
        Fixture f;
        std::atomic<int> threw{0};
        f.node->set_on_best_share_changed([&threw, std_exception] {
            threw.fetch_add(1);
            if (std_exception)
                throw std::runtime_error("work refresh failed");
            throw 7;
        });
        f.node->build_trunk(10);
        const auto cycles = f.node->think_cycles();

        f.node->run_think();                 // owns the slot until its epilogue runs
        REQUIRE(f.node->think_running(), kind << ": the cycle holds the slot");
        f.node->run_think();                 // skipped
        REQUIRE(settle(*f.node, f.ioc), kind << ": the slot stayed held after the epilogue threw");

        CHECK(threw.load() == 1, kind << ": the handler ran once, ran " << threw.load());
        CHECK(f.node->think_cycles() == cycles + 2,
              kind << ": the skipped run_think() is served after the throw, cycles "
              << (f.node->think_cycles() - cycles));
        CHECK(!f.node->think_running(), kind << ": the think slot is released");
    }
}

// -- [6] the think path: one notification per change --

void RunThinkMoveNotifiesOnceAndNoChangeNotifiesNothing()
{
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);

    f.node->run_think();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == tip, "the think elects the tip");
    CHECK(f.notified.load() == 1, "one notification, fired " << f.notified.load());

    f.node->run_think();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.notified.load() == 1, "an unchanged best share is not re-notified, fired " << f.notified.load());

    // A new share on the tip, then a think: one more notification.
    {
        std::unique_lock<std::shared_mutex> lk(f.node->tracker_mutex());
        f.node->add_verified(H(11), tip);
    }
    f.node->run_think();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == H(11), "the new share is elected");
    CHECK(f.notified.load() == 2, "one more notification, fired " << f.notified.load());
}

// -- [3] a run_think() skipped while a cycle is in flight runs once afterwards --

// Three requests land while the first cycle holds the slot: exactly one more
// think runs for all of them (think() is a full re-election), not zero, not
// three.
void SkippedRunThinkRunsExactlyOnceAfterTheCycle()
{
    Fixture f;
    f.node->build_trunk(10);
    const auto cycles = f.node->think_cycles();

    f.node->run_think();                 // owns the slot until its epilogue runs
    REQUIRE(f.node->think_running(), "the cycle holds the slot");
    f.node->run_think();                 // skipped
    f.node->run_think();                 // skipped
    f.node->run_think();                 // skipped
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");

    CHECK(f.node->think_cycles() == cycles + 2,
          "the skipped run_think() requests are served by exactly one more think, cycles "
          << (f.node->think_cycles() - cycles) << " (1: they were dropped)");
    CHECK(!f.node->think_running(), "the slot is free");

    // Nothing is owed any more: an idle node runs nothing on its own.
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->think_cycles() == cycles + 2, "an idle node runs no think");
}

// -- [4] a share minted in the window is elected --

// A local mint in the window, made the way the stratum path makes it: on the
// io thread (here the test thread), notify_local_share -> run_think inline.
// The caller has seen the cycle's elected best under the shared lock, so the
// compute phase has released the tracker lock; the io_context has not run, so
// the cycle's epilogue has not run and the slot is held. Settles the pipeline.
void mint_in_the_window(ThinkNode& node, boost::asio::io_context& ioc, const uint256& tip)
{
    {
        std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
        node.add_verified(H(11), tip);
    }
    REQUIRE(node.think_running(), "the epilogue must not have run yet: the window was not hit");
    node.notify_local_share(H(11));   // the mint path's tail; its run_think() is skipped
    REQUIRE(node.think_running(), "the slot is still the cycle's");
    REQUIRE(settle(node, ioc), "the pipeline did not go idle");
}

// The production window: the compute thread has elected and released the
// tracker lock, the epilogue has not run yet, and a local share is minted on
// the new tip; its run_think() is skipped (the slot is held). The minted
// share must become the best share and the miners must hear about it.
void ShareMintedBetweenLockReleaseAndEpilogueIsElected()
{
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    const auto cycles = f.node->think_cycles();

    f.node->run_think();
    REQUIRE(wait_for([&] { return f.node->best_locked() == tip; }), "cycle 1 never elected the tip");
    mint_in_the_window(*f.node, f.ioc, tip);
    REQUIRE(g_case_failures == 0, "the window");

    CHECK(f.node->best_locked() == H(11),
          "the share minted in the window is elected, best " << hex16(f.node->best_locked())
          << " (its run_think was dropped)");
    CHECK(f.notified.load() == 2, "null -> H(10), then H(10) -> H(11), fired " << f.notified.load());
    CHECK(f.node->think_cycles() == cycles + 2, "one re-posted think, cycles " << (f.node->think_cycles() - cycles));
}

// A clean cycle holds the think slot too: a run_think() skipped during it is
// served when the clean releases.
void RunThinkSkippedDuringCleanRunsAfterIt()
{
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    const auto cycles = f.node->think_cycles();

    f.node->clean_tracker();
    // The clean holds the lock from Step 1 to Step 4: the best is readable
    // under the shared lock only once its compute phase is over.
    REQUIRE(wait_for([&] { return f.node->best_locked() == tip; }), "the clean never elected the tip");
    REQUIRE(f.node->clean_running(), "the clean's epilogue must not have run yet");
    mint_in_the_window(*f.node, f.ioc, tip);
    REQUIRE(g_case_failures == 0, "the window");

    CHECK(f.node->best_locked() == H(11),
          "the share minted during the clean is elected, best " << hex16(f.node->best_locked()));
    CHECK(f.notified.load() == 2, "null -> H(10) by the clean, then H(10) -> H(11), fired " << f.notified.load());
    CHECK(f.node->think_cycles() == cycles + 1, "one think posted by the clean's epilogue, cycles "
          << (f.node->think_cycles() - cycles));
    CHECK(!f.node->think_running() && !f.node->clean_running(), "both released");
}

// -- [7] the think slot (port of LTC #2659) --

// Sets the flags on scope exit: a case that returns early does not leave a
// held cycle waiting out its bound in the teardown's join.
struct Unblock {
    std::vector<std::atomic<bool>*> flags;
    ~Unblock()
    {
        for (auto* f : flags)
            f->store(true);
    }
};

// Cycle 1 is wedged under the tracker lock (held at on_cycle_locked) past two
// overdue periods: the watchdog reports it once per period. The slot is still
// cycle 1's: a run_think() made then is recorded, not dispatched. When cycle 1
// returns, its IO phase runs with no other cycle in existence (so none under
// the tracker lock), its release frees its own slot, the recorded think runs
// once, and the reports stop.
void WatchdogFireLeavesTheSlotToTheWedgedCycle()
{
    std::atomic<int> decided{0};
    std::atomic<bool> go{false};   // outlive the node: its seam reads them
    Fixture f;
    Unblock unblock{{&go}};
    const uint256 tip = f.node->build_trunk(10);
    f.node->set_watchdog_timeout(std::chrono::milliseconds(20));
    f.node->on_locked = [&](bool) {
        if (decided.fetch_add(1) == 0)
            (void)wait_for([&] { return go.load(); });   // cycle 1 only
    };
    // Cycle 1's IO phase (its work refresh): the cycles dispatched by then,
    // and whether cycle 1 still owned the slot.
    std::atomic<uint64_t> generation_at_io_phase{0};
    std::atomic<bool> slot_held_at_io_phase{false};
    f.node->set_on_best_share_changed([&] {
        if (f.notified.fetch_add(1) == 0) {
            generation_at_io_phase = f.node->generation();
            slot_held_at_io_phase = f.node->think_running();
        }
    });
    const auto gen0 = f.node->generation();

    f.node->run_think();
    REQUIRE(wait_for([&] { return decided.load() >= 1; }), "cycle 1 never took the lock");

    // Only the watchdog timer can run here: cycle 1 posts no epilogue until go.
    REQUIRE(wait_for([&] {
        f.ioc.restart();
        f.ioc.poll();
        return f.node->watchdog_fired() >= 2;
    }), "a cycle that stays overdue must be reported again every period (it was reported "
        << f.node->watchdog_fired() << " time(s))");
    CHECK(f.node->generation() == gen0 + 1, "both reports are cycle 1's");
    // The cycles that follow are not timed.
    f.node->set_watchdog_timeout(std::chrono::seconds(30));

    CHECK(f.node->think_running(),
          "the watchdog freed a slot its owner still holds: the next cycle is dispatched "
          "over the wedged one, whose release then clears that cycle's slot");
    f.node->run_think();
    CHECK(f.node->generation() == gen0 + 1,
          "a second cycle was dispatched while the wedged one holds the tracker lock");
    CHECK(f.node->rethink_pending(), "the request is recorded for the owner");

    go = true;
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");

    CHECK(generation_at_io_phase.load() == gen0 + 1,
          "the wedged cycle's IO phase ran with a newer cycle dispatched");
    CHECK(slot_held_at_io_phase.load(), "the wedged cycle's IO phase ran without owning the slot");
    CHECK(f.node->generation() == gen0 + 2,
          "the recorded run_think() runs exactly once after the wedged cycle released, cycles "
          << (f.node->generation() - gen0));
    CHECK(f.node->best_locked() == tip, "the tip is elected");
    CHECK(f.notified.load() == 1, "one change, fired " << f.notified.load());
    CHECK(!f.node->think_running(), "the slot is free");

    // The reports stop when the cycle returns: its epilogue (and the recorded
    // think's) clears the deadline, so a fire still queued reports nothing.
    const auto fired = f.node->watchdog_fired();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->watchdog_deadline_ns() == 0, "a returned cycle left its deadline armed");
    CHECK(f.node->watchdog_fired() == fired, "a returned cycle was reported");
}

// The slot (and m_clean_running for a clean) is taken before the cycle is
// posted to the compute thread. A throw in between leaves no epilogue to
// release it, and the watchdog is log-only: the dispatch itself gives the
// flags back, and the next request runs.
void DispatchThrowGivesTheSlotBack()
{
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    int failures = 1;
    f.node->on_dispatch = [&](bool) {
        if (failures-- > 0)
            throw std::runtime_error("dispatch failed");
    };

    bool threw = false;
    try { f.node->run_think(); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw, "the run_think() dispatch throws");
    REQUIRE(!f.node->think_running(),
            "a run_think() whose dispatch threw kept the slot: no think or clean ever runs again");
    f.node->run_think();
    CHECK(f.node->think_running(), "the next run_think() was not dispatched");
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == tip, "the tip is elected");
    CHECK(f.notified.load() == 1, "one change, fired " << f.notified.load());

    failures = 1;
    threw = false;
    try { f.node->clean_tracker(); } catch (const std::runtime_error&) { threw = true; }
    CHECK(threw, "the clean_tracker() dispatch throws");
    REQUIRE(!f.node->think_running(), "a clean_tracker() whose dispatch threw kept the think slot");
    REQUIRE(!f.node->clean_running(), "a clean_tracker() whose dispatch threw kept m_clean_running");
    f.node->clean_tracker();
    CHECK(f.node->clean_running(), "the next clean_tracker() was not dispatched");
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(!f.node->think_running() && !f.node->clean_running(), "both released");
}

// Records every cycle as it takes the tracker lock: whether it is a clean, and
// on which thread. Holds the first cycle until `go`, and the first clean until
// `go_clean`.
struct CycleLog {
    std::atomic<bool> go{false};
    std::atomic<bool> go_clean{true};
    std::atomic<int> decided{0};
    std::atomic<int> clean_decided{0};
    std::mutex mutex;
    std::string kinds;   // 'T' a think, 'C' a clean
    std::vector<std::thread::id> threads;   // one per cycle

    void attach(ThinkNode& node)
    {
        node.on_locked = [this](bool clean) {
            {
                std::lock_guard<std::mutex> lk(mutex);
                kinds += clean ? 'C' : 'T';
                threads.push_back(std::this_thread::get_id());
            }
            if (decided.fetch_add(1) == 0)
                (void)wait_for([this] { return go.load(); });
            if (clean && clean_decided.fetch_add(1) == 0)
                (void)wait_for([this] { return go_clean.load(); });
        };
    }
    std::string seen()
    {
        std::lock_guard<std::mutex> lk(mutex);
        return kinds;
    }
    // Every cycle ran on one thread, and it is not `io_thread`.
    bool all_on_one_thread_not(std::thread::id io_thread)
    {
        std::lock_guard<std::mutex> lk(mutex);
        for (const auto& id : threads)
            if (id != threads.front() || id == io_thread)
                return false;
        return !threads.empty();
    }
};

// Three clean_tracker() calls land while a think holds the slot. The think's
// epilogue runs exactly one clean for all of them; nothing else is owed. The
// clean runs on the thread the think did (the compute thread), not on the
// thread that runs the io_context (this one).
void CleanLostToAThinkRunsOnceWhenTheThinkReleases()
{
    CycleLog cycles;                 // outlives the node: its seam reads it
    Fixture f;
    Unblock unblock{{&cycles.go, &cycles.go_clean}};
    const uint256 tip = f.node->build_trunk(10);
    cycles.attach(*f.node);
    const auto gen0 = f.node->generation();

    f.node->run_think();
    REQUIRE(wait_for([&] { return cycles.decided.load() >= 1; }), "the think never took the lock");
    f.node->clean_tracker();       // lost
    f.node->clean_tracker();       // lost
    f.node->clean_tracker();       // lost
    CHECK(f.node->generation() == gen0 + 1, "no clean while the think holds the slot");
    CHECK(!f.node->clean_running(), "a lost clean leaves m_clean_running free");
    CHECK(f.node->clean_owed(), "the lost clean was not recorded");

    cycles.go = true;
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");

    CHECK(cycles.seen() == "TC",
          "one think, then one clean for the three lost attempts, seen \"" << cycles.seen()
          << "\" (\"T\": the lost clean was dropped)");
    CHECK(cycles.all_on_one_thread_not(std::this_thread::get_id()),
          "the served clean's tracker work must run on the compute thread, as the think's does");
    CHECK(f.node->generation() == gen0 + 2, "cycles " << (f.node->generation() - gen0));
    CHECK(!f.node->clean_owed(), "nothing left owed");
    CHECK(!f.node->think_running() && !f.node->clean_running(), "both released");
    CHECK(f.node->best_locked() == tip, "the tip is elected");
    CHECK(f.notified.load() == 1, "one change, fired " << f.notified.load());
}

// The think's epilogue only DISPATCHES the owed clean: the clean's work is
// done on the compute thread, not on this one (a clean run inline would stall
// the poll in the seam and run here). With the clean held under the lock, the
// io_context keeps returning from poll() on this thread and the clean keeps
// the slot.
void ServedCleanDoesNotRunOnTheIoThread()
{
    CycleLog cycles;                 // outlives the node: its seam reads it
    cycles.go_clean = false;
    Fixture f;
    Unblock unblock{{&cycles.go, &cycles.go_clean}};
    f.node->build_trunk(10);
    cycles.attach(*f.node);

    f.node->run_think();
    REQUIRE(wait_for([&] { return cycles.decided.load() >= 1; }), "the think never took the lock");
    f.node->clean_tracker();       // lost
    cycles.go = true;

    // The epilogue runs in one of these polls, serves the clean and returns.
    REQUIRE(wait_for([&] {
        f.ioc.restart();
        f.ioc.poll();
        return cycles.clean_decided.load() >= 1;
    }), "the owed clean never took the lock");
    CHECK(f.node->clean_running(), "the clean is in flight");
    CHECK(f.node->think_running(), "the clean holds the think slot");
    f.ioc.restart();
    f.ioc.poll();                  // returns: the io thread is not in the clean
    CHECK(f.node->clean_running(), "the clean is still held on the compute thread");

    cycles.go_clean = true;
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(cycles.seen() == "TC", "seen \"" << cycles.seen() << "\"");
    CHECK(cycles.all_on_one_thread_not(std::this_thread::get_id()), "the clean ran on the compute thread");
}

// The think stream: a run_think() is already queued on the io thread when the
// cycle releases (here posted from the cycle's own work refresh, the way a
// kick is). The owed clean is run INLINE by the epilogue, so it takes the slot
// ahead of that queued think, which runs after it. A clean that was posted
// instead would queue behind the think and lose the slot again, cycle after
// cycle. The order of the two statements in serve_owed_cycles() is not pinned
// and cannot be: the think it owes is posted, the clean runs inline, so the
// clean takes the slot first in either order.
void OwedCleanTakesTheSlotAheadOfAQueuedThink()
{
    CycleLog cycles;                 // outlives the node: its seam reads it
    Fixture f;
    Unblock unblock{{&cycles.go, &cycles.go_clean}};
    f.node->build_trunk(10);
    cycles.attach(*f.node);
    f.node->set_on_best_share_changed([&] {
        if (f.notified.fetch_add(1) == 0)
            boost::asio::post(f.ioc, [&] { f.node->run_think(); });
    });
    const auto gen0 = f.node->generation();

    f.node->run_think();
    REQUIRE(wait_for([&] { return cycles.decided.load() >= 1; }), "the think never took the lock");
    f.node->clean_tracker();       // lost

    cycles.go = true;
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");

    CHECK(cycles.seen() == "TCT",
          "think, the owed clean, then the queued think, seen \"" << cycles.seen()
          << "\" (\"TTC\": the queued think took the slot ahead of the owed clean)");
    CHECK(f.node->generation() == gen0 + 3, "cycles " << (f.node->generation() - gen0));
    CHECK(!f.node->clean_owed(), "nothing left owed");
    CHECK(!f.node->rethink_pending(), "no think left pending");
}

// The epilogue owes a think and a clean, and the clean's dispatch throws. The
// clean gives its flags back and the owed think is still posted.
void OwedCleanDispatchThrowStillPostsTheOwedThink()
{
    CycleLog cycles;                 // outlives the node: its seam reads it
    Fixture f;
    Unblock unblock{{&cycles.go, &cycles.go_clean}};
    f.node->build_trunk(10);
    cycles.attach(*f.node);
    int failures = 1;
    f.node->on_dispatch = [&](bool clean) {
        if (clean && failures-- > 0)
            throw std::runtime_error("clean dispatch failed");
    };

    f.node->run_think();
    REQUIRE(wait_for([&] { return cycles.decided.load() >= 1; }), "the think never took the lock");
    f.node->run_think();           // skipped: owed by the epilogue
    f.node->clean_tracker();       // lost: owed by the epilogue
    REQUIRE(f.node->rethink_pending(), "the skipped think is recorded");
    REQUIRE(f.node->clean_owed(), "the lost clean is recorded");

    cycles.go = true;
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");

    CHECK(failures == 0, "the owed clean was never dispatched");
    CHECK(cycles.seen() == "TT",
          "the think, then the think it owes; the owed clean's dispatch threw, seen \""
          << cycles.seen() << "\" (\"T\": the throw cancelled the owed think)");
    CHECK(!f.node->think_running() && !f.node->clean_running(), "both released");
    CHECK(!f.node->rethink_pending(), "no think left pending");
}

// -- [2] a clean best change re-advertises the head, as a think's does --

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xe3}, std::byte{0xe1}, std::byte{0xf3}, std::byte{0xe8}};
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
    QuietLog quiet;
    PrivateDataDir dir;
    boost::asio::io_context ioc;
    StubCommunicator stub;
    std::unique_ptr<tcp::socket> theirs;
    std::unique_ptr<ThinkNode> node;      // destroyed first
    std::atomic<int> notified{0};

    PeerFixture()
    {
        tcp::acceptor acceptor(ioc, tcp::endpoint(boost::asio::ip::address_v4::loopback(), 0));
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
        auto peer = std::make_shared<bch::NodeImpl::peer_t>(sock);
        peer->m_nonce = 0x5151;
        node->add_peer(0x5151, peer);
    }
    ~PeerFixture() { node->stop_for_teardown(); }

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

void CleanStep1MoveReadvertisesTheNewBest()
{
    PeerFixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->set_best(H(11));

    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == tip, "clean's think() elects the new tip");
    CHECK(f.notified.load() == 1, "the slot fires once, fired " << f.notified.load());
    CHECK(carries_shares(f.wire()),
          "a best share moved by clean_tracker is re-advertised to the peers, "
          "as run_think's IO phase does (nothing reached the peer)");

    // No change, no re-advertisement.
    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.notified.load() == 1, "no change, fired " << f.notified.load());
    CHECK(f.wire().empty(), "no change, nothing re-advertised");
}

// The re-advert does not depend on a best-share handler being set.
void CleanReadvertisesWithNoHandlerSet()
{
    PeerFixture f;
    f.node->set_on_best_share_changed(nullptr);
    const uint256 tip = f.node->build_trunk(12);
    f.node->set_best(H(11));

    f.node->clean_tracker();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == tip, "clean's think() elects the new tip");
    CHECK(carries_shares(f.wire()), "re-advertised with no best-share handler set");
}

// The think path it mirrors (holds before and after).
void RunThinkMoveReadvertisesTheNewBest()
{
    PeerFixture f;
    const uint256 tip = f.node->build_trunk(12);
    f.node->set_best(H(11));

    f.node->run_think();
    REQUIRE(settle(*f.node, f.ioc), "the pipeline did not go idle");
    CHECK(f.node->best_locked() == tip, "the think elects the new tip");
    CHECK(f.notified.load() == 1, "the slot fires once, fired " << f.notified.load());
    CHECK(carries_shares(f.wire()), "run_think's IO phase re-advertises the new best");
}

void run_case(const char* name, void (*fn)())
{
    g_case_failures = 0;
    try {
        fn();
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: threw: " << e.what() << "\n";
        ++g_case_failures;
    } catch (...) {
        std::cerr << "  FAIL: threw a non-std exception\n";
        ++g_case_failures;
    }
    std::cout << "[" << (g_case_failures == 0 ? "PASS" : "FAIL") << "] BchThinkBestChangeNotify."
              << name << "\n";
    g_failures += g_case_failures;
}

} // namespace

int run_think_best_change_notify_checks()
{
    g_failures = 0;
    run_case("CleanStep1MoveNotifiesOnce", CleanStep1MoveNotifiesOnce);
    run_case("CleanFirstElectionNotifiesOnce", CleanFirstElectionNotifiesOnce);
    run_case("CleanEpilogueThrowReleasesBothFlags", CleanEpilogueThrowReleasesBothFlags);
    run_case("RunThinkEpilogueThrowStillServesTheSkippedRequest",
             RunThinkEpilogueThrowStillServesTheSkippedRequest);
    run_case("RunThinkMoveNotifiesOnceAndNoChangeNotifiesNothing",
             RunThinkMoveNotifiesOnceAndNoChangeNotifiesNothing);
    run_case("SkippedRunThinkRunsExactlyOnceAfterTheCycle", SkippedRunThinkRunsExactlyOnceAfterTheCycle);
    run_case("ShareMintedBetweenLockReleaseAndEpilogueIsElected",
             ShareMintedBetweenLockReleaseAndEpilogueIsElected);
    run_case("RunThinkSkippedDuringCleanRunsAfterIt", RunThinkSkippedDuringCleanRunsAfterIt);
    run_case("CleanStep1MoveReadvertisesTheNewBest", CleanStep1MoveReadvertisesTheNewBest);
    run_case("CleanReadvertisesWithNoHandlerSet", CleanReadvertisesWithNoHandlerSet);
    run_case("RunThinkMoveReadvertisesTheNewBest", RunThinkMoveReadvertisesTheNewBest);
    run_case("WatchdogFireLeavesTheSlotToTheWedgedCycle", WatchdogFireLeavesTheSlotToTheWedgedCycle);
    run_case("DispatchThrowGivesTheSlotBack", DispatchThrowGivesTheSlotBack);
    run_case("CleanLostToAThinkRunsOnceWhenTheThinkReleases", CleanLostToAThinkRunsOnceWhenTheThinkReleases);
    run_case("ServedCleanDoesNotRunOnTheIoThread", ServedCleanDoesNotRunOnTheIoThread);
    run_case("OwedCleanTakesTheSlotAheadOfAQueuedThink", OwedCleanTakesTheSlotAheadOfAQueuedThink);
    run_case("OwedCleanDispatchThrowStillPostsTheOwedThink", OwedCleanDispatchThrowStillPostsTheOwedThink);
    return g_failures;
}
