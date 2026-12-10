// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The BIP110 think slot (m_think_running): one think()/clean cycle in flight,
// released by that cycle and by nothing else.
//
// ThinkGate (think_gate.hpp, pure):
//   [G1] a run_think() that loses the slot is recorded and served once by the
//        owner's release; any number of lost requests collapse into one;
//   [G2] a clean that loses the slot is recorded as owed (not as a re-think)
//        and taken once by the owner after its release; any number of lost
//        cleans collapse into one; the owed clean takes the free slot;
//   [G3] acquire_think_slot() on six threads at once: the slot is never held
//        twice, and when everything is quiet the last cycle started after the
//        last request and nothing is left pending.
//
// ThinkSlot (a REAL bip110::pool::Node with its compute thread; this thread
// runs the test io_context and stands in for the io thread):
//   [N1] WatchdogFireLeavesTheSlotToTheWedgedCycle: a cycle held under the
//        tracker lock past two overdue marks is reported at least twice; the
//        slot stays with it, a run_think() made then is recorded, not
//        dispatched; its IO phase runs with no newer cycle and owning the
//        slot; after it the recorded think runs once, the deadline is
//        cleared and the reports stop.
//   [N2] DispatchThrowGivesTheSlotBack: a dispatch that throws (think, then
//        clean) gives the flags back and the next request runs.
//   [N3] CleanLostToAThinkRunsOnceWhenTheThinkReleases: three lost cleans are
//        one clean at the think's release; its decisions are made on the
//        compute thread.
//   [N4] ServedCleanDoesNotRunOnTheIoThread: the served clean holds the slot
//        on the compute thread while the io_context keeps running.
//   [N5] OwedCleanTakesTheSlotAheadOfAQueuedThink: with a run_think() queued
//        on the io thread, the owed clean runs first, the queued think after.
//   [N6] OwedCleanDispatchThrowStillPostsTheOwedThink: an owed clean whose
//        dispatch throws: the owed think still runs.
//
// Every case runs 10 times (a case stops repeating at its first failing run).
//
// Rides bip110_peer_info_snapshot_kat (node.cpp + protocol_actual.cpp); its
// main() calls run_bip110_think_slot_checks().
// ---------------------------------------------------------------------------

#include "../node.hpp"
#include "../share.hpp"
#include "../think_gate.hpp"

#include <core/filesystem.hpp>
#include <core/uint256.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <exception>
#include <filesystem>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

namespace bp   = bip110::pool;
namespace gate = bip110::pool::think;

constexpr int kRepeats = 10;

// ── rows ────────────────────────────────────────────────────────────────────

// The rows of one case over its repeated runs: a row is ok when it held in
// every run that reached it.
class Case
{
public:
    bool row(const std::string& what, bool ok)
    {
        auto& r = slot(what);
        ++r.runs;
        if (!ok) {
            ++r.fails;
            ++m_failed_this_run;
        }
        return ok;
    }
    void begin_run() { m_failed_this_run = 0; }
    bool run_failed() const { return m_failed_this_run != 0; }

    int report(const char* name, int runs) const
    {
        int failed_rows = 0;
        for (const auto& r : m_rows) {
            if (r.fails == 0) {
                std::printf("  [ok] %s: %s\n", name, r.what.c_str());
            } else {
                std::printf("  [FAIL] %s: %s (failed in %d of %d run(s))\n",
                            name, r.what.c_str(), r.fails, runs);
                ++failed_rows;
            }
        }
        return failed_rows;
    }

private:
    struct Row {
        std::string what;
        int runs = 0;
        int fails = 0;
    };
    Row& slot(const std::string& what)
    {
        for (auto& r : m_rows)
            if (r.what == what)
                return r;
        m_rows.push_back(Row{what});
        return m_rows.back();
    }
    std::vector<Row> m_rows;
    int m_failed_this_run = 0;
};

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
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

// ── the node ────────────────────────────────────────────────────────────────

uint256 H(uint64_t n) { return uint256(0x100000 + n); }

constexpr uint32_t kBits      = 0x1e0fffff;   // uniform per-share work
constexpr uint32_t kBlockBits = 0x1d00ffff;

// Node has a VIRTUAL NodeImpl base: the most-derived class constructs it.
struct ThinkNode : public bp::Node
{
    ThinkNode(boost::asio::io_context* ctx, bp::Config* cfg)
        : bp::NodeImpl(ctx, cfg), bp::Node(ctx, cfg) {}

    // A cycle still on the compute thread (a case that stopped early) finishes
    // before the members its hooks use go away.
    ~ThinkNode()
    {
        auto idle = std::make_shared<std::promise<void>>();
        auto done = idle->get_future();
        boost::asio::post(m_think_pool, [idle] { idle->set_value(); });
        (void)done.wait_for(std::chrono::seconds(60));
    }

    // Runs just before a cycle is posted to the compute thread (io thread);
    // a case makes a dispatch throw from it.
    std::function<void(bool clean)> on_dispatch;
    void before_cycle_dispatch(bool clean) override
    {
        if (on_dispatch)
            on_dispatch(clean);
    }

    // Runs at every best-share decision (compute thread, exclusive lock
    // held); a case holds a cycle under the lock from it.
    std::function<void()> on_decided;
    void after_best_decision() override
    {
        if (on_decided)
            on_decided();
    }

    using bp::NodeImpl::m_tracker;
    using bp::NodeImpl::m_best_share_hash;
    using bp::NodeImpl::m_think_running;
    using bp::NodeImpl::m_clean_running;
    using bp::NodeImpl::m_rethink_pending;
    using bp::NodeImpl::m_clean_owed;
    using bp::NodeImpl::m_think_generation;
    using bp::NodeImpl::m_think_watchdog_timeout;
    using bp::NodeImpl::m_think_watchdog_fired;
    using bp::NodeImpl::m_think_deadline_ns;

    /// A verified share on `prev` (no cycle is running).
    void add_verified(const uint256& h, const uint256& prev)
    {
        const auto now = static_cast<uint32_t>(std::time(nullptr));
        auto* sh = new bp::MergedMiningShare(h, prev);
        sh->m_desired_version = 36;
        sh->m_bits = kBits;
        sh->m_max_bits = kBits;
        sh->m_timestamp = now;
        sh->m_min_header.m_bits = kBlockBits;
        sh->m_min_header.m_timestamp = now;
        m_tracker.chain.add(sh);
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

// The node's LevelDB and addr store live in a fresh directory.
class PrivateDataDir
{
public:
    PrivateDataDir()
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-bip110-thinkslot-kat-" + std::to_string(::getpid()) + "-"
                 + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
        std::filesystem::create_directories(m_dir, ec);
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

struct Fixture {
    PrivateDataDir dir;                 // outlives the node (declared first)
    boost::asio::io_context ioc;        // outlives the node
    bp::Config cfg;
    std::unique_ptr<ThinkNode> node;
    std::atomic<int> notified{0};
    Fixture()
    {
        cfg.pool()->m_bootstrap_addrs.clear();
        node = std::make_unique<ThinkNode>(&ioc, &cfg);
        node->set_on_best_share_changed([this] { notified.fetch_add(1); });
    }
};

// Run the io_context until no cycle is in flight and nothing is left to run
// for a while: every compute phase has posted its epilogue, every epilogue
// ran, and every think an epilogue posted ran too.
bool settle(ThinkNode& node, boost::asio::io_context& ioc)
{
    using namespace std::chrono;
    const auto deadline = steady_clock::now() + seconds(60);
    int quiet = 0;
    while (steady_clock::now() < deadline) {
        ioc.restart();
        const std::size_t ran = ioc.poll();
        if (ran == 0 && !node.m_think_running.load() && !node.m_clean_running.load()) {
            if (++quiet >= 40)
                return true;
        } else {
            quiet = 0;
        }
        std::this_thread::sleep_for(milliseconds(5));
    }
    return false;
}

// Records every best-share decision: whether a clean cycle made it, and on
// which thread. A think decides once; a clean decides twice (Step 1 and
// Step 4). Holds the first decision until `go`, and the first clean decision
// until `go_clean`.
struct CycleLog {
    std::atomic<bool> go{false};
    std::atomic<bool> go_clean{true};
    std::atomic<int> decided{0};
    std::atomic<int> clean_decided{0};
    std::mutex mutex;
    std::string kinds;                      // 'T' a think's decision, 'C' a clean's
    std::vector<std::thread::id> threads;   // one per decision

    void attach(ThinkNode& node)
    {
        node.on_decided = [this, &node] {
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
        };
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

// Lets every held cycle go when a case returns early (declared after the
// Fixture, so it runs before the node is destroyed).
struct Unblock {
    std::atomic<bool>& go;
    std::atomic<bool>* go_clean = nullptr;
    ~Unblock()
    {
        go = true;
        if (go_clean)
            *go_clean = true;
    }
};

// ── ThinkGate (pure) ────────────────────────────────────────────────────────

void LostRequestsAreServedOnceByTheRelease(Case& c)
{
    std::atomic<bool> running{false}, pending{false};

    if (!c.row("[G1] the first request takes the slot", gate::acquire_think_slot(running, pending)))
        return;
    c.row("[G1] a request while the slot is held loses", !gate::acquire_think_slot(running, pending));
    c.row("[G1] and another", !gate::acquire_think_slot(running, pending));
    c.row("[G1] the lost requests are recorded", pending.load());

    c.row("[G1] the owner's release owes one think", gate::release_think_slot(running, pending));
    c.row("[G1] the release frees the slot", !running.load());
    c.row("[G1] the release consumes the record", !pending.load());

    // The posted think takes the slot; nothing else lost: its release owes nothing.
    if (!c.row("[G1] the posted think takes the slot", gate::acquire_think_slot(running, pending)))
        return;
    c.row("[G1] its release owes nothing", !gate::release_think_slot(running, pending));
}

void LostCleansAreOwedOnceToTheRelease(Case& c)
{
    std::atomic<bool> running{false}, pending{false}, clean_owed{false};

    if (!c.row("[G2] a think takes the slot", gate::acquire_think_slot(running, pending)))
        return;
    c.row("[G2] a clean while the think holds the slot loses",
          !gate::acquire_clean_slot(running, clean_owed));
    c.row("[G2] a second clean loses", !gate::acquire_clean_slot(running, clean_owed));
    c.row("[G2] a third clean loses", !gate::acquire_clean_slot(running, clean_owed));
    c.row("[G2] a clean that lost the slot is recorded", clean_owed.load());
    c.row("[G2] a skipped clean is not a lost election", !pending.load());
    c.row("[G2] a lost clean leaves the owner's slot alone", running.load());

    c.row("[G2] the think's release owes no think", !gate::release_think_slot(running, pending));
    c.row("[G2] the owner runs one clean", gate::take_owed_clean(clean_owed));
    c.row("[G2] three lost cleans are one clean", !gate::take_owed_clean(clean_owed));

    // The owed clean takes the free slot and records nothing.
    if (!c.row("[G2] the owed clean takes the free slot", gate::acquire_clean_slot(running, clean_owed)))
        return;
    c.row("[G2] a clean that wins records nothing", !clean_owed.load());
    c.row("[G2] the clean holds the think slot", !gate::acquire_think_slot(running, pending));
    c.row("[G2] the clean's release serves the think it blocked",
          gate::release_think_slot(running, pending));
    c.row("[G2] nothing else is owed", !gate::take_owed_clean(clean_owed));
}

// Requesters on several threads, each owner running its cycle and, when its
// release owes a think, taking the slot again for it (the posted run_think).
void ConcurrentRequestersNeverDoubleHoldAndNeverLoseARequest(Case& c)
{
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
            if (!gate::release_think_slot(running, pending))
                return;
            if (!gate::acquire_think_slot(running, pending))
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
                if (gate::acquire_think_slot(running, pending))
                    run_cycles();
            }
        });
    for (auto& th : threads)
        th.join();

    c.row("[G3] two cycles never held the slot at once", double_held.load() == 0);
    c.row("[G3] the slot ends free", !running.load());
    c.row("[G3] no request is left pending with no cycle to serve it", !pending.load());
    c.row("[G3] the last request was followed by a cycle", last_start.load() == tickets.load());
    c.row("[G3] cycles ran", cycles.load() > 0);
}

// ── ThinkSlot (real node) ───────────────────────────────────────────────────

// Cycle 1 is wedged under the tracker lock (held in the decision hook) past
// two overdue marks: the watchdog reports it once per mark. The slot is still
// cycle 1's: a run_think() made then is recorded, not dispatched. When cycle 1
// returns, its IO phase runs with no other cycle in existence (so none under
// the tracker lock), its release frees its own slot, the recorded think runs
// once, and the reports stop.
void WatchdogFireLeavesTheSlotToTheWedgedCycle(Case& c)
{
    std::atomic<int> decided{0};
    std::atomic<bool> go{false};   // outlive the node: its hooks read them
    std::atomic<uint64_t> generation_at_io_phase{0};
    std::atomic<bool> slot_held_at_io_phase{false};
    Fixture f;
    Unblock unblock{go};
    const uint256 tip = f.node->build_trunk(10);
    f.node->m_think_watchdog_timeout = std::chrono::milliseconds(20);
    f.node->on_decided = [&] {
        if (decided.fetch_add(1) == 0)
            (void)wait_for([&] { return go.load(); });   // cycle 1 only
    };
    // Cycle 1's IO phase (its work refresh): the cycles dispatched by then,
    // and whether cycle 1 still owned the slot.
    f.node->set_on_best_share_changed([&] {
        if (f.notified.fetch_add(1) == 0) {
            generation_at_io_phase = f.node->m_think_generation.load();
            slot_held_at_io_phase = f.node->m_think_running.load();
        }
    });
    const auto gen0 = f.node->m_think_generation.load();

    f.node->run_think();
    if (!c.row("[N1] cycle 1 decides", wait_for([&] { return decided.load() >= 1; })))
        return;

    // Only the watchdog timer can run here: cycle 1 posts no epilogue until go.
    const bool reported = wait_for([&] {
        f.ioc.restart();
        f.ioc.poll();
        return f.node->m_think_watchdog_fired.load() >= 2;
    });
    if (!c.row("[N1] a cycle that stays overdue is reported again every period", reported))
        return;
    c.row("[N1] both reports are cycle 1's", f.node->m_think_generation.load() == gen0 + 1);
    // The cycles that follow are not timed.
    f.node->m_think_watchdog_timeout = std::chrono::seconds(30);

    c.row("[N1] the watchdog leaves the slot to the wedged cycle", f.node->m_think_running.load());
    f.node->run_think();
    c.row("[N1] no second cycle is dispatched while the wedged one holds the tracker lock",
          f.node->m_think_generation.load() == gen0 + 1);
    c.row("[N1] the run_think() is recorded for the owner", f.node->m_rethink_pending.load());

    go = true;
    if (!c.row("[N1] the pipeline settles", settle(*f.node, f.ioc)))
        return;

    c.row("[N1] the wedged cycle's IO phase ran with no newer cycle dispatched",
          generation_at_io_phase.load() == gen0 + 1);
    c.row("[N1] the wedged cycle's IO phase ran owning the slot", slot_held_at_io_phase.load());
    c.row("[N1] the recorded run_think() runs exactly once after the wedged cycle released",
          f.node->m_think_generation.load() == gen0 + 2);
    c.row("[N1] the trunk tip is elected", f.node->best_locked() == tip);
    c.row("[N1] one best change, one notification", f.notified.load() == 1);
    c.row("[N1] the slot ends free", !f.node->m_think_running.load());

    // The reports stop when the cycle returns: its epilogue (and the recorded
    // think's) clears the deadline, so a fire still queued reports nothing.
    const auto fired = f.node->m_think_watchdog_fired.load();
    if (!c.row("[N1] the pipeline settles again", settle(*f.node, f.ioc)))
        return;
    c.row("[N1] a returned cycle leaves no deadline armed", f.node->m_think_deadline_ns.load() == 0);
    c.row("[N1] the reports stop when the cycle returns", f.node->m_think_watchdog_fired.load() == fired);
}

// The slot (and m_clean_running for a clean) is taken before the cycle is
// posted to the compute thread. A throw in between leaves no epilogue to
// release it, and the watchdog is log-only: the dispatch itself gives the
// flags back, and the next request runs.
void DispatchThrowGivesTheSlotBack(Case& c)
{
    int failures = 1;
    Fixture f;
    const uint256 tip = f.node->build_trunk(10);
    f.node->on_dispatch = [&](bool) {
        if (failures-- > 0)
            throw std::runtime_error("dispatch failed");
    };

    bool threw = false;
    try {
        f.node->run_think();
    } catch (const std::runtime_error&) {
        threw = true;
    }
    c.row("[N2] the run_think() dispatch throw reaches the caller", threw);
    if (!c.row("[N2] a run_think() whose dispatch threw gives the slot back",
               !f.node->m_think_running.load()))
        return;
    f.node->run_think();
    c.row("[N2] the next run_think() is dispatched", f.node->m_think_running.load());
    if (!c.row("[N2] the think settles", settle(*f.node, f.ioc)))
        return;
    c.row("[N2] the think elects the tip", f.node->best_locked() == tip);
    c.row("[N2] one notification", f.notified.load() == 1);

    failures = 1;
    threw = false;
    try {
        f.node->clean_tracker();
    } catch (const std::runtime_error&) {
        threw = true;
    }
    c.row("[N2] the clean_tracker() dispatch throw reaches the caller", threw);
    if (!c.row("[N2] a clean_tracker() whose dispatch threw gives the think slot back",
               !f.node->m_think_running.load()))
        return;
    if (!c.row("[N2] a clean_tracker() whose dispatch threw gives m_clean_running back",
               !f.node->m_clean_running.load()))
        return;
    f.node->clean_tracker();
    c.row("[N2] the next clean_tracker() is dispatched", f.node->m_clean_running.load());
    if (!c.row("[N2] the clean settles", settle(*f.node, f.ioc)))
        return;
    c.row("[N2] the slot ends free", !f.node->m_think_running.load());
    c.row("[N2] m_clean_running ends clear", !f.node->m_clean_running.load());
}

// Three clean_tracker() calls land while a think holds the slot. The think's
// epilogue runs exactly one clean for all of them; nothing else is owed. The
// clean's decisions are made on the thread the think's was (the compute
// thread), not on the thread that runs the io_context (this one).
void CleanLostToAThinkRunsOnceWhenTheThinkReleases(Case& c)
{
    CycleLog cycles;                 // outlives the node: its hook reads it
    Fixture f;
    Unblock unblock{cycles.go, &cycles.go_clean};
    const uint256 tip = f.node->build_trunk(10);
    cycles.attach(*f.node);
    const auto gen0 = f.node->m_think_generation.load();

    f.node->run_think();
    if (!c.row("[N3] the think decides", wait_for([&] { return cycles.decided.load() >= 1; })))
        return;
    f.node->clean_tracker();       // lost
    f.node->clean_tracker();       // lost
    f.node->clean_tracker();       // lost
    c.row("[N3] no clean is dispatched while the think holds the slot",
          f.node->m_think_generation.load() == gen0 + 1);
    c.row("[N3] a lost clean gives its re-entry flag back", !f.node->m_clean_running.load());
    c.row("[N3] the lost clean is recorded", f.node->m_clean_owed.load());

    cycles.go = true;
    if (!c.row("[N3] the pipeline settles", settle(*f.node, f.ioc)))
        return;

    c.row("[N3] one think, then one clean (Step 1 + Step 4) for the three lost attempts",
          cycles.seen() == "TCC");
    c.row("[N3] the served clean's tracker work runs on the compute thread, as the think's does",
          cycles.all_on_one_thread_not(std::this_thread::get_id()));
    c.row("[N3] one think and one clean were dispatched", f.node->m_think_generation.load() == gen0 + 2);
    c.row("[N3] nothing is left owed", !f.node->m_clean_owed.load());
    c.row("[N3] the slot ends free", !f.node->m_think_running.load());
    c.row("[N3] m_clean_running ends clear", !f.node->m_clean_running.load());
    c.row("[N3] the tip is elected", f.node->best_locked() == tip);
    c.row("[N3] one notification", f.notified.load() == 1);
}

// The think's epilogue only DISPATCHES the owed clean: its decisions are made
// on the compute thread, not on this one (a clean run inline would stall the
// poll in the hook and make its decisions here). With the clean held at its
// Step 1 decision, the io_context keeps returning from poll() on this thread
// and the clean keeps the slot.
void ServedCleanDoesNotRunOnTheIoThread(Case& c)
{
    CycleLog cycles;                 // outlives the node: its hook reads it
    cycles.go_clean = false;
    Fixture f;
    Unblock unblock{cycles.go, &cycles.go_clean};
    f.node->build_trunk(10);
    cycles.attach(*f.node);

    f.node->run_think();
    if (!c.row("[N4] the think decides", wait_for([&] { return cycles.decided.load() >= 1; })))
        return;
    f.node->clean_tracker();       // lost
    cycles.go = true;

    // The epilogue runs in one of these polls, serves the clean and returns.
    const bool reached = wait_for([&] {
        f.ioc.restart();
        f.ioc.poll();
        return cycles.clean_decided.load() >= 1;
    });
    if (!c.row("[N4] the owed clean reaches Step 1", reached))
        return;
    c.row("[N4] the clean is in flight", f.node->m_clean_running.load());
    c.row("[N4] the clean holds the think slot", f.node->m_think_running.load());
    f.ioc.restart();
    f.ioc.poll();                  // returns: the io thread is not in the clean
    c.row("[N4] the clean is still held on the compute thread", f.node->m_clean_running.load());

    cycles.go_clean = true;
    if (!c.row("[N4] the pipeline settles", settle(*f.node, f.ioc)))
        return;
    c.row("[N4] one think, then one clean", cycles.seen() == "TCC");
    c.row("[N4] every decision on the compute thread",
          cycles.all_on_one_thread_not(std::this_thread::get_id()));
}

// The think stream: a run_think() is already queued on the io thread when the
// cycle releases (here posted from the cycle's own work refresh, the way a
// mint's notify is). The owed clean is run INLINE by the epilogue, so it
// takes the slot ahead of that queued think, which runs after it. A clean
// that was posted instead would queue behind the think and lose the slot
// again, cycle after cycle.
// The order of the two statements in serve_owed_cycles() is NOT pinned and
// cannot be: the think it owes is posted, the clean runs inline, so the clean
// takes the slot first in either order.
void OwedCleanTakesTheSlotAheadOfAQueuedThink(Case& c)
{
    CycleLog cycles;                 // outlives the node: its hook reads it
    Fixture f;
    Unblock unblock{cycles.go, &cycles.go_clean};
    f.node->build_trunk(10);
    cycles.attach(*f.node);
    ThinkNode* node = f.node.get();
    boost::asio::io_context* ioc = &f.ioc;
    std::atomic<int>* notified = &f.notified;
    f.node->set_on_best_share_changed([node, ioc, notified] {
        if (notified->fetch_add(1) == 0)
            boost::asio::post(*ioc, [node] { node->run_think(); });
    });
    const auto gen0 = f.node->m_think_generation.load();

    f.node->run_think();
    if (!c.row("[N5] the think decides", wait_for([&] { return cycles.decided.load() >= 1; })))
        return;
    f.node->clean_tracker();       // lost

    cycles.go = true;
    if (!c.row("[N5] the pipeline settles", settle(*f.node, f.ioc)))
        return;

    c.row("[N5] think, the owed clean, then the queued think (TCCT)", cycles.seen() == "TCCT");
    c.row("[N5] three cycles dispatched", f.node->m_think_generation.load() == gen0 + 3);
    c.row("[N5] nothing is left owed", !f.node->m_clean_owed.load());
    c.row("[N5] no think is left pending", !f.node->m_rethink_pending.load());
}

// The epilogue owes a think and a clean, and the clean's dispatch throws. The
// clean gives its flags back and the owed think is still posted.
void OwedCleanDispatchThrowStillPostsTheOwedThink(Case& c)
{
    CycleLog cycles;                 // outlives the node: its hook reads it
    int failures = 1;
    Fixture f;
    Unblock unblock{cycles.go, &cycles.go_clean};
    f.node->build_trunk(10);
    cycles.attach(*f.node);
    f.node->on_dispatch = [&failures](bool clean) {
        if (clean && failures-- > 0)
            throw std::runtime_error("clean dispatch failed");
    };

    f.node->run_think();
    if (!c.row("[N6] the think decides", wait_for([&] { return cycles.decided.load() >= 1; })))
        return;
    f.node->run_think();           // skipped: owed by the epilogue
    f.node->clean_tracker();       // lost: owed by the epilogue
    c.row("[N6] the skipped think is recorded", f.node->m_rethink_pending.load());
    c.row("[N6] the lost clean is recorded", f.node->m_clean_owed.load());

    cycles.go = true;
    if (!c.row("[N6] the pipeline settles", settle(*f.node, f.ioc)))
        return;

    c.row("[N6] the owed clean was dispatched (and threw)", failures == 0);
    c.row("[N6] the think, then the think it owes, after the owed clean's dispatch threw",
          cycles.seen() == "TT");
    c.row("[N6] the slot ends free", !f.node->m_think_running.load());
    c.row("[N6] m_clean_running ends clear", !f.node->m_clean_running.load());
    c.row("[N6] no think is left pending", !f.node->m_rethink_pending.load());
}

int run_case(const char* name, void (*fn)(Case&))
{
    Case c;
    int runs = 0;
    for (int i = 0; i < kRepeats; ++i) {
        c.begin_run();
        ++runs;
        bool clean_exit = true;
        try {
            QuietLog quiet;
            fn(c);
        } catch (const std::exception& e) {
            std::printf("  [info] %s run %d threw: %s\n", name, i + 1, e.what());
            clean_exit = false;
        } catch (...) {
            std::printf("  [info] %s run %d threw\n", name, i + 1);
            clean_exit = false;
        }
        c.row("runs without an exception", clean_exit);
        if (c.run_failed())
            break;   // the first failing run is the report
    }
    return c.report(name, runs);
}

} // namespace

int run_bip110_think_slot_checks()
{
    std::printf("bip110 think slot: released only by its cycle; a lost clean runs at the release\n");
    int failed = 0;
    failed += run_case("ThinkGate.LostRequestsAreServedOnceByTheRelease",
                       LostRequestsAreServedOnceByTheRelease);
    failed += run_case("ThinkGate.LostCleansAreOwedOnceToTheRelease",
                       LostCleansAreOwedOnceToTheRelease);
    failed += run_case("ThinkGate.ConcurrentRequestersNeverDoubleHoldAndNeverLoseARequest",
                       ConcurrentRequestersNeverDoubleHoldAndNeverLoseARequest);
    failed += run_case("ThinkSlot.WatchdogFireLeavesTheSlotToTheWedgedCycle",
                       WatchdogFireLeavesTheSlotToTheWedgedCycle);
    failed += run_case("ThinkSlot.DispatchThrowGivesTheSlotBack", DispatchThrowGivesTheSlotBack);
    failed += run_case("ThinkSlot.CleanLostToAThinkRunsOnceWhenTheThinkReleases",
                       CleanLostToAThinkRunsOnceWhenTheThinkReleases);
    failed += run_case("ThinkSlot.ServedCleanDoesNotRunOnTheIoThread",
                       ServedCleanDoesNotRunOnTheIoThread);
    failed += run_case("ThinkSlot.OwedCleanTakesTheSlotAheadOfAQueuedThink",
                       OwedCleanTakesTheSlotAheadOfAQueuedThink);
    failed += run_case("ThinkSlot.OwedCleanDispatchThrowStillPostsTheOwedThink",
                       OwedCleanDispatchThrowStillPostsTheOwedThink);
    std::printf("think_slot (bip110): %s\n", failed == 0 ? "PASS" : "FAIL");
    return failed;
}
