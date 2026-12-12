// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A best-share change pushes fresh stratum work beside the dashboard refresh.
// p2pool: work.py fires new_work_event when best_share_var changes; stratum.py
// _send_work answers with a mining.notify to every connection, clean_jobs =
// True. c2pool-bch wired its one node slot only inside the web block, to the
// dashboard cache refresh, so miners kept old-best jobs until the keepalive.
//
//   [1] BestShareHooks::run: the stratum push and the web refresh each run
//       once per change, whichever was wired first; the stratum push first;
//   [2] web server off: only the stratum push runs (once the stratum server
//       binds); no stratum server: the web refresh still runs;
//   [3] a hook that throws (std::exception or not) does not stop the other,
//       and nothing escapes into the node's IO phase;
//   [4] the real node slot: install_best_share_hooks on a bch::NodeImpl, the
//       slot fired as node.cpp's IO phases fire it runs both hooks, in either
//       wiring order; stop_for_teardown() clears it, the node then holds no
//       reference to the hooks, and a fire runs nothing;
//   [5] node.cpp: both IO-phase sites (run_think, clean_tracker) fire the slot
//       inside their IO-thread post; stop_for_teardown() clears it after the
//       compute pools are joined;
//   [6] pool_entrypoint.hpp: the hooks are installed once, outside the web
//       block, with the stratum push (stratum_notify = notify_all(true)); the
//       web block sets only web_refresh and never the node slot itself; the
//       header-IBD job hold stays on; create_share_fn rings no stratum_notify
//       (the election's best-share change is the push); stratum_notify is
//       emptied by a guard declared right after stratum_server, so destroyed
//       just before it on every path out of the function;
//   [7] bch::think (think_gate.hpp): a run_think() request that loses the slot
//       is remembered and served by one re-posted cycle, however many were
//       lost; the clean slot records nothing when it loses; the clean cycle's
//       best change is entry against exit; the clean also notifies when Step 4
//       replaced the best Step 1 had elected, even with the entry best;
//       requesters on several threads never hold the slot twice and never lose
//       a request; release_think_slot clears the slot before it takes the debt;
//   [8] node.cpp: run_think takes the slot through acquire_think_slot and both
//       its IO-phase paths (normal, throw) release it once and re-post one
//       run_think when owed; clean_tracker takes the clean slot, snapshots the
//       best at lock entry, records Step 1 and Step 4 moves (each assigns the
//       elected best, then records it) and the best after Step 1, decides
//       after the compute-phase catch, re-advertises a change whether or not
//       a slot is set, and its epilogue releases the slot after its own
//       try/catch and re-posts one run_think when owed.
//
// The same node.cpp paths are driven on a real node in
// think_best_change_notify_test.cpp.
//
// HARNESS: plain int main()/CHECK; runs from the already-allowlisted
// bch_embedded_block_broadcast_test executable
// (run_best_share_new_work_checks()).
// ---------------------------------------------------------------------------

#include <impl/bch/best_share_hooks.hpp>
#include <impl/bch/config.hpp>
#include <impl/bch/node.hpp>
#include <impl/bch/think_gate.hpp>

#include <core/filesystem.hpp>
#include <core/netaddress.hpp>
#include <core/uint256.hpp>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <functional>
#include <initializer_list>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>

#ifndef BCH_NODE_SRC
#error "BCH_NODE_SRC must point at src/impl/bch/node.cpp"
#endif
#ifndef BCH_POOL_ENTRYPOINT_SRC
#error "BCH_POOL_ENTRYPOINT_SRC must point at src/impl/bch/pool_entrypoint.hpp"
#endif
#ifndef BCH_THINK_GATE_SRC
#error "BCH_THINK_GATE_SRC must point at src/impl/bch/think_gate.hpp"
#endif

namespace {

int g_failures = 0;
int g_case_failures = 0;

#define CHECK(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; } } while (0)
#define REQUIRE(cond, what) do { if (!(cond)) { \
    std::cerr << "  FAIL: " #cond " @ line " << __LINE__ << ": " << what << "\n"; \
    ++g_case_failures; return; } } while (0)

constexpr auto npos = std::string::npos;

class PrivateDataDir
{
public:
    PrivateDataDir()
    {
        m_prev = core::filesystem::data_dir_override();
        static int seq = 0;
        m_dir = std::filesystem::temp_directory_path()
              / ("c2pool-bch-bestshare-" + std::to_string(::getpid()) + "-" + std::to_string(seq++));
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

// Rig-free node (no io_context). fire_best_share_changed() is what node.cpp's
// run_think and clean_tracker IO phases do with the slot.
class Probe : public bch::Legacy
{
public:
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    bool has_best_share_slot() const { return static_cast<bool>(this->m_on_best_share_changed); }
    void fire_best_share_changed()
    {
        if (this->m_on_best_share_changed)
            this->m_on_best_share_changed();
    }
};

// The stratum half as standup_pool_run sets it: stratum_notify is empty until
// the stratum server binds.
std::function<void()> stratum_half(std::shared_ptr<std::function<void()>> stratum_notify)
{
    return [stratum_notify]() { if (*stratum_notify) (*stratum_notify)(); };
}

const char* order_name(bool stratum_first) { return stratum_first ? "stratum wired first" : "web wired first"; }

// [1]
void BothRunOnceInEitherWiringOrder()
{
    for (const bool stratum_first : {true, false})
    {
        std::vector<std::string> calls;
        bch::BestShareHooks hooks;
        auto set_stratum = [&] { hooks.stratum_work = [&calls] { calls.push_back("stratum"); }; };
        auto set_web = [&] { hooks.web_refresh = [&calls] { calls.push_back("web"); }; };
        if (stratum_first) { set_stratum(); set_web(); }
        else { set_web(); set_stratum(); }

        hooks.run();
        CHECK(calls.size() == 2, order_name(stratum_first) << ": " << calls.size() << " calls, want 2");
        CHECK(calls.size() == 2 && calls[0] == "stratum" && calls[1] == "web",
              order_name(stratum_first) << ": the stratum push runs first, then the web refresh");
        hooks.run();
        CHECK(calls.size() == 4, order_name(stratum_first) << ": one call of each per change, " << calls.size());
    }
}

// [2]
void WebOffRunsOnlyTheStratumPush()
{
    auto stratum_notify = std::make_shared<std::function<void()>>();
    int notifies = 0;
    bch::BestShareHooks hooks;
    hooks.stratum_work = stratum_half(stratum_notify);
    hooks.run();
    CHECK(notifies == 0, "no stratum server bound yet: nothing to notify");
    *stratum_notify = [&notifies] { ++notifies; };   // the stratum server bound
    hooks.run();
    CHECK(notifies == 1, "without the web server the stratum push still runs, " << notifies);
    CHECK(!hooks.web_refresh, "nothing else is wired");
}

void NoStratumServerStillRefreshesTheWeb()
{
    auto stratum_notify = std::make_shared<std::function<void()>>();   // never bound
    int refreshes = 0;
    bch::BestShareHooks hooks;
    hooks.stratum_work = stratum_half(stratum_notify);
    hooks.web_refresh = [&refreshes] { ++refreshes; };
    hooks.run();
    CHECK(refreshes == 1, "the web refresh runs with no stratum server, " << refreshes);
}

// [3]
void AThrowingHookDoesNotStopTheOther()
{
    int refreshes = 0;
    int pushes = 0;
    bool escaped = false;
    bch::BestShareHooks hooks;

    hooks.stratum_work = [] { throw std::runtime_error("stratum push failed"); };
    hooks.web_refresh = [&refreshes] { ++refreshes; };
    try { hooks.run(); } catch (...) { escaped = true; }
    CHECK(!escaped, "a std::exception from the stratum push does not escape");
    CHECK(refreshes == 1, "the web refresh runs after a throwing stratum push, " << refreshes);

    hooks.stratum_work = [] { throw 7; };
    escaped = false;
    try { hooks.run(); } catch (...) { escaped = true; }
    CHECK(!escaped, "a non-std exception from the stratum push does not escape");
    CHECK(refreshes == 2, "the web refresh runs after it, " << refreshes);

    hooks.stratum_work = [&pushes] { ++pushes; };
    hooks.web_refresh = [] { throw std::runtime_error("cache refresh failed"); };
    escaped = false;
    try { hooks.run(); } catch (...) { escaped = true; }
    CHECK(!escaped, "a throwing web refresh does not escape");
    CHECK(pushes == 1, "the stratum push ran, " << pushes);
}

// [4]
void NodeSlotRunsBothUntilTeardown()
{
    for (const bool stratum_first : {true, false})
    {
        PrivateDataDir dir;
        Probe node;
        std::vector<std::string> calls;
        auto hooks = bch::install_best_share_hooks(node);
        REQUIRE(hooks != nullptr, "hooks returned");
        CHECK(node.has_best_share_slot(), order_name(stratum_first) << ": the node's slot is set");
        auto set_stratum = [&] { hooks->stratum_work = [&calls] { calls.push_back("stratum"); }; };
        auto set_web = [&] { hooks->web_refresh = [&calls] { calls.push_back("web"); }; };
        if (stratum_first) { set_stratum(); set_web(); }
        else { set_web(); set_stratum(); }

        node.fire_best_share_changed();   // one best-share change
        CHECK(calls.size() == 2 && calls[0] == "stratum" && calls[1] == "web",
              order_name(stratum_first) << ": one change runs the stratum push and the web refresh, "
              << calls.size() << " calls");

        std::weak_ptr<bch::BestShareHooks> held = hooks;
        hooks.reset();
        CHECK(!held.expired(), "the node's slot holds the hooks");

        node.stop_for_teardown();
        CHECK(!node.has_best_share_slot(), "stop_for_teardown() clears the slot");
        CHECK(held.expired(), "after teardown the node holds no reference to the hooks");
        node.fire_best_share_changed();
        CHECK(calls.size() == 2, "no hook runs after teardown, " << calls.size() << " calls");
    }
}

std::string slurp(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// Comments blanked out (string literals kept), so a commented-out line does
// not count. Same rule as dashboard_start_test.cpp.
std::string code_of(const std::string& s)
{
    std::string out;
    std::size_t i = 0;
    while (i < s.size()) {
        if (s.compare(i, 2, "//") == 0) {
            while (i < s.size() && s[i] != '\n') ++i;
        } else if (s.compare(i, 2, "/*") == 0) {
            const std::size_t e = s.find("*/", i + 2);
            i = (e == npos) ? s.size() : e + 2;
        } else if (s[i] == '"') {
            out += s[i++];
            while (i < s.size() && s[i] != '"' && s[i] != '\n') {
                if (s[i] == '\\' && i + 1 < s.size()) out += s[i++];
                out += s[i++];
            }
            if (i < s.size()) out += s[i++];
        } else {
            out += s[i++];
        }
    }
    return out;
}

std::size_t count_of(const std::string& s, const std::string& what)
{
    std::size_t n = 0;
    for (auto p = s.find(what); p != npos; p = s.find(what, p + what.size()))
        ++n;
    return n;
}

// [5]
void NodeFiresTheSlotAtBothIoPhases()
{
    const std::string code = code_of(slurp(BCH_NODE_SRC));
    REQUIRE(!code.empty(), "read " << BCH_NODE_SRC);
    const std::string fire = "m_on_best_share_changed();";
    CHECK(count_of(code, fire) == 2, "the slot is called at exactly two sites, " << count_of(code, fire));

    // run_think: the IO-thread post made after think() released the lock.
    const auto think_post = code.find("boost::asio::post(*m_context, [this, result = std::move(result),");
    REQUIRE(think_post != npos, "run_think's IO-phase post");
    const auto think_if = code.find("if (best_changed) {", think_post);
    const auto think_fire = code.find("if (m_on_best_share_changed) m_on_best_share_changed();", think_post);
    const auto think_readvert = code.find("readvertise_best_share();", think_post);
    CHECK(think_if != npos && think_fire != npos && think_readvert != npos
          && think_if < think_fire && think_fire < think_readvert,
          "run_think's IO phase fires the slot when the best changed");

    // clean_tracker: the IO-thread post made after the clean released the lock.
    const auto clean_post = code.find("boost::asio::post(*m_context, [this, clean_best_changed]() {");
    REQUIRE(clean_post != npos, "clean_tracker's IO-phase post");
    const auto clean_if = code.find("if (clean_best_changed && m_on_best_share_changed) {", clean_post);
    const auto clean_fire = code.find(fire, clean_post);
    const auto clean_drain = code.find("drain_pending_adds();", clean_post);
    CHECK(clean_if != npos && clean_fire != npos && clean_drain != npos
          && clean_if < clean_fire && clean_fire < clean_drain,
          "clean_tracker's IO phase fires the slot when the best changed");

    // No call outside those two posts (none on the compute thread under the lock).
    const auto first = code.find(fire);
    const auto second = first == npos ? npos : code.find(fire, first + fire.size());
    CHECK(first != npos && first > think_post && first < clean_post, "first call inside run_think's post");
    CHECK(second != npos && second > clean_post, "second call inside clean_tracker's post");
}

void TeardownClearsTheSlot()
{
    const std::string code = code_of(slurp(BCH_NODE_SRC));
    REQUIRE(!code.empty(), "read " << BCH_NODE_SRC);
    const auto td = code.find("void NodeImpl::stop_for_teardown()");
    REQUIRE(td != npos, "stop_for_teardown() defined");
    const auto td_end = code.find("\n}\n", td);
    const auto joined = code.find("m_think_pool.join();", td);
    const auto cleared = code.find("m_on_best_share_changed = nullptr;", td);
    CHECK(cleared != npos && td_end != npos && cleared < td_end, "stop_for_teardown() clears the slot");
    CHECK(joined != npos && joined < cleared, "after the think pool is joined");
}

// [6]
void EntrypointWiresTheStratumPushOutsideTheWebBlock()
{
    const std::string code = code_of(slurp(BCH_POOL_ENTRYPOINT_SRC));
    REQUIRE(!code.empty(), "read " << BCH_POOL_ENTRYPOINT_SRC);
    const auto web_block = code.find("std::unique_ptr<core::WebServer> web_server;");
    REQUIRE(web_block != npos, "the web block");
    const auto mi_block = code.find("if (mi != nullptr) {", web_block);
    REQUIRE(mi_block != npos, "the web block's MiningInterface branch");

    // One install, outside the web block; nothing else sets the node's slot.
    CHECK(count_of(code, "install_best_share_hooks(") == 1, "the hooks are installed once");
    const auto install = code.find("auto best_share_hooks = install_best_share_hooks(node);");
    CHECK(install != npos && install < web_block, "the hooks are installed outside the web block");
    CHECK(count_of(code, "set_on_best_share_changed(") == 0,
          "nothing else sets the node's slot (it would replace the hooks)");

    // The stratum push: set once, outside the web block, through stratum_notify.
    CHECK(count_of(code, "->stratum_work") == 1, "the stratum push is set once");
    const auto push = code.find(
        "best_share_hooks->stratum_work = [stratum_notify]() { if (*stratum_notify) (*stratum_notify)(); };");
    CHECK(push != npos && install < push && push < web_block,
          "the stratum push is set after the install and outside the web block");

    // stratum_notify is notify_all with clean jobs (clean_jobs = true).
    CHECK(code.find("*stratum_notify = [srv = stratum_server.get()]() { srv->notify_all(true); };") != npos,
          "stratum_notify pushes clean jobs to every connection");
    CHECK(code.find("notify_all(false)") == npos, "no non-clean notify");

    // The web block adds its refresh beside the push.
    CHECK(count_of(code, "->web_refresh") == 1, "the web refresh is set once");
    const auto web = code.find("best_share_hooks->web_refresh = [mi]() { mi->refresh_tip_sensitive_caches(); };");
    CHECK(web != npos && web > mi_block, "the web refresh is set inside the web block");

    // notify_all sends no job while the header chain is in IBD (no template).
    CHECK(code.find("work_source->set_hold_during_header_ibd(!is_regtest);") != npos,
          "the header-IBD job hold stays on");
}

// [6] No ring after a local mint: its job would be built on the old best (the
// election is async) and force a clean restart on every connection. The
// election's best-share change is the one push.
void CreateShareRingsNoStratumNotify()
{
    const std::string code = code_of(slurp(BCH_POOL_ENTRYPOINT_SRC));
    REQUIRE(!code.empty(), "read " << BCH_POOL_ENTRYPOINT_SRC);
    const auto fn = code.find("work_source->set_create_share_fn(");
    REQUIRE(fn != npos, "create_share_fn wiring");
    const auto wired = code.find("[BCH-POOL] sharechain WRITE path wired", fn);
    REQUIRE(wired != npos, "the end of the create_share_fn wiring");
    const auto mint = code.find("node.notify_local_share(share_hash);", fn);
    REQUIRE(mint != npos && mint < wired, "create_share_fn calls notify_local_share");
    const auto after = code.find("stratum_notify", mint);
    CHECK(after == npos || after > wired, "no stratum_notify call follows notify_local_share in create_share_fn");
    const auto first_use = code.find("stratum_notify", fn);
    CHECK(first_use == npos || first_use > wired, "create_share_fn neither captures nor rings stratum_notify");
}

// [6] The daemon's on_tip_changed slot holds stratum_notify and outlives
// stratum_server. A guard declared right after stratum_server empties it: the
// guard is destroyed just before the server, on the normal return and on an
// exception out of anything declared later (ioc.run() included).
void StratumNotifyGuardIsDestroyedJustBeforeTheServer()
{
    const std::string code = code_of(slurp(BCH_POOL_ENTRYPOINT_SRC));
    REQUIRE(!code.empty(), "read " << BCH_POOL_ENTRYPOINT_SRC);
    const std::string server_decl = "std::unique_ptr<core::StratumServer> stratum_server;";
    const auto server = code.find(server_decl);
    REQUIRE(server != npos, "stratum_server declared");

    const auto guard = code.find("struct StratumNotifyGuard {");
    REQUIRE(guard != npos, "the guard");
    const auto server_end = server + server_decl.size();
    CHECK(guard > server_end
          && code.substr(server_end, guard - server_end).find_first_not_of(" \t\r\n") == npos,
          "the guard is the next declaration after stratum_server (destroyed just before it)");
    const auto holds = code.find("std::shared_ptr<std::function<void()>> notify;", guard);
    const auto clears = code.find("~StratumNotifyGuard() { *notify = nullptr; }", guard);
    const auto object = code.find("} stratum_notify_guard{stratum_notify};", guard);
    CHECK(holds != npos && clears != npos && object != npos && holds < clears && clears < object,
          "the guard holds stratum_notify and empties it in its destructor");
    const auto bind = code.find("if (stratum_port != 0) {", server);
    CHECK(object != npos && bind != npos && object < bind, "the guard exists before the server is built");
    CHECK(count_of(code, "StratumNotifyGuard") == 2 && count_of(code, "stratum_notify_guard") == 1,
          "one guard type, one guard object");
    CHECK(count_of(code, "*stratum_notify = nullptr;") == 0,
          "no clear left that only the normal path reaches");
}

// [7]
void LostRequestsAreServedOnceByTheRelease()
{
    std::atomic<bool> running{false}, pending{false};
    REQUIRE(bch::think::acquire_think_slot(running, pending), "the first request owns the slot");
    CHECK(!bch::think::acquire_think_slot(running, pending), "a second request loses");
    CHECK(!bch::think::acquire_think_slot(running, pending), "a third request loses");
    CHECK(pending.load(), "the lost requests are recorded");
    CHECK(bch::think::release_think_slot(running, pending), "the owner must post one think");
    CHECK(!running.load() && !pending.load(), "slot free, nothing pending");
    REQUIRE(bch::think::acquire_think_slot(running, pending), "the posted think takes the slot");
    CHECK(!bch::think::release_think_slot(running, pending), "its release owes nothing");
}

void LostCleansAreOwedOnceToTheRelease()
{
    std::atomic<bool> running{false}, pending{false}, clean_owed{false};
    REQUIRE(bch::think::acquire_think_slot(running, pending), "a think owns the slot");
    CHECK(!bch::think::acquire_clean_slot(running, clean_owed), "clean loses");
    CHECK(!bch::think::acquire_clean_slot(running, clean_owed), "clean loses again");
    CHECK(!bch::think::acquire_clean_slot(running, clean_owed), "and again");
    CHECK(clean_owed.load(), "a clean that lost the slot must be recorded");
    CHECK(!pending.load(), "a skipped clean is not a lost election");
    CHECK(running.load(), "a lost clean must not disturb the owner's slot");

    CHECK(!bch::think::release_think_slot(running, pending), "no think owed");
    CHECK(bch::think::take_owed_clean(clean_owed), "the owner must run one clean");
    CHECK(!bch::think::take_owed_clean(clean_owed), "three lost cleans are one clean");

    // The owed clean takes the free slot and records nothing.
    REQUIRE(bch::think::acquire_clean_slot(running, clean_owed), "clean owns the slot");
    CHECK(!clean_owed.load(), "a clean that owns the slot records nothing");
    CHECK(!bch::think::acquire_think_slot(running, pending), "clean holds the think slot");
    CHECK(bch::think::release_think_slot(running, pending), "and serves what it blocked");
    CHECK(!bch::think::take_owed_clean(clean_owed), "no clean owed");
}

void CleanCycleBestChangedIsEntryAgainstExit()
{
    const uint256 a(1), b(2);
    CHECK(bch::think::clean_cycle_best_changed(a, b), "Step 1 (or Step 4) moved it");
    CHECK(!bch::think::clean_cycle_best_changed(a, a), "never moved, or moved and moved back");
    CHECK(bch::think::clean_cycle_best_changed(uint256(), a), "the first election");
    CHECK(!bch::think::clean_cycle_best_changed(uint256(), uint256()), "nothing elected");
    CHECK(!bch::think::clean_cycle_best_changed(a, uint256()), "a null exit is not a change");
}

// A best that Step 1 elected and Step 4 replaced was in m_best_share_hash in
// between: a job built in the clean window can carry it, so the exit best is
// pushed even when it is the entry best again.
void CleanCycleMustNotifyCountsAStep1BestThatStep4Replaced()
{
    using bch::think::clean_cycle_best_changed;
    using bch::think::clean_cycle_must_notify;
    const uint256 e(1), x(2), y(3);
    const uint256 none{};
    CHECK(!clean_cycle_must_notify(e, e, e), "nothing moved");
    CHECK(clean_cycle_must_notify(e, x, x), "Step 1 moved it, Step 4 kept it");
    CHECK(clean_cycle_must_notify(e, e, x), "Step 4 moved it");
    CHECK(clean_cycle_must_notify(e, x, y), "both steps moved it");
    CHECK(clean_cycle_must_notify(e, x, e),
          "Step 1 elected X, Step 4 returned to the entry best: one push of it over any job on X");
    CHECK(clean_cycle_must_notify(none, x, x), "the first election, by Step 1");
    CHECK(clean_cycle_must_notify(none, none, x), "the first election, by Step 4");
    CHECK(!clean_cycle_must_notify(none, none, none), "nothing elected");
    CHECK(!clean_cycle_must_notify(e, none, e), "a null best after Step 1 is no intermediate best");
    CHECK(!clean_cycle_must_notify(e, x, none), "a null exit is not a change");

    // With no separate Step-1 best it is LTC's entry-against-exit compare.
    for (const uint256& a : {e, x, none})
        for (const uint256& b : {e, x, none}) {
            CHECK(clean_cycle_must_notify(a, a, b) == clean_cycle_best_changed(a, b),
                  "Step 1 elected nothing: entry against exit");
            CHECK(clean_cycle_must_notify(a, b, b) == clean_cycle_best_changed(a, b),
                  "Step 4 kept Step 1's best: entry against exit");
        }
}

// release_think_slot clears the slot, then takes the debt. The other order
// loses a request made between the two statements: the requester sees the
// slot held and leaves its request for an owner that has already looked.
void ReleaseClearsTheSlotBeforeTakingTheDebt()
{
    const std::string code = code_of(slurp(BCH_THINK_GATE_SRC));
    REQUIRE(!code.empty(), "read " << BCH_THINK_GATE_SRC);
    const auto fn = code.find("inline bool release_think_slot(");
    REQUIRE(fn != npos, "release_think_slot defined");
    const auto fn_end = code.find("\n}\n", fn);
    REQUIRE(fn_end != npos, "release_think_slot ends");
    const std::string body = code.substr(fn, fn_end - fn);
    const auto clear = body.find("running.store(false);");
    const auto debt = body.find("return rethink_pending.exchange(false);");
    CHECK(clear != npos && debt != npos && clear < debt,
          "running.store(false) comes before rethink_pending.exchange(false)");
    CHECK(count_of(body, "running.store(") == 1 && count_of(body, "rethink_pending.") == 1,
          "one clear and one exchange, nothing else touches the flags");
}

// The epilogue protocol on a real io_context, as run_think and clean_tracker
// use it: three run_think() requests made while a cycle holds the slot are
// served by exactly one re-posted cycle.
void SkippedRequestsAreServedByOneRepost()
{
    boost::asio::io_context io;
    std::atomic<bool> running{false}, pending{false};
    int cycles = 0;
    int skipped = 0;
    std::function<void()> run_think;
    run_think = [&]() {
        if (!bch::think::acquire_think_slot(running, pending)) {
            ++skipped;
            return;
        }
        ++cycles;
        if (cycles == 1)
            for (int i = 0; i < 3; ++i)
                run_think();   // a mint and two peer batches during the cycle
        boost::asio::post(io, [&]() {   // the IO-phase epilogue
            if (bch::think::release_think_slot(running, pending))
                boost::asio::post(io, [&]() { run_think(); });
        });
    };
    run_think();
    io.run();
    CHECK(skipped == 3, "three requests lost the slot, " << skipped);
    CHECK(cycles == 2, "one re-posted cycle serves them all, cycles " << cycles);
    CHECK(!running.load() && !pending.load(), "slot free, nothing pending");
}

// Requesters on several threads, each owner running its cycle and, when its
// release owes a think, taking the slot again for it (the posted run_think).
void ConcurrentRequestersNeverDoubleHoldAndNeverLoseARequest()
{
    std::atomic<bool> running{false}, pending{false};
    std::atomic<uint64_t> tickets{0};
    std::atomic<uint64_t> last_start{0};   // tickets seen when the last cycle started
    std::atomic<int> in_cycle{0};
    std::atomic<int> double_held{0};
    std::atomic<uint64_t> cycles{0};

    auto run_cycles = [&]() {   // the caller owns the slot
        for (;;) {
            if (in_cycle.fetch_add(1) != 0)
                double_held.fetch_add(1);
            last_start.store(tickets.load());
            cycles.fetch_add(1);
            in_cycle.fetch_sub(1);
            if (!bch::think::release_think_slot(running, pending))
                return;
            if (!bch::think::acquire_think_slot(running, pending))
                return;   // another thread took it: its release serves the debt
        }
    };

    constexpr int kThreads = 6;
    constexpr int kRequests = 20000;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
        threads.emplace_back([&]() {
            for (int i = 0; i < kRequests; ++i) {
                tickets.fetch_add(1);
                if (bch::think::acquire_think_slot(running, pending))
                    run_cycles();
            }
        });
    for (auto& th : threads)
        th.join();

    CHECK(double_held.load() == 0, "two cycles held the slot at once");
    CHECK(!running.load(), "the slot is free");
    CHECK(!pending.load(), "a request was left pending with no cycle to serve it");
    CHECK(last_start.load() == tickets.load(), "the last request was not followed by a cycle");
    CHECK(cycles.load() > 0u, "cycles ran");
}

// [8] run_think: the slot, the re-think on both epilogue paths.
void RunThinkServesSkippedRequests()
{
    const std::string code = code_of(slurp(BCH_NODE_SRC));
    REQUIRE(!code.empty(), "read " << BCH_NODE_SRC);
    const auto fn = code.find("void NodeImpl::run_think()");
    REQUIRE(fn != npos, "run_think() defined");
    const auto fn_end = code.find("\n}\n", fn);
    REQUIRE(fn_end != npos, "run_think() ends");
    const std::string body = code.substr(fn, fn_end - fn);

    CHECK(body.find("if (!bch::think::acquire_think_slot(m_think_running, m_rethink_pending)) {") != npos,
          "a skipped run_think() is recorded");
    CHECK(code.find("m_think_running.exchange(true)") == npos, "no request is dropped");
    CHECK(code.find("m_think_running.store(false);") == npos,
          "no epilogue clears the slot without serving a skipped request");

    const auto post = body.find("boost::asio::post(*m_context, [this, result = std::move(result),");
    REQUIRE(post != npos, "run_think's IO-phase post");
    CHECK(count_of(body, "release_think_slot(m_think_running, m_rethink_pending)") == 1,
          "one release, in the once-only release_slot");
    const auto once = body.find("if (slot_released)", post);
    CHECK(once != npos, "the slot is released once per cycle");
    const auto owed = body.find("const bool rethink_owed = release_slot();", post);
    const auto serve = body.find("rethink = needs_continue || rethink_owed;", post);
    CHECK(owed != npos && serve != npos && owed < serve, "the normal path owes one run_think when owed");
    const auto catch1 = body.find("catch (const std::exception& e)", serve == npos ? post : serve);
    CHECK(catch1 != npos && count_of(body.substr(catch1), "if (release_slot())") == 2,
          "both throw paths release the slot and owe one run_think when owed");
    // The owed cycles are served after the try, on every path (LTC #2659):
    // the owed clean first, inline, then the owed think.
    const auto served = body.find("serve_owed_cycles(rethink);", catch1 == npos ? post : catch1);
    CHECK(served != npos, "the epilogue serves the owed cycles after the try");
    // The dispatch guard gives the slot back until the post succeeded.
    // code_of() strips comments: the guard reads without its clean= label.
    const auto guard = body.find("CycleDispatchGuard dispatch{*this, false};");
    const auto pool_post = body.find("boost::asio::post(m_think_pool,");
    CHECK(guard != npos && pool_post != npos && guard < pool_post, "the slot is guarded until the post");
    CHECK(body.find("dispatch.posted = true;", pool_post == npos ? 0 : pool_post) != npos,
          "the guard is released after the post");
}

// [8] clean_tracker: entry/exit best change, readvertise, re-think.
void CleanNotifiesEveryBestChangeAndServesSkippedRequests()
{
    const std::string code = code_of(slurp(BCH_NODE_SRC));
    REQUIRE(!code.empty(), "read " << BCH_NODE_SRC);
    const auto fn = code.find("void NodeImpl::clean_tracker()");
    REQUIRE(fn != npos, "clean_tracker() defined");
    const auto fn_end = code.find("\n}\n", fn);
    REQUIRE(fn_end != npos, "clean_tracker() ends");
    const std::string body = code.substr(fn, fn_end - fn);

    CHECK(body.find("if (!bch::think::acquire_clean_slot(m_think_running, m_clean_owed)) {") != npos,
          "clean takes the slot with one compare-exchange, and a lost clean is owed");
    const auto cguard = body.find("CycleDispatchGuard dispatch{*this, true};");
    const auto cpost = body.find("boost::asio::post(m_think_pool,");
    CHECK(cguard != npos && cpost != npos && cguard < cpost, "the clean's flags are guarded until the post");
    CHECK(body.find("dispatch.posted = true;", cpost == npos ? 0 : cpost) != npos,
          "the guard is released after the post");
    CHECK(body.find("m_think_running.store(true)") == npos && body.find("m_think_running.load()") == npos,
          "no check-then-store");

    // Entry snapshot under the lock; Step 1 and Step 4 record their moves.
    const auto lock = body.find("std::unique_lock lock(m_tracker_mutex);");
    const auto entry = body.find("best_at_entry = best_at_exit = m_best_share_hash;");
    CHECK(lock != npos && entry != npos && lock < entry, "the best at entry is taken under the lock");
    CHECK(count_of(body, "best_at_exit = m_best_share_hash;") == 3,
          "entry, Step 1 and Step 4 set the exit best, " << count_of(body, "best_at_exit = m_best_share_hash;"));

    // Each step assigns the elected best and then records it; the other order
    // records the best the step replaced. Step 1 runs from the entry snapshot
    // to the prune, Step 4 from the known-txs eviction to its publish.
    auto assigns_then_records = [&body](std::size_t from, std::size_t to) {
        if (from == npos || to == npos || from >= to)
            return false;
        const std::string step = body.substr(from, to - from);
        const auto assign = step.find("m_best_share_hash = result.best;");
        const auto record = step.find("best_at_exit = m_best_share_hash;");
        return assign != npos && record != npos && assign < record
            && count_of(step, "m_best_share_hash = result.best;") == 1
            && count_of(step, "best_at_exit = m_best_share_hash;") == 1;
    };
    const std::string entry_line = "best_at_entry = best_at_exit = m_best_share_hash;";
    const auto step1_begin = entry == npos ? npos : entry + entry_line.size();
    const auto step1_end = body.find("auto now_sec = static_cast<int64_t>(std::time(nullptr));");
    const auto step4_begin = body.find("core::evict_known_txs_to_cap(");
    const auto step4_end = step4_begin == npos ? npos : body.find("publish_snapshot();", step4_begin);
    CHECK(assigns_then_records(step1_begin, step1_end), "Step 1 assigns the elected best, then records it");
    CHECK(assigns_then_records(step4_begin, step4_end), "Step 4 assigns the elected best, then records it");
    CHECK(step1_end != npos && step4_begin != npos && step1_end < step4_begin, "Step 1 comes before Step 4");

    // The best after Step 1: the entry best, replaced by what Step 1 elected.
    const auto mid_entry = body.find("best_after_step1 = best_at_entry;");
    const auto mid_step1 = body.find("best_after_step1 = best_at_exit;");
    CHECK(mid_entry != npos && step1_begin != npos && mid_entry >= step1_begin
          && body.substr(step1_begin, mid_entry - step1_begin).find_first_not_of(" \t\r\n") == npos,
          "the best after Step 1 starts as the entry best, under the lock");
    const auto step1_record = step1_begin == npos ? npos : body.find("best_at_exit = m_best_share_hash;", step1_begin);
    CHECK(mid_step1 != npos && step1_record != npos && step1_end != npos
          && step1_record < mid_step1 && mid_step1 < step1_end,
          "Step 1 records the best it elected as the best after Step 1");
    CHECK(count_of(body, "best_after_step1 = ") == 2, "nothing else sets it, " << count_of(body, "best_after_step1 = "));
    CHECK(body.find("clean_best_changed = (m_best_share_hash != result.best)") == npos,
          "Step 4 is not compared against Step 1");

    // The compare runs after the compute-phase catch (a later throw keeps a move).
    const auto compute_catch = body.find("[CLEAN] failed on compute thread: unknown error");
    const auto compare = body.find(
        "clean_best_changed = bch::think::clean_cycle_must_notify(best_at_entry, best_after_step1, best_at_exit);");
    const auto post = body.find("boost::asio::post(*m_context, [this, clean_best_changed]() {");
    CHECK(compute_catch != npos && compare != npos && post != npos
          && compute_catch < compare && compare < post,
          "entry, Step 1 and exit decide, after the compute-phase catch, before the IO post");
    CHECK(count_of(body, "clean_best_changed = ") == 2, "the initial false and that one decision");

    // Re-advertise on a change whether or not a slot is set.
    REQUIRE(post != npos, "clean's IO-phase post");
    const auto readvert_if = body.find("if (clean_best_changed && !m_peers.empty())", post);
    const auto readvert = body.find("readvertise_best_share();", post);
    CHECK(readvert_if != npos && readvert != npos && readvert_if < readvert,
          "the re-advert is gated on the change and peers only, not on the slot");

    // The epilogue releases after its own try/catch and serves a skipped run_think.
    const auto io_catch = body.find("[CLEAN] IO phase failed: unknown error", post);
    const auto release = body.find(
        "const bool rethink_owed = bch::think::release_think_slot(m_think_running, m_rethink_pending);", post);
    const auto serve = body.find("if (rethink_owed)", post);
    const auto repost = body.find("boost::asio::post(*m_context, [this]() { run_think(); });", post);
    CHECK(io_catch != npos && release != npos && io_catch < release,
          "the slot is released after the IO phase's try/catch");
    CHECK(serve != npos && repost != npos && release < serve && serve < repost,
          "one run_think re-posted when owed");
    CHECK(body.find("m_clean_running.store(false);", release) != npos, "the clean flag is released too");
}

void run_case(const char* name, void (*fn)())
{
    g_case_failures = 0;
    try {
        fn();
    } catch (const std::exception& e) {
        std::cerr << "  FAIL: threw: " << e.what() << "\n";
        ++g_case_failures;
    }
    std::cout << "[" << (g_case_failures == 0 ? "PASS" : "FAIL") << "] BchBestShareNewWork."
              << name << "\n";
    g_failures += g_case_failures;
}

} // namespace

int run_best_share_new_work_checks()
{
    g_failures = 0;
    run_case("BothRunOnceInEitherWiringOrder", BothRunOnceInEitherWiringOrder);
    run_case("WebOffRunsOnlyTheStratumPush", WebOffRunsOnlyTheStratumPush);
    run_case("NoStratumServerStillRefreshesTheWeb", NoStratumServerStillRefreshesTheWeb);
    run_case("AThrowingHookDoesNotStopTheOther", AThrowingHookDoesNotStopTheOther);
    run_case("NodeSlotRunsBothUntilTeardown", NodeSlotRunsBothUntilTeardown);
    run_case("NodeFiresTheSlotAtBothIoPhases", NodeFiresTheSlotAtBothIoPhases);
    run_case("TeardownClearsTheSlot", TeardownClearsTheSlot);
    run_case("EntrypointWiresTheStratumPushOutsideTheWebBlock", EntrypointWiresTheStratumPushOutsideTheWebBlock);
    run_case("CreateShareRingsNoStratumNotify", CreateShareRingsNoStratumNotify);
    run_case("StratumNotifyGuardIsDestroyedJustBeforeTheServer", StratumNotifyGuardIsDestroyedJustBeforeTheServer);
    run_case("LostRequestsAreServedOnceByTheRelease", LostRequestsAreServedOnceByTheRelease);
    run_case("LostCleansAreOwedOnceToTheRelease", LostCleansAreOwedOnceToTheRelease);
    run_case("CleanCycleBestChangedIsEntryAgainstExit", CleanCycleBestChangedIsEntryAgainstExit);
    run_case("CleanCycleMustNotifyCountsAStep1BestThatStep4Replaced",
             CleanCycleMustNotifyCountsAStep1BestThatStep4Replaced);
    run_case("ReleaseClearsTheSlotBeforeTakingTheDebt", ReleaseClearsTheSlotBeforeTakingTheDebt);
    run_case("SkippedRequestsAreServedByOneRepost", SkippedRequestsAreServedByOneRepost);
    run_case("ConcurrentRequestersNeverDoubleHoldAndNeverLoseARequest",
             ConcurrentRequestersNeverDoubleHoldAndNeverLoseARequest);
    run_case("RunThinkServesSkippedRequests", RunThinkServesSkippedRequests);
    run_case("CleanNotifiesEveryBestChangeAndServesSkippedRequests",
             CleanNotifiesEveryBestChangeAndServesSkippedRequests);
    return g_failures;
}
