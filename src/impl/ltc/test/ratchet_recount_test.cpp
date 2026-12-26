// SPDX-License-Identifier: AGPL-3.0-or-later
// ltc_ratchet_recount_test: the AutoRatchet steps only at the node's best,
// read under the tracker guard it steps with (ltc::ratchet_step,
// ratchet_entry.hpp). A job's previous share is read for its timestamp only;
// a historical share is read, never stepped; a skipped sample is owed and
// taken later. In ACTIVATED the count is the reference model of the counting
// rule (p2pool data.py: count the depth the best gained since the last
// sample, then remember the depth), fed the (best, depth at the call) samples
// the test takes.
//
// The node is a stand-in with the real tracker and the two calls the entry
// makes (read_tracker, best_share_hash(guard)). Source pins check the
// wiring in main_ltc.cpp, node.cpp and core/web_server.cpp.

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <impl/ltc/auto_ratchet.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/ratchet_entry.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_check.hpp>
#include <impl/ltc/share_tracker.hpp>
#include <core/log.hpp>
#include <core/uint256.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <mutex>
#include <optional>
#include <regex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <unistd.h>

#ifndef C2POOL_IMPL_DIR
#error "C2POOL_IMPL_DIR must be defined by CMake to the path of src/impl"
#endif

using ltc::AutoRatchet;
using ltc::RatchetState;

namespace {

constexpr int64_t TARGET = 36;
constexpr int32_t CL = 400;             // testnet chain_length
constexpr uint32_t T0 = 1700000000u;    // share timestamps: T0 + index

uint256 hx(size_t v)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%zx", v);
    const std::string tail(buf);
    uint256 r;
    r.SetHex(std::string(64 - tail.size(), '0') + tail);
    return r;
}

// The node as the entry sees it: the tracker behind a shared mutex, a
// non-blocking guard, and the best share read under the guard.
struct FakeNode {
    ltc::ShareTracker tracker;
    std::shared_mutex mtx;
    uint256 best;
    std::atomic<bool> busy{false};   // the next guards fail (the compute thread holds the lock)
    std::atomic<int> guards{0};

    struct Guard {
        std::shared_lock<std::shared_mutex> lk;
        ltc::ShareTracker* t;
        bool ok;
        explicit operator bool() const { return ok; }
        ltc::ShareTracker& operator*() { return *t; }
        ltc::ShareTracker* operator->() { return t; }
    };
    Guard read_tracker()
    {
        ++guards;
        if (busy.load())
            return Guard{std::shared_lock<std::shared_mutex>(), &tracker, false};
        std::shared_lock<std::shared_mutex> l(mtx, std::try_to_lock);
        const bool ok = l.owns_lock();
        return Guard{std::move(l), &tracker, ok};
    }
    uint256 best_share_hash(const Guard& g) { return g ? best : uint256(); }
};

// A chain of shares, all voting TARGET from two peer origins (or `vote`).
struct Chain {
    FakeNode node;
    std::vector<uint256> main;     // the main branch, oldest first
    size_t pruned = 0;
    size_t next_id = 1;

    uint256 add_on(const uint256& parent, int64_t vote = TARGET, uint32_t ts = 0)
    {
        const uint256 h = hx(0x710000 + next_id);
        auto* sh = new ltc::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = parent;
        sh->m_desired_version = static_cast<uint64_t>(vote);
        sh->m_bits = 0x1e0ffff0;
        sh->m_max_bits = 0x1e0ffff0;
        sh->m_timestamp = ts ? ts : T0 + static_cast<uint32_t>(next_id);
        sh->peer_addr = NetService{"203.0.113." + std::to_string(7 + (next_id % 2)), 9333};
        ++next_id;
        ltc::ShareType st;
        st = sh;
        node.tracker.add(st);
        return h;
    }
    // n shares on the main tip; the best follows.
    uint256 grow(int n, int64_t vote = TARGET)
    {
        for (int i = 0; i < n; ++i) {
            const uint256 parent = main.empty() ? uint256() : main.back();
            main.push_back(add_on(parent, vote));
        }
        node.best = main.back();
        return node.best;
    }
    // A side branch of n shares on `parent` (not the main branch).
    uint256 branch(const uint256& parent, int n, int64_t vote = TARGET)
    {
        uint256 tip = parent;
        for (int i = 0; i < n; ++i)
            tip = add_on(tip, vote);
        return tip;
    }
    // Drop the n oldest main-branch shares (a clean pass's tail drop).
    void prune(int n)
    {
        for (int i = 0; i < n; ++i)
            ASSERT_TRUE(node.tracker.chain.remove(main[pruned++]));
    }
    int32_t depth(const uint256& h) { return node.tracker.chain.get_height(h); }
    int32_t best_depth() { return depth(node.best); }
    uint256 at_depth_below_tip(int32_t k) { return main[main.size() - 1 - static_cast<size_t>(k)]; }
};

// The counting rule fed (depth at the call) samples of the best.
struct Reference {
    int32_t count = 0;
    int32_t last_seen = 0;
    void activate(int32_t depth)
    {
        count = std::max(0, depth - CL);
        last_seen = depth;
    }
    void sample(int32_t depth)
    {
        if (last_seen > 0 && depth > last_seen)
            count += depth - last_seen;
        last_seen = depth;
    }
};

struct Rig {
    Chain c;
    AutoRatchet ar;
    std::atomic<int> changes{0};
    explicit Rig(const std::string& state_file = "") : ar(state_file, TARGET) {}
    std::optional<AutoRatchet::Pair> tick()
    {
        return ltc::ratchet_step(c.node, ar, [this] { ++changes; });
    }
    std::optional<ltc::RatchetJobPair> job(const uint256& prev, uint32_t ts = 0)
    {
        return ltc::ratchet_job_pair(c.node, ar, [this] { ++changes; }, prev, ts);
    }
    // A full 100 % window: one tick activates (retroactive 0 at depth CL).
    void activate()
    {
        c.grow(CL);
        tick();
        ASSERT_EQ(ar.state(), RatchetState::ACTIVATED);
        ASSERT_EQ(ar.confirm_count(), 0);
    }
};

struct TempDir {
    std::filesystem::path path;
    explicit TempDir(const std::string& tag)
        : path(std::filesystem::temp_directory_path() /
               ("c2pool_ltc_ratchet_recount_" + tag + "_" + std::to_string(::getpid())))
    {
        std::filesystem::create_directories(path);
    }
    ~TempDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

class LtcRatchetRecount : public ::testing::Test
{
protected:
    void SetUp() override
    {
        saved_testnet_ = ltc::PoolConfig::is_testnet;
        saved_flag_day_ = ltc::PoolConfig::v3601_activation_time_override;
        ltc::PoolConfig::is_testnet = true;   // chain_length 400
        ltc::PoolConfig::v3601_activation_time_override = 0xFFFFFFFFu;   // no flag day
    }
    void TearDown() override
    {
        ltc::PoolConfig::is_testnet = saved_testnet_;
        ltc::PoolConfig::v3601_activation_time_override = saved_flag_day_;
    }
    bool saved_testnet_ = false;
    std::optional<uint32_t> saved_flag_day_;
};

} // namespace

// K1: rising depth, then a prune plateau of many shares: the count equals the
// reference and CONFIRMED comes at the reference's sample.
TEST_F(LtcRatchetRecount, TipOnlySequenceMatchesTheOracle)
{
    Rig r;
    r.activate();
    Reference ref;
    ref.activate(r.c.best_depth());
    while (r.c.best_depth() < 2 * CL + 11) {
        r.c.grow(1);
        r.tick();
        ref.sample(r.c.best_depth());
        ASSERT_EQ(r.ar.confirm_count(), ref.count);
    }
    bool confirmed_at_ref = false;
    for (int i = 0; i < 2 * CL && r.ar.state() == RatchetState::ACTIVATED; ++i) {
        r.c.prune(1);   // depth 2*CL+10: the post-prune sample
        r.tick();
        ref.sample(r.c.best_depth());
        r.c.grow(1);    // depth 2*CL+11
        r.tick();
        ref.sample(r.c.best_depth());
        if (r.ar.state() == RatchetState::ACTIVATED)
            ASSERT_EQ(r.ar.confirm_count(), ref.count) << "plateau share " << i;
        else
            confirmed_at_ref = (ref.count >= 2 * CL);
    }
    EXPECT_EQ(r.ar.state(), RatchetState::CONFIRMED);
    EXPECT_TRUE(confirmed_at_ref);
}

// K2: tip at h, a job on an ancestor at h-5, then the child at h+1: +1.
TEST_F(LtcRatchetRecount, AStaleJobPrevCountsOnce)
{
    Rig r;
    r.activate();
    r.c.grow(10);
    r.tick();
    const int32_t before = r.ar.confirm_count();
    ASSERT_TRUE(r.job(r.c.at_depth_below_tip(5)).has_value());
    EXPECT_EQ(r.ar.confirm_count(), before) << "a job's prev is not stepped";
    r.c.grow(1);
    r.tick();
    EXPECT_EQ(r.ar.confirm_count(), before + 1);
}

// K3: depth 2*CL+11, pruned to 2*CL+10, then a child at 2*CL+11: each new
// share adds +1.
TEST_F(LtcRatchetRecount, APrunedPlateauStillAdvances)
{
    Rig r;
    r.activate();
    r.c.grow(CL + 11);
    r.tick();
    ASSERT_EQ(r.c.best_depth(), 2 * CL + 11);
    for (int i = 0; i < 5; ++i) {
        const int32_t before = r.ar.confirm_count();
        r.c.prune(1);
        r.tick();
        r.c.grow(1);
        r.tick();
        EXPECT_EQ(r.ar.confirm_count(), before + 1) << "share " << i;
    }
}

// K4: a job on a stale prev whose window votes below the deactivation
// threshold: no ACTIVATED -> VOTING, no save.
TEST_F(LtcRatchetRecount, AStaleCallStepsNothing)
{
    TempDir dir("k4");
    Rig r((dir.path / "ratchet.json").string());
    r.activate();
    ASSERT_EQ(r.ar.save_count(), 1u);
    // A side branch of CL shares voting 35 on an early share.
    const uint256 side = r.c.branch(r.c.main[10], CL, TARGET - 1);
    r.c.grow(3);
    r.tick();
    ASSERT_TRUE(r.job(side).has_value());
    EXPECT_EQ(r.ar.state(), RatchetState::ACTIVATED);
    EXPECT_EQ(r.ar.save_count(), 1u);
}

// K5 / K9: the best switches to a sibling at the same height: +0, then its
// child: +1.
TEST_F(LtcRatchetRecount, AReorgToASiblingFollowsTheOracle)
{
    Rig r;
    r.activate();
    r.c.grow(5);
    r.tick();
    Reference ref;
    ref.activate(CL);
    ref.sample(CL + 5);
    ASSERT_EQ(r.ar.confirm_count(), ref.count);
    const uint256 sibling = r.c.add_on(r.c.main[r.c.main.size() - 2]);
    r.c.node.best = sibling;
    r.tick();
    ref.sample(r.c.depth(sibling));
    EXPECT_EQ(r.ar.confirm_count(), ref.count);
    r.c.node.best = r.c.add_on(sibling);
    r.tick();
    ref.sample(r.c.best_depth());
    EXPECT_EQ(r.ar.confirm_count(), ref.count);
}

TEST_F(LtcRatchetRecount, ASiblingAtTheSameHeightAddsNothing)
{
    Rig r;
    r.activate();
    r.c.grow(5);
    r.tick();
    const int32_t before = r.ar.confirm_count();
    r.c.node.best = r.c.add_on(r.c.main[r.c.main.size() - 2]);
    r.tick();
    EXPECT_EQ(r.ar.confirm_count(), before);
}

// K6: a node that builds no jobs advances on ticks alone.
TEST_F(LtcRatchetRecount, ANonMiningNodeStepsOnBestChange)
{
    Rig r;
    r.activate();
    for (int i = 0; i < 25; ++i) {
        r.c.grow(1);
        r.tick();
    }
    EXPECT_EQ(r.ar.confirm_count(), 25);
}

// K7: best X at h; a reorg to Y on another branch; a job still on X steps
// nothing (count, state, no save); the next tip call follows the reference.
TEST_F(LtcRatchetRecount, AStaleJobOnAnAbandonedForkStepsNothing)
{
    TempDir dir("k7");
    Rig r((dir.path / "ratchet.json").string());
    r.activate();
    r.c.grow(20);
    r.tick();
    const uint256 x = r.c.node.best;
    Reference ref;
    ref.activate(CL);
    ref.sample(CL + 20);
    // Branch B from 10 below X, 12 long: Y is 2 above X's height.
    const uint256 y = r.c.branch(r.c.at_depth_below_tip(10), 12);
    r.c.node.best = y;
    r.tick();
    ref.sample(r.c.depth(y));
    const int32_t count = r.ar.confirm_count();
    const auto saves = r.ar.save_count();
    ASSERT_TRUE(r.job(x).has_value());
    EXPECT_EQ(r.ar.confirm_count(), count);
    EXPECT_EQ(r.ar.state(), RatchetState::ACTIVATED);
    EXPECT_EQ(r.ar.save_count(), saves);
    r.c.node.best = r.c.add_on(y);
    r.tick();
    ref.sample(r.c.best_depth());
    EXPECT_EQ(r.ar.confirm_count(), ref.count);
}

// K8: ticks only (best changes and post-prune samples), the depth held at
// 2*CL+10/11 by prunes: CONFIRMED at the reference's sample.
TEST_F(LtcRatchetRecount, ANonMiningNodeOnThePrunePlateauStillConfirms)
{
    Rig r;
    r.c.grow(2 * CL + 11);
    r.tick();   // activates with retroactive = depth - CL
    ASSERT_EQ(r.ar.state(), RatchetState::ACTIVATED);
    Reference ref;
    ref.activate(2 * CL + 11);
    ASSERT_EQ(r.ar.confirm_count(), ref.count);
    int samples = 0;
    while (r.ar.state() == RatchetState::ACTIVATED && samples < 4 * CL) {
        r.c.prune(1);
        r.tick();
        ref.sample(r.c.best_depth());
        r.c.grow(1);
        r.tick();
        ref.sample(r.c.best_depth());
        samples += 2;
        if (r.ar.state() == RatchetState::ACTIVATED)
            ASSERT_EQ(r.ar.confirm_count(), ref.count);
    }
    EXPECT_EQ(r.ar.state(), RatchetState::CONFIRMED);
    EXPECT_GE(ref.count, 2 * CL);
}

// K10: a restart keeps the saved count and counts nothing on its first call.
TEST_F(LtcRatchetRecount, ARestartKeepsTheSavedCountAndCountsNothingOnItsFirstCall)
{
    TempDir dir("k10");
    const auto file = dir.path / "ratchet.json";
    {
        std::ofstream f(file);
        f << R"({"state":"activated","activated_height":400,"confirm_count":37,"min_distinct_origins":2})";
    }
    Rig r(file.string());
    ASSERT_EQ(r.ar.state(), RatchetState::ACTIVATED);
    r.c.grow(CL + 50);
    r.tick();
    EXPECT_EQ(r.ar.confirm_count(), 37);
    r.c.grow(3);
    r.tick();
    EXPECT_EQ(r.ar.confirm_count(), 40);
}

// K11: the best reverts to its parent, then a new child: +1, as the reference.
TEST_F(LtcRatchetRecount, TheBestRevertsToItsParentThenAChild)
{
    Rig r;
    r.activate();
    r.c.grow(5);
    r.tick();
    Reference ref;
    ref.activate(CL);
    ref.sample(CL + 5);
    const int32_t before = r.ar.confirm_count();
    const uint256 parent = r.c.main[r.c.main.size() - 2];
    r.c.node.best = parent;
    r.tick();
    ref.sample(r.c.depth(parent));
    r.c.node.best = r.c.add_on(parent);
    r.tick();
    ref.sample(r.c.best_depth());
    EXPECT_EQ(r.ar.confirm_count(), before + 1);
    EXPECT_EQ(r.ar.confirm_count(), ref.count);
}

// K12: the ratchet moves VOTING -> ACTIVATED between a job's build and its
// submit: the job keeps the pair it was built with; nothing at submit steps
// (pin: LtcRatchetRecountPin.SubmitAsksNoRatchet).
TEST_F(LtcRatchetRecount, SubmitUsesTheJobsFrozenPair)
{
    Rig r;
    r.c.grow(CL - 1);
    const auto job = r.job(r.c.node.best);
    ASSERT_TRUE(job.has_value());
    EXPECT_EQ(job->share_version, TARGET - 1);
    r.c.grow(1);
    r.tick();
    ASSERT_EQ(r.ar.state(), RatchetState::ACTIVATED);
    EXPECT_EQ(job->share_version, TARGET - 1) << "the job's pair is its own";
    EXPECT_EQ(r.ar.last_pair(), (AutoRatchet::Pair{TARGET, TARGET}));
}

// K13: the pre-computation over the window reads the ratchet at 400
// historical shares: nothing changes, and the next tick at the same best adds
// nothing (last_seen did not move).
TEST_F(LtcRatchetRecount, HistoricalHashesStepNothing)
{
    TempDir dir("k13");
    Rig r((dir.path / "ratchet.json").string());
    r.activate();
    r.c.grow(30);
    r.tick();
    const int32_t count = r.ar.confirm_count();
    const auto saves = r.ar.save_count();
    const auto pair = r.ar.last_pair();
    {
        auto g = r.c.node.read_tracker();
        ASSERT_TRUE(g);
        for (size_t i = r.c.pruned; i < r.c.main.size(); ++i)
            EXPECT_EQ(ltc::reader_share_version(r.ar, *g, r.c.main[i]), TARGET);
    }
    EXPECT_EQ(r.ar.confirm_count(), count);
    EXPECT_EQ(r.ar.save_count(), saves);
    EXPECT_EQ(r.ar.last_pair(), pair);
    EXPECT_EQ(r.ar.state(), RatchetState::ACTIVATED);
    r.tick();
    EXPECT_EQ(r.ar.confirm_count(), count) << "the reads moved last_seen";
}

// K14: a tick on a busy tracker is owed; the next sample takes it, and the
// count equals the reference fed the samples taken.
TEST_F(LtcRatchetRecount, ASkippedTickIsTakenNextTime)
{
    Rig r;
    r.activate();
    Reference ref;
    ref.activate(CL);
    r.c.node.busy = true;
    r.c.grow(3);
    EXPECT_FALSE(r.tick().has_value());
    EXPECT_TRUE(r.ar.step_pending());
    EXPECT_EQ(r.ar.confirm_count(), 0);
    r.c.node.busy = false;
    ASSERT_TRUE(r.tick().has_value());
    ref.sample(r.c.best_depth());
    EXPECT_FALSE(r.ar.step_pending());
    EXPECT_EQ(r.ar.confirm_count(), ref.count);
    EXPECT_EQ(r.ar.confirm_count(), 3);
}

// K15: a job whose guard failed gets no pair (the job is held), the sample is
// owed, nothing steps.
TEST_F(LtcRatchetRecount, AJobWhoseGuardFailedIsHeld)
{
    Rig r;
    r.activate();
    r.c.grow(4);
    r.c.node.busy = true;
    EXPECT_FALSE(r.job(r.c.node.best).has_value());
    EXPECT_TRUE(r.ar.step_pending());
    EXPECT_EQ(r.ar.confirm_count(), 0);
    r.c.node.busy = false;
    EXPECT_TRUE(r.job(r.c.node.best).has_value());
    EXPECT_EQ(r.ar.confirm_count(), 4);
}

// K19: the 3601 flag day is decided once per job, at the job's timestamp
// clipped to its parent's + 1; the donation script is that version's.
TEST_F(LtcRatchetRecount, TheFlagDayIsDecidedOncePerJob)
{
    const uint32_t FD = T0 + 100000;
    ltc::PoolConfig::v3601_activation_time_override = FD;
    const AutoRatchet::Pair p36{TARGET, TARGET};
    const AutoRatchet::Pair p35{TARGET - 1, TARGET};

    auto before = ltc::job_pair_from_step(p36, FD - 1, FD - 10);
    EXPECT_EQ(before.share_version, 36);
    EXPECT_EQ(before.donation_script, ltc::PoolConfig::get_donation_script(36));
    auto at = ltc::job_pair_from_step(p36, FD, FD - 10);
    EXPECT_EQ(at.share_version, 3601);
    EXPECT_EQ(at.desired_version, 36);
    EXPECT_EQ(at.donation_script, ltc::PoolConfig::get_donation_script(3601));
    // The parent at FD - 1: the share's timestamp is at least FD.
    auto clipped = ltc::job_pair_from_step(p36, FD - 5, FD - 1);
    EXPECT_EQ(clipped.share_version, 3601);
    // A V35 ratchet past the flag day: 3601, voting at least 36.
    auto v35 = ltc::job_pair_from_step(p35, FD + 1, std::nullopt);
    EXPECT_EQ(v35.share_version, 3601);
    EXPECT_EQ(v35.desired_version, 36);
    // A curtime of 0 (none): the parent's + 1 decides.
    EXPECT_EQ(ltc::job_pair_from_step(p36, 0, FD - 1).share_version, 3601);
    EXPECT_EQ(ltc::job_pair_from_step(p36, 0, FD - 2).share_version, 36);
    // The pairs either side differ, so no split is reused across the boundary
    // (the cache key includes the pair).
    EXPECT_FALSE(before == at);

    // Through the entry: the job's prev timestamp from the chain.
    Rig r;
    r.activate();
    const uint256 prev = r.c.add_on(r.c.main.back(), TARGET, FD - 1);
    r.c.node.best = prev;
    const auto job = r.job(prev, FD - 30);
    ASSERT_TRUE(job.has_value());
    EXPECT_EQ(job->share_version, 3601);
}

// K20: a step that changes the ratchet's pair with no refresh of its own (a
// post-prune or timer step after a skipped tick) calls on_changed once; a
// step with the same pair calls nothing. The pair compared is the ratchet's
// own (before the flag day): crossing the flag day changes no step.
TEST_F(LtcRatchetRecount, APairChangeAtAPostPruneStepRefreshesWork)
{
    Rig r;
    r.c.grow(CL - 1);
    r.tick();
    ASSERT_EQ(r.ar.state(), RatchetState::VOTING);
    EXPECT_EQ(r.changes, 0) << "VOTING's pair is the pair before the first step";
    r.c.node.busy = true;
    r.c.grow(1);    // the best-change tick is skipped
    r.tick();
    EXPECT_EQ(r.changes, 0);
    r.c.node.busy = false;
    r.tick();       // the owed step (timer or post-prune)
    EXPECT_EQ(r.ar.state(), RatchetState::ACTIVATED);
    EXPECT_EQ(r.changes, 1);
    r.tick();
    EXPECT_EQ(r.changes, 1) << "the same pair";
    // The flag day passes: the jobs mint 3601, the ratchet's pair is unchanged.
    ltc::PoolConfig::v3601_activation_time_override = T0;
    r.tick();
    EXPECT_EQ(r.changes, 1);
}

// K21: last_pair() before the first step, from the loaded state.
TEST_F(LtcRatchetRecount, LastPairBeforeTheFirstStep)
{
    {
        AutoRatchet ar("", TARGET);
        EXPECT_EQ(ar.last_pair(), (AutoRatchet::Pair{TARGET - 1, TARGET}));
    }
    TempDir dir("k21");
    for (const auto& [state, want] : std::vector<std::pair<std::string, AutoRatchet::Pair>>{
             {"voting", {TARGET - 1, TARGET}},
             {"activated", {TARGET, TARGET}},
             {"confirmed", {TARGET, TARGET}}}) {
        const auto file = dir.path / (state + ".json");
        {
            std::ofstream f(file);
            f << R"({"state":")" << state << R"(","activated_height":400,"confirm_count":5,"min_distinct_origins":2})";
        }
        AutoRatchet ar(file.string(), TARGET);
        EXPECT_EQ(ar.last_pair(), want) << state;
    }
}

// Every caller at once: two job builders, the tick, the pre-computation
// reader and the owed-sample timer, while the chain grows under the exclusive
// lock. The count equals the shares added; 0 reports under ThreadSanitizer.
TEST_F(LtcRatchetRecount, JobsTicksReadersAndTheTimerTogether)
{
    LOG_INFO << "[test] ratchet callers on several threads";
    Rig r;
    r.activate();
    std::atomic<bool> stop{false};
    std::atomic<int> rounds_done{0};
    auto job_thread = [&] {
        while (!stop.load()) {
            uint256 prev;
            {
                std::shared_lock<std::shared_mutex> l(r.c.node.mtx);
                prev = r.c.node.best;
            }
            r.job(prev);
        }
    };
    auto reader_thread = [&] {
        while (!stop.load()) {
            auto g = r.c.node.read_tracker();
            if (!g)
                continue;
            const uint256 tip = r.c.node.best;
            auto view = g->chain.get_chain(tip, std::min<int32_t>(g->chain.get_height(tip), 50));
            for (auto [hash, data] : view)
                (void)ltc::reader_share_version(r.ar, *g, hash);
        }
    };
    auto timer_thread = [&] {
        while (!stop.load()) {
            if (r.ar.step_pending())
                r.tick();
            std::this_thread::yield();
        }
    };
    std::vector<std::thread> threads;
    threads.emplace_back(job_thread);
    threads.emplace_back(job_thread);
    threads.emplace_back(reader_thread);
    threads.emplace_back(timer_thread);
    int added = 0;
    for (int round = 0; round < 30; ++round) {
        const int k = 1 + round % 3;
        {
            std::unique_lock<std::shared_mutex> l(r.c.node.mtx);
            for (int i = 0; i < k; ++i) {
                r.c.main.push_back(r.c.add_on(r.c.main.back()));
            }
            r.c.node.best = r.c.main.back();
        }
        added += k;
        r.tick();   // the best-change tick
        ++rounds_done;
    }
    stop = true;
    for (auto& t : threads)
        t.join();
    while (!r.tick().has_value()) {}
    EXPECT_EQ(r.ar.confirm_count(), added);
    EXPECT_EQ(rounds_done.load(), 30);
}

// The cost of one step, and of one job's pair, at a full mainnet window:
// printed for the record (the gate's cost row), bounded loosely.
TEST_F(LtcRatchetRecount, TheStepCostAtAFullMainnetWindow)
{
    ltc::PoolConfig::is_testnet = false;
    const int32_t cl = static_cast<int32_t>(ltc::PoolConfig::chain_length());
    for (const int64_t vote : {TARGET - 1, TARGET}) {
        Rig r;
        r.c.grow(cl + 10, vote);
        r.tick();
        const std::string state = ltc::ratchet_state_str(r.ar.state());
        constexpr int N = 200;
        auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < N; ++i)
            r.tick();
        const double step_us =
            std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count() / N;
        t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < N; ++i)
            ASSERT_TRUE(r.job(r.c.main[r.c.main.size() - 2], T0).has_value());
        const double job_us =
            std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count() / N;
        std::cout << "[cost] window=" << cl << " state=" << state << " step_us=" << step_us
                  << " job_pair_us=" << job_us << std::endl;
        EXPECT_LT(step_us, 1e6);
        EXPECT_LT(job_us, 1e6);
    }
}

// ─── Source pins ────────────────────────────────────────────────────────────

namespace {

std::string read_text(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// The text with // and /* */ comments and string/char literal contents removed.
std::string code_only(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        if (s.compare(i, 2, "//") == 0) {
            while (i < s.size() && s[i] != '\n') ++i;
        } else if (s.compare(i, 2, "/*") == 0) {
            const size_t e = s.find("*/", i + 2);
            i = (e == std::string::npos) ? s.size() : e + 2;
        } else if (s.compare(i, 2, "R\"") == 0) {
            const size_t open = s.find('(', i + 2);
            const std::string delim = ")" + s.substr(i + 2, open - (i + 2)) + "\"";
            const size_t e = s.find(delim, open);
            out += "R\"\"";
            i = (e == std::string::npos) ? s.size() : e + delim.size();
        } else if (s[i] == '"' || s[i] == '\'') {
            const char q = s[i];
            out += q;
            ++i;
            while (i < s.size() && s[i] != q) {
                if (s[i] == '\\') ++i;
                ++i;
            }
            out += q;
            ++i;
        } else {
            out += s[i++];
        }
    }
    return out;
}

std::string main_ltc() { return code_only(read_text(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp")); }
std::string web_server_cpp() { return code_only(read_text(std::string(C2POOL_IMPL_DIR) + "/../core/web_server.cpp")); }
std::string node_cpp() { return code_only(read_text(std::string(C2POOL_IMPL_DIR) + "/ltc/node.cpp")); }
std::string entry_hpp() { return code_only(read_text(std::string(C2POOL_IMPL_DIR) + "/ltc/ratchet_entry.hpp")); }

size_t count_of(const std::string& s, const std::string& what)
{
    size_t n = 0;
    for (size_t p = s.find(what); p != std::string::npos; p = s.find(what, p + what.size()))
        ++n;
    return n;
}

// The balanced { ... } body that starts at the first '{' at or after `from`.
std::string body_from(const std::string& s, size_t from)
{
    const size_t open = s.find('{', from);
    if (open == std::string::npos)
        return {};
    int depth = 0;
    for (size_t i = open; i < s.size(); ++i) {
        if (s[i] == '{') ++depth;
        if (s[i] == '}' && --depth == 0)
            return s.substr(open, i - open + 1);
    }
    return {};
}

// The brace depth at position `pos`.
int depth_at(const std::string& s, size_t pos)
{
    int d = 0;
    for (size_t i = 0; i < pos && i < s.size(); ++i) {
        if (s[i] == '{') ++d;
        if (s[i] == '}') --d;
    }
    return d;
}

} // namespace

// P1: nothing in the node steps but the entry. main_ltc.cpp calls
// get_share_version once, at start-up with a null hash (no chain: no step);
// AutoRatchet::step is called only by ratchet_step.
TEST(LtcRatchetRecountPin, OnlyTheEntrySteps)
{
    const auto m = main_ltc();
    EXPECT_EQ(count_of(m, "get_share_version("), 1u);
    EXPECT_NE(m.find("get_share_version(p2p_node->tracker(), uint256())"), std::string::npos);
    EXPECT_EQ(count_of(m, "->step("), 0u);
    EXPECT_EQ(count_of(m, ".step("), 0u);
    const auto e = entry_hpp();
    EXPECT_EQ(count_of(e, "ar.step("), 1u);
    EXPECT_EQ(count_of(e, "get_share_version("), 0u);
    // ratchet_step reads the best under its own guard, never a published one.
    EXPECT_NE(e.find("node.best_share_hash(guard)"), std::string::npos);
    EXPECT_EQ(count_of(e, "published"), 0u);
}

// P2: no per-hook version source for LTC jobs.
TEST(LtcRatchetRecountPin, NoOldRefHashHook)
{
    EXPECT_EQ(count_of(main_ltc(), "set_ref_hash_fn("), 0u);
}

// P3: the node's donation script and cached share version are set once at
// start-up in main_ltc.cpp; afterwards refresh_work writes them (pair mode).
TEST(LtcRatchetRecountPin, OneWriterOfTheDonationAndVersion)
{
    const auto m = main_ltc();
    EXPECT_EQ(count_of(m, "set_donation_script("), 1u);
    EXPECT_EQ(count_of(m, "set_cached_share_version("), 1u);
    const size_t startup = m.find("get_donation_script(initial_ver)");
    ASSERT_NE(startup, std::string::npos);
    const size_t w1 = m.find("set_donation_script(");
    const size_t w2 = m.find("set_cached_share_version(");
    EXPECT_GT(w1, startup);
    EXPECT_LT(w1, startup + 400);
    EXPECT_GT(w2, startup);
    EXPECT_LT(w2, startup + 400);
    const auto w = web_server_cpp();
    EXPECT_NE(w.find("m_donation_script      = refresh_pair->donation_script;"), std::string::npos);
    EXPECT_NE(w.find("m_cached_share_version = refresh_pair->share_version;"), std::string::npos);
}

// P4: the job's pair and its ref_hash get the same `timestamp` variable (the
// template's curtime, 0 for none); the LTC job hooks do not apply the flag day
// again.
TEST(LtcRatchetRecountPin, OneTimestampOneFlagDayPerJob)
{
    const auto w = web_server_cpp();
    EXPECT_EQ(count_of(w, "const uint32_t timestamp = tmpl_curtime;"), 1u);
    EXPECT_EQ(count_of(w, "ws.job_pair_fn(prev_share_hash, timestamp)"), 1u);
    EXPECT_EQ(count_of(w, "job_pair_fn("), 2u) << "one call in a job build, one in refresh_work";
    const size_t ref = w.find("ws.ref_hash_job_fn(");
    ASSERT_NE(ref, std::string::npos);
    EXPECT_NE(w.substr(ref, 300).find("subsidy, bits, timestamp,"), std::string::npos);

    const auto m = main_ltc();
    const size_t a = m.find("auto pplns_job_fn =");
    const size_t b = m.find("set_pair_hooks(");
    ASSERT_NE(a, std::string::npos);
    ASSERT_NE(b, std::string::npos);
    ASSERT_LT(a, b);
    const std::string hooks = m.substr(a, b - a);
    EXPECT_EQ(count_of(hooks, "job_share_version("), 0u);
    EXPECT_EQ(count_of(hooks, "flag_day_share_version("), 0u);
    EXPECT_EQ(count_of(hooks, "auto_ratchet->last_pair("), 0u);
}

// P5 (K12): the share created at submit asks no ratchet.
TEST(LtcRatchetRecountPin, SubmitAsksNoRatchet)
{
    const auto m = main_ltc();
    const size_t at = m.find("set_create_share_fn(");
    ASSERT_NE(at, std::string::npos);
    const std::string body = body_from(m, at);
    ASSERT_FALSE(body.empty());
    EXPECT_EQ(count_of(body, "auto_ratchet"), 0u);
    EXPECT_EQ(count_of(body, "ratchet_step("), 0u);
    EXPECT_EQ(count_of(body, "ratchet_job_pair("), 0u);
    EXPECT_EQ(count_of(body, "get_share_version("), 0u);
    // The mint itself, at once or after waiting for the tracker.
    const auto mint = code_only(read_text(std::string(C2POOL_IMPL_DIR) + "/ltc/deferred_mint_ltc.hpp"));
    ASSERT_FALSE(mint.empty());
    EXPECT_EQ(count_of(mint, "ratchet"), 0u);
    EXPECT_EQ(count_of(mint, "get_share_version("), 0u);
}

// P6: the three pair hooks are installed together, once, in the sharechain
// run mode at its top level (not under the embedded, RPC or merged
// conditions), followed by the start-up check; solo and custodial install
// none, so every mode starts with 0 or 3.
TEST(LtcRatchetRecountPin, ZeroOrThreeHooksInEveryRunMode)
{
    const auto m = main_ltc();
    EXPECT_EQ(count_of(m, "set_pair_hooks("), 1u);
    const size_t sharechain = m.find("if (!solo_mode && !custodial_mode) {");
    const size_t custodial = m.find("} else if (custodial_mode) {");
    const size_t at = m.find("set_pair_hooks(");
    ASSERT_NE(sharechain, std::string::npos);
    ASSERT_NE(custodial, std::string::npos);
    ASSERT_NE(at, std::string::npos);
    EXPECT_GT(at, sharechain);
    EXPECT_LT(at, custodial);
    EXPECT_EQ(depth_at(m, at), depth_at(m, sharechain) + 1)
        << "set_pair_hooks must not sit under a further condition";
    const std::string after = m.substr(at, 400);
    EXPECT_NE(after.find("pair_hook_count() != 3"), std::string::npos);
    EXPECT_EQ(count_of(m.substr(custodial), "set_pair_hooks("), 0u);
}

// P7: a job's previous share is read for its timestamp only; the step takes
// no hash from its caller.
TEST(LtcRatchetRecountPin, TheJobsPrevNeverReachesTheStep)
{
    const auto e = entry_hpp();
    const size_t jp = e.find("ratchet_job_pair(Node& node");
    ASSERT_NE(jp, std::string::npos);
    const std::string body = body_from(e, jp);
    EXPECT_EQ(count_of(body, "prev_share_hash"), 1u);
    EXPECT_EQ(count_of(body, "chain_share_timestamp(tracker, prev_share_hash)"), 1u);
    // ratchet_step's parameters: the node, the ratchet and callbacks only.
    const std::regex sig(R"(ratchet_step\(Node& node, AutoRatchet& ar, OnChanged&& on_changed(,\s*UnderGuard&& under_guard)?\))");
    size_t sigs = 0;
    for (std::sregex_iterator it(e.begin(), e.end(), sig), end; it != end; ++it)
        ++sigs;
    EXPECT_EQ(sigs, 2u);
    EXPECT_EQ(count_of(e, "uint256& best"), 0u);
}

// P8 (K6, K8): the samples. A tick on every best change, on a new block, on a
// merged work change, after a prune that left the best unchanged (the node
// calls it in clean's IO phase), and an owed sample at the latest every 30 s.
TEST(LtcRatchetRecountPin, TheSamplePoints)
{
    const auto m = main_ltc();
    const auto hook_has_tick = [&](const std::string& setter) {
        const size_t at = m.find(setter);
        if (at == std::string::npos)
            return false;
        return body_from(m, at).find("ratchet_tick();") != std::string::npos;
    };
    EXPECT_TRUE(hook_has_tick("p2p_node->set_on_best_share_changed("));
    EXPECT_TRUE(hook_has_tick("p2p_node->set_on_bestblock("));
    EXPECT_TRUE(hook_has_tick("mm_manager->set_on_work_changed("));
    EXPECT_TRUE(hook_has_tick("p2p_node->set_on_tails_dropped("));
    const size_t owed = m.find("auto owed_fn");
    ASSERT_NE(owed, std::string::npos);
    const std::string timer = m.substr(owed, 1200);
    EXPECT_TRUE(std::regex_search(timer, std::regex(R"(if \(auto_ratchet->step_pending\(\)\)\s*ratchet_tick\(\);)")));
    EXPECT_NE(timer.find("std::chrono::seconds(30)"), std::string::npos);
    const auto n = node_cpp();
    const size_t dropped = n.find("const bool tails_dropped = pass_timing.removed > 0;");
    ASSERT_NE(dropped, std::string::npos);
    EXPECT_TRUE(std::regex_search(
        n.substr(dropped, 2000),
        std::regex(R"(\} else if \(tails_dropped && m_on_tails_dropped\) \{\s*m_on_tails_dropped\(\);)")));
}

// The pre-computation reader steps nothing and writes neither global (K13).
TEST(LtcRatchetRecountPin, TheReaderReadsOnly)
{
    const auto m = main_ltc();
    // The sharechain mode's (solo and custodial install their own splits).
    const size_t at = m.find("web_server.set_pplns_fn(");
    ASSERT_NE(at, std::string::npos);
    ASSERT_LT(at, m.find("} else if (custodial_mode) {"));
    const std::string body = body_from(m, at);
    EXPECT_NE(body.find("ltc::reader_share_version("), std::string::npos);
    EXPECT_EQ(count_of(body, "get_share_version("), 0u);
    EXPECT_EQ(count_of(body, "ratchet_step("), 0u);
    EXPECT_EQ(count_of(body, "set_donation_script("), 0u);
    EXPECT_EQ(count_of(body, "set_cached_share_version("), 0u);
}
