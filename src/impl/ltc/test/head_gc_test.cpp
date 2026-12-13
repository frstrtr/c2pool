// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// head_gc_test.cpp -- head GC, rule v3 (handoffs/DESIGN-LTC-HEAD-GC.md; a
// deliberate divergence from p2pool's head retention, local only; rides
// share_test).
//
// Field (2026-11-30): clean_tracker keeps the 5 best-scored verified heads
// (p2pool decorated_heads[-5:]); drop-tails drops the chain's bottom only
// while every head of the tail is >= 2*CL+10 tall. With few forks, 14-hour-old
// one-share orphans stayed in the top 5, and the LTC chain grew by the share
// rate (17.3k -> 24.1k shares in a day on all three nodes).
//
// Rule v3: R = decorated_heads.back() (before the Phase-5 walk-back). A head
// h of decorated_heads is DEAD when h != R, h != the Phase-5 best,
// work(h) < work(R's N-th parent) (N = 720; no N-th parent: never dead),
// min(now, R.ts) - h.ts > T and now - h.time_seen > T (T = 3600 s). A dead
// head loses only the top-5 protection.
//
// Pinned:
//   - the predicate, clause by clause (head_dead);
//   - on the REAL ShareTracker::think(): a deep old orphan is dead; kept are
//     a fork within N, a short branch of 30x shares (height says dead, work
//     says not), a live branch, an emergency-eased R's sibling, the sibling
//     of a future-dated R, a slow-clock branch received recently, and any
//     head when R is fewer than N shares above the tail; with a naughty R,
//     the heads under the walk-back point are not dead;
//   - on the REAL NodeImpl::clean_tracker(): the dead head is removed (a
//     whole branch when L > 1, every hash queued for the store), drop-tails
//     then resumes (<= 1000 layers per pass), a reloaded head waits 1 h by
//     its receipt time, a fresh frontier still wins, and a GC node and a
//     control node fed the same stream (with the GC'd orphan requested and
//     re-fetched) agree on the best and the PPLNS weights.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <ctime>
#include <memory>
#include <set>
#include <shared_mutex>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/head_retention.hpp>
#include <impl/ltc/node.hpp>
#include <impl/ltc/share.hpp>

namespace {

constexpr uint32_t kBits      = 0x1e0fffff;   // the uniform share work: 1 unit
constexpr uint32_t kBlockBits = 0x1b0fffff;
constexpr int64_t  kHour      = 3600;

int64_t now_s() { return static_cast<int64_t>(std::time(nullptr)); }

// The bits of a share `factor` times the work of a kBits share (factor > 1:
// harder), or 1/`factor` (ease: easier).
uint32_t harder_bits(uint64_t factor)
{
    return chain::target_to_bits_upper_bound(chain::bits_to_target(kBits) / uint256(factor));
}

uint288 unlimited()
{
    uint288 u;
    u.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    return u;
}

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

struct TestnetScope {
    bool was = ltc::PoolConfig::is_testnet;
    TestnetScope() { ltc::PoolConfig::is_testnet = true; }   // CL 400: drop-tails at 810
    ~TestnetScope() { ltc::PoolConfig::is_testnet = was; }
};

uint256 H(uint64_t n) { return uint256(0x500000 + n); }

// The default NodeImpl opens no LevelDB and starts no timers; the io_context
// is the test's.
struct GcNode : public ltc::NodeImpl
{
    explicit GcNode(boost::asio::io_context& ioc) : ltc::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_context = &ioc;
        // The default ctor builds mainnet params; drop-tails reads CL from
        // them. Testnet CL 400 (drop-tails at 810) keeps the chains small.
        m_coin_params = ltc::make_coin_params(ltc::PoolConfig::is_testnet);
        m_tracker.m_params = &m_coin_params;
    }
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using ltc::NodeImpl::m_tracker;
    using ltc::NodeImpl::m_best_share_hash;
    using ltc::NodeImpl::m_think_running;
    using ltc::NodeImpl::m_clean_running;
    using ltc::NodeImpl::m_removal_flush_buf;
    using ltc::NodeImpl::m_head_gc_enabled;

    // A verified share on `prev`: consensus timestamp `ts`, received at
    // `seen`, `bits` (the share's work).
    void add(const uint256& h, const uint256& prev, int64_t ts, int64_t seen, uint32_t bits = kBits)
    {
        auto* sh = new ltc::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = 36;
        sh->m_bits = bits;
        sh->m_max_bits = bits;
        sh->m_timestamp = static_cast<uint32_t>(ts);
        sh->m_min_header.m_bits = kBlockBits;
        sh->m_min_header.m_timestamp = static_cast<uint32_t>(ts);
        ltc::ShareType st;
        st = sh;
        m_tracker.add(st);
        m_tracker.chain.get_index(h)->time_seen = seen;
        m_tracker.verified.add(m_tracker.chain.get_share(h));
    }

    // A share on `prev` in the chain only (not verified): as it arrives
    // before think() verifies it.
    void add_unverified(const uint256& h, const uint256& prev, int64_t ts, int64_t seen)
    {
        auto* sh = new ltc::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = 36;
        sh->m_bits = kBits;
        sh->m_max_bits = kBits;
        sh->m_timestamp = static_cast<uint32_t>(ts);
        sh->m_min_header.m_bits = kBlockBits;
        sh->m_min_header.m_timestamp = static_cast<uint32_t>(ts);
        ltc::ShareType st;
        st = sh;
        m_tracker.add(st);
        m_tracker.chain.get_index(h)->time_seen = seen;
    }

    // A rooted trunk H(1)..H(n), 15 s apart, the tip at `tip_ts`; every share
    // received `seen_age` seconds ago. Returns the tip.
    uint256 trunk(int n, int64_t tip_ts, int64_t seen_age)
    {
        uint256 prev;
        for (int i = 1; i <= n; ++i) {
            add(H(i), prev, tip_ts - 15LL * (n - i), now_s() - seen_age);
            prev = H(i);
        }
        return prev;
    }
    int64_t ts_of(const uint256& h)
    {
        int64_t ts = 0;
        m_tracker.chain.get_share(h).invoke([&](auto* o) { ts = o->m_timestamp; });
        return ts;
    }

    ltc::TrackerThinkResult think()
    {
        std::unique_lock<std::shared_mutex> lk(tracker_mutex());
        return m_tracker.think([](uint256) { return 0; }, uint256(), 0);
    }
    bool has(const uint256& h)
    {
        std::shared_lock<std::shared_mutex> lk(tracker_mutex());
        return m_tracker.chain.contains(h);
    }
    size_t size()
    {
        std::shared_lock<std::shared_mutex> lk(tracker_mutex());
        return m_tracker.chain.size();
    }
    uint256 best()
    {
        std::shared_lock<std::shared_mutex> lk(tracker_mutex());
        return m_best_share_hash;
    }
};

::testing::AssertionResult settle(GcNode& node, boost::asio::io_context& ioc)
{
    using namespace std::chrono;
    const auto deadline = steady_clock::now() + seconds(120);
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
    return ::testing::AssertionFailure() << "clean did not go idle in 120 s";
}

::testing::AssertionResult clean(GcNode& node, boost::asio::io_context& ioc)
{
    node.clean_tracker();
    return settle(node, ioc);
}

struct Fixture {
    QuietLog quiet;
    TestnetScope testnet;
    boost::asio::io_context ioc;
    std::unique_ptr<GcNode> node = std::make_unique<GcNode>(ioc);
};

} // namespace

// ── the predicate ───────────────────────────────────────────────────────────

TEST(LtcHeadGc, PredicateClauseByClause)
{
    const int64_t now = 2'000'000'000;
    ltc::HeadGcDeadInput in;
    in.nth_parent_work = uint288(1000);
    in.head_work = uint288(999);
    in.now = now;
    in.ref_timestamp = now;
    in.head_timestamp = now - kHour - 1;
    in.head_time_seen = now - kHour - 1;
    EXPECT_TRUE(ltc::head_dead(in)) << "every clause holds";

    auto with = [&](auto f) { auto c = in; f(c); return ltc::head_dead(c); };
    EXPECT_FALSE(with([](auto& c) { c.is_reference = true; })) << "R is never dead";
    EXPECT_FALSE(with([](auto& c) { c.is_best = true; })) << "the Phase-5 best is never dead";
    EXPECT_FALSE(with([](auto& c) { c.nth_parent_work.reset(); })) << "(j) no N-th parent: no GC";
    EXPECT_FALSE(with([](auto& c) { c.head_work = uint288(1000); })) << "work equal to the N-th parent's: kept";
    EXPECT_FALSE(with([&](auto& c) { c.head_timestamp = now - kHour; })) << "consensus age exactly T: kept";
    EXPECT_FALSE(with([&](auto& c) { c.head_time_seen = now - kHour; })) << "receipt age exactly T: kept";
    // (h) R dated 600 s ahead: the age is measured from min(now, R.ts).
    EXPECT_FALSE(with([&](auto& c) { c.ref_timestamp = now + 600; c.head_timestamp = now - kHour + 300; }))
        << "R.ts - h.ts = T + 300, but now - h.ts < T";
    // (i) a slow clock: consensus-old, received recently.
    EXPECT_FALSE(with([&](auto& c) { c.head_timestamp = now - 5 * kHour; c.head_time_seen = now - 100; }));

    ltc::HeadGcInput gc;
    gc.in_top5 = true;
    gc.now = now;
    gc.head_time_seen = now - kHour - 1;
    EXPECT_TRUE(ltc::head_retained(gc)) << "a live top-5 head is kept";
    gc.dead = true;
    EXPECT_FALSE(ltc::head_retained(gc)) << "a dead head loses the top-5 protection";
    gc.in_supersede_segment = true;
    EXPECT_TRUE(ltc::head_retained(gc)) << "... and nothing else: the challenger guard keeps it";
}

// ── think(): which heads are dead ──────────────────────────────────────────

// A one-share orphan forked 900 shares below R, 4 h old: dead. A fork 600
// shares below R: kept (within N).
TEST(LtcHeadGc, ADeepOldOrphanIsDeadAForkWithinNIsNot)
{
    Fixture f;
    const int64_t now = now_s();
    const uint256 tip = f.node->trunk(1000, now, 5 * kHour);
    const uint256 deep = H(9001), near = H(9002);
    f.node->add(deep, H(100), f.node->ts_of(H(100)) + 1, now - 5 * kHour);
    f.node->add(near, H(400), f.node->ts_of(H(400)) + 1, now - 5 * kHour);
    const auto r = f.node->think();
    EXPECT_EQ(r.best, tip);
    EXPECT_TRUE(r.dead_heads.count(deep)) << "900 below R, 4 h old";
    EXPECT_FALSE(r.dead_heads.count(near)) << "600 below R: within N";
    EXPECT_FALSE(r.dead_heads.count(tip));
    ASSERT_TRUE(r.dead_heads.count(deep));
    EXPECT_GT(r.dead_heads.at(deep).work_below, 150.0);
    EXPECT_GT(r.dead_heads.at(deep).age_ts, kHour);
    EXPECT_GT(r.dead_heads.at(deep).age_seen, kHour);
}

// (a) 27 shares of 30x work forked 800 below R: the height difference is 773
// (> N) but the branch holds ~810 units, more than R's 720th parent's lead.
TEST(LtcHeadGc, AShortBranchOfHeavySharesIsNotDead)
{
    Fixture f;
    const int64_t now = now_s();
    f.node->trunk(1000, now, 5 * kHour);
    uint256 prev = H(200);
    int64_t ts = f.node->ts_of(H(200));
    for (int i = 0; i < 27; ++i) {
        const uint256 h = H(8000 + i);
        f.node->add(h, prev, ++ts, now - 5 * kHour, harder_bits(30));
        prev = h;
    }
    const auto r = f.node->think();
    EXPECT_FALSE(r.dead_heads.count(prev)) << "its work is not below R's 720th parent's";
}

// (b) a live branch: forked deep, but its head was mined 400 s ago.
TEST(LtcHeadGc, ALiveBranchIsNotDead)
{
    Fixture f;
    const int64_t now = now_s();
    f.node->trunk(1000, now, 5 * kHour);
    const uint256 live = H(9010);
    f.node->add(live, H(100), now - 400, now - 400);
    const auto r = f.node->think();
    EXPECT_FALSE(r.dead_heads.count(live));
}

// (g) an emergency-eased R after a 2 h stall (2^16 lighter): the sibling two
// shares behind R, as old as the stall, is not dead (it has more work than
// R's 720th parent). Against N*ata(R) it would be.
TEST(LtcHeadGc, AnEasedRsSiblingIsNotDead)
{
    Fixture f;
    const int64_t now = now_s();
    const uint256 tip = f.node->trunk(1000, now - 2 * kHour, 3 * kHour);
    const uint256 R = H(9020), sib = H(9021);
    f.node->add(R, tip, now, now, 0x200fffff);                     // eased: 1/65536 of a share
    f.node->add(sib, H(998), f.node->ts_of(H(998)) + 1, now - 3 * kHour);
    const auto r = f.node->think();
    ASSERT_EQ(r.best, R);
    EXPECT_FALSE(r.dead_heads.count(sib));
}

// (h) R dated 600 s ahead; a deep orphan 3,300 s old by consensus time and
// received 2 h ago: not dead (now - h.ts < T), although R.ts - h.ts > T.
TEST(LtcHeadGc, AFutureDatedRDoesNotAgeOthers)
{
    Fixture f;
    const int64_t now = now_s();
    const uint256 tip = f.node->trunk(1000, now - 30, 5 * kHour);
    const uint256 R = H(9030), deep = H(9031);
    f.node->add(R, tip, now + 600, now);
    f.node->add(deep, H(100), now - 3300, now - 2 * kHour);
    const auto r = f.node->think();
    ASSERT_EQ(r.best, R);
    EXPECT_FALSE(r.dead_heads.count(deep));
}

// (i) a slow clock: a deep branch head whose consensus timestamp is 3 h old
// but which this node received 100 s ago is not dead.
TEST(LtcHeadGc, ASlowClockBranchReceivedRecentlyIsNotDead)
{
    Fixture f;
    const int64_t now = now_s();
    f.node->trunk(1000, now, 5 * kHour);
    const uint256 slow = H(9040);
    f.node->add(slow, H(100), now - 3 * kHour, now - 100);
    const auto r = f.node->think();
    EXPECT_FALSE(r.dead_heads.count(slow));
}

// (j) R fewer than N shares above the tail: nothing is dead.
TEST(LtcHeadGc, RBelowNMarksNothing)
{
    Fixture f;
    const int64_t now = now_s();
    f.node->trunk(500, now, 5 * kHour);
    const uint256 old = H(9050);
    f.node->add(old, H(10), f.node->ts_of(H(10)) + 1, now - 5 * kHour);
    const auto r = f.node->think();
    EXPECT_TRUE(r.dead_heads.empty());
}

// (f) a naughty R: Phase 5 walks back to its parent; the heads under the
// walk-back point (the sibling S) are not dead, the deep orphan is.
TEST(LtcHeadGc, ANaughtyRKeepsTheHeadsUnderTheWalkBack)
{
    Fixture f;
    const int64_t now = now_s();
    const uint256 tip = f.node->trunk(1000, now - 60, 5 * kHour);
    const uint256 r1 = H(9060), r2 = H(9061), R = H(9062), S = H(9063), deep = H(9064);
    f.node->add(r1, tip, now - 45, now - 45);
    f.node->add(r2, r1, now - 30, now - 30);
    f.node->add(R, r2, now - 15, now - 15);
    f.node->add(S, tip, now - 20, now - 20);
    f.node->add(deep, H(100), f.node->ts_of(H(100)) + 1, now - 5 * kHour);
    {
        std::unique_lock<std::shared_mutex> lk(f.node->tracker_mutex());
        f.node->m_tracker.chain.get_index(R)->naughty = 1;
    }
    const auto r = f.node->think();
    EXPECT_NE(r.best, R) << "Phase 5 walked back from the naughty R";
    EXPECT_FALSE(r.dead_heads.count(R));
    EXPECT_FALSE(r.dead_heads.count(S));
    EXPECT_FALSE(r.dead_heads.count(r.best));
    EXPECT_TRUE(r.dead_heads.count(deep));
}

// ── clean_tracker(): removal, drop-tails, restore, the consensus pin ───────

// A dead head is removed by clean and its hash queued for the store; drop-
// tails then resumes, <= 1000 layers per pass, down to 2*CL+10 (810) below
// the shortest kept head. The pre-fix rule (GC off) removes nothing.
TEST(LtcHeadGc, DropTailsResumesAfterTheGcPassByPass)
{
    Fixture f;
    const int64_t now = now_s();
    f.node->trunk(2100, now, 5 * kHour);
    const uint256 deep = H(9100);
    f.node->add(deep, H(50), f.node->ts_of(H(50)) + 1, now - 5 * kHour);
    ASSERT_EQ(f.node->size(), 2101u);

    f.node->m_head_gc_enabled = false;
    ASSERT_TRUE(clean(*f.node, f.ioc));
    EXPECT_TRUE(f.node->has(deep)) << "p2pool's rule keeps the top-5 orphan";
    EXPECT_EQ(f.node->size(), 2101u) << "and nothing drops";

    f.node->m_head_gc_enabled = true;
    ASSERT_TRUE(clean(*f.node, f.ioc));
    EXPECT_FALSE(f.node->has(deep)) << "the dead head is removed";
    const size_t after1 = f.node->size();
    EXPECT_LT(after1, 2100u) << "drop-tails resumed in the same pass";
    EXPECT_GE(after1, 2100u - 1000u) << "at most 1000 layers per pass";
    ASSERT_TRUE(clean(*f.node, f.ioc));
    const size_t after2 = f.node->size();
    EXPECT_LT(after2, after1) << "progress on the next pass";
    EXPECT_LE(after2, 2u * 400u + 10u + 5u) << "down to 2*CL+10 below the shortest head";
    EXPECT_TRUE(std::find(f.node->m_removal_flush_buf.begin(), f.node->m_removal_flush_buf.end(), deep)
                != f.node->m_removal_flush_buf.end())
        << "queued for deletion from the store";
}

// (d) A stale branch of 3 shares: all of it goes, every hash queued for the
// store.
TEST(LtcHeadGc, AStaleBranchIsRemovedWhole)
{
    Fixture f;
    const int64_t now = now_s();
    f.node->trunk(1000, now, 5 * kHour);
    const uint256 b1 = H(9200), b2 = H(9201), b3 = H(9202);
    const int64_t t0 = f.node->ts_of(H(100));
    f.node->add(b1, H(100), t0 + 1, now - 5 * kHour);
    f.node->add(b2, b1, t0 + 2, now - 5 * kHour);
    f.node->add(b3, b2, t0 + 3, now - 5 * kHour);
    ASSERT_TRUE(clean(*f.node, f.ioc));
    for (const auto& h : {b1, b2, b3}) {
        EXPECT_FALSE(f.node->has(h));
        EXPECT_TRUE(std::find(f.node->m_removal_flush_buf.begin(), f.node->m_removal_flush_buf.end(), h)
                    != f.node->m_removal_flush_buf.end());
    }
}

// A reloaded store: time_seen restarts at the load. Every share was
// received 1000 s ago (past Guard 2's and the frontier's 300 s), so the only
// thing that keeps the dead head is the receipt-age clause: it waits until
// 1 h after the load, then goes.
TEST(LtcHeadGc, AReloadedDeadHeadWaitsAnHourByReceiptThenGoes)
{
    Fixture f;
    const int64_t now = now_s();
    f.node->trunk(1000, now, 1000);
    const uint256 deep = H(9300);
    f.node->add(deep, H(100), f.node->ts_of(H(100)) + 1, now - 1000);
    ASSERT_TRUE(clean(*f.node, f.ioc));
    EXPECT_TRUE(f.node->has(deep)) << "received 1000 s ago: < 1 h";
    {
        std::unique_lock<std::shared_mutex> lk(f.node->tracker_mutex());
        f.node->m_tracker.chain.get_index(deep)->time_seen = now - kHour - 10;
    }
    ASSERT_TRUE(clean(*f.node, f.ioc));
    EXPECT_FALSE(f.node->has(deep)) << "received over 1 h ago: dead";
}

// A fresh frontier (shares arriving at the bottom: a download in progress)
// still keeps a dead head.
TEST(LtcHeadGc, AFreshFrontierStillWins)
{
    Fixture f;
    const int64_t now = now_s();
    f.node->trunk(1000, now, 5 * kHour);
    const uint256 deep = H(9400);
    f.node->add(deep, H(100), f.node->ts_of(H(100)) + 1, now - 5 * kHour);
    {
        std::unique_lock<std::shared_mutex> lk(f.node->tracker_mutex());
        f.node->m_tracker.chain.get_index(H(1))->time_seen = now - 10;
    }
    ASSERT_TRUE(clean(*f.node, f.ioc));
    EXPECT_TRUE(f.node->has(deep));
}

// (c) THE CONSENSUS PIN. A GC node and a control node (p2pool's rule) are
// fed the same stream. An orphan forks 760 shares below the tip, inside the
// window drop-tails keeps (810 on testnet): the GC node drops it, the control
// node keeps it. Then a share extending the orphan arrives first: on the GC
// node it is a head whose missing parent think() asks for (desired), and the
// orphan comes back (the re-fetch) onto its own parent. The trunk grows on.
// Both nodes end with the same best and the same PPLNS weights.
TEST(LtcHeadGc, GcAndControlTrackersAgreeOnBestAndWeights)
{
    QuietLog quiet;
    TestnetScope testnet;
    boost::asio::io_context ioc_gc, ioc_ctl;
    auto gc = std::make_unique<GcNode>(ioc_gc);
    auto ctl = std::make_unique<GcNode>(ioc_ctl);
    ctl->m_head_gc_enabled = false;
    const int64_t now = now_s();
    const uint256 orphan = H(9500), ext = H(9501);
    const uint256 fork = H(240);   // 760 below the tip H(1000)
    for (auto* n : {gc.get(), ctl.get()}) {
        n->trunk(1000, now - 300, 5 * kHour);
        n->add(orphan, fork, n->ts_of(fork) + 1, now - 5 * kHour);
    }
    ASSERT_TRUE(clean(*gc, ioc_gc));
    ASSERT_TRUE(clean(*ctl, ioc_ctl));
    ASSERT_FALSE(gc->has(orphan));
    ASSERT_TRUE(gc->has(fork)) << "the fork point is inside the window drop-tails keeps";
    ASSERT_TRUE(ctl->has(orphan));

    // The extension arrives first. On the GC node its parent is missing.
    ctl->add(ext, orphan, now - 200, now - 200);
    gc->add_unverified(ext, orphan, now - 200, now - 200);
    const auto rd = gc->think();
    EXPECT_TRUE(std::any_of(rd.desired.begin(), rd.desired.end(),
                            [&](const auto& d) { return d.second == orphan; }))
        << "the GC'd orphan is requested as the extension's missing parent";

    // The re-fetch: the orphan comes back onto its own parent, the extension
    // is verified; the trunk grows by 5 on both.
    gc->add(orphan, fork, ctl->ts_of(orphan), now - 5 * kHour);
    {
        std::unique_lock<std::shared_mutex> lk(gc->tracker_mutex());
        gc->m_tracker.verified.add(gc->m_tracker.chain.get_share(ext));
    }
    for (auto* n : {gc.get(), ctl.get()}) {
        uint256 prev = H(1000);
        for (int i = 0; i < 5; ++i) {
            n->add(H(1001 + i), prev, now - 100 + i, now - 100 + i);
            prev = H(1001 + i);
        }
    }
    ASSERT_TRUE(clean(*gc, ioc_gc));
    ASSERT_TRUE(clean(*ctl, ioc_ctl));

    const auto rg = gc->think(), rc = ctl->think();
    EXPECT_EQ(rg.best, rc.best);
    EXPECT_EQ(gc->best(), ctl->best());
    std::shared_lock<std::shared_mutex> lg(gc->tracker_mutex()), lc(ctl->tracker_mutex());
    const int32_t window = static_cast<int32_t>(ltc::PoolConfig::chain_length());
    const auto wg = gc->m_tracker.get_cumulative_weights(rg.best, window, unlimited());
    const auto wc = ctl->m_tracker.get_cumulative_weights(rc.best, window, unlimited());
    EXPECT_EQ(wg.weights, wc.weights);
    EXPECT_EQ(wg.total_weight, wc.total_weight);
    EXPECT_EQ(wg.total_donation_weight, wc.total_donation_weight);
}
