// SPDX-License-Identifier: AGPL-3.0-or-later
// core/round_split.hpp: blocks expected vs found per payout script (#1830).
//
// Rounds here are single-sample rounds against difficulty 1 at a gross rate of
// 2^32 / 100 H/s, so a round of t seconds has an effort of t / 100.

#include <gtest/gtest.h>

#include <core/round_split.hpp>

#include <algorithm>
#include <cstdio>
#include <limits>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace luck = core::luck;

namespace {

constexpr double kRate = luck::kHashesPerDifficulty / 100.0;

luck::RoundInput block(double ts, uint64_t height, bool main = true, double difficulty = 1.0)
{
    luck::RoundInput r;
    r.ts = ts;
    r.height = height;
    r.main_chain = main;
    r.difficulty = difficulty;
    r.rate_at_find = kRate;
    return r;
}

// `needed` < 0: the segment saw all its round needed (its own total).
luck::RoundSegment seg(const std::string& finder, std::map<std::string, double> work, double needed = -1.0)
{
    if (needed < 0.0) {
        needed = 0.0;
        for (const auto& [s, w] : work) needed += w;
    }
    return luck::RoundSegment::make(finder, work, needed);
}

struct Ledger {
    std::vector<luck::RoundInput> rows;
    std::vector<luck::RoundSegment> segs;   // by row; empty total = none
    std::vector<bool> has;
    luck::RateHistory hist;                 // empty: every round is single-sample
    luck::RoundOptions opt;

    void add(const luck::RoundInput& r, std::optional<luck::RoundSegment> s = std::nullopt)
    {
        rows.push_back(r);
        has.push_back(s.has_value());
        segs.push_back(s ? *s : luck::RoundSegment{});
    }
    luck::MinerLuck run(double window_start, double now, const luck::OpenRound& open = {},
                        const luck::RoundSegment* open_split = nullptr, size_t max_rows = 100) const
    {
        const auto res = luck::compute_rounds(rows, hist, opt);
        std::vector<const luck::RoundSegment*> p(rows.size(), nullptr);
        for (size_t i = 0; i < rows.size(); ++i)
            if (has[i]) p[i] = &segs[i];
        return luck::miner_luck(rows, res, hist, opt, open, window_start, now, p, open_split, max_rows);
    }
};

// rows + other + unattributed = the pool, both sides.
void expect_identity(const luck::MinerLuck& m)
{
    uint64_t k = m.other.found + m.unattributed.found;
    double e = m.other.expected + m.unattributed.expected;
    for (const auto& r : m.rows) {
        k += r.found;
        e += r.expected;
    }
    EXPECT_EQ(k, m.pool.k);
    EXPECT_NEAR(e, m.pool.expected, 1e-9);
}

const luck::ScriptLuck* row_of(const luck::MinerLuck& m, const std::string& s)
{
    for (const auto& r : m.rows)
        if (r.script == s) return &r;
    return nullptr;
}

} // namespace

TEST(RoundSplit, OneScriptWithAllTheWorkIsThePool)
{
    Ledger l;
    l.add(block(0, 1), seg("aa", {{"aa", 5}}));          // first block: unattributed
    for (uint64_t h = 2; h <= 4; ++h)
        l.add(block(100.0 * (h - 1), h), seg("aa", {{"aa", 7}}));
    const auto m = l.run(0, 300);
    ASSERT_EQ(m.rows.size(), 1u);
    EXPECT_EQ(m.rows[0].found, 3u);
    EXPECT_NEAR(m.rows[0].expected, 3.0, 1e-9);
    EXPECT_NEAR(m.rows[0].luck, 100.0, 1e-9);
    EXPECT_EQ(m.unattributed.found, 1u);
    EXPECT_NEAR(m.unattributed.expected, 1.0, 1e-9);
    const auto ci = luck::poisson_ci95(3);
    EXPECT_NEAR(m.rows[0].ci_low, 100.0 * ci.first / 3.0, 1e-9);
    EXPECT_NEAR(m.rows[0].ci_high, 100.0 * ci.second / 3.0, 1e-9);
    expect_identity(m);
}

TEST(RoundSplit, TwoScriptsHalfTheWorkEachFindingTwoToNone)
{
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(100, 2), seg("aa", {{"aa", 50}, {"bb", 50}}));
    l.add(block(200, 3), seg("aa", {{"aa", 50}, {"bb", 50}}));
    const auto m = l.run(0, 200);
    const auto* a = row_of(m, "aa");
    const auto* b = row_of(m, "bb");
    ASSERT_TRUE(a && b);
    EXPECT_EQ(a->found, 2u);
    EXPECT_NEAR(a->expected, 1.0, 1e-9);
    EXPECT_NEAR(a->luck, 200.0, 1e-9);
    EXPECT_EQ(b->found, 0u);
    EXPECT_NEAR(b->expected, 1.0, 1e-9);
    EXPECT_NEAR(b->luck, 0.0, 1e-9);
    EXPECT_NEAR(b->ci_low, 0.0, 1e-12);
    EXPECT_NEAR(b->ci_high, 100.0 * luck::poisson_ci95(0).second, 1e-9);
    expect_identity(m);
}

TEST(RoundSplit, IdentityHoldsWithAClippedRoundAnUnmeasuredBlockAndTheOpenRound)
{
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(100, 2), seg("aa", {{"aa", 1}}));
    l.add(block(200, 3, true, /*difficulty=*/0.0), seg("bb", {{"bb", 1}}));   // no effort: unmeasured
    l.add(block(300, 4), seg("aa", {{"aa", 3}, {"bb", 1}}));
    const auto open = luck::open_round(l.rows, l.hist, l.opt, 350, kRate, 1.0);
    const auto live = seg("", {{"bb", 1}});
    const auto m = l.run(/*window_start=*/150, /*now=*/350, open, &live);
    // The clipped round (100, 200] has no effort; (200, 300] counts its 1.0,
    // the open round its 0.5.
    EXPECT_EQ(m.pool.unmeasured, 1u);
    const auto* a = row_of(m, "aa");
    const auto* b = row_of(m, "bb");
    ASSERT_TRUE(a && b);
    EXPECT_NEAR(a->expected, 0.75, 1e-9);
    EXPECT_NEAR(b->expected, 0.25 + 0.5, 1e-9);
    EXPECT_EQ(a->found, 1u);
    EXPECT_EQ(b->found, 0u);
    expect_identity(m);
}

TEST(RoundSplit, AWindowClipsTheRoundEffortNotTheScaledRowFigure)
{
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(100, 2), seg("aa", {{"aa", 1}}));
    l.add(block(200, 3), seg("aa", {{"aa", 1}}));
    const auto m = l.run(/*window_start=*/150, 200);
    const auto* a = row_of(m, "aa");
    ASSERT_TRUE(a);
    EXPECT_NEAR(a->expected, 0.5, 1e-9);   // half of the round (100, 200]
    expect_identity(m);
}

TEST(RoundSplit, ARoundWithoutASplitOrAFinderIsUnattributedOnBothSides)
{
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(100, 2));                                        // no segment
    l.add(block(200, 3), seg("", {{"aa", 1}}));                  // finder unknown
    l.add(block(300, 4), seg("cc", {{"aa", 1}}));                // finder not in the split
    l.add(block(400, 5), seg("aa", {}));                         // W_r = 0
    const auto m = l.run(0, 400);
    EXPECT_TRUE(m.rows.empty());
    EXPECT_EQ(m.unattributed.found, 5u);
    EXPECT_NEAR(m.unattributed.expected, 5.0, 1e-9);
    expect_identity(m);
}

TEST(RoundSplit, AnOrphansSegmentJoinsTheNextMainChainRound)
{
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(50, 2, /*main=*/false), seg("bb", {{"bb", 100}}));
    l.add(block(100, 2), seg("aa", {{"aa", 100}}));
    const auto m = l.run(0, 100);
    const auto* a = row_of(m, "aa");
    const auto* b = row_of(m, "bb");
    ASSERT_TRUE(a && b);
    EXPECT_NEAR(a->expected, 0.5, 1e-9);
    EXPECT_NEAR(b->expected, 0.5, 1e-9);
    EXPECT_EQ(a->found, 1u);
    EXPECT_EQ(b->found, 0u);   // an orphan is never a found block
    expect_identity(m);
}

TEST(RoundSplit, ARoundsCoverageSumsTheNeedOfAllItsSegments)
{
    // An orphan's segment saw 10 of the 100 its stretch needed, the block's
    // 45 of 100: 55 of 200 is under the floor, so the round is unattributed
    // (taking the larger need alone would read 55 %).
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(50, 2, false), seg("bb", {{"bb", 10}}, /*needed=*/100));
    l.add(block(100, 2), seg("aa", {{"aa", 45}}, /*needed=*/100));
    const auto m = l.run(0, 100);
    EXPECT_TRUE(m.rows.empty());
    EXPECT_EQ(m.unattributed.found, 2u);
    EXPECT_NEAR(m.unattributed.expected, 2.0, 1e-9);
    expect_identity(m);
    // Enough of both: attributed, and the identity holds over the two segments.
    Ledger ok;
    ok.add(block(0, 1), seg("", {{"zz", 1}}));
    ok.add(block(50, 2, false), seg("bb", {{"bb", 60}}, 100));
    ok.add(block(100, 2), seg("aa", {{"aa", 60}}, 100));
    const auto m2 = ok.run(0, 100);
    ASSERT_EQ(m2.rows.size(), 2u);
    expect_identity(m2);
}

TEST(RoundSplit, RowsRecordedOutOfOrderSumTheSame)
{
    Ledger in_order, shuffled;
    in_order.add(block(0, 1), seg("", {{"zz", 1}}));
    in_order.add(block(50, 2, false), seg("bb", {{"bb", 1}}));
    in_order.add(block(100, 2), seg("aa", {{"aa", 3}}));
    in_order.add(block(200, 3), seg("bb", {{"aa", 1}, {"bb", 1}}));
    for (int i : {3, 1, 0, 2})
        shuffled.add(in_order.rows[static_cast<size_t>(i)],
                     in_order.has[static_cast<size_t>(i)]
                         ? std::optional<luck::RoundSegment>(in_order.segs[static_cast<size_t>(i)])
                         : std::nullopt);
    const auto a = in_order.run(0, 200), b = shuffled.run(0, 200);
    ASSERT_EQ(a.rows.size(), b.rows.size());
    for (size_t i = 0; i < a.rows.size(); ++i) {
        EXPECT_EQ(a.rows[i].script, b.rows[i].script);
        EXPECT_EQ(a.rows[i].found, b.rows[i].found);
        EXPECT_NEAR(a.rows[i].expected, b.rows[i].expected, 1e-12);
    }
}

TEST(RoundSplit, ASplitUnderTheCoverageFloorIsUnattributed)
{
    Ledger under, at;
    under.add(block(0, 1), seg("", {{"zz", 1}}));
    under.add(block(100, 2), seg("aa", {{"aa", 49}}, /*needed=*/100));
    at.add(block(0, 1), seg("", {{"zz", 1}}));
    at.add(block(100, 2), seg("aa", {{"aa", 50}}, /*needed=*/100));
    EXPECT_TRUE(under.run(0, 100).rows.empty());
    ASSERT_EQ(at.run(0, 100).rows.size(), 1u);
}

TEST(RoundSplit, ScriptsPastTheCapAreOtherAndAFinderThereCountsInOther)
{
    std::map<std::string, double> work;
    double all = 0.0;
    for (int i = 0; i < 300; ++i) {
        char s[8];
        std::snprintf(s, sizeof s, "s%03d", i);
        work[s] = 1000.0 - i;   // s000 the largest
        all += work[s];
    }
    const auto big = luck::RoundSegment::make("s299", work, /*needed=*/all);
    EXPECT_EQ(big.work.size(), luck::kRoundSplitMaxScripts);
    EXPECT_TRUE(big.partial);
    EXPECT_EQ(big.work.count("s000"), 1u);
    EXPECT_EQ(big.work.count("s299"), 0u);
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(100, 2), big);
    const auto m = l.run(0, 100);
    EXPECT_EQ(m.other.found, 1u);
    EXPECT_GT(m.other.expected, 0.0);
    expect_identity(m);
}

TEST(RoundSplit, RowsPastMaxRowsGoToOther)
{
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(100, 2), seg("aa", {{"aa", 3}, {"bb", 2}, {"cc", 1}}));
    const auto m = l.run(0, 100, {}, nullptr, /*max_rows=*/2);
    ASSERT_EQ(m.rows.size(), 2u);
    EXPECT_EQ(m.rows[0].script, "aa");
    EXPECT_EQ(m.rows[1].script, "bb");
    EXPECT_NEAR(m.other.expected, 1.0 / 6.0, 1e-9);
    expect_identity(m);
}

TEST(RoundSplit, SegmentAndAccumulatorSurviveSerialization)
{
    const auto s = seg("0014ab", {{"0014ab", 2.5}, {"a914cd", 1.25}}, 10.0);
    const auto bytes = s.serialize();
    const auto back = luck::RoundSegment::parse(bytes);
    ASSERT_TRUE(back.has_value());
    EXPECT_EQ(back->finder_script, s.finder_script);
    EXPECT_EQ(back->work, s.work);
    EXPECT_EQ(back->total, s.total);
    EXPECT_EQ(back->needed, s.needed);
    auto cut = bytes;
    cut.pop_back();
    EXPECT_FALSE(luck::RoundSegment::parse(cut).has_value());
    auto bad = bytes;
    bad[0] = 2;
    EXPECT_FALSE(luck::RoundSegment::parse(bad).has_value());

    luck::RoundAccumulator acc;
    acc.add("aa", 2);
    acc.add("aa", 3);
    acc.add("bb", -1);   // never counted
    const auto again = luck::RoundAccumulator::parse(acc.serialize());
    ASSERT_TRUE(again.has_value());
    EXPECT_EQ(again->work(), (std::map<std::string, double>{{"aa", 5.0}}));
    EXPECT_EQ(acc.take(), (std::map<std::string, double>{{"aa", 5.0}}));
    EXPECT_TRUE(acc.empty());
}

TEST(RoundSplit, ARoundAfterABlockWithoutASegmentIsUnattributed)
{
    // Block 2 has no segment, so round 3's walk may have begun before it.
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(100, 2));
    l.add(block(200, 3), seg("aa", {{"aa", 5}}));
    const auto m = l.run(0, 200);
    EXPECT_TRUE(m.rows.empty());
    EXPECT_EQ(m.unattributed.found, 3u);   // the first block, block 2, round 3
    EXPECT_NEAR(m.unattributed.expected, 3.0, 1e-9);
    expect_identity(m);
}

TEST(RoundSplit, ARoundAfterABlockWithAnEmptySegmentIsUnattributed)
{
    // Block 2's walk did not run (its start was not held): round 3's walk
    // began before it.
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(100, 2), seg("aa", {}));
    l.add(block(200, 3), seg("aa", {{"aa", 5}}));
    const auto m = l.run(0, 200);
    EXPECT_TRUE(m.rows.empty());
    EXPECT_EQ(m.unattributed.found, 3u);
    EXPECT_NEAR(m.unattributed.expected, 3.0, 1e-9);
    expect_identity(m);
}

TEST(RoundSplit, ASegmentWithWorkAndNoNeedLeavesItsRoundsCoverageUnknown)
{
    // The orphan's walk had no mark (900, need unknown); the block's saw
    // 100 of 1000. The needs known sum to 1000, but the round is not covered.
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(50, 2, false), seg("bb", {{"bb", 900}}, /*needed=*/0.0));
    l.add(block(100, 2), seg("aa", {{"aa", 100}}, /*needed=*/1000));
    const auto m = l.run(0, 100);
    EXPECT_TRUE(m.rows.empty());
    EXPECT_EQ(m.unattributed.found, 2u);
    expect_identity(m);
}

TEST(RoundSplit, ASegmentWhoseNeedIsUnknownIsUnattributed)
{
    // The walk did not see where its round began: no need, no coverage.
    Ledger l;
    l.add(block(0, 1), seg("", {{"zz", 1}}));
    l.add(block(100, 2), seg("aa", {{"aa", 5}}, /*needed=*/0.0));
    const auto m = l.run(0, 100);
    EXPECT_TRUE(m.rows.empty());
    EXPECT_EQ(m.unattributed.found, 2u);   // the first block and round 2
    EXPECT_NEAR(m.unattributed.expected, 2.0, 1e-9);
    expect_identity(m);
}

TEST(RoundSplit, AStoredSegmentIsReadOnlyWithUsableWorkAndItsTotalIsTheSumOfItsParts)
{
    using S = luck::RoundSegment;
    auto record = [](std::vector<std::pair<std::string, double>> work, double other, double total,
                     double needed) {
        std::vector<unsigned char> out{1};
        S::put_str(out, "aa");
        S::put_u32(out, static_cast<uint32_t>(work.size()));
        for (const auto& [s, w] : work) { S::put_str(out, s); S::put_f64(out, w); }
        S::put_f64(out, other);
        S::put_f64(out, total);
        S::put_f64(out, needed);
        out.push_back(0);
        return out;
    };
    const auto ok = S::parse(record({{"aa", 1.0}, {"bb", 2.0}}, 0.5, 99.0, 4.0));
    ASSERT_TRUE(ok.has_value());
    EXPECT_EQ(ok->total, 3.5);
    const double nan = std::numeric_limits<double>::quiet_NaN();
    const double inf = std::numeric_limits<double>::infinity();
    EXPECT_FALSE(S::parse(record({{"aa", 1.0}, {"aa", 2.0}}, 0.0, 3.0, 4.0)).has_value());   // twice
    EXPECT_FALSE(S::parse(record({{"aa", nan}}, 0.0, 1.0, 4.0)).has_value());
    EXPECT_FALSE(S::parse(record({{"aa", -1.0}}, 0.0, 1.0, 4.0)).has_value());
    EXPECT_FALSE(S::parse(record({{"aa", 1.0}}, inf, 1.0, 4.0)).has_value());
    EXPECT_FALSE(S::parse(record({{"aa", 1.0}}, 0.0, 1.0, nan)).has_value());

    std::vector<unsigned char> acc{1};
    S::put_u32(acc, 2);
    S::put_str(acc, "aa"); S::put_f64(acc, 1.0);
    S::put_str(acc, "aa"); S::put_f64(acc, 2.0);
    EXPECT_FALSE(luck::RoundAccumulator::parse(acc).has_value());
    std::vector<unsigned char> acc_nan{1};
    S::put_u32(acc_nan, 1);
    S::put_str(acc_nan, "aa"); S::put_f64(acc_nan, nan);
    EXPECT_FALSE(luck::RoundAccumulator::parse(acc_nan).has_value());
}

TEST(RoundSplit, AScriptPastTheLengthLimitIsOtherWorkAndStillReadsBack)
{
    const std::string longer(luck::kRoundSplitMaxScriptChars + 1, 'a');
    const auto s = luck::RoundSegment::make(longer, {{longer, 4.0}, {"bb", 1.0}}, 5.0);
    EXPECT_EQ(s.finder_script, "");
    EXPECT_EQ(s.work, (std::map<std::string, double>{{"bb", 1.0}}));
    EXPECT_EQ(s.other, 4.0);
    EXPECT_EQ(s.total, 5.0);
    EXPECT_TRUE(s.partial);
    const auto back = luck::RoundSegment::parse(s.serialize());
    ASSERT_TRUE(back.has_value());
    EXPECT_EQ(back->other, 4.0);
    luck::RoundAccumulator acc;
    EXPECT_FALSE(acc.add(longer, 1.0));
    EXPECT_TRUE(acc.add("bb", 1.0));
    ASSERT_TRUE(luck::RoundAccumulator::parse(acc.serialize()).has_value());
}

TEST(RoundSplit, HolmFlagsAtTheirEdge)
{
    std::vector<luck::ScriptLuck> rows(3);
    rows[0].expected = 5; rows[0].p_low = 0.016;   // first of two: <= 0.05/2
    rows[1].expected = 5; rows[1].p_low = 0.025;   // second: <= 0.05/1
    rows[2].expected = 2.9; rows[2].p_low = 1e-9;  // under the minimum expectation: never
    luck::holm_flags(rows);
    EXPECT_TRUE(rows[0].flagged);
    EXPECT_TRUE(rows[1].flagged);
    EXPECT_FALSE(rows[2].flagged);

    std::vector<luck::ScriptLuck> stop(2);
    stop[0].expected = 5; stop[0].p_low = 0.0251;  // > 0.05/2: the step-down stops
    stop[1].expected = 5; stop[1].p_low = 0.03;
    luck::holm_flags(stop);
    EXPECT_FALSE(stop[0].flagged);
    EXPECT_FALSE(stop[1].flagged);
}
