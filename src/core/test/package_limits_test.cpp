// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// core::coin::package_limits (core/coin/package_limits.hpp): Bitcoin Core's
// mempool package limits over a toy pool (integer keys, explicit parents),
// in any arrival order. BIP110's admission KAT set, ported:
//   - a chain stops at 25 entries (too-long-mempool-chain), every 26th link
//     of a 5,000-link chain refused;
//   - a parent's 25 descendants and Core's CPFP carve-out (one more child of
//     at most 10,000 vbytes, with that single in-pool ancestor);
//   - the 101,000-vbyte limits;
//   - children before parents, a gap filled between two pieces, many chains
//     into one child, a late parent of 25 children;
// and the walks: a pool's resource bound (1000 ancestors and descendants,
// vsizes unbounded, no carve-out) stops every walk at limit + 1 entries on a
// 5,000-link chain; NO_LIMITS admits any package and does not wrap.
// Rides core_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/coin/package_limits.hpp>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <set>
#include <vector>

namespace {

namespace pl = core::coin::package_limits;
using pl::Side;

// A toy pool: entries keyed by int, each with its parents (in the pool or
// not). A walk stops as soon as it holds limit + 1 entries.
struct Toy {
    pl::Limits                      lim;
    std::map<int, std::vector<int>> parents;    // every tx seen: its parents
    std::map<int, std::vector<int>> children;   // in-pool txs, by parent
    std::map<int, uint64_t>         vsize;
    std::set<int>                   pool;
    size_t                          max_walk = 0;   // the most entries a walk held

    explicit Toy(pl::Limits l = pl::CORE_LIMITS) : lim(l) {}

    pl::Walk<int> walk(const std::vector<int>& start, size_t limit, bool up)
    {
        pl::Walk<int> w;
        std::vector<int> stack;
        auto visit = [&](int k) {
            if (w.over || !pool.count(k) || !w.keys.insert(k).second)
                return;
            if (w.keys.size() > limit) {
                w.over = true;
                return;
            }
            stack.push_back(k);
        };
        for (int k : start)
            visit(k);
        while (!stack.empty() && !w.over) {
            const int k = stack.back();
            stack.pop_back();
            for (int n : up ? parents[k] : children[k])
                visit(n);
        }
        max_walk = std::max(max_walk, w.keys.size());
        return w;
    }
    pl::Walk<int> ancestors(int k, size_t limit) { return walk(parents[k], limit, true); }
    pl::Walk<int> descendants(int k, size_t limit) { return walk(children[k], limit, false); }

    // Into the pool without a check.
    void put(int x, std::vector<int> ps, uint64_t vs = 100)
    {
        parents[x] = std::move(ps);
        vsize[x]   = vs;
        pool.insert(x);
        for (int p : parents[x])
            children[p].push_back(x);
    }

    pl::Verdict<int> offer(int x, std::vector<int> ps, uint64_t vs = 100)
    {
        parents[x] = ps;
        vsize[x]   = vs;
        const auto anc  = ancestors(x, lim.ancestor_count - 1);
        const auto desc = descendants(x, lim.descendant_count);
        const auto v = pl::check(
            x, vs, anc, desc, [&](int a, size_t l) { return descendants(a, l); },
            [&](int d, size_t l) { return ancestors(d, l); }, [&](int k) { return vsize.at(k); }, lim);
        if (!v.reject)
            put(x, ps, vs);
        return v;
    }
};

std::vector<int> link_to(int prev)
{
    return prev > 0 ? std::vector<int>{prev} : std::vector<int>{};
}

}  // namespace

TEST(PackageLimits, CoreValues)
{
    EXPECT_EQ(pl::CORE_LIMITS.ancestor_count, 25u);
    EXPECT_EQ(pl::CORE_LIMITS.ancestor_vsize, 101'000u);
    EXPECT_EQ(pl::CORE_LIMITS.descendant_count, 25u);
    EXPECT_EQ(pl::CORE_LIMITS.descendant_vsize, 101'000u);
    EXPECT_EQ(pl::CORE_LIMITS.carve_out_vsize, 10'000u);
}

TEST(PackageLimits, AChainStopsAtTwentyFive)
{
    Toy t;
    for (int i = 1; i <= 25; ++i)
        ASSERT_FALSE(t.offer(i, link_to(i - 1)).reject) << i;
    const auto v = t.offer(26, {25});
    EXPECT_TRUE(v.reject);
    EXPECT_EQ(v.side, Side::self_ancestors);
    EXPECT_TRUE(v.chain());
    EXPECT_EQ(v.at, 26);
    EXPECT_EQ(v.count, 26u);

    // A 5,000-link chain in order: a refused link leaves its child a new
    // root, so every 26th is refused, and no walk holds more than 25 entries.
    Toy u;
    size_t refused = 0;
    for (int i = 1; i <= 5000; ++i)
        refused += u.offer(i, link_to(i - 1)).reject ? 1 : 0;
    EXPECT_EQ(refused, 5000u / 26u);
    EXPECT_LE(u.max_walk, 25u);
    for (int k : u.pool)
        EXPECT_LE(u.ancestors(k, SIZE_MAX).keys.size(), 24u) << k;
}

TEST(PackageLimits, DescendantsAndTheCarveOut)
{
    Toy t;
    ASSERT_FALSE(t.offer(0, {}).reject);
    for (int i = 1; i <= 24; ++i)
        ASSERT_FALSE(t.offer(i, {0}).reject) << i;
    // A 25th child too big for the carve-out: the parent's package would be 26.
    auto v = t.offer(100, {0}, 10'001);
    EXPECT_TRUE(v.reject);
    EXPECT_EQ(v.side, Side::ancestor);
    EXPECT_FALSE(v.chain());
    EXPECT_EQ(v.at, 0);
    EXPECT_EQ(v.count, 26u);
    // A small one: the carve-out takes the parent to 26, and no further.
    EXPECT_FALSE(t.offer(101, {0}, 10'000).reject);
    v = t.offer(102, {0});
    EXPECT_TRUE(v.reject);
    EXPECT_EQ(v.side, Side::ancestor);
    EXPECT_EQ(v.count, 27u);

    // Two in-pool ancestors: no carve-out. The root holds 24 descendants (a
    // child B and 23 more); a small child of B would make it 26.
    Toy two;
    two.offer(0, {});
    ASSERT_FALSE(two.offer(1, {0}).reject);
    for (int i = 2; i <= 24; ++i)
        ASSERT_FALSE(two.offer(i, {0}).reject) << i;
    v = two.offer(200, {1});
    EXPECT_TRUE(v.reject);
    EXPECT_EQ(v.side, Side::ancestor);
    EXPECT_EQ(v.at, 0);

    // Without the carve-out the 25th child is refused whatever its size.
    pl::Limits no_carve = pl::CORE_LIMITS;
    no_carve.carve_out_vsize = 0;
    Toy u(no_carve);
    u.offer(0, {});
    for (int i = 1; i <= 24; ++i)
        ASSERT_FALSE(u.offer(i, {0}).reject) << i;
    EXPECT_TRUE(u.offer(101, {0}).reject);
}

TEST(PackageLimits, TheVsizeLimits)
{
    Toy t;
    ASSERT_FALSE(t.offer(1, {}, 40'000).reject);
    ASSERT_FALSE(t.offer(2, {1}, 40'000).reject);
    const auto v = t.offer(3, {2}, 40'000);
    EXPECT_TRUE(v.reject);
    EXPECT_EQ(v.side, Side::self_ancestors);
    EXPECT_EQ(v.count, 3u);
    EXPECT_EQ(v.vsize, 120'000u);
    // 101,000 is within the limit, 101,001 is not.
    Toy at;
    at.offer(1, {}, 50'000);
    EXPECT_FALSE(at.offer(2, {1}, 51'000).reject);
    Toy past;
    past.offer(1, {}, 50'000);
    EXPECT_TRUE(past.offer(2, {1}, 51'001).reject);
}

TEST(PackageLimits, AnyArrivalOrder)
{
    // A 5,000-link chain offered child first: no entry ever has more than 24
    // in-pool ancestors or descendants.
    Toy t;
    for (int i = 5000; i >= 1; --i)
        t.offer(i, link_to(i - 1));
    EXPECT_LT(t.pool.size(), 5000u);
    for (int k : t.pool) {
        EXPECT_LE(t.ancestors(k, SIZE_MAX).keys.size(), 24u) << k;
        EXPECT_LE(t.descendants(k, SIZE_MAX).keys.size(), 24u) << k;
    }

    // Gap fill: links 1..24 and 26..49 in the pool, 25 offered last. The first
    // piece's root would hold 48 descendants.
    Toy g;
    for (int i = 1; i <= 49; ++i)
        if (i != 25)
            ASSERT_FALSE(g.offer(i, link_to(i - 1)).reject) << i;
    const auto v = g.offer(25, {24});
    EXPECT_TRUE(v.reject);
    EXPECT_EQ(v.side, Side::ancestor);
    EXPECT_EQ(v.at, 1);
    EXPECT_EQ(v.count, 49u);
}

TEST(PackageLimits, ManyChainsIntoOneChild)
{
    // d (1000) spends the tips of two 23-link chains (1..23, 101..123) and
    // arrives first.
    Toy t;
    ASSERT_FALSE(t.offer(1000, {23, 123}).reject);
    for (int i = 1; i <= 23; ++i)
        ASSERT_FALSE(t.offer(i, link_to(i - 1)).reject) << i;
    for (int i = 101; i <= 122; ++i)
        ASSERT_FALSE(t.offer(i, link_to(i > 101 ? i - 1 : 0)).reject) << i;
    // The second chain's tip would give d 23 + 22 + 2 = 47 entries of ancestry.
    const auto v = t.offer(123, {122});
    EXPECT_TRUE(v.reject);
    EXPECT_EQ(v.side, Side::descendant);
    EXPECT_TRUE(v.chain());
    EXPECT_EQ(v.at, 1000);
    EXPECT_EQ(v.count, 47u);
}

TEST(PackageLimits, ALateParentCountsItsChildren)
{
    Toy t;
    for (int i = 1; i <= 24; ++i)
        ASSERT_FALSE(t.offer(i, {0}).reject) << i;
    EXPECT_FALSE(t.offer(0, {}).reject);

    Toy u;
    for (int i = 1; i <= 25; ++i)
        ASSERT_FALSE(u.offer(i, {0}).reject) << i;
    const auto v = u.offer(0, {});
    EXPECT_TRUE(v.reject);
    EXPECT_EQ(v.side, Side::self_descendants);
    EXPECT_FALSE(v.chain());
    EXPECT_EQ(v.at, 0);
    EXPECT_EQ(v.count, 26u);
}

// A pool's resource bound: no walk holds more than limit + 1 entries,
// whichever side of a 5,000-link chain the tx joins.
TEST(PackageLimits, AResourceBoundStopsEveryWalk)
{
    const pl::Limits bound{1000, std::numeric_limits<uint64_t>::max(), 1000,
                           std::numeric_limits<uint64_t>::max(), 0};
    auto chain = [&](Toy& t) {
        for (int i = 1; i <= 5000; ++i)
            t.put(i, i > 1 ? std::vector<int>{i - 1} : std::vector<int>{0});   // 1's parent 0 is not in the pool
    };
    {   // a child of the tip: its ancestors
        Toy t(bound);
        chain(t);
        const auto v = t.offer(6000, {5000});
        EXPECT_TRUE(v.reject);
        EXPECT_EQ(v.side, Side::self_ancestors);
        EXPECT_EQ(v.count, 1001u);
        EXPECT_LE(t.max_walk, 1001u);
    }
    {   // the root's parent: its descendants
        Toy t(bound);
        chain(t);
        const auto v = t.offer(0, {});
        EXPECT_TRUE(v.reject);
        EXPECT_EQ(v.side, Side::self_descendants);
        EXPECT_LE(t.max_walk, 1001u);
    }
    {   // another child of the root: the root's descendants
        Toy t(bound);
        chain(t);
        const auto v = t.offer(7000, {1});
        EXPECT_TRUE(v.reject);
        EXPECT_EQ(v.side, Side::ancestor);
        EXPECT_EQ(v.at, 1);
        EXPECT_LE(t.max_walk, 1001u);
    }
    {   // a late parent of a child of the tip: that child's ancestors
        Toy t(bound);
        chain(t);
        t.put(8001, {8000, 5000});
        const auto v = t.offer(8000, {});
        EXPECT_TRUE(v.reject);
        EXPECT_EQ(v.side, Side::descendant);
        EXPECT_EQ(v.at, 8001);
        EXPECT_LE(t.max_walk, 1001u);
    }
}

TEST(PackageLimits, NoLimitsAdmitsAnyPackage)
{
    Toy t(pl::NO_LIMITS);
    for (int i = 1; i <= 200; ++i)
        ASSERT_FALSE(t.offer(i, link_to(i - 1)).reject) << i;
    for (int i = 1001; i <= 1100; ++i)
        ASSERT_FALSE(t.offer(i, {1000}).reject) << i;
    EXPECT_FALSE(t.offer(1000, {}).reject) << "a late parent of 100 children";
    // A carve-out on an unbounded count saturates rather than wrapping to 0.
    pl::Limits sat = pl::NO_LIMITS;
    sat.carve_out_vsize = 10'000;
    Toy u(sat);
    ASSERT_FALSE(u.offer(0, {}).reject);
    EXPECT_FALSE(u.offer(1, {0}).reject);
}
