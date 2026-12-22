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
// 5,000-link chain; NO_LIMITS admits any package and does not wrap. BTC's
// edges, ported: each vsize limit at 101,000 / 101,001, the carve-out's
// conditions, its size (10,000 / 10,001) and its bonus (111,000 / 111,001), a
// descendant's ancestry at 25 / 26 (x with and without in-pool ancestors). With the pool's package counters
// (Package) the verdicts are the walks' and building a chain to a 1000-entry
// bound takes work linear in each package.
// Rides core_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/coin/package_limits.hpp>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <vector>

namespace {

namespace pl = core::coin::package_limits;
using pl::Side;

// A toy pool: entries keyed by int, each with its parents (in the pool or
// not). A walk stops as soon as it holds limit + 1 entries; `work` counts the
// entries the check's walks hold. With `cache` the pool keeps its entries'
// package counters (its own walks for them are not counted) and passes them.
struct Toy {
    pl::Limits                      lim;
    bool                            cache;
    std::map<int, std::vector<int>> parents;    // every tx seen: its parents
    std::map<int, std::vector<int>> children;   // in-pool txs, by parent
    std::map<int, uint64_t>         vsize;
    std::map<int, pl::Package>      pkg;        // with `cache`
    std::set<int>                   pool;
    size_t                          max_walk = 0;   // the most entries a walk held
    size_t                          work     = 0;   // entries the check's walks held

    explicit Toy(pl::Limits l = pl::CORE_LIMITS, bool c = false) : lim(l), cache(c) {}

    std::set<int> raw(const std::vector<int>& start, bool up)
    {
        std::set<int> out;
        std::vector<int> stack;
        for (int k : start)
            if (pool.count(k) && out.insert(k).second)
                stack.push_back(k);
        while (!stack.empty()) {
            const int k = stack.back();
            stack.pop_back();
            for (int n : up ? parents[k] : children[k])
                if (pool.count(n) && out.insert(n).second)
                    stack.push_back(n);
        }
        return out;
    }

    pl::Walk<int> walk(const std::vector<int>& start, size_t limit, bool up)
    {
        pl::Walk<int> w;
        std::vector<int> stack;
        auto visit = [&](int k) {
            if (w.over || !pool.count(k) || !w.keys.insert(k).second)
                return;
            ++work;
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

    void recount(int k)
    {
        pl::Package p{1, vsize.at(k), 1, vsize.at(k)};
        for (int a : raw(parents[k], true)) {
            ++p.ancestor_count;
            p.ancestor_vsize += vsize.at(a);
        }
        for (int d : raw(children[k], false)) {
            ++p.descendant_count;
            p.descendant_vsize += vsize.at(d);
        }
        pkg[k] = p;
    }

    // Into the pool without a check.
    void put(int x, std::vector<int> ps, uint64_t vs = 100)
    {
        parents[x] = std::move(ps);
        vsize[x]   = vs;
        pool.insert(x);
        for (int p : parents[x])
            children[p].push_back(x);
        if (!cache)
            return;
        const auto anc  = raw(parents[x], true);
        const auto desc = raw(children[x], false);
        if (desc.empty()) {   // a new leaf: each ancestor gains x
            pl::Package p{1 + anc.size(), vs, 1, vs};
            for (int a : anc) {
                p.ancestor_vsize += vsize.at(a);
                ++pkg[a].descendant_count;
                pkg[a].descendant_vsize += vs;
            }
            pkg[x] = p;
            return;
        }
        std::set<int> affected(anc.begin(), anc.end());   // a late parent: count again
        affected.insert(x);
        for (int d : desc) {
            affected.insert(d);
            const auto up = raw(parents[d], true);
            affected.insert(up.begin(), up.end());
        }
        for (int k : affected)
            recount(k);
    }

    pl::Verdict<int> offer(int x, std::vector<int> ps, uint64_t vs = 100)
    {
        parents[x] = ps;
        vsize[x]   = vs;
        const auto anc  = ancestors(x, pl::ancestor_walk_limit(lim));
        const auto desc = descendants(x, pl::descendant_walk_limit(lim));
        const auto v = pl::check(
            x, vs, anc, desc, [&](int a, size_t l) { return descendants(a, l); },
            [&](int d, size_t l) { return ancestors(d, l); }, [&](int k) { return vsize.at(k); },
            [&](int k) -> std::optional<pl::Package> {
                if (!cache)
                    return std::nullopt;
                return pkg.at(k);
            },
            lim);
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
// whichever side of a 5,000-link chain the tx joins; a walk that stopped
// early is refused before its vsizes are summed (vsize 0).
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
        EXPECT_EQ(v.vsize, 0u);
        EXPECT_LE(t.max_walk, 1001u);
    }
    {   // the root's parent: its descendants
        Toy t(bound);
        chain(t);
        const auto v = t.offer(0, {});
        EXPECT_TRUE(v.reject);
        EXPECT_EQ(v.side, Side::self_descendants);
        EXPECT_EQ(v.vsize, 0u);
        EXPECT_LE(t.max_walk, 1001u);
    }
    {   // another child of the root: the root's descendants
        Toy t(bound);
        chain(t);
        const auto v = t.offer(7000, {1});
        EXPECT_TRUE(v.reject);
        EXPECT_EQ(v.side, Side::ancestor);
        EXPECT_EQ(v.at, 1);
        EXPECT_EQ(v.vsize, 0u);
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
        EXPECT_EQ(v.vsize, 0u);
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

// BTC's edges on the toy pool, walked and with the package counters.
// The four vsize checks at 101,000 (admitted) and 101,001 (refused).
TEST(PackageLimits, EachVsizeLimitAtItsEdge)
{
    for (bool cache : {false, true}) {
        auto run = [&](uint64_t extra, auto&& build) {
            Toy t(pl::CORE_LIMITS, cache);
            return build(t, extra);
        };
        // Its own ancestry: a 50,000-vbyte parent and a 51,000(+1) child.
        auto own_ancestry = [](Toy& t, uint64_t e) {
            t.offer(1, {}, 50'000);
            return t.offer(2, {1}, 51'000 + e);
        };
        EXPECT_FALSE(run(0, own_ancestry).reject) << cache;
        EXPECT_EQ(run(1, own_ancestry).side, Side::self_ancestors) << cache;
        // Its own descendants: a late parent (50,000(+1)) of a 51,000 child.
        auto own_descendants = [](Toy& t, uint64_t e) {
            t.offer(2, {1}, 51'000);
            return t.offer(1, {}, 50'000 + e);
        };
        EXPECT_FALSE(run(0, own_descendants).reject) << cache;
        const auto od = run(1, own_descendants);
        EXPECT_TRUE(od.reject) << cache;
        EXPECT_EQ(od.side, Side::self_descendants) << cache;
        EXPECT_EQ(od.vsize, 101'001u) << cache;
        // An ancestor's descendants: A (30,000) has a child of 40,000; x is
        // 31,000(+1), past the carve-out's size.
        auto ancestor_descendants = [](Toy& t, uint64_t e) {
            t.offer(1, {}, 30'000);
            t.offer(2, {1}, 40'000);
            return t.offer(3, {1}, 31'000 + e);
        };
        EXPECT_FALSE(run(0, ancestor_descendants).reject) << cache;
        const auto ad = run(1, ancestor_descendants);
        EXPECT_TRUE(ad.reject) << cache;
        EXPECT_EQ(ad.side, Side::ancestor) << cache;
        EXPECT_EQ(ad.vsize, 101'001u) << cache;
        // A descendant's ancestry: d (40,000) spends q (30,000) and the late
        // x (31,000(+1)).
        auto descendant_ancestry = [](Toy& t, uint64_t e) {
            t.offer(1, {}, 30'000);
            t.offer(3, {1, 2}, 40'000);
            return t.offer(2, {}, 31'000 + e);
        };
        EXPECT_FALSE(run(0, descendant_ancestry).reject) << cache;
        const auto da = run(1, descendant_ancestry);
        EXPECT_TRUE(da.reject) << cache;
        EXPECT_EQ(da.side, Side::descendant) << cache;
        EXPECT_EQ(da.vsize, 101'001u) << cache;
    }
}

// The carve-out: its 10,000-vbyte bonus; not for a tx with two in-pool
// ancestors; not for one with an in-pool descendant; its size at 10,000 /
// 10,001; its bonus at 111,000 / 111,001.
TEST(PackageLimits, TheCarveOutsConditionsAndEdges)
{
    for (bool cache : {false, true}) {
        {   // the bonus: A (50,000) and a child (50,000), then a small one
            Toy t(pl::CORE_LIMITS, cache);
            t.offer(1, {}, 50'000);
            ASSERT_FALSE(t.offer(2, {1}, 50'000).reject);
            EXPECT_FALSE(t.offer(3, {1}, 1'100).reject) << cache;   // 101,100: within the bonus
        }
        {   // an in-pool descendant: A has 23 children; x arrives after its own child
            Toy t(pl::CORE_LIMITS, cache);
            t.offer(1, {});
            for (int i = 0; i < 23; ++i)
                ASSERT_FALSE(t.offer(100 + i, {1}).reject) << i;
            ASSERT_FALSE(t.offer(201, {200}).reject);
            const auto v = t.offer(200, {1});   // A would hold 26
            EXPECT_TRUE(v.reject) << cache;
            EXPECT_EQ(v.side, Side::ancestor) << cache;
        }
        // Its size: A with 24 children takes a 25th of 10,000, not 10,001.
        auto size_edge = [&](uint64_t vx) {
            Toy t(pl::CORE_LIMITS, cache);
            t.offer(1, {});
            for (int i = 0; i < 24; ++i)
                EXPECT_FALSE(t.offer(100 + i, {1}).reject) << i;
            return t.offer(200, {1}, vx);
        };
        EXPECT_FALSE(size_edge(10'000).reject) << cache;
        EXPECT_TRUE(size_edge(10'001).reject) << cache;
        // Its bonus: A (30,000) has children of 40,000 and 31,000 (101,000)
        // and takes x1 (5,000) on it; x2 of 5,000 makes 111,000, of 5,001 not.
        auto bonus_edge = [&](uint64_t x2) {
            Toy t(pl::CORE_LIMITS, cache);
            t.offer(1, {}, 30'000);
            EXPECT_FALSE(t.offer(2, {1}, 40'000).reject);
            EXPECT_FALSE(t.offer(3, {1}, 31'000).reject);
            EXPECT_FALSE(t.offer(4, {1}, 5'000).reject);
            return t.offer(5, {1}, x2);
        };
        EXPECT_FALSE(bonus_edge(5'000).reject) << cache;
        const auto over = bonus_edge(5'001);
        EXPECT_TRUE(over.reject) << cache;
        EXPECT_EQ(over.vsize, 111'001u) << cache;
    }
}

// A descendant's ancestry at 25 and 26: c spends the late x (12 ancestors)
// and the tip of its own chain of 11 (admitted) or 12 (refused).
TEST(PackageLimits, ADescendantsAncestryAtItsEdge)
{
    for (bool cache : {false, true}) {
        auto run = [&](int q_links) {
            Toy t(pl::CORE_LIMITS, cache);
            for (int i = 1; i <= 12; ++i)
                EXPECT_FALSE(t.offer(i, link_to(i - 1)).reject);
            for (int i = 101; i < 101 + q_links; ++i)
                EXPECT_FALSE(t.offer(i, link_to(i > 101 ? i - 1 : 0)).reject);
            EXPECT_FALSE(t.offer(500, {13, 100 + q_links}).reject);   // c, x (13) missing
            return t.offer(13, {12});
        };
        EXPECT_FALSE(run(11).reject) << cache;   // c's ancestry: 11 + 12 + x + c = 25
        const auto v = run(12);
        EXPECT_TRUE(v.reject) << cache;
        EXPECT_EQ(v.side, Side::descendant) << cache;
        EXPECT_EQ(v.at, 500) << cache;
        EXPECT_EQ(v.count, 26u) << cache;
    }
}

// The same edge for an x without in-pool ancestors (c's ancestry is then c's
// own plus x): c spends the late x and the tip of its own chain of 23
// (admitted) or 24 (refused).
TEST(PackageLimits, AnUnparentedTxJoinsADescendantsAncestryAtItsEdge)
{
    for (bool cache : {false, true}) {
        auto run = [&](int q_links) {
            Toy t(pl::CORE_LIMITS, cache);
            for (int i = 101; i < 101 + q_links; ++i)
                EXPECT_FALSE(t.offer(i, link_to(i > 101 ? i - 1 : 0)).reject);
            EXPECT_FALSE(t.offer(500, {13, 100 + q_links}).reject);   // c, x (13) missing
            return t.offer(13, {});
        };
        EXPECT_FALSE(run(23).reject) << cache;   // c's ancestry: 23 + x + c = 25
        const auto v = run(24);
        EXPECT_TRUE(v.reject) << cache;
        EXPECT_EQ(v.side, Side::descendant) << cache;
        EXPECT_EQ(v.at, 500) << cache;
        EXPECT_EQ(v.count, 26u) << cache;
    }
}

// The counters give the walks' verdicts: a pseudo-random pool of 400 txs
// (up to three parents each, offered in a shuffled order, children before
// parents too) is judged alike walked and with the counters.
TEST(PackageLimits, TheCountersGiveTheWalksVerdicts)
{
    uint64_t seed = 0x9e3779b97f4a7c15ULL;
    auto next = [&]() {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        return static_cast<uint32_t>(seed >> 33);
    };
    struct Tx {
        int              id;
        std::vector<int> ps;
        uint64_t         vs;
    };
    std::vector<Tx> txs;
    for (int id = 1; id <= 400; ++id) {
        Tx t{id, {}, 100 + next() % 12'000};
        const uint32_t n = id > 1 ? next() % 4 : 0;
        for (uint32_t i = 0; i < n; ++i)
            t.ps.push_back(1 + static_cast<int>(next() % static_cast<uint32_t>(id - 1)));
        std::sort(t.ps.begin(), t.ps.end());
        t.ps.erase(std::unique(t.ps.begin(), t.ps.end()), t.ps.end());
        txs.push_back(t);
    }
    for (size_t i = txs.size() - 1; i > 0; --i)   // offered out of order: a local shuffle
        if (next() % 3 == 0)
            std::swap(txs[i], txs[i - 1 - next() % std::min<size_t>(i, 8)]);
    for (const auto& lim : {pl::CORE_LIMITS, pl::Limits{8, 30'000, 8, 30'000, 4'000}}) {
        Toy walked(lim, false), counted(lim, true);
        size_t refused = 0;
        for (const auto& t : txs) {
            const auto a = walked.offer(t.id, t.ps, t.vs);
            const auto b = counted.offer(t.id, t.ps, t.vs);
            ASSERT_EQ(a.reject, b.reject) << t.id;
            refused += a.reject ? 1 : 0;
            if (a.reject) {
                EXPECT_EQ(a.side, b.side) << t.id;
                EXPECT_EQ(a.at, b.at) << t.id;
            }
        }
        EXPECT_EQ(walked.pool, counted.pool);
        EXPECT_GT(refused, 0u) << "the limits were reached";
        EXPECT_LE(counted.work, walked.work);
    }
}

// A 1000-entry count-only bound: a chain of 1000 is admitted, its 1001st link
// is refused, and with the counters the work is each link's own ancestry
// only (sum of 0 .. 999, plus the refused link's 1000).
TEST(PackageLimits, ABoundedChainIsBuiltInLinearWork)
{
    const pl::Limits bound{1000, std::numeric_limits<uint64_t>::max(), 1000,
                           std::numeric_limits<uint64_t>::max(), 0};
    Toy t(bound, true);
    for (int i = 1; i <= 1000; ++i)
        ASSERT_FALSE(t.offer(i, link_to(i - 1)).reject) << i;
    const auto v = t.offer(1001, {1000});
    EXPECT_TRUE(v.reject);
    EXPECT_EQ(v.side, Side::self_ancestors);
    EXPECT_EQ(v.count, 1001u);
    EXPECT_LE(t.work, 500'500u);
    // Children of the root at the descendant bound: the root holds 999 links
    // below it; one more child is admitted at 1000 entries, the next refused.
    Toy r(bound, true);
    for (int i = 1; i <= 999; ++i)
        ASSERT_FALSE(r.offer(i, link_to(i - 1)).reject) << i;
    EXPECT_FALSE(r.offer(5000, {1}).reject);
    const auto w = r.offer(5001, {1});
    EXPECT_TRUE(w.reject);
    EXPECT_EQ(w.side, Side::ancestor);
    EXPECT_EQ(w.at, 1);
    EXPECT_EQ(w.count, 1001u);
}
