// SPDX-License-Identifier: AGPL-3.0-or-later
//
// The LTC paths that change the share chains change their generation()
// (sharechain.hpp), on the chain they change and only there:
//   * ShareTracker::add, both overloads (P2P receive, local shares, the store
//     load); a hash already held changes nothing;
//   * verified.add of a held share (attempt_verify, the store load's
//     known-verified pass);
//   * the clean pass's drop-tails step (ltc::drop_tails) on both chains, and a
//     pass with nothing to drop changes neither;
//   * the head GC's removal (verified.remove(h, false) then chain.remove(h));
//   * think()'s removal of a bad share held only by the main chain;
//   * verified.clear_unowned() (the tracker's destructor).

#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

#include <core/uint256.hpp>
#include <impl/ltc/clean_drop_tails.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_tracker.hpp>
#include <sharechain/test/random_forest.hpp>

namespace {

using forest_test::make_hash;
using forest_test::make_share;

constexpr uint32_t kBits = 0x1e0fffff;

uint256 H(uint64_t n) { return make_hash(0x6E4E, n); }

struct Gens {
    uint64_t chain, verified;
};

Gens gens(ltc::ShareTracker& t) { return {t.chain.generation(), t.verified.generation()}; }

// `n` shares on a missing parent, in both chains; returns hashes oldest first.
std::vector<uint256> verified_line(ltc::ShareTracker& t, uint64_t base, int n)
{
    std::vector<uint256> out;
    uint256 prev = H(base + 100000);
    for (int i = 0; i < n; ++i) {
        const uint256 h = H(base + static_cast<uint64_t>(i));
        t.add(make_share(h, prev, kBits));
        t.verified.add(t.chain.get_share(h));
        out.push_back(h);
        prev = h;
    }
    return out;
}

}  // namespace

TEST(LtcChainGenerationPaths, TrackerAddChangesTheMainChainOnly)
{
    ltc::ShareTracker t;
    Gens g = gens(t);

    t.add(make_share(H(1), H(100), kBits));          // add(ShareType)
    Gens n = gens(t);
    EXPECT_NE(n.chain, g.chain);
    EXPECT_EQ(n.verified, g.verified);
    g = n;

    auto* raw = new ltc::MergedMiningShare();        // add(ShareT*)
    raw->m_hash = H(2);
    raw->m_prev_hash = H(1);
    raw->m_bits = kBits;
    raw->m_max_bits = kBits;
    raw->m_timestamp = 1700000000u;
    t.add(raw);
    n = gens(t);
    EXPECT_NE(n.chain, g.chain);
    EXPECT_EQ(n.verified, g.verified);
    g = n;

    // A hash already held: the tracker skips it.
    auto dup = make_share(H(2), H(1), kBits);
    t.add(dup);
    dup.destroy();
    n = gens(t);
    EXPECT_EQ(n.chain, g.chain);
    EXPECT_EQ(n.verified, g.verified);
}

TEST(LtcChainGenerationPaths, VerifiedAddChangesTheVerifiedChainOnly)
{
    ltc::ShareTracker t;
    t.add(make_share(H(1), H(100), kBits));
    t.add(make_share(H(2), H(1), kBits));
    Gens g = gens(t);
    // attempt_verify and the store load add a held share to the verified view.
    t.verified.add(t.chain.get_share(H(1)));
    Gens n = gens(t);
    EXPECT_EQ(n.chain, g.chain);
    EXPECT_NE(n.verified, g.verified);
    g = n;
    t.verified.add(t.chain.get_share(H(2)));
    n = gens(t);
    EXPECT_EQ(n.chain, g.chain);
    EXPECT_NE(n.verified, g.verified);
}

TEST(LtcChainGenerationPaths, DropTailsChangesBothChainsWhenItDrops)
{
    ltc::ShareTracker t;
    const auto line = verified_line(t, 0, 40);
    const ltc::SupersedeHint off;
    constexpr int32_t CL = 3;   // drops while every head is >= 2*CL+10 deep

    Gens g = gens(t);
    const auto r = ltc::drop_tails(t, off, CL, /*diag_log=*/false);
    ASSERT_GT(r.total_dropped, 0);
    Gens n = gens(t);
    EXPECT_NE(n.chain, g.chain);
    EXPECT_NE(n.verified, g.verified);
    EXPECT_EQ(t.chain.size(), 40u - static_cast<size_t>(r.total_dropped));
    g = n;

    // Nothing left to drop: neither changes.
    const auto r2 = ltc::drop_tails(t, off, CL, /*diag_log=*/false);
    EXPECT_EQ(r2.total_dropped, 0);
    n = gens(t);
    EXPECT_EQ(n.chain, g.chain);
    EXPECT_EQ(n.verified, g.verified);
    (void)line;
}

TEST(LtcChainGenerationPaths, HeadGcRemovalChangesBothChains)
{
    ltc::ShareTracker t;
    const auto line = verified_line(t, 0, 12);
    // A dead 2-share fork off the line, in both chains.
    t.add(make_share(H(500), line[4], kBits));
    t.verified.add(t.chain.get_share(H(500)));
    t.add(make_share(H(501), H(500), kBits));
    t.verified.add(t.chain.get_share(H(501)));

    // node.cpp clean_tracker, head GC: the verified view first (borrowed),
    // then the owning chain.
    Gens g = gens(t);
    ASSERT_TRUE(t.verified.contains(H(501)));
    ASSERT_TRUE(t.verified.remove(H(501), /*owns_data=*/false));
    ASSERT_TRUE(t.chain.remove(H(501)));
    Gens n = gens(t);
    EXPECT_NE(n.chain, g.chain);
    EXPECT_NE(n.verified, g.verified);
}

TEST(LtcChainGenerationPaths, BadShareRemovalChangesTheMainChainOnly)
{
    ltc::ShareTracker t;
    const auto line = verified_line(t, 0, 6);
    // An unverified child (think() Phase 1 removes such bads from the main chain).
    t.add(make_share(H(900), line.back(), kBits));
    Gens g = gens(t);
    ASSERT_FALSE(t.verified.contains(H(900)));
    ASSERT_TRUE(t.chain.remove(H(900)));
    Gens n = gens(t);
    EXPECT_NE(n.chain, g.chain);
    EXPECT_EQ(n.verified, g.verified);
}

TEST(LtcChainGenerationPaths, ClearUnownedChangesTheVerifiedChain)
{
    ltc::ShareTracker t;
    verified_line(t, 0, 5);
    Gens g = gens(t);
    t.verified.clear_unowned();   // what ~ShareTracker does
    Gens n = gens(t);
    EXPECT_EQ(n.chain, g.chain);
    EXPECT_NE(n.verified, g.verified);
    EXPECT_EQ(t.verified.size(), 0u);
}
