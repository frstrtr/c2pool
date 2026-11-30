// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// btc::coin::HeaderChain connect rules (Bitcoin Core pow.cpp / validation.cpp
// ContextualCheckBlockHeader):
//   - every header's hash meets its own nBits;
//   - the nBits rule reads the ancestors of the header's own branch;
//   - a header whose rule reads a checkpoint root (stored without its header
//     fields) is accepted; any other header follows the rule.
// Synthetic chains on easy-target params (small retarget interval), mined in
// the test. Folded into the allowlisted btc_share_test target.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/header_chain.hpp>

#include <cstdint>
#include <vector>

namespace {

using btc::coin::BlockHeaderType;
using btc::coin::BTCChainParams;
using btc::coin::HeaderChain;
using btc::coin::IndexEntry;

constexpr uint32_t kEasyBits = 0x207fffffu;    // the pow limit
constexpr uint32_t kStartBits = 0x1f7fffffu;   // 1/256 of it: a retarget can go either way

uint256 root_hash()
{
    uint256 h;
    h.SetHex("00000000000000000000000000000000000000000000000000000000000c0ffe");
    return h;
}

// Easy pow limit, retargeting on, no min-difficulty; `interval` blocks a
// retarget window; the chain seeded at a root of height `root_height`.
BTCChainParams easy_params(int64_t interval, uint32_t root_height = 0)
{
    BTCChainParams p = BTCChainParams::regtest();
    p.target_spacing = 600;
    p.target_timespan = 600 * interval;
    p.allow_min_difficulty = false;
    p.no_retargeting = false;
    p.pow_limit.SetHex("7fffff0000000000000000000000000000000000000000000000000000000000");
    p.fast_start_checkpoint = BTCChainParams::Checkpoint{root_height, root_hash()};
    return p;
}

// A header on `prev` at `time` with `bits`, its nonce searched until the hash
// meets the target (`meet`) or misses it (!`meet`).
BlockHeaderType make_header(const uint256& prev, uint32_t time, uint32_t bits, bool meet = true, uint32_t salt = 0)
{
    BlockHeaderType h;
    h.m_version = 0x20000000;
    h.m_previous_block = prev;
    h.m_merkle_root.SetHex("00000000000000000000000000000000000000000000000000000000000000aa");
    *h.m_merkle_root.begin() = static_cast<unsigned char>(salt);
    h.m_timestamp = time;
    h.m_bits = bits;
    uint256 target;
    target.SetCompact(bits);
    for (uint32_t n = 0; n < 1000000; ++n) {
        h.m_nonce = n;
        const bool ok = btc::coin::block_hash(h) <= target;
        if (ok == meet)
            return h;
    }
    ADD_FAILURE() << "no nonce found";
    return h;
}

// A branch of headers, kept as the rule sees it (entries by height).
struct Branch {
    std::vector<IndexEntry> entries;   // entries[i].height == base + i
    const BTCChainParams* params;

    uint32_t next_bits(uint32_t time) const
    {
        const IndexEntry& tip = entries.back();
        const uint32_t base = entries.front().height;
        return btc::coin::get_next_work_required(
            [this, base](uint32_t h) -> std::optional<IndexEntry> {
                if (h < base || h - base >= entries.size()) return std::nullopt;
                return entries[h - base];
            },
            tip.height, tip.header.m_bits, tip.header.m_timestamp, time, *params);
    }
    BlockHeaderType extend(uint32_t time, uint32_t salt = 0)
    {
        const auto h = make_header(entries.back().block_hash, time, next_bits(time), true, salt);
        IndexEntry e;
        e.header = h;
        e.block_hash = btc::coin::block_hash(h);
        e.height = entries.back().height + 1;
        entries.push_back(e);
        return h;
    }
};

// The chain's first real header after the root, and the branch for the rule.
Branch start_branch(HeaderChain& chain, const BTCChainParams& p, uint32_t t0, uint32_t bits = kEasyBits)
{
    const auto root = chain.tip();
    EXPECT_TRUE(root.has_value());
    const auto first = make_header(root->block_hash, t0, bits);
    EXPECT_TRUE(chain.add_header(first)) << "the first header on the root";
    IndexEntry e;
    e.header = first;
    e.block_hash = btc::coin::block_hash(first);
    e.height = root->height + 1;
    return Branch{{e}, &p};
}

} // namespace

TEST(BtcHeaderChainChecks, EveryHeaderIsProofChecked)
{
    const auto p = easy_params(2016);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    Branch b = start_branch(chain, p, 1700000000);
    for (uint32_t i = 1; i <= 5; ++i)
        ASSERT_TRUE(chain.add_header(b.extend(1700000000 + 600 * i)));
    const uint32_t tip_height = chain.height();
    // The reported peer tip paces the sync only.
    chain.set_peer_tip_height(tip_height + 1000000);
    const uint32_t t = 1700000000 + 600 * 6;
    const auto bits = b.next_bits(t);
    ASSERT_EQ(bits, kEasyBits) << "the header follows the nBits rule";
    const auto miss = make_header(b.entries.back().block_hash, t, bits, /*meet=*/false);
    EXPECT_FALSE(chain.add_header(miss)) << "a hash above its target is refused";
    EXPECT_EQ(chain.height(), tip_height);
    const auto meet = make_header(b.entries.back().block_hash, t, bits, /*meet=*/true);
    EXPECT_TRUE(chain.add_header(meet));
    EXPECT_EQ(chain.height(), tip_height + 1);
    // A target above the pow limit is refused even when the hash meets it.
    const auto over = make_header(chain.tip()->block_hash, t + 600, 0x2100ffffu);
    EXPECT_FALSE(chain.add_header(over));
}

TEST(BtcHeaderChainChecks, SideBranchJudgedOnItsOwnAncestors)
{
    // Interval 4: retargets at heights 4, 8, 12. The main branch (blocks 10
    // minutes apart) and a side branch forked at height 2 (blocks 20 minutes
    // apart) reach the retarget at height 8 with different windows (first
    // block: height 4 of each branch).
    const auto p = easy_params(4);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    const uint32_t t0 = 1700000000;
    Branch main_b = start_branch(chain, p, t0, kStartBits);     // height 1
    ASSERT_TRUE(chain.add_header(main_b.extend(t0 + 600)));     // height 2
    Branch side_b = main_b;                                     // fork at 2
    for (uint32_t h = 3; h <= 10; ++h)
        ASSERT_TRUE(chain.add_header(main_b.extend(t0 + 600 * (h - 1)))) << "main height " << h;
    for (uint32_t h = 3; h <= 7; ++h)
        ASSERT_TRUE(chain.add_header(side_b.extend(t0 + 600 + 1200 * (h - 2), /*salt=*/7)))
            << "side height " << h;
    ASSERT_EQ(chain.height(), 10u) << "the main branch is the best chain";

    // The side branch's retarget at height 8, on its own window ...
    const uint32_t t8 = t0 + 600 + 1200 * 6;
    const uint32_t own = side_b.next_bits(t8);
    // ... and as the main branch's window (its height-4 block) would give it.
    Branch mixed = side_b;
    mixed.entries[4 - 1] = main_b.entries[4 - 1];
    const uint32_t from_main = mixed.next_bits(t8);
    ASSERT_NE(own, from_main) << "the two windows give different nBits";

    const auto wrong = make_header(side_b.entries.back().block_hash, t8, from_main);
    EXPECT_FALSE(chain.add_header(wrong)) << "the main branch's window does not judge the side branch";
    const auto right = side_b.extend(t8, 7);
    EXPECT_EQ(right.m_bits, own);
    EXPECT_TRUE(chain.add_header(right)) << "the side branch's own window does";
}

TEST(BtcHeaderChainChecks, CheckpointRootTrustedOnlyWhereTheRuleReadsIt)
{
    // Interval 4, chain seeded at a root at height 0 (no header fields).
    const auto p = easy_params(4);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    const uint32_t t0 = 1700000000;
    // Height 1 reads the root (its parent): accepted on its own bits.
    Branch b = start_branch(chain, p, t0);
    for (uint32_t h = 2; h <= 3; ++h)
        ASSERT_TRUE(chain.add_header(b.extend(t0 + 600 * (h - 1))));
    // Height 4 is a retarget whose window starts at the root: the rule reads
    // the root, so the header's own nBits stand.
    const auto at4 = make_header(b.entries.back().block_hash, t0 + 600 * 3, 0x207000ffu);
    EXPECT_TRUE(chain.add_header(at4));
    IndexEntry e4;
    e4.header = at4;
    e4.block_hash = btc::coin::block_hash(at4);
    e4.height = 4;
    b.entries.push_back(e4);
    // Height 5 does not read the root: it must repeat its parent's nBits.
    const uint32_t t5 = t0 + 600 * 4;
    const auto off = make_header(b.entries.back().block_hash, t5, kEasyBits);
    ASSERT_NE(off.m_bits, b.next_bits(t5));
    EXPECT_FALSE(chain.add_header(off)) << "close to the root, the rule still applies";
    EXPECT_TRUE(chain.add_header(b.extend(t5)));

    // A dynamic checkpoint above the tip: the header on it reads the root,
    // the one after it does not.
    chain.set_dynamic_checkpoint(100, root_hash() + uint256::ONE);
    const auto cp = chain.tip();
    ASSERT_TRUE(cp.has_value());
    ASSERT_EQ(cp->height, 100u);
    const auto h101 = make_header(cp->block_hash, t0 + 600 * 100, kEasyBits);
    ASSERT_TRUE(chain.add_header(h101));
    const auto h102_off = make_header(btc::coin::block_hash(h101), t0 + 600 * 101, 0x207000ffu);
    EXPECT_FALSE(chain.add_header(h102_off)) << "the second header after a checkpoint follows the rule";
    const auto h102 = make_header(btc::coin::block_hash(h101), t0 + 600 * 101, kEasyBits);
    EXPECT_TRUE(chain.add_header(h102));
}
