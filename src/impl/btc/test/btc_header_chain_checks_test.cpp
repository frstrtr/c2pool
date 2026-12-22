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

#include <core/leveldb_store.hpp>
#include <core/pack.hpp>

#include <cstdint>
#include <ctime>
#include <filesystem>
#include <string>
#include <vector>
#include <unistd.h>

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

TEST(BtcHeaderChainChecks, TargetRangeIsCheckedOnItsOwn)
{
    const auto p = easy_params(2016);
    uint256 low;
    low.SetHex("0000000000000000000000000000000000000000000000000000000000000001");
    EXPECT_TRUE(btc::coin::check_pow(low, kEasyBits, p.pow_limit));
    EXPECT_FALSE(btc::coin::check_pow(low, 0x2100ffffu, p.pow_limit)) << "above the pow limit";
    EXPECT_FALSE(btc::coin::check_pow(low, 0x04923456u, p.pow_limit)) << "negative";
    EXPECT_FALSE(btc::coin::check_pow(low, 0xff123456u, p.pow_limit)) << "overflow";
    EXPECT_FALSE(btc::coin::check_pow(low, 0u, p.pow_limit)) << "zero";

    // The first header on a checkpoint root: its nBits rule reads the root,
    // so only the range check stands between a target above the limit and
    // the chain.
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    const auto root = chain.tip();
    const auto over = make_header(root->block_hash, 1700000000, 0x2100ffffu);
    EXPECT_FALSE(chain.add_header(over));
    EXPECT_EQ(chain.height(), 0u);
}

namespace {
std::string temp_dir(const char* tag)
{
    return (std::filesystem::temp_directory_path() / (std::string(tag) + "_" + std::to_string(::getpid()))).string();
}

// A stored chain (interval 4): the root at 0 and heights 1..7, ten minutes
// apart; returns the branch for the rule.
Branch store_chain(const BTCChainParams& p, const std::string& dir)
{
    HeaderChain chain(p, dir);
    EXPECT_TRUE(chain.init());
    Branch b = start_branch(chain, p, 1700000000, kStartBits);
    for (uint32_t h = 2; h <= 7; ++h)
        EXPECT_TRUE(chain.add_header(b.extend(1700000000 + 600 * (h - 1))));
    return b;
}

std::string header_key(const uint256& hash)
{
    std::string k = "h";
    k.append(reinterpret_cast<const char*>(hash.data()), 32);
    return k;
}
} // namespace

TEST(BtcHeaderChainChecks, MissingOrMisplacedAncestorRefusesTheRetarget)
{
    // Height 8 retargets over heights 4..7. With height 5's stored entry
    // missing, or stored at another height, the rule cannot read its window:
    // the header is refused.
    const auto p = easy_params(4);
    for (int variant = 0; variant < 3; ++variant) {
        const auto dir = temp_dir("btc_hdr_gap");
        std::filesystem::remove_all(dir);
        Branch b = store_chain(p, dir);
        const IndexEntry h5 = b.entries[5 - 1];
        if (variant > 0) {
            core::LevelDBOptions o;
            core::LevelDBStore st(dir, o);
            ASSERT_TRUE(st.open());
            if (variant == 1) {
                ASSERT_TRUE(st.remove(header_key(h5.block_hash)));
            } else {
                IndexEntry moved = h5;
                moved.height = 9;
                auto packed = pack(btc::coin::IndexEntryDiskV1::from_entry(moved));
                std::vector<uint8_t> data(reinterpret_cast<const uint8_t*>(packed.data()),
                                          reinterpret_cast<const uint8_t*>(packed.data()) + packed.size());
                ASSERT_TRUE(st.put(header_key(h5.block_hash), data));
            }
        }
        HeaderChain chain(p, dir);
        ASSERT_TRUE(chain.init());
        ASSERT_EQ(chain.height(), 7u);
        const uint32_t tip_bits = b.entries.back().header.m_bits;
        const auto h8 = b.extend(1700000000 + 600 * 7);
        ASSERT_NE(h8.m_bits, tip_bits) << "the window retargets";
        if (variant == 0) {
            EXPECT_TRUE(chain.add_header(h8)) << "the whole window";
        } else {
            const char* what = variant == 1 ? "height 5 missing" : "height 5 stored at 9";
            EXPECT_FALSE(chain.add_header(h8)) << what;
            // Nor with the tip's nBits, what the rule falls back to without
            // its window: the missing ancestor itself refuses the header.
            const auto fallback = make_header(h8.m_previous_block, h8.m_timestamp, tip_bits, true, 3);
            EXPECT_FALSE(chain.add_header(fallback)) << what << ", the tip's nBits";
        }
        std::filesystem::remove_all(dir);
    }
}

TEST(BtcHeaderChainChecks, RetargetWindowBelowACheckpointRoot)
{
    // A chain seeded at a checkpoint at 101 (interval 4): the retarget at 104
    // reads height 100, below the root, so its nBits stand; height 105 follows
    // the rule.
    const auto p = easy_params(4, /*root_height=*/101);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    ASSERT_EQ(chain.height(), 101u);
    Branch b = start_branch(chain, p, 1700000000, kStartBits);   // 102
    ASSERT_TRUE(chain.add_header(b.extend(1700000600)));          // 103
    const auto h104 = make_header(b.entries.back().block_hash, 1700001200, 0x2000f00fu);
    EXPECT_TRUE(chain.add_header(h104)) << "the window starts below the root";
    IndexEntry e;
    e.header = h104;
    e.block_hash = btc::coin::block_hash(h104);
    e.height = 104;
    b.entries.push_back(e);
    const auto off = make_header(e.block_hash, 1700001800, kStartBits);
    EXPECT_FALSE(chain.add_header(off)) << "105 repeats 104's nBits";
    EXPECT_TRUE(chain.add_header(b.extend(1700001800)));
}

TEST(BtcHeaderChainChecks, MinimumDifficultyWalkOnTheSideBranch)
{
    // Minimum-difficulty rule (testnet), interval 4. The retarget at 4 reads
    // the root, so each branch picks its own nBits there: the main branch
    // keeps kStartBits, a side branch forked at 3 takes kSideBits. On the side
    // branch, a block at the minimum (late) and then a block close to it:
    // the rule walks back to the last block not at the minimum, the side
    // branch's height 4, not the main branch's.
    auto p = easy_params(4);
    p.allow_min_difficulty = true;
    constexpr uint32_t kSideBits = 0x2000f00fu;
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    const uint32_t t0 = 1700000000;
    Branch main_b = start_branch(chain, p, t0, kStartBits);          // 1
    ASSERT_TRUE(chain.add_header(main_b.extend(t0 + 600)));           // 2
    ASSERT_TRUE(chain.add_header(main_b.extend(t0 + 1200)));          // 3
    Branch side_b = main_b;                                           // fork at 3
    for (uint32_t h = 4; h <= 8; ++h)
        ASSERT_TRUE(chain.add_header(main_b.extend(t0 + 600 * (h - 1)))) << "main " << h;
    ASSERT_EQ(main_b.entries[4 - 1].header.m_bits, kStartBits);

    auto side_add = [&](uint32_t time, uint32_t bits) {
        const auto h = make_header(side_b.entries.back().block_hash, time, bits, true, 5);
        IndexEntry e;
        e.header = h;
        e.block_hash = btc::coin::block_hash(h);
        e.height = side_b.entries.back().height + 1;
        side_b.entries.push_back(e);
        return chain.add_header(h);
    };
    ASSERT_TRUE(side_add(t0 + 1800, kSideBits)) << "side 4 (reads the root)";
    ASSERT_TRUE(side_add(t0 + 1800 + 1300, kEasyBits)) << "side 5, late: at the minimum";
    ASSERT_EQ(chain.height(), 8u) << "the main branch is the best chain";
    const uint32_t t6 = t0 + 1800 + 1300 + 300;
    ASSERT_EQ(side_b.next_bits(t6), kSideBits);
    EXPECT_FALSE(chain.add_header(make_header(side_b.entries.back().block_hash, t6, kStartBits, true, 6)))
        << "the main branch's last non-minimum nBits";
    EXPECT_TRUE(chain.add_header(make_header(side_b.entries.back().block_hash, t6, kSideBits, true, 7)))
        << "the side branch's own";
}

// ── The tip age ────────────────────────────────────────────────────────────
// Synced while the tip is at most 24 h older than the clock and at most 2 h
// (MAX_FUTURE_BLOCK_TIME) ahead of it. The exact boundaries are read on a fixed
// clock; rows on the real clock sit at least 15 s from any boundary.
TEST(BtcHeaderChainChecks, TipAgeSyncedRule)
{
    const int64_t now = 1700000000;
    EXPECT_EQ(HeaderChain::MAX_FUTURE_BLOCK_TIME, 7200);
    EXPECT_TRUE(HeaderChain::tip_age_synced(now, now + 15)) << "15 s ahead";
    EXPECT_TRUE(HeaderChain::tip_age_synced(now, now + 2 * 60 * 60)) << "2 h ahead";
    EXPECT_TRUE(HeaderChain::tip_age_synced(now, now + 7200)) << "7200 s ahead";
    EXPECT_FALSE(HeaderChain::tip_age_synced(now, now + 7201)) << "7201 s ahead";
    EXPECT_FALSE(HeaderChain::tip_age_synced(now, now + 3 * 24 * 60 * 60)) << "3 days ahead";
    EXPECT_TRUE(HeaderChain::tip_age_synced(now, now)) << "0 s";
    EXPECT_TRUE(HeaderChain::tip_age_synced(now, now - 24 * 60 * 60)) << "24 h old";
    EXPECT_FALSE(HeaderChain::tip_age_synced(now, now - 24 * 60 * 60 - 1)) << "24 h + 1 s old";
}

TEST(BtcHeaderChainChecks, TipAheadOfTheClockIsSynced)
{
    const auto p = easy_params(2016);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    const auto now = static_cast<uint32_t>(std::time(nullptr));
    Branch b = start_branch(chain, p, now - 25 * 60 * 60);
    EXPECT_FALSE(chain.is_synced()) << "a tip 25 h old";
    ASSERT_TRUE(chain.add_header(b.extend(now + 15)));
    EXPECT_TRUE(chain.is_synced()) << "a tip 15 s ahead of the clock";
    ASSERT_TRUE(chain.add_header(b.extend(now + 7185)));
    EXPECT_TRUE(chain.is_synced()) << "a tip 7185 s ahead of the clock";
}

TEST(BtcHeaderChainChecks, TipBeyondTheFutureBoundIsNotSynced)
{
    const auto p = easy_params(2016);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    int64_t clock = 1700000000;
    chain.set_clock([&clock] { return clock; });
    Branch b = start_branch(chain, p, static_cast<uint32_t>(clock - 60));
    EXPECT_TRUE(chain.is_synced()) << "a tip 60 s old";
    ASSERT_TRUE(chain.add_header(b.extend(static_cast<uint32_t>(clock + 3600))));
    EXPECT_TRUE(chain.is_synced()) << "a tip 1 h ahead of the clock";
    clock -= 2 * 3600;
    EXPECT_FALSE(chain.is_synced()) << "the same tip, 3 h ahead of the clock";
}

// ── time-too-new ───────────────────────────────────────────────────────────
// A header at most MAX_FUTURE_BLOCK_TIME (7200 s) after the clock is admitted;
// one later is refused with nothing recorded, and taken once the clock reaches it.
TEST(BtcHeaderChainChecks, TimeTooNewRule)
{
    const auto p = easy_params(2016);
    const int64_t t0 = 1700000000;
    {
        HeaderChain chain(p);
        ASSERT_TRUE(chain.init());
        chain.set_clock([t0] { return t0; });
        Branch b = start_branch(chain, p, static_cast<uint32_t>(t0 - 600));
        EXPECT_TRUE(chain.add_header(b.extend(static_cast<uint32_t>(t0 + 7200)))) << "7200 s ahead";
    }
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    int64_t clock = t0;
    chain.set_clock([&clock] { return clock; });
    Branch b = start_branch(chain, p, static_cast<uint32_t>(t0 - 600));
    const uint32_t height = chain.height();
    const uint256 tip = chain.tip()->block_hash;
    const uint32_t t = static_cast<uint32_t>(t0 + 7201);
    const auto far = make_header(b.entries.back().block_hash, t, b.next_bits(t));
    EXPECT_FALSE(chain.add_header(far)) << "7201 s ahead";
    EXPECT_EQ(chain.height(), height);
    EXPECT_EQ(chain.tip()->block_hash, tip);
    EXPECT_FALSE(chain.has_header(btc::coin::block_hash(far))) << "nothing recorded";
    clock += 1;
    EXPECT_TRUE(chain.add_header(far)) << "the same header once the clock is 1 s later";
    EXPECT_EQ(chain.height(), height + 1);

    // The refusal is temporary on the batch path (the headers message path)
    // too: refused twice on the same clock with nothing recorded, then the
    // same header (same hash) is admitted as the tip once the clock moves on.
    HeaderChain batch(p);
    ASSERT_TRUE(batch.init());
    int64_t bclock = t0;
    batch.set_clock([&bclock] { return bclock; });
    Branch bb = start_branch(batch, p, static_cast<uint32_t>(t0 - 600));
    const auto later = make_header(bb.entries.back().block_hash, t, bb.next_bits(t));
    const uint256 later_hash = btc::coin::block_hash(later);
    EXPECT_EQ(batch.add_headers({later}), 0) << "refused on the batch path";
    EXPECT_EQ(batch.add_headers({later}), 0) << "refused again on the same clock";
    EXPECT_FALSE(batch.has_header(later_hash)) << "nothing recorded";
    bclock += 1;
    EXPECT_EQ(batch.add_headers({later}), 1) << "the same header once the clock is 1 s later";
    ASSERT_TRUE(batch.tip().has_value());
    EXPECT_EQ(batch.tip()->block_hash, later_hash) << "... as the tip";
}

TEST(BtcHeaderChainChecks, GenesisRootsCarryTheirHeaders)
{
    // Every network's fast-start root is its genesis block with its own header
    // (Bitcoin Core chainparams), which hashes to the pinned genesis hash.
    for (const auto& p : {BTCChainParams::mainnet(), BTCChainParams::testnet(), BTCChainParams::testnet4(),
                          BTCChainParams::regtest()}) {
        ASSERT_TRUE(p.fast_start_checkpoint.has_value());
        ASSERT_TRUE(p.fast_start_checkpoint->header.has_value());
        EXPECT_EQ(btc::coin::block_hash(*p.fast_start_checkpoint->header), p.genesis_hash);
        EXPECT_EQ(p.fast_start_checkpoint->hash, p.genesis_hash);
    }
    HeaderChain chain(BTCChainParams::regtest());
    ASSERT_TRUE(chain.init());
    const auto root = chain.tip();
    ASSERT_TRUE(root.has_value());
    EXPECT_EQ(root->header.m_bits, 0x207fffffu);
    EXPECT_EQ(root->header.m_timestamp, 1296688602u);
}

namespace {
// Easy params rooted at a mined header of ours, carried by the checkpoint.
BTCChainParams params_rooted_at(const BlockHeaderType& root, int64_t interval)
{
    auto p = easy_params(interval);
    p.fast_start_checkpoint = BTCChainParams::Checkpoint{0, btc::coin::block_hash(root), root};
    return p;
}
} // namespace

TEST(BtcHeaderChainChecks, RootWithItsHeaderIsRuleChecked)
{
    // A root with its header: the header on it repeats the root's nBits, and
    // the retarget whose window starts at the root reads the root's time.
    const uint32_t t0 = 1700000000;
    const auto root = make_header(uint256(), t0, kStartBits);
    const auto p = params_rooted_at(root, 4);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    ASSERT_EQ(chain.tip()->header.m_bits, kStartBits);
    EXPECT_FALSE(chain.add_header(make_header(btc::coin::block_hash(root), t0 + 600, kEasyBits)))
        << "the header on the root repeats its nBits";
    IndexEntry r;
    r.header = root;
    r.block_hash = btc::coin::block_hash(root);
    r.height = 0;
    Branch b{{r}, &p};
    for (uint32_t h = 1; h <= 3; ++h)
        ASSERT_TRUE(chain.add_header(b.extend(t0 + 300 * h))) << h;
    const uint32_t t4 = t0 + 1200;
    const uint32_t want = b.next_bits(t4);
    ASSERT_NE(want, kStartBits) << "a short window retargets";
    EXPECT_FALSE(chain.add_header(make_header(b.entries.back().block_hash, t4, kStartBits, true, 9)))
        << "the retarget at 4 reads the root's time";
    EXPECT_TRUE(chain.add_header(b.extend(t4)));
}

TEST(BtcHeaderChainChecks, PinnedHeaderMustHashToItsCheckpoint)
{
    // A checkpoint header that does not hash to the pinned hash is not
    // adopted: the root is a placeholder (its readers accepted, as before).
    const uint32_t t0 = 1700000000;
    const auto other = make_header(uint256(), t0, kStartBits);
    auto p = easy_params(4);
    p.fast_start_checkpoint->header = other;   // pinned hash is root_hash()
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    EXPECT_EQ(chain.tip()->block_hash, root_hash());
    EXPECT_EQ(chain.tip()->header.m_bits, 0u) << "no fields adopted";
    EXPECT_TRUE(chain.add_header(make_header(root_hash(), t0, kEasyBits)));
}

TEST(BtcHeaderChainChecks, StoredPlaceholderRootTakesItsHeader)
{
    // A store seeded before the root's header was pinned: on open with the
    // header pinned, the stored root takes its fields, and the rule reads them.
    const uint32_t t0 = 1700000000;
    const auto root = make_header(uint256(), t0, kStartBits);
    const auto with_header = params_rooted_at(root, 2016);
    auto placeholder = with_header;
    placeholder.fast_start_checkpoint->header.reset();
    const auto dir = temp_dir("btc_root_upgrade");
    std::filesystem::remove_all(dir);
    const uint256 rh = btc::coin::block_hash(root);
    {
        HeaderChain chain(placeholder, dir);
        ASSERT_TRUE(chain.init());
        EXPECT_EQ(chain.tip()->header.m_bits, 0u);
        EXPECT_TRUE(chain.add_header(make_header(rh, t0 + 600, kEasyBits, true, 1)))
            << "on a placeholder root its readers are accepted";
    }
    {
        HeaderChain chain(with_header, dir);
        ASSERT_TRUE(chain.init());
        EXPECT_FALSE(chain.add_header(make_header(rh, t0 + 600, kEasyBits, true, 2)))
            << "the stored root now has its nBits";
        EXPECT_TRUE(chain.add_header(make_header(rh, t0 + 600, kStartBits, true, 3)));
    }
    std::filesystem::remove_all(dir);
}

TEST(BtcHeaderChainChecks, CheckpointHeightRequiresItsBlock)
{
    const uint32_t t0 = 1700000000;
    auto p = easy_params(2016);
    HeaderChain probe(p);
    ASSERT_TRUE(probe.init());
    Branch b = start_branch(probe, p, t0);           // height 1 on the root
    const auto two = b.extend(t0 + 600, 1);          // the required block at 2
    p.checkpoints = {{2u, btc::coin::block_hash(two)}};
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    ASSERT_TRUE(chain.add_header(b.entries[0].header));
    EXPECT_FALSE(chain.add_header(make_header(b.entries[0].block_hash, t0 + 600, kEasyBits, true, 2)))
        << "another block at the checkpoint height";
    EXPECT_TRUE(chain.add_header(two));
}

TEST(BtcHeaderChainChecks, StoreRulesVersionClearsAnOldStore)
{
    auto p = easy_params(2016);
    const auto dir = temp_dir("btc_rules_store");
    std::filesystem::remove_all(dir);
    {
        HeaderChain chain(p, dir);
        ASSERT_TRUE(chain.init());
        Branch b = start_branch(chain, p, 1700000000);
        ASSERT_TRUE(chain.add_header(b.extend(1700000600)));
        ASSERT_EQ(chain.height(), 2u);
    }
    p.store_rules_version = 1;
    {
        HeaderChain chain(p, dir);
        ASSERT_TRUE(chain.init());
        EXPECT_EQ(chain.height(), 0u) << "the old store is cleared: the root again";
        start_branch(chain, p, 1700000000);
    }
    {
        HeaderChain chain(p, dir);
        ASSERT_TRUE(chain.init());
        EXPECT_EQ(chain.height(), 1u) << "a store under the version keeps its headers";
    }
    std::filesystem::remove_all(dir);
}

// ── time-too-old ───────────────────────────────────────────────────────────
// A header's nTime is above its parent's median time past: the median of the
// times of the parent and its 10 ancestors, read by parent links. Within 11
// headers above a checkpoint root the check is not applied.
namespace {
constexpr uint32_t kT0 = 1700000000;

// Heights 1..10 at kT0 + 6000 * k on `b`, then height 11 at kT0 + 60: the
// last height within 11 above the root. Height 12's window (heights 1..11)
// has the median kT0 + 30000.
void near_root_chain(HeaderChain& chain, Branch& b, const char* what)
{
    for (uint32_t k = b.entries.back().height + 1; k <= 10; ++k)
        ASSERT_TRUE(chain.add_header(b.extend(kT0 + 6000 * k))) << what << " height " << k;
    EXPECT_TRUE(chain.add_header(b.extend(kT0 + 60)))
        << what << ": height 11, below the median of the times above the root, is admitted";
    EXPECT_EQ(chain.height(), 11u) << what;
}

// Heights 1..12 at kT0 + 600 * k: height 13's window (heights 2..12) has the
// median kT0 + 4200.
Branch window_chain(HeaderChain& chain, const BTCChainParams& p)
{
    Branch b = start_branch(chain, p, kT0 + 600);
    for (uint32_t k = 2; k <= 12; ++k)
        EXPECT_TRUE(chain.add_header(b.extend(kT0 + 600 * k)));
    return b;
}
} // namespace

TEST(BtcHeaderChainChecks, TimeTooOldRule)
{
    const auto p = easy_params(2016);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    Branch b = start_branch(chain, p, kT0 + 6000);
    near_root_chain(chain, b, "checkpoint root");
    const uint256 parent = b.entries.back().block_hash;
    const uint32_t m = kT0 + 30000;
    const auto at_m = make_header(parent, m, b.next_bits(m));
    EXPECT_FALSE(chain.add_header(at_m)) << "height 12 at the median time past";
    EXPECT_EQ(chain.height(), 11u);
    EXPECT_FALSE(chain.has_header(btc::coin::block_hash(at_m))) << "nothing recorded";
    EXPECT_TRUE(chain.add_header(make_header(parent, m + 1, b.next_bits(m + 1)))) << "1 s above it";
    EXPECT_EQ(chain.height(), 12u);
}

TEST(BtcHeaderChainChecks, TimeTooOldNearARootWithHeaderFields)
{
    // A root stored with its header fields (genesis) is a root as well.
    auto p = easy_params(2016);
    p.fast_start_checkpoint.reset();
    const auto g = make_header(uint256(), kT0, kEasyBits);
    p.genesis_hash = btc::coin::block_hash(g);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    ASSERT_TRUE(chain.add_header(g));
    IndexEntry e0;
    e0.header = g;
    e0.block_hash = p.genesis_hash;
    e0.height = 0;
    Branch b{{e0}, &p};
    near_root_chain(chain, b, "genesis");
    const uint256 parent = b.entries.back().block_hash;
    EXPECT_FALSE(chain.add_header(make_header(parent, kT0 + 30000, b.next_bits(kT0 + 30000))))
        << "height 12 at the median time past";
    EXPECT_TRUE(chain.add_header(make_header(parent, kT0 + 30001, b.next_bits(kT0 + 30001))))
        << "1 s above it";
}

TEST(BtcHeaderChainChecks, TimeTooOldReadsTheHeadersOwnBranch)
{
    const auto p = easy_params(2016);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    Branch a = window_chain(chain, p);
    Branch side = a;
    for (uint32_t k = 13; k <= 23; ++k)
        ASSERT_TRUE(chain.add_header(a.extend(kT0 + 600 * k, 1)));
    for (uint32_t k = 13; k <= 23; ++k)
        ASSERT_TRUE(chain.add_header(side.extend(kT0 + 600 * k + 100000, 2)));
    ASSERT_EQ(chain.height(), 23u);
    ASSERT_TRUE(chain.has_header(a.entries.back().block_hash) && chain.has_header(side.entries.back().block_hash))
        << "both branches stored, one of them the tip";
    // Median time past: kT0 + 10800 on the first branch, kT0 + 110800 on the
    // other; whichever is the tip, each header is read against its own.
    const uint32_t t = kT0 + 600 * 18 + 1;
    EXPECT_TRUE(chain.add_header(make_header(a.entries.back().block_hash, t, a.next_bits(t), true, 3)))
        << "above the median time past of its own branch";
    EXPECT_FALSE(chain.add_header(make_header(side.entries.back().block_hash, t, side.next_bits(t), true, 4)))
        << "below the median time past of its own branch";
}

TEST(BtcHeaderChainChecks, TimeTooOldReadsAncestorsFromTheStore)
{
    // The window's ancestors are on disk, not in the cache: a chain stored,
    // closed and opened again.
    const auto p = easy_params(2016);
    const auto dir = temp_dir("btc_hdr_mtp");
    std::filesystem::remove_all(dir);
    Branch b = [&] {
        HeaderChain chain(p, dir);
        EXPECT_TRUE(chain.init());
        return window_chain(chain, p);
    }();
    {
        HeaderChain chain(p, dir);
        ASSERT_TRUE(chain.init());
        ASSERT_EQ(chain.height(), 12u);
        const uint256 parent = b.entries.back().block_hash;
        const uint32_t m = kT0 + 4200;
        EXPECT_FALSE(chain.add_header(make_header(parent, m, b.next_bits(m)))) << "at the median time past";
        EXPECT_TRUE(chain.add_header(make_header(parent, m + 1, b.next_bits(m + 1)))) << "1 s above it";
        EXPECT_EQ(chain.height(), 13u);
    }
    std::filesystem::remove_all(dir);
}

TEST(BtcHeaderChainChecks, TimeTooOldMissingWindowAncestorRefuses)
{
    // Height 13's window is heights 2..12; with height 5's stored entry
    // removed the window cannot be read and the header is refused.
    const auto p = easy_params(2016);
    const auto dir = temp_dir("btc_hdr_mtp_gap");
    std::filesystem::remove_all(dir);
    Branch b = [&] {
        HeaderChain chain(p, dir);
        EXPECT_TRUE(chain.init());
        return window_chain(chain, p);
    }();
    {
        core::LevelDBOptions o;
        core::LevelDBStore st(dir, o);
        ASSERT_TRUE(st.open());
        ASSERT_TRUE(st.remove(header_key(b.entries[5 - 1].block_hash)));
    }
    {
        HeaderChain chain(p, dir);
        ASSERT_TRUE(chain.init());
        ASSERT_EQ(chain.height(), 12u);
        const uint32_t t = kT0 + 600 * 13;
        EXPECT_FALSE(chain.add_header(make_header(b.entries.back().block_hash, t, b.next_bits(t))))
            << "height 5 missing";
        EXPECT_EQ(chain.height(), 12u);
    }
    std::filesystem::remove_all(dir);
}

// ---------------------------------------------------------------------------
// The work a chain of headers needs to be stored (core/coin/header_work_floor.hpp):
// the tip's total work less 144 of its blocks.
// ---------------------------------------------------------------------------
namespace {

constexpr uint32_t kWorkT0 = 1700000000;

// `n` headers on `b`'s last one, `spacing` seconds apart.
std::vector<BlockHeaderType> extend_by(Branch& b, size_t n, uint32_t salt = 0, uint32_t spacing = 600)
{
    std::vector<BlockHeaderType> out;
    for (size_t i = 0; i < n; ++i)
        out.push_back(b.extend(b.entries.back().header.m_timestamp + spacing, salt));
    return out;
}

// The first `n` entries of `b`.
Branch first_of(const Branch& b, size_t n)
{
    return Branch{{b.entries.begin(), b.entries.begin() + static_cast<std::ptrdiff_t>(n)}, b.params};
}

// `n` linked headers with the pow limit's nBits from `prev`.
std::vector<BlockHeaderType> easy_headers(uint256 prev, size_t n, uint32_t salt)
{
    std::vector<BlockHeaderType> out;
    for (size_t i = 0; i < n; ++i) {
        out.push_back(make_header(prev, kWorkT0 + 600 * static_cast<uint32_t>(i), kEasyBits, true, salt));
        prev = btc::coin::block_hash(out.back());
    }
    return out;
}

} // namespace

TEST(BtcHeaderChainWork, AChainWithTooLittleWorkIsNotStored)
{
    const auto p = easy_params(2016);
    const auto low = easy_headers(root_hash(), 100, 9);
    {
        // While the chain has little work itself, the headers are stored.
        HeaderChain fresh(p);
        ASSERT_TRUE(fresh.init());
        EXPECT_EQ(fresh.add_headers(low), 100);
        EXPECT_EQ(fresh.height(), 100u);
    }
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    Branch b = start_branch(chain, p, kWorkT0, kStartBits);
    ASSERT_EQ(chain.add_headers(extend_by(b, 299)), 299);
    ASSERT_EQ(chain.height(), 300u);
    const auto tip = chain.tip()->block_hash;

    EXPECT_EQ(chain.add_headers(low), 0) << "a message of them";
    for (const auto& h : low)
        EXPECT_FALSE(chain.has_header(btc::coin::block_hash(h)));
    EXPECT_FALSE(chain.add_header(low[0])) << "a single one";
    EXPECT_FALSE(chain.has_header(btc::coin::block_hash(low[0])));
    EXPECT_EQ(chain.tip()->block_hash, tip);

    // Headers the chain holds are no reason to refuse the ones after them.
    std::vector<BlockHeaderType> next;
    for (size_t i = 0; i < 10; ++i)
        next.push_back(b.entries[i].header);
    EXPECT_EQ(chain.add_headers(next), 0);
    next.clear();
    for (size_t i = 290; i < 300; ++i)
        next.push_back(b.entries[i].header);
    for (const auto& h : extend_by(b, 5))
        next.push_back(h);
    EXPECT_EQ(chain.add_headers(next), 5);
    EXPECT_EQ(chain.height(), 305u);
}

TEST(BtcHeaderChainWork, AChainSwitchOf144BlocksIsTakenHeaderByHeader)
{
    const auto p = easy_params(2016);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    Branch b = start_branch(chain, p, kWorkT0, kStartBits);
    ASSERT_EQ(chain.add_headers(extend_by(b, 299)), 299);

    Branch side = first_of(b, 300 - 144);
    for (const auto& h : extend_by(side, 145, 5))
        ASSERT_TRUE(chain.add_header(h));
    EXPECT_EQ(chain.height(), 301u);
    EXPECT_EQ(chain.tip()->block_hash, side.entries.back().block_hash);
}

TEST(BtcHeaderChainWork, ADeeperChainSwitchIsTakenInOneMessage)
{
    const auto p = easy_params(2016);
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    Branch b = start_branch(chain, p, kWorkT0, kStartBits);
    ASSERT_EQ(chain.add_headers(extend_by(b, 299)), 299);

    Branch side = first_of(b, 100);
    const auto headers = extend_by(side, 201, 5);
    EXPECT_FALSE(chain.add_header(headers[0])) << "one header, 199 blocks of work below the tip";
    EXPECT_EQ(chain.height(), 300u);
    EXPECT_EQ(chain.add_headers(headers), 201) << "the whole chain has more work than the tip";
    EXPECT_EQ(chain.height(), 301u);
    EXPECT_EQ(chain.tip()->block_hash, side.entries.back().block_hash);
}

TEST(BtcHeaderChainWork, AForkJustBelowARetarget)
{
    // Retargets at heights 160, 320 and 480, the tip at 490. A fork whose last
    // block before a retarget is late has a quarter of the difficulty after it.
    constexpr uint32_t kBits = 0x1f3fffffu;
    auto p = easy_params(160);
    p.target_spacing = 1;
    p.target_timespan = 160;
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    Branch b = start_branch(chain, p, kWorkT0, kBits);
    ASSERT_EQ(chain.add_headers(extend_by(b, 489, 0, 1)), 489);
    ASSERT_EQ(chain.height(), 490u);

    auto fork_below = [&](uint32_t retarget, uint32_t salt) {
        Branch f = first_of(b, retarget - 2);
        f.extend(f.entries.back().header.m_timestamp + 100000, salt);
        return f;
    };
    // 171 blocks below the tip: ten easier headers are far below its work.
    {
        Branch f = fork_below(320, 3);
        std::vector<BlockHeaderType> headers{f.entries.back().header};
        for (const auto& h : extend_by(f, 10, 3, 1))
            headers.push_back(h);
        ASSERT_LT(btc::coin::get_block_proof(headers.back().m_bits), btc::coin::get_block_proof(kBits));
        EXPECT_EQ(chain.add_headers(headers), 0);
    }
    // 11 blocks below it: within the 144, taken at the nBits the rule gives.
    {
        Branch f = fork_below(480, 4);
        ASSERT_TRUE(chain.add_header(f.entries.back().header));
        const uint32_t t = f.entries.back().header.m_timestamp + 1;
        const auto last = f.entries.back().block_hash;
        uint256 quarter;
        quarter.SetCompact(f.entries.back().header.m_bits);
        quarter <<= 2;
        ASSERT_EQ(f.next_bits(t), quarter.GetCompact());
        EXPECT_FALSE(chain.add_header(make_header(last, t, kEasyBits, true, 4)));
        EXPECT_TRUE(chain.add_header(f.extend(t, 4)));
    }
    EXPECT_EQ(chain.tip()->block_hash, b.entries.back().block_hash);
}

TEST(BtcHeaderChainWork, TheMinimumChainWorkCountsFromGenesis)
{
    // The mainnet value is pinned (Bitcoin Core kernel/chainparams.cpp:141).
    EXPECT_EQ(BTCChainParams::mainnet().minimum_chain_work.GetHex(),
              "000000000000000000000000000000000000000145ec036acc5ba740052af1a0");

    const auto low = easy_headers(root_hash(), 3, 9);
    for (const uint32_t root_height : {0u, 1000u}) {
        auto p = easy_params(2016, root_height);
        // 250 blocks' work.
        for (int i = 0; i < 250; ++i)
            p.minimum_chain_work = p.minimum_chain_work + btc::coin::get_block_proof(kStartBits);
        HeaderChain chain(p);
        ASSERT_TRUE(chain.init());
        Branch b = start_branch(chain, p, kWorkT0, kStartBits);
        ASSERT_EQ(chain.add_headers(extend_by(b, 199)), 199);
        // 200 blocks: below the minimum, a chain from genesis has no floor yet;
        // a chain from a later checkpoint has the tip's, less 144 blocks.
        EXPECT_EQ(chain.add_headers({low[0]}), root_height == 0 ? 1 : 0) << "root " << root_height;
        ASSERT_EQ(chain.add_headers(extend_by(b, 60)), 60);
        // 260 blocks: over the minimum.
        EXPECT_EQ(chain.add_headers(easy_headers(root_hash(), 1, 10)), 0) << "root " << root_height;
    }
}

TEST(BtcHeaderChainWork, AMinimumDifficultyNetworkHasNoFloor)
{
    auto p = easy_params(2016);
    p.allow_min_difficulty = true;
    HeaderChain chain(p);
    ASSERT_TRUE(chain.init());
    Branch b = start_branch(chain, p, kWorkT0, kStartBits);
    ASSERT_EQ(chain.add_headers(extend_by(b, 299)), 299);
    EXPECT_EQ(chain.add_headers(easy_headers(root_hash(), 1, 9)), 1);
    EXPECT_EQ(chain.height(), 300u);
}
