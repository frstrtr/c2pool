// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// node_share_stats.hpp KAT (rides share_test).
//
// node_shares: the counts of p2pool get_stale_counts (work.py:1152-1165
// @3c96a7935538) and the stale rate of its status line (main.py:667-669
// @3c96a7935538), from the stale ledger's tally:
//   - orphan / dead from the six tally inputs (DOA shares off the chain are
//     dead, not orphan); announced counts passed through;
//   - stale_rate = (orphan + dead) / total, null while total is 0;
//   - driven through LocalStaleLedger over a short chain: an own share that
//     lost the race is an orphan, a lost DOA share is dead.
// pplns_window: the V36 window and decay half-life:
//   - mainnet constants give 8,640 shares (36 h at 15 s) and 2,160 shares
//     (9 h); testnet 400 and 100;
//   - null below version 36, and without a window or a share period;
//   - the half-life shown is where the tracker's own V36 decay table
//     (DensePPLNSWindow, the table the payout walk reads) reaches one half.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <map>
#include <string>

#include <nlohmann/json.hpp>

#include <core/uint256.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/node_share_stats.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_tracker.hpp>
#include <impl/ltc/stale_report.hpp>

namespace {

using ltc::StaleInfo;
using ltc::mint::LocalStaleLedger;
using ltc::mint::StaleTally;
using ltc::mint::node_shares_json;
using ltc::mint::pplns_window_json;
using ltc::mint::v36_half_life_shares;

StaleTally tally(uint64_t mine, uint64_t mine_doa, uint64_t in_chain, uint64_t doa_in_chain,
                 uint64_t orphans_recorded, uint64_t doas_recorded)
{
    StaleTally t;
    t.my_shares = mine;
    t.my_doa_shares = mine_doa;
    t.my_shares_in_chain = in_chain;
    t.my_doa_shares_in_chain = doa_in_chain;
    t.orphans_recorded_in_chain = orphans_recorded;
    t.doas_recorded_in_chain = doas_recorded;
    return t;
}

// The three sharechain primitives the ledger reads, over a parent map.
class FakeChain {
public:
    void add(const uint256& h, const uint256& parent, int32_t height)
    {
        m_parent[h] = parent;
        m_height[h] = height;
    }
    bool contains(const uint256& h) const { return m_height.count(h) != 0; }
    int32_t get_acc_height(const uint256& h)
    {
        auto it = m_height.find(h);
        return it == m_height.end() ? 0 : it->second;
    }
    uint256 get_nth_parent_via_skip(const uint256& h, int32_t n) const
    {
        uint256 cur = h;
        for (int32_t i = 0; i < n; ++i) {
            auto it = m_parent.find(cur);
            if (it == m_parent.end()) return uint256();
            cur = it->second;
        }
        return cur;
    }
private:
    std::map<uint256, uint256> m_parent;
    std::map<uint256, int32_t> m_height;
};

uint256 H(uint64_t n)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(0x5e1f000000ULL + n));
    const std::string t(buf);
    uint256 v;
    v.SetHex(std::string(64 - t.size(), '0') + t);
    return v;
}

TEST(LtcNodeShareStats, NodeSharesAreTheOracleCounts)
{
    // 10 minted, 3 of them DOA; 6 on the chain, 1 of those DOA:
    // off the chain 4, of which DOA 2 -> orphan 2, dead 2.
    const auto j = node_shares_json(tally(10, 3, 6, 1, 2, 1));
    EXPECT_EQ(j.at("total").get<uint64_t>(), 10u);
    EXPECT_EQ(j.at("orphan").get<uint64_t>(), 2u);
    EXPECT_EQ(j.at("dead").get<uint64_t>(), 2u);
    EXPECT_EQ(j.at("orphan_announced").get<uint64_t>(), 2u);
    EXPECT_EQ(j.at("dead_announced").get<uint64_t>(), 1u);
    EXPECT_DOUBLE_EQ(j.at("stale_rate").get<double>(), 0.4);

    // Orphans only: dead stays 0 and the rate counts the orphans.
    const auto o = node_shares_json(tally(8, 0, 6, 0, 0, 0));
    EXPECT_EQ(o.at("orphan").get<uint64_t>(), 2u);
    EXPECT_EQ(o.at("dead").get<uint64_t>(), 0u);
    EXPECT_DOUBLE_EQ(o.at("stale_rate").get<double>(), 0.25);

    // DOA only: an off-chain DOA share is dead, not orphan.
    const auto d = node_shares_json(tally(4, 1, 3, 0, 0, 0));
    EXPECT_EQ(d.at("orphan").get<uint64_t>(), 0u);
    EXPECT_EQ(d.at("dead").get<uint64_t>(), 1u);
    EXPECT_DOUBLE_EQ(d.at("stale_rate").get<double>(), 0.25);
}

TEST(LtcNodeShareStats, NothingMintedHasNoRate)
{
    const auto j = node_shares_json(tally(0, 0, 0, 0, 0, 0));
    EXPECT_EQ(j.at("total").get<uint64_t>(), 0u);
    EXPECT_EQ(j.at("orphan").get<uint64_t>(), 0u);
    EXPECT_EQ(j.at("dead").get<uint64_t>(), 0u);
    ASSERT_TRUE(j.contains("stale_rate"));
    EXPECT_TRUE(j.at("stale_rate").is_null());
}

TEST(LtcNodeShareStats, LedgerDrivenOrphanAndDead)
{
    // g <- a1 (ours)
    //   <- b1 <- b2 (best) ; a3 (ours, DOA) on b1, beaten by b2
    FakeChain c;
    c.add(H(0), uint256(), 1);
    c.add(H(1), H(0), 2);   // a1 (ours)
    c.add(H(11), H(0), 2);  // b1
    c.add(H(3), H(11), 3);  // a3 (ours, DOA)
    c.add(H(12), H(11), 3); // b2
    c.add(H(13), H(12), 4); // b3, best
    LocalStaleLedger L;
    L.record_mint(H(1), /*doa=*/false, StaleInfo::none);
    L.record_mint(H(3), /*doa=*/true, StaleInfo::none);

    const auto j = node_shares_json(L.tally(c, H(13)));
    EXPECT_EQ(j.at("total").get<uint64_t>(), 2u);
    EXPECT_EQ(j.at("orphan").get<uint64_t>(), 1u) << "a1 lost to b1";
    EXPECT_EQ(j.at("dead").get<uint64_t>(), 1u) << "a3 was DOA and lost to b2";
    EXPECT_DOUBLE_EQ(j.at("stale_rate").get<double>(), 1.0);

    // With a1 on the best chain only the DOA share is stale.
    const auto k = node_shares_json(L.tally(c, H(1)));
    EXPECT_EQ(k.at("orphan").get<uint64_t>(), 0u);
    EXPECT_EQ(k.at("dead").get<uint64_t>(), 1u);
    EXPECT_DOUBLE_EQ(k.at("stale_rate").get<double>(), 0.5);
}

TEST(LtcNodeShareStats, PplnsWindowMainnetAndTestnet)
{
    using PC = ltc::PoolConfig;
    const auto m = pplns_window_json(36, PC::REAL_CHAIN_LENGTH, PC::CHAIN_LENGTH, PC::SHARE_PERIOD);
    ASSERT_TRUE(m.is_object());
    EXPECT_EQ(m.at("window_shares").get<uint32_t>(), 8640u);
    EXPECT_EQ(m.at("share_period").get<uint32_t>(), 15u);
    EXPECT_EQ(m.at("window_seconds").get<uint64_t>(), 129600u) << "36 h";
    EXPECT_EQ(m.at("half_life_shares").get<uint32_t>(), 2160u);
    EXPECT_EQ(m.at("half_life_seconds").get<uint64_t>(), 32400u) << "9 h";

    const auto t = pplns_window_json(36, PC::TESTNET_REAL_CHAIN_LENGTH, PC::TESTNET_CHAIN_LENGTH,
                                     PC::TESTNET_SHARE_PERIOD);
    ASSERT_TRUE(t.is_object());
    EXPECT_EQ(t.at("window_shares").get<uint32_t>(), 400u);
    EXPECT_EQ(t.at("half_life_shares").get<uint32_t>(), 100u);
    EXPECT_EQ(t.at("window_seconds").get<uint64_t>(), 1600u);

    EXPECT_TRUE(pplns_window_json(37, 8640, 8640, 15).is_object()) << "every version from 36";
}

TEST(LtcNodeShareStats, PplnsWindowOnlyFromVersion36)
{
    EXPECT_TRUE(pplns_window_json(35, 8640, 8640, 15).is_null()) << "V35: work-capped window, no decay";
    EXPECT_TRUE(pplns_window_json(0, 8640, 8640, 15).is_null()) << "no verified best share";
    EXPECT_TRUE(pplns_window_json(36, 0, 8640, 15).is_null()) << "no window";
    EXPECT_TRUE(pplns_window_json(36, 8640, 8640, 0).is_null()) << "no share period";
    EXPECT_EQ(v36_half_life_shares(3), 1u) << "at least one share";
}

TEST(LtcNodeShareStats, HalfLifeIsWhereThePayoutDecayHalves)
{
    using W = ltc::DensePPLNSWindow;
    const uint32_t window = ltc::PoolConfig::REAL_CHAIN_LENGTH;
    const uint32_t hl = v36_half_life_shares(ltc::PoolConfig::CHAIN_LENGTH);
    ASSERT_LT(2 * hl, window);
    W::init_decay_table(window);
    ASSERT_EQ(W::s_decay_table.size(), window);
    const double scale = static_cast<double>(W::DECAY_SCALE);
    EXPECT_NEAR(static_cast<double>(W::s_decay_table[hl]) / scale, 0.5, 1e-3);
    EXPECT_NEAR(static_cast<double>(W::s_decay_table[2 * hl]) / scale, 0.25, 1e-3);
}

} // namespace
