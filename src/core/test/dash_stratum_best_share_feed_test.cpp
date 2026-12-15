// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// DASH stratum submit feed (dash::dashboard::record_stratum_best_share).
//
// Rules:
//   * an accepted stratum submission's ACHIEVED difficulty raises the Best
//     Share legs (round / session / all_time) with its miner, pow-hash and
//     the difficulty of the job's block bits;
//   * it does not reach the per-miner hashrate ring: /pplns/miner carries no
//     hashrate_hps and an all-zero hashrate_series for a miner fed only by
//     it;
//   * the ring rate is that of the verified-share TARGET feed alone,
//     difficulty x 2^32 / elapsed (elapsed >= 1 s), however many submissions
//     the miner's stratum session sends.
//
// KAT values: stratum difficulty 1e6, 1000 accepted submissions with
// achieved difficulty 1e6 / ((i + 0.5) / 1000); best = 2e9 (i = 0). One
// verified share at target 1e6 bounds the ring at 1e6 x 2^32 H/s.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdio>
#include <ctime>
#include <string>

#include <nlohmann/json.hpp>

#include <core/uint256.hpp>
#include <core/web_server.hpp>
#include <impl/dash/dashboard_best_share.hpp>

namespace {

using core::MiningInterface;
using c2pool::address::Blockchain;

constexpr double kStratumDiff = 1.0e6;
constexpr int kSubmits = 1000;
constexpr double kTwo32 = 4294967296.0;
const char* const kNbits = "1925c3c4";

double achieved(int i)
{
    return kStratumDiff / ((i + 0.5) / kSubmits);
}

uint256 pow_hash(int i)
{
    char buf[65];
    std::snprintf(buf, sizeof(buf), "%064x", i + 1);
    uint256 h;
    h.SetHex(buf);
    return h;
}

// A sharechain window holding one share of `addr`, so /pplns/miner answers
// for it.
void window_with(MiningInterface& mi, const std::string& addr)
{
    mi.set_sharechain_window_fn([addr]() {
        const nlohmann::json share = {{"h", "00000000000a1b2c"},
                                      {"t", static_cast<double>(std::time(nullptr))},
                                      {"m", addr}, {"V", 36}};
        return nlohmann::json{{"shares", nlohmann::json::array({share})}};
    });
}

// Feeds kSubmits accepted submissions for `miner`; returns the best one's index.
int feed_stratum(MiningInterface& mi, const std::string& miner)
{
    int best = 0;
    for (int i = 0; i < kSubmits; ++i) {
        dash::dashboard::record_stratum_best_share(mi, achieved(i), miner, pow_hash(i),
                                                   MiningInterface::bits_hex_to_difficulty(kNbits));
        if (achieved(i) > achieved(best)) best = i;
    }
    return best;
}

} // namespace

TEST(DashStratumBestShareFeed, RaisesTheBestShareLegs)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr, Blockchain::DASH);
    const std::string miner = "XdashStratumMinerA.rig1";
    const int best = feed_stratum(mi, miner);
    ASSERT_EQ(best, 0);
    const double job_diff = MiningInterface::bits_hex_to_difficulty(kNbits);
    ASSERT_GT(job_diff, 0.0);

    const auto bs = mi.rest_best_share();
    ASSERT_TRUE(bs.value("has_best_share", false));
    for (const char* leg : {"round", "session", "all_time"}) {
        ASSERT_TRUE(bs.contains(leg)) << leg;
        EXPECT_DOUBLE_EQ(bs[leg]["difficulty"].get<double>(), achieved(best)) << leg;
        EXPECT_EQ(bs[leg]["miner"].get<std::string>(), miner) << leg;
        EXPECT_EQ(bs[leg]["hash"].get<std::string>(), pow_hash(best).GetHex()) << leg;
        EXPECT_DOUBLE_EQ(bs[leg]["network_difficulty_at_share"].get<double>(), job_diff) << leg;
    }
    EXPECT_FALSE(bs.contains("merged"));
}

TEST(DashStratumBestShareFeed, DoesNotFeedTheHashrateRing)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr, Blockchain::DASH);
    const std::string miner = "XdashStratumMinerB";
    window_with(mi, miner);
    feed_stratum(mi, miner);

    const auto pm = mi.rest_pplns_miner(miner);
    EXPECT_FALSE(pm.contains("hashrate_hps"))
        << "achieved difficulty reached the ring: " << pm.dump();
    ASSERT_TRUE(pm.contains("hashrate_series"));
    for (const auto& p : pm["hashrate_series"])
        EXPECT_EQ(p.value("hps", -1.0), 0.0) << p.dump();
}

TEST(DashStratumBestShareFeed, RingRateIsTheShareTargetFeedAlone)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr, Blockchain::DASH);
    const std::string addr = "XdashPayoutAddrC";
    window_with(mi, addr);
    // The verified-share feed (ShareTracker::m_on_share_difficulty binding).
    mi.record_share_difficulty(kStratumDiff, addr, /*share_hash=*/"", /*update_best=*/false);
    feed_stratum(mi, addr);

    const auto pm = mi.rest_pplns_miner(addr);
    ASSERT_TRUE(pm.contains("hashrate_hps")) << pm.dump();
    const double hps = pm["hashrate_hps"].get<double>();
    EXPECT_GT(hps, 0.0);
    EXPECT_LE(hps, kStratumDiff * kTwo32)
        << "ring rate above one share target per second: " << hps;
}
