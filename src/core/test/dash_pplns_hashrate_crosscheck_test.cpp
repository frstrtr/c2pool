// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #2065 item 2: a DASH miner's /pplns hashrate against its stratum hashrate
// (rides core_test).
//
// One synthetic DASH window, one miner, N accepted stratum submissions at
// stratum difficulty d. A submission's achieved difficulty is d / u, u
// uniform on (0, 1] (the X11 hash is uniform below the stratum target). A
// submission whose achieved difficulty reaches the share target difficulty D
// is also a verified share.
//
//   stratum: d x 2^32 work per accepted submission (stratum_server.cpp
//            record_pseudoshare; p2pool-dash work.py:493
//            target_to_average_attempts(target)), / window.
//   /pplns : the per-miner hashrate ring, fed as c2pool-dash feeds it:
//            each verified share with its share TARGET difficulty
//            (dash/share_tracker.hpp:866 -> main_dash.cpp tracker hook ->
//            record_share_difficulty(D, miner, hash, update_best=false)), and
//            each accepted submission through the DASH stratum sink
//            dash::dashboard::record_stratum_best_share (Best Share legs
//            only).
//
// Both are read over the same 120 s window: the last /pplns/miner
// hashrate_series bucket (30 buckets of 3600 s / 30), and the stratum work
// / 120 s. The ring rate over the stratum rate is n_shares x D / (N x d).
//
// Values: N = 20000, d = 4096, D = 50 x d: 400 shares expected, relative
// standard deviation 1/sqrt(400) = 5 %. Tolerance 15 % (3 sigma). Fixed
// std::mt19937_64 seed.
//
// The sink lives in impl/dash/dashboard_best_share.hpp
// (qt/dash-display-fixes, c4fe76621 + 5eb47fece). Without that header the
// case is skipped.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <random>
#include <string>

#include <nlohmann/json.hpp>

#include <core/uint256.hpp>
#include <core/web_server.hpp>

#if __has_include(<impl/dash/dashboard_best_share.hpp>)
#include <impl/dash/dashboard_best_share.hpp>
#define C2POOL_TEST_HAVE_DASH_STRATUM_SINK 1
#endif

namespace {

using core::MiningInterface;

constexpr double kTwo32 = 4294967296.0;
constexpr int kSubmits = 20000;
constexpr double kStratumDiff = 4096.0;
constexpr double kShareDiff = 50.0 * kStratumDiff;
constexpr double kBucketSec = 120.0;      // HashrateRing: 3600 s / 30 buckets
constexpr double kTolerance = 0.15;
const char* const kMiner = "XsyntheticDashMinerAAAAAAAAAAAAAAA";
const char* const kNbits = "1925c3c4";

std::string hex64(uint64_t v)
{
    char buf[65];
    std::snprintf(buf, sizeof(buf), "%064llx", static_cast<unsigned long long>(v));
    return buf;
}

}  // namespace

TEST(DashPplnsHashrateCrossCheck, PplnsRateMatchesStratumRate)
{
#ifndef C2POOL_TEST_HAVE_DASH_STRATUM_SINK
    GTEST_SKIP() << "needs dash::dashboard::record_stratum_best_share "
                    "(impl/dash/dashboard_best_share.hpp, qt/dash-display-fixes)";
#else
    MiningInterface mi(/*testnet=*/false, nullptr, c2pool::address::Blockchain::DASH);
    // /pplns/miner answers for the miner.
    mi.set_current_payouts_fn([] { return nlohmann::json{{kMiner, 1.0}}; });

    std::mt19937_64 rng(2065);
    const double net_diff = MiningInterface::bits_hex_to_difficulty(kNbits);
    double stratum_work = 0.0;
    int shares = 0;
    for (int i = 0; i < kSubmits; ++i) {
        const double u = static_cast<double>((rng() >> 11) + 1) * 0x1.0p-53;   // (0, 1]
        const double achieved = kStratumDiff / u;
        stratum_work += kStratumDiff * kTwo32;
        uint256 pow_hash;
        pow_hash.SetHex(hex64(static_cast<uint64_t>(i) + 1));
        dash::dashboard::record_stratum_best_share(mi, achieved, kMiner, pow_hash, net_diff);
        if (achieved >= kShareDiff) {
            ++shares;
            mi.record_share_difficulty(kShareDiff, kMiner, hex64(0xa000000ULL + i),
                                       /*update_best=*/false);
        }
    }
    ASSERT_GT(shares, 0);
    ASSERT_LT(shares, 512) << "the ring keeps 512 samples per miner";

    const auto pm = mi.rest_pplns_miner(kMiner);
    ASSERT_FALSE(pm.contains("error")) << pm.dump();
    ASSERT_TRUE(pm.contains("hashrate_series")) << pm.dump();
    const auto& series = pm["hashrate_series"];
    ASSERT_EQ(series.size(), 30u);
    double others = 0.0;
    for (std::size_t k = 0; k + 1 < series.size(); ++k)
        others += series[k].value("hps", 0.0);
    ASSERT_EQ(others, 0.0) << "the whole window is in the last bucket: " << series.dump();

    const double pplns_rate = series.back().value("hps", 0.0);
    const double stratum_rate = stratum_work / kBucketSec;
    // The ring holds exactly the verified shares' target work.
    EXPECT_DOUBLE_EQ(pplns_rate, shares * kShareDiff * kTwo32 / kBucketSec);
    ASSERT_GT(stratum_rate, 0.0);
    const double ratio = pplns_rate / stratum_rate;
    EXPECT_NEAR(ratio, 1.0, kTolerance)
        << "/pplns " << pplns_rate << " H/s vs stratum " << stratum_rate << " H/s ("
        << shares << " shares of " << kSubmits << " submissions)";
#endif
}
