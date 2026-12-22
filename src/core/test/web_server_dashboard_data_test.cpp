// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Dashboard DATA honesty KATs — every case pins a defect measured on the two
// production DASH dashboards on 2026-08-05 (primary :8080 / reserve :8081, both on
// the same build):
//
//   * rows for OUR OWN accepted blocks h=2516911/2516914 rendered as junk on
//     the primary (miner="" subsidy=0 network_difficulty=0.0 luck=null) —
//     legacy-persisted rows blocked the attributed re-record forever;
//   * the reserve's rows carried luck=0.0/expected_time=0.0 because network
//     difficulty was read from a cache that only a dashboard poll refreshes,
//     and the luck-trend chart DREW those zeros;
//   * /local_stats said the miner share of a block was 53% when the ACCEPTED
//     coinbase of h=2516911 paid miners 25% — the DIP-0027 platform burn was
//     counted as miner money;
//   * best_share.all_time reset on restart (all_time == session after 36 min
//     of uptime);
//   * /global_stats last_block was a hardcoded 0 with 107 ledger rows on disk.
//
// All display-path; no consensus surface is reachable from anything here.

#include <gtest/gtest.h>

#include <core/web_server.hpp>
#include <core/uint256.hpp>
#include <core/donation.hpp>
#include <core/author_fee.hpp>
#include <btclibs/util/strencodings.h>

#include <cctype>
#include <cmath>
#include <atomic>
#include <map>
#include <memory>
#include <optional>
#include <cstdio>
#include <ctime>
#include <string>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <span>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

using core::MiningInterface;

namespace {

// A fresh directory for the files of one test in this process, removed at
// the end of the test: <gtest TempDir>/c2pool_dashboard_data_<test>_<token>,
// the token random per directory. Two processes running the same test (CTest
// -j, two jobs on one host) never share a file. Declared first in a test, so
// it outlives every MiningInterface that writes into it.
struct TestTmpDir {
    std::filesystem::path dir;
    TestTmpDir()
    {
        const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
        std::random_device rd;
        const uint64_t token = (static_cast<uint64_t>(rd()) << 32) ^ rd()
            ^ static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
        dir = std::filesystem::path(::testing::TempDir())
            / ("c2pool_dashboard_data_" + std::string(info ? info->name() : "test") + "_" + std::to_string(token));
        std::filesystem::create_directories(dir);
    }
    ~TestTmpDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    TestTmpDir(const TestTmpDir&) = delete;
    TestTmpDir& operator=(const TestTmpDir&) = delete;
    std::string file(const std::string& name) const { return (dir / name).string(); }
};

nlohmann::json find_block(const nlohmann::json& arr, const std::string& hash)
{
    for (const auto& b : arr)
        if (b.contains("hash") && b["hash"].get<std::string>() == hash)
            return b;
    return nlohmann::json(nullptr);
}

// The winning share's difficulty in the fixtures that run a pool of 2^32 H/s.
// It has to be one such a pool could mine: a share's difficulty bounds its
// pool's rate from below (core::luck::rate_at_find_plausible -- a rate
// recorded "at find" under that bound is some node's own stratum rate, not
// the pool's), and the 240228 a real DASH share carries belongs to a pool of
// ~5e13 H/s.
constexpr double kShareDifficulty = 240.0;

// Wire a live coin template the way main_dash does: netdiff 1.0 and a pool
// hashrate of exactly 2^32 H/s make expected_time == 1 s, so the luck
// arithmetic is checkable by eye. (MiningInterface is neither movable nor
// copyable — mutexes/atomics — so this configures in place.)
void wire_dash_template(MiningInterface& mi)
{
    mi.set_coin_work_fn([]() {
        MiningInterface::CoinWorkInfo cw;
        cw.valid               = true;
        cw.network_difficulty  = 1.0;
        cw.coinbase_value_sat  = 177109977;   // the real h=2516911 total
        cw.payment_amount_sat  = 83044903;    // MN payee alone (legacy field)
        cw.payments_total_sat  = 132832482;   // MN payee + platform burn
        cw.burn_sat            = 49787579;    // the OP_RETURN burn
        cw.height              = 2516911;
        cw.template_age_sec    = 7;
        return cw;
    });
    mi.set_pool_hashrate_fn([]() { return 4294967296.0; });   // 2^32 H/s
}

// Block times of rows recorded as they are found: the live estimator is a
// block's rate at find only while the block is within
// MiningInterface::kLiveRateAtFindMaxLag of now.
uint64_t found_now(int64_t offset = 0)
{
    return static_cast<uint64_t>(static_cast<int64_t>(std::time(nullptr)) + offset);
}

} // namespace

// ═══════════════════════════════════════════════════════════════════════════
// 1. Luck / expected-time math, with the netdiff-at-find fallback
// ═══════════════════════════════════════════════════════════════════════════

// THE INCIDENT: both record paths passed a cached network difficulty that is
// only refreshed when somebody polls /local_stats, so blocks found before the
// first dashboard hit recorded netdiff=0 -> expected_time=0 -> luck=0, and
// the chart drew the zeros. The live template knows the real difficulty; the
// record path must ask it before accepting a zero.
TEST(DashboardData, LuckIsComputedFromTheLiveTemplateWhenTheCacheIsCold)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    wire_dash_template(mi);

    const std::string h1 =
        "3333333333333333333333333333333333333333333333333333333333333333";
    const std::string h2 =
        "4444444444444444444444444444444444444444444444444444444444444444";

    // NO dashboard poll has happened: the netdiff cache is cold (0), and the
    // caller passes 0 for both netdiff and pool hashrate — the exact call
    // shape of the DASH record sites after this fix.
    const uint64_t t1 = found_now(-2);
    mi.record_found_block(2516911, uint256S(h1), /*ts=*/t1, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h1,
                          /*network_difficulty=*/0.0,
                          /*share_difficulty=*/kShareDifficulty,
                          /*pool_hashrate=*/0.0, /*subsidy=*/0);
    // Second block 2 s later: expected_time = 1.0 * 2^32 / 2^32 = 1 s,
    // time_to_find = 2 s, luck = 50%.
    mi.record_found_block(2516914, uint256S(h2), /*ts=*/t1 + 2, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h2,
                          0.0, kShareDifficulty, 0.0, 0);

    auto blk = find_block(mi.rest_recent_blocks(), h2);
    ASSERT_TRUE(blk.is_object());

    ASSERT_TRUE(blk["network_difficulty"].is_number())
        << "netdiff must be recovered from the live template, not stored as 0";
    EXPECT_DOUBLE_EQ(blk["network_difficulty"].get<double>(), 1.0);
    ASSERT_TRUE(blk["expected_time"].is_number())
        << "expected_time = netdiff * 2^32 / pool_hashrate must be computable";
    EXPECT_DOUBLE_EQ(blk["expected_time"].get<double>(), 1.0);
    ASSERT_TRUE(blk["time_to_find"].is_number());
    EXPECT_DOUBLE_EQ(blk["time_to_find"].get<double>(), 2.0);
    ASSERT_TRUE(blk["luck"].is_number());
    EXPECT_DOUBLE_EQ(blk["luck"].get<double>(), 50.0);
    EXPECT_EQ(blk["luck_method"].get<std::string>(), "simple_avg");

    // Subsidy fallback: the caller passed 0 on the node's own chain, so the
    // template's coinbasevalue must have been recorded instead (row 2516914
    // showed subsidy=0 on the production node because the WebServer-held template is
    // empty on the embedded arm).
    EXPECT_EQ(blk["subsidy"].get<uint64_t>(), 177109977u);

    // Pool hashrate: 0 from the caller routes to the pool estimator.
    ASSERT_TRUE(blk["pool_hashrate_at_find"].is_number());
    EXPECT_DOUBLE_EQ(blk["pool_hashrate_at_find"].get<double>(), 4294967296.0);
}

// A luck that was not computed must never surface as a numeric 0 the chart
// will draw — 0% luck is a catastrophe claim, and the production chart made
// exactly that claim out of unmeasured rows.
//
// 2026-11-16, luck as effort (operator ruling): the FIRST block of a ledger
// has no predecessor, hence no time_to_find; it is effort 1.0 / luck 100 % by
// definition. A LATER block whose inputs cannot be had (no network
// difficulty: no template, no cache, no header) is null ("not computed").
TEST(DashboardData, UncomputedLuckIsNullNeverZero)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    const std::string h1 =
        "5555555555555555555555555555555555555555555555555555555555555555";
    const std::string h2 =
        "5555555555555555555555555555555555555555555555555555555555555556";
    mi.record_found_block(2516911, uint256S(h1), 1785955172, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h1,
                          0.0, kShareDifficulty, 0.0, 0);
    mi.record_found_block(2516914, uint256S(h2), 1785955174, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h2,
                          0.0, kShareDifficulty, 0.0, 0);

    auto arr = mi.rest_recent_blocks();
    auto first = find_block(arr, h1);
    ASSERT_TRUE(first.is_object());
    ASSERT_TRUE(first["luck"].is_number());
    EXPECT_DOUBLE_EQ(first["luck"].get<double>(), 100.0)
        << "a first block is one found for one expected, never 0";
    EXPECT_TRUE(first["time_to_find"].is_null());
    EXPECT_EQ(first["luck_method"].get<std::string>(), "first_block");

    auto second = find_block(arr, h2);
    ASSERT_TRUE(second.is_object());
    EXPECT_TRUE(second["luck"].is_null())
        << "no network difficulty was ever had; 0 is a fabricated measurement";
    EXPECT_TRUE(second["effort"].is_null());
    EXPECT_EQ(second["luck_method"].get<std::string>(), "netdiff_unavailable");

    // /luck_stats feeds the trend chart: same rule there.
    auto luck = mi.rest_luck_stats();
    ASSERT_EQ(luck["blocks"].size(), 2u);
    for (const auto& b : luck["blocks"]) {
        if (b["hash"].get<std::string>() == h2)
            EXPECT_TRUE(b["luck"].is_null())
                << "the trend chart must SKIP unmeasured rows, not draw them at 0";
        else
            EXPECT_DOUBLE_EQ(b["luck"].get<double>(), 100.0);
    }
    // The unmeasured round is left out of the pool's luck on both sides.
    EXPECT_EQ(luck["periods"]["all"]["k"].get<uint64_t>(), 1u);
    EXPECT_EQ(luck["periods"]["all"]["k_unmeasured"].get<uint64_t>(), 1u);
}

// ═══════════════════════════════════════════════════════════════════════════
// 2. Junk-row honesty + ENRICHMENT
// ═══════════════════════════════════════════════════════════════════════════

// THE INCIDENT: the primary's rows for our own blocks were persisted by an
// older binary as miner="" share="" subsidy=0, restored at startup, and the
// dedup's plain early-return then blocked the attributed re-record (the
// sharechain hook) forever. An attributed record must UPGRADE an
// unattributed row; nothing may downgrade.
TEST(DashboardData, AttributedRecordEnrichesAJunkRowInsteadOfBeingDropped)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    const std::string h =
        "6666666666666666666666666666666666666666666666666666666666666666";

    // The legacy junk row (what load_persisted restored on the primary).
    mi.record_found_block(2516911, uint256S(h), 1785955172, "DASH",
                          /*miner=*/"", /*share_hash=*/"",
                          0.0, 0.0, 0.0, 0);
    {
        auto blk = find_block(mi.rest_recent_blocks(), h);
        ASSERT_TRUE(blk.is_object());
        EXPECT_FALSE(blk["found_locally"].get<bool>());
        // Junk numerics are honest-absent, not zero-valued data.
        EXPECT_TRUE(blk["network_difficulty"].is_null());
        EXPECT_TRUE(blk["subsidy"].is_null());
        EXPECT_TRUE(blk["share_difficulty"].is_null());
        EXPECT_TRUE(blk["pool_hashrate_at_find"].is_null());
    }

    // The attributed record arrives (sharechain hook after restart).
    mi.record_found_block(2516911, uint256S(h), 1785955172, "DASH",
                          "XghFtkZ8W3vhEHejUBbD3n387hemVJ6Pt4", h,
                          47674323.0, 240228.0, 48896352084867.0, 177109977);

    auto arr = mi.rest_recent_blocks();
    int copies = 0;
    for (const auto& b : arr)
        if (b["hash"].get<std::string>() == h) ++copies;
    EXPECT_EQ(copies, 1) << "enrichment must upgrade in place, never duplicate";

    auto blk = find_block(arr, h);
    EXPECT_TRUE(blk["found_locally"].get<bool>())
        << "the junk row must have been upgraded by the attributed record";
    EXPECT_EQ(blk["miner"].get<std::string>(),
              "XghFtkZ8W3vhEHejUBbD3n387hemVJ6Pt4");
    EXPECT_DOUBLE_EQ(blk["network_difficulty"].get<double>(), 47674323.0);
    EXPECT_EQ(blk["subsidy"].get<uint64_t>(), 177109977u);
}

TEST(DashboardData, AnAttributedRowIsNeverDowngraded)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    const std::string h =
        "7777777777777777777777777777777777777777777777777777777777777777";
    mi.record_found_block(2516911, uint256S(h), 1785955172, "DASH",
                          "XghFtkZ8W3vhEHejUBbD3n387hemVJ6Pt4", h,
                          47674323.0, 240228.0, 1.0, 177109977);
    // A later unattributed record for the same block (relay echo).
    mi.record_found_block(2516911, uint256S(h), 1785955999, "DASH",
                          "", "", 0.0, 0.0, 0.0, 0);

    auto blk = find_block(mi.rest_recent_blocks(), h);
    EXPECT_EQ(blk["miner"].get<std::string>(),
              "XghFtkZ8W3vhEHejUBbD3n387hemVJ6Pt4")
        << "an unattributed echo must not clobber real attribution";
    EXPECT_EQ(blk["ts"].get<uint64_t>(), 1785955172u);
}

// ═══════════════════════════════════════════════════════════════════════════
// 3. Block-value split — the ACCEPTED-coinbase truth
// ═══════════════════════════════════════════════════════════════════════════

// THE INCIDENT, in the exact numbers of our accepted h=2516911: coinbase
// total 1.77109977, MN payee 0.83044903, platform burn 0.49787579 => miners
// received 0.44277495 (25%). The card computed miner share as coinbasevalue
// minus the MN payee ALONE — 0.94065074 (53%) — silently counting the burn
// as miner money.
TEST(DashboardData, MinerShareSubtractsEveryProtocolOutputNotJustTheMnPayee)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    wire_dash_template(mi);
    auto stats = mi.rest_local_stats();

    EXPECT_NEAR(stats["block_value"].get<double>(), 1.77109977, 1e-9);
    // payments = MN payee + burn (payments_total_sat), NOT the MN payee alone.
    EXPECT_NEAR(stats["block_value_payments"].get<double>(), 1.32832482, 1e-9);
    EXPECT_NEAR(stats["block_value_burn"].get<double>(), 0.49787579, 1e-9);
    // gross miner share = the 25% the chain actually paid, not 53%.
    EXPECT_NEAR(stats["block_value_miner_gross"].get<double>(), 0.44277495, 1e-9);
    // The reconciliation identity #948 documented still holds.
    EXPECT_NEAR(stats["block_value_miner_gross"].get<double>()
                    + stats["block_value_payments"].get<double>(),
                stats["block_value"].get<double>(), 1e-9);
    // WHICH template, and how old: staleness is now visible instead of a
    // stale number rendering as current.
    EXPECT_EQ(stats["block_value_height"].get<uint64_t>(), 2516911u);
    EXPECT_EQ(stats["block_value_age_sec"].get<int64_t>(), 7);
}

// A producer that does NOT fill payments_total_sat (the LTC path) must keep
// byte-identical legacy behaviour: payments falls back to payment_amount_sat.
TEST(DashboardData, LegacyProducerWithoutPaymentsTotalIsUnchanged)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    mi.set_coin_work_fn([]() {
        MiningInterface::CoinWorkInfo cw;
        cw.valid              = true;
        cw.coinbase_value_sat = 100000000;
        cw.payment_amount_sat = 25000000;
        // payments_total_sat / burn_sat left 0 — legacy producer.
        return cw;
    });
    auto stats = mi.rest_local_stats();
    EXPECT_NEAR(stats["block_value_payments"].get<double>(), 0.25, 1e-12);
    EXPECT_NEAR(stats["block_value_miner_gross"].get<double>(), 0.75, 1e-12);
}

// ═══════════════════════════════════════════════════════════════════════════
// 4. Fee units say their own name
// ═══════════════════════════════════════════════════════════════════════════

// THE INCIDENT: /fee returned the bare string "1.0" and /local_stats carried
// fee=1.0 alongside donation_proportion=0.01 — two spellings of the same 1%
// in two different units, with nothing naming either unit.
//
// donation_percent / donation_proportion restated the node-owner fee until
// 2026-12-16; they are the AUTHOR fee now, as in p2pool (web.py:
// donation_proportion = donation_percentage/100): the donation field of
// this node's shares, 66/65535 for --give-author 0.1. The node-owner fee
// stays in fee / fee_percent.
TEST(DashboardData, FeeFieldsDeclareTheirUnits)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    mi.set_pool_fee_percent(1.0);
    mi.set_author_fee_percent(0.1);
    auto stats = mi.rest_local_stats();
    EXPECT_DOUBLE_EQ(stats["fee"].get<double>(), 1.0);            // legacy: percent
    EXPECT_DOUBLE_EQ(stats["fee_percent"].get<double>(), 1.0);    // named unit
    EXPECT_DOUBLE_EQ(stats["donation_percent"].get<double>(), 6600.0 / 65535.0);
    EXPECT_DOUBLE_EQ(stats["donation_proportion"].get<double>(), 66.0 / 65535.0);
    EXPECT_EQ(stats["fee_units"].get<std::string>(), "percent");
}

// ═══════════════════════════════════════════════════════════════════════════
// 5. last_block comes from the ledger, not a hardcoded 0
// ═══════════════════════════════════════════════════════════════════════════

TEST(DashboardData, GlobalStatsLastBlockReadsTheFoundBlockLedger)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    // Empty ledger: 0 is then the truth (no block ever found), ts is null.
    {
        auto gs = mi.rest_global_stats();
        EXPECT_EQ(gs["last_block"].get<uint64_t>(), 0u);
        EXPECT_TRUE(gs["last_block_ts"].is_null());
    }
    const std::string h =
        "8888888888888888888888888888888888888888888888888888888888888888";
    mi.record_found_block(2516911, uint256S(h), 1785955172, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h,
                          1.0, 1.0, 1.0, 1);
    auto gs = mi.rest_global_stats();
    EXPECT_EQ(gs["last_block"].get<uint64_t>(), 2516911u)
        << "both production nodes showed last_block=0 with 100+ rows on disk";
    EXPECT_EQ(gs["last_block_ts"].get<uint64_t>(), 1785955172u);
    // And the miners-count scope is stated, so 5-vs-33-rigs cannot again be
    // read as a bug: 5 counts pool-wide payout addresses, rigs are local
    // stratum workers, published separately.
    EXPECT_EQ(gs["unique_miners_scope"].get<std::string>(),
              "sharechain-payout-addresses-pool-wide");
    EXPECT_TRUE(gs.contains("local_workers"));
}

// last_block / last_block_ts are the height and time of the highest
// parent-chain row that /recent_blocks lists as main_chain (confirmed, or
// pending with no evidence against it), at a known height at or below the
// height the parent template builds when that height is known.
// /local_stats last_block_found is the same row's time. The ledger is the
// LTC node's of 2026-12-16: six confirmed blocks (3228375 the newest), two
// pending rows at 27588573 and 27272772, and a merged DOGE row; the template
// builds 3231071. Before: last_block 27588573 / 1792690954.
TEST(DashboardData, GlobalStatsLastBlockIsTheNewestParentBlockInRecentBlocks)
{
    using FB = MiningInterface::FoundBlock;
    using St = MiningInterface::BlockStatus;
    const std::string h3085349 = "e353fe7d65896bfeeab87efec46890ed8f67d5609fc1e365fb76162906075dee";
    const std::string h3160570 = "62ea7394b708fcb49cd2d1127c0734b5b2d605ea248ec8eea5f93665bb63afb2";
    const std::string h3204796 = "fdb03a27a5b288d9655ee17dd4d9112dcd815a9587db07a2b5b21b6be402255c";
    const std::string h3211872 = "84024db9063696eabf560504fa15737d6ab15a560441e5bab7fd51bd03571223";
    const std::string h3223422 = std::string(56, '0') + "03223422";
    const std::string h3228375 = std::string(56, '0') + "03228375";
    const std::string h27588573 = "f11e7c6c88ac3c37cb593086a6f4d666d7fc8101bd60265be8d24d17b367b72a";
    const std::string h27272772 = "521906df2ba641bf155313b2574a9196070e97fcdaa64d87c04257aded38e96d";
    const std::string hDoge = std::string(56, '0') + "06500000";
    const std::string h3228400 = std::string(56, '0') + "03228400";
    const std::string h3231071 = std::string(56, '0') + "03231071";

    auto row = [](uint64_t height, const std::string& hash, uint64_t ts, St status,
                  const std::string& chain = "LTC", const std::string& parent_hash = "") {
        FB b;
        b.height = height;
        b.hash = hash;
        b.ts = ts;
        b.status = status;
        b.chain = chain;
        b.parent_hash = parent_hash;
        if (status == St::confirmed) b.confirmations = 100;
        b.network_difficulty = 9.5e7;
        b.authorship = MiningInterface::BlockAuthorship::sharechain_peer;
        return b;
    };
    const std::vector<FB> on_disk = {
        row(3085349, h3085349, 1775491294, St::confirmed),
        row(3160570, h3160570, 1786832375, St::confirmed),
        row(3204796, h3204796, 1793436566, St::confirmed),
        row(3211872, h3211872, 1794498365, St::confirmed),
        row(3223422, h3223422, 1796292751, St::confirmed),
        row(3228375, h3228375, 1797035701, St::confirmed),
        row(27588573, h27588573, 1792690954, St::pending),
        row(27272772, h27272772, 1787831788, St::pending),
        row(6500000, hDoge, 1797035701, St::confirmed, "DOGE", h3228375),
    };

    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    // The parent template: it builds 3231071 (valid) or is not known.
    MiningInterface::CoinWorkInfo work;
    work.valid = true;
    work.height = 3231071;
    work.network_difficulty = 9.5e7;
    mi.set_coin_work_fn([&work]() { return work; });
    mi.set_found_block_persistence([](const FB&) { return true; },
                                   [&on_disk]() { return on_disk; });
    mi.load_persisted_found_blocks();

    // The highest height among the /recent_blocks rows with main_chain.
    auto recent_main_chain_max = [&mi]() {
        uint64_t best = 0;
        for (const auto& r : mi.rest_recent_blocks())
            if (r["main_chain"].get<bool>() && r["height"].get<uint64_t>() > best)
                best = r["height"].get<uint64_t>();
        return best;
    };
    auto expect_last = [&mi](uint64_t height, uint64_t ts, const char* phase) {
        const auto gs = mi.rest_global_stats();
        EXPECT_EQ(gs["last_block"].get<uint64_t>(), height) << phase;
        ASSERT_TRUE(gs["last_block_ts"].is_number()) << phase;
        EXPECT_EQ(gs["last_block_ts"].get<uint64_t>(), ts) << phase;
        const auto ls = mi.rest_local_stats();
        ASSERT_TRUE(ls["last_block_found"].is_number()) << phase;
        EXPECT_EQ(ls["last_block_found"].get<uint64_t>(), ts)
            << phase << ": /local_stats last_block_found is the same row";
    };

    // A. Right after a restart: no verdict has run, no row has evidence
    // against it; the template builds 3231071. The rows above it and the
    // merged DOGE row are not last_block.
    EXPECT_EQ(mi.rest_local_stats()["network_height"].get<uint64_t>(), 3231071u);
    expect_last(3228375, 1797035701, "A: template height 3231071");

    // B. The verdict lane has run: the header chain holds the six confirmed
    // blocks, spans 2026-04-01..2026-12-16, and does not hold the two
    // pending rows' hashes, so /recent_blocks lists them main_chain:false.
    // The template height is then not known (no bound).
    auto in_header_chain = [=](const std::string& h) {
        return h == h3085349 || h == h3160570 || h == h3204796 || h == h3211872
            || h == h3223422 || h == h3228375;
    };
    mi.set_block_field_lookups(
        [in_header_chain](const std::string& h) { return in_header_chain(h) ? 9.5e7 : 0.0; },
        [](const std::string&) { return uint32_t(0); });
    mi.set_block_chain_span_fn([] {
        return std::pair<uint64_t, uint64_t>{1775001600, 1797379200};
    });
    mi.set_block_verify_fn([](const std::string&) { return 0; });
    EXPECT_EQ(mi.run_block_verification_now(h27588573), 0);
    EXPECT_EQ(mi.run_block_verification_now(h27272772), 0);
    {
        const auto recent = mi.rest_recent_blocks();
        ASSERT_EQ(recent.size(), 8u) << "the merged DOGE row is not a /recent_blocks row";
        for (const auto& h : {h27588573, h27272772}) {
            const auto r = find_block(recent, h);
            ASSERT_TRUE(r.is_object()) << h;
            EXPECT_EQ(r["status"].get<std::string>(), "pending") << h;
            EXPECT_FALSE(r["main_chain"].get<bool>()) << h;
        }
    }
    work.valid = false;
    EXPECT_TRUE(mi.rest_local_stats()["network_height"].is_null());
    expect_last(3228375, 1797035701, "B: template height not known");
    EXPECT_EQ(mi.rest_global_stats()["last_block"].get<uint64_t>(), recent_main_chain_max())
        << "last_block is the highest /recent_blocks row with main_chain:true";

    // C1. A block at 3228400 is recorded and orphaned (the template builds
    // 3231071 again): not last_block.
    work.valid = true;
    mi.set_block_verify_fn([h3228400](const std::string& h) { return h == h3228400 ? -1 : 0; });
    mi.record_found_block(3228400, uint256S(h3228400), 1797039451, "LTC",
                          "", "", 9.5e7, 1.0, 1.0, 1);
    EXPECT_EQ(mi.run_block_verification_now(h3228400), -1);
    expect_last(3228375, 1797035701, "C1: orphaned 3228400");
    EXPECT_EQ(mi.rest_global_stats()["last_block"].get<uint64_t>(), recent_main_chain_max());

    // C2. A fresh block at 3231071, the template's own height, pending with
    // no evidence against it: last_block at once.
    mi.record_found_block(3231071, uint256S(h3231071), 1797440101, "LTC",
                          "", "", 9.5e7, 1.0, 1.0, 1);
    expect_last(3231071, 1797440101, "C2: pending 3231071 at the template height");
    EXPECT_EQ(mi.rest_global_stats()["last_block"].get<uint64_t>(), recent_main_chain_max());
}

// ═══════════════════════════════════════════════════════════════════════════
// 6. All-time best share survives a restart
// ═══════════════════════════════════════════════════════════════════════════

TEST(DashboardData, AllTimeBestShareSurvivesARestart)
{
    TestTmpDir tmp;
    const std::string log_path = tmp.file("c2pool_test_bestshare_statlog.json");
    std::remove(log_path.c_str());
    std::remove((log_path + ".best.json").c_str());

    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::DASH);
        mi.set_stat_log_path(log_path);
        mi.record_share_difficulty(268585.98,
                                   "XudUrCvNXLRwyJqnpdEvZC8Hd6DRAW81TV",
                                   "aa11");
        mi.save_stat_log();   // the 100 s tick / clean shutdown path
    }

    // "Restart": a fresh interface loading the same stat-log path.
    MiningInterface mi2(/*testnet=*/false, /*node=*/nullptr,
                        c2pool::address::Blockchain::DASH);
    mi2.set_stat_log_path(log_path);
    mi2.load_stat_log();

    auto stats = mi2.rest_local_stats();
    const auto& best = stats["best_share"];
    EXPECT_NEAR(best["all_time"]["difficulty"].get<double>(), 268585.98, 1e-6)
        << "the primary node showed all_time == session after 36 min of"
           " uptime: 'all time' reset on every restart";
    EXPECT_EQ(best["all_time"]["miner"].get<std::string>(),
              "XudUrCvNXLRwyJqnpdEvZC8Hd6DRAW81TV");
    EXPECT_EQ(best["all_time"]["hash"].get<std::string>(), "aa11");
    // Session is honestly per-process: the restarted node has seen nothing.
    EXPECT_DOUBLE_EQ(best["session"]["difficulty"].get<double>(), 0.0);

    std::remove(log_path.c_str());
    std::remove((log_path + ".best.json").c_str());
}

// A persisted record must only ever RAISE the in-memory one.
TEST(DashboardData, PersistedBestShareNeverLowersALiveRecord)
{
    TestTmpDir tmp;
    const std::string log_path = tmp.file("c2pool_test_bestshare_statlog2.json");
    std::remove(log_path.c_str());
    std::remove((log_path + ".best.json").c_str());
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::DASH);
        mi.set_stat_log_path(log_path);
        mi.record_share_difficulty(100.0, "Xlow", "bb22");
        mi.save_stat_log();
    }
    MiningInterface mi2(/*testnet=*/false, /*node=*/nullptr,
                        c2pool::address::Blockchain::DASH);
    mi2.set_stat_log_path(log_path);
    mi2.record_share_difficulty(500.0, "Xhigh", "cc33");   // before the load
    mi2.load_stat_log();
    auto stats = mi2.rest_local_stats();
    EXPECT_DOUBLE_EQ(stats["best_share"]["all_time"]["difficulty"].get<double>(),
                     500.0)
        << "loading a 100-difficulty record over a live 500 would erase the"
           " better share";
    std::remove(log_path.c_str());
    std::remove((log_path + ".best.json").c_str());
}

// ═══════════════════════════════════════════════════════════════════════════
// 7. The node-fee amount is readable WITHOUT knowing which coin this is
// ═══════════════════════════════════════════════════════════════════════════

// THE INCIDENT (live, 2026-08-06, DASH node, reserve instance): the Node Fee
// card showed "- DASH" — no amount. /local_stats on that node carried
//     node_fee_dash = 0.004240003478694174
//     node_fee_ltc  = ABSENT
// and dashboard.html:3228 read `local_stats.node_fee_ltc` unconditionally.
// d3.format('.4f')(undefined) renders nothing, so the card sat at "-" on a node
// that had computed the number correctly.
//
// There is exactly ONE shared web-static/dashboard.html for every coin, so the
// key it reads cannot be per-coin. This pins the coin-neutral `node_fee` on
// EVERY blockchain — a fix that only added `node_fee_bch`, say, would leave the
// next coin broken the same way.
//
// The coin-suffixed keys are pinned as UNCHANGED in the same test: they are the
// p2pool-compat surface, and the dashboard falls back to them so a newer page
// dropped on an older binary still renders.
namespace {

// Fee amount = miner_subsidy x fee% x (local hashrate / pool hashrate).
// 4.0 coins of miner subsidy (no protocol-payment lane), 1% fee, and
// 1000/4000 = a quarter of the pool -> 4.0 x 0.01 x 0.25 = 0.01 exactly, so
// the number is checkable by eye rather than merely "greater than zero".
constexpr double kExpectedNodeFee = 0.01;

void wire_fee_node(MiningInterface& mi)
{
    mi.set_coin_work_fn([]() {
        MiningInterface::CoinWorkInfo cw;
        cw.valid              = true;
        cw.coinbase_value_sat = 400000000;   // 4.0
        cw.height             = 1000000;
        return cw;
    });
    mi.set_pool_fee_percent(1.0);
    mi.set_stratum_hashrate_fn([]() { return 1000.0; });
    mi.set_pool_hashrate_fn([]()    { return 4000.0; });
}

} // namespace

TEST(DashboardData, NodeFeeAmountIsExposedUnderACoinNeutralKey)
{
    struct Case { c2pool::address::Blockchain chain; const char* legacy; };
    const Case cases[] = {
        {c2pool::address::Blockchain::DASH,     "node_fee_dash"},
        {c2pool::address::Blockchain::LITECOIN, "node_fee_ltc"},
        {c2pool::address::Blockchain::DOGECOIN, "node_fee_doge"},
        {c2pool::address::Blockchain::BITCOIN,  "node_fee_ltc"},
        {c2pool::address::Blockchain::DIGIBYTE, "node_fee_ltc"},
    };

    for (const auto& c : cases) {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr, c.chain);
        wire_fee_node(mi);
        auto stats = mi.rest_local_stats();

        // THE FIX: present on every coin, so the shared page needs no per-coin
        // knowledge to render the card.
        ASSERT_TRUE(stats.contains("node_fee"))
            << "no coin-neutral node_fee — the shared dashboard cannot read"
               " this coin's amount";
        EXPECT_DOUBLE_EQ(stats["node_fee"].get<double>(), kExpectedNodeFee);

        // The legacy key still carries the identical value (compat surface).
        ASSERT_TRUE(stats.contains(c.legacy));
        EXPECT_DOUBLE_EQ(stats[c.legacy].get<double>(),
                         stats["node_fee"].get<double>());
    }
}

// THE NEGATIVE CONTROL: this reproduces the shipped defect exactly. On DASH the
// key the dashboard actually read is absent, and reading it yields the
// undefined that formatted to nothing.
TEST(DashboardData, TheKeyTheDashboardUsedToReadIsAbsentOnDash)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    wire_fee_node(mi);
    auto stats = mi.rest_local_stats();

    EXPECT_FALSE(stats.contains("node_fee_ltc"))
        << "if DASH ever emits node_fee_ltc this test is stale — but the "
           "dashboard must still not depend on it";
    EXPECT_TRUE(stats.contains("node_fee_dash"));
    EXPECT_TRUE(stats.contains("node_fee"));

    // The dashboard's resolution order (node_fee -> node_fee_<symbol> ->
    // node_fee_ltc) transcribed: step 1 alone already answers.
    EXPECT_DOUBLE_EQ(stats["node_fee"].get<double>(),
                     stats["node_fee_dash"].get<double>());
}

// A node with no local miners owes no fee — and must say 0, not omit the key,
// so the card renders "0.0000" rather than falling back through the chain to
// some other coin's number.
TEST(DashboardData, NodeFeeIsZeroNotAbsentWhenNothingIsMiningLocally)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    mi.set_pool_fee_percent(1.0);
    mi.set_stratum_hashrate_fn([]() { return 0.0; });
    mi.set_pool_hashrate_fn([]()    { return 4000.0; });
    auto stats = mi.rest_local_stats();
    ASSERT_TRUE(stats.contains("node_fee"));
    EXPECT_DOUBLE_EQ(stats["node_fee"].get<double>(), 0.0);
}

// ═══════════════════════════════════════════════════════════════════════════
// 7b. The author fee has its own field, apart from the node-owner fee
// ═══════════════════════════════════════════════════════════════════════════

// Live (2026-12-16): every fee field of /local_stats was the node-owner fee
// (BTC --fee 0.1 --give-author 0: donation_percent 0.1), and no field carried
// the author fee at all, though every share commits it.
TEST(DashboardData, AuthorFeeHasItsOwnField)
{
    // (a) an author fee of 0.1% and no node-owner fee: 0.1% is committed as
    // round(65535 * 0.1 / 100) = 66, i.e. 66/65535 = 0.1007095...%.
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::LITECOIN);
        mi.set_pool_fee_percent(0.0);
        mi.set_author_fee_percent(0.1);
        auto stats = mi.rest_local_stats();
        ASSERT_TRUE(stats.contains("author_fee_percent"));
        EXPECT_NEAR(stats["author_fee_percent"].get<double>(), 6600.0 / 65535.0, 1e-12);
        EXPECT_NEAR(stats["donation_percent"].get<double>(), 6600.0 / 65535.0, 1e-12);
        EXPECT_NEAR(stats["donation_proportion"].get<double>(), 66.0 / 65535.0, 1e-14);
        EXPECT_DOUBLE_EQ(stats["fee"].get<double>(), 0.0);
        EXPECT_DOUBLE_EQ(stats["fee_percent"].get<double>(), 0.0);
    }
    // (b) a node-owner fee and no author fee (contabo BTC: --fee 0.1
    // --give-author 0): the author fee is 0, the node fee stays in fee.
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::BITCOIN);
        mi.set_pool_fee_percent(0.1);
        mi.set_author_fee_percent(0.0);
        auto stats = mi.rest_local_stats();
        ASSERT_TRUE(stats.contains("author_fee_percent"));
        EXPECT_NEAR(stats["author_fee_percent"].get<double>(), 0.0, 1e-12);
        EXPECT_NEAR(stats["donation_percent"].get<double>(), 0.0, 1e-12);
        EXPECT_NEAR(stats["donation_proportion"].get<double>(), 0.0, 1e-14);
        EXPECT_DOUBLE_EQ(stats["fee"].get<double>(), 0.1);
        EXPECT_DOUBLE_EQ(stats["fee_percent"].get<double>(), 0.1);
    }
    // (c) pool-wide: the donation output's share of the current PPLNS outputs
    // (LTC /current_payouts, 2026-12-16: 0.00630115 of 6.25674383).
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::LITECOIN);
        const auto donation = core::donation::get_donation_script(36);
        const std::string miner_hex = "76a914" + std::string(40, '1') + "88ac";
        const std::string donation_hex =
            HexStr(std::span<const unsigned char>(donation.data(), donation.size()));
        mi.set_donation_script(donation);
        // No outputs: no number.
        EXPECT_TRUE(mi.rest_global_stats()["pool_author_fee_percent"].is_null());
        mi.set_cached_pplns_outputs({{miner_hex, 625044268ULL}, {donation_hex, 630115ULL}});
        auto gs = mi.rest_global_stats();
        ASSERT_TRUE(gs["pool_author_fee_percent"].is_number());
        EXPECT_NEAR(gs["pool_author_fee_percent"].get<double>(), 0.1007097, 1e-6);
        EXPECT_NEAR(gs["pool_author_fee_percent"].get<double>(),
                    630115.0 * 100.0 / (625044268.0 + 630115.0), 1e-12);
        // The pre-V36 P2PK donation is matched by its key's P2PKH address,
        // the row /current_payouts shows it under.
        const auto p2pk = core::donation::get_donation_script(35);
        mi.set_donation_script(p2pk);
        mi.set_cached_pplns_outputs(
            {{miner_hex, 625044268ULL},
             {HexStr(std::span<const unsigned char>(p2pk.data(), p2pk.size())), 630115ULL}});
        EXPECT_NEAR(mi.rest_global_stats()["pool_author_fee_percent"].get<double>(),
                    630115.0 * 100.0 / (625044268.0 + 630115.0), 1e-12);
    }
    // No donation script to find among the outputs: unknown, not 0.
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::LITECOIN);
        mi.set_cached_pplns_outputs({{"76a914" + std::string(40, '1') + "88ac", 625044268ULL}});
        EXPECT_TRUE(mi.rest_global_stats()["pool_author_fee_percent"].is_null());
    }
}

// BTC, BCH and DGB with no --give-author: the shares' donation follows the
// version the node mints (core::author_fee_pct), so the author fee shown is
// asked at each read: 66/65535 while V35 shares are minted, 328/65535 from the
// first V36 share, with no restart. An explicit --give-author shows the same
// value at both versions. The function replaces set_author_fee_percent's.
TEST(DashboardData, AuthorFeeFollowsTheMintedShareVersion)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::BITCOIN);
    mi.set_author_fee_percent(2.5);   // overridden by the function below
    std::atomic<int64_t> minted{35};
    std::optional<double> give_author;   // unset: by share version
    mi.set_author_fee_percent_fn([&minted, &give_author]() {
        return core::author_fee_pct(give_author, minted.load());
    });
    const auto shown = [&mi]() { return mi.rest_local_stats(); };
    {
        auto stats = shown();
        EXPECT_NEAR(stats["author_fee_percent"].get<double>(), 6600.0 / 65535.0, 1e-12);
        EXPECT_NEAR(stats["donation_percent"].get<double>(), 6600.0 / 65535.0, 1e-12);
        EXPECT_NEAR(stats["donation_proportion"].get<double>(), 66.0 / 65535.0, 1e-14);
    }
    minted = 36;   // the first V36 share
    {
        auto stats = shown();
        EXPECT_NEAR(stats["author_fee_percent"].get<double>(), 32800.0 / 65535.0, 1e-12);
        EXPECT_NEAR(stats["donation_percent"].get<double>(), 32800.0 / 65535.0, 1e-12);
        EXPECT_NEAR(stats["donation_proportion"].get<double>(), 328.0 / 65535.0, 1e-14);
    }
    give_author = 0.3;   // --give-author 0.3: 197/65535 at both versions
    for (int64_t v : {int64_t(35), int64_t(36)}) {
        minted = v;
        EXPECT_NEAR(shown()["author_fee_percent"].get<double>(), 19700.0 / 65535.0, 1e-12) << v;
    }
}

namespace {

std::string slurp_squashed(const std::string& rel)
{
    std::ifstream f(std::string(C2POOL_SRC_ROOT) + "/" + rel, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    EXPECT_FALSE(text.empty()) << "cannot read " << rel;
    // Whitespace runs as one space, so a call split over lines matches.
    std::string out;
    bool ws = false;
    for (char c : text) {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') {
            ws = true;
            continue;
        }
        if (ws && !out.empty())
            out += ' ';
        ws = false;
        out += c;
    }
    return out;
}

std::size_t count_of(const std::string& hay, const std::string& needle)
{
    std::size_t n = 0;
    for (auto p = hay.find(needle); p != std::string::npos; p = hay.find(needle, p + needle.size()))
        ++n;
    return n;
}

} // namespace

// Every coin binary hands its web server the author fee its shares carry,
// and BCH / DGB the node-owner fee they arm (they showed fee 0 with --fee).
// BTC, BCH and DGB hand it as a function of the share version the node mints
// (their donation follows it with no --give-author).
// c2pool-bip110 without --bip110-sharechain pays --give-author to the
// --node-owner-address: author fee 0 there, and that part in the node fee;
// with no --node-owner-address nobody is paid a node fee.
TEST(DashboardData, EveryCoinMainWiresItsFeesIntoItsWebServer)
{
    struct Lane {
        const char* file;
        const char* after;     // the web server / its MiningInterface exists
        const char* author;    // the one author-fee call
        const char* pool_fee;  // the one node-owner-fee call (nullptr: wired before)
        const char* fee_rule;  // what the node-owner fee shown is (nullptr: the call says)
    };
    const Lane lanes[] = {
        {"c2pool/main_ltc.cpp", "core::WebServer web_server(",
         "web_server.get_mining_interface()->set_author_fee_percent(dev_donation);", nullptr, nullptr},
        {"c2pool/main_dash.cpp", "web_server = std::make_unique<core::WebServer>(",
         "web_server->get_mining_interface()->set_author_fee_percent(dev_donation);", nullptr, nullptr},
        {"c2pool/main_btc.cpp", "mi->set_pool_fee_percent(node_owner_fee);",
         "mi->set_author_fee_percent_fn([dev_donation, auto_ratchet]() { "
         "return core::author_fee_pct(dev_donation, auto_ratchet->mint_version_peek()); });",
         nullptr, nullptr},
        {"impl/bch/pool_entrypoint.hpp", "auto* mi = web_server->get_mining_interface();",
         "mi->set_author_fee_percent_fn([dev_donation, job_share_version]() { "
         "return core::author_fee_pct(dev_donation, job_share_version->load(std::memory_order_relaxed)); });",
         "mi->set_pool_fee_percent(armed_node_owner_fee);",
         "armed_node_owner_fee = node_owner_fee;"},
        {"c2pool/main_dgb.cpp", "auto* mi = web_server->get_mining_interface();",
         "mi->set_author_fee_percent_fn([give_author_pct, dgb_versions]() { "
         "return core::author_fee_pct(give_author_pct, dgb_versions->mint_version_peek()); });",
         "mi->set_pool_fee_percent(armed_node_owner_fee);",
         "armed_node_owner_fee = node_owner_fee;"},
        {"c2pool/main_bip110.cpp", "web_server->set_dashboard_dir(dashboard_dir);",
         "mi->set_author_fee_percent(sharechain_enabled ? share_donation * 100.0 / 65535.0 : 0.0);",
         "mi->set_pool_fee_percent(sharechain_enabled ? node_owner_fee_pct : (donation_address.empty() "
         "? 0.0 : node_owner_fee_pct + give_author_pct));",
         nullptr},
    };
    for (const auto& l : lanes) {
        const std::string m = slurp_squashed(l.file);
        const auto after = m.find(l.after);
        ASSERT_NE(after, std::string::npos) << l.file << ": " << l.after;
        EXPECT_EQ(count_of(m, "set_author_fee_percent(") + count_of(m, "set_author_fee_percent_fn("), 1u)
            << l.file;
        const auto author = m.find(l.author);
        ASSERT_NE(author, std::string::npos) << l.file << ": " << l.author;
        EXPECT_GT(author, after) << l.file << ": the author fee is set before its web server exists";
        if (l.pool_fee) {
            EXPECT_EQ(count_of(m, "set_pool_fee_percent("), 1u) << l.file;
            const auto pool_fee = m.find(l.pool_fee);
            ASSERT_NE(pool_fee, std::string::npos) << l.file << ": " << l.pool_fee;
            EXPECT_GT(pool_fee, after) << l.file;
            if (l.fee_rule) {
                const auto rule = m.find(l.fee_rule);
                ASSERT_NE(rule, std::string::npos) << l.file << ": " << l.fee_rule;
                EXPECT_EQ(count_of(m, l.fee_rule), 1u) << l.file;
            }
        }
    }
    // BCH / DGB: the fee shown is the one armed, set where the work source
    // arms it.
    for (const char* file : {"impl/bch/pool_entrypoint.hpp", "c2pool/main_dgb.cpp"}) {
        const std::string m = slurp_squashed(file);
        const auto armed = m.find("armed_node_owner_fee = node_owner_fee;");
        ASSERT_NE(armed, std::string::npos) << file;
        const auto arm = m.rfind("work_source->set_node_owner_fee(node_owner_fee,", armed);
        ASSERT_NE(arm, std::string::npos) << file;
        EXPECT_LT(armed - arm, 120u) << file << ": armed_node_owner_fee is set away from the arm";
        EXPECT_EQ(count_of(m, "double armed_node_owner_fee = 0.0;"), 1u) << file;
    }
    // BIP110's sharechain shares carry the --give-author donation: the
    // author fee shown is the share_donation both seams receive.
    const std::string wiring = slurp_squashed("impl/bip110/stratum/sharechain_wiring.hpp");
    EXPECT_NE(wiring.find("p.donation = donation; // the minted share carries the same"), std::string::npos);
    EXPECT_NE(wiring.find("/* donation */ donation, // the job's ref_hash committed to it"), std::string::npos);
    EXPECT_NE(slurp_squashed("c2pool/main_bip110.cpp")
                  .find("const uint16_t share_donation = core::donation_percent_to_u16(give_author_pct);"),
              std::string::npos);
    // Without --bip110-sharechain the donation script is the
    // --node-owner-address and --give-author is paid to it; the owner output
    // falls back to that script (no node-owner script is ever set), so with
    // no --node-owner-address there is none.
    const std::string bip110 = slurp_squashed("c2pool/main_bip110.cpp");
    EXPECT_EQ(count_of(bip110, "set_node_owner_script("), 0u);
    EXPECT_NE(slurp_squashed("impl/bip110/stratum/work_source.cpp")
                  .find("owner_script = !node_owner_script_.empty() ? node_owner_script_ : donation_script_;"),
              std::string::npos);
    const auto owner_don = bip110.find("auto donation_script = core::address_to_script(donation_address);");
    ASSERT_NE(owner_don, std::string::npos);
    EXPECT_NE(bip110.find("work_source->set_donation_script(donation_script);", owner_don), std::string::npos);
    EXPECT_NE(bip110.find("work_source->set_give_author_ppm(give_author_ppm);"), std::string::npos);
}

// ═══════════════════════════════════════════════════════════════════════════
// 8. block_value_payments only means "protocol outputs" where such a lane exists
// ═══════════════════════════════════════════════════════════════════════════

// The API sets block_value_payments == block_value on every non-DASH coin
// (there is no masternode/superblock lane to deduct), so the dashboard must
// gate the "− protocol" line on payments < block_value. Pinning the shape here
// keeps that front-end gate honest: if a coin ever starts reporting a real
// payments lane, the line appears on its own.
TEST(DashboardData, PaymentsEqualBlockValueWhereThereIsNoProtocolLane)
{
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::DASH);
        wire_dash_template(mi);
        auto stats = mi.rest_local_stats();
        // A genuine deduction: 1.77109977 total, 1.32832482 protocol outputs.
        EXPECT_LT(stats["block_value_payments"].get<double>(),
                  stats["block_value"].get<double>());
        EXPECT_GT(stats["block_value_burn"].get<double>(), 0.0);
    }
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::LITECOIN);
        mi.set_coin_work_fn([]() {
            MiningInterface::CoinWorkInfo cw;
            cw.valid              = true;
            cw.coinbase_value_sat = 671473381;
            cw.height             = 3000000;
            return cw;
        });
        auto stats = mi.rest_local_stats();
        EXPECT_DOUBLE_EQ(stats["block_value_payments"].get<double>(),
                         stats["block_value"].get<double>())
            << "the dashboard's protocol-lane gate keys on this equality";
        EXPECT_FALSE(stats.contains("block_value_burn"));
    }
}

// ── AUTHORSHIP: three states, and "unknown" is one of them ───────────────
//
// Block 2517979 (2026-08-07) read as ours by every check the log offered --
// our address in the coinbase, BLOCK CONFIRMED printed, confirmations=1 --
// and was found by another node on the sharechain. The coinbase cannot
// answer authorship on a p2pool sharechain: it pays every participant.
//
// The first cut of the fix used a bool defaulting to false. That is a
// two-valued answer to a three-valued question, and its default reads as a
// CLAIM -- every LTC/DGB/BTC/BCH block, whose call sites do not label, would
// have announced a sharechain peer as its finder. These tests pin the third
// state and the direction of the merge.
TEST(FoundBlockAuthorship, UnlabelledCallSiteStaysUnknownAndClaimsNothing)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    const std::string h =
        "5555555555555555555555555555555555555555555555555555555555555555";
    // The LTC/DGB/BTC/BCH call shape: no authorship argument at all.
    mi.record_found_block(2500000, uint256S(h), /*ts=*/1785955172, "LTC",
                          "LhY4example", h, 1000.0, 1.0, 0.0, 0);
    auto blk = find_block(mi.rest_recent_blocks(), h);
    ASSERT_TRUE(blk.is_object());
    EXPECT_EQ(blk["found_by"].get<std::string>(), "unknown")
        << "a lane that does not label must say unknown, never name a finder";
}

TEST(FoundBlockAuthorship, LabelledSitesReportTheFinderTheyKnow)
{
    // DASH rows on a DASH node: /recent_blocks lists this node's own chain
    // only (a merged child's rows go to /recent_merged_blocks).
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    const std::string hp =
        "6666666666666666666666666666666666666666666666666666666666666666";
    const std::string hl =
        "7777777777777777777777777777777777777777777777777777777777777777";
    mi.record_found_block(2517979, uint256S(hp), 1785955172, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", hp,
                          1000.0, 1.0, 0.0, 0,
                          MiningInterface::BlockAuthorship::sharechain_peer);
    mi.record_found_block(2517980, uint256S(hl), 1785955174, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", hl,
                          1000.0, 1.0, 0.0, 0,
                          MiningInterface::BlockAuthorship::this_node);
    auto blocks = mi.rest_recent_blocks();
    EXPECT_EQ(find_block(blocks, hp)["found_by"].get<std::string>(),
              "sharechain_peer");
    EXPECT_EQ(find_block(blocks, hl)["found_by"].get<std::string>(),
              "this_node");
}

TEST(FoundBlockAuthorship, EnrichmentRaisesAuthorshipAndNeverLowersIt)
{
    // DASH rows on a DASH node: /recent_blocks lists this node's own chain
    // only (a merged child's rows go to /recent_merged_blocks).
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    const std::string h =
        "8888888888888888888888888888888888888888888888888888888888888888";
    // The real ordering on DASH: the peer path sees the block on the
    // sharechain first, and our own dispatch enriches the SAME row after.
    // That second call is the one that knows we built it.
    mi.record_found_block(2517981, uint256S(h), 1785955172, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h,
                          1000.0, 1.0, 0.0, 0,
                          MiningInterface::BlockAuthorship::sharechain_peer);
    mi.record_found_block(2517981, uint256S(h), 1785955172, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h,
                          1000.0, 1.0, 0.0, 0,
                          MiningInterface::BlockAuthorship::this_node);
    EXPECT_EQ(find_block(mi.rest_recent_blocks(), h)["found_by"].get<std::string>(),
              "this_node");

    // And the reverse order must NOT demote it. An assignment-style merge
    // would; taking the max is why it cannot.
    const std::string h2 =
        "9999999999999999999999999999999999999999999999999999999999999999";
    mi.record_found_block(2517982, uint256S(h2), 1785955174, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h2,
                          1000.0, 1.0, 0.0, 0,
                          MiningInterface::BlockAuthorship::this_node);
    mi.record_found_block(2517982, uint256S(h2), 1785955174, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h2,
                          1000.0, 1.0, 0.0, 0,
                          MiningInterface::BlockAuthorship::sharechain_peer);
    EXPECT_EQ(find_block(mi.rest_recent_blocks(), h2)["found_by"].get<std::string>(),
              "this_node")
        << "a later, less informed call must not downgrade a known finder";
}

// ═══════════════════════════════════════════════════════════════════════════
// 8. G4: year-scale binned graph history (#159)
// ═══════════════════════════════════════════════════════════════════════════
//
// These extend the persistence round-trip (case 6) to the new <path>.views
// sidecar: a clean save/reload serves the long horizons from the bins, the
// pool_rates served dict keeps its exact {good,orphan,dead} shape with no
// leaked 'null' counter, and a missing / corrupt / truncated sidecar degrades
// to the flat fallback without ever crashing load or startup.

namespace {

// Poll until the binned views finish loading/seeding (background thread), with
// a generous bound so slow CI never flakes. Returns true if ready in time.
bool wait_views_ready(const MiningInterface& mi, int timeout_ms = 5000)
{
    for (int waited = 0; waited < timeout_ms; waited += 20) {
        if (mi.graph_views_ready()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return mi.graph_views_ready();
}

// The week view's bin width == 604800/300 == 2016 s; the flat path hardcodes
// 300.0 for d[2]. Reading the width tells us WHICH path served the request.
constexpr double kWeekBinWidth = 604800.0 / 300.0;  // 2016.0

}  // namespace

TEST(DashboardData, GraphViewsSidecarRoundTrip)
{
    TestTmpDir tmp;
    const std::string path = tmp.file("c2pool_test_g4_views.json");
    std::remove(path.c_str());
    std::remove((path + ".views").c_str());
    std::remove((path + ".best.json").c_str());

    {
        MiningInterface mi(false, nullptr, c2pool::address::Blockchain::DASH);
        mi.set_pool_hashrate_fn([]() { return 1234.0; });
        mi.set_stat_log_path(path);
        mi.load_stat_log();               // empty flat -> schema built + seeded
        ASSERT_TRUE(wait_views_ready(mi));
        for (int i = 0; i < 5; ++i) mi.update_stat_log();  // fan into the bins
        mi.save_stat_log();               // writes flat FIRST, then .views
    }

    // The sidecar exists on disk.
    { std::ifstream f(path + ".views"); ASSERT_TRUE(f.good()); }

    // Reload: a clean load must adopt the bins (no reseed) and serve week from
    // them — provable by the bin width in d[2].
    MiningInterface mi2(false, nullptr, c2pool::address::Blockchain::DASH);
    mi2.set_stat_log_path(path);
    mi2.load_stat_log();
    ASSERT_TRUE(wait_views_ready(mi2));

    auto week = mi2.rest_web_graph_data("pool_hash_rate", "last_week");
    ASSERT_TRUE(week.is_array());
    ASSERT_FALSE(week.empty());
    // The bin path's newest bin is partial, so its width is < the full 2016 s
    // bin width but is NEVER the flat path's hardcoded 300.0 — that difference
    // is the proof the request was answered from the bins.
    const double wk_w = week.back()[2].get<double>();
    EXPECT_NE(wk_w, 300.0) << "week must be served from the bins, not the flat 300s path";
    EXPECT_GT(wk_w, 0.0);
    EXPECT_LE(wk_w, kWeekBinWidth + 1e-6);

    // last_hour stays on the flat path (unchanged), width == 300.
    auto hour = mi2.rest_web_graph_data("pool_hash_rate", "last_hour");
    ASSERT_TRUE(hour.is_array());
    if (!hour.empty())
        EXPECT_NEAR(hour.back()[2].get<double>(), 300.0, 1e-6)
            << "last_hour must keep the flat path unchanged";

    std::remove(path.c_str());
    std::remove((path + ".views").c_str());
    std::remove((path + ".best.json").c_str());
}

// The served pool_rates dict keeps EXACTLY {good,orphan,dead}; the internal
// 'null' sample-counter key must never leak (dashboard.html sums d[1]['null']
// into DOA — review-mandated served-dict hygiene).
TEST(DashboardData, GraphViewsPoolRatesServedShapeHasNoNullKey)
{
    TestTmpDir tmp;
    const std::string path = tmp.file("c2pool_test_g4_poolrates.json");
    std::remove(path.c_str());
    std::remove((path + ".views").c_str());
    std::remove((path + ".best.json").c_str());

    MiningInterface mi(false, nullptr, c2pool::address::Blockchain::DASH);
    mi.set_pool_hashrate_fn([]() { return 5000.0; });
    mi.set_stat_log_path(path);
    mi.load_stat_log();
    ASSERT_TRUE(wait_views_ready(mi));
    for (int i = 0; i < 4; ++i) mi.update_stat_log();

    auto week = mi.rest_web_graph_data("pool_rates", "last_week");
    ASSERT_TRUE(week.is_array());
    ASSERT_FALSE(week.empty());
    const double wk_w = week.back()[2].get<double>();
    EXPECT_NE(wk_w, 300.0);            // from bins, not the flat 300s path
    EXPECT_LE(wk_w, kWeekBinWidth + 1e-6);
    const auto& val = week.back()[1];
    ASSERT_TRUE(val.is_object());
    EXPECT_TRUE(val.contains("good"));
    EXPECT_TRUE(val.contains("orphan"));
    EXPECT_TRUE(val.contains("dead"));
    EXPECT_FALSE(val.contains("null")) << "the sample-counter key must not leak";

    std::remove(path.c_str());
    std::remove((path + ".views").c_str());
    std::remove((path + ".best.json").c_str());
}

// A corrupt sidecar must NOT crash load_stat_log and must NOT block the flat
// file from loading; the node degrades to reseed-from-flat and keeps serving.
TEST(DashboardData, GraphViewsCorruptSidecarDegradesToFlatSeed)
{
    TestTmpDir tmp;
    const std::string path = tmp.file("c2pool_test_g4_corrupt.json");
    std::remove(path.c_str());
    std::remove((path + ".views").c_str());
    std::remove((path + ".best.json").c_str());

    // First, produce a valid flat log with a few entries.
    {
        MiningInterface mi(false, nullptr, c2pool::address::Blockchain::DASH);
        mi.set_pool_hashrate_fn([]() { return 42.0; });
        mi.set_stat_log_path(path);
        mi.load_stat_log();
        ASSERT_TRUE(wait_views_ready(mi));
        for (int i = 0; i < 3; ++i) mi.update_stat_log();
        mi.save_stat_log();
    }
    // Now corrupt the sidecar (valid flat file still present).
    { std::ofstream f(path + ".views", std::ios::trunc); f << "{ this is not json"; }

    MiningInterface mi2(false, nullptr, c2pool::address::Blockchain::DASH);
    mi2.set_stat_log_path(path);
    ASSERT_NO_THROW(mi2.load_stat_log());   // must not crash on the corrupt file
    ASSERT_TRUE(wait_views_ready(mi2));     // seeded from the flat log instead
    // Still serves week (from the reseeded bins).
    auto week = mi2.rest_web_graph_data("pool_hash_rate", "last_week");
    EXPECT_TRUE(week.is_array());

    std::remove(path.c_str());
    std::remove((path + ".views").c_str());
    std::remove((path + ".best.json").c_str());
}

// A truncated sidecar (partial JSON) is tolerated the same way; and a totally
// absent sidecar on an existing flat log is the ordinary upgrade path.
TEST(DashboardData, GraphViewsTruncatedAndMissingSidecarTolerated)
{
    TestTmpDir tmp;
    const std::string path = tmp.file("c2pool_test_g4_trunc.json");
    std::remove(path.c_str());
    std::remove((path + ".views").c_str());
    std::remove((path + ".best.json").c_str());

    {
        MiningInterface mi(false, nullptr, c2pool::address::Blockchain::DASH);
        mi.set_pool_hashrate_fn([]() { return 7.0; });
        mi.set_stat_log_path(path);
        mi.load_stat_log();
        ASSERT_TRUE(wait_views_ready(mi));
        for (int i = 0; i < 3; ++i) mi.update_stat_log();
        mi.save_stat_log();
    }
    // Truncate the sidecar to a partial object.
    {
        std::ifstream in(path + ".views");
        std::string s((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        std::ofstream out(path + ".views", std::ios::trunc);
        out << s.substr(0, s.size() / 2);   // half a JSON document
    }
    MiningInterface mi2(false, nullptr, c2pool::address::Blockchain::DASH);
    mi2.set_stat_log_path(path);
    ASSERT_NO_THROW(mi2.load_stat_log());
    EXPECT_TRUE(wait_views_ready(mi2));

    // Absent sidecar: the classic first-boot-after-upgrade path. The flat 31d
    // history seeds the week/month/year views.
    std::remove((path + ".views").c_str());
    MiningInterface mi3(false, nullptr, c2pool::address::Blockchain::DASH);
    mi3.set_stat_log_path(path);
    ASSERT_NO_THROW(mi3.load_stat_log());
    EXPECT_TRUE(wait_views_ready(mi3));
    auto year = mi3.rest_web_graph_data("pool_hash_rate", "last_year");
    EXPECT_TRUE(year.is_array());   // seeded from the flat log, serves

    std::remove(path.c_str());
    std::remove((path + ".views").c_str());
    std::remove((path + ".best.json").c_str());
}

// ═══════════════════════════════════════════════════════════════════════════
// 8. /recent_blocks oracle-parity residual fields (#57)
// ═══════════════════════════════════════════════════════════════════════════

// The dashboard's miner view (miner.html) reads block.explorer_url and
// block.block_reward directly, and other consumers expect the p2pool-dash
// oracle's luck-provenance shape. Those fields were absent from the backend
// until this change, so the links were dead and the reward column blank. The
// values must be honest: block_reward in whole coins alongside the raw-duff
// subsidy, a coin-generic explorer deep link, single-sample luck provenance,
// and a first-row pool luck aggregate that never claims an accurate method
// c2pool did not use.
TEST(DashboardData, RecentBlocksCarriesOracleParityResidualFields)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    wire_dash_template(mi);

    const std::string h1 =
        "1111111111111111111111111111111111111111111111111111111111111111";
    const std::string h2 =
        "2222222222222222222222222222222222222222222222222222222222222222";
    // Two blocks 2 s apart -> the newer row computes a luck (single-hashrate).
    const uint64_t t1 = found_now(-2);
    mi.record_found_block(2516911, uint256S(h1), t1, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h1,
                          0.0, kShareDifficulty, 0.0, 0);
    mi.record_found_block(2516914, uint256S(h2), t1 + 2, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h2,
                          0.0, kShareDifficulty, 0.0, 0);

    // As of the second block's own time, so the open round after it adds
    // nothing to the pool aggregate below.
    auto arr = mi.rest_recent_blocks_at(static_cast<double>(t1 + 2));
    auto blk = find_block(arr, h2);
    ASSERT_TRUE(blk.is_object());

    // block_reward: the template coinbasevalue (177109977 duff) in whole coins,
    // present ALONGSIDE the untouched integer subsidy.
    EXPECT_EQ(blk["subsidy"].get<uint64_t>(), 177109977u);
    ASSERT_TRUE(blk["block_reward"].is_number());
    EXPECT_DOUBLE_EQ(blk["block_reward"].get<double>(), 1.77109977);

    // explorer_url: coin-generic DASH-first-class block deep link.
    ASSERT_TRUE(blk["explorer_url"].is_string());
    EXPECT_EQ(blk["explorer_url"].get<std::string>(),
              "https://blockchair.com/dash/block/" + h2);

    // from_history: recorded live this session, so false (never persisted).
    ASSERT_TRUE(blk["from_history"].is_boolean());
    EXPECT_FALSE(blk["from_history"].get<bool>());

    // Single-sample luck provenance on a row that computed a luck.
    EXPECT_TRUE(blk["luck_approximate"].get<bool>());
    ASSERT_TRUE(blk["avg_hashrate_used"].is_number());
    EXPECT_DOUBLE_EQ(blk["avg_hashrate_used"].get<double>(), 4294967296.0);
    EXPECT_EQ(blk["hashrate_samples_used"].get<int>(), 1);
    ASSERT_TRUE(blk["avg_difficulty_used"].is_number());
    EXPECT_DOUBLE_EQ(blk["avg_difficulty_used"].get<double>(), 1.0);
    EXPECT_EQ(blk["diff_samples_used"].get<int>(), 1);

    // First-row pool luck aggregate: the array is newest-first, so arr[0] is
    // h2 and carries the summary keys. One measured luck (50%), classified
    // honestly as single_hashrate/approximate -- never accurate/simple_avg.
    // pool_avg_luck is blocks found over blocks expected (2026-11-16): the
    // first block is 1 found / 1 expected, the second 1 found / 2 expected,
    // so 2 / 3 -- not the mean of the per-block values.
    ASSERT_FALSE(arr.empty());
    const auto& agg = arr[0];
    ASSERT_TRUE(agg["pool_avg_luck"].is_number());
    EXPECT_NEAR(agg["pool_avg_luck"].get<double>(), 100.0 * 2.0 / 3.0, 1e-9);
    EXPECT_EQ(agg["blocks_for_luck"].get<uint64_t>(), 2u);
    EXPECT_EQ(agg["single_hashrate_luck_count"].get<uint64_t>(), 1u);
    EXPECT_EQ(agg["approximate_luck_count"].get<uint64_t>(), 1u);
    EXPECT_EQ(agg["accurate_luck_count"].get<uint64_t>(), 0u);
    EXPECT_EQ(agg["simple_avg_luck_count"].get<uint64_t>(), 0u);
    EXPECT_EQ(agg["time_weighted_luck_count"].get<uint64_t>(), 0u);
    EXPECT_TRUE(agg["luck_note"].is_string());
}

// Honest-null on the residual fields: an unmeasured row emits null, never a
// fabricated 0 or a dead link. A single first block has no MEASURED luck, so
// luck_approximate is null and no measured-luck counter moves; the pool
// aggregate counts it as one block found for one expected (2026-11-16).
TEST(DashboardData, RecentBlocksResidualFieldsHonorHonestNull)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    // NO template wired and caller passes 0 subsidy: reward is unmeasured.
    const std::string h =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    mi.record_found_block(2516911, uint256S(h), 1785955172, "DASH",
                          "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu", h,
                          0.0, 0.0, 0.0, 0);

    auto arr = mi.rest_recent_blocks();
    auto blk = find_block(arr, h);
    ASSERT_TRUE(blk.is_object());

    EXPECT_TRUE(blk["block_reward"].is_null())
        << "an unmeasured subsidy is null, never 0.0";
    EXPECT_TRUE(blk["luck_approximate"].is_null())
        << "no luck computed -> the approximate flag is null, not false";
    EXPECT_TRUE(blk["avg_difficulty_used"].is_null());
    EXPECT_EQ(blk["diff_samples_used"].get<int>(), 0);
    // The explorer link is still a real DASH deep link (hash is known).
    EXPECT_EQ(blk["explorer_url"].get<std::string>(),
              "https://blockchair.com/dash/block/" + h);

    ASSERT_FALSE(arr.empty());
    ASSERT_TRUE(arr[0]["pool_avg_luck"].is_number());
    EXPECT_DOUBLE_EQ(arr[0]["pool_avg_luck"].get<double>(), 100.0);
    EXPECT_EQ(arr[0]["blocks_for_luck"].get<uint64_t>(), 1u);
    EXPECT_EQ(arr[0]["single_hashrate_luck_count"].get<uint64_t>(), 0u);
    EXPECT_EQ(arr[0]["approximate_luck_count"].get<uint64_t>(), 0u);
}

// ═══════════════════════════════════════════════════════════════════════════
// 8. Header-chain network_difficulty recovery — the luck-less accepted-win bug
// ═══════════════════════════════════════════════════════════════════════════
//
// THE INCIDENT (dash.voidbind, block 2531046, 2026-08-31). An accepted pool
// win was recorded during startup sharechain replay — before any live template
// existed and before the first /local_stats poll refreshed the netdiff cache —
// so record_found_block's template and cache fallbacks were both empty and the
// row persisted network_difficulty=0. luck needs expected_time needs netdiff,
// so the row's luck was null forever and the found-block diamond had no matching
// point on the luck trend. The one-shot startup backfill had already run BEFORE
// replay created the row, and never re-runs. The block's OWN header carries the
// exact difficulty in its nBits: the record path must consult it as a final
// fallback, the confirm lane must repair a row whose header arrived late, the
// enrichment path must fill it on an already-attributed row, and backfill must
// PERSIST what it repairs so the fix survives a restart.

namespace {
// A header lookup that answers a fixed difficulty for every hash (the block's
// nBits, resolved through the embedded header chain in production). 1.0 keeps
// the luck arithmetic checkable by eye against a 2^32 H/s pool hashrate.
MiningInterface::block_diff_lookup_fn fixed_diff_lookup(double d) {
    return [d](const std::string&) -> double { return d; };
}
MiningInterface::block_ts_lookup_fn null_ts_lookup() {
    return [](const std::string&) -> uint32_t { return 0; };
}
} // namespace

// RECORD-PATH fallback: template empty, cache cold, but the block's header is
// available — netdiff comes from the header and luck is computed. This is the
// 2531046 replay case reproduced end to end.
TEST(DashboardData, HeaderLookupFillsNetdiffWhenTemplateAndCacheAreCold)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    // NO template wired (embedded replay arm has none yet); cache is cold.
    mi.set_pool_hashrate_fn([]() { return 4294967296.0; });   // 2^32 H/s
    mi.set_block_field_lookups(fixed_diff_lookup(1.0), null_ts_lookup());

    const std::string h1 =
        "1111111111111111111111111111111111111111111111111111111111110001";
    const std::string h2 =
        "1111111111111111111111111111111111111111111111111111111111110002";

    // First (predecessor) block, then the winning block 2 s later — the exact
    // call shape of the replay hook: netdiff 0, pool_hashrate 0, subsidy 0.
    const uint64_t t1 = found_now(-2);
    mi.record_found_block(2531045, uint256S(h1), /*ts=*/t1, "DASH",
                          "XghFtkZ8W3vhEHejUBbD3n387hemVJ6Pt4", h1,
                          0.0, kShareDifficulty, 0.0, 0);
    mi.record_found_block(2531046, uint256S(h2), /*ts=*/t1 + 2, "DASH",
                          "XghFtkZ8W3vhEHejUBbD3n387hemVJ6Pt4", h2,
                          0.0, kShareDifficulty, 0.0, 0);

    auto blk = find_block(mi.rest_recent_blocks(), h2);
    ASSERT_TRUE(blk.is_object());
    ASSERT_TRUE(blk["network_difficulty"].is_number())
        << "netdiff must be recovered from the block header when both the live "
           "template and the cache are empty at record time";
    EXPECT_DOUBLE_EQ(blk["network_difficulty"].get<double>(), 1.0);
    ASSERT_TRUE(blk["luck"].is_number())
        << "with the header-sourced netdiff the accepted win must carry luck";
    EXPECT_DOUBLE_EQ(blk["expected_time"].get<double>(), 1.0);
    EXPECT_DOUBLE_EQ(blk["time_to_find"].get<double>(), 2.0);
    EXPECT_DOUBLE_EQ(blk["luck"].get<double>(), 50.0);
    EXPECT_EQ(blk["luck_method"].get<std::string>(), "simple_avg");
}

// BASELINE for the label split: with NO header lookup available a row that has
// a predecessor (time_to_find>0) but no measured netdiff is honestly labelled
// "netdiff_unavailable", NOT "first_block" (which falsely implies it was the
// pool's first block). Its luck stays null — the trend correctly skips it.
TEST(DashboardData, NetdiffUnavailableLabelIsDistinctFromFirstBlock)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    mi.set_pool_hashrate_fn([]() { return 4294967296.0; });
    // No template, no cache, and crucially NO header lookup wired.
    const std::string h1 =
        "2222222222222222222222222222222222222222222222222222222222220001";
    const std::string h2 =
        "2222222222222222222222222222222222222222222222222222222222220002";
    mi.record_found_block(2531045, uint256S(h1), 1788182946, "DASH",
                          "XghFtkZ8W3vhEHejUBbD3n387hemVJ6Pt4", h1,
                          0.0, kShareDifficulty, 0.0, 0);
    mi.record_found_block(2531046, uint256S(h2), 1788182948, "DASH",
                          "XghFtkZ8W3vhEHejUBbD3n387hemVJ6Pt4", h2,
                          0.0, kShareDifficulty, 0.0, 0);

    auto arr = mi.rest_recent_blocks();
    auto b1 = find_block(arr, h1);
    auto b2 = find_block(arr, h2);
    ASSERT_TRUE(b1.is_object() && b2.is_object());
    // The genuine first block (no predecessor) keeps "first_block".
    EXPECT_EQ(b1["luck_method"].get<std::string>(), "first_block");
    // The second block HAS a predecessor (time_to_find>0) but no netdiff, so
    // its luck is uncomputable — the old code mislabelled it "first_block".
    EXPECT_TRUE(b2["time_to_find"].is_number());
    EXPECT_TRUE(b2["luck"].is_null());
    EXPECT_EQ(b2["luck_method"].get<std::string>(), "netdiff_unavailable");
}

// ENRICHMENT path, independent of attribution: an ALREADY-ATTRIBUTED row that
// carries netdiff=0 (recorded off the fast path) is filled by a later record
// that carries a real netdiff, and its luck is recomputed. On master the fill
// lived only inside the unattributed-row branch, so a fully attributed
// sharechain-peer win could never gain a netdiff after the fact.
TEST(DashboardData, EnrichmentFillsNetdiffOnAlreadyAttributedRow)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    mi.set_pool_hashrate_fn([]() { return 4294967296.0; });
    const std::string h1 =
        "3333333333333333333333333333333333333333333333333333333333330001";
    const std::string h2 =
        "3333333333333333333333333333333333333333333333333333333333330002";
    // Predecessor, then the attributed win with NO netdiff (no header, no
    // template) — lands attributed but luck-less.
    const uint64_t t1 = found_now(-2);
    mi.record_found_block(2531045, uint256S(h1), t1, "DASH",
                          "Xminer", h1, 0.0, kShareDifficulty, 0.0, 0);
    mi.record_found_block(2531046, uint256S(h2), t1 + 2, "DASH",
                          "Xminer", h2, 0.0, kShareDifficulty, 0.0, 0);
    {
        auto blk = find_block(mi.rest_recent_blocks(), h2);
        ASSERT_TRUE(blk["found_locally"].get<bool>());
        EXPECT_TRUE(blk["network_difficulty"].is_null());
        EXPECT_TRUE(blk["luck"].is_null());
    }
    // A later attributed record for the same block carries the real netdiff.
    mi.record_found_block(2531046, uint256S(h2), t1 + 2, "DASH",
                          "Xminer", h2, /*network_difficulty=*/1.0,
                          kShareDifficulty, 4294967296.0, 0);

    auto arr = mi.rest_recent_blocks();
    int copies = 0;
    for (const auto& b : arr)
        if (b["hash"].get<std::string>() == h2) ++copies;
    EXPECT_EQ(copies, 1) << "the fill must upgrade in place, never duplicate";
    auto blk = find_block(arr, h2);
    ASSERT_TRUE(blk["network_difficulty"].is_number());
    EXPECT_DOUBLE_EQ(blk["network_difficulty"].get<double>(), 1.0);
    ASSERT_TRUE(blk["luck"].is_number())
        << "filling the netdiff on an attributed row must recompute its luck";
    EXPECT_DOUBLE_EQ(blk["luck"].get<double>(), 50.0);
    EXPECT_EQ(blk["luck_method"].get<std::string>(), "simple_avg");
}

// CONFIRM-LANE repair: a row recorded with no netdiff and no header available
// AT RECORD TIME gains its netdiff when the confirmation lane flips it to
// confirmed — by then the header is on-chain by definition. The status change
// persists the repaired row.
TEST(DashboardData, ConfirmationRepairsNetdiffAndComputesLuck)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    const std::string h1 =
        "4444444444444444444444444444444444444444444444444444444444440001";
    const std::string h2 =
        "4444444444444444444444444444444444444444444444444444444444440002";
    // Predecessor + winning block, both with netdiff 0 and NO lookup yet.
    mi.record_found_block(2531045, uint256S(h1), 1788182946, "DASH",
                          "Xminer", h1, 0.0, kShareDifficulty, 4294967296.0, 0);
    mi.record_found_block(2531046, uint256S(h2), 1788182948, "DASH",
                          "Xminer", h2, 0.0, kShareDifficulty, 4294967296.0, 0);
    {
        auto blk = find_block(mi.rest_recent_blocks(), h2);
        EXPECT_TRUE(blk["network_difficulty"].is_null());
        EXPECT_TRUE(blk["luck"].is_null());
    }

    // The header chain is available by the time the confirm lane runs.
    mi.set_block_field_lookups(fixed_diff_lookup(1.0), null_ts_lookup());
    mi.set_block_verify_fn([](const std::string&) -> int { return 6; });

    int v = mi.run_block_verification_now(h2);
    EXPECT_GT(v, 0);

    auto blk = find_block(mi.rest_recent_blocks(), h2);
    EXPECT_EQ(blk["status"].get<std::string>(), "confirmed");
    ASSERT_TRUE(blk["network_difficulty"].is_number())
        << "confirmation must fill the netdiff from the now-on-chain header";
    EXPECT_DOUBLE_EQ(blk["network_difficulty"].get<double>(), 1.0);
    ASSERT_TRUE(blk["luck"].is_number());
    EXPECT_DOUBLE_EQ(blk["luck"].get<double>(), 50.0);
}

// PERSISTENCE: backfill_block_fields must WRITE BACK the rows it repairs, not
// only fix them in memory. On master backfill filled the fields in RAM only,
// so every restart re-derived them transiently and a row whose header was
// unavailable at record time reverted to netdiff=0 on the next load. Here the
// restored row starts at netdiff=0; after backfill the persist callback must
// receive it carrying the header-sourced netdiff.
TEST(DashboardData, BackfillPersistsRepairedRows)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    mi.set_pool_hashrate_fn([]() { return 4294967296.0; });

    const std::string h1 =
        "5555555555555555555555555555555555555555555555555555555555550001";
    const std::string h2 =
        "5555555555555555555555555555555555555555555555555555555555550002";

    // Two rows restored from persistence with netdiff=0 (the shipped defect),
    // pool_hashrate present, attributed. Aggregate init matches FoundBlock's
    // field order; trailing derived + provenance fields default to 0/false.
    auto make_row = [](uint64_t height, const std::string& hash, uint64_t ts) {
        MiningInterface::FoundBlock b{};
        b.height = height; b.hash = hash; b.ts = ts;
        b.status = MiningInterface::BlockStatus::confirmed;
        b.chain = "DASH"; b.confirmations = 300;
        b.miner = "Xminer"; b.share_hash = hash;
        b.network_difficulty = 0.0;      // the defect
        b.share_difficulty = kShareDifficulty;
        b.pool_hashrate = 4294967296.0;
        return b;
    };
    std::vector<MiningInterface::FoundBlock> restored = {
        make_row(2531045, h1, 1788182946),
        make_row(2531046, h2, 1788182948),
    };

    std::map<std::string, MiningInterface::FoundBlock> persisted;
    mi.set_found_block_persistence(
        [&persisted](const MiningInterface::FoundBlock& b) -> bool {
            persisted[b.hash] = b; return true;
        },
        [&restored]() { return restored; });
    mi.load_persisted_found_blocks();

    // Header chain now available: backfill fills the missing netdiff.
    mi.backfill_block_fields(fixed_diff_lookup(1.0), null_ts_lookup());

    ASSERT_EQ(persisted.count(h2), 1u)
        << "backfill must persist the repaired row, not only fix it in memory";
    EXPECT_DOUBLE_EQ(persisted[h2].network_difficulty, 1.0);

    // And the in-memory row now serves its luck to the trend.
    auto blk = find_block(mi.rest_recent_blocks(), h2);
    ASSERT_TRUE(blk["luck"].is_number());
    EXPECT_DOUBLE_EQ(blk["luck"].get<double>(), 50.0);
}

// ── BIP-110 dashboard F1/F2/F3 (integrator 2026-09-03) ───────────────────────
// The bip110 lane runs the shared core dashboard on a NULL IMiningNode. Three
// display-only defects were reported live on bip110.voidbind: the reported pool
// hashrate summary read 0 H/s while minting (set_pool_hashrate_fn was never
// installed — the summary reads m_pool_hashrate_fn), currency_info.share_version
// read the default 35 (mint is v36), and currency_info.embedded read false
// (no m_coin_node, yet the lane is daemonless-embedded). These pin the web-side
// contract main_bip110's F1/F2/F3 wiring depends on.

TEST(Bip110Dashboard, ReportedPoolHashrateReadsTheWiredFn)
{
    // BITCOIN == the blockchain bip110 constructs its WebServer with.
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::BITCOIN);

    // DEFECT reproduction: with no producer wired, the summary is 0 (exactly what
    // the dashboard showed — "reported 0 H/s" — while the node was really mining).
    EXPECT_DOUBLE_EQ(mi.rest_global_stats().value("pool_hash_rate", -1.0), 0.0);

    // FIX: wire the snapshot-backed producer (the F1 shape in main_bip110). With
    // no stale shares the stale-proportion is 0, so pool_hash_rate == the fn value.
    const double HR = 3.78e9;  // in the effective-CI ballpark (GH/s), like live
    mi.set_pool_hashrate_fn([HR]() { return HR; });
    EXPECT_DOUBLE_EQ(mi.rest_global_stats().value("pool_hash_rate", -1.0), HR);
}

TEST(Bip110Dashboard, CurrencyInfoShareVersionIs36)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::BITCOIN);

    // Default (unset) is the V35/V36-ratchet default 35 — the reported defect.
    EXPECT_EQ(mi.rest_web_currency_info().value("share_version", -1), 35);

    // F2: bip110 pins v36 (its mint is hardwired v36, no AutoRatchet).
    mi.set_cached_share_version(36);
    EXPECT_EQ(mi.rest_web_currency_info().value("share_version", -1), 36);
}

TEST(Bip110Dashboard, CurrencyInfoEmbeddedTrueViaDisplayOverride)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::BITCOIN);

    // Default: no m_coin_node -> embedded false (the reported contradiction with
    // /api/node_topology embedded:true).
    EXPECT_FALSE(mi.rest_web_currency_info().value("embedded", true));

    // F3: display-only override flips it true without arming any coin-node path.
    mi.set_embedded_display(true);
    EXPECT_TRUE(mi.rest_web_currency_info().value("embedded", false));
}

// BIP-110 explorer links: no public explorer indexes the fork, so with the
// bundled explorer on the block prefix is its /block?q= page under /explorer
// (or the configured explorer URL), and the address / tx prefixes are absent
// (the bundled explorer has no address page and resolves mempool txs only).
// With it off every prefix is absent. Never a Bitcoin or Litecoin explorer.
namespace {
const char* const kBip110Hash =
    "00000000000000000dbc9b6d3a2e40ebbbeeb5c65f750a26f05616f5097ffb53";
const char* const kBip110Miner = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq";

void make_bip110(MiningInterface& mi, bool explorer)
{
    mi.set_coin_label("BIP110");
    mi.set_explorer_enabled(explorer);
    mi.record_found_block(984099, uint256S(kBip110Hash), 1795000000, "BIP110",
                          kBip110Miner, kBip110Hash, 0.0, 0.0, 0.0, 312500000,
                          MiningInterface::BlockAuthorship::this_node);
}
} // namespace

TEST(Bip110Dashboard, ExplorerOnLinksBlocksToTheOwnExplorerOnly)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::BITCOIN);
    make_bip110(mi, /*explorer=*/true);

    const auto ci = mi.rest_web_currency_info();
    EXPECT_EQ(ci.value("block_explorer_url_prefix", std::string()), "/explorer/block?q=");
    EXPECT_FALSE(ci.contains("address_explorer_url_prefix")) << ci.dump();
    EXPECT_FALSE(ci.contains("tx_explorer_url_prefix")) << ci.dump();
    EXPECT_TRUE(ci.value("explorer_enabled", false));
    ASSERT_TRUE(ci["coins"].is_array());
    ASSERT_EQ(ci["coins"].size(), 1u);
    EXPECT_EQ(ci["coins"][0].value("symbol", std::string()), "BIP110");
    EXPECT_EQ(ci["coins"][0].value("block_explorer_url_prefix", std::string()),
              "/explorer/block?q=");
    EXPECT_FALSE(ci["coins"][0].contains("address_explorer_url_prefix"));
    EXPECT_FALSE(ci["coins"][0].contains("tx_explorer_url_prefix"));

    const std::string want = std::string("/explorer/block?q=") + kBip110Hash;
    const auto blk = find_block(mi.rest_recent_blocks(), kBip110Hash);
    ASSERT_TRUE(blk.is_object());
    EXPECT_EQ(blk["explorer_url"].get<std::string>(), want);
    const auto mp = mi.rest_miner_payouts(kBip110Miner);
    ASSERT_EQ(mp["blocks"].size(), 1u) << mp.dump();
    EXPECT_EQ(mp["blocks"][0]["explorer_url"].get<std::string>(), want);

    // A configured explorer URL is the base (a trailing '/' is dropped).
    mi.set_explorer_url("https://bip110.example/explorer/");
    EXPECT_EQ(mi.rest_web_currency_info().value("block_explorer_url_prefix", std::string()),
              "https://bip110.example/explorer/block?q=");
    EXPECT_EQ(find_block(mi.rest_recent_blocks(), kBip110Hash)["explorer_url"].get<std::string>(),
              std::string("https://bip110.example/explorer/block?q=") + kBip110Hash);
}

TEST(Bip110Dashboard, ExplorerOffPublishesNoExplorerLinks)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::BITCOIN);
    make_bip110(mi, /*explorer=*/false);

    const auto ci = mi.rest_web_currency_info();
    for (const char* key : {"address_explorer_url_prefix", "block_explorer_url_prefix",
                            "tx_explorer_url_prefix"}) {
        EXPECT_FALSE(ci.contains(key)) << key << " in " << ci.dump();
        EXPECT_FALSE(ci["coins"][0].contains(key)) << key;
    }
    const auto blk = find_block(mi.rest_recent_blocks(), kBip110Hash);
    ASSERT_TRUE(blk.is_object());
    EXPECT_TRUE(blk["explorer_url"].is_null()) << blk["explorer_url"].dump();
    const auto mp = mi.rest_miner_payouts(kBip110Miner);
    ASSERT_EQ(mp["blocks"].size(), 1u) << mp.dump();
    EXPECT_TRUE(mp["blocks"][0]["explorer_url"].is_null());
}

TEST(Bip110Dashboard, OperatorExplorerLinksWinOverTheOwnExplorer)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::BITCOIN);
    make_bip110(mi, /*explorer=*/true);
    mi.set_custom_explorer_links("https://x.example/a/", "https://x.example/b/",
                                 "https://x.example/t/");
    const auto ci = mi.rest_web_currency_info();
    EXPECT_EQ(ci.value("address_explorer_url_prefix", std::string()), "https://x.example/a/");
    EXPECT_EQ(ci.value("block_explorer_url_prefix", std::string()), "https://x.example/b/");
    EXPECT_EQ(ci.value("tx_explorer_url_prefix", std::string()), "https://x.example/t/");
}

// The same fields on the Bitcoin-enum coins are unchanged by the explorer
// switch: BTC keeps blockchair/bitcoin, BCH blockchair/bitcoin-cash.
TEST(Bip110Dashboard, BtcAndBchExplorerLinksIgnoreTheExplorerSwitch)
{
    for (const char* label : {"", "BCH"}) {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::BITCOIN);
        if (*label) mi.set_coin_label(label);
        mi.set_explorer_enabled(true);
        const std::string slug = *label ? "bitcoin-cash" : "bitcoin";
        const auto ci = mi.rest_web_currency_info();
        EXPECT_EQ(ci.value("address_explorer_url_prefix", std::string()),
                  "https://blockchair.com/" + slug + "/address/");
        EXPECT_EQ(ci.value("block_explorer_url_prefix", std::string()),
                  "https://blockchair.com/" + slug + "/block/");
        EXPECT_EQ(ci.value("tx_explorer_url_prefix", std::string()),
                  "https://blockchair.com/" + slug + "/transaction/");
        EXPECT_EQ(ci["coins"][0].value("block_explorer_url_prefix", std::string()),
                  "https://blockchair.com/" + slug + "/block/");
    }
}

// /miner_payouts links a block through the coin's own block explorer (the
// /recent_blocks prefix), not Bitcoin's on every non-LTC coin.
TEST(DashboardData, MinerPayoutsLinkTheCoinsOwnBlockExplorer)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    const std::string h =
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const std::string miner = "XoZcEFbqwnty5secW7HYjdQEZYfubMkURu";
    mi.record_found_block(2516911, uint256S(h), 1785955172, "DASH", miner, h,
                          0.0, 0.0, 0.0, 0, MiningInterface::BlockAuthorship::this_node);
    const auto mp = mi.rest_miner_payouts(miner);
    ASSERT_EQ(mp["blocks"].size(), 1u) << mp.dump();
    EXPECT_EQ(mp["blocks"][0]["explorer_url"].get<std::string>(),
              "https://blockchair.com/dash/block/" + h);
    EXPECT_EQ(find_block(mi.rest_recent_blocks(), h)["explorer_url"].get<std::string>(),
              "https://blockchair.com/dash/block/" + h);
}

// ---------------------------------------------------------------------------
// bip110 dashboard-completeness KATs (display-only). version_signaling warning
// gates + node_info runtime endpoint. Reference = LTC.
// ---------------------------------------------------------------------------

namespace {
// Minimal 100%-v36 stats blob that clears version_signaling's overall_total<10
// early-return and lands with all_target=true, confirmed=false (chain_height <
// 3×chain_length) — i.e. the phase where v35_addr_limitation would normally be
// emitted for a non-native coin.
nlohmann::json v36_stats_blob() {
    return nlohmann::json{
        {"chain_height", 100},
        {"chain_length", 8640},
        {"total_shares", 100},
        {"shares_by_version",         {{"36", 100}}},
        {"shares_by_desired_version", {{"36", 100}}},
    };
}
bool has_warning(const nlohmann::json& vs, const std::string& id) {
    if (!vs.contains("address_warnings") || !vs["address_warnings"].is_array())
        return false;
    for (const auto& w : vs["address_warnings"])
        if (w.value("id", std::string{}) == id) return true;
    return false;
}
} // namespace

// A native-v36 coin (bip110: genesis share-version == target, no lower
// predecessor) never had a V35 phase → the "During V35…" caveat must be
// suppressed. With no merged child (no mm_manager) the three LTC,DOGE merged
// warnings must be absent too. address_warnings is empty.
TEST(VersionSignalingWarnings, NativeV36SuppressesV35AndMergedWarnings) {
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::BITCOIN);
    mi.set_coin_label("BIP110");
    mi.set_native_share_version(true);
    mi.set_sharechain_stats_fn([]() { return v36_stats_blob(); });

    auto vs = mi.rest_version_signaling();
    EXPECT_FALSE(has_warning(vs, "v35_addr_limitation"))
        << "native-v36 coin must not show a V35-phase warning";
    EXPECT_FALSE(has_warning(vs, "multiaddr_format"));
    EXPECT_FALSE(has_warning(vs, "auto_convert"));
    EXPECT_FALSE(has_warning(vs, "invalid_addr_redist"));
    ASSERT_TRUE(vs.contains("address_warnings"));
    EXPECT_TRUE(vs["address_warnings"].empty())
        << "native-v36 + no merged child → no address warnings at all";
}

// A NON-native coin (crossed V35→V36) with the SAME stats still emits the V35
// caveat (confirmed=false) — proves the suppression is gated on the native flag,
// not a blanket removal that would regress LTC/DASH/BTC/DGB/BCH. Merged warnings
// stay absent because this MI has no mm_manager (only LTC wires one).
TEST(VersionSignalingWarnings, NonNativeStillEmitsV35Caveat) {
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::BITCOIN);
    mi.set_sharechain_stats_fn([]() { return v36_stats_blob(); });

    auto vs = mi.rest_version_signaling();
    EXPECT_TRUE(has_warning(vs, "v35_addr_limitation"))
        << "a V35-crossing coin must keep the V35 caveat (no regression)";
}

// /node_info surfaces the real runtime coin/sharechain endpoint once the lane
// sets them: external_ip from --coin-externalip, p2p_port = live sharechain
// listener. Before the wiring these read "0.0.0.0" / 0 and the miner-config URL
// showed a bogus 0.0.0.0:port.
TEST(NodeInfoRuntimeEndpoint, ExternalIpAndP2pPortSurfaced) {
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::BITCOIN);
    mi.set_coin_label("BIP110");

    auto before = mi.rest_node_info();
    EXPECT_EQ(before.value("external_ip", std::string{}), "0.0.0.0");
    EXPECT_EQ(before.value("p2p_port", -1), 0);

    mi.set_external_ip("203.0.113.10");
    mi.set_p2p_port(9337);
    auto after = mi.rest_node_info();
    EXPECT_EQ(after.value("external_ip", std::string{}), "203.0.113.10");
    EXPECT_EQ(after.value("p2p_port", -1), 9337);
}

// ── #940 D-EMB.940: coin-P2P dial-failure visibility ────────────────────────
//
// The root daemonless-DASH blocker: when the embedded coin arm cannot dial ANY
// Dash peer, the node used to look healthy with an empty state -- dial failure
// dead-ended in the peer scorer and reached NO status surface. These KATs pin
// the three-way distinction the fix introduces on /local_stats and /v36_status:
//   * dial_failing (0 reachable peers + dial failures)  -> LOUD banner, ALWAYS
//     on (even with no work update, i.e. m_last_work_update_time == 0 -- the
//     exact fresh-node state the old tip-stall gate could never catch);
//   * connected    (>=1 handshaked peer, view may be empty) -> NO banner;
//   * idle         (no dials attempted yet)                 -> NO banner.
// Silent degradation to zero is no longer possible.
namespace {
bool has_warning_substr(const nlohmann::json& stats, const std::string& needle)
{
    if (!stats.contains("warnings") || !stats["warnings"].is_array()) return false;
    for (const auto& w : stats["warnings"])
        if (w.is_string() && w.get<std::string>().find(needle) != std::string::npos)
            return true;
    return false;
}
void wire_coin_p2p(MiningInterface& mi, const std::string& state,
                   bool reachable, int connected, uint64_t dial_failures)
{
    mi.set_coin_sync_status_fn([=]() {
        nlohmann::json s = nlohmann::json::object();
        s["peers"] = nlohmann::json::array();
        s["connected_peers"] = connected;
        s["coin_p2p"] = {
            {"state", state},
            {"network_reachable", reachable},
            {"connected_peers", connected},
            {"handshaked_peers", reachable ? connected : 0},
            {"dialing", 0},
            {"dial_failures", dial_failures},
            {"last_dial_failed_unix", dial_failures > 0 ? 1758056400 : 0},
            {"last_dial_ok_unix", reachable ? 1758056400 : 0},
        };
        return s;
    });
}
} // namespace

TEST(CoinP2pDialVisibility, DialFailingSurfacesWithoutAnyWorkUpdate) {
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    // NO work update / template is wired: m_last_work_update_time stays 0, the
    // state the old tip-stall-gated warning could never surface.
    wire_coin_p2p(mi, "dial_failing", /*reachable=*/false,
                  /*connected=*/0, /*dial_failures=*/7);

    auto stats = mi.rest_local_stats();
    ASSERT_TRUE(stats.contains("coin_p2p"));
    EXPECT_EQ(stats["coin_p2p"].value("state", std::string{}), "dial_failing");
    EXPECT_EQ(stats["coin_p2p"].value("connected_peers", -1), 0);
    EXPECT_EQ(stats["coin_p2p"].value("dial_failures", -1), 7);
    EXPECT_FALSE(stats["coin_p2p"].value("network_reachable", true));
    EXPECT_TRUE(has_warning_substr(stats, "DIAL FAILING"))
        << "dial failure must be a LOUD, always-on banner";
}

TEST(CoinP2pDialVisibility, ConnectedButEmptyIsDistinctAndSilent) {
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    wire_coin_p2p(mi, "connected", /*reachable=*/true,
                  /*connected=*/3, /*dial_failures=*/0);

    auto stats = mi.rest_local_stats();
    ASSERT_TRUE(stats.contains("coin_p2p"));
    EXPECT_EQ(stats["coin_p2p"].value("state", std::string{}), "connected");
    EXPECT_TRUE(stats["coin_p2p"].value("network_reachable", false));
    // connected-but-empty is NOT a dial failure -> no banner. This is the
    // distinction #940 acceptance requires.
    EXPECT_FALSE(has_warning_substr(stats, "DIAL FAILING"));
}

TEST(CoinP2pDialVisibility, IdleNeverDialedIsDistinctAndSilent) {
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    wire_coin_p2p(mi, "idle", /*reachable=*/false,
                  /*connected=*/0, /*dial_failures=*/0);

    auto stats = mi.rest_local_stats();
    ASSERT_TRUE(stats.contains("coin_p2p"));
    EXPECT_EQ(stats["coin_p2p"].value("state", std::string{}), "idle");
    // No dials attempted -> no failure -> no banner (distinct from dial_failing).
    EXPECT_FALSE(has_warning_substr(stats, "DIAL FAILING"));
}

// The DASH fold lanes' refused-unchanged counters ride the coin-sync status
// object and surface in /local_stats as-is; a provider without them leaves the
// payload unchanged.
TEST(CoinP2pDialVisibility, LocalStatsPassesTheDmlFoldCountersThrough) {
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    wire_coin_p2p(mi, "connected", /*reachable=*/true,
                  /*connected=*/3, /*dial_failures=*/0);
    EXPECT_FALSE(mi.rest_local_stats().contains("dml_fold"));

    mi.set_coin_sync_status_fn([]() {
        nlohmann::json s = nlohmann::json::object();
        s["peers"] = nlohmann::json::array();
        s["dml_fold"] = {{"oracle_refused_unchanged", 2},
                         {"replay_refused_unchanged", 0}};
        return s;
    });
    auto stats = mi.rest_local_stats();
    ASSERT_TRUE(stats.contains("dml_fold"));
    EXPECT_EQ(stats["dml_fold"].value("oracle_refused_unchanged", -1), 2);
    EXPECT_EQ(stats["dml_fold"].value("replay_refused_unchanged", -1), 0);
}

TEST(CoinP2pDialVisibility, V36StatusCarriesDialState) {
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    wire_coin_p2p(mi, "dial_failing", /*reachable=*/false,
                  /*connected=*/0, /*dial_failures=*/4);

    auto v36 = mi.rest_v36_status();
    ASSERT_TRUE(v36.contains("coin_p2p"));
    EXPECT_EQ(v36["coin_p2p"].value("state", std::string{}), "dial_failing");
    EXPECT_EQ(v36["coin_p2p"].value("dial_failures", -1), 4);
}

// ── #946 found-block explorer contract (integrator, frozen 2026-09-23) ───────
// /recent_blocks stays the ONE feed: its existing keys are unchanged and the
// only new keys are parent_hash, parent_height, coinbase_txid and tx_count. A
// value the node does not know is JSON null, never "" or 0. GET
// /found_block/<hash> returns the same row, and an unknown hash is null (the
// route answers 404).

TEST(FoundBlockExplorer, NewKeysArePresentAndNullWhenUnknown)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    const std::string h =
        "946946946946946946946946946946946946946946946946946946946946aaaa";
    mi.record_found_block(3000000, uint256S(h), 1790000000, "LTC",
                          "ltc1qminer", h, 0.0, 0.0, 0.0, 0);

    auto blk = find_block(mi.rest_recent_blocks(), h);
    ASSERT_TRUE(blk.is_object());
    for (const char* k : {"parent_hash", "parent_height", "coinbase_txid", "tx_count"}) {
        ASSERT_TRUE(blk.contains(k)) << k << " must always be emitted";
        EXPECT_TRUE(blk[k].is_null()) << k << " unknown must be null, never \"\" or 0";
    }
    // The existing keys keep their names and meaning; "share" (not share_hash).
    EXPECT_EQ(blk["share"].get<std::string>(), h);
    EXPECT_FALSE(blk.contains("share_hash"));
    EXPECT_EQ(blk["miner"].get<std::string>(), "ltc1qminer");
}

TEST(FoundBlockExplorer, EndpointReturnsTheFeedRowOrNull)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    const std::string h_old =
        "946946946946946946946946946946946946946946946946946946946946b001";
    const std::string h_new =
        "946946946946946946946946946946946946946946946946946946946946b002";
    mi.record_found_block(3000001, uint256S(h_old), 1790000000, "LTC",
                          "ltc1qminer", h_old, 0.0, 0.0, 0.0, 0);
    mi.record_found_block(3000002, uint256S(h_new), 1790000100, "LTC",
                          "ltc1qminer", h_new, 0.0, 0.0, 0.0, 0);

    // The older row carries no first-row aggregate keys, so the endpoint row
    // must equal the feed row byte for byte.
    auto feed_row = find_block(mi.rest_recent_blocks(), h_old);
    ASSERT_TRUE(feed_row.is_object());
    EXPECT_EQ(mi.rest_found_block(h_old), feed_row);

    // Hashes are stored lowercase; an uppercase request still resolves.
    std::string upper = h_new;
    for (auto& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    auto by_upper = mi.rest_found_block(upper);
    ASSERT_TRUE(by_upper.is_object());
    EXPECT_EQ(by_upper["hash"].get<std::string>(), h_new);

    EXPECT_TRUE(mi.rest_found_block(std::string(64, 'f')).is_null())
        << "an unknown hash is null so the route can answer 404";
}

TEST(FoundBlockExplorer, RestoredRowsServeExplorerFieldsAndPreChangeRowsStayNull)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    const std::string h_doge =
        "946946946946946946946946946946946946946946946946946946946946c001";
    const std::string h_legacy =
        "946946946946946946946946946946946946946946946946946946946946c002";
    const std::string parent =
        "946946946946946946946946946946946946946946946946946946946946d001";
    const std::string cb_txid =
        "946946946946946946946946946946946946946946946946946946946946e001";

    MiningInterface::FoundBlock doge{};
    doge.height = 5400000; doge.hash = h_doge; doge.ts = 1790000200;
    doge.chain = "DOGE"; doge.miner = "Dminer"; doge.share_hash = h_doge;
    doge.parent_hash = parent; doge.parent_height = 3000003;
    doge.coinbase_txid = cb_txid; doge.tx_count = 17;

    // A pre-#946 record restores with every explorer field unset.
    MiningInterface::FoundBlock legacy{};
    legacy.height = 3000004; legacy.hash = h_legacy; legacy.ts = 1790000300;
    legacy.chain = "LTC"; legacy.miner = "ltc1qminer"; legacy.share_hash = h_legacy;

    std::vector<MiningInterface::FoundBlock> restored = {doge, legacy};
    mi.set_found_block_persistence(
        [](const MiningInterface::FoundBlock&) -> bool { return true; },
        [&restored]() { return restored; });
    mi.load_persisted_found_blocks();

    auto d = mi.rest_found_block(h_doge);
    ASSERT_TRUE(d.is_object());
    EXPECT_EQ(d["parent_hash"].get<std::string>(), parent);
    EXPECT_EQ(d["parent_height"].get<uint64_t>(), 3000003u);
    EXPECT_EQ(d["coinbase_txid"].get<std::string>(), cb_txid);
    EXPECT_EQ(d["tx_count"].get<uint32_t>(), 17u);
    EXPECT_EQ(d["share"].get<std::string>(), h_doge);

    auto l = mi.rest_found_block(h_legacy);
    ASSERT_TRUE(l.is_object());
    for (const char* k : {"parent_hash", "parent_height", "coinbase_txid", "tx_count"})
        EXPECT_TRUE(l[k].is_null()) << k << " on a pre-#946 row must be null";

    // parent_height 0 is "unknown", never a real height.
    restored = {};
    MiningInterface mi2(/*testnet=*/false, /*node=*/nullptr,
                        c2pool::address::Blockchain::LITECOIN);
    doge.parent_height = 0;
    restored.push_back(doge);
    mi2.set_found_block_persistence(
        [](const MiningInterface::FoundBlock&) -> bool { return true; },
        [&restored]() { return restored; });
    mi2.load_persisted_found_blocks();
    EXPECT_TRUE(mi2.rest_found_block(h_doge)["parent_height"].is_null());
}

// ── #946 slice 2b: the DOGE (merged) writer ──────────────────────────────────
// The aux solve is recorded from the merged-found callback, which fires
// synchronously inside check_merged_mining. The stratum submit installs a
// MergedSubmitScope there carrying what MergedMiningManager cannot know: the
// parent LTC block id, the LTC template height and the miner.

TEST(FoundBlockExplorer, MergedFindInsideSubmitScopeCarriesParentMinerAndSubsidy)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    const std::string h =
        "946946946946946946946946946946946946946946946946946946946946f001";
    const std::string parent =
        "946946946946946946946946946946946946946946946946946946946946f0aa";
    {
        MiningInterface::MergedSubmitContext ctx;
        ctx.parent_hash = parent;
        ctx.parent_height = 3000010;
        ctx.miner = "ltc1qstratumminer";
        MiningInterface::MergedSubmitScope scope(std::move(ctx));
        mi.record_merged_found_block("DOGE", 5400010, h, /*accepted=*/false,
                                     1000000000000ULL);
    }
    auto d = mi.rest_found_block(h);
    ASSERT_TRUE(d.is_object());
    EXPECT_EQ(d["chain"].get<std::string>(), "DOGE");
    EXPECT_EQ(d["miner"].get<std::string>(), "ltc1qstratumminer");
    EXPECT_EQ(d["subsidy"].get<uint64_t>(), 1000000000000ULL);
    EXPECT_EQ(d["parent_hash"].get<std::string>(), parent);
    EXPECT_EQ(d["parent_height"].get<uint64_t>(), 3000010u);
    EXPECT_TRUE(d["share"].is_null()) << "no share minted on this submit";
}

TEST(FoundBlockExplorer, MergedFindNamesTheShareItsSubmitMinted)
{
    // The stratum submit passes the share create_share_fn just minted into
    // check_merged_mining; the DOGE row's "share" names it. A solve that
    // missed the share target leaves share_hash empty -> JSON null.
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    const std::string h =
        "946946946946946946946946946946946946946946946946946946946946f005";
    const std::string share =
        "946946946946946946946946946946946946946946946946946946946946f0c1";
    {
        MiningInterface::MergedSubmitContext ctx;
        ctx.share_hash = share;
        MiningInterface::MergedSubmitScope scope(std::move(ctx));
        mi.record_merged_found_block("DOGE", 5400014, h, /*accepted=*/false, 0);
    }
    auto d = mi.rest_found_block(h);
    ASSERT_TRUE(d.is_object());
    EXPECT_EQ(d["share"].get<std::string>(), share);

    const std::string h_miss =
        "946946946946946946946946946946946946946946946946946946946946f006";
    {
        MiningInterface::MergedSubmitContext ctx;
        ctx.miner = "ltc1qstratumminer";
        MiningInterface::MergedSubmitScope scope(std::move(ctx));
        mi.record_merged_found_block("DOGE", 5400015, h_miss, false, 0);
    }
    EXPECT_TRUE(mi.rest_found_block(h_miss)["share"].is_null());
}

TEST(FoundBlockExplorer, MergedFindOutsideScopeLeavesParentNull)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    const std::string h =
        "946946946946946946946946946946946946946946946946946946946946f002";
    mi.record_merged_found_block("DOGE", 5400011, h, /*accepted=*/false, 0);
    auto d = mi.rest_found_block(h);
    ASSERT_TRUE(d.is_object());
    EXPECT_TRUE(d["parent_hash"].is_null());
    EXPECT_TRUE(d["parent_height"].is_null());

    // A template height of 0 is unknown, never a real parent height.
    const std::string h0 =
        "946946946946946946946946946946946946946946946946946946946946f003";
    {
        MiningInterface::MergedSubmitContext ctx;
        ctx.parent_height = 0;
        MiningInterface::MergedSubmitScope scope(std::move(ctx));
        mi.record_merged_found_block("DOGE", 5400012, h0, false, 0);
    }
    EXPECT_TRUE(mi.rest_found_block(h0)["parent_height"].is_null());
}

TEST(FoundBlockExplorer, ParentFieldsAreFillOnly)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    const std::string h =
        "946946946946946946946946946946946946946946946946946946946946f004";
    const std::string p1 =
        "946946946946946946946946946946946946946946946946946946946946f0b1";
    const std::string p2 =
        "946946946946946946946946946946946946946946946946946946946946f0b2";
    int persisted = 0;
    mi.set_found_block_persistence(
        [&persisted](const MiningInterface::FoundBlock&) -> bool { ++persisted; return true; },
        []() { return std::vector<MiningInterface::FoundBlock>{}; });
    mi.record_found_block(5400013, uint256S(h), 1790000400, "DOGE",
                          "Dminer", "", 0.0, 0.0, 0.0, 0);
    const int after_record = persisted;

    std::string upper = p1;
    for (auto& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    mi.set_found_block_parent(h, upper, 3000013);
    EXPECT_EQ(persisted, after_record + 1);
    mi.set_found_block_parent(h, p2, 3000099);           // known values never overwritten
    EXPECT_EQ(persisted, after_record + 1) << "an unchanged row is not re-persisted";
    mi.set_found_block_parent(std::string(64, 'f'), p2, 1);  // unknown hash: no new row

    auto d = mi.rest_found_block(h);
    EXPECT_EQ(d["parent_hash"].get<std::string>(), p1);
    EXPECT_EQ(d["parent_height"].get<uint64_t>(), 3000013u);
    EXPECT_TRUE(mi.rest_found_block(std::string(64, 'f')).is_null());
}

// ── Stale-job block of 2026-10-25 (DASH v36 primary, block 2561316) ──────────
// The block was recorded at height 0, so newest-first-by-height put it after
// every real row; after a restart the derived interval was recomputed from
// that order, found no predecessor, and /recent_blocks labelled it
// "first_block" -- the chart then said "1st block" for a block with 23 earlier
// rows. A row with an earlier same-chain row is not the first block.
// 2026-11-16: a round runs from the previous main-chain block BY TIME, so the
// height-0 row has its predecessor and its luck whatever its height.
TEST(DashboardData, RowWithEarlierBlocksIsNeverLabelledFirstBlock)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    mi.set_pool_hashrate_fn([]() { return 4294967296.0; });

    const std::string h_first =
        "6666666666666666666666666666666666666666666666666666666666660001";
    const std::string h_second =
        "6666666666666666666666666666666666666666666666666666666666660002";
    const std::string h_stale =
        "000000000000001c9e20a446e73e4a734fd79adba4b7c4d736e34551bc37f10f";
    auto make_row = [](uint64_t height, const std::string& hash, uint64_t ts) {
        MiningInterface::FoundBlock b{};
        b.height = height; b.hash = hash; b.ts = ts;
        b.status = MiningInterface::BlockStatus::confirmed;
        b.chain = "DASH"; b.confirmations = 50;
        b.miner = "Xminer"; b.share_hash = hash;
        b.network_difficulty = 1.0;
        b.pool_hashrate = 4294967296.0;
        return b;
    };
    std::vector<MiningInterface::FoundBlock> restored = {
        make_row(2561244, h_first,  1792942805),
        make_row(2561265, h_second, 1792945704),
        make_row(0,       h_stale,  1792954341),   // the persisted stale-job row
    };
    restored[2].status = MiningInterface::BlockStatus::pending;
    mi.set_found_block_persistence(
        [](const MiningInterface::FoundBlock&) { return true; },
        [&restored]() { return restored; });
    mi.load_persisted_found_blocks();

    auto arr = mi.rest_recent_blocks();
    auto first = find_block(arr, h_first);
    auto second = find_block(arr, h_second);
    auto stale = find_block(arr, h_stale);
    ASSERT_TRUE(first.is_object() && second.is_object() && stale.is_object());
    EXPECT_EQ(first["luck_method"].get<std::string>(), "first_block")
        << "the genuinely first block keeps its label";
    EXPECT_EQ(second["luck_method"].get<std::string>(), "simple_avg");
    EXPECT_NE(stale["luck_method"].get<std::string>(), "first_block")
        << "a block with earlier same-chain rows is not the pool's first";
    EXPECT_EQ(stale["luck_method"].get<std::string>(), "simple_avg");
    EXPECT_EQ(stale["prev_block_hash"].get<std::string>(), h_second);
    EXPECT_DOUBLE_EQ(stale["time_to_find"].get<double>(), 1792954341.0 - 1792945704.0);
    ASSERT_TRUE(stale["luck"].is_number());
}

// The confirm/orphan verdict runs with the blocks lock released, and every
// record_found_block re-sorts the list newest-first by height. A block
// recorded in that window moved the row being verified, and the verdict was
// written to whatever row then sat at the old index: the newcomer was flipped
// to orphaned and the block actually checked stayed pending.
TEST(DashboardData, VerdictLandsOnTheVerifiedRowWhenTheListReSorts)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    const std::string h_old =
        "7777777777777777777777777777777777777777777777777777777777770001";
    const std::string h_new =
        "7777777777777777777777777777777777777777777777777777777777770002";
    mi.record_found_block(2561316, uint256S(h_old), 1792954341, "DASH",
                          "Xminer", h_old, 1.0, 0.0, 4294967296.0, 1);

    mi.set_block_verify_fn([&mi, &h_old, &h_new](const std::string& hash) -> int {
        if (hash != h_old) return 0;
        // Another block of ours lands while the verdict is out.
        mi.record_found_block(2561320, uint256S(h_new), 1792955000, "DASH",
                              "Xminer", h_new, 1.0, 0.0, 4294967296.0, 1);
        return -1;   // a competitor holds 2561316
    });
    EXPECT_EQ(mi.run_block_verification_now(h_old), -1);

    MiningInterface::BlockStatus st_old{}, st_new{};
    for (const auto& b : mi.get_found_blocks()) {
        if (b.hash == h_old) st_old = b.status;
        if (b.hash == h_new) st_new = b.status;
    }
    EXPECT_EQ(st_old, MiningInterface::BlockStatus::orphaned)
        << "the verdict belongs to the block it was asked about";
    EXPECT_EQ(st_new, MiningInterface::BlockStatus::pending)
        << "a block recorded during the verdict must not inherit it";
}

// The scheduled checks must follow the block, not the index it had when they
// were armed: a block recorded after the schedule takes index 0, and the
// first check then verified the newcomer and never the scheduled block. DGB
// has the shortest first check (3 s), which keeps this test short.
TEST(DashboardData, ScheduledChecksFollowTheBlockAcrossAnInsert)
{
    boost::asio::io_context ioc;
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    mi.set_io_context(&ioc);
    const std::string h_old =
        "8888888888888888888888888888888888888888888888888888888888880001";
    const std::string h_new =
        "8888888888888888888888888888888888888888888888888888888888880002";
    mi.set_block_verify_fn([&h_old](const std::string& hash) -> int {
        return hash == h_old ? -1 : 0;
    });
    mi.record_found_block(100, uint256S(h_old), 1792954341, "DGB",
                          "Xminer", h_old, 1.0, 0.0, 4294967296.0, 1);
    mi.schedule_block_verification(h_old);
    mi.record_found_block(101, uint256S(h_new), 1792954350, "DGB",
                          "Xminer", h_new, 1.0, 0.0, 4294967296.0, 1);

    ioc.run_for(std::chrono::milliseconds(3500));   // first check fires at +3 s

    MiningInterface::BlockStatus st_old{}, st_new{};
    uint8_t checks_new = 0;
    for (const auto& b : mi.get_found_blocks()) {
        if (b.hash == h_old) st_old = b.status;
        if (b.hash == h_new) { st_new = b.status; checks_new = b.check_count; }
    }
    EXPECT_EQ(st_old, MiningInterface::BlockStatus::orphaned)
        << "the first scheduled check must verify the scheduled block";
    EXPECT_EQ(st_new, MiningInterface::BlockStatus::pending);
    EXPECT_EQ(checks_new, 0u) << "the newcomer was never scheduled";
}

// ═══════════════════════════════════════════════════════════════════════════
// Best Share = this node's achieved hash difficulty, not a peer share target
// ═══════════════════════════════════════════════════════════════════════════

// THE INCIDENT (LTC+DOGE, 2026-11): ~150 GH/s for 12 h, the card read round
// 511 — a peer's share TARGET from the sharechain verify hook — while the
// local stratum's achieved scrypt difficulties (best ~1.5e6) never reached it
// (record_best_pseudoshare was the IWorkSource no-op on MiningInterface).
// p2pool work.py:4132/4182 records target_to_difficulty(pow_hash) of local
// submits only.
namespace {
void best_pseudoshare(MiningInterface& mi, double diff, const std::string& who)
{
    mi.record_best_pseudoshare(diff, who, "", "", "", "", "", "", 0, "", "", {});
}
}  // namespace

TEST(DashboardData, BestShareIsFedByLocalPseudoshares)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    mi.update_network_difficulty(94.7e6, "test");

    best_pseudoshare(mi, 1.5e6, "w1");

    auto bs = mi.rest_best_share();
    EXPECT_DOUBLE_EQ(bs["session"]["difficulty"].get<double>(), 1.5e6);
    EXPECT_DOUBLE_EQ(bs["round"]["difficulty"].get<double>(), 1.5e6);
    EXPECT_DOUBLE_EQ(bs["all_time"]["difficulty"].get<double>(), 1.5e6);
    EXPECT_EQ(bs["round"]["miner"].get<std::string>(), "w1");
    EXPECT_NEAR(bs["round"]["pct_of_block"].get<double>(), 1.584, 1e-3);
    EXPECT_TRUE(bs["has_best_share"].get<bool>());
    ASSERT_TRUE(bs.contains("merged"));
    EXPECT_DOUBLE_EQ(bs["merged"]["round"]["difficulty"].get<double>(), 1.5e6);
    EXPECT_DOUBLE_EQ(bs["merged"]["all_time"]["difficulty"].get<double>(), 1.5e6);

    // A lower pseudoshare never lowers a leg.
    best_pseudoshare(mi, 9.0e5, "w2");
    bs = mi.rest_best_share();
    EXPECT_DOUBLE_EQ(bs["round"]["difficulty"].get<double>(), 1.5e6);
    EXPECT_EQ(bs["round"]["miner"].get<std::string>(), "w1");
}

// The cheap gate the BTC/BCH Best Share sinks (and the LTC path) run before
// rebuilding a share's hash: true exactly when update_best_difficulty would
// raise a leg.
TEST(DashboardData, BestDifficultyGateMatchesTheLegs)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::BITCOIN);
    EXPECT_FALSE(mi.beats_best_difficulty(0.0, false));
    EXPECT_FALSE(mi.beats_best_difficulty(-1.0, false));
    EXPECT_TRUE(mi.beats_best_difficulty(10.0, false));

    mi.update_best_difficulty(100.0, "w1", "", /*update_merged=*/false);
    EXPECT_FALSE(mi.beats_best_difficulty(100.0, false));   // equal raises nothing
    EXPECT_FALSE(mi.beats_best_difficulty(99.0, false));
    EXPECT_TRUE(mi.beats_best_difficulty(100.5, false));
    // The merged legs were not raised, so with them any positive share counts.
    EXPECT_TRUE(mi.beats_best_difficulty(50.0, true));

    // A new round: the round leg is 0 again, so a lower share can set it.
    mi.reset_best_difficulty_round();
    EXPECT_TRUE(mi.beats_best_difficulty(50.0, false));
    mi.update_best_difficulty(50.0, "w2", "", false);
    EXPECT_FALSE(mi.beats_best_difficulty(50.0, false));
    auto bs = mi.rest_best_share();
    EXPECT_DOUBLE_EQ(bs["round"]["difficulty"].get<double>(), 50.0);
    EXPECT_DOUBLE_EQ(bs["all_time"]["difficulty"].get<double>(), 100.0);
}

TEST(DashboardData, SharechainShareTargetsDoNotReachBestShare)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    mi.update_network_difficulty(94.7e6, "test");
    best_pseudoshare(mi, 1.5e6, "w1");

    // A verified peer share far above the local best (startup re-verify of a
    // big-target share) feeds the ring only.
    mi.record_share_difficulty(21631.0, "peer", "", /*update_best=*/false);
    mi.record_share_difficulty(5.0e6, "peer", "", /*update_best=*/false);

    auto bs = mi.rest_best_share();
    EXPECT_DOUBLE_EQ(bs["all_time"]["difficulty"].get<double>(), 1.5e6);
    EXPECT_DOUBLE_EQ(bs["session"]["difficulty"].get<double>(), 1.5e6);
    EXPECT_DOUBLE_EQ(bs["round"]["difficulty"].get<double>(), 1.5e6);
    EXPECT_EQ(bs["round"]["miner"].get<std::string>(), "w1");
    EXPECT_DOUBLE_EQ(bs["merged"]["round"]["difficulty"].get<double>(), 1.5e6);

    // Default (the DASH stratum submit feed) raises the PRIMARY legs only.
    mi.record_share_difficulty(2.0e6, "dash", "ab");
    bs = mi.rest_best_share();
    EXPECT_DOUBLE_EQ(bs["round"]["difficulty"].get<double>(), 2.0e6);
    EXPECT_DOUBLE_EQ(bs["merged"]["round"]["difficulty"].get<double>(), 1.5e6);
}

TEST(DashboardData, BestShareMedianRowIsTheWindowMedian)
{
    EXPECT_DOUBLE_EQ(MiningInterface::median_share_difficulty({}), 0.0);
    EXPECT_DOUBLE_EQ(MiningInterface::median_share_difficulty({511.0}), 511.0);
    // Odd: middle of the sorted window, not the mean (5401.6).
    EXPECT_DOUBLE_EQ(MiningInterface::median_share_difficulty(
                         {21631.0, 511.0, 600.0, 4000.0, 266.0}), 600.0);
    // Even: mean of the two middle values (web.py:1606).
    EXPECT_DOUBLE_EQ(MiningInterface::median_share_difficulty(
                         {400.0, 100.0, 300.0, 200.0}), 250.0);

    // rest_best_share prefers median_difficulty over the window average.
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    mi.update_network_difficulty(1000.0, "test");
    mi.set_sharechain_stats_fn([]() {
        return nlohmann::json{{"average_difficulty", 500.0},
                              {"median_difficulty", 100.0}};
    });
    EXPECT_DOUBLE_EQ(mi.rest_best_share()["median_pct"].get<double>(), 10.0);
    mi.set_sharechain_stats_fn([]() {
        return nlohmann::json{{"average_difficulty", 500.0}};
    });
    EXPECT_DOUBLE_EQ(mi.rest_best_share()["median_pct"].get<double>(), 50.0)
        << "coins without a median keep the average";
}

TEST(DashboardData, MergedAllTimeBestShareSurvivesARestart)
{
    TestTmpDir tmp;
    const std::string log_path = tmp.file("c2pool_test_bestshare_merged_statlog.json");
    std::remove(log_path.c_str());
    std::remove((log_path + ".best.json").c_str());
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::LITECOIN);
        mi.set_stat_log_path(log_path);
        best_pseudoshare(mi, 1.5e6, "w1");
        mi.save_stat_log();
    }
    MiningInterface mi2(/*testnet=*/false, /*node=*/nullptr,
                        c2pool::address::Blockchain::LITECOIN);
    mi2.set_stat_log_path(log_path);
    mi2.load_stat_log();
    auto bs = mi2.rest_best_share();
    EXPECT_DOUBLE_EQ(bs["all_time"]["difficulty"].get<double>(), 1.5e6);
    ASSERT_TRUE(bs.contains("merged"));
    EXPECT_DOUBLE_EQ(bs["merged"]["all_time"]["difficulty"].get<double>(), 1.5e6);
    EXPECT_EQ(bs["merged"]["all_time"]["miner"].get<std::string>(), "w1");
    EXPECT_DOUBLE_EQ(bs["merged"]["round"]["difficulty"].get<double>(), 0.0)
        << "round is per-process";
    std::remove(log_path.c_str());
    std::remove((log_path + ".best.json").c_str());
}

// The record's hash is the scrypt pow-hash of the submitted header: the same
// bytes the stratum gate hashed (calculate_share_difficulty), so the hash read
// back as a difficulty is the record's difficulty.
TEST(DashboardData, BestPseudoshareHashIsItsHeadersPowHash)
{
    const std::string coinb1 = "01000000", coinb2 = "00000000";
    const std::string en1 = "00000000", en2 = "00000000";
    const std::string ntime = "6ae2a090", nonce = "00000000";
    const std::string prev(64, '1'), nbits = "1a0fffff";
    const uint32_t version = 0x20000000;
    const double d = MiningInterface::calculate_share_difficulty(
        coinb1, coinb2, en1, en2, ntime, nonce, version, prev, nbits, {});
    ASSERT_GT(d, 0.0);

    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    mi.record_best_pseudoshare(d, "w1", coinb1, coinb2, en1, en2, ntime, nonce,
                               version, prev, nbits, {});
    const auto bs = mi.rest_best_share();
    const std::string hash = bs["round"]["hash"].get<std::string>();
    ASSERT_EQ(hash.size(), 64u);
    EXPECT_EQ(bs["all_time"]["hash"].get<std::string>(), hash);
    uint256 h;
    h.SetHex(hash);
    double hv = 0.0;
    for (int i = 31; i >= 0; --i) hv = hv * 256.0 + static_cast<double>(h.data()[i]);
    ASSERT_GT(hv, 0.0);
    static const double truediffone =
        26959535291011309493156476344723991336010898738574164086137773096960.0;
    EXPECT_NEAR(truediffone / hv, d, d * 1e-9)
        << "the card's hash is not the hash its difficulty was measured on";
}

// A v1 sidecar (no "v") on LTC holds a sharechain share TARGET: the LTC card's
// only feed was the verify hook, which reported every pool miner's share
// target. It must not come back as this node's all-time record (field 2026-11:
// a peer's 21631 on two unrelated nodes). DASH's v1/v2 primary leg was fed by
// its share tracker hook too and is dropped below v3
// (web_server_best_share_at_time_test.cpp).
TEST(DashboardData, PreFixLtcBestShareSidecarIsDropped)
{
    TestTmpDir tmp;
    const std::string log_path = tmp.file("c2pool_test_bestshare_v1_statlog.json");
    const std::string side = log_path + ".best.json";
    const auto write_v1 = [&side] {
        std::ofstream f(side, std::ios::trunc);
        f << R"({"difficulty":21631.0,"miner":"5d1f0e9a7c3b2a1908f7e6d5c4b3a29180706050","hash":"","ts":1793000000})";
    };
    std::remove(log_path.c_str());

    write_v1();
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::LITECOIN);
        mi.set_stat_log_path(log_path);
        mi.load_stat_log();
        const auto bs = mi.rest_best_share();
        EXPECT_DOUBLE_EQ(bs["all_time"]["difficulty"].get<double>(), 0.0)
            << "a peer's share target came back as this node's record";
        EXPECT_FALSE(bs["has_best_share"].get<bool>());
        // The first local hash starts the record; the file is rewritten as
        // the current version (v3: v2 plus the at-share difficulty).
        best_pseudoshare(mi, 900.0, "w1");
        mi.save_stat_log();
    }
    {
        std::ifstream f(side);
        const auto j = nlohmann::json::parse(f);
        EXPECT_EQ(j.value("v", 0), 3);
        EXPECT_DOUBLE_EQ(j.value("difficulty", 0.0), 900.0);
    }
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::LITECOIN);
        mi.set_stat_log_path(log_path);
        mi.load_stat_log();
        const auto bs = mi.rest_best_share();
        EXPECT_DOUBLE_EQ(bs["all_time"]["difficulty"].get<double>(), 900.0)
            << "a v3 file is this node's own record";
        EXPECT_EQ(bs["all_time"]["miner"].get<std::string>(), "w1");
    }

    write_v1();
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::DASH);
        mi.set_stat_log_path(log_path);
        mi.load_stat_log();
        EXPECT_DOUBLE_EQ(mi.rest_best_share()["all_time"]["difficulty"].get<double>(), 0.0)
            << "a DASH v1 primary leg was fed by the share tracker hook";
    }
    std::remove(log_path.c_str());
    std::remove(side.c_str());
}

// #1142 item 11: /network_difficulty?period= windows the history the way
// p2pool-dash does instead of ignoring the query and returning everything.
TEST(DashboardData, NetworkDifficultyPeriodWindowsAndAnchorsTheHistory)
{
    const double now = 1'000'000.0;
    const std::vector<std::pair<double, double>> samples = {
        {now - 7200, 10.0},   // before the hour window: the anchor value
        {now - 1800, 20.0},
        {now - 600,  30.0},
    };
    auto arr = MiningInterface::window_network_difficulty(samples, now, "hour", 40.0);
    ASSERT_EQ(arr.size(), 4u);
    EXPECT_DOUBLE_EQ(arr[0]["ts"].get<double>(), now - 3600);
    EXPECT_DOUBLE_EQ(arr[0]["network_diff"].get<double>(), 10.0);
    EXPECT_EQ(arr[0]["source"], "window_start");
    EXPECT_DOUBLE_EQ(arr[1]["network_diff"].get<double>(), 20.0);
    EXPECT_DOUBLE_EQ(arr[2]["network_diff"].get<double>(), 30.0);
    EXPECT_DOUBLE_EQ(arr[3]["ts"].get<double>(), now);
    EXPECT_DOUBLE_EQ(arr[3]["network_diff"].get<double>(), 40.0);
    EXPECT_EQ(arr[3]["source"], "current");

    // "day" keeps the pre-hour sample; an unknown period reads as "day".
    EXPECT_EQ(MiningInterface::window_network_difficulty(samples, now, "day", 40.0).size(), 4u);
    EXPECT_EQ(MiningInterface::window_network_difficulty(samples, now, "bogus", 40.0),
              MiningInterface::window_network_difficulty(samples, now, "day", 40.0));
}

TEST(DashboardData, NetworkDifficultyPeriodInterpolatesAnEmptyWindow)
{
    const double now = 1'000'000.0;
    // Only a pre-window sample: hold 10 at the start, ramp to the live 70.
    const std::vector<std::pair<double, double>> samples = {{now - 7200, 10.0}};
    auto arr = MiningInterface::window_network_difficulty(samples, now, "hour", 70.0);
    ASSERT_EQ(arr.size(), 7u);   // start + 5 fills + current
    double last_ts = -1;
    for (const auto& p : arr) {
        EXPECT_GT(p["ts"].get<double>(), last_ts);
        last_ts = p["ts"].get<double>();
    }
    EXPECT_EQ(arr[3]["source"], "interpolated");
    EXPECT_DOUBLE_EQ(arr[3]["ts"].get<double>(), now - 1800);
    EXPECT_DOUBLE_EQ(arr[3]["network_diff"].get<double>(), 40.0);

    // Nothing known at all: an empty array, never a fabricated zero line.
    EXPECT_TRUE(MiningInterface::window_network_difficulty({}, now, "hour", 0.0).empty());
}

TEST(DashboardData, NetworkDifficultyPeriodDownsamplesKeepingBothEnds)
{
    const double now = 1'000'000.0;
    std::vector<std::pair<double, double>> samples;
    for (int i = 0; i < 300; ++i)
        samples.emplace_back(now - 3500 + i * 10, 1.0 + i);
    auto arr = MiningInterface::window_network_difficulty(samples, now, "hour", 0.0);
    EXPECT_LE(arr.size(), 31u);
    EXPECT_DOUBLE_EQ(arr.front()["network_diff"].get<double>(), 1.0);
    EXPECT_DOUBLE_EQ(arr.back()["network_diff"].get<double>(), 300.0);
}

// ═══════════════════════════════════════════════════════════════════════════
// No miners on THIS node: notice while the share chain has pool hashrate,
// warning only when the share chain shows none.
// ═══════════════════════════════════════════════════════════════════════════

namespace {

bool has_text(const nlohmann::json& arr, const std::string& needle)
{
    if (!arr.is_array()) return false;
    for (const auto& w : arr)
        if (w.is_string() && w.get<std::string>().find(needle) != std::string::npos)
            return true;
    return false;
}

} // namespace

TEST(DashboardData, NoLocalMinersWhilePoolHashesIsANoticeNotAWarning)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    mi.set_pool_hashrate_fn([]() { return 4.9e13; });
    auto stats = mi.rest_local_stats();

    EXPECT_FALSE(has_text(stats["warnings"], "pool is idle"));
    EXPECT_FALSE(has_text(stats["warnings"], "No miners"));
    ASSERT_TRUE(stats.contains("notices"));
    EXPECT_TRUE(has_text(stats["notices"], "No miners on this node"));
    EXPECT_TRUE(has_text(stats["notices"], "the pool is active on other nodes"));
}

TEST(DashboardData, NoLocalMinersAndNoPoolHashrateKeepsTheIdleWarning)
{
    // No provider wired, and a provider reporting 0 or a non-finite value:
    // the share chain shows no hashrate, so the idle warning stays.
    for (int variant = 0; variant < 3; ++variant) {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::DASH);
        if (variant == 1) mi.set_pool_hashrate_fn([]() { return 0.0; });
        if (variant == 2) mi.set_pool_hashrate_fn([]() { return std::nan(""); });
        auto stats = mi.rest_local_stats();
        EXPECT_TRUE(has_text(stats["warnings"], "pool is idle")) << "variant " << variant;
        ASSERT_TRUE(stats.contains("notices")) << "variant " << variant;
        EXPECT_TRUE(stats["notices"].is_array() && stats["notices"].empty())
            << "variant " << variant;
    }
}

TEST(DashboardData, SoloModeOrLocalMinersShowNeitherIdleWarningNorNotice)
{
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::DASH);
        mi.set_solo_mode(true);
        auto stats = mi.rest_local_stats();
        EXPECT_FALSE(has_text(stats["warnings"], "pool is idle"));
        EXPECT_FALSE(has_text(stats["notices"], "No miners"));
    }
    for (double pool_hr : {0.0, 4.9e13}) {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::DASH);
        mi.set_pool_hashrate_fn([pool_hr]() { return pool_hr; });
        mi.set_stratum_workers_fn([]() {
            std::map<std::string, core::stratum::WorkerInfo> m;
            core::stratum::WorkerInfo w;
            w.username = "XdgF55miner";
            w.worker_name = "rig1";
            w.hashrate = 1.0e12;
            m["s1"] = w;
            return m;
        });
        auto stats = mi.rest_local_stats();
        EXPECT_FALSE(has_text(stats["warnings"], "pool is idle")) << pool_hr;
        EXPECT_FALSE(has_text(stats["notices"], "No miners")) << pool_hr;
    }
}

TEST(DashboardData, NonzeroRateOnAShareChainThatStoppedKeepsTheIdleWarning)
{
    // Most lanes compute the pool rate from the stored head with no "now",
    // so a share chain that stopped can keep a nonzero rate. Tip never moves:
    // the warning stays and no notice claims the pool is active.
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    mi.set_pool_hashrate_fn([]() { return 4.9e13; });
    const uint256 tip = uint256S("00000000000017edd5c873257298232c845140d5edf8540706f20993ada08382");
    mi.set_best_share_hash_fn([tip]() { return tip; });
    for (int i = 0; i < 3; ++i) {
        auto stats = mi.rest_local_stats();
        EXPECT_TRUE(has_text(stats["warnings"], "pool is idle")) << "call " << i;
        EXPECT_FALSE(has_text(stats["notices"], "No miners on this node")) << "call " << i;
    }
}

TEST(DashboardData, MovingShareChainTipTurnsTheIdleWarningIntoANotice)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    mi.set_pool_hashrate_fn([]() { return 4.9e13; });
    auto tip = std::make_shared<uint256>(
        uint256S("00000000000017edd5c873257298232c845140d5edf8540706f20993ada08382"));
    mi.set_best_share_hash_fn([tip]() { return *tip; });

    auto first = mi.rest_local_stats();   // baseline only
    EXPECT_TRUE(has_text(first["warnings"], "pool is idle"));

    *tip = uint256S("0000000000018c6480487c742f4f10962f92d6d33afa67e1622255a68aa1ac45");
    auto moved = mi.rest_local_stats();
    EXPECT_FALSE(has_text(moved["warnings"], "pool is idle"));
    EXPECT_TRUE(has_text(moved["notices"], "No miners on this node"));
}

TEST(DashboardData, ShareChainLivenessWindowAndNullTips)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DASH);
    // No provider wired: the rate alone decides.
    EXPECT_TRUE(mi.observe_share_chain_live(100));

    auto tip = std::make_shared<uint256>();   // null
    mi.set_best_share_hash_fn([tip]() { return *tip; });
    const uint256 a = uint256S("00000000000017edd5c873257298232c845140d5edf8540706f20993ada08382");
    const uint256 b = uint256S("0000000000018c6480487c742f4f10962f92d6d33afa67e1622255a68aa1ac45");

    EXPECT_FALSE(mi.observe_share_chain_live(1000));   // null: nothing seen
    *tip = a;
    EXPECT_FALSE(mi.observe_share_chain_live(1010));   // first hash: baseline, not a change
    *tip = uint256();
    EXPECT_FALSE(mi.observe_share_chain_live(1020));   // null never counts as a change
    *tip = a;
    EXPECT_FALSE(mi.observe_share_chain_live(1030));   // same as baseline
    *tip = b;
    EXPECT_TRUE(mi.observe_share_chain_live(2000));    // changed at 2000
    EXPECT_TRUE(mi.observe_share_chain_live(2900));    // 900 s: still live
    EXPECT_FALSE(mi.observe_share_chain_live(2901));   // past the window
    *tip = a;
    EXPECT_TRUE(mi.observe_share_chain_live(3000));    // moved again
}

// explorer_local_only: the explorer UI listens on the node's host only. The
// currency info carries it only when the explorer is on and the node set it;
// the dashboard then links to the explorer for a visitor on that host only.
TEST(ExplorerNavLink, LocalOnlyIsInTheCurrencyInfoOnlyWhenSet)
{
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::LITECOIN);
        mi.set_explorer_enabled(true);
        const auto ci = mi.rest_web_currency_info();
        EXPECT_TRUE(ci.value("explorer_enabled", false));
        EXPECT_FALSE(ci.contains("explorer_local_only")) << ci.dump();
    }
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::LITECOIN);
        mi.set_explorer_enabled(true);
        mi.set_explorer_local_only(true);
        const auto ci = mi.rest_web_currency_info();
        EXPECT_TRUE(ci.value("explorer_local_only", false)) << ci.dump();
    }
    {
        MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                           c2pool::address::Blockchain::LITECOIN);
        mi.set_explorer_local_only(true);   // explorer off: nothing to link to
        const auto ci = mi.rest_web_currency_info();
        EXPECT_FALSE(ci.contains("explorer_local_only")) << ci.dump();
    }
}

TEST(ExplorerNavLink, DashboardLinksALocalOnlyExplorerForALocalVisitorOnly)
{
    std::ifstream f(std::string(C2POOL_SRC_ROOT) + "/../web-static/dashboard.html", std::ios::binary);
    ASSERT_TRUE(f.good());
    const std::string html((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    const auto at = html.find("var explorerHref = info.explorer_url ||");
    ASSERT_NE(at, std::string::npos);
    const std::string block = html.substr(at, 1600);
    EXPECT_NE(block.find("if (info.explorer_local_only)\n                        return isLocal ? 'http://' + h + ':9090' : '';"),
              std::string::npos) << block;
    EXPECT_NE(block.find("var isLocal = h === 'localhost' || /^127\\./.test(h) || h === '::1' || h === '[::1]';"),
              std::string::npos) << block;
    EXPECT_NE(block.find("if (nav && explorerHref) {"), std::string::npos) << block;
}

// ═══════════════════════════════════════════════════════════════════════════
// Pool-wide numbers: /global_stats needs no /local_stats poll, and the
// /stratum_stats "pool" object says it is this node's stratum
// ═══════════════════════════════════════════════════════════════════════════

namespace {

// The coin-work summary as main_dgb wires it (no WebServer template): the
// last template served, its difficulty from the template's bits. `reads`
// counts the reads of the summary.
void wire_dgb_coin_work(MiningInterface& mi, std::shared_ptr<double> diff,
                        std::shared_ptr<int> reads)
{
    mi.set_coin_work_fn([diff, reads]() {
        ++*reads;
        MiningInterface::CoinWorkInfo cw;
        cw.valid              = true;
        cw.height             = 22000000;
        cw.coinbase_value_sat = 27700000000;
        cw.network_difficulty = *diff;
        return cw;
    });
}

} // namespace

// DGB: /global_stats network_block_difficulty and network_hashrate read 0
// until something polled /local_stats, the only reader of the coin-work
// summary that stored its difficulty. main_dgb wires no network-hashrate fn
// and runs no refresh_work(): the summary of the last template served is
// the only source (difficulty 185325.8 live, 2026-12-16).
TEST(DashboardData, DgbGlobalStatsNetworkHashrateNeedsNoLocalStatsPoll)
{
    {
        std::ifstream f(std::string(C2POOL_SRC_ROOT) + "/c2pool/main_dgb.cpp", std::ios::binary);
        ASSERT_TRUE(f.good());
        const std::string src((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        const auto cw = src.find("mi->set_coin_work_fn(");
        ASSERT_NE(cw, std::string::npos);
        EXPECT_NE(src.find("info.network_difficulty = chain::target_to_difficulty(chain::bits_to_target(t->bits));", cw),
                  std::string::npos) << "DGB's difficulty comes from its coin-work summary";
        EXPECT_EQ(src.find("set_network_hashrate_fn("), std::string::npos)
            << "DGB's network_hashrate is the difficulty-based one";
    }

    constexpr double kDiff = 185325.8;
    constexpr double kTwo32 = 4294967296.0;
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DIGIBYTE);
    auto diff = std::make_shared<double>(kDiff);
    auto reads = std::make_shared<int>(0);
    wire_dgb_coin_work(mi, diff, reads);

    // The first request is /global_stats: nothing polled /local_stats.
    auto gs = mi.rest_global_stats();
    EXPECT_DOUBLE_EQ(gs["network_block_difficulty"].get<double>(), kDiff);
    EXPECT_GT(gs["network_hashrate"].get<double>(), 0.0)
        << "network_hashrate read 0 until /local_stats was polled";
    EXPECT_DOUBLE_EQ(gs["network_hashrate"].get<double>(), kDiff * kTwo32 / 75.0)
        << "DGB: one block of the algorithm per 75 s";
    EXPECT_EQ(*reads, 1)
        << "/global_stats reads the coin-work summary once; its parent template height reuses it";
    EXPECT_EQ(gs["network_height"], 22000000);
    EXPECT_DOUBLE_EQ(mi.rest_p2pool_global_stats()["network_hashrate"].get<double>(),
                     kDiff * kTwo32 / 75.0);

    // The difficulty moves: /global_stats follows it on its own.
    *diff = 2.0 * kDiff;
    *reads = 0;
    gs = mi.rest_global_stats();
    EXPECT_DOUBLE_EQ(gs["network_block_difficulty"].get<double>(), 2.0 * kDiff);
    EXPECT_EQ(*reads, 1);

    // /local_stats still stores it, with one read of its own.
    *diff = 3.0 * kDiff;
    *reads = 0;
    (void)mi.rest_local_stats();
    EXPECT_EQ(*reads, 1) << "/local_stats reads the coin-work summary once";
    EXPECT_DOUBLE_EQ(mi.get_network_difficulty(), 3.0 * kDiff);

    // A summary without a difficulty keeps the last one.
    *diff = 0.0;
    gs = mi.rest_global_stats();
    EXPECT_DOUBLE_EQ(gs["network_block_difficulty"].get<double>(), 3.0 * kDiff);
}

// /global_rate: the same difficulty-based rate, with no /local_stats poll
// before it, and one read of the summary per request.
TEST(DashboardData, DgbGlobalRateNeedsNoLocalStatsPoll)
{
    constexpr double kDiff = 185325.8;
    constexpr double kTwo32 = 4294967296.0;
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::DIGIBYTE);
    auto diff = std::make_shared<double>(kDiff);
    auto reads = std::make_shared<int>(0);
    wire_dgb_coin_work(mi, diff, reads);

    // The first request is /global_rate.
    EXPECT_DOUBLE_EQ(mi.rest_global_rate().get<double>(), kDiff * kTwo32 / 75.0)
        << "/global_rate read 0 until /local_stats was polled";
    EXPECT_EQ(*reads, 1) << "/global_rate reads the coin-work summary once";

    *diff = 2.0 * kDiff;
    *reads = 0;
    EXPECT_DOUBLE_EQ(mi.rest_global_rate().get<double>(), 2.0 * kDiff * kTwo32 / 75.0);
    EXPECT_EQ(*reads, 1);
}

// /stratum_stats "pool" is this node's stratum sessions only; trackers read
// its hashrate/workers as the pool's. It says so in "scope"; the name stays.
TEST(DashboardData, StratumStatsPoolObjectIsScopedToThisNode)
{
    MiningInterface mi(/*testnet=*/false, /*node=*/nullptr,
                       c2pool::address::Blockchain::LITECOIN);
    mi.set_pool_hashrate_fn([] { return 86.6e9; });   // the sharechain's rate
    const auto ss = mi.rest_stratum_stats(/*reveal_ips=*/false);
    ASSERT_TRUE(ss.contains("pool")) << ss.dump();
    ASSERT_TRUE(ss["pool"].contains("scope")) << ss["pool"].dump();
    EXPECT_EQ(ss["pool"]["scope"].get<std::string>(), "node");
    for (const char* key : {"connections", "workers", "hashrate", "total_accepted", "uptime"})
        EXPECT_TRUE(ss["pool"].contains(key)) << key;
    // No session on this node: its stratum rate is 0 while the pool hashes.
    EXPECT_DOUBLE_EQ(ss["pool"]["hashrate"].get<double>(), 0.0);
    EXPECT_DOUBLE_EQ(mi.rest_global_stats()["pool_hash_rate"].get<double>(), 86.6e9);
}
