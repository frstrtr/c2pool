// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// GET /api/miningcore/pools (rides core_test).
//
// Pool directories (Mining Scan and others) list a pool by polling one JSON
// endpoint in Miningcore's /api/pools shape. The node serves its primary
// chain there, built only from what /global_stats and /local_stats already
// serve.
//
// Pinned:
//   - the shape and Miningcore's required fields (coin.type, poolFeePercent,
//     poolStats.connectedMiners, poolStats.poolHashrate,
//     networkStats.blockHeight), with null where the source is absent;
//   - every value equals its /global_stats or /local_stats source;
//   - blockHeight is the chain tip (the template builds tip + 1), from the
//     WebServer template or the coin-work feed;
//   - totalBlocks and lastPoolBlockTime count confirmed primary-chain rows
//     only (pending, orphaned and merged rows are skipped);
//   - the route is wired in http_session.cpp and does not take /api/pools,
//     which the multipool dashboards read in another shape.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>

#ifndef C2POOL_SRC_ROOT
#error "C2POOL_SRC_ROOT must be defined for the route-wiring check"
#endif

namespace {

using core::MiningInterface;
using c2pool::address::Blockchain;
using json = nlohmann::json;

uint256 hash_of(unsigned tag)
{
    uint256 h;
    char b[5];
    std::snprintf(b, sizeof b, "%04x", tag);
    h.SetHex(std::string(60, '0') + b);
    return h;
}

// Two rigs of one address and one rig of another; found rows: a confirmed LTC
// block, a newer pending and a newer orphaned LTC block, a newer confirmed
// DOGE (merged) block.
void seed(MiningInterface& mi)
{
    auto worker = [](const std::string& user, const std::string& rig) {
        MiningInterface::WorkerInfo w;
        w.username = user;
        w.worker_name = rig;
        w.difficulty = 16.0;
        w.accepted = 3;
        return w;
    };
    mi.register_stratum_worker("s1", worker("LMinerAddressAAAAAAAAAAAAAAAAAAAAA", "rig1"));
    mi.register_stratum_worker("s2", worker("LMinerAddressAAAAAAAAAAAAAAAAAAAAA", "rig2"));
    mi.register_stratum_worker("s3", worker("LMinerAddressBBBBBBBBBBBBBBBBBBBBB", ""));

    using FB = MiningInterface::FoundBlock;
    auto row = [](uint64_t height, unsigned tag, uint64_t ts, MiningInterface::BlockStatus st,
                  const std::string& chain) {
        FB b;
        b.height = height;
        b.hash = hash_of(tag).GetHex();
        b.ts = ts;
        b.status = st;
        b.chain = chain;
        if (chain != "LTC")
            b.parent_hash = hash_of(0x100 + tag).GetHex();
        return b;
    };
    static const std::vector<FB> on_disk = {
        row(3211872, 0x11, 1794498365, MiningInterface::BlockStatus::confirmed, "LTC"),
        row(3211900, 0x12, 1794500000, MiningInterface::BlockStatus::pending, "LTC"),
        row(3211950, 0x13, 1794600000, MiningInterface::BlockStatus::orphaned, "LTC"),
        row(6463962, 0x14, 1794700000, MiningInterface::BlockStatus::confirmed, "DOGE"),
    };
    mi.set_found_block_persistence([](const FB&) { return true; }, [] { return on_disk; });
    mi.load_persisted_found_blocks();

    // The share chain holds shares of three payout addresses; the P2P pool
    // runs at 2 GH/s.
    mi.set_sharechain_stats_fn([] {
        return json{{"total_shares", 30},
                    {"chain_height", 30},
                    {"shares_by_miner", {{"LA", 10}, {"LB", 10}, {"LC", 10}}}};
    });
    mi.set_pool_hashrate_fn([] { return 2.0e9; });
}

// The LTC template a coin node serves (height 100: the block it builds).
struct LtcNode : public core::coin::ICoinNode {
    json work_data = {
        {"previousblockhash", std::string(62, '0') + "ab"}, {"version", 0x20000000},
        {"height", 100}, {"bits", "1d00ffff"}, {"curtime", 1600000000},
        {"coinbasevalue", 5000000000LL}, {"transactions", json::array()},
        {"rules", json::array({"csv", "!segwit", "taproot"})},
    };
    core::coin::WorkView get_work_view() override
    {
        core::coin::WorkView v;
        v.m_data = work_data;
        return v;
    }
    bool submit_block_hex(const std::string&, bool) override { return true; }
    bool is_embedded() const override { return false; }
    bool has_rpc() const override { return true; }
};

const json& only_pool(const json& j)
{
    static const json empty = json::object();
    if (!j.contains("pools") || !j["pools"].is_array() || j["pools"].size() != 1)
        return empty;
    return j["pools"][0];
}

} // namespace

TEST(MiningcorePools, ShapeAndNullsOnABareNode)
{
    MiningInterface mi(false, nullptr, Blockchain::LITECOIN);
    const json j = mi.rest_miningcore_pools();
    ASSERT_TRUE(j.contains("pools") && j["pools"].is_array());
    ASSERT_EQ(j["pools"].size(), 1u);
    const json& p = only_pool(j);

    EXPECT_EQ(p["id"], "ltc");
    EXPECT_EQ(p["coin"]["type"], "LTC");
    EXPECT_EQ(p["coin"]["algorithm"], "Scrypt");
    EXPECT_TRUE(p["poolFeePercent"].is_number());
    EXPECT_EQ(p["paymentProcessing"]["payoutScheme"], "PPLNS");
    EXPECT_TRUE(p["poolStats"]["connectedMiners"].is_number());
    EXPECT_TRUE(p["poolStats"]["poolHashrate"].is_number());
    EXPECT_EQ(p["networkStats"]["networkType"], "mainnet");
    EXPECT_TRUE(p["networkStats"].contains("blockHeight"));
    EXPECT_TRUE(p["networkStats"]["blockHeight"].is_null()) << "no template yet";
    EXPECT_EQ(p["totalBlocks"], 0u);
    EXPECT_TRUE(p["lastPoolBlockTime"].is_null()) << "no confirmed block";
    EXPECT_FALSE(p.contains("totalPaid")) << "payouts are in the coinbase: no payment total to report";
}

TEST(MiningcorePools, SeededValuesMatchTheirSources)
{
    LtcNode node;
    MiningInterface mi(false, nullptr, Blockchain::LITECOIN);
    seed(mi);
    mi.set_coin_node(&node);
    mi.refresh_work();
    mi.set_pool_fee_percent(1.5);
    mi.set_payment_scheme("SOLO");
    mi.set_min_payout_threshold_sat(3'000'000);

    const json gs = mi.rest_global_stats();
    const json ls = mi.rest_local_stats();
    const json p = only_pool(mi.rest_miningcore_pools());
    ASSERT_FALSE(p.empty());

    EXPECT_DOUBLE_EQ(p["poolFeePercent"].get<double>(), 1.5);
    EXPECT_EQ(p["paymentProcessing"]["payoutScheme"], "SOLO");
    EXPECT_DOUBLE_EQ(p["paymentProcessing"]["minimumPayment"].get<double>(), 0.03);

    EXPECT_EQ(p["poolStats"]["connectedMiners"], 3) << "payout addresses in the share-chain window, pool-wide";
    EXPECT_EQ(p["poolStats"]["connectedMiners"], gs["unique_miners"]);
    EXPECT_EQ(p["poolStats"]["connectedWorkers"], 3) << "stratum sessions on this node";
    EXPECT_EQ(p["poolStats"]["connectedWorkers"], gs["local_workers"]);
    EXPECT_DOUBLE_EQ(p["poolStats"]["poolHashrate"].get<double>(), gs["pool_hash_rate"].get<double>());
    EXPECT_DOUBLE_EQ(p["poolStats"]["poolHashrate"].get<double>(), 2.0e9);

    EXPECT_EQ(p["networkStats"]["blockHeight"], 99) << "the tip: the template builds height 100";
    EXPECT_EQ(p["networkStats"]["blockHeight"].get<int64_t>() + 1, ls["network_height"].get<int64_t>());
    EXPECT_DOUBLE_EQ(p["networkStats"]["networkDifficulty"].get<double>(),
                     gs["network_block_difficulty"].get<double>());
    EXPECT_GT(p["networkStats"]["networkDifficulty"].get<double>(), 0.0);
    EXPECT_DOUBLE_EQ(p["networkStats"]["networkHashrate"].get<double>(), gs["network_hashrate"].get<double>());

    EXPECT_EQ(p["totalBlocks"], 1u)
        << "one confirmed LTC row: the pending and orphaned LTC rows and the merged DOGE row are skipped";
    EXPECT_EQ(p["lastPoolBlockTime"], "2026-11-12T15:46:05Z") << "ISO 8601 of last_block_found (1794498365)";
    EXPECT_EQ(ls["last_block_found"], 1794498365u);
}

TEST(MiningcorePools, DashFromTheCoinWorkFeed)
{
    MiningInterface mi(false, nullptr, Blockchain::DASH);
    mi.set_coin_work_fn([] {
        MiningInterface::CoinWorkInfo w;
        w.valid = true;
        w.network_difficulty = 28231.0;
        w.height = 2200000;
        return w;
    });
    const json p = only_pool(mi.rest_miningcore_pools());
    ASSERT_FALSE(p.empty());
    EXPECT_EQ(p["id"], "dash");
    EXPECT_EQ(p["coin"]["type"], "DASH");
    EXPECT_EQ(p["coin"]["algorithm"], "X11");
    EXPECT_EQ(p["networkStats"]["blockHeight"], 2199999);
}

TEST(MiningcorePools, RouteIsWiredAndLeavesApiPoolsAlone)
{
    std::ifstream f(std::string(C2POOL_SRC_ROOT) + "/core/http_session.cpp");
    ASSERT_TRUE(f.good());
    const std::string src((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    const auto at = src.find("target == \"/api/miningcore/pools\"");
    ASSERT_NE(at, std::string::npos) << "the route is not wired";
    EXPECT_NE(src.find("rest_miningcore_pools()", at), std::string::npos);
    EXPECT_EQ(src.find("target == \"/api/pools\""), std::string::npos)
        << "/api/pools belongs to the multipool dashboards (another shape)";
}
