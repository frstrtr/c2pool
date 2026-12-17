// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// /local_stats pool-stats-site fields (rides core_test).
//
// p2pool forks serve these for pool listing monitors (p2poolBCH web.py
// local_stats, its test_web.py pins):
//   network_height        the template's height (the block it builds);
//   payment_scheme        "PPLNS", or "SOLO" on a node that pays one address;
//   last_block_found      ts of the newest found block (here: the
//                         /global_stats last_block row, the highest
//                         parent-chain row /recent_blocks lists as
//                         main_chain -- confirmed, or pending with no
//                         evidence against it; orphaned, stale and merged
//                         rows skipped);
//   miner_count           distinct miner addresses among the connected
//                         stratum workers (rigs of one address are one miner);
//   min_payout_threshold  the smallest payout, in coins.
//
// Pinned:
//   - every field, and its null when its source is absent (no template, no
//     found row, the payout floor unset);
//   - network_height from the WebServer template, else from the coin-work
//     feed (a coin target that drives its own work pipeline);
//   - miner_count dedupes rigs and skips an empty login;
//   - additive only: on a seeded MiningInterface every key /local_stats
//     served before, and its value, is unchanged (master's output for the
//     same seed, uptime removed, is the golden below).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <core/coin/node_iface.hpp>
#include <core/coin/work_view.hpp>
#include <core/uint256.hpp>
#include <core/web_server.hpp>

namespace {

using core::MiningInterface;
using c2pool::address::Blockchain;
using json = nlohmann::json;

const char* const kNewKeys[] = {"network_height", "payment_scheme", "last_block_found", "miner_count",
                                "min_payout_threshold"};

uint256 hash_of(unsigned tag)
{
    uint256 h;
    h.SetHex(std::string(60, '0') + [&] {
        char b[5];
        std::snprintf(b, sizeof b, "%04x", tag);
        return std::string(b);
    }());
    return h;
}

// BEGIN-SEED (the golden was taken from master with this seed)
// Two connected logins of one address (two rigs) and one of another, an
// empty login; found rows: a confirmed LTC block, a newer pending one, a
// newer orphaned one, a newer confirmed DOGE (merged) one.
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
    mi.register_stratum_worker("s4", worker("", ""));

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
}
// END-SEED

// The LTC template a coin node serves (height 100: the block it builds).
struct LtcNode : public core::coin::ICoinNode {
    json work_data = {
        {"previousblockhash", std::string(62, '0') + "ab"}, {"version", 0x20000000},
        {"height", 100}, {"bits", "207fffff"}, {"curtime", 1600000000},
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

} // namespace

TEST(LocalStatsPoolSiteFields, UnsetSourcesAreNull)
{
    MiningInterface mi(false, nullptr, Blockchain::LITECOIN);
    const json j = mi.rest_local_stats();
    for (const char* k : kNewKeys)
        ASSERT_TRUE(j.contains(k)) << k;
    EXPECT_TRUE(j["network_height"].is_null()) << "no template";
    EXPECT_EQ(j["payment_scheme"], "PPLNS") << "the default";
    EXPECT_TRUE(j["last_block_found"].is_null()) << "no found row";
    EXPECT_EQ(j["miner_count"], 0);
    EXPECT_TRUE(j["min_payout_threshold"].is_null()) << "the payout floor is unset";
}

TEST(LocalStatsPoolSiteFields, SeededValues)
{
    MiningInterface mi(false, nullptr, Blockchain::LITECOIN);
    seed(mi);
    mi.set_payment_scheme("SOLO");
    mi.set_min_payout_threshold_sat(3'000'000);   // p2pool LTC DUST_THRESHOLD 0.03
    const json j = mi.rest_local_stats();
    EXPECT_EQ(j["payment_scheme"], "SOLO");
    EXPECT_DOUBLE_EQ(j["min_payout_threshold"].get<double>(), 0.03);
    EXPECT_EQ(j["miner_count"], 2) << "two addresses: two rigs of one, one of the other; the empty login is none";
    EXPECT_EQ(j["last_block_found"], 1794500000u)
        << "the highest LTC row /recent_blocks lists as main_chain: the pending 3211900 with no evidence"
           " against it (no template: no height bound); the orphaned LTC row and the merged DOGE row are"
           " skipped";
    EXPECT_EQ(j["last_block_found"], mi.rest_global_stats()["last_block_ts"]) << "one rule for both endpoints";
    mi.set_min_payout_threshold_sat(0);
    EXPECT_DOUBLE_EQ(mi.rest_local_stats()["min_payout_threshold"].get<double>(), 0.0) << "0 is a value, not unset";
}

TEST(LocalStatsPoolSiteFields, NetworkHeightFromTheTemplateElseTheCoinWorkFeed)
{
    LtcNode node;
    MiningInterface mi(false, nullptr, Blockchain::LITECOIN);
    mi.set_coin_node(&node);
    mi.refresh_work();
    EXPECT_EQ(mi.rest_local_stats()["network_height"], 100) << "the WebServer template's height";

    MiningInterface feed(false, nullptr, Blockchain::DASH);
    feed.set_coin_work_fn([] {
        MiningInterface::CoinWorkInfo w;
        w.valid = true;
        w.network_difficulty = 28231.0;
        w.height = 2200000;
        return w;
    });
    EXPECT_EQ(feed.rest_local_stats()["network_height"], 2200000) << "a coin target's own work pipeline";
}

// master's /local_stats for seed() on MiningInterface(false, nullptr,
// LITECOIN), "uptime" removed (it counts seconds).
static const char* const kMasterGolden = R"json({"attempts_to_block":0,"attempts_to_merged_block":0,"attempts_to_share":4294967296,"aux_checks":0,"best_share":{"all_time":{"difficulty":0.0,"hash":"","miner":"","network_difficulty_at_share":0.0,"pct_basis":"current","pct_of_block":0.0,"timestamp":0},"network_difficulty":0.0,"round":{"difficulty":0.0,"hash":"","miner":"","network_difficulty_at_share":0.0,"pct_basis":"current","pct_of_block":0.0,"timestamp":0},"session":{"difficulty":0.0,"hash":"","miner":"","network_difficulty_at_share":0.0,"pct_basis":"current","pct_of_block":0.0,"timestamp":0}},"block_value":0.0,"block_value_fee":0.0,"block_value_miner":0.0,"block_value_miner_gross":0.0,"block_value_miner_net":0.0,"block_value_payments":0.0,"donation_percent":0.0,"donation_proportion":0.0,"efficiency":null,"efficiency_if_miner_perfect":null,"fee":0.0,"fee_percent":0.0,"fee_units":"percent","local_hashps":null,"merged_block_refusals_by_code":{},"merged_commitment_rule":{"checked":0,"last_reason":"","mode":"log-only","would_reject":0},"miner_dead_hash_rates":{"":0.0,"LMinerAddressAAAAAAAAAAAAAAAAAAAAA.rig1":0.0,"LMinerAddressAAAAAAAAAAAAAAAAAAAAA.rig2":0.0,"LMinerAddressBBBBBBBBBBBBBBBBBBBBB":0.0},"miner_hash_rates":{"":0.0,"LMinerAddressAAAAAAAAAAAAAAAAAAAAA.rig1":0.0,"LMinerAddressAAAAAAAAAAAAAAAAAAAAA.rig2":0.0,"LMinerAddressBBBBBBBBBBBBBBBBBBBBB":0.0},"miner_last_difficulties":{"":16.0,"LMinerAddressAAAAAAAAAAAAAAAAAAAAA":16.0,"LMinerAddressBBBBBBBBBBBBBBBBBBBBB":16.0},"mweb_degraded":false,"mweb_hold_seconds":0.0,"mweb_refusals":0,"mweb_refusals_by_code":{},"mweb_template_refusals":0,"my_hash_rates_in_last_hour":{"actual":0.0,"nonstale":0.0,"note":"from stratum worker hashrates","rewarded":0.0},"my_share_counts_in_last_hour":{"doa_stale_shares":0,"orphan_stale_shares":0,"shares":0,"stale_shares":0,"unstale_shares":0},"my_stale_proportions_in_last_hour":{"dead_stale":0.0,"orphan_stale":0.0,"stale":0.0},"node_fee":0.0,"node_fee_ltc":0.0,"node_role":"relay","peers":{"incoming":0,"outgoing":0},"protocol_version":3600,"shares":{"dead":0,"orphan":0,"total":0},"stratum_sessions":{"active":4,"hashing":4,"silent":0,"silent_floor_seconds":900,"stalled":0,"standby":0,"standby_elsewhere":0,"total":4},"template_degraded":{},"template_fee_outliers":0,"template_refresh":{"by_cause":{"block":0,"mweb":0,"share":0,"tx":0},"last_cause":null,"ms_last":0,"tx_changes":0,"tx_interval_ms":1000,"tx_unchanged":0},"template_tx_check":"strict","template_tx_refusals":{"by_code":{},"total":0},"v36_active":false,"v36_percentage":0.0,"v36native":0,"v36signaling":0,"version":"c2pool/0.1.0-alpha","warnings":["No block template received yet — waiting for daemon connection","No pool peers connected — share propagation disabled"],"workers_payout_warnings":[],"workers_silent":[]})json";

TEST(LocalStatsPoolSiteFields, ExistingKeysAndValuesAreUnchanged)
{
    MiningInterface mi(false, nullptr, Blockchain::LITECOIN);
    seed(mi);
    json j = mi.rest_local_stats();
    j.erase("uptime");
    for (const char* k : kNewKeys)
        j.erase(k);
    if (std::getenv("C2POOL_DUMP_LOCAL_STATS"))
        std::printf("LOCAL_STATS_DUMP %s\n", j.dump().c_str());
    // Every key of the golden keeps its value. Keys other changes add to
    // /local_stats are not part of this check.
    const json golden = json::parse(kMasterGolden);
    for (auto it = golden.begin(); it != golden.end(); ++it) {
        ASSERT_TRUE(j.contains(it.key())) << it.key();
        EXPECT_EQ(j[it.key()], it.value()) << it.key();
    }
}

// /global_stats network_height is /local_stats network_height: the height
// of the block the parent chain's template builds (the WebServer template's,
// else the coin-work summary's), null when not known. current_height stays
// the sharechain's.
TEST(LocalStatsPoolSiteFields, GlobalStatsServesTheSameNetworkHeight)
{
    {
        MiningInterface mi(false, nullptr, Blockchain::LITECOIN);
        const json g = mi.rest_global_stats();
        ASSERT_TRUE(g.contains("network_height")) << g.dump();
        EXPECT_TRUE(g["network_height"].is_null()) << "no template, no coin-work summary";
        EXPECT_EQ(g["network_height"], mi.rest_local_stats()["network_height"]);
    }
    {
        LtcNode node;
        MiningInterface mi(false, nullptr, Blockchain::LITECOIN);
        mi.set_coin_node(&node);
        mi.refresh_work();
        const json g = mi.rest_global_stats();
        EXPECT_EQ(g["network_height"], 100) << "the WebServer template's height";
        EXPECT_EQ(g["network_height"], mi.rest_local_stats()["network_height"]);
    }
    {
        MiningInterface feed(false, nullptr, Blockchain::DASH);
        auto valid = std::make_shared<bool>(true);
        feed.set_coin_work_fn([valid] {
            MiningInterface::CoinWorkInfo w;
            w.valid = *valid;
            w.network_difficulty = 28231.0;
            w.height = 2200000;
            return w;
        });
        feed.set_sharechain_stats_fn([] { return json{{"chain_height", 8940}}; });
        const json g = feed.rest_global_stats();
        EXPECT_EQ(g["network_height"], 2200000) << "a coin target's own work pipeline";
        EXPECT_EQ(g["network_height"], feed.rest_local_stats()["network_height"]);
        EXPECT_EQ(g["current_height"], 8940) << "the sharechain's height";
        *valid = false;
        EXPECT_TRUE(feed.rest_global_stats()["network_height"].is_null()) << "no valid summary";
    }
}
