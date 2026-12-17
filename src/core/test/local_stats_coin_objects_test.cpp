// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// /local_stats coin display objects (rides core_test).
//
// A coin's sharechain stats fn may publish two objects that /local_stats
// serves as they are:
//   node_shares   this node's own shares since it started (p2pool
//                 get_stale_counts);
//   pplns_window  the payout window and its decay.
//
// Pinned:
//   - absent when the coin has no stats fn, or its stats fn does not publish
//     them (every coin but the publisher keeps its payload);
//   - copied verbatim when published as objects;
//   - not served when the published value is not an object;
//   - "shares" keeps its sharechain-wide meaning beside node_shares.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <nlohmann/json.hpp>

#include <core/web_server.hpp>

namespace {

using core::MiningInterface;
using c2pool::address::Blockchain;
using json = nlohmann::json;

const json kNodeShares = {
    {"total", 10}, {"orphan", 2}, {"dead", 2}, {"orphan_announced", 2},
    {"dead_announced", 1}, {"stale_rate", 0.4},
};
const json kPplnsWindow = {
    {"window_shares", 8640}, {"share_period", 15}, {"window_seconds", 129600},
    {"half_life_shares", 2160}, {"half_life_seconds", 32400},
};

} // namespace

TEST(LocalStatsCoinObjects, AbsentWithoutAPublisher)
{
    MiningInterface none(false, nullptr, Blockchain::LITECOIN);
    json j = none.rest_local_stats();
    EXPECT_FALSE(j.contains("node_shares"));
    EXPECT_FALSE(j.contains("pplns_window"));

    MiningInterface plain(false, nullptr, Blockchain::LITECOIN);
    plain.set_sharechain_stats_fn([] {
        return json{{"total_shares", 7}, {"orphan_shares", 1}, {"dead_shares", 0}};
    });
    j = plain.rest_local_stats();
    EXPECT_FALSE(j.contains("node_shares"));
    EXPECT_FALSE(j.contains("pplns_window"));
}

TEST(LocalStatsCoinObjects, PublishedObjectsAreServedVerbatim)
{
    MiningInterface mi(false, nullptr, Blockchain::LITECOIN);
    mi.set_sharechain_stats_fn([] {
        return json{{"total_shares", 7}, {"orphan_shares", 1}, {"dead_shares", 0},
                    {"node_shares", kNodeShares}, {"pplns_window", kPplnsWindow}};
    });
    const json j = mi.rest_local_stats();
    ASSERT_TRUE(j.contains("node_shares"));
    ASSERT_TRUE(j.contains("pplns_window"));
    EXPECT_EQ(j["node_shares"], kNodeShares);
    EXPECT_EQ(j["pplns_window"], kPplnsWindow);
    // "shares" stays the sharechain-wide tally.
    EXPECT_EQ(j["shares"]["total"], 7);
    EXPECT_EQ(j["shares"]["orphan"], 1);
    EXPECT_EQ(j["shares"]["dead"], 0);
}

TEST(LocalStatsCoinObjects, OnlyObjectsAreServed)
{
    MiningInterface mi(false, nullptr, Blockchain::LITECOIN);
    mi.set_sharechain_stats_fn([] {
        return json{{"node_shares", 10}, {"pplns_window", nullptr}};
    });
    const json j = mi.rest_local_stats();
    EXPECT_FALSE(j.contains("node_shares"));
    EXPECT_FALSE(j.contains("pplns_window"));
}
