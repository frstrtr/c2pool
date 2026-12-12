// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// network_plan_test.cpp -- what c2pool-dgb --run reaches out to on its own
// (impl/dgb/network_plan.hpp), and --offline (alias --no-discovery), as
// bip110's plan_network (rides dgb_work_source_test).
//
//   - the plan for --run alone, --coin-p2p-discover, --sharechain-addnode,
//     --regtest, --offline alone, --offline with --coin-p2p-discover (ignored)
//     and --offline with named sharechain peers (public_ip_probe: off under
//     --offline and --regtest);
//   - the outbound candidates: the named peers only when the plan says so;
//   - main_dgb parses both spellings, calls plan_network before anything
//     dials, gates the coin peer manager, the DOGE seeds, the default
//     sharechain seed and the /node_info public-IP probe on it, dials only
//     the named sharechain peers offline, and logs the offline line.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <impl/dgb/network_plan.hpp>

namespace {

dgb::NetworkPlan plan(bool discover, bool offline, std::size_t addnodes = 0, bool regtest = false)
{
    return dgb::plan_network(dgb::NetworkPlanInputs{discover, offline, addnodes, regtest});
}

std::string main_src()
{
    std::ifstream f(DGB_MAIN_SRC);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace

TEST(DgbNetworkPlan, RunAloneSeedsTheSharechainAndDiscoversNoCoinPeers)
{
    const auto p = plan(false, false);
    EXPECT_FALSE(p.coin_discover) << "coin discovery is opt-in on DGB";
    EXPECT_TRUE(p.doge_discover);
    EXPECT_TRUE(p.sharechain_default_seeds);
    EXPECT_FALSE(p.sharechain_named_only);
    EXPECT_FALSE(p.discover_ignored);
    EXPECT_TRUE(p.public_ip_probe);
}

TEST(DgbNetworkPlan, CoinP2pDiscoverArmsCoinDiscovery)
{
    const auto p = plan(true, false);
    EXPECT_TRUE(p.coin_discover);
    EXPECT_TRUE(p.sharechain_default_seeds);
    EXPECT_FALSE(p.discover_ignored);
}

TEST(DgbNetworkPlan, NamedSharechainPeersOrRegtestDropTheDefaultSeed)
{
    EXPECT_FALSE(plan(false, false, 1).sharechain_default_seeds);
    EXPECT_FALSE(plan(false, false, 1).sharechain_named_only) << "without --offline learned peers are still dialed";
    EXPECT_FALSE(plan(false, false, 0, true).sharechain_default_seeds);
    EXPECT_TRUE(plan(false, false, 1).public_ip_probe);
    EXPECT_FALSE(plan(false, false, 0, true).public_ip_probe) << "no public-IP probe under --regtest";
    EXPECT_TRUE(plan(true, false).public_ip_probe);
}

TEST(DgbNetworkPlan, OfflineTurnsEveryDiscoveryOff)
{
    const auto p = plan(false, true);
    EXPECT_FALSE(p.coin_discover);
    EXPECT_FALSE(p.doge_discover);
    EXPECT_FALSE(p.sharechain_default_seeds);
    EXPECT_TRUE(p.sharechain_named_only) << "offline with no named peer dials nothing";
    EXPECT_FALSE(p.discover_ignored);
    EXPECT_FALSE(p.public_ip_probe);
}

TEST(DgbNetworkPlan, OfflineWinsOverCoinP2pDiscover)
{
    const auto p = plan(true, true);
    EXPECT_FALSE(p.coin_discover);
    EXPECT_FALSE(p.doge_discover);
    EXPECT_FALSE(p.sharechain_default_seeds);
    EXPECT_TRUE(p.discover_ignored);
    EXPECT_FALSE(p.public_ip_probe);
}

TEST(DgbNetworkPlan, OfflineDialsOnlyTheNamedSharechainPeers)
{
    const auto p = plan(false, true, 2);
    EXPECT_TRUE(p.sharechain_named_only);
    EXPECT_FALSE(p.sharechain_default_seeds);

    const std::vector<NetService> named{NetService("127.0.0.1", 15024), NetService("127.0.0.1", 15025)};
    const std::vector<NetService> good{NetService("203.0.113.7", 5024), NetService("127.0.0.1", 15024)};
    EXPECT_EQ(dgb::outbound_candidates(p.sharechain_named_only, named, good), named);
    EXPECT_TRUE(dgb::outbound_candidates(true, {}, good).empty()) << "offline, no named peer: no dial";
    EXPECT_EQ(dgb::outbound_candidates(false, named, good), good);
}

TEST(DgbNetworkPlan, MainDgbRunsOnThePlan)
{
    const std::string s = main_src();
    ASSERT_FALSE(s.empty()) << DGB_MAIN_SRC;
    EXPECT_NE(s.find("std::strcmp(argv[i], \"--offline\") == 0 || std::strcmp(argv[i], \"--no-discovery\") == 0) offline = true;"),
              std::string::npos);
    // The plan is made first in run_node, and discovery follows it.
    const auto plan_at = s.find("const dgb::NetworkPlan net_plan = dgb::plan_network(");
    ASSERT_NE(plan_at, std::string::npos);
    const auto discover_at = s.find("coin_p2p_discover = net_plan.coin_discover;", plan_at);
    ASSERT_NE(discover_at, std::string::npos);
    const auto ioc_at = s.find("io::io_context ioc;", plan_at);
    EXPECT_LT(discover_at, ioc_at) << "the coin discovery flag is planned before anything runs";
    EXPECT_LT(plan_at, s.find("if (coin_p2p_discover) {", plan_at)) << "the coin peer manager follows the plan";
    EXPECT_NE(s.find("[DGB] offline: coin P2P discovery off, no coin inbound listener", plan_at), std::string::npos);
    // The default sharechain seed, the DOGE seeds and the sharechain dials.
    EXPECT_NE(s.find("/*isolated=*/regtest || !net_plan.sharechain_default_seeds"), std::string::npos);
    EXPECT_NE(s.find("pm_cfg.disable_discovery = !net_plan.doge_discover;"), std::string::npos);
    EXPECT_NE(s.find("if (net_plan.public_ip_probe)\n            mi->auto_detect_external_info();"),
              std::string::npos) << "the /node_info public-IP probe follows the plan";
    const auto seeds = s.find("if (net_plan.doge_discover) {");
    ASSERT_NE(seeds, std::string::npos);
    EXPECT_LT(seeds, s.find("broadcaster->peer_manager().set_dns_seeds(", seeds));
    const auto named = s.find("if (net_plan.sharechain_named_only) {");
    ASSERT_NE(named, std::string::npos);
    EXPECT_LT(named, s.find("p2p_node.set_outbound_named_only(std::move(named));", named));
    EXPECT_LT(named, s.find("p2p_node.start_outbound_connections();")) << "named-only is set before the first dial";
    EXPECT_NE(s.find("v36_ratchet,\n                        coin_p2p_exclusive,\n                        offline,\n"), std::string::npos) << "--offline reaches run_node";
}
