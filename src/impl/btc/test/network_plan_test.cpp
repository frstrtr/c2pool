// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// network_plan_test.cpp -- what c2pool-btc reaches out to on its own
// (impl/btc/network_plan.hpp) and --offline (alias --no-discovery), as
// bip110's and dgb's plan_network (rides btc_share_test).
//
//   - the plan for a run without --offline (unchanged), --offline alone,
//     --offline with --coin-p2p-discover (ignored), with named sharechain
//     peers, and with --sharechain-port (the listener stays);
//   - the sharechain outbound target and the named-only dial candidates;
//   - main_btc parses both spellings, plans before the coin-source gate,
//     gates coin discovery, the NMC seeds and peer table, the default
//     sharechain seeds, the seed escalation, the named-only dials and the one
//     sharechain bind on the plan, and logs the offline line;
//   - the node's dial pass takes the named peers, never the store, when
//     named-only.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <impl/btc/network_plan.hpp>

namespace {

btc::NetworkPlan plan(bool discover, bool offline, std::size_t addnodes = 0, bool port_set = false)
{
    return btc::plan_network(btc::NetworkPlanInputs{discover, offline, addnodes, port_set});
}

std::string slurp(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace

TEST(BtcNetworkPlan, WithoutOfflineNothingChanges)
{
    for (bool discover : {false, true})
        for (std::size_t addnodes : {std::size_t{0}, std::size_t{2}})
            for (bool port_set : {false, true}) {
                const auto p = plan(discover, false, addnodes, port_set);
                EXPECT_EQ(p.coin_discover, discover);
                EXPECT_TRUE(p.merged_discover);
                EXPECT_TRUE(p.sharechain_seeds);
                EXPECT_FALSE(p.sharechain_named_only) << "learned peers are still dialed";
                EXPECT_TRUE(p.sharechain_listener) << "the listener is always bound";
                EXPECT_FALSE(p.discover_ignored);
            }
    // The historical outbound target: 4, or one per named peer.
    EXPECT_EQ(btc::sharechain_outbound_target(plan(false, false), 0), 4u);
    EXPECT_EQ(btc::sharechain_outbound_target(plan(false, false, 1), 1), 1u);
    EXPECT_EQ(btc::sharechain_outbound_target(plan(false, false, 3), 3), 3u);
}

TEST(BtcNetworkPlan, OfflineTurnsEveryDiscoveryAndTheListenerOff)
{
    const auto p = plan(false, true);
    EXPECT_FALSE(p.coin_discover);
    EXPECT_FALSE(p.merged_discover);
    EXPECT_FALSE(p.sharechain_seeds);
    EXPECT_TRUE(p.sharechain_named_only);
    EXPECT_FALSE(p.sharechain_listener);
    EXPECT_FALSE(p.discover_ignored);
    EXPECT_EQ(btc::sharechain_outbound_target(p, 0), 0u) << "offline, no named peer: no dial";
}

TEST(BtcNetworkPlan, OfflineWinsOverCoinP2pDiscover)
{
    const auto p = plan(true, true);
    EXPECT_FALSE(p.coin_discover);
    EXPECT_TRUE(p.discover_ignored);
    EXPECT_FALSE(p.sharechain_listener);
}

TEST(BtcNetworkPlan, OfflineDialsOnlyTheNamedPeersAndListensOnlyOnAGivenPort)
{
    const auto p = plan(false, true, 2);
    EXPECT_TRUE(p.sharechain_named_only);
    EXPECT_EQ(btc::sharechain_outbound_target(p, 2), 2u);
    EXPECT_FALSE(p.sharechain_listener);
    EXPECT_TRUE(plan(false, true, 2, /*port_set=*/true).sharechain_listener)
        << "--sharechain-port keeps the listener under --offline";

    const std::vector<NetService> named{NetService("127.0.0.1", 19333), NetService("127.0.0.1", 19334)};
    const auto c = btc::named_outbound_candidates(named);
    ASSERT_EQ(c.size(), 2u);
    EXPECT_EQ(c[0].addr, named[0]);
    EXPECT_EQ(c[1].addr, named[1]);
    EXPECT_TRUE(btc::named_outbound_candidates({}).empty()) << "offline, no named peer: no candidate";
}

TEST(BtcNetworkPlan, MainBtcRunsOnThePlan)
{
    const std::string s = slurp(BTC_MAIN_SRC);
    ASSERT_FALSE(s.empty()) << BTC_MAIN_SRC;
    EXPECT_NE(s.find("else if (arg == \"--offline\" || arg == \"--no-discovery\")\n        {\n            offline = true;"),
              std::string::npos);
    const auto plan_at = s.find("const btc::NetworkPlan net_plan = btc::plan_network(");
    ASSERT_NE(plan_at, std::string::npos);
    EXPECT_NE(s.find("/*sharechain_port_set=*/sharechain_port != 0});", plan_at), std::string::npos);
    const auto discover_at = s.find("coin_p2p_discover = net_plan.coin_discover;", plan_at);
    ASSERT_NE(discover_at, std::string::npos);
    EXPECT_LT(discover_at, s.find("if (!coin_p2p_discover && (bitcoind_host.empty() || bitcoind_port == 0))", plan_at))
        << "the coin-source gate sees the planned discovery";
    EXPECT_LT(discover_at, s.find("if (coin_p2p_discover) {", plan_at)) << "the coin peer manager follows the plan";
    EXPECT_NE(s.find("[BTC] offline: coin P2P discovery off, no coin inbound listener", plan_at), std::string::npos);
    // NMC: no seeds, no table dials.
    EXPECT_NE(s.find("pm_cfg.disable_discovery = !net_plan.merged_discover;"), std::string::npos);
    const auto nmc_seeds = s.find("if (!regtest && net_plan.merged_discover) {");
    ASSERT_NE(nmc_seeds, std::string::npos);
    EXPECT_LT(nmc_seeds, s.find("nmc::coin::nmc_dns_seeds(testnet)", nmc_seeds));
    // Sharechain: no default seed, no escalation, named only, one guarded bind.
    EXPECT_NE(s.find("(!net_plan.sharechain_seeds && sharechain_addnodes.empty())\n            ? btc::SharechainBootstrapMode::RegtestIsolated"),
              std::string::npos);
    EXPECT_NE(s.find("btc::sharechain_outbound_target(net_plan, sharechain_addnodes.size())"), std::string::npos);
    EXPECT_NE(s.find("|| !net_plan.sharechain_seeds)\n        p2p_node->set_seed_escalation_enabled(false);"), std::string::npos);
    const auto named = s.find("if (net_plan.sharechain_named_only) {");
    ASSERT_NE(named, std::string::npos);
    const auto set_named = s.find("p2p_node->set_outbound_named_only(std::move(named));", named);
    ASSERT_NE(set_named, std::string::npos);
    const auto start = s.find("p2p_node->start_outbound_connections();");
    EXPECT_LT(set_named, start) << "named-only is set before the first dial";
    const auto guard = s.find("if (net_plan.sharechain_listener)\n    {\n        p2p_node->core::Server::listen(effective_p2p_port);");
    ASSERT_NE(guard, std::string::npos) << "the sharechain bind is guarded by the plan";
    const auto bind = s.find("core::Server::listen(", guard);
    EXPECT_EQ(s.find("core::Server::listen("), bind) << "no other bind";
    EXPECT_EQ(s.find("core::Server::listen(", bind + 1), std::string::npos) << "no second bind";
    EXPECT_LT(bind, start);
}

TEST(BtcNetworkPlan, NodeDialPassTakesOnlyTheNamedPeers)
{
    const std::string s = slurp(BTC_NODE_SRC);
    ASSERT_FALSE(s.empty()) << BTC_NODE_SRC;
    const auto pick = s.find("auto good_peers = m_outbound_named_only ? btc::named_outbound_candidates(m_outbound_named)\n"
                             "                                                : get_good_peers(needed + 4);");
    ASSERT_NE(pick, std::string::npos);
    EXPECT_LT(pick, s.find("for (auto& ap : good_peers)", pick));
}
