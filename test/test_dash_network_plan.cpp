// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// test_dash_network_plan.cpp -- what c2pool-dash --run reaches out to on its
// own (impl/dash/network_plan.hpp) and --offline (alias --no-discovery), as
// bip110's and dgb's plan_network (rides test_dash_stratum_work_source).
//
//   - the plan without --offline (unchanged), with --offline, with
//     --coin-p2p-discover (ignored) and with --listen (the listener stays);
//   - the run arm: under --offline the embedded opt-in implies no discovery,
//     and with no --coin-p2p-connect it arms no coin feed;
//   - main_dash parses both spellings, carries the flag in PeeringConfig,
//     plans before the arm and the coin dial, suppresses the sharechain seeds,
//     the listener (unless --listen) and gossip dials, and logs the offline
//     line.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <string>

#include <impl/dash/coin/arm_resolution.hpp>
#include <impl/dash/network_plan.hpp>

namespace {

dash::NetworkPlan plan(bool discover, bool offline, bool listen_set = false)
{
    return dash::plan_network(dash::NetworkPlanInputs{discover, offline, listen_set});
}

std::string slurp(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace

TEST(DashNetworkPlan, WithoutOfflineNothingChanges)
{
    for (bool discover : {false, true})
        for (bool listen_set : {false, true}) {
            const auto p = plan(discover, false, listen_set);
            EXPECT_EQ(p.coin_discover, discover);
            EXPECT_TRUE(p.coin_discover_implied_ok);
            EXPECT_TRUE(p.sharechain_seeds);
            EXPECT_FALSE(p.sharechain_named_only);
            EXPECT_TRUE(p.sharechain_listener);
            EXPECT_FALSE(p.discover_ignored);
        }
}

TEST(DashNetworkPlan, OfflineTurnsEveryDiscoveryAndTheListenerOff)
{
    const auto p = plan(false, true);
    EXPECT_FALSE(p.coin_discover);
    EXPECT_FALSE(p.coin_discover_implied_ok);
    EXPECT_FALSE(p.sharechain_seeds);
    EXPECT_TRUE(p.sharechain_named_only);
    EXPECT_FALSE(p.sharechain_listener);
    EXPECT_FALSE(p.discover_ignored);

    const auto d = plan(true, true);
    EXPECT_FALSE(d.coin_discover) << "--offline wins over --coin-p2p-discover";
    EXPECT_TRUE(d.discover_ignored);

    EXPECT_TRUE(plan(false, true, /*listen_set=*/true).sharechain_listener) << "--listen keeps the listener";
}

TEST(DashNetworkPlan, OfflineEmbeddedOptInImpliesNoDiscovery)
{
    using dash::coin::ArmInputs;
    using dash::coin::resolve_embedded_arm;
    // --embedded-mainnet alone: discovery implied (unchanged).
    auto r = resolve_embedded_arm(ArmInputs{false, true, false, false});
    EXPECT_TRUE(r.discover_implied);
    EXPECT_TRUE(r.coin_feed_armed);
    // --offline: no implied discovery, so no coin feed without --coin-p2p-connect.
    r = resolve_embedded_arm(ArmInputs{false, true, false, false, /*offline=*/true});
    EXPECT_FALSE(r.discover_implied);
    EXPECT_FALSE(r.coin_feed_armed);
    EXPECT_EQ(r.arm, dash::coin::WorkArm::DashdFallback);
    EXPECT_EQ(r.reason, dash::coin::ArmReason::NoCoinStateFeed);
    // --offline with --coin-p2p-connect: the named peer feeds the arm.
    r = resolve_embedded_arm(ArmInputs{false, true, true, false, /*offline=*/true});
    EXPECT_FALSE(r.discover_implied);
    EXPECT_TRUE(r.coin_feed_armed);
    EXPECT_EQ(r.arm, dash::coin::WorkArm::EmbeddedEligible);
}

TEST(DashNetworkPlan, OfflineEmbeddedArmNeedsANamedCoinPeer)
{
    EXPECT_TRUE(dash::offline_embedded_lacks_coin_peer(true, true, false));
    EXPECT_FALSE(dash::offline_embedded_lacks_coin_peer(true, true, true)) << "--coin-p2p-connect feeds the arm";
    EXPECT_FALSE(dash::offline_embedded_lacks_coin_peer(true, false, false)) << "dashd arm: no coin feed needed";
    EXPECT_FALSE(dash::offline_embedded_lacks_coin_peer(false, true, false)) << "without --offline discovery is implied";
}

TEST(DashNetworkPlan, MainDashRunsOnThePlan)
{
    const std::string s = slurp(DASH_MAIN_SRC);
    ASSERT_FALSE(s.empty()) << DASH_MAIN_SRC;
    EXPECT_NE(s.find("else if (std::strcmp(argv[i], \"--offline\") == 0 || std::strcmp(argv[i], \"--no-discovery\") == 0)\n"
                     "            offline = true;"),
              std::string::npos);
    const auto carried = s.find("peer.offline = offline;");
    ASSERT_NE(carried, std::string::npos);
    const auto overlay = s.find("if (rc.file_set(\"coin_p2p.offline\") && rc.get_string(\"coin_p2p.offline\").value_or(\"\") == \"true\") offline = true;");
    ASSERT_NE(overlay, std::string::npos) << "the settings-file key coin_p2p.offline is applied";
    EXPECT_LT(overlay, carried);
    // --offline with the embedded arm and no named coin peer is refused before run_node.
    const auto refuse = s.find("if (dash::offline_embedded_lacks_coin_peer(peer.offline, embedded_mainnet, !coin_p2p_targets.empty())) {");
    ASSERT_NE(refuse, std::string::npos);
    EXPECT_LT(refuse, s.find("return 2;", refuse));
    EXPECT_LT(s.find("return 2;", refuse), s.find("return run_node(", refuse));

    const auto report = s.find("    report_peering(peer, testnet);\n");
    ASSERT_NE(report, std::string::npos);
    const auto plan_at = s.find("const dash::NetworkPlan net_plan = dash::plan_network(dash::NetworkPlanInputs{\n"
                                "        coin_p2p_discover, peer.offline, peer.listen_set});", report);
    ASSERT_NE(plan_at, std::string::npos);
    const auto planned = s.find("coin_p2p_discover = net_plan.coin_discover;", plan_at);
    ASSERT_NE(planned, std::string::npos);
    EXPECT_NE(s.find("[run] offline: coin P2P discovery off, no coin inbound listener", plan_at), std::string::npos);

    // The sharechain: no seed, no listener without --listen, named peers only.
    const auto seeds = s.find("/*regtest=*/!net_plan.sharechain_seeds,", plan_at);
    ASSERT_NE(seeds, std::string::npos);
    const auto no_listen = s.find("const bool connect_only = (!peer.connects.empty() && !peer.listen_set) || !net_plan.sharechain_listener;", plan_at);
    ASSERT_NE(no_listen, std::string::npos);
    const auto bind_gate = s.find("if (!connect_only) {", no_listen);
    ASSERT_NE(bind_gate, std::string::npos);
    EXPECT_EQ(s.find("p2p_node.core::Server::listen("), s.find("p2p_node.core::Server::listen(", bind_gate))
        << "no sharechain bind before the gate";
    const auto named = s.find("if (!peer.connects.empty() || net_plan.sharechain_named_only) {", no_listen);
    ASSERT_NE(named, std::string::npos);
    const auto only = s.find("p2p_node.set_connect_only(configured);", named);
    const auto none = s.find("if (configured.empty())\n            p2p_node.set_target_outbound_peers(0);", named);
    const auto start = s.find("p2p_node.start_outbound_connections();", named);
    ASSERT_NE(only, std::string::npos);
    ASSERT_NE(none, std::string::npos);
    EXPECT_LT(only, start);
    EXPECT_LT(none, start) << "the dial set is fixed before the first dial";

    // The coin side: the arm sees --offline, discovery follows the plan.
    const auto arm = s.find("/*offline=*/!net_plan.coin_discover_implied_ok });", plan_at);
    ASSERT_NE(arm, std::string::npos);
    EXPECT_LT(planned, arm) << "the arm sees the planned discovery";
    EXPECT_LT(arm, s.find("const bool coin_p2p_discover_eff = coin_p2p_discover || run_arm.discover_implied;", arm));
    // No public-IP probe offline; /node_info reports the bound port only.
    EXPECT_NE(s.find("if (!peer.offline)\n            mi->auto_detect_external_info();"), std::string::npos);
    EXPECT_EQ(s.find("mi->auto_detect_external_info();"), s.find("mi->auto_detect_external_info();",
              s.find("if (!peer.offline)\n            mi->auto_detect_external_info();")));
    EXPECT_NE(s.find("mi->set_p2p_port(p2p_node.core::Server::listen_port_or_none().value_or(0));"), std::string::npos);
    EXPECT_EQ(s.find("mi->set_p2p_port(bind_port);"), std::string::npos);
}
