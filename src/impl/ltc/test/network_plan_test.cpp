// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// network_plan_test.cpp -- what c2pool (LTC) reaches out to on its own
// (impl/ltc/network_plan.hpp) and --offline (alias --no-discovery), as
// bip110's and dgb's plan_network (rides share_test).
//
//   - the plan without --offline (unchanged), with --offline, and with
//     --offline and a given sharechain port (the listener stays);
//   - a broadcaster's discovery is off under --offline unless connect-only
//     peers are named (connect-only already turns it off and redials them);
//   - the named-only dial candidates;
//   - main_ltc parses both spellings, plans after the config file, gates the
//     embedded LTC broadcaster's and the merged broadcasters' seeds and peer
//     tables, the default sharechain seeds, the named-only dials and both
//     sharechain binds on the plan, and logs the offline line;
//   - the node's dial pass takes the named peers, never the store, when
//     named-only.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

#include <impl/ltc/network_plan.hpp>

namespace {

std::string slurp(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// The end of the brace block opened at the first '{' at or after `at`.
std::size_t block_end(const std::string& s, std::size_t at)
{
    int depth = 0;
    for (auto i = s.find('{', at); i < s.size(); ++i) {
        if (s[i] == '{') ++depth;
        else if (s[i] == '}' && --depth == 0) return i;
    }
    return std::string::npos;
}

// Every occurrence of `call` lies inside [open, close].
bool all_inside(const std::string& s, const std::string& call, std::size_t open, std::size_t close)
{
    std::size_t n = 0;
    for (auto at = s.find(call); at != std::string::npos; at = s.find(call, at + 1), ++n)
        if (at < open || at > close) return false;
    return n > 0;
}

std::size_t count_of(const std::string& s, const std::string& needle)
{
    std::size_t n = 0;
    for (auto at = s.find(needle); at != std::string::npos; at = s.find(needle, at + 1))
        ++n;
    return n;
}

} // namespace

TEST(LtcNetworkPlan, WithoutOfflineNothingChanges)
{
    for (bool port_set : {false, true}) {
        const auto p = ltc::plan_network(ltc::NetworkPlanInputs{false, port_set});
        EXPECT_TRUE(p.coin_discover);
        EXPECT_TRUE(p.merged_discover);
        EXPECT_TRUE(p.sharechain_default_seeds);
        EXPECT_FALSE(p.sharechain_named_only) << "learned peers are still dialed";
        EXPECT_TRUE(p.sharechain_listener) << "the listener is always bound";
    }
    EXPECT_FALSE(ltc::broadcaster_discovery_off(true, false));
    EXPECT_FALSE(ltc::broadcaster_discovery_off(true, true));
}

TEST(LtcNetworkPlan, OfflineTurnsEveryDiscoveryAndTheListenerOff)
{
    const auto p = ltc::plan_network(ltc::NetworkPlanInputs{true, false});
    EXPECT_FALSE(p.coin_discover);
    EXPECT_FALSE(p.merged_discover);
    EXPECT_FALSE(p.sharechain_default_seeds);
    EXPECT_TRUE(p.sharechain_named_only);
    EXPECT_FALSE(p.sharechain_listener);
    EXPECT_TRUE(ltc::broadcaster_discovery_off(p.coin_discover, false)) << "no seeds, no table dials";
    EXPECT_FALSE(ltc::broadcaster_discovery_off(p.coin_discover, true))
        << "connect-only peers keep their redial (discovery is already off there)";
}

TEST(LtcNetworkPlan, OfflineListensOnlyOnAGivenPort)
{
    EXPECT_TRUE(ltc::plan_network(ltc::NetworkPlanInputs{true, true}).sharechain_listener)
        << "--p2pool-port keeps the listener under --offline";
    EXPECT_TRUE(ltc::plan_network(ltc::NetworkPlanInputs{true, true}).sharechain_named_only);
}

TEST(LtcNetworkPlan, NamedCandidatesAreTheNamedPeersOnly)
{
    const std::vector<NetService> named{NetService("127.0.0.1", 19326), NetService("127.0.0.1", 19336)};
    const auto c = ltc::named_outbound_candidates(named);
    ASSERT_EQ(c.size(), 2u);
    EXPECT_EQ(c[0].addr, named[0]);
    EXPECT_EQ(c[1].addr, named[1]);
    EXPECT_TRUE(ltc::named_outbound_candidates({}).empty()) << "offline, no named peer: no candidate";
}

TEST(LtcNetworkPlan, MainLtcRunsOnThePlan)
{
    const std::string s = slurp(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp");
    ASSERT_FALSE(s.empty());
    EXPECT_NE(s.find("if (arg == \"--offline\" || arg == \"--no-discovery\") {\n            offline = true;"),
              std::string::npos);
    EXPECT_NE(s.find("p2p_port = cfg[\"port\"].as<int>();\n                p2p_port_from_config = true;"),
              std::string::npos);
    const auto plan_at = s.find("const ltc::NetworkPlan net_plan = ltc::plan_network(");
    ASSERT_NE(plan_at, std::string::npos);
    const auto overlay = s.find("if (rc.file_set(\"coin_p2p.offline\") && rc.get_string(\"coin_p2p.offline\").value_or(\"\") == \"true\") offline = true;");
    ASSERT_NE(overlay, std::string::npos) << "the settings-file key coin_p2p.offline is applied";
    EXPECT_LT(overlay, plan_at);
    // No public-IP probe offline; /node_info reports a port only when one is bound.
    EXPECT_NE(s.find("if (!offline)\n                web_server.get_mining_interface()->auto_detect_external_info();"),
              std::string::npos);
    EXPECT_EQ(count_of(s, "auto_detect_external_info();"), 1u);
    EXPECT_NE(s.find("net_plan.sharechain_listener ? static_cast<uint16_t>(p2p_port) : uint16_t{0});"), std::string::npos);
    EXPECT_NE(s.find("if (net_plan.sharechain_listener)\n                LOG_INFO << \"Enhanced C2Pool sharechain node started successfully on port \""),
              std::string::npos);
    EXPECT_NE(s.find("offline, /*sharechain_port_set=*/cli_explicit.count(\"p2p_port\") > 0 || p2p_port_from_config});",
                     plan_at), std::string::npos);
    EXPECT_NE(s.find("LOG_INFO << \"offline: coin P2P discovery off, no coin inbound listener", plan_at),
              std::string::npos);

    // The embedded LTC broadcaster: discovery off, no seeds.
    const auto ltc_off = s.find("ltc_pm_cfg.disable_discovery = ltc::broadcaster_discovery_off(\n"
                                "                    net_plan.coin_discover, !ltc_pm_cfg.connect_only.empty());");
    ASSERT_NE(ltc_off, std::string::npos);
    EXPECT_LT(plan_at, ltc_off);
    const auto ltc_seeds = s.find("if (net_plan.coin_discover) {\n                    pm.set_dns_seeds(");
    ASSERT_NE(ltc_seeds, std::string::npos);
    EXPECT_EQ(count_of(s, "pm.set_dns_seeds("), 1u) << "no unguarded LTC seed wiring";
    const auto ltc_seeds_end = block_end(s, ltc_seeds);
    for (const char* call : {"pm.set_dns_seeds(", "pm.set_fixed_seeds(", "pm.set_http_peer_seeds("})
        EXPECT_TRUE(all_inside(s, call, ltc_seeds, ltc_seeds_end)) << call << " outside the guard";

    // The merged broadcasters: discovery off, no seeds.
    EXPECT_NE(s.find("if (ltc::broadcaster_discovery_off(net_plan.merged_discover,\n"
                     "                                                               !pm_cfg.connect_only.empty()))\n"
                     "                                pm_cfg.disable_discovery = true;"),
              std::string::npos);
    const auto merged_seeds = s.find("if (net_plan.merged_discover) {\n"
                                     "                                if (cfg.symbol == \"DOGE\" || cfg.symbol == \"doge\") {");
    ASSERT_NE(merged_seeds, std::string::npos);
    const auto merged_seeds_end = block_end(s, merged_seeds);
    for (const char* call : {"broadcaster->peer_manager().set_dns_seeds(",
                             "broadcaster->peer_manager().set_fixed_seeds(",
                             "broadcaster->peer_manager().set_http_peer_seeds("})
        EXPECT_TRUE(all_inside(s, call, merged_seeds, merged_seeds_end)) << call << " outside the guard";

    // The sharechain: no default seed, named only, guarded binds.
    EXPECT_NE(s.find("if (settings->m_testnet || !net_plan.sharechain_default_seeds)\n"
                     "                    ltc_p2p_config->pool()->m_bootstrap_addrs.clear();"),
              std::string::npos);
    const auto named = s.find("if (net_plan.sharechain_named_only) {");
    ASSERT_NE(named, std::string::npos);
    const auto set_named = s.find("p2p_node->set_outbound_named_only(std::move(named));", named);
    ASSERT_NE(set_named, std::string::npos);
    EXPECT_LT(s.find("p2p_node->set_target_outbound_peers(named.size());", named), set_named);
    EXPECT_LT(set_named, s.find("p2p_node->start_outbound_connections();", set_named))
        << "named-only is set before the first dial";
    const auto guard = s.find("if (net_plan.sharechain_listener) {\n"
                              "                    p2p_node->core::Server::listen(static_cast<uint16_t>(p2p_port));");
    ASSERT_NE(guard, std::string::npos);
    EXPECT_EQ(count_of(s, "core::Server::listen("), 1u) << "one sharechain bind";
    EXPECT_NE(s.find("if (net_plan.sharechain_listener)   // --offline without --p2pool-port: no listener\n"
                     "                enhanced_node->listen(p2p_port);"),
              std::string::npos) << "the --sharechain mode bind too";
    EXPECT_EQ(count_of(s, "enhanced_node->listen("), 1u);
}

TEST(LtcNetworkPlan, NodeDialPassTakesOnlyTheNamedPeers)
{
    const std::string s = slurp(std::string(C2POOL_IMPL_DIR) + "/ltc/node.cpp");
    ASSERT_FALSE(s.empty());
    const auto pick = s.find("auto good_peers = m_outbound_named_only ? ltc::named_outbound_candidates(m_outbound_named)\n"
                             "                                                : get_good_peers(needed + 4);");
    ASSERT_NE(pick, std::string::npos);
    EXPECT_LT(pick, s.find("for (auto& ap : good_peers)", pick));
}
