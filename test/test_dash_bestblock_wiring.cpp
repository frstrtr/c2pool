// #1046: a daemonless (coin-p2p) c2pool-dash announces each new synced coin
// tip to its pool peers as `bestblock`, as canonical p2pool does
// (node.py:137-140) and as the dashd arm of main_dash.cpp already does.
//
// The announcement is wired inside main(), so these tests read the shipped
// main_dash.cpp source (the DASH_MAIN_SRC idiom of test_dash_shutdown_order)
// and pin where the send sits. The rule itself (which header, synced tips
// only) is tested on a real HeaderChain in test_dash_header_chain.cpp
// (DashBestblockAnnounce.*).

#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <string>

#ifndef DASH_MAIN_SRC
#error "DASH_MAIN_SRC must be defined by CMake to src/c2pool/main_dash.cpp"
#endif

namespace {

std::string slurp(const char* path)
{
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << "cannot open " << path;
    std::stringstream ss; ss << in.rdbuf();
    return ss.str();
}

// The body of the coin header chain's tip-change callback: from the
// set_on_tip_changed call to the C-2 reorg block that follows the tip-advance
// step inside it.
std::string tip_callback_head(const std::string& src)
{
    const auto at = src.find("header_chain->set_on_tip_changed(");
    EXPECT_NE(at, std::string::npos) << "the coin-p2p tip callback is not wired";
    if (at == std::string::npos)
        return {};
    const auto end = src.find("// C-2 reorg wiring", at);
    EXPECT_NE(end, std::string::npos) << "the tip callback lost its reorg block";
    if (end == std::string::npos)
        return {};
    return src.substr(at, end - at);
}

} // namespace

// The coin-p2p tip callback sends the new tip header to the pool peers.
TEST(DashBestblockWiring, CoinP2pTipChangeAnnouncesBestblock)
{
    const std::string cb = tip_callback_head(slurp(DASH_MAIN_SRC));
    ASSERT_FALSE(cb.empty());

    const auto pick = cb.find("dash::coin::bestblock_to_announce(*hc, new_tip)");
    ASSERT_NE(pick, std::string::npos)
        << "the tip callback must pick the header with bestblock_to_announce";
    const auto send = cb.find("p2p_node.broadcast_bestblock(", pick);
    ASSERT_NE(send, std::string::npos)
        << "the picked header must be broadcast to the pool peers";

    // broadcast_bestblock reads the IO-owned peer map: the send is posted to
    // ioc, not made on the header-ingest caller's thread.
    const auto post = cb.find("boost::asio::post(ioc", pick);
    ASSERT_NE(post, std::string::npos);
    EXPECT_LT(post, send) << "broadcast_bestblock must run inside the ioc post";
}

// The two arms never both announce: the header chain (and with it the tip
// callback) exists only on the coin-p2p arm, and the dashd arm's announcement
// stays behind !coin_p2p.
TEST(DashBestblockWiring, OnlyOneArmAnnounces)
{
    const std::string src = slurp(DASH_MAIN_SRC);

    const auto made = src.find("header_chain = std::make_unique<dash::coin::HeaderChain>(");
    ASSERT_NE(made, std::string::npos);
    const auto arm = src.rfind("if (coin_p2p) {", made);
    ASSERT_NE(arm, std::string::npos)
        << "the coin header chain must be built on the coin-p2p arm only";

    const auto dashd_announce = src.find("std::function<void(const std::string&)> announce_bestblock");
    ASSERT_NE(dashd_announce, std::string::npos);
    const auto dashd_arm = src.rfind("if (!coin_p2p && rpc && stratum_server) {", dashd_announce);
    ASSERT_NE(dashd_arm, std::string::npos)
        << "the dashd arm's bestblock announcement must stay behind !coin_p2p";
}
