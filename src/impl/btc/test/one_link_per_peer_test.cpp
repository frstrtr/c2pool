// SPDX-License-Identifier: AGPL-3.0-or-later
//
// One link per peer node on btc: the shared node-level KATs
// (src/pool/test/one_link_per_peer_kat.hpp) through the REAL btc::Node, plus
// the dial-loop wiring and the kernel timeout text.
//
// FOLDED into the EXISTING allowlisted btc_share_test target.

#include <gtest/gtest.h>

#include <impl/btc/node.hpp>
#include <impl/btc/messages.hpp>
#include <impl/btc/config.hpp>

#include <pool/node.hpp>
#include <pool/test/one_link_per_peer_kat.hpp>

#include <fstream>
#include <memory>
#include <sstream>
#include <string>

namespace {

struct BtcLink
{
    using Node    = btc::Node;
    using Impl    = btc::NodeImpl;
    using Proto   = btc::Legacy;
    using Config  = btc::Config;
    using Version = btc::message_version;
    using Addrme  = btc::message_addrme;
    static uint32_t version() { return btc::PoolConfig::ADVERTISED_PROTOCOL_VERSION; }
    static uint16_t p2p_port() { return btc::PoolConfig::P2P_PORT; }
    static const char* name() { return "btc"; }
    static std::unique_ptr<Config> make_config()
    {
        auto c = std::make_unique<Config>("btc_onelink_test");
        c->m_testnet = false;
        return c;
    }
};

std::string slurp(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace

TEST(BtcOneLinkPerPeer, NodeLevelRules)
{
    const auto r = pool::link::kat::run<BtcLink>();
    EXPECT_GE(r.checks, 40);
    for (const auto& f : r.failures)
        ADD_FAILURE() << f;
}

TEST(BtcOneLinkPerPeer, TheDialLoopConsultsTheRule)
{
    const auto r = pool::link::kat::check_dial_loop_source("btc", slurp(BTC_NODE_SRC));
    for (const auto& f : r.failures)
        ADD_FAILURE() << f;
}

TEST(BtcOneLinkPerPeer, TheKernelTimeoutTextIsFixed)
{
    EXPECT_EQ(pool::parse_net_error(boost::asio::error::timed_out), pool::link::TIMED_OUT_TEXT);
}
