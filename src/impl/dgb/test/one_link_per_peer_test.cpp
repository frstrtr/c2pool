// SPDX-License-Identifier: AGPL-3.0-or-later
//
// One link per peer node on dgb: the shared node-level KATs
// (src/pool/test/one_link_per_peer_kat.hpp) through the REAL dgb::Node, plus
// the dial-loop wiring and the kernel timeout text.
//
// FOLDED into the EXISTING allowlisted dgb_share_test target.

#include <gtest/gtest.h>

#include <impl/dgb/node.hpp>
#include <impl/dgb/messages.hpp>

#include <pool/node.hpp>
#include <pool/test/one_link_per_peer_kat.hpp>

#include <fstream>
#include <memory>
#include <sstream>
#include <string>

namespace {

struct DgbLink
{
    using Node    = dgb::Node;
    using Impl    = dgb::NodeImpl;
    using Proto   = dgb::Legacy;
    using Config  = dgb::Config;
    using Version = dgb::message_version;
    using Addrme  = dgb::message_addrme;
    static uint32_t version() { return dgb::PoolConfig::ADVERTISED_PROTOCOL_VERSION; }
    static uint16_t p2p_port() { return dgb::PoolConfig::P2P_PORT; }
    static const char* name() { return "dgb"; }
    static std::unique_ptr<Config> make_config()
    {
        auto c = std::make_unique<Config>("dgb_onelink_test");
        c->m_testnet = false;
        c->pool()->m_bootstrap_addrs.clear();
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

TEST(DgbOneLinkPerPeer, NodeLevelRules)
{
    const auto r = pool::link::kat::run<DgbLink>();
    EXPECT_GE(r.checks, 40);
    for (const auto& f : r.failures)
        ADD_FAILURE() << f;
}

TEST(DgbOneLinkPerPeer, TheDialLoopConsultsTheRule)
{
    // dgb dials the named peers only under --offline (impl/dgb/network_plan.hpp).
    const auto r = pool::link::kat::check_dial_loop_source("dgb", slurp(DGB_NODE_SRC),
                                                           "for (const auto& addr : candidates)", "addr");
    for (const auto& f : r.failures)
        ADD_FAILURE() << f;
}

TEST(DgbOneLinkPerPeer, TheKernelTimeoutTextIsFixed)
{
    EXPECT_EQ(pool::parse_net_error(boost::asio::error::timed_out), pool::link::TIMED_OUT_TEXT);
}
