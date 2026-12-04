// SPDX-License-Identifier: AGPL-3.0-or-later
//
// One link per peer node on ltc: the shared node-level KATs
// (src/pool/test/one_link_per_peer_kat.hpp) through the REAL ltc::Node, plus
// the dial-loop wiring and the kernel timeout text.
//
// FOLDED into the EXISTING allowlisted share_test target.

#include <gtest/gtest.h>

#include <impl/ltc/node.hpp>
#include <impl/ltc/messages.hpp>
#include <impl/ltc/config.hpp>

#include <pool/node.hpp>
#include <pool/test/one_link_per_peer_kat.hpp>

#include <fstream>
#include <memory>
#include <sstream>
#include <string>

namespace {

struct LtcLink
{
    using Node    = ltc::Node;
    using Impl    = ltc::NodeImpl;
    using Proto   = ltc::Legacy;
    using Config  = ltc::Config;
    using Version = ltc::message_version;
    using Addrme  = ltc::message_addrme;
    static uint32_t version() { return ltc::PoolConfig::ADVERTISED_PROTOCOL_VERSION; }
    static uint16_t p2p_port() { return ltc::PoolConfig::P2P_PORT; }
    static const char* name() { return "ltc"; }
    static std::unique_ptr<Config> make_config()
    {
        auto c = std::make_unique<Config>("ltc_onelink_test");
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

TEST(LtcOneLinkPerPeer, NodeLevelRules)
{
    const auto r = pool::link::kat::run<LtcLink>();
    EXPECT_GE(r.checks, 40);
    for (const auto& f : r.failures)
        ADD_FAILURE() << f;
}

TEST(LtcOneLinkPerPeer, TheDialLoopConsultsTheRule)
{
    const auto r = pool::link::kat::check_dial_loop_source("ltc", slurp(C2POOL_IMPL_DIR "/ltc/node.cpp"));
    for (const auto& f : r.failures)
        ADD_FAILURE() << f;
}

TEST(LtcOneLinkPerPeer, TheKernelTimeoutTextIsFixed)
{
    EXPECT_EQ(pool::parse_net_error(boost::asio::error::timed_out), pool::link::TIMED_OUT_TEXT);
}
