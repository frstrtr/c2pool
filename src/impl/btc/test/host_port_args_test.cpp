// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #965 call-site pins for main_btc.cpp's HOST:PORT splits (host_port_args.hpp):
//   - --bitcoind / --p2pool / --sharechain-addnode HOST:PORT (port required)
//   - --stratum / --http and settings stratum.bind / sharechain.listen /
//     daemon_rpc.endpoint ([HOST:]PORT)
// v4 / host-name values split as before; a v6 host needs brackets to carry a
// port ("[v6]:PORT"); an unbracketed value with two or more colons is a host
// with no port. Rides the allowlisted btc_share_test executable.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdint>
#include <stdexcept>
#include <string>

#include "../host_port_args.hpp"

namespace
{

TEST(BtcHostPortArgs, RequiredHostPortV4AndHostName)
{
    std::string h;
    uint16_t p = 0;
    ASSERT_TRUE(btc::split_required_host_port("92.53.224.27:9333", h, p));
    EXPECT_EQ(h, "92.53.224.27");
    EXPECT_EQ(p, 9333);
    ASSERT_TRUE(btc::split_required_host_port("node.example:19333", h, p));
    EXPECT_EQ(h, "node.example");
    EXPECT_EQ(p, 19333);
    EXPECT_FALSE(btc::split_required_host_port("92.53.224.27", h, p));
    EXPECT_THROW(btc::split_required_host_port("92.53.224.27:abc", h, p), std::invalid_argument);
    EXPECT_THROW(btc::split_required_host_port("92.53.224.27:", h, p), std::invalid_argument);
}

TEST(BtcHostPortArgs, RequiredHostPortIPv6)
{
    std::string h;
    uint16_t p = 0;
    ASSERT_TRUE(btc::split_required_host_port("[2001:db8::1]:9333", h, p));
    EXPECT_EQ(h, "2001:db8::1");
    EXPECT_EQ(p, 9333);
    ASSERT_TRUE(btc::split_required_host_port("[::ffff:192.0.2.7]:9333", h, p));
    EXPECT_EQ(h, "::ffff:192.0.2.7");
    EXPECT_EQ(p, 9333);
    ASSERT_TRUE(btc::split_required_host_port("[::1]:8332", h, p));   // --bitcoind
    EXPECT_EQ(h, "::1");
    EXPECT_EQ(p, 8332);
    // no port: refused
    EXPECT_FALSE(btc::split_required_host_port("2001:db8::1", h, p));
    EXPECT_FALSE(btc::split_required_host_port("2001:db8::1:9333", h, p));
    EXPECT_FALSE(btc::split_required_host_port("[::1]", h, p));
}

TEST(BtcHostPortArgs, BindArgV4AndBarePort)
{
    std::string h = "0.0.0.0";
    uint16_t p = 0;
    btc::split_bind_arg("9334", h, p);       // bare PORT: host kept
    EXPECT_EQ(h, "0.0.0.0");
    EXPECT_EQ(p, 9334);
    btc::split_bind_arg("127.0.0.1:8332", h, p);
    EXPECT_EQ(h, "127.0.0.1");
    EXPECT_EQ(p, 8332);
    btc::split_bind_arg("node.example:9333", h, p);
    EXPECT_EQ(h, "node.example");
    EXPECT_EQ(p, 9333);
    EXPECT_THROW(btc::split_bind_arg("127.0.0.1:", h, p), std::invalid_argument);
    EXPECT_THROW(btc::split_bind_arg("abc", h, p), std::invalid_argument);
}

TEST(BtcHostPortArgs, BindArgIPv6)
{
    std::string h = "0.0.0.0";
    uint16_t p = 0;
    btc::split_bind_arg("[::]:9334", h, p);
    EXPECT_EQ(h, "::");
    EXPECT_EQ(p, 9334);
    btc::split_bind_arg("[2001:db8::1]:8332", h, p);
    EXPECT_EQ(h, "2001:db8::1");
    EXPECT_EQ(p, 8332);
    btc::split_bind_arg("[::1]:9080", h, p);               // --http
    EXPECT_EQ(h, "::1");
    EXPECT_EQ(p, 9080);
    // a v6 host without a port: no port text, std::stoi throws as for "HOST:"
    EXPECT_THROW(btc::split_bind_arg("::1", h, p), std::invalid_argument);
    EXPECT_THROW(btc::split_bind_arg("[::1]", h, p), std::invalid_argument);
}

} // namespace
