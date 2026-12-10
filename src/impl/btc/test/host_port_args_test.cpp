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
#include <exception>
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
    // the port is std::stoi's, as before (leading space / sign, trailing text)
    ASSERT_TRUE(btc::split_required_host_port("92.53.224.27:+9334", h, p));
    EXPECT_EQ(p, 9334);
    ASSERT_TRUE(btc::split_required_host_port("92.53.224.27:9335x", h, p));
    EXPECT_EQ(p, 9335);
    ASSERT_TRUE(btc::split_required_host_port(":9336", h, p));    // empty host, as before
    EXPECT_EQ(h, "");
    EXPECT_EQ(p, 9336);
    EXPECT_FALSE(btc::split_required_host_port("92.53.224.27", h, p));
}

// --bitcoind / --p2pool / --sharechain-addnode on a value they refuse: false,
// no exception, host and port unchanged (main prints "<flag> requires
// HOST:PORT").
::testing::AssertionResult required_refused(const char* v)
{
    std::string h = "keep";
    uint16_t p = 7;
    bool ok = true;
    try { ok = btc::split_required_host_port(v, h, p); }
    catch (const std::exception& e) { return ::testing::AssertionFailure() << "threw: " << e.what(); }
    if (ok) return ::testing::AssertionFailure() << "accepted (host " << h << ", port " << p << ")";
    if (h != "keep" || p != 7) return ::testing::AssertionFailure() << "changed host/port";
    return ::testing::AssertionSuccess();
}

TEST(BtcHostPortArgs, RequiredHostPortRefusesWithoutThrowing)
{
    EXPECT_TRUE(required_refused("92.53.224.27"));
    EXPECT_TRUE(required_refused("92.53.224.27:"));          // HOST: (std::stoi threw before)
    EXPECT_TRUE(required_refused("92.53.224.27:abc"));
    EXPECT_TRUE(required_refused("127.0.0.1:8332:"));        // HOST:PORT:junk (first-colon flags took it)
    EXPECT_TRUE(required_refused("127.0.0.1:8332:9333"));
    EXPECT_TRUE(required_refused("[1.2.3.4]junk:8332"));     // malformed bracket
    EXPECT_TRUE(required_refused("[::1]:8332:9333"));
    EXPECT_TRUE(required_refused("[::1]:8332abc"));
    EXPECT_TRUE(required_refused("[::1"));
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
    EXPECT_TRUE(required_refused("2001:db8::1"));
    EXPECT_TRUE(required_refused("2001:db8::1:9333"));
    EXPECT_TRUE(required_refused("[::1]"));
}

// split_bind_arg on a value it refuses: returns false, throws nothing, and
// leaves the host and port unchanged (main prints "<flag> malformed (want
// [HOST:]PORT): <value>" and exits with code 2).
::testing::AssertionResult bind_refused(const char* v)
{
    std::string h = "keep";
    uint16_t p = 7;
    bool ok = true;
    try { ok = btc::split_bind_arg(v, h, p); }
    catch (const std::exception& e) { return ::testing::AssertionFailure() << "threw: " << e.what(); }
    if (ok) return ::testing::AssertionFailure() << "accepted (host " << h << ", port " << p << ")";
    if (h != "keep" || p != 7) return ::testing::AssertionFailure() << "changed host/port";
    return ::testing::AssertionSuccess();
}

TEST(BtcHostPortArgs, BindArgV4AndBarePort)
{
    std::string h = "0.0.0.0";
    uint16_t p = 1;
    ASSERT_TRUE(btc::split_bind_arg("9334", h, p));       // bare PORT: host kept
    EXPECT_EQ(h, "0.0.0.0");
    EXPECT_EQ(p, 9334);
    ASSERT_TRUE(btc::split_bind_arg("127.0.0.1:8332", h, p));
    EXPECT_EQ(h, "127.0.0.1");
    EXPECT_EQ(p, 8332);
    ASSERT_TRUE(btc::split_bind_arg("node.example:9333", h, p));
    EXPECT_EQ(h, "node.example");
    EXPECT_EQ(p, 9333);
    ASSERT_TRUE(btc::split_bind_arg("0", h, p));          // port 0: listener off
    EXPECT_EQ(p, 0);
    ASSERT_TRUE(btc::split_bind_arg(":9327", h, p));      // ":PORT": empty host, as before
    EXPECT_EQ(h, "");
    EXPECT_EQ(p, 9327);
}

TEST(BtcHostPortArgs, BindArgRefusesWithoutThrowing)
{
    EXPECT_TRUE(bind_refused("127.0.0.1:"));     // HOST: (empty port)
    EXPECT_TRUE(bind_refused(""));
    EXPECT_TRUE(bind_refused("abc"));
    EXPECT_TRUE(bind_refused("127.0.0.1:abc"));
    EXPECT_TRUE(bind_refused("127.0.0.1:65536"));
    EXPECT_TRUE(bind_refused("9334x"));
    EXPECT_TRUE(bind_refused("+9334"));
    EXPECT_TRUE(bind_refused("0.0.0.0:9327:x"));     // HOST:PORT:junk (first-colon flags took it)
    EXPECT_TRUE(bind_refused("[1.2.3.4]"));          // a bracketed host, no port
    EXPECT_TRUE(bind_refused("[1.2.3.4]junk"));
    EXPECT_TRUE(bind_refused("["));
}

TEST(BtcHostPortArgs, BindArgIPv6)
{
    std::string h = "0.0.0.0";
    uint16_t p = 0;
    ASSERT_TRUE(btc::split_bind_arg("[::]:9334", h, p));
    EXPECT_EQ(h, "::");
    EXPECT_EQ(p, 9334);
    ASSERT_TRUE(btc::split_bind_arg("[2001:db8::1]:8332", h, p));
    EXPECT_EQ(h, "2001:db8::1");
    EXPECT_EQ(p, 8332);
    ASSERT_TRUE(btc::split_bind_arg("[::1]:9080", h, p));               // --http
    EXPECT_EQ(h, "::1");
    EXPECT_EQ(p, 9080);
    // a v6 host without a port, and an unbracketed v6:port: refused
    EXPECT_TRUE(bind_refused("::1"));
    EXPECT_TRUE(bind_refused("[::1]"));
    EXPECT_TRUE(bind_refused("[::1]:"));
    EXPECT_TRUE(bind_refused("2001:db8::1:9334"));
    EXPECT_TRUE(bind_refused("[::1]:9334:9335"));
    EXPECT_TRUE(bind_refused("[::1]:9334abc"));
}

} // namespace
