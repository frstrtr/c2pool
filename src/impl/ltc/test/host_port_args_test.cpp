// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #965 call-site pin for main_ltc.cpp's sharechain seed nodes (-n and the YAML
// seed_nodes list), ltc::parse_seed_node (host_port_args.hpp): HOST:PORT or
// [V6]:PORT, port required. v4 / host-name values give the host and the
// std::stoi port they gave before; a value without a port, an unbracketed
// value with two or more colons, a malformed bracket and a port std::stoi
// refuses are refused (main_ltc exits with code 2), without an exception.
// Rides the allowlisted share_test executable.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <exception>
#include <string>

#include <impl/ltc/host_port_args.hpp>

namespace
{

::testing::AssertionResult seed_refused(const char* v)
{
    try {
        if (const auto t = ltc::parse_seed_node(v))
            return ::testing::AssertionFailure() << "accepted (" << t->first << ", " << t->second << ")";
    } catch (const std::exception& e) {
        return ::testing::AssertionFailure() << "threw: " << e.what();
    }
    return ::testing::AssertionSuccess();
}

TEST(LtcHostPortArgs, SeedNodeV4AndHostName)
{
    auto t = ltc::parse_seed_node("92.53.224.27:9326");
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->first, "92.53.224.27");
    EXPECT_EQ(t->second, 9326);
    t = ltc::parse_seed_node("node.example:19326");
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->first, "node.example");
    EXPECT_EQ(t->second, 19326);
    t = ltc::parse_seed_node("92.53.224.27:9327x");         // std::stoi's port, as before
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->second, 9327);
    // no port (NetService's std::stoi threw before), junk, HOST:PORT:junk
    EXPECT_TRUE(seed_refused("92.53.224.27"));
    EXPECT_TRUE(seed_refused("node.example"));
    EXPECT_TRUE(seed_refused("92.53.224.27:"));
    EXPECT_TRUE(seed_refused("92.53.224.27:abc"));
    EXPECT_TRUE(seed_refused("92.53.224.27:9326:"));
    EXPECT_TRUE(seed_refused(""));
}

TEST(LtcHostPortArgs, SeedNodeIPv6)
{
    auto t = ltc::parse_seed_node("[2001:db8::1]:9326");
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->first, "2001:db8::1");
    EXPECT_EQ(t->second, 9326);
    // an unbracketed v6 (with or without a port) and a v6 without a port:
    // refused (write [v6]:port)
    EXPECT_TRUE(seed_refused("2001:db8::1:9326"));
    EXPECT_TRUE(seed_refused("::1"));
    EXPECT_TRUE(seed_refused("[::1]"));
    // malformed bracket
    EXPECT_TRUE(seed_refused("[1.2.3.4]junk"));
    EXPECT_TRUE(seed_refused("[::1]:9326:9327"));
    EXPECT_TRUE(seed_refused("[::1]:9326abc"));
    EXPECT_TRUE(seed_refused("[::1"));
}

} // namespace
