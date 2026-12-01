// SPDX-License-Identifier: AGPL-3.0-or-later
// core::netgroup: the outbound peer-diversity group of an address (Bitcoin
// Core GetGroup, without an asmap).
#include <gtest/gtest.h>

#include <core/netgroup.hpp>

TEST(CoreNetgroup, Ipv4BySlash16)
{
    EXPECT_EQ(core::netgroup("44.1.0.7"), "4:44.1");
    EXPECT_EQ(core::netgroup("44.1.255.9"), "4:44.1");
    EXPECT_NE(core::netgroup("44.1.0.7"), core::netgroup("44.2.0.7"));
}

TEST(CoreNetgroup, Ipv6BySlash32)
{
    EXPECT_EQ(core::netgroup("2a01:4f8:1:2::1"), "6:2a01:04f8");
    EXPECT_EQ(core::netgroup("2a01:4f8:ffff::9"), "6:2a01:04f8");
    EXPECT_NE(core::netgroup("2a01:4f8::1"), core::netgroup("2a01:4f9::1"));
}

TEST(CoreNetgroup, Ipv4MappedIsItsIpv4)
{
    EXPECT_EQ(core::netgroup("::ffff:44.1.0.7"), "4:44.1");
}

// A non-routable address is a group of its own: LAN and loopback peers are
// never counted against each other.
TEST(CoreNetgroup, NonRoutableIsPerAddress)
{
    EXPECT_EQ(core::netgroup("192.168.1.10"), "local:192.168.1.10");
    EXPECT_NE(core::netgroup("192.168.1.10"), core::netgroup("192.168.1.11"));
    EXPECT_NE(core::netgroup("10.0.0.1"), core::netgroup("10.0.0.2"));
    EXPECT_EQ(core::netgroup("127.0.0.1"), "local:127.0.0.1");
    EXPECT_EQ(core::netgroup("fe80::1"), "local:fe80::1");
}

TEST(CoreNetgroup, NotAnIpLiteralIsPerHost)
{
    EXPECT_EQ(core::netgroup("seed.example.org"), "host:seed.example.org");
}

TEST(CoreNetgroup, Endpoint)
{
    auto ep = PeerEndpoint::from("44.1.0.7", 8333);
    ASSERT_TRUE(ep.has_value());
    EXPECT_EQ(core::netgroup(*ep), "4:44.1");
}
