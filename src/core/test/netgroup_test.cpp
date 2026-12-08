// SPDX-License-Identifier: AGPL-3.0-or-later
// core::netgroup: the outbound peer-diversity group of an address (Bitcoin
// Core GetGroup, without an asmap): IPv4 /16, IPv6 /32 (Hurricane Electric
// /36), the /16 of an IPv4 an IPv6 address embeds, a non-routable address
// its own group (an endpoint's with its port), a non-IP host its own.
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

// Every non-routable class is a group per address: ::1, fc00::/7, carrier
// NAT (100.64/10), 172.16/12, the documentation ranges, benchmark, multicast
// and reserved.
TEST(CoreNetgroup, EveryNonRoutableClassIsPerAddress)
{
    EXPECT_EQ(core::netgroup("::1"), "local:::1");
    EXPECT_EQ(core::netgroup("fd12:3456::1"), "local:fd12:3456::1");
    EXPECT_EQ(core::netgroup("fc00::7"), "local:fc00::7");
    EXPECT_EQ(core::netgroup("100.64.1.2"), "local:100.64.1.2");
    EXPECT_EQ(core::netgroup("100.127.255.1"), "local:100.127.255.1");
    EXPECT_EQ(core::netgroup("100.128.0.1"), "4:100.128");
    EXPECT_EQ(core::netgroup("172.16.5.4"), "local:172.16.5.4");
    EXPECT_EQ(core::netgroup("172.31.0.9"), "local:172.31.0.9");
    EXPECT_EQ(core::netgroup("172.32.0.9"), "4:172.32");
    EXPECT_EQ(core::netgroup("192.0.2.1"), "local:192.0.2.1");
    EXPECT_EQ(core::netgroup("198.51.100.1"), "local:198.51.100.1");
    EXPECT_EQ(core::netgroup("203.0.113.1"), "local:203.0.113.1");
    EXPECT_EQ(core::netgroup("2001:db8::1"), "local:2001:db8::1");
    EXPECT_EQ(core::netgroup("198.18.0.1"), "local:198.18.0.1");
    EXPECT_EQ(core::netgroup("224.0.0.1"), "local:224.0.0.1");
    EXPECT_EQ(core::netgroup("ff02::1"), "local:ff02::1");
    EXPECT_EQ(core::netgroup("240.0.0.1"), "local:240.0.0.1");
}

// Input that is not an IP address is its own group, keyed by its text.
TEST(CoreNetgroup, MalformedInputIsPerHost)
{
    EXPECT_EQ(core::netgroup("1.2.3"), "host:1.2.3");
    EXPECT_EQ(core::netgroup("1.2.3.256"), "host:1.2.3.256");
    EXPECT_EQ(core::netgroup("::g"), "host:::g");
    EXPECT_EQ(core::netgroup(""), "host:");
}

// Core GetLinkedIPv4: an IPv6 address that embeds an IPv4 one is grouped by
// that IPv4's /16, whatever the encoding.
TEST(CoreNetgroup, LinkedIpv4Encodings)
{
    EXPECT_EQ(core::netgroup("2002:102:304::1"), "4:1.2");                                // 6to4
    EXPECT_EQ(core::netgroup("2001:0:9999:9999:9999:9999:fefd:fcfb"), "4:1.2");           // Teredo, inverted
    EXPECT_EQ(core::netgroup("64:ff9b::102:304"), "4:1.2");                               // NAT64
    EXPECT_EQ(core::netgroup("::ffff:0:102:304"), "4:1.2");                               // RFC6145
    EXPECT_EQ(core::netgroup("::ffff:1.2.3.4"), "4:1.2");                                 // IPv4-mapped
    EXPECT_EQ(core::netgroup("2002:102:304::1"), core::netgroup("1.2.200.9"));
    EXPECT_NE(core::netgroup("2002:102:304::1"), core::netgroup("2002:103:304::1"));
}

// Hurricane Electric's 2001:470::/32 is grouped by /36.
TEST(CoreNetgroup, HurricaneElectricBySlash36)
{
    EXPECT_EQ(core::netgroup("2001:470:abcd::1"), "6:2001:0470:a");
    EXPECT_EQ(core::netgroup("2001:470:a123::1"), "6:2001:0470:a");
    EXPECT_NE(core::netgroup("2001:470:abcd::1"), core::netgroup("2001:470:1bcd::1"));
    EXPECT_EQ(core::netgroup("2001:4860:abcd::1"), "6:2001:4860");
}

// An endpoint at a non-routable address is keyed by address and port: two
// nodes on one host are two groups.
TEST(CoreNetgroup, NonRoutableEndpointsAreKeyedByPort)
{
    const auto a = PeerEndpoint::from("127.0.0.1", 18444);
    const auto b = PeerEndpoint::from("127.0.0.1", 18445);
    ASSERT_TRUE(a && b);
    EXPECT_EQ(core::netgroup(*a), "local:127.0.0.1:18444");
    EXPECT_NE(core::netgroup(*a), core::netgroup(*b));
    const auto c = PeerEndpoint::from("44.1.0.7", 8333);
    const auto d = PeerEndpoint::from("44.1.0.7", 8334);
    ASSERT_TRUE(c && d);
    EXPECT_EQ(core::netgroup(*c), core::netgroup(*d));
}
