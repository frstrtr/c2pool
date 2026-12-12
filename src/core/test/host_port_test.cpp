// SPDX-License-Identifier: AGPL-3.0-or-later
//
// #965 Phase-2 KAT for core::parse_host_port (core/host_port.hpp), the shared
// IPv6-aware "host[:port]" parser that replaces the naive rfind(':')/find(':')
// splits at http_session.cpp:658/738, web_server.cpp:2813 and
// dash/coin/rpc_conf.hpp:90. The naive splits leave brackets in the host for
// "[2a00::1]:9999" and shred a bare IPv6 literal; these cases pin the correct
// behaviour. Header-only over core, so FOLDED into the EXISTING core_test
// target (never a new add_executable -- the #769 "Not Run" trap).
//
// #965 Phase-3: Bitcoin Core's SplitHostPort vectors (table below) and the
// call-site pin for bip110::coin::apply_endpoint_override.

#include <gtest/gtest.h>

#include <cstdint>
#include <optional>
#include <string>

#include <core/host_port.hpp>
#include <core/host_port_diag.hpp>
#include <impl/bip110/coin/rpc_conf.hpp>

namespace {

using core::parse_host_port;

TEST(HostPort, BareHostNoPort)
{
    auto r = parse_host_port("example.com");
    EXPECT_EQ(r.host, "example.com");
    EXPECT_FALSE(r.port.has_value());
}

TEST(HostPort, HostColonPort)
{
    auto r = parse_host_port("example.com:9999");
    EXPECT_EQ(r.host, "example.com");
    ASSERT_TRUE(r.port.has_value());
    EXPECT_EQ(*r.port, 9999);
}

TEST(HostPort, IPv4WithPort)
{
    auto r = parse_host_port("1.2.3.4:8999");
    EXPECT_EQ(r.host, "1.2.3.4");
    ASSERT_TRUE(r.port.has_value());
    EXPECT_EQ(*r.port, 8999);
}

TEST(HostPort, BracketedIPv6WithPort)
{
    // The core defect: naive rfind(':') keeps the brackets in the host.
    auto r = parse_host_port("[2a00:62c0:429a:3000::1]:9999");
    EXPECT_EQ(r.host, "2a00:62c0:429a:3000::1");
    ASSERT_TRUE(r.port.has_value());
    EXPECT_EQ(*r.port, 9999);
}

TEST(HostPort, BracketedIPv6NoPort)
{
    auto r = parse_host_port("[::1]");
    EXPECT_EQ(r.host, "::1");
    EXPECT_FALSE(r.port.has_value());
}

TEST(HostPort, BareIPv6NoPort)
{
    // Unbracketed multi-colon literal is a bare IPv6 address, NOT host+port.
    auto r = parse_host_port("2a00:62c0:429a:3000::1");
    EXPECT_EQ(r.host, "2a00:62c0:429a:3000::1");
    EXPECT_FALSE(r.port.has_value());
}

TEST(HostPort, LoopbackV6WithPort)
{
    auto r = parse_host_port("[::1]:18999");
    EXPECT_EQ(r.host, "::1");
    ASSERT_TRUE(r.port.has_value());
    EXPECT_EQ(*r.port, 18999);
}

TEST(HostPort, InvalidPortLeavesHost)
{
    auto r = parse_host_port("host:notaport");
    EXPECT_EQ(r.host, "host");
    EXPECT_FALSE(r.port.has_value());
}

TEST(HostPort, OutOfRangePortRejected)
{
    auto r = parse_host_port("host:70000");
    EXPECT_EQ(r.host, "host");
    EXPECT_FALSE(r.port.has_value());
    EXPECT_FALSE(parse_host_port("host:0").port.has_value());
}

TEST(HostPort, Empty)
{
    auto r = parse_host_port("");
    EXPECT_EQ(r.host, "");
    EXPECT_FALSE(r.port.has_value());
}

// The 32 netbase_splithost vectors of Bitcoin Core v32.1
// (src/test/netbase_tests.cpp:95-126, over SplitHostPort in
// src/util/strencodings.cpp:71-95), in Core's order and with Core's columns
// (input, host, port, valid). Core port 0 with valid=true means "no port".
// valid=false rows: Core rejects the port and returns the input unsplit;
// parse_host_port rejects the port too (nullopt) and keeps the text before the
// separating colon -- that host is the last column (nullptr = same as Core).
struct CoreSplitHostVector
{
    const char* in;
    const char* host;
    uint16_t    port;
    bool        valid;
    const char* c2pool_host;
};

constexpr CoreSplitHostVector kCoreSplitHost[] = {
    {"www.bitcoincore.org",       "www.bitcoincore.org",       0,     true,  nullptr},
    {"[www.bitcoincore.org]",     "www.bitcoincore.org",       0,     true,  nullptr},
    {"www.bitcoincore.org:80",    "www.bitcoincore.org",       80,    true,  nullptr},
    {"[www.bitcoincore.org]:80",  "www.bitcoincore.org",       80,    true,  nullptr},
    {"127.0.0.1",                 "127.0.0.1",                 0,     true,  nullptr},
    {"127.0.0.1:8333",            "127.0.0.1",                 8333,  true,  nullptr},
    {"[127.0.0.1]",               "127.0.0.1",                 0,     true,  nullptr},
    {"[127.0.0.1]:8333",          "127.0.0.1",                 8333,  true,  nullptr},
    {"::ffff:127.0.0.1",          "::ffff:127.0.0.1",          0,     true,  nullptr},
    {"[::ffff:127.0.0.1]:8333",   "::ffff:127.0.0.1",          8333,  true,  nullptr},
    {"[::]:8333",                 "::",                        8333,  true,  nullptr},
    {"::8333",                    "::8333",                    0,     true,  nullptr},
    {":8333",                     "",                          8333,  true,  nullptr},
    {"[]:8333",                   "",                          8333,  true,  nullptr},
    {"",                          "",                          0,     true,  nullptr},
    {":65535",                    "",                          65535, true,  nullptr},
    {":65536",                    ":65536",                    0,     false, ""},
    {":-1",                       ":-1",                       0,     false, ""},
    {"[]:70001",                  "[]:70001",                  0,     false, ""},
    {"[]:-1",                     "[]:-1",                     0,     false, ""},
    {"[]:-0",                     "[]:-0",                     0,     false, ""},
    {"[]:0",                      "",                          0,     false, nullptr},
    {"[]:1/2",                    "[]:1/2",                    0,     false, ""},
    {"[]:1E2",                    "[]:1E2",                    0,     false, ""},
    {"127.0.0.1:65536",           "127.0.0.1:65536",           0,     false, "127.0.0.1"},
    {"127.0.0.1:0",               "127.0.0.1",                 0,     false, nullptr},
    {"127.0.0.1:",                "127.0.0.1:",                0,     false, "127.0.0.1"},
    {"127.0.0.1:1/2",             "127.0.0.1:1/2",             0,     false, "127.0.0.1"},
    {"127.0.0.1:1E2",             "127.0.0.1:1E2",             0,     false, "127.0.0.1"},
    {"www.bitcoincore.org:65536", "www.bitcoincore.org:65536", 0,     false, "www.bitcoincore.org"},
    {"www.bitcoincore.org:0",     "www.bitcoincore.org",       0,     false, nullptr},
    {"www.bitcoincore.org:",      "www.bitcoincore.org:",      0,     false, "www.bitcoincore.org"},
};

TEST(HostPort, BitcoinCoreSplitHostPortVectors)
{
    static_assert(sizeof(kCoreSplitHost) / sizeof(kCoreSplitHost[0]) == 32);
    for (const auto& v : kCoreSplitHost)
    {
        SCOPED_TRACE(std::string("input \"") + v.in + "\"");
        const auto r = parse_host_port(v.in);
        if (v.valid)
        {
            EXPECT_EQ(r.host, v.host);
            if (v.port == 0)
            {
                EXPECT_FALSE(r.port.has_value());
            }
            else
            {
                ASSERT_TRUE(r.port.has_value());
                EXPECT_EQ(*r.port, v.port);
            }
        }
        else
        {
            EXPECT_FALSE(r.port.has_value());
            EXPECT_EQ(r.host, v.c2pool_host ? v.c2pool_host : v.host);
        }
    }
}

// Port text with a sign or a space, and garbled brackets: no port; the host
// is the text before the separating colon / inside the brackets.
TEST(HostPort, SignSpaceAndBracketEdges)
{
    auto r = parse_host_port("host:+80");
    EXPECT_EQ(r.host, "host");
    EXPECT_FALSE(r.port.has_value());
    r = parse_host_port("host: 80");
    EXPECT_EQ(r.host, "host");
    EXPECT_FALSE(r.port.has_value());
    r = parse_host_port("[::1]x80");
    EXPECT_EQ(r.host, "::1");
    EXPECT_FALSE(r.port.has_value());
    r = parse_host_port("[::1");
    EXPECT_EQ(r.host, "::1");
    EXPECT_FALSE(r.port.has_value());
    r = parse_host_port("[::1]:");
    EXPECT_EQ(r.host, "::1");
    EXPECT_FALSE(r.port.has_value());
}

TEST(HostPort, WarningNamesTheIgnoredPart)
{
    using core::host_port_warning;
    EXPECT_EQ(host_port_warning("[::1"), std::optional<std::string>("unclosed '['"));
    EXPECT_EQ(host_port_warning("[::1]x80"), std::optional<std::string>("text after ']' ignored"));
    EXPECT_EQ(host_port_warning("host:+80"),
              std::optional<std::string>("port \"+80\" ignored (not 1..65535)"));
    EXPECT_EQ(host_port_warning("host: 80"),
              std::optional<std::string>("port \" 80\" ignored (not 1..65535)"));
    EXPECT_EQ(host_port_warning("10.0.0.9:notaport"),
              std::optional<std::string>("port \"notaport\" ignored (not 1..65535)"));
    EXPECT_EQ(host_port_warning("[::1]:0"),
              std::optional<std::string>("port \"0\" ignored (not 1..65535)"));
    EXPECT_EQ(host_port_warning("host:70000"),
              std::optional<std::string>("port \"70000\" ignored (not 1..65535)"));
    // nothing ignored: no warning (an empty port is "no port")
    for (const char* ok : {"", "host", "host:80", "1.2.3.4:8332", ":18332", "[::1]",
                           "[::1]:8332", "::1", "2001:db8::1:8332", "host:", "[::1]:"})
    {
        SCOPED_TRACE(ok);
        EXPECT_FALSE(host_port_warning(ok).has_value());
    }
}

TEST(HostPort, FormatBracketsV6)
{
    EXPECT_EQ(core::format_host_port("1.2.3.4", 8332), "1.2.3.4:8332");
    EXPECT_EQ(core::format_host_port("node.example", 80), "node.example:80");
    EXPECT_EQ(core::format_host_port("2001:db8::1", 8332), "[2001:db8::1]:8332");
    EXPECT_EQ(core::format_host_port("::1", 18443), "[::1]:18443");
}

// Call-site pin: bip110::coin::apply_endpoint_override (--coin-rpc). The bip110
// lane has no gtest target and the header depends on std + core/host_port.hpp
// only, so its pin rides core_test.
TEST(HostPort, Bip110CoinRpcEndpointOverride)
{
    bip110::coin::RpcConf c;
    c.port = 8332;

    bip110::coin::apply_endpoint_override("[2001:db8::7]:18332", c);
    EXPECT_EQ(c.host, "2001:db8::7");
    EXPECT_EQ(c.port, 18332);

    // bare v6 without brackets: a host with no port, the port stands
    bip110::coin::apply_endpoint_override("2001:db8::8", c);
    EXPECT_EQ(c.host, "2001:db8::8");
    EXPECT_EQ(c.port, 18332);

    bip110::coin::apply_endpoint_override("::1", c);
    EXPECT_EQ(c.host, "::1");
    EXPECT_EQ(c.port, 18332);

    bip110::coin::apply_endpoint_override("[::1]", c);
    EXPECT_EQ(c.host, "::1");
    EXPECT_EQ(c.port, 18332);

    // v4 / hostname forms: same result as before
    bip110::coin::apply_endpoint_override("192.168.1.9:8332", c);
    EXPECT_EQ(c.host, "192.168.1.9");
    EXPECT_EQ(c.port, 8332);
    bip110::coin::apply_endpoint_override("node.example", c);
    EXPECT_EQ(c.host, "node.example");
    EXPECT_EQ(c.port, 8332);
    bip110::coin::apply_endpoint_override("10.0.0.9:notaport", c);
    EXPECT_EQ(c.host, "10.0.0.9");
    EXPECT_EQ(c.port, 8332);
    bip110::coin::apply_endpoint_override("", c);
    EXPECT_EQ(c.host, "10.0.0.9");
    EXPECT_EQ(c.port, 8332);

    // ":PORT": empty host, port set (Core: ":8333" -> "", 8333)
    EXPECT_FALSE(bip110::coin::apply_endpoint_override(":18332", c).has_value());
    EXPECT_EQ(c.host, "");
    EXPECT_EQ(c.port, 18332);

    // the ignored part comes back for the caller to log
    EXPECT_TRUE(bip110::coin::apply_endpoint_override("[::1]x80", c).has_value());
    EXPECT_EQ(c.host, "::1");
    EXPECT_EQ(c.port, 18332);
    EXPECT_TRUE(bip110::coin::apply_endpoint_override("10.0.0.9:+80", c).has_value());
    EXPECT_EQ(c.host, "10.0.0.9");
    EXPECT_EQ(c.port, 18332);
    EXPECT_FALSE(bip110::coin::apply_endpoint_override("[2001:db8::7]:8332", c).has_value());
}

}  // namespace
