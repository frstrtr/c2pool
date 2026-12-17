// SPDX-License-Identifier: AGPL-3.0-or-later
//
// #965 Phase-3: core::split_host_port and core::split_listen_spec
// (core/host_port.hpp). split_host_port splits like parse_host_port (Bitcoin
// Core v32.1 SplitHostPort rules, src/util/strencodings.cpp:71-95: a port only
// after "]" or with exactly one colon) and returns the port text unvalidated.
// split_listen_spec reads a "[HOST:]PORT" value. Folded into core_test.

#include <gtest/gtest.h>

#include <optional>
#include <string>

#include <core/host_port.hpp>

namespace {

struct SplitVector
{
    const char* in;
    const char* host;
    const char* port;   // nullptr: no port separator
    bool        malformed = false;
};

constexpr SplitVector kSplit[] = {
    // v4 / host names: the part after the only colon, as written
    {"",                          "",                    nullptr},
    {"node.example",              "node.example",        nullptr},
    {"127.0.0.1",                 "127.0.0.1",           nullptr},
    {"127.0.0.1:8333",            "127.0.0.1",           "8333"},
    {"node.example:80",           "node.example",        "80"},
    {"127.0.0.1:",                "127.0.0.1",           ""},
    {"127.0.0.1:abc",             "127.0.0.1",           "abc"},
    {"127.0.0.1:65536",           "127.0.0.1",           "65536"},
    {":8333",                     "",                    "8333"},
    // bracketed
    {"[::1]",                     "::1",                 nullptr},
    {"[::1]:8333",                "::1",                 "8333"},
    {"[::1]:",                    "::1",                 ""},
    {"[127.0.0.1]:8333",          "127.0.0.1",           "8333"},
    {"[1.2.3.4]",                 "1.2.3.4",             nullptr},
    {"[::ffff:127.0.0.1]:8333",   "::ffff:127.0.0.1",    "8333"},
    {"[]:8333",                   "",                    "8333"},
    // malformed: '[' without ']', or after ']' anything but nothing or ":DIGITS"
    {"[::1",                      "::1",                 nullptr,        true},
    {"[",                         "",                    nullptr,        true},
    {"[::1]x:80",                 "::1",                 nullptr,        true},
    {"[::1]x80",                  "::1",                 nullptr,        true},
    {"[1.2.3.4]junk",             "1.2.3.4",             nullptr,        true},
    {"[::1]:80:90",               "::1",                 "80:90",        true},
    {"[::1]:80abc",               "::1",                 "80abc",        true},
    // unbracketed, two or more colons: a host with no port
    {"::1",                       "::1",                 nullptr},
    {"::8333",                    "::8333",              nullptr},
    {"2001:db8::1:8333",          "2001:db8::1:8333",    nullptr},
    {"::ffff:127.0.0.1",          "::ffff:127.0.0.1",    nullptr},
};

TEST(HostPortSplit, SplitHostPortTable)
{
    for (const auto& v : kSplit)
    {
        SCOPED_TRACE(std::string("input \"") + v.in + "\"");
        const auto r = core::split_host_port(v.in);
        EXPECT_EQ(r.host, v.host);
        EXPECT_EQ(r.malformed, v.malformed);
        EXPECT_EQ(r.bracketed, v.in[0] == '[');
        if (v.port == nullptr)
        {
            EXPECT_FALSE(r.port.has_value());
        }
        else
        {
            ASSERT_TRUE(r.port.has_value());
            EXPECT_EQ(*r.port, v.port);
        }
    }
}

// parse_host_port = split_host_port + parse_port_str on the port text.
TEST(HostPortSplit, ParseHostPortAgreesWithSplit)
{
    for (const auto& v : kSplit)
    {
        SCOPED_TRACE(std::string("input \"") + v.in + "\"");
        const auto t = core::split_host_port(v.in);
        const auto p = core::parse_host_port(v.in);
        EXPECT_EQ(p.host, t.host);
        const std::optional<uint16_t> want =
            t.port ? core::parse_port_str(*t.port) : std::nullopt;
        EXPECT_EQ(p.port, want);
    }
}

struct ListenVector
{
    const char* in;
    const char* host;   // nullptr: bare PORT, no host
    const char* port;
    bool        malformed = false;
};

constexpr ListenVector kListen[] = {
    {"9327",              nullptr,         "9327"},
    {"",                  nullptr,         ""},
    {"abc",               nullptr,         "abc"},
    {"0.0.0.0:9327",      "0.0.0.0",       "9327"},
    {"node.example:9327", "node.example",  "9327"},
    {"0.0.0.0:",          "0.0.0.0",       ""},
    {":9327",             "",              "9327"},
    {"[::]:9327",         "::",            "9327"},
    {"[::1]:9327",        "::1",           "9327"},
    {"[::]",              "::",            ""},
    {"::",                "::",            ""},
    {"::1",               "::1",           ""},
    {"2001:db8::1:9327",  "2001:db8::1:9327", ""},
    // a leading '[' is never a bare PORT, even without a colon
    {"[1.2.3.4]",         "1.2.3.4",       ""},
    {"[9327]",            "9327",          ""},
    {"[",                 "",              "",      true},
    {"[1.2.3.4]junk",     "1.2.3.4",       "",      true},
    {"[::]:80:90",        "::",            "80:90", true},
};

TEST(HostPortSplit, SplitListenSpecTable)
{
    for (const auto& v : kListen)
    {
        SCOPED_TRACE(std::string("input \"") + v.in + "\"");
        const auto r = core::split_listen_spec(v.in);
        if (v.host == nullptr)
        {
            EXPECT_FALSE(r.host.has_value());
        }
        else
        {
            ASSERT_TRUE(r.host.has_value());
            EXPECT_EQ(*r.host, v.host);
        }
        EXPECT_EQ(r.port, v.port);
        EXPECT_EQ(r.malformed, v.malformed);
    }
}

TEST(HostPortSplit, UnbracketedMultiColon)
{
    for (const char* yes : {"::1", "2001:db8::1:8333", "host:8333:", "host::", "a:b:8333", "1.2.3.4::9327"})
    {
        SCOPED_TRACE(yes);
        EXPECT_TRUE(core::is_unbracketed_multi_colon(core::split_host_port(yes)));
    }
    for (const char* no : {"", "host", "host:8333", ":8333", "host:", "[::1]", "[::1]:8333", "[2001:db8::1]"})
    {
        SCOPED_TRACE(no);
        EXPECT_FALSE(core::is_unbracketed_multi_colon(core::split_host_port(no)));
    }
}

TEST(HostPortSplit, StoiPortMatchesStdStoiWithoutThrowing)
{
    EXPECT_EQ(core::stoi_port("8333"), std::optional<uint16_t>(8333));
    EXPECT_EQ(core::stoi_port("0"), std::optional<uint16_t>(0));
    EXPECT_EQ(core::stoi_port(" 8333"), std::optional<uint16_t>(8333));     // std::stoi skips space
    EXPECT_EQ(core::stoi_port("+80"), std::optional<uint16_t>(80));
    EXPECT_EQ(core::stoi_port("80abc"), std::optional<uint16_t>(80));       // trailing text ignored
    EXPECT_EQ(core::stoi_port("70000"), std::optional<uint16_t>(4464));     // wraps, as the casts did
    for (const char* bad : {"", "abc", " ", "-", "99999999999"})
    {
        SCOPED_TRACE(bad);
        EXPECT_FALSE(core::stoi_port(bad).has_value());
    }
}

TEST(HostPortSplit, ParsePortDigits)
{
    EXPECT_EQ(core::parse_port_digits("0"), std::optional<uint16_t>(0));
    EXPECT_EQ(core::parse_port_digits("9327"), std::optional<uint16_t>(9327));
    EXPECT_EQ(core::parse_port_digits("00080"), std::optional<uint16_t>(80));
    EXPECT_EQ(core::parse_port_digits("65535"), std::optional<uint16_t>(65535));
    for (const char* bad : {"", "65536", "99999", "123456", "-1", "+80", " 80", "80 ", "80a",
                            "abc", "0x10", "1e2"})
    {
        SCOPED_TRACE(bad);
        EXPECT_FALSE(core::parse_port_digits(bad).has_value());
    }
}

}  // namespace
