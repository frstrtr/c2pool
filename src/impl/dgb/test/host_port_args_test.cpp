// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #965 call-site pins for main_dgb.cpp's HOST:PORT splits (host_port_args.hpp):
//   - --stratum / --http [HOST:]PORT
//   - --sharechain-addnode HOST:PORT (port required)
//   - --coin-daemon HOST[:PORT] embedded P2P dial target
// v4 / host-name values split as before; a v6 host needs brackets to carry a
// port ("[v6]:PORT"); an unbracketed value with two or more colons is a host
// with no port. Rides the allowlisted dgb_share_test executable.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdint>
#include <exception>
#include <stdexcept>
#include <string>

#include <impl/dgb/host_port_args.hpp>

namespace
{

TEST(DGB_host_port_args, RequiredHostPortV4AndHostName)
{
    std::string h;
    uint16_t p = 0;
    ASSERT_TRUE(dgb::split_required_host_port("92.53.224.27:5024", h, p));
    EXPECT_EQ(h, "92.53.224.27");
    EXPECT_EQ(p, 5024u);
    ASSERT_TRUE(dgb::split_required_host_port("node.example:15024", h, p));
    EXPECT_EQ(h, "node.example");
    EXPECT_EQ(p, 15024u);
    EXPECT_FALSE(dgb::split_required_host_port("92.53.224.27", h, p));
    // no exception: HOST:, a junk port, HOST:PORT:junk, a malformed bracket
    for (const char* bad : {"92.53.224.27:", "92.53.224.27:abc", "92.53.224.27:5024:",
                            "[1.2.3.4]junk:5024", "[::1]:5024:5025", "[::1"})
    {
        SCOPED_TRACE(bad);
        bool ok = true;
        EXPECT_NO_THROW(ok = dgb::split_required_host_port(bad, h, p));
        EXPECT_FALSE(ok);
    }
    ASSERT_TRUE(dgb::split_required_host_port("92.53.224.27:+5024", h, p));   // std::stoi's, as before
    EXPECT_EQ(p, 5024u);
}

TEST(DGB_host_port_args, RequiredHostPortIPv6)
{
    std::string h;
    uint16_t p = 0;
    ASSERT_TRUE(dgb::split_required_host_port("[2001:db8::1]:5024", h, p));
    EXPECT_EQ(h, "2001:db8::1");
    EXPECT_EQ(p, 5024u);
    EXPECT_FALSE(dgb::split_required_host_port("2001:db8::1", h, p));
    EXPECT_FALSE(dgb::split_required_host_port("2001:db8::1:5024", h, p));
    EXPECT_FALSE(dgb::split_required_host_port("[::1]", h, p));
}

// split_bind_arg / coin_daemon_target on a value they refuse: false/nullopt,
// no exception, host and port unchanged.
::testing::AssertionResult bind_refused(const char* v)
{
    std::string h = "keep";
    uint16_t p = 7;
    bool ok = true;
    try { ok = dgb::split_bind_arg(v, h, p); }
    catch (const std::exception& e) { return ::testing::AssertionFailure() << "threw: " << e.what(); }
    if (ok) return ::testing::AssertionFailure() << "accepted (host " << h << ", port " << p << ")";
    if (h != "keep" || p != 7) return ::testing::AssertionFailure() << "changed host/port";
    return ::testing::AssertionSuccess();
}

::testing::AssertionResult daemon_refused(const char* v, int coind_p2p_port)
{
    try {
        if (const auto t = dgb::coin_daemon_target(v, coind_p2p_port))
            return ::testing::AssertionFailure() << "accepted (" << t->first << ", " << t->second << ")";
    } catch (const std::exception& e) {
        return ::testing::AssertionFailure() << "threw: " << e.what();
    }
    return ::testing::AssertionSuccess();
}

TEST(DGB_host_port_args, BindArgV4AndBarePort)
{
    std::string addr = "0.0.0.0";
    uint16_t port = 1;
    ASSERT_TRUE(dgb::split_bind_arg("5025", addr, port));     // bare PORT: addr kept
    EXPECT_EQ(addr, "0.0.0.0");
    EXPECT_EQ(port, 5025u);
    ASSERT_TRUE(dgb::split_bind_arg("127.0.0.1:5026", addr, port));
    EXPECT_EQ(addr, "127.0.0.1");
    EXPECT_EQ(port, 5026u);
    ASSERT_TRUE(dgb::split_bind_arg("0", addr, port));        // port 0: listener off
    EXPECT_EQ(port, 0u);
    ASSERT_TRUE(dgb::split_bind_arg(":5027", addr, port));    // ":PORT": empty address, as before
    EXPECT_EQ(addr, "");
    EXPECT_EQ(port, 5027u);
}

TEST(DGB_host_port_args, BindArgRefusesWithoutThrowing)
{
    EXPECT_TRUE(bind_refused("127.0.0.1:"));     // HOST: (empty port)
    EXPECT_TRUE(bind_refused(""));
    EXPECT_TRUE(bind_refused("abc"));
    EXPECT_TRUE(bind_refused("127.0.0.1:abc"));
    EXPECT_TRUE(bind_refused("127.0.0.1:65536"));
    EXPECT_TRUE(bind_refused("0.0.0.0:5025:x"));     // HOST:PORT:junk (first-colon flags took it)
    EXPECT_TRUE(bind_refused("[1.2.3.4]"));
    EXPECT_TRUE(bind_refused("[1.2.3.4]junk"));
    EXPECT_TRUE(bind_refused("[::1]:5025:5026"));
}

TEST(DGB_host_port_args, BindArgIPv6)
{
    std::string addr = "0.0.0.0";
    uint16_t port = 0;
    ASSERT_TRUE(dgb::split_bind_arg("[::]:5025", addr, port));
    EXPECT_EQ(addr, "::");
    EXPECT_EQ(port, 5025u);
    ASSERT_TRUE(dgb::split_bind_arg("[2001:db8::1]:8080", addr, port));
    EXPECT_EQ(addr, "2001:db8::1");
    EXPECT_EQ(port, 8080u);
    // a v6 host without a port, and an unbracketed v6:port: refused
    EXPECT_TRUE(bind_refused("::1"));
    EXPECT_TRUE(bind_refused("[::1]"));
    EXPECT_TRUE(bind_refused("2001:db8::1:5025"));
}

TEST(DGB_host_port_args, CoinDaemonTargetV4AndHostName)
{
    auto t = dgb::coin_daemon_target("192.168.1.5:12024", -1);
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->first, "192.168.1.5");
    EXPECT_EQ(t->second, 12024u);
    t = dgb::coin_daemon_target("192.168.1.5:14022", 18444);   // --coind-p2p-port wins
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->first, "192.168.1.5");
    EXPECT_EQ(t->second, 18444u);
    t = dgb::coin_daemon_target("node.example", 12024);
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->first, "node.example");
    EXPECT_EQ(t->second, 12024u);
    t = dgb::coin_daemon_target("192.168.1.5:12024x", -1);    // std::stoi's port, as before
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->second, 12024u);
    t = dgb::coin_daemon_target("192.168.1.5:junk", 18444);   // port text not read with --coind-p2p-port
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->first, "192.168.1.5");
    EXPECT_EQ(t->second, 18444u);
    // no port and no --coind-p2p-port: refused, no exception
    EXPECT_TRUE(daemon_refused("1.2.3.4", -1));
    EXPECT_TRUE(daemon_refused("node.example", -1));
    EXPECT_TRUE(daemon_refused("192.168.1.5:", -1));      // HOST: (empty port)
    EXPECT_TRUE(daemon_refused("192.168.1.5:abc", -1));
    EXPECT_TRUE(daemon_refused("[1.2.3.4]", -1));         // bracketed, no port
    // two or more colons unbracketed, or a malformed bracket: refused, with or
    // without --coind-p2p-port
    for (int p2p : {-1, 18444})
    {
        SCOPED_TRACE(p2p);
        EXPECT_TRUE(daemon_refused("192.168.1.5:14022:", p2p));
        EXPECT_TRUE(daemon_refused("node.example::", p2p));
        EXPECT_TRUE(daemon_refused("[1.2.3.4]junk", p2p));
        EXPECT_TRUE(daemon_refused("[::1]:14022:9", p2p));
        EXPECT_TRUE(daemon_refused("[", p2p));
    }
}

TEST(DGB_host_port_args, CoinDaemonTargetIPv6)
{
    auto t = dgb::coin_daemon_target("[2001:db8::1]:12024", -1);
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->first, "2001:db8::1");
    EXPECT_EQ(t->second, 12024u);
    t = dgb::coin_daemon_target("[2001:db8::1]", 12024);
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->first, "2001:db8::1");
    EXPECT_EQ(t->second, 12024u);
    t = dgb::coin_daemon_target("[::1]", 12024);
    ASSERT_TRUE(t.has_value());
    EXPECT_EQ(t->first, "::1");
    EXPECT_EQ(t->second, 12024u);
    // a v6 host without brackets: refused, with or without --coind-p2p-port
    // (write [v6] or [v6]:port)
    EXPECT_TRUE(daemon_refused("2001:db8::1", -1));
    EXPECT_TRUE(daemon_refused("2001:db8::1:12024", -1));
    EXPECT_TRUE(daemon_refused("2001:db8::5:14022", 18444));
    EXPECT_TRUE(daemon_refused("2001:db8::1", 12024));
    EXPECT_TRUE(daemon_refused("[::1]", -1));             // bracketed, no port, no --coind-p2p-port
}

} // namespace
