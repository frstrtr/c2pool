// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #965 call-site pins for main_dgb.cpp's HOST:PORT splits (host_port_args.hpp):
//   - --stratum / --http [HOST:]PORT
//   - --sharechain-addnode HOST:PORT (port required)
//   - setting sharechain.listen ([HOST:]PORT, port used)
//   - --coin-daemon HOST[:PORT] embedded P2P dial target
// v4 / host-name values split as before; a v6 host needs brackets to carry a
// port ("[v6]:PORT"); an unbracketed value with two or more colons is a host
// with no port. Rides the allowlisted dgb_share_test executable.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstdint>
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
    EXPECT_THROW(dgb::split_required_host_port("92.53.224.27:abc", h, p), std::invalid_argument);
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

TEST(DGB_host_port_args, BindArgV4AndBarePort)
{
    std::string addr = "0.0.0.0";
    uint16_t port = 0;
    dgb::split_bind_arg("5025", addr, port);              // bare PORT: addr kept
    EXPECT_EQ(addr, "0.0.0.0");
    EXPECT_EQ(port, 5025u);
    dgb::split_bind_arg("127.0.0.1:5026", addr, port);
    EXPECT_EQ(addr, "127.0.0.1");
    EXPECT_EQ(port, 5026u);
    EXPECT_THROW(dgb::split_bind_arg("127.0.0.1:", addr, port), std::invalid_argument);
    EXPECT_THROW(dgb::split_bind_arg("abc", addr, port), std::invalid_argument);
}

TEST(DGB_host_port_args, BindArgIPv6)
{
    std::string addr = "0.0.0.0";
    uint16_t port = 0;
    dgb::split_bind_arg("[::]:5025", addr, port);
    EXPECT_EQ(addr, "::");
    EXPECT_EQ(port, 5025u);
    dgb::split_bind_arg("[2001:db8::1]:8080", addr, port);
    EXPECT_EQ(addr, "2001:db8::1");
    EXPECT_EQ(port, 8080u);
    // a v6 host without a port: no port text, std::stoi throws as for "HOST:"
    EXPECT_THROW(dgb::split_bind_arg("::1", addr, port), std::invalid_argument);
    EXPECT_THROW(dgb::split_bind_arg("[::1]", addr, port), std::invalid_argument);
}

TEST(DGB_host_port_args, SharechainListenSetting)
{
    uint16_t port = 0;
    dgb::listen_port_setting("5024", port);
    EXPECT_EQ(port, 5024u);
    dgb::listen_port_setting("0.0.0.0:5025", port);
    EXPECT_EQ(port, 5025u);
    dgb::listen_port_setting("0.0.0.0:", port);       // empty port: unchanged
    EXPECT_EQ(port, 5025u);
    dgb::listen_port_setting("[::]:5026", port);
    EXPECT_EQ(port, 5026u);
    // a v6 host without a port: no port, unchanged
    dgb::listen_port_setting("::1", port);
    EXPECT_EQ(port, 5026u);
    dgb::listen_port_setting("2001:db8::1:5027", port);
    EXPECT_EQ(port, 5026u);
    dgb::listen_port_setting("[::]", port);
    EXPECT_EQ(port, 5026u);
}

TEST(DGB_host_port_args, CoinDaemonTargetV4AndHostName)
{
    auto t = dgb::coin_daemon_target("192.168.1.5:12024", -1);
    EXPECT_EQ(t.first, "192.168.1.5");
    EXPECT_EQ(t.second, 12024u);
    t = dgb::coin_daemon_target("192.168.1.5:14022", 18444);   // --coind-p2p-port wins
    EXPECT_EQ(t.first, "192.168.1.5");
    EXPECT_EQ(t.second, 18444u);
    t = dgb::coin_daemon_target("node.example", 12024);
    EXPECT_EQ(t.first, "node.example");
    EXPECT_EQ(t.second, 12024u);
    // no port and no --coind-p2p-port: the whole value is converted, as before
    t = dgb::coin_daemon_target("1.2.3.4", -1);
    EXPECT_EQ(t.first, "1.2.3.4");
    EXPECT_EQ(t.second, 1u);
    EXPECT_THROW(dgb::coin_daemon_target("node.example", -1), std::invalid_argument);
}

TEST(DGB_host_port_args, CoinDaemonTargetIPv6)
{
    auto t = dgb::coin_daemon_target("[2001:db8::1]:12024", -1);
    EXPECT_EQ(t.first, "2001:db8::1");
    EXPECT_EQ(t.second, 12024u);
    t = dgb::coin_daemon_target("2001:db8::1", 12024);
    EXPECT_EQ(t.first, "2001:db8::1");
    EXPECT_EQ(t.second, 12024u);
    t = dgb::coin_daemon_target("[::1]", 12024);
    EXPECT_EQ(t.first, "::1");
    EXPECT_EQ(t.second, 12024u);
    // a v6 host, no port, no --coind-p2p-port: no port text
    EXPECT_THROW(dgb::coin_daemon_target("2001:db8::1", -1), std::invalid_argument);
}

} // namespace
