// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #965 call-site pin for main_ltc.cpp's stratum.bind split (host_port_args.hpp):
// "[HOST:]PORT", only the port is used. v4 / host-name values give the port
// as before; "[v6]:PORT" gives the port; an unbracketed value with two or more
// colons is a host with no port and leaves the port unchanged. Rides the
// allowlisted share_test executable.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <stdexcept>

#include <impl/ltc/host_port_args.hpp>

namespace
{

TEST(LtcHostPortArgs, StratumBindV4AndBarePort)
{
    int port = 9327;
    ltc::stratum_bind_port_setting("9328", port);
    EXPECT_EQ(port, 9328);
    ltc::stratum_bind_port_setting("0.0.0.0:9329", port);
    EXPECT_EQ(port, 9329);
    ltc::stratum_bind_port_setting("node.example:9330", port);
    EXPECT_EQ(port, 9330);
    ltc::stratum_bind_port_setting("0.0.0.0:", port);   // empty port: unchanged
    EXPECT_EQ(port, 9330);
    EXPECT_THROW(ltc::stratum_bind_port_setting("0.0.0.0:abc", port), std::invalid_argument);
}

TEST(LtcHostPortArgs, StratumBindIPv6)
{
    int port = 9327;
    ltc::stratum_bind_port_setting("[::]:9331", port);
    EXPECT_EQ(port, 9331);
    // a v6 host without a port: unchanged
    ltc::stratum_bind_port_setting("::1", port);
    EXPECT_EQ(port, 9331);
    ltc::stratum_bind_port_setting("fe80::1", port);
    EXPECT_EQ(port, 9331);
    ltc::stratum_bind_port_setting("2001:db8::1:9332", port);
    EXPECT_EQ(port, 9331);
    ltc::stratum_bind_port_setting("[::]", port);
    EXPECT_EQ(port, 9331);
}

} // namespace
