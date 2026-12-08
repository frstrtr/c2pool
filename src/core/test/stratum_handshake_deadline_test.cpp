// SPDX-License-Identifier: AGPL-3.0-or-later
//
// core::stratum::HandshakeDeadline (core/stratum_handshake_deadline.hpp): a
// stratum session's authorize deadline. Each arm gives the generation its
// timer wait carries; a wait armed before a disarm or a re-arm does nothing
// when it expires, and the pending deadline is the last one armed. passed()
// is true for a pending deadline at or before the time asked.

#include <gtest/gtest.h>

#include <core/stratum_handshake_deadline.hpp>

#include <chrono>

namespace {

using Deadline = core::stratum::HandshakeDeadline;

Deadline::clock::time_point at(int s)
{
    return Deadline::clock::time_point{} + std::chrono::hours(1) + std::chrono::seconds(s);
}

}  // namespace

TEST(StratumHandshakeDeadline, ArmedWaitExpiresOnce)
{
    Deadline d;
    EXPECT_FALSE(d.armed());
    const auto g = d.arm(at(30));
    EXPECT_TRUE(d.armed());
    EXPECT_EQ(d.at(), at(30));
    EXPECT_TRUE(d.expire(g));
    EXPECT_FALSE(d.armed());
    EXPECT_FALSE(d.expire(g)) << "over once";
}

TEST(StratumHandshakeDeadline, WaitArmedBeforeADisarmDoesNothing)
{
    Deadline d;
    const auto g = d.arm(at(30));
    d.disarm();
    EXPECT_FALSE(d.armed());
    EXPECT_FALSE(d.expire(g));
    EXPECT_FALSE(d.armed());
}

TEST(StratumHandshakeDeadline, WaitArmedBeforeAReArmLeavesTheNewDeadline)
{
    Deadline d;
    const auto g1 = d.arm(at(30));
    d.disarm();
    const auto g2 = d.arm(at(90));
    EXPECT_NE(g1, g2);
    EXPECT_FALSE(d.expire(g1)) << "the earlier wait does nothing";
    EXPECT_TRUE(d.armed()) << "the deadline armed after it is still pending";
    EXPECT_EQ(d.at(), at(90));
    EXPECT_TRUE(d.expire(g2));
    EXPECT_FALSE(d.armed());

    // A re-arm without a disarm between: the same.
    const auto g3 = d.arm(at(100));
    const auto g4 = d.arm(at(130));
    EXPECT_FALSE(d.expire(g3));
    EXPECT_TRUE(d.armed());
    EXPECT_EQ(d.at(), at(130));
    EXPECT_TRUE(d.expire(g4));
}

TEST(StratumHandshakeDeadline, PassedWhenPendingAndDue)
{
    Deadline d;
    EXPECT_FALSE(d.passed(at(1000))) << "none pending";
    d.arm(at(30));
    EXPECT_FALSE(d.passed(at(29)));
    EXPECT_TRUE(d.passed(at(30)));
    EXPECT_TRUE(d.passed(at(31)));
    d.disarm();
    EXPECT_FALSE(d.passed(at(31))) << "disarmed";
    d.arm(at(60));
    EXPECT_FALSE(d.passed(at(31))) << "counted from the last arm";
    EXPECT_TRUE(d.passed(at(60)));
}
