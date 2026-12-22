// SPDX-License-Identifier: AGPL-3.0-or-later
//
// core::AcceptBackoff: the pacing of a listener's accept loop after a failed
// accept (the HTTP acceptor spun on EMFILE and logged ~1M lines an hour).
// Folded into the allowlisted core_test target.

#include <gtest/gtest.h>

#include <chrono>

#include <core/accept_backoff.hpp>

using core::AcceptBackoff;
using namespace std::chrono_literals;

TEST(AcceptBackoff, WaitDoublesFrom100msToOneSecondAndAnAcceptResetsIt)
{
    AcceptBackoff b;
    const auto t = AcceptBackoff::clock::now();
    EXPECT_EQ(b.on_failed(t).delay, 100ms);
    EXPECT_EQ(b.on_failed(t).delay, 200ms);
    EXPECT_EQ(b.on_failed(t).delay, 400ms);
    EXPECT_EQ(b.on_failed(t).delay, 800ms);
    EXPECT_EQ(b.on_failed(t).delay, 1000ms);
    EXPECT_EQ(b.on_failed(t).delay, 1000ms);
    b.on_accepted();
    EXPECT_EQ(b.delay(), 0ms);
    EXPECT_EQ(b.on_failed(t).delay, 100ms);
}

TEST(AcceptBackoff, AFailureIsReportedAtMostOnceAMinuteWithTheCountSince)
{
    AcceptBackoff b;
    const auto t0 = AcceptBackoff::clock::now();
    auto f = b.on_failed(t0);
    EXPECT_TRUE(f.report);
    EXPECT_EQ(f.unreported, 0u);
    for (int i = 1; i <= 5; ++i)
        EXPECT_FALSE(b.on_failed(t0 + std::chrono::seconds(i * 10)).report);
    f = b.on_failed(t0 + 60s);
    EXPECT_TRUE(f.report);
    EXPECT_EQ(f.unreported, 5u);
    EXPECT_FALSE(b.on_failed(t0 + 61s).report);
}

TEST(AcceptBackoff, AnAcceptAfterFailuresReturnsTheirCountOnceAndTheNextFailureIsReported)
{
    AcceptBackoff b;
    const auto t0 = AcceptBackoff::clock::now();
    for (int i = 0; i < 4; ++i)
        (void)b.on_failed(t0 + std::chrono::seconds(i));
    EXPECT_EQ(b.on_accepted(), 4u);   // reported once as a recovery
    EXPECT_EQ(b.on_accepted(), 0u);   // a plain accept: nothing to report
    EXPECT_TRUE(b.on_failed(t0 + 5s).report);   // a new episode is reported at once
    EXPECT_EQ(b.failures(), 5u);
    EXPECT_EQ(b.accepted(), 2u);
}

TEST(AcceptBackoff, AFailureLoopAtTheMaximumWaitLogsAboutOnceAMinute)
{
    // An hour of failures at the 1 s cap: 3600 accepts tried, 60 reports (not
    // one per failure).
    AcceptBackoff b;
    auto t = AcceptBackoff::clock::now();
    int reports = 0, tries = 0;
    for (auto end = t + 1h; t < end; ++tries) {
        const auto f = b.on_failed(t);
        reports += f.report ? 1 : 0;
        t += f.delay;
    }
    EXPECT_LE(tries, 3600 + 5);
    EXPECT_GE(reports, 59);
    EXPECT_LE(reports, 61);
}
