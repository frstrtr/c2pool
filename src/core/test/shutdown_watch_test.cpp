// SPDX-License-Identifier: AGPL-3.0-or-later
//
// core::ShutdownWatch: an exit past the stopping limit (1) and past the
// teardown limit (0), and none while the stores close, however long it takes.

#include <gtest/gtest.h>

#include <chrono>
#include <future>
#include <memory>
#include <thread>

#include <core/shutdown_watch.hpp>

namespace {

using namespace std::chrono_literals;

struct Exits {
    std::shared_ptr<std::promise<int>> p = std::make_shared<std::promise<int>>();
    std::future<int> f = p->get_future();
    core::ShutdownWatch::ExitFn fn() { return [p = p](int s) { p->set_value(s); }; }
};

} // namespace

TEST(ShutdownWatch, AWorkerThatNeverStopsEndsTheProcessWithOne)
{
    Exits e;
    core::ShutdownWatch w(e.fn());
    const auto t0 = std::chrono::steady_clock::now();
    w.start({200ms, 10s});
    ASSERT_EQ(e.f.wait_for(5s), std::future_status::ready);
    EXPECT_EQ(e.f.get(), 1);
    EXPECT_GE(std::chrono::steady_clock::now() - t0, 200ms);
}

TEST(ShutdownWatch, ACloseIsNeverCut)
{
    Exits e;
    core::ShutdownWatch w(e.fn());
    w.start({1s, 200ms});
    w.stores_closing();
    // Past both limits more than once: the close takes as long as it takes.
    EXPECT_EQ(e.f.wait_for(3s), std::future_status::timeout);
    w.stores_closed();
    ASSERT_EQ(e.f.wait_for(5s), std::future_status::ready);
    EXPECT_EQ(e.f.get(), 0) << "past the teardown limit, with every store closed";
}

TEST(ShutdownWatch, TheTeardownLimitCountsFromTheLastClose)
{
    Exits e;
    core::ShutdownWatch w(e.fn());
    w.start({10s, 500ms});
    w.stores_closing();
    std::this_thread::sleep_for(700ms);
    const auto closed = std::chrono::steady_clock::now();
    w.stores_closed();
    ASSERT_EQ(e.f.wait_for(5s), std::future_status::ready);
    EXPECT_GE(std::chrono::steady_clock::now() - closed, 500ms);
    EXPECT_EQ(e.f.get(), 0);
}

TEST(ShutdownWatch, NothingRunsBeforeTheStartAndNoPhaseGoesBack)
{
    Exits e;
    core::ShutdownWatch w(e.fn());
    w.stores_closing();   // before start(): ignored
    w.stores_closed();
    EXPECT_EQ(e.f.wait_for(300ms), std::future_status::timeout);
    w.start({10s, 200ms});
    w.stores_closed();
    w.stores_closing();   // back: ignored, the teardown limit still counts
    ASSERT_EQ(e.f.wait_for(5s), std::future_status::ready);
    EXPECT_EQ(e.f.get(), 0);
}

TEST(ShutdownWatch, TheWatchThreadMayOutliveItsOwner)
{
    Exits e;
    {
        core::ShutdownWatch w(e.fn());
        w.start({200ms, 10s});
    }
    ASSERT_EQ(e.f.wait_for(5s), std::future_status::ready);
    EXPECT_EQ(e.f.get(), 1);
}
