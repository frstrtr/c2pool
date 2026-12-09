// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// c2pool-ltc's best-share fan-out (impl/ltc/best_share_refresh.hpp, rides
// share_test): the miners' work in the call; the tip-driven dashboard feeds,
// then one more window drop, as their own handler on the main loop.
//
// Driven on a REAL io_context and a REAL core::LatestEventPass with a
// recording web server / mining interface (the shapes main_ltc passes). The
// mining interface reports a busy tip feed the way core::MiningInterface does
// for the LTC tip feed's tracker try-lock miss.
//   - the feeds run when the loop runs, not inside the call;
//   - two changes before the loop ran: one feeds pass, the latest change's;
//   - a busy sharechain: no feed is asked (each would cache its empty busy
//     answer and stamp the refresh), and the pass runs again after
//     LatestEventPass::kRetryInterval;
//   - a sharechain that turns busy inside the pass: the pass runs again.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio/io_context.hpp>

#include <core/latest_event_pass.hpp>
#include <impl/ltc/best_share_refresh.hpp>

namespace {

struct RecordingMi {
    std::vector<std::string>* log;
    bool busy = false;                 // the tracker try-lock misses
    bool busy_from_feeds = false;      // a think() cycle starts inside the pass
    bool tip_feed_busy() { return busy; }
    void refresh_tip_sensitive_caches()
    {
        log->push_back(busy ? "feeds_busy" : "feeds");
        if (busy_from_feeds)
            busy = true;
    }
    void invalidate_window_cache() { log->push_back("window_drop"); }
};

struct RecordingWebServer {
    std::vector<std::string>* log;
    RecordingMi* mi = nullptr;
    void trigger_work_refresh_debounced() { log->push_back("work"); }
    RecordingMi* get_mining_interface() const { return mi; }
};

void run_queued(boost::asio::io_context& ioc)
{
    ioc.restart();
    ioc.poll();
}

// Past LatestEventPass::kRetryInterval: a waiting retry is due.
void run_retry(boost::asio::io_context& ioc)
{
    std::this_thread::sleep_for(core::LatestEventPass::kRetryInterval + std::chrono::milliseconds(50));
    run_queued(ioc);
}

} // namespace

TEST(LtcBestShareRefresh, TheWorkRunsInTheCallTheFeedsWhenTheLoopRuns)
{
    std::vector<std::string> log;
    RecordingMi mi{&log};
    RecordingWebServer ws{&log, &mi};
    boost::asio::io_context ioc;
    core::LatestEventPass feeds_pass(ioc);

    ltc::best_share_refresh(ws, feeds_pass);
    EXPECT_EQ(log, std::vector<std::string>{"work"})
        << "only the miners' work runs inside the call";

    run_queued(ioc);
    EXPECT_EQ(log, (std::vector<std::string>{"work", "feeds", "window_drop"}))
        << "the feeds, then the window drop, as the next handler";

    run_retry(ioc);
    EXPECT_EQ(log.size(), 3u) << "a completed pass ran again";
}

// Two best changes before the loop ran: both work refreshes in their calls,
// then one feeds pass (the feeds read the live tip).
TEST(LtcBestShareRefresh, TwoChangesRunOneFeedsPass)
{
    std::vector<std::string> log;
    RecordingMi mi{&log};
    RecordingWebServer ws{&log, &mi};
    boost::asio::io_context ioc;
    core::LatestEventPass feeds_pass(ioc);

    ltc::best_share_refresh(ws, feeds_pass);
    ltc::best_share_refresh(ws, feeds_pass);
    EXPECT_EQ(log, (std::vector<std::string>{"work", "work"}));
    run_queued(ioc);
    EXPECT_EQ(log, (std::vector<std::string>{"work", "work", "feeds", "window_drop"}));
}

// No mining interface (web port off): the work still runs, the handler is a
// no-op.
TEST(LtcBestShareRefresh, NoMiningInterfaceRunsTheWorkOnly)
{
    std::vector<std::string> log;
    RecordingWebServer ws{&log, nullptr};
    boost::asio::io_context ioc;
    core::LatestEventPass feeds_pass(ioc);

    ltc::best_share_refresh(ws, feeds_pass);
    run_queued(ioc);
    run_retry(ioc);
    EXPECT_EQ(log, std::vector<std::string>{"work"});
}

// A think() cycle holds the tracker lock when the handler runs: no feed is
// asked and no window is dropped; the pass runs once the lock is free.
TEST(LtcBestShareRefresh, ABusySharechainAsksNoFeedAndThePassRunsAgain)
{
    std::vector<std::string> log;
    RecordingMi mi{&log};
    RecordingWebServer ws{&log, &mi};
    boost::asio::io_context ioc;
    core::LatestEventPass feeds_pass(ioc);

    ltc::best_share_refresh(ws, feeds_pass);
    mi.busy = true;
    run_queued(ioc);
    EXPECT_EQ(log, std::vector<std::string>{"work"}) << "a feed was asked on a busy sharechain";
    run_retry(ioc);
    EXPECT_EQ(log, std::vector<std::string>{"work"}) << "still busy: the pass waits again";

    mi.busy = false;
    run_retry(ioc);
    EXPECT_EQ(log, (std::vector<std::string>{"work", "feeds", "window_drop"}))
        << "the feeds of a busy pass were never refreshed";
}

// The cycle takes the lock inside the pass: its feeds may hold busy answers,
// so the pass runs again and replaces them.
TEST(LtcBestShareRefresh, ASharechainBusyInsideThePassRunsItAgain)
{
    std::vector<std::string> log;
    RecordingMi mi{&log};
    RecordingWebServer ws{&log, &mi};
    boost::asio::io_context ioc;
    core::LatestEventPass feeds_pass(ioc);

    ltc::best_share_refresh(ws, feeds_pass);
    mi.busy_from_feeds = true;
    run_queued(ioc);
    mi.busy_from_feeds = false;
    ASSERT_TRUE(mi.busy);
    EXPECT_EQ(log, (std::vector<std::string>{"work", "feeds", "window_drop"}));

    mi.busy = false;
    run_retry(ioc);
    EXPECT_EQ(log, (std::vector<std::string>{"work", "feeds", "window_drop", "feeds", "window_drop"}))
        << "a pass that met a busy feed was not run again";
}
