// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// c2pool-ltc's best-share fan-out (impl/ltc/best_share_refresh.hpp, rides
// share_test): the miners' work in the call; the tip-driven dashboard feeds,
// then one more window drop, as their own handler on the main loop.
//
// Driven on a REAL io_context with a recording web server / mining interface
// (the shapes main_ltc passes). RED before: the feeds ran inside the call.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <string>
#include <vector>

#include <boost/asio/io_context.hpp>

#include <impl/ltc/best_share_refresh.hpp>

namespace {

struct RecordingMi {
    std::vector<std::string>* log;
    void refresh_tip_sensitive_caches() { log->push_back("feeds"); }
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

} // namespace

TEST(LtcBestShareRefresh, TheWorkRunsInTheCallTheFeedsWhenTheLoopRuns)
{
    std::vector<std::string> log;
    RecordingMi mi{&log};
    RecordingWebServer ws{&log, &mi};
    boost::asio::io_context ioc;

    ltc::best_share_refresh(ws, ioc);
    EXPECT_EQ(log, std::vector<std::string>{"work"})
        << "only the miners' work runs inside the call";

    run_queued(ioc);
    EXPECT_EQ(log, (std::vector<std::string>{"work", "feeds", "window_drop"}))
        << "the feeds, then the window drop, as the next handler";
}

// Two best changes before the loop ran: each queues its own feeds pass, in
// order, after both work refreshes.
TEST(LtcBestShareRefresh, TwoChangesQueueTwoFeedPassesInOrder)
{
    std::vector<std::string> log;
    RecordingMi mi{&log};
    RecordingWebServer ws{&log, &mi};
    boost::asio::io_context ioc;

    ltc::best_share_refresh(ws, ioc);
    ltc::best_share_refresh(ws, ioc);
    EXPECT_EQ(log, (std::vector<std::string>{"work", "work"}));
    run_queued(ioc);
    EXPECT_EQ(log, (std::vector<std::string>{"work", "work", "feeds", "window_drop", "feeds",
                                             "window_drop"}));
}

// No mining interface (web port off): the work still runs, the handler is a
// no-op.
TEST(LtcBestShareRefresh, NoMiningInterfaceRunsTheWorkOnly)
{
    std::vector<std::string> log;
    RecordingWebServer ws{&log, nullptr};
    boost::asio::io_context ioc;

    ltc::best_share_refresh(ws, ioc);
    run_queued(ioc);
    EXPECT_EQ(log, std::vector<std::string>{"work"});
}
