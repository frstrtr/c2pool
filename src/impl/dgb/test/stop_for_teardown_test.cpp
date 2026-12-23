// SPDX-License-Identifier: AGPL-3.0-or-later
//
// dgb::NodeImpl::stop_for_teardown(deadline): the stop's first step, taken
// while everything the node calls into still exists (rides dgb_share_test).
//
//   - It returns only after a running cycle on the think pool and a running
//     task on the verify pool have ended; a task still queued behind them
//     does not run.
//   - The order, read on the log: the cycle's end, then "[Pool] compute pools
//     joined", then the flush (shutdown(), the store's last write), then the
//     node is freed.
//   - Then the callbacks into main are empty: the found-block hook, the
//     best-share refresh, the bestblock, clean-pass and block-height
//     callbacks.
//   - A cycle that outlives the deadline: false, and nothing is cleared (the
//     caller exits without destroying what the cycle uses).
//   - A second call returns the first call's result.
//   - The node can be freed right after: the cycle that wrote its members has
//     ended (under the sanitizers a cycle still running there is a
//     use-after-free, whatever the exit status).
//
// main_dgb's order around it (join, drain, flush, close): won_block_stop_test.cpp.

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <future>
#include <memory>
#include <sstream>
#include <string>
#include <thread>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <core/log.hpp>
#include <impl/dgb/node.hpp>

namespace {

using namespace std::chrono_literals;

// Every log line from construction on, in order (logging on meanwhile).
class LogCapture {
public:
    LogCapture() : m_was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(true);
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(m_os);
        backend->auto_flush(true);
        m_sink = boost::make_shared<Sink>(backend);
        m_sink->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(m_sink);
    }
    ~LogCapture()
    {
        boost::log::core::get()->remove_sink(m_sink);
        boost::log::core::get()->set_logging_enabled(m_was);
    }
    std::string text()
    {
        auto backend = m_sink->locked_backend();
        return m_os->str();
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    bool m_was;
    boost::shared_ptr<std::ostringstream> m_os = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink> m_sink;
};

// A real dgb::NodeImpl: no LevelDB, no timers; the io_context is the test's.
struct TeardownNode : public dgb::NodeImpl
{
    explicit TeardownNode(boost::asio::io_context& ioc) : dgb::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_context = &ioc;
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using dgb::NodeImpl::m_think_pool;
    using dgb::NodeImpl::m_verify_pool;
    using dgb::NodeImpl::m_tracker;
    using dgb::NodeImpl::m_on_best_share_changed;
    using dgb::NodeImpl::m_on_bestblock;
    using dgb::NodeImpl::m_on_clean_pass;
    using dgb::NodeImpl::m_block_rel_height_fn;

    void set_every_callback()
    {
        m_tracker.m_on_block_found = [](const uint256&) {};
        set_on_best_share_changed([]() {});
        set_on_bestblock([](const uint256&) {});
        set_on_clean_pass([](bool) {});
        set_block_rel_height_fn([](uint256) { return int32_t(0); });
    }

    int callbacks_set() const
    {
        return int(bool(m_tracker.m_on_block_found)) + int(bool(m_on_best_share_changed))
             + int(bool(m_on_bestblock)) + int(bool(m_on_clean_pass)) + int(bool(m_block_rel_height_fn));
    }
};

// A task on a pool that holds until released; it logs `end_line` last.
struct HeldCycle
{
    std::promise<void> started;
    std::promise<void> release;
    std::shared_future<void> released{release.get_future().share()};
    std::atomic<bool> ended{false};

    void post_to(boost::asio::thread_pool& pool, std::string end_line = {})
    {
        auto go = released;
        boost::asio::post(pool, [this, go, end_line]() {
            started.set_value();
            go.wait();
            ended = true;
            if (!end_line.empty())
                LOG_INFO << end_line;
        });
    }
};

} // namespace

TEST(DgbStopForTeardown, WaitsForTheRunningCyclesThenClears)
{
    boost::asio::io_context ioc;
    TeardownNode node(ioc);
    node.set_every_callback();
    ASSERT_EQ(node.callbacks_set(), 5);

    HeldCycle think;
    HeldCycle verify;
    auto think_started = think.started.get_future();
    auto verify_started = verify.started.get_future();
    think.post_to(node.m_think_pool);
    verify.post_to(node.m_verify_pool);
    std::atomic<bool> queued_ran{false};
    boost::asio::post(node.m_think_pool, [&queued_ran]() { queued_ran = true; });
    ASSERT_EQ(think_started.wait_for(5s), std::future_status::ready);
    ASSERT_EQ(verify_started.wait_for(5s), std::future_status::ready);

    std::thread releaser([&think, &verify]() {
        std::this_thread::sleep_for(200ms);
        think.release.set_value();
        std::this_thread::sleep_for(100ms);
        verify.release.set_value();
    });
    const auto t0 = std::chrono::steady_clock::now();
    const bool ok = node.stop_for_teardown(10s);
    const auto took = std::chrono::steady_clock::now() - t0;
    releaser.join();

    EXPECT_TRUE(ok);
    EXPECT_TRUE(think.ended) << "returned while the think cycle still ran";
    EXPECT_TRUE(verify.ended) << "returned while the verify task still ran";
    EXPECT_GE(took, 250ms);
    EXPECT_FALSE(queued_ran) << "a task queued behind the cycle ran";
    EXPECT_EQ(node.callbacks_set(), 0);
    EXPECT_TRUE(node.stop_for_teardown(10s)) << "a second call returns the first result";
}

// The stop's order itself: the joined line comes after the cycle's last
// line, before the flush that closes out the store, and before the node is
// freed.
TEST(DgbStopForTeardown, TheJoinComesBeforeTheFlushAndTheFree)
{
    LogCapture log;
    boost::asio::io_context ioc;
    auto node = std::make_unique<TeardownNode>(ioc);

    HeldCycle cycle;
    auto started = cycle.started.get_future();
    cycle.post_to(node->m_think_pool, "[test] think cycle ended");
    ASSERT_EQ(started.wait_for(5s), std::future_status::ready);
    std::thread releaser([&cycle]() {
        std::this_thread::sleep_for(150ms);
        cycle.release.set_value();
    });

    ASSERT_TRUE(node->stop_for_teardown(10s));
    releaser.join();
    node->shutdown();   // main_dgb's next step: the flush
    node.reset();
    LOG_INFO << "[test] node freed";

    const std::string text = log.text();
    const auto cycle_end = text.find("[test] think cycle ended");
    const auto joined = text.find("[Pool] compute pools joined");
    const auto flush = text.find("[Pool] NodeImpl shutdown: flushing");
    const auto freed = text.find("[test] node freed");
    ASSERT_NE(cycle_end, std::string::npos) << text;
    ASSERT_NE(joined, std::string::npos) << "no joined line:\n" << text;
    ASSERT_NE(flush, std::string::npos) << text;
    ASSERT_NE(freed, std::string::npos) << text;
    EXPECT_LT(cycle_end, joined) << "joined before the cycle ended:\n" << text;
    EXPECT_LT(joined, flush) << "the store was flushed before the pools were joined:\n" << text;
    EXPECT_LT(flush, freed) << text;
    EXPECT_EQ(text.find("[Pool] compute pools joined", joined + 1), std::string::npos) << "joined twice";
}

TEST(DgbStopForTeardown, ACycleThatOutlivesTheDeadlineLeavesEverythingInPlace)
{
    // The joiner thread is left running and uses the node: the node is never
    // destroyed here, as in the process that exits after this answer.
    static boost::asio::io_context* ioc = new boost::asio::io_context();
    static TeardownNode* node = new TeardownNode(*ioc);
    node->set_every_callback();

    HeldCycle cycle;
    auto started = cycle.started.get_future();
    cycle.post_to(node->m_think_pool);
    ASSERT_EQ(started.wait_for(5s), std::future_status::ready);

    LogCapture log;
    EXPECT_FALSE(node->stop_for_teardown(100ms));
    EXPECT_FALSE(cycle.ended);
    EXPECT_EQ(node->callbacks_set(), 5) << "cleared under a running cycle";
    EXPECT_FALSE(node->stop_for_teardown(10s)) << "a second call returns the first result";
    EXPECT_EQ(log.text().find("[Pool] compute pools joined"), std::string::npos) << "joined line without a join";

    cycle.release.set_value();
    for (int i = 0; i < 500 && !cycle.ended; ++i)
        std::this_thread::sleep_for(10ms);
    EXPECT_TRUE(cycle.ended);
}

TEST(DgbStopForTeardown, TheNodeCanBeFreedRightAfter)
{
    boost::asio::io_context ioc;
    auto node = std::make_unique<TeardownNode>(ioc);

    // A cycle that keeps writing a node member until the stop has begun, and
    // then once more after a pause: the shape of a verify that ends late.
    std::promise<void> started;
    auto started_f = started.get_future();
    std::atomic<bool> stopping{false};
    std::atomic<bool> ended{false};
    TeardownNode* raw = node.get();
    boost::asio::post(raw->m_think_pool, [raw, &started, &stopping, &ended]() {
        started.set_value();
        while (!stopping)
            raw->m_on_clean_pass = [](bool) {};
        std::this_thread::sleep_for(100ms);
        raw->m_on_clean_pass = [](bool) {};
        ended = true;
    });
    ASSERT_EQ(started_f.wait_for(5s), std::future_status::ready);

    stopping = true;
    ASSERT_TRUE(node->stop_for_teardown(10s));
    EXPECT_TRUE(ended) << "the node would be freed under a running cycle";
    node.reset();   // ~NodeImpl: nothing of the cycle may run after this
}
