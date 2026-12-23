// SPDX-License-Identifier: AGPL-3.0-or-later
//
// btc::NodeImpl::stop_for_teardown(deadline): the stop's first step, taken
// while everything the node calls into still exists.
//
//   - It returns only after a running cycle on the think pool has ended; a
//     task still queued behind it does not run.
//   - Then the callbacks into main are empty: the found-block hook, the
//     best-share refresh, the bestblock and share-chain-sample callbacks.
//   - A cycle that outlives the deadline: false, and nothing is cleared (the
//     caller exits without destroying what the cycle uses).
//   - A second call returns the first call's result.
//   - The node can be freed right after: the cycle that wrote its members has
//     ended (under the sanitizers a cycle still running there is a
//     use-after-free, whatever the exit status).

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <thread>

#include <boost/asio.hpp>

#include <impl/btc/node.hpp>

namespace {

using namespace std::chrono_literals;

// A real btc::NodeImpl: no LevelDB, no timers; the io_context is the test's.
struct TeardownNode : public btc::NodeImpl
{
    explicit TeardownNode(boost::asio::io_context& ioc) : btc::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_context = &ioc;
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using btc::NodeImpl::m_think_pool;
    using btc::NodeImpl::m_tracker;
    using btc::NodeImpl::m_on_best_share_changed;
    using btc::NodeImpl::m_on_bestblock;
    using btc::NodeImpl::m_on_share_chain_sample;

    void set_every_callback()
    {
        m_tracker.set_on_block_found([](const uint256&) {});
        set_on_best_share_changed([]() {});
        set_on_bestblock([](const uint256&) {});
        set_on_share_chain_sample([]() {});
    }

    int callbacks_set() const
    {
        return int(m_tracker.has_on_block_found()) + int(bool(m_on_best_share_changed))
             + int(bool(m_on_bestblock)) + int(bool(m_on_share_chain_sample));
    }
};

// A cycle on the think pool that holds until released.
struct HeldCycle
{
    std::promise<void> started;
    std::promise<void> release;
    std::shared_future<void> released{release.get_future().share()};
    std::atomic<bool> ended{false};

    void post_to(boost::asio::thread_pool& pool)
    {
        auto go = released;
        boost::asio::post(pool, [this, go]() {
            started.set_value();
            go.wait();
            ended = true;
        });
    }
};

} // namespace

TEST(BtcStopForTeardown, WaitsForTheRunningCycleThenClears)
{
    boost::asio::io_context ioc;
    TeardownNode node(ioc);
    node.set_every_callback();
    ASSERT_EQ(node.callbacks_set(), 4);

    HeldCycle cycle;
    auto started = cycle.started.get_future();
    cycle.post_to(node.m_think_pool);
    std::atomic<bool> queued_ran{false};
    boost::asio::post(node.m_think_pool, [&queued_ran]() { queued_ran = true; });
    ASSERT_EQ(started.wait_for(5s), std::future_status::ready);

    std::thread releaser([&cycle]() {
        std::this_thread::sleep_for(200ms);
        cycle.release.set_value();
    });
    const auto t0 = std::chrono::steady_clock::now();
    const bool ok = node.stop_for_teardown(10s);
    const auto took = std::chrono::steady_clock::now() - t0;
    releaser.join();

    EXPECT_TRUE(ok);
    EXPECT_TRUE(cycle.ended) << "returned while the cycle still ran";
    EXPECT_GE(took, 150ms);
    EXPECT_FALSE(queued_ran) << "a task queued behind the cycle ran";
    EXPECT_EQ(node.callbacks_set(), 0);
    EXPECT_TRUE(node.stop_for_teardown(10s)) << "a second call returns the first result";
}

TEST(BtcStopForTeardown, ACycleThatOutlivesTheDeadlineLeavesEverythingInPlace)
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

    EXPECT_FALSE(node->stop_for_teardown(100ms));
    EXPECT_FALSE(cycle.ended);
    EXPECT_EQ(node->callbacks_set(), 4) << "cleared under a running cycle";
    EXPECT_FALSE(node->stop_for_teardown(10s)) << "a second call returns the first result";

    cycle.release.set_value();
    for (int i = 0; i < 500 && !cycle.ended; ++i)
        std::this_thread::sleep_for(10ms);
    EXPECT_TRUE(cycle.ended);
}

TEST(BtcStopForTeardown, TheNodeCanBeFreedRightAfter)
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
            raw->m_on_share_chain_sample = []() {};
        std::this_thread::sleep_for(100ms);
        raw->m_on_share_chain_sample = []() {};
        ended = true;
    });
    ASSERT_EQ(started_f.wait_for(5s), std::future_status::ready);

    stopping = true;
    ASSERT_TRUE(node->stop_for_teardown(10s));
    EXPECT_TRUE(ended) << "the node would be freed under a running cycle";
    node.reset();   // ~NodeImpl: nothing of the cycle may run after this
}
