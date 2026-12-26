// SPDX-License-Identifier: AGPL-3.0-or-later
//
// core::coin::WonBlockPosts, WonBlockDelivery and drain_won_block_posts
// (core/coin/won_block_drain.hpp), without a coin connection:
//
//   - A post queued when ioc stopped runs in the drain; the count is 0 after.
//   - A handler destroyed without running counts down, and an ERROR names the
//     block; one that ran logs nothing, unless it reached no coin peer.
//   - Without a drain the queued handler never runs.
//   - A check that never holds: false at the limit, not before.
//   - The delivery: only the pong with the nonce of the last ping ends the
//     wait; an answer to a request opens it again with a new nonce; a lost
//     connection is not a delivery.
//
// The same over a real connection: won_block_delivery_test.cpp.

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>
#include <boost/log/expressions.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <btclibs/util/strencodings.h>
#include <core/coin/won_block_drain.hpp>
#include <impl/btc/coin/won_block_hash.hpp>

#include "btc_regtest_cmpct_fixtures.hpp"

namespace {

using namespace std::chrono_literals;
using core::coin::WonBlockDelivery;

class LogCapture {
public:
    LogCapture()
    {
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(m_os);
        backend->auto_flush(true);
        m_sink = boost::make_shared<Sink>(backend);
        m_sink->set_formatter(boost::log::expressions::stream << boost::log::expressions::smessage);
        boost::log::core::get()->add_sink(m_sink);
    }
    ~LogCapture() { boost::log::core::get()->remove_sink(m_sink); }
    bool has(const std::string& needle)
    {
        auto backend = m_sink->locked_backend();
        return m_os->str().find(needle) != std::string::npos;
    }

private:
    using Sink = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    boost::shared_ptr<std::ostringstream> m_os = boost::make_shared<std::ostringstream>();
    boost::shared_ptr<Sink> m_sink;
};

uint256 block_n(uint32_t n)
{
    uint256 h;
    h.SetHex(std::to_string(1000 + n).c_str());
    return h;
}

} // namespace

TEST(WonBlockDrain, APostQueuedAtTheStopRuns)
{
    boost::asio::io_context ioc;
    core::coin::WonBlockPosts posts;
    std::atomic<bool> ran{false};
    // The think thread posts; the run loop has already stopped.
    std::thread([&]() {
        boost::asio::post(ioc, [&ran, held = posts.hold("aa")]() {
            held->ran();
            ran = true;
        });
    }).join();
    ioc.stop();
    ASSERT_EQ(posts.pending(), 1);

    LogCapture log;
    EXPECT_TRUE(core::coin::drain_won_block_posts(ioc, posts, {}, 2s));
    EXPECT_TRUE(ran);
    EXPECT_EQ(posts.pending(), 0);
    EXPECT_FALSE(log.has("dropped without running"));
}

TEST(WonBlockDrain, AHandlerDestroyedUnrunCountsDownAndNamesTheBlock)
{
    core::coin::WonBlockPosts posts;
    LogCapture log;
    bool ran = false;
    {
        // No drain: the process goes on to its teardown and ~io_context
        // destroys the queued handler.
        boost::asio::io_context ioc;
        boost::asio::post(ioc, [&ran, held = posts.hold("b10cb10c")]() {
            held->ran();
            ran = true;
        });
        ioc.stop();
        ASSERT_EQ(posts.pending(), 1);
    }
    EXPECT_FALSE(ran);
    EXPECT_EQ(posts.pending(), 0);
    EXPECT_TRUE(log.has("won-block relay of block b10cb10c dropped without running"));
}

// A handler that ran with no coin peer to take the block (none connected at
// the stop) names the block too; one that reached a peer, or has no peer
// leg to judge, logs nothing.
TEST(WonBlockDrain, AHandlerThatReachedNoPeerNamesTheBlock)
{
    core::coin::WonBlockPosts posts;
    LogCapture log;
    {
        auto none = posts.hold("0dd0b10c");
        none->ran();
        none->reached(0);
        auto two = posts.hold("2bb0b10c");
        two->ran();
        two->reached(2);
        auto unjudged = posts.hold("3cc0b10c");
        unjudged->ran();
    }
    EXPECT_EQ(posts.pending(), 0);
    EXPECT_TRUE(log.has("won-block relay of block 0dd0b10c ran, but no coin peer took the block"));
    EXPECT_FALSE(log.has("2bb0b10c"));
    EXPECT_FALSE(log.has("3cc0b10c"));
}

TEST(WonBlockDrain, ACheckThatNeverHoldsEndsAtTheLimit)
{
    boost::asio::io_context ioc;
    core::coin::WonBlockPosts posts;
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_FALSE(core::coin::drain_won_block_posts(ioc, posts, []() { return false; }, 200ms));
    const auto took = std::chrono::steady_clock::now() - t0;
    EXPECT_GE(took, 200ms);
    EXPECT_LT(took, 2s);
}

// The hold names the block by its header hash, from the bytes or the hex.
TEST(WonBlockDrain, TheBlockIsNamedByItsHash)
{
    const std::string hex = btc_regtest_cmpct_fixture::kBlockHex;
    const auto bytes = ParseHex(hex);
    EXPECT_EQ(btc::coin::won_block_hash_hex(bytes), btc_regtest_cmpct_fixture::kBlockHash);
    EXPECT_EQ(btc::coin::won_block_hash_hex(hex), btc_regtest_cmpct_fixture::kBlockHash);
    EXPECT_EQ(btc::coin::won_block_hash_hex(std::vector<unsigned char>(79)), "?");
}

TEST(WonBlockDelivery, OnlyThePongOfTheLastPingEndsTheWait)
{
    WonBlockDelivery d;
    EXPECT_FALSE(d.waiting());
    d.sent(block_n(1), 11);
    EXPECT_TRUE(d.waiting());
    EXPECT_FALSE(d.pong(12));   // a keepalive pong
    EXPECT_TRUE(d.waiting());
    EXPECT_TRUE(d.pong(11));
    EXPECT_FALSE(d.waiting());
    EXPECT_EQ(d.state(), WonBlockDelivery::State::Delivered);
    EXPECT_FALSE(d.pong(11));   // once
}

TEST(WonBlockDelivery, AnAnswerOpensTheWaitWithANewPing)
{
    WonBlockDelivery d;
    EXPECT_FALSE(d.answered(block_n(1), 20));   // nothing sent yet
    d.sent(block_n(1), 21);
    EXPECT_FALSE(d.answered(block_n(2), 22));   // another block
    EXPECT_TRUE(d.answered(block_n(1), 23));
    EXPECT_FALSE(d.pong(21));                   // the ping before the answer
    EXPECT_TRUE(d.waiting());
    EXPECT_TRUE(d.pong(23));
    // A request after the pong opens it again.
    EXPECT_TRUE(d.answered(block_n(1), 24));
    EXPECT_TRUE(d.waiting());
    EXPECT_TRUE(d.pong(24));
}

TEST(WonBlockDelivery, ALostConnectionIsNotADelivery)
{
    WonBlockDelivery d;
    EXPECT_FALSE(d.lost());   // nothing open
    d.sent(block_n(1), 31);
    EXPECT_TRUE(d.lost());
    EXPECT_FALSE(d.waiting());
    EXPECT_EQ(d.state(), WonBlockDelivery::State::NotDelivered);
    EXPECT_FALSE(d.pong(31));
    EXPECT_FALSE(d.lost());   // reported once
    // A block sent after a reconnect starts over.
    d.sent(block_n(2), 32);
    EXPECT_TRUE(d.waiting());
}
