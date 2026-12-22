// SPDX-License-Identifier: AGPL-3.0-or-later
//
// notify_local_share() is called by the share-submit paths. On the stratum path
// that is the node's own io thread; on the HTTP JSON-RPC path (mining.submit) it
// is the HTTP thread. Its think() kick, run_think(), is posted to the
// io_context from a foreign thread and runs inline on the io thread
// (kick_think()). These cases check both branches.
//
// The marker is m_think_generation: run_think() bumps it (arm_think_watchdog)
// once it holds the think slot; it shows on which thread run_think() ran.
// A posted kick leaves it untouched on the caller's thread and bumps it when
// the io thread runs the handler; the io thread's own kick bumps it inline.
//
// Built in the `share_test` target.

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <thread>

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>

#include <core/uint256.hpp>
#include <impl/ltc/node.hpp>

#include "think_pipeline_settle.hpp"

namespace {

using ltc_test::settle;

// The default ltc::NodeImpl ctor takes no io_context, opens no LevelDB and
// starts no timers; the test points m_context at its own io_context.
struct ThinkKickNode : public ltc::NodeImpl
{
    ThinkKickNode() : ltc::NodeImpl() { m_chain = &m_tracker.chain; }
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    void attach(boost::asio::io_context* ctx) { m_context = ctx; }

    using ltc::NodeImpl::m_think_generation;
    using ltc::NodeImpl::m_think_running;
    using ltc::NodeImpl::m_clean_running;
};

TEST(LtcThinkKick, FromAForeignThreadTheKickIsPostedToTheIoContext)
{
    boost::asio::io_context ioc;   // outlives the node
    ThinkKickNode node;
    node.attach(&ioc);

    std::thread http_thread([&] { node.kick_think(); });   // e.g. mining.submit
    http_thread.join();

    EXPECT_EQ(node.think_kicks_posted_count(), 1u);
    EXPECT_EQ(node.m_think_generation.load(), 0u)
        << "run_think() ran on the caller's thread, touching io-owned state";
    EXPECT_FALSE(node.m_think_running.load());

    ASSERT_GE(ioc.poll_one(), 1u);   // the io thread runs the kick
    EXPECT_EQ(node.m_think_generation.load(), 1u) << "the posted kick did not run run_think()";
    ASSERT_TRUE(settle(node, ioc));   // drain the compute phase and its epilogue
}

TEST(LtcThinkKick, NotifyLocalShareFromAForeignThreadPostsItsKick)
{
    boost::asio::io_context ioc;
    ThinkKickNode node;
    node.attach(&ioc);

    // A share hash the chain does not hold: the inline verify is skipped and only
    // the think() kick remains, which is posted.
    std::thread http_thread([&] { node.notify_local_share(uint256(42)); });
    http_thread.join();

    EXPECT_EQ(node.think_kicks_posted_count(), 1u);
    EXPECT_EQ(node.m_think_generation.load(), 0u)
        << "run_think() ran on the caller's thread, touching io-owned state";

    ASSERT_GE(ioc.poll_one(), 1u);
    EXPECT_EQ(node.m_think_generation.load(), 1u) << "the posted kick did not run run_think()";
    ASSERT_TRUE(settle(node, ioc));
}

// The stratum path: the caller already runs the node's io_context; the kick
// runs inline and nothing is posted.
TEST(LtcThinkKick, OnTheIoThreadTheKickRunsInline)
{
    boost::asio::io_context ioc;
    ThinkKickNode node;
    node.attach(&ioc);

    bool ran = false;
    uint64_t generation_after_kick = 0;
    boost::asio::post(ioc, [&] {
        node.kick_think();
        generation_after_kick = node.m_think_generation.load();
        ran = true;
    });
    ASSERT_EQ(ioc.poll_one(), 1u);
    ASSERT_TRUE(ran);

    EXPECT_EQ(generation_after_kick, 1u) << "on the io thread run_think() must run inline";
    EXPECT_EQ(node.think_kicks_posted_count(), 0u);
    ASSERT_TRUE(settle(node, ioc));
}

TEST(LtcThinkKick, ANullShareHashKicksNothing)
{
    boost::asio::io_context ioc;
    ThinkKickNode node;
    node.attach(&ioc);

    std::thread http_thread([&] { node.notify_local_share(uint256::ZERO); });
    http_thread.join();

    EXPECT_EQ(node.think_kicks_posted_count(), 0u);
    EXPECT_EQ(ioc.poll(), 0u);
    EXPECT_EQ(node.m_think_generation.load(), 0u);
}

} // namespace
