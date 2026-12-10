// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// A best share a peer names in its version message is not lost while the
// share tracker is busy (rides btc_share_test). Behaviour only, through
// handle_version and the IO phases of the think() and clean_tracker() cycles:
//   - tracker free: an unknown best share is asked for at once, a known one
//     is not;
//   - tracker held by another thread (think() on the compute thread) during
//     the handshake: nothing is asked for then, and the next IO phase of
//     think() or of clean_tracker() asks for the share;
//   - two peers naming one share while the tracker is held: one request;
//   - handshakes while another thread keeps changing the chain under the
//     exclusive lock: none reads the chain unguarded (a ThreadSanitizer build
//     reports the race otherwise), and every best share is asked for by the
//     end of the next IO phase.
// ---------------------------------------------------------------------------

#include "version_check_rig.hpp"

using namespace btc_version_check;

TEST(BtcHandshakeBestShareDrain, AFreeTrackerAsksForAnUnknownBestShareAtOnce)
{
    QuietLog quiet;
    SocketPeer unknown_sp, known_sp;   // outlive the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    CheckNode node(ioc);
    node.add_raw(H(1), uint256());

    handshake(node, unknown_sp, H(2), 0x1001);
    EXPECT_EQ(node.asked, std::vector<uint256>{H(2)}) << "the unknown best share was not asked for at once";

    // A known share runs think() again; a cycle in flight makes run_think()
    // return at once, so the chain is not walked here.
    node.m_think_running.store(true);
    handshake(node, known_sp, H(1), 0x1002);
    node.m_think_running.store(false);
    EXPECT_EQ(node.asked.size(), 1u) << "a known best share was asked for";
    EXPECT_EQ(node.m_stops_lock_busy.load(), 0u);
}

TEST(BtcHandshakeBestShareDrain, ABusyHandshakeIsAskedForInTheNextThinkIOPhase)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    CheckNode node(ioc);

    const uint256 best = H(0x101);
    {
        Holder hold(node.tracker_mutex());
        handshake(node, sp, best, 0x1101);
        EXPECT_TRUE(node.asked.empty()) << "a request went out with the tracker held";
    }
    EXPECT_TRUE(node.asked.empty());

    ASSERT_TRUE(think_cycle(node, ioc));
    EXPECT_EQ(node.asked, std::vector<uint256>{best})
        << "the next think() IO phase did not ask for the best share named while the tracker was held";
}

// clean_tracker() runs on its 5 s tick, so the wait is bounded even when no
// share and no think() cycle follows.
TEST(BtcHandshakeBestShareDrain, ABusyHandshakeIsAskedForInTheNextCleanIOPhase)
{
    QuietLog quiet;
    SocketPeer sp;                     // outlives the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    CheckNode node(ioc);

    const uint256 best = H(0x201);
    {
        Holder hold(node.tracker_mutex());
        handshake(node, sp, best, 0x1201);
    }
    EXPECT_TRUE(node.asked.empty());

    ASSERT_TRUE(clean_cycle(node, ioc));
    EXPECT_EQ(node.asked, std::vector<uint256>{best})
        << "the next clean_tracker() IO phase did not ask for the best share named while the tracker was held";
}

TEST(BtcHandshakeBestShareDrain, TwoPeersNamingOneBusyBestShareAskForItOnce)
{
    QuietLog quiet;
    SocketPeer a, b;                   // outlive the node
    boost::asio::io_context ioc;       // the node's IO thread; outlives it
    CheckNode node(ioc);

    const uint256 best = H(0x301);
    {
        Holder hold(node.tracker_mutex());
        handshake(node, a, best, 0x1301);
        handshake(node, b, best, 0x1302);
    }
    ASSERT_TRUE(think_cycle(node, ioc));
    EXPECT_EQ(node.asked, std::vector<uint256>{best});
}

// Each hold adds and removes shares, so the chain is empty whenever the lock
// is free and the cycle afterwards has no chain to walk.
TEST(BtcHandshakeBestShareDrain, HandshakesWhileAWriterChangesTheChainLoseNone)
{
    QuietLog quiet;
    constexpr int N = 32;
    std::vector<std::unique_ptr<SocketPeer>> peers;   // outlive the node
    for (int i = 0; i < N; ++i)
        peers.push_back(std::make_unique<SocketPeer>());
    boost::asio::io_context ioc;                      // the node's IO thread; outlives it
    CheckNode node(ioc);

    std::atomic<bool> stop{false};
    std::atomic<uint64_t> holds{0};
    std::thread writer([&] {
        uint64_t next = 0x10000;
        while (!stop.load()) {
            {
                std::unique_lock<std::shared_mutex> l(node.tracker_mutex());
                for (int k = 0; k < 16; ++k, ++next)
                    node.add_raw(H(next), uint256());
                for (uint64_t r = next - 16; r < next; ++r)
                    node.m_tracker.chain.remove(H(r));
            }
            holds.fetch_add(1);
            std::this_thread::yield();
        }
    });
    while (holds.load() < 8)
        std::this_thread::yield();
    for (int i = 0; i < N; ++i)
        handshake(node, *peers[i], H(0x600 + i), 0x2000 + i);
    stop.store(true);
    writer.join();

    ASSERT_TRUE(think_cycle(node, ioc));
    ASSERT_EQ(node.asked.size(), static_cast<size_t>(N)) << "a best share was lost or asked for twice";
    for (int i = 0; i < N; ++i)
        EXPECT_NE(std::find(node.asked.begin(), node.asked.end(), H(0x600 + i)), node.asked.end())
            << "handshake " << i << ": its best share was never asked for";
}
