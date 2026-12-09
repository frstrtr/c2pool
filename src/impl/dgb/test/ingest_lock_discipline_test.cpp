// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// ingest_lock_discipline_test.cpp -- the DGB node reads and changes its share
// tracker on the IO thread only under the tracker lock (rides dgb_share_test).
//
// Once think() is posted to the compute thread it can take the exclusive
// tracker lock at any moment, and clean_tracker() frees chain entries under
// it. Pinned on the real dgb::NodeImpl, with a second thread standing in for
// the compute thread:
//   (1) processing_shares_phase2 adds a batch under the lock it took: the
//       other thread, whenever it holds the lock, sees none of the batch or
//       all of it, never part of it;
//   (2) download_shares builds its stops and sends the request while the
//       tracker is free; while it is held it builds none: the request is
//       abandoned (and counted), none is sent;
//   (3) advertised_best_share reads no head off a held tracker: it advertises
//       the head it last read under the lock;
//   (4) the reply walk (a downloaded batch's oldest parent) reads the chain
//       only under the guard: free, it asks for the unknown parent; held, it
//       stops there, with no download attempted.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dgb/node.hpp>
#include <impl/dgb/share.hpp>
#include <core/netaddress.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <thread>
#include <vector>

namespace {

using boost::asio::ip::tcp;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

uint256 H(uint64_t n) { return uint256(n); }

// An io_context that is never run, outliving every node: the share getter
// arms its request timeout on it, which never fires.
boost::asio::io_context& idle_context()
{
    static boost::asio::io_context ioc;
    return ioc;
}

// The default dgb::NodeImpl ctor takes no io_context, opens no LevelDB and
// starts no timers. processing_shares_phase2 ends with run_think() when it
// added shares; the already-running flag makes run_think return at once, as it
// does on a live node whose compute thread is busy. A request the share getter
// is given goes nowhere (its request function is the default ctor's no-op).
struct TestNode : public dgb::NodeImpl
{
    TestNode() : dgb::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_think_running.store(true);
        // Phase 2 of a downloaded batch is posted here and never runs.
        m_context = &idle_context();
        m_share_getter.m_context = &idle_context();
        m_share_getter.m_req = [this](uint256, peer_ptr, std::vector<uint256> hashes, uint64_t,
                                      std::vector<uint256> stops) {
            sent_hashes.push_back(hashes);
            sent_stops.push_back(stops);
        };
    }

    // What each request the share getter was given asked for, in order.
    std::vector<std::vector<uint256>> sent_hashes;
    std::vector<std::vector<uint256>> sent_stops;

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using dgb::NodeImpl::processing_shares_phase2;
    using dgb::NodeImpl::download_shares;
    using dgb::NodeImpl::m_pending_adds;
    using dgb::NodeImpl::m_tracker;
    using dgb::NodeImpl::m_tracker_mutex;
    using dgb::NodeImpl::m_peers;
    using dgb::NodeImpl::m_downloading_shares;
    using dgb::NodeImpl::m_pending_share_reqs;
    using dgb::NodeImpl::m_stops_lock_busy;
    using dgb::NodeImpl::m_share_getter;
};

dgb::PaddingBugfixShare* mk(const uint256& hash, const uint256& prev, uint32_t height)
{
    auto* s = new dgb::PaddingBugfixShare(hash, prev);
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_absheight = height;
    return s;
}

dgb::ShareType var(dgb::PaddingBugfixShare* s)
{
    dgb::ShareType v;
    v = s;
    return v;
}

// A thread holding the exclusive tracker lock (the compute thread's think()),
// after running `under_lock` with it held, until release().
class Holder {
public:
    Holder(TestNode& node, std::function<void()> under_lock = {})
        : t_([this, &node, under_lock] {
              std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex);
              if (under_lock)
                  under_lock();
              {
                  std::lock_guard<std::mutex> g(m_);
                  held_ = true;
              }
              cv_.notify_all();
              std::unique_lock<std::mutex> g(m_);
              cv_.wait(g, [this] { return release_; });
          })
    {
        std::unique_lock<std::mutex> g(m_);
        cv_.wait(g, [this] { return held_; });
    }
    void release()
    {
        {
            std::lock_guard<std::mutex> g(m_);
            release_ = true;
        }
        cv_.notify_all();
        if (t_.joinable())
            t_.join();
    }
    ~Holder() { release(); }

private:
    std::mutex m_;
    std::condition_variable cv_;
    bool held_ = false;
    bool release_ = false;
    std::thread t_;
};

const std::vector<std::byte>& test_prefix()
{
    static const std::vector<std::byte> prefix{
        std::byte{0xfa}, std::byte{0xc3}, std::byte{0xb6}, std::byte{0xda}};
    return prefix;
}

struct StubCommunicator : public core::ICommunicator
{
    void error(const message_error_type&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void error(const boost::system::error_code&, const NetService&,
               const std::source_location = std::source_location::current()) override {}
    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}
    const std::vector<std::byte>& get_prefix() const override { return test_prefix(); }
};

// A peer on a real 127.0.0.1 TCP pair.
struct SocketPeer
{
    boost::asio::io_context ioc;
    tcp::acceptor acceptor{ioc, tcp::endpoint(boost::asio::ip::make_address("127.0.0.1"), 0)};
    std::unique_ptr<tcp::socket> theirs;
    StubCommunicator stub;
    dgb::NodeImpl::peer_ptr peer;

    SocketPeer()
    {
        acceptor.listen();
        auto ours = std::make_unique<tcp::socket>(ioc);
        ours->connect(acceptor.local_endpoint());
        theirs = std::make_unique<tcp::socket>(acceptor.accept());
        auto sock = std::make_shared<core::Socket>(
            std::move(ours), core::outgoing, &stub,
            std::weak_ptr<core::INetwork>{}, /*was_managed=*/false);
        sock->init();
        peer = std::make_shared<dgb::NodeImpl::peer_t>(sock);
    }
};

} // namespace

// (1) A batch is added whole under the lock phase 2 took: a thread that takes
// the exclusive lock meanwhile (think(), clean_tracker()) finds none of the
// batch in the chain or all of it.
TEST(DgbIngestLockDiscipline, ABatchIsAddedWholeUnderTheTrackerLock)
{
    QuietLog quiet;
    TestNode node;
    constexpr size_t N = 3000;
    dgb::HandleSharesData batch;
    for (size_t i = 1; i <= N; ++i)
        batch.add(var(mk(H(i), i == 1 ? uint256() : H(i - 1), static_cast<uint32_t>(i))), {});

    std::atomic<bool> done{false};
    std::atomic<size_t> holds{0};  // times the other thread held the lock
    std::atomic<size_t> missed{0}; // times it found the lock held (by phase 2)
    std::vector<size_t> seen;      // the chain size at each hold (read after join)
    std::thread compute([&] {
        while (!done.load()) {
            {
                std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex, std::try_to_lock);
                if (l.owns_lock()) {
                    seen.push_back(node.m_tracker.chain.size());
                    holds.fetch_add(1);
                } else {
                    missed.fetch_add(1);
                }
            }
            std::this_thread::yield();
        }
    });
    // Waits until the other thread has held the lock once more than `n`
    // times; false after 10 s.
    const auto held_after = [&](size_t n) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (holds.load() <= n) {
            if (std::chrono::steady_clock::now() > deadline)
                return false;
            std::this_thread::yield();
        }
        return true;
    };
    // The other thread is running and has held the lock before the batch
    // starts. It keeps trying while the batch is added, unless the host does
    // not schedule it then: such a run checks no instant inside the batch
    // (`missed` in the message below says how often it found phase 2 holding).
    const bool started = held_after(0);
    // Phase 2 on this thread (the IO thread); a batch deferred because the
    // other thread held the lock at that instant is taken back and retried.
    for (int tries = 0; started && tries < 10000; ++tries) {
        node.processing_shares_phase2(batch, NetService{});
        if (node.m_pending_adds.empty())
            break;
        batch = std::move(*node.m_pending_adds.back().data);
        node.m_pending_adds.pop_back();
    }
    // And it holds the lock once after the batch.
    const bool after = started && held_after(holds.load());
    done.store(true);
    compute.join();
    ASSERT_TRUE(started) << "the other thread never took the tracker lock";
    ASSERT_TRUE(after) << "the other thread did not take the tracker lock after the batch";

    ASSERT_TRUE(node.m_pending_adds.empty()) << "the batch was never admitted";
    ASSERT_EQ(node.m_tracker.chain.size(), N);
    ASSERT_FALSE(seen.empty());
    EXPECT_EQ(seen.front(), 0u) << "the first hold was not before the batch";
    EXPECT_EQ(seen.back(), N) << "the last hold was not after the batch";
    size_t partial = 0, example = 0;
    for (size_t n : seen)
        if (n != 0 && n != N) {
            ++partial;
            example = n;
        }
    EXPECT_EQ(partial, 0u) << "the other thread held the tracker lock with " << example << " of the "
                           << N << " shares added (" << partial << " of " << seen.size()
                           << " holds; found it held " << missed.load() << " times)";
}

// (2) With the tracker free, download_shares builds its stops and sends the
// request; while another thread holds the tracker it builds no stops off it:
// the request is abandoned and counted, and none is sent.
TEST(DgbIngestLockDiscipline, ADownloadIsSentWhenFreeAndAbandonedWhileTheTrackerIsHeld)
{
    QuietLog quiet;
    SocketPeer sp;   // outlives the node: its socket lives on sp's io_context
    TestNode node;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));
    node.m_tracker.add(var(mk(H(2), H(1), 2)));
    node.m_peers[1] = sp.peer;

    // Free: the stops are built (the head H(2) among them) and the request is sent.
    const uint256 free_want = H(0xabc);
    node.download_shares(sp.peer, free_want);
    ASSERT_EQ(node.sent_hashes.size(), 1u) << "no request with the tracker free";
    EXPECT_EQ(node.sent_hashes[0], std::vector<uint256>{free_want});
    EXPECT_NE(std::find(node.sent_stops[0].begin(), node.sent_stops[0].end(), H(2)), node.sent_stops[0].end())
        << "the stops do not hold the chain's head";
    EXPECT_EQ(node.m_pending_share_reqs.size(), 1u);
    EXPECT_EQ(node.m_downloading_shares.count(free_want), 1u);
    EXPECT_EQ(node.m_stops_lock_busy.load(), 0u);

    // Held: abandoned and counted, nothing sent.
    const uint256 want = H(0xabd);
    {
        Holder hold(node);
        node.download_shares(sp.peer, want);
        hold.release();
    }
    EXPECT_EQ(node.sent_hashes.size(), 1u) << "a request was sent with stops read off a held tracker";
    EXPECT_EQ(node.m_pending_share_reqs.size(), 1u);
    EXPECT_EQ(node.m_downloading_shares.count(want), 0u) << "the abandoned request still marks the share as being fetched";
    EXPECT_EQ(node.m_stops_lock_busy.load(), 1u);
    node.m_peers.clear();
}

// (3) The advertised head is not read off a held tracker. The other thread
// grows the chain under its lock: until it releases, the head read last under
// the lock is advertised; afterwards the new one.
TEST(DgbIngestLockDiscipline, TheAdvertisedHeadIsNotReadOffAHeldTracker)
{
    QuietLog quiet;
    TestNode node;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));
    node.m_tracker.add(var(mk(H(2), H(1), 2)));
    node.m_tracker.add(var(mk(H(3), H(2), 3)));
    ASSERT_EQ(node.advertised_best_share(), H(3)) << "the tallest raw head (no verified chain)";
    {
        Holder hold(node, [&] { node.m_tracker.add(var(mk(H(4), H(3), 4))); });
        EXPECT_EQ(node.advertised_best_share(), H(3)) << "the head was read while another thread held the tracker";
        hold.release();
    }
    EXPECT_EQ(node.advertised_best_share(), H(4));
}

// (4) The reply walk: a downloaded batch whose oldest share's parent is not in
// the chain. With the tracker free the walk asks for that parent; while
// another thread holds the tracker the walk stops, with no download attempted
// (nothing sent, nothing abandoned).
TEST(DgbIngestLockDiscipline, TheReplyWalkReadsTheChainOnlyUnderTheGuard)
{
    QuietLog quiet;
    SocketPeer sp;   // outlives the node: its socket lives on sp's io_context
    TestNode node;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));
    node.m_tracker.add(var(mk(H(2), H(1), 2)));
    node.m_peers[1] = sp.peer;

    auto reply_for = [](const uint256& hash, const uint256& prev) {
        dgb::ShareReplyData r;
        r.m_items.push_back(var(mk(hash, prev, 10)));
        return r;
    };
    auto only_req = [&]() {
        EXPECT_EQ(node.m_pending_share_reqs.size(), 1u);
        return node.m_pending_share_reqs.begin()->first;
    };

    // Free.
    node.download_shares(sp.peer, H(0x10));
    ASSERT_EQ(node.sent_hashes.size(), 1u);
    node.m_share_getter.got_response(only_req(), reply_for(H(0x10), H(0x0f)));
    ASSERT_EQ(node.sent_hashes.size(), 2u) << "the walk did not ask for the unknown parent";
    EXPECT_EQ(node.sent_hashes[1], std::vector<uint256>{H(0x0f)});
    // Answer it with an empty reply (a timeout's), clearing the request.
    node.m_share_getter.got_response(only_req(), dgb::ShareReplyData{});
    EXPECT_TRUE(node.m_pending_share_reqs.empty());

    // Held.
    node.download_shares(sp.peer, H(0x20));
    ASSERT_EQ(node.sent_hashes.size(), 3u);
    const uint256 req = only_req();
    const uint64_t busy_before = node.m_stops_lock_busy.load();
    {
        Holder hold(node);
        node.m_share_getter.got_response(req, reply_for(H(0x20), H(0x1f)));
        hold.release();
    }
    EXPECT_EQ(node.sent_hashes.size(), 3u) << "the walk asked for a parent read off a held tracker";
    EXPECT_EQ(node.m_downloading_shares.count(H(0x1f)), 0u);
    EXPECT_EQ(node.m_stops_lock_busy.load(), busy_before)
        << "the walk read the chain off a held tracker and tried to download";
    node.m_peers.clear();
}
