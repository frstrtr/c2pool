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
//   (2) download_shares builds no stops while the tracker is held: the
//       request is abandoned (and counted), none is sent;
//   (3) advertised_best_share reads no head off a held tracker: it advertises
//       the head it last read under the lock.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dgb/node.hpp>
#include <impl/dgb/share.hpp>
#include <core/netaddress.hpp>
#include <core/socket.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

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
        m_share_getter.m_context = &idle_context();
    }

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
    std::vector<size_t> seen;
    std::thread compute([&] {
        while (!done.load()) {
            {
                std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex, std::try_to_lock);
                if (l.owns_lock())
                    seen.push_back(node.m_tracker.chain.size());
            }
            std::this_thread::yield();
        }
    });
    // Phase 2 on this thread (the IO thread); a batch deferred because the
    // other thread held the lock at that instant is taken back and retried.
    for (int tries = 0; tries < 10000; ++tries) {
        node.processing_shares_phase2(batch, NetService{});
        if (node.m_pending_adds.empty())
            break;
        batch = std::move(*node.m_pending_adds.back().data);
        node.m_pending_adds.pop_back();
    }
    done.store(true);
    compute.join();

    ASSERT_TRUE(node.m_pending_adds.empty()) << "the batch was never admitted";
    ASSERT_EQ(node.m_tracker.chain.size(), N);
    ASSERT_FALSE(seen.empty());
    size_t partial = 0, example = 0;
    for (size_t n : seen)
        if (n != 0 && n != N) {
            ++partial;
            example = n;
        }
    EXPECT_EQ(partial, 0u) << "the other thread held the tracker lock with " << example << " of the "
                           << N << " shares added (" << partial << " of " << seen.size() << " holds)";
}

// (2) While another thread holds the tracker, download_shares builds no stops
// off it: the request is abandoned and counted, and none is sent.
TEST(DgbIngestLockDiscipline, ADownloadIsAbandonedWhileTheTrackerIsHeld)
{
    QuietLog quiet;
    SocketPeer sp;   // outlives the node: its socket lives on sp's io_context
    TestNode node;
    node.m_tracker.add(var(mk(H(1), uint256(), 1)));
    node.m_tracker.add(var(mk(H(2), H(1), 2)));
    node.m_peers[1] = sp.peer;
    const uint256 want = H(0xabc);
    {
        Holder hold(node);
        node.download_shares(sp.peer, want);
        hold.release();
    }
    EXPECT_TRUE(node.m_pending_share_reqs.empty()) << "a request was sent with stops read off a held tracker";
    EXPECT_EQ(node.m_downloading_shares.count(want), 0u) << "the abandoned request still marks the share as being fetched";
    EXPECT_EQ(node.m_stops_lock_busy, 1u);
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
