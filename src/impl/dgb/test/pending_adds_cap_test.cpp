// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// pending_adds_cap_test.cpp -- the DGB node's queue of deferred share batches
// is bounded (rides dgb_share_test).
//
// processing_shares_phase2 queues a batch in m_pending_adds when the compute
// thread holds the tracker lock; a cycle's IO phase drains the queue. With a
// slow or stuck think() the queue used to grow with every batch received.
// Pinned on the real dgb::NodeImpl, with a second thread holding the tracker
// lock as the compute thread does:
//   (1) the cap is 256 batches (the LTC/BTC value);
//   (2) up to the cap every deferred batch is kept, in arrival order;
//   (3) at the cap the OLDEST batch is dropped for the incoming one: the
//       queue stays at the cap and holds the newest batches, in order;
//   (4) the drain after the lock is released adds exactly the kept batches;
//   (5) a drain that finds the lock held again puts the batches back, in
//       order, within the cap, dropping none;
//   (6) the share objects of a dropped batch are freed, those and no others
//       (by pointer identity: the oldest batch's objects, never the incoming
//       batch's, which the queue still points at).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dgb/node.hpp>
#include <impl/dgb/share.hpp>
#include <core/netaddress.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <thread>
#include <vector>

namespace {

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

uint256 H(uint64_t n) { return uint256(n); }

boost::asio::io_context& idle_context()
{
    static boost::asio::io_context ioc;   // never run
    return ioc;
}

// The default dgb::NodeImpl ctor opens no LevelDB and starts no timers. The
// already-running flag makes the run_think() at the end of phase 2 return at
// once, as on a live node whose cycle is in flight (the drain runs there).
struct CapNode : public dgb::NodeImpl
{
    CapNode() : dgb::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_think_running.store(true);
        m_context = &idle_context();
        m_share_getter.m_context = &idle_context();
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using dgb::NodeImpl::MAX_PENDING_ADDS;
    using dgb::NodeImpl::drain_pending_adds;
    using dgb::NodeImpl::m_pending_adds;
    using dgb::NodeImpl::m_pending_adds_dropped;
    using dgb::NodeImpl::m_tracker;
    using dgb::NodeImpl::m_tracker_mutex;
    using dgb::NodeImpl::processing_shares_phase2;

    // The share object of each batch offered, by n (an address, never read).
    std::vector<const void*> offered;

    // One batch of one share, hash H(n), offered to phase 2.
    void offer(uint64_t n)
    {
        auto* s = new dgb::PaddingBugfixShare(H(n), H(n - 1));
        if (offered.size() <= n)
            offered.resize(n + 1, nullptr);
        offered[n] = s;
        s->m_bits = 0x1e0fffff;
        s->m_max_bits = 0x1e0fffff;
        s->m_absheight = static_cast<uint32_t>(n);
        dgb::ShareType v;
        v = s;
        dgb::HandleSharesData batch;
        batch.add(v, {});
        processing_shares_phase2(batch, NetService{});
    }

    // The share hash of each queued batch, oldest first.
    std::vector<uint256> queued() const
    {
        std::vector<uint256> out;
        for (const auto& b : m_pending_adds) {
            EXPECT_EQ(b.data->m_items.size(), 1u);
            out.push_back(b.data->m_items.empty() ? uint256() : b.data->m_items[0].hash());
        }
        return out;
    }
};

std::vector<uint256> hashes(uint64_t first, uint64_t last)
{
    std::vector<uint256> out;
    for (uint64_t n = first; n <= last; ++n)
        out.push_back(H(n));
    return out;
}

// A thread holding the exclusive tracker lock (the compute thread's think())
// until release().
class Holder {
public:
    explicit Holder(CapNode& node)
        : t_([this, &node] {
              std::unique_lock<std::shared_mutex> l(node.m_tracker_mutex);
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

const uint64_t CAP = CapNode::MAX_PENDING_ADDS;

// The identity of every orphan share freed while one of these is alive.
struct DestroyLog {
    static std::vector<const void*>& freed()
    {
        static std::vector<const void*> v;
        return v;
    }
    static void record(const void* id) { freed().push_back(id); }
    uint64_t count_before;
    DestroyLog() : count_before(dgb::orphan_share_destroy_counter().load())
    {
        freed().clear();
        dgb::orphan_share_destroy_probe().store(&DestroyLog::record);
    }
    ~DestroyLog() { dgb::orphan_share_destroy_probe().store(nullptr); }
    uint64_t counted() const { return dgb::orphan_share_destroy_counter().load() - count_before; }
};

} // namespace

// (1) The cap is LTC's and BTC's.
TEST(DgbPendingAddsCap, TheCapIs256Batches)
{
    EXPECT_EQ(CapNode::MAX_PENDING_ADDS, 256u);
}

// (2) Up to the cap nothing is dropped.
TEST(DgbPendingAddsCap, UpToTheCapEveryDeferredBatchIsKeptInOrder)
{
    QuietLog quiet;
    CapNode node;
    {
        Holder hold(node);
        for (uint64_t n = 1; n <= CAP; ++n)
            node.offer(n);
        EXPECT_EQ(node.m_pending_adds.size(), CAP);
        EXPECT_EQ(node.m_pending_adds_dropped, 0u) << "a batch was dropped below the cap";
        EXPECT_EQ(node.queued(), hashes(1, CAP));
        hold.release();
    }
    node.drain_pending_adds();
    EXPECT_TRUE(node.m_pending_adds.empty());
    EXPECT_EQ(node.m_tracker.chain.size(), CAP);
}

// (6) Each drop frees the share objects of the batch it dropped: the oldest
// batch's, in order, one per drop. The incoming batch's object is never freed
// (the queue points at it and the drain will read it), and below the cap
// nothing is freed. Identities are compared as addresses and never read, so
// this needs no sanitizer; the queue is not read here before the checks.
TEST(DgbPendingAddsCap, ADroppedBatchsSharesAreFreedAndOnlyThose)
{
    QuietLog quiet;
    DestroyLog log;
    CapNode node;
    const uint64_t extra = 7;
    {
        Holder hold(node);
        for (uint64_t n = 1; n <= CAP; ++n)
            node.offer(n);
        ASSERT_TRUE(DestroyLog::freed().empty()) << "a share was freed below the cap";

        for (uint64_t n = CAP + 1; n <= CAP + extra; ++n)
            node.offer(n);
        std::vector<const void*> oldest(node.offered.begin() + 1, node.offered.begin() + 1 + extra);
        ASSERT_EQ(DestroyLog::freed(), oldest)
            << "the shares freed are not those of the dropped (oldest) batches: "
            << DestroyLog::freed().size() << " freed for " << extra << " drops";
        ASSERT_EQ(log.counted(), extra);
        ASSERT_EQ(node.m_pending_adds_dropped, extra);
        hold.release();
    }
    // Every kept share is still alive: the drain reads and adds them all.
    node.drain_pending_adds();
    EXPECT_EQ(node.m_tracker.chain.size(), CAP);
    EXPECT_EQ(log.counted(), extra) << "the drain freed a share";
}

// (3) At the cap: the queue stays at the cap, the oldest batches go, the
// newest are kept in arrival order. (4) The drain adds exactly those.
TEST(DgbPendingAddsCap, AtTheCapTheOldestBatchIsDroppedForTheIncomingOne)
{
    QuietLog quiet;
    CapNode node;
    const uint64_t extra = 40;
    {
        Holder hold(node);
        for (uint64_t n = 1; n <= CAP; ++n)
            node.offer(n);
        // One over: the first batch goes, the incoming one is last.
        node.offer(CAP + 1);
        ASSERT_EQ(node.m_pending_adds.size(), CAP) << "the queue is not held at the cap";
        EXPECT_EQ(node.m_pending_adds_dropped, 1u);
        EXPECT_EQ(node.queued(), hashes(2, CAP + 1)) << "not the oldest batch was dropped";

        for (uint64_t n = CAP + 2; n <= CAP + extra; ++n) {
            node.offer(n);
            ASSERT_EQ(node.m_pending_adds.size(), CAP) << "the queue grew past the cap at batch " << n;
        }
        EXPECT_EQ(node.m_pending_adds_dropped, extra);
        EXPECT_EQ(node.queued(), hashes(extra + 1, CAP + extra));
        hold.release();
    }

    node.drain_pending_adds();
    EXPECT_TRUE(node.m_pending_adds.empty());
    EXPECT_EQ(node.m_tracker.chain.size(), CAP);
    for (uint64_t n = 1; n <= extra; ++n)
        EXPECT_FALSE(node.m_tracker.chain.contains(H(n))) << "dropped batch " << n << " was added";
    for (uint64_t n = extra + 1; n <= CAP + extra; ++n)
        EXPECT_TRUE(node.m_tracker.chain.contains(H(n))) << "kept batch " << n << " was not added";
    EXPECT_EQ(node.m_pending_adds_dropped, extra);
}

// (5) A drain that finds the tracker held again (the next cycle already
// computing) queues every batch again: same order, none dropped.
TEST(DgbPendingAddsCap, ADrainWhileTheTrackerIsHeldPutsTheBatchesBack)
{
    QuietLog quiet;
    CapNode node;
    {
        Holder hold(node);
        for (uint64_t n = 1; n <= CAP + 3; ++n)
            node.offer(n);
        ASSERT_EQ(node.m_pending_adds_dropped, 3u);
        const auto before = node.queued();
        ASSERT_EQ(before, hashes(4, CAP + 3));

        node.drain_pending_adds();
        EXPECT_EQ(node.m_pending_adds.size(), CAP);
        EXPECT_EQ(node.queued(), before) << "the drain reordered or lost batches";
        EXPECT_EQ(node.m_pending_adds_dropped, 3u) << "the drain dropped a batch it took from the queue";
        EXPECT_EQ(node.m_tracker.chain.size(), 0u);
        hold.release();
    }
    node.drain_pending_adds();
    EXPECT_TRUE(node.m_pending_adds.empty());
    EXPECT_EQ(node.m_tracker.chain.size(), CAP);
}

// A batch that arrives with the tracker free is added at once, whatever the
// queue holds: the cap only ever acts on the deferred path.
TEST(DgbPendingAddsCap, ABatchWithTheTrackerFreeIsAddedNotQueued)
{
    QuietLog quiet;
    CapNode node;
    {
        Holder hold(node);
        for (uint64_t n = 1; n <= CAP; ++n)
            node.offer(n);
        hold.release();
    }
    node.offer(CAP + 1);
    EXPECT_EQ(node.m_pending_adds.size(), CAP);
    EXPECT_EQ(node.m_pending_adds_dropped, 0u);
    EXPECT_TRUE(node.m_tracker.chain.contains(H(CAP + 1)));
    node.drain_pending_adds();
    EXPECT_EQ(node.m_tracker.chain.size(), CAP + 1);
}
