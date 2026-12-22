// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// ingest_ownership_test.cpp -- every share object the DGB ingest path loads
// ends with exactly one owner (rides dgb_share_test).
//
// dgb::ShareType is a std::variant of RAW POINTERS (sharechain/share.hpp:
// `new` on load, freed only by an explicit destroy()), and the only other
// container that frees a share is the sharechain. Pinned on the real
// dgb::NodeImpl:
//   (1) the share the chain ADOPTS is handed over and NOT freed by the batch:
//       the chain holds the same object, readable;
//   (1b) of two objects under ONE hash in one batch, the batch gives up
//       exactly the one the chain keeps and frees the other;
//   (2) a duplicate is freed, the chain's own object survives;
//   (3) a share whose phase-1 verification failed is freed;
//   (4) a sharereply whose request already ended is freed with the reply;
//   (5) a batch queued while the tracker is held is adopted when drained,
//       and a queued batch nobody drains is freed with the node;
//   (6) through both phases (verify pool, then the IO thread) only the
//       shares the chain does not take are freed.
//
// ORACLE: dgb::orphan_share_destroy_counter(), one per object a container
// frees because nobody adopted it, and dgb::live_share_count(), the number of
// share objects alive: for (2)-(5b) it is the same before the ingest and once
// the node and the batch are gone (the sanitizer CI leg runs with leak
// detection off, so it does not see this class).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/dgb/node.hpp>
#include <impl/dgb/share.hpp>
#include <core/netaddress.hpp>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <shared_mutex>
#include <thread>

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

std::uint64_t destroyed()
{
    return dgb::orphan_share_destroy_counter().load(std::memory_order_relaxed);
}

std::int64_t live()
{
    return dgb::live_share_count().load(std::memory_order_relaxed);
}

// Never run; outlives every node.
boost::asio::io_context& idle_context()
{
    static boost::asio::io_context ioc;
    return ioc;
}

struct TestNode : public dgb::NodeImpl
{
    TestNode() : dgb::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        // processing_shares_phase2 ends with run_think(); the running flag
        // makes it return at once.
        m_think_running.store(true);
        m_context = &idle_context();
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using dgb::NodeImpl::processing_shares;
    using dgb::NodeImpl::processing_shares_phase2;
    using dgb::NodeImpl::drain_pending_adds;
    using dgb::NodeImpl::m_pending_adds;
    using dgb::NodeImpl::m_tracker;
    using dgb::NodeImpl::m_tracker_mutex;
    using dgb::NodeImpl::m_think_running;
    using dgb::NodeImpl::m_context;
};

dgb::PaddingBugfixShare* mk(const uint256& hash, const uint256& prev)
{
    auto* s = new dgb::PaddingBugfixShare(hash, prev);
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_absheight = 1;
    return s;
}

dgb::ShareType var(dgb::PaddingBugfixShare* s)
{
    dgb::ShareType v;
    v = s;
    return v;
}

// A thread holding the exclusive tracker lock (think() on the compute
// thread) until release().
class Holder {
public:
    explicit Holder(TestNode& node)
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

// (1) The key half: the batch must NOT free a share the chain adopted. If the
// hand-over were dropped, the batch would free memory the chain owns and
// frees again. (A hand-over keyed by hash is caught by (1b).)
TEST(DgbIngestOwnership, AnAdoptedShareIsHandedToTheChainAndNotFreedByTheBatch)
{
    QuietLog quiet;
    TestNode node;
    auto* a = mk(H(5), uint256());
    auto* b = mk(H(6), H(5));
    const std::uint64_t before = destroyed();
    {
        dgb::HandleSharesData d;
        d.add(var(a), {});
        d.add(var(b), {});
        node.processing_shares_phase2(d, NetService{});
    }
    EXPECT_EQ(destroyed() - before, 0u) << "the batch freed a share the sharechain adopted";

    ASSERT_TRUE(node.m_tracker.chain.contains(H(5)));
    ASSERT_TRUE(node.m_tracker.chain.contains(H(6)));
    EXPECT_EQ(dgb::share_ptr_id(node.m_tracker.chain.get_share(H(5))), static_cast<const void*>(a));
    EXPECT_EQ(dgb::share_ptr_id(node.m_tracker.chain.get_share(H(6))), static_cast<const void*>(b));
    // Alive and intact: read through the chain's own variant.
    EXPECT_EQ(node.m_tracker.chain.get_share(H(6)).prev_hash(), H(5));
}

// (1b) Two objects under ONE hash in the same batch: the topological build
// keeps one, the chain adopts it, and the batch must give up THAT object's
// slot. A hand-over keyed by hash would give up the other slot, free the
// object the chain now holds and keep the one it left out.
TEST(DgbIngestOwnership, ASameHashPairInOneBatchHandsOverTheObjectTheChainKeeps)
{
    QuietLog quiet;
    TestNode node;
    auto* first = mk(H(7), uint256());
    auto* second = mk(H(7), uint256());
    first->m_absheight = 71;
    second->m_absheight = 72;
    const std::uint64_t before = destroyed();
    const void* kept = nullptr;
    {
        dgb::HandleSharesData d;
        d.add(var(first), {});
        d.add(var(second), {});
        node.processing_shares_phase2(d, NetService{});

        ASSERT_TRUE(node.m_tracker.chain.contains(H(7)));
        kept = dgb::share_ptr_id(node.m_tracker.chain.get_share(H(7)));
        ASSERT_TRUE(kept == first || kept == second) << "the chain holds neither object";
        const std::size_t kept_slot = (kept == first) ? 0 : 1;
        // Before the batch frees anything: the kept object's slot is
        // released, the other slot still owns its object.
        EXPECT_EQ(dgb::share_ptr_id(d.m_items[kept_slot]), static_cast<const void*>(nullptr))
            << "the slot of the object the chain kept was not given up";
        EXPECT_EQ(dgb::share_ptr_id(d.m_items[1 - kept_slot]),
                  static_cast<const void*>(kept_slot == 0 ? second : first))
            << "the batch gave up the slot of the object the chain left out";
        EXPECT_EQ(destroyed() - before, 0u);
    }
    EXPECT_EQ(destroyed() - before, 1u) << "the object the chain left out was not freed";
    EXPECT_EQ(dgb::share_ptr_id(node.m_tracker.chain.get_share(H(7))), kept);
    int absheight = 0;
    node.m_tracker.chain.get_share(H(7)).invoke([&](auto* s) {
        if constexpr (requires { s->m_absheight; })
            absheight = static_cast<int>(s->m_absheight);
    });
    EXPECT_EQ(absheight, kept == first ? 71 : 72) << "the chain's object is not the one it kept";
}

// (2) A duplicate is another allocation under the same hash: freed, while the
// chain's own object stays.
TEST(DgbIngestOwnership, ADuplicateIsFreedWhileTheChainCopySurvives)
{
    QuietLog quiet;
    const std::int64_t live_before = live();
    {
        TestNode node;
        auto* original = mk(H(1), uint256());
        node.m_tracker.chain.add(original);

        const std::uint64_t before = destroyed();
        {
            dgb::HandleSharesData d;
            d.add(var(mk(H(1), uint256())), {});
            node.processing_shares_phase2(d, NetService{});
        }
        EXPECT_EQ(destroyed() - before, 1u) << "the duplicate phase 2 skips was not freed";
        ASSERT_TRUE(node.m_tracker.chain.contains(H(1)));
        EXPECT_EQ(dgb::share_ptr_id(node.m_tracker.chain.get_share(H(1))),
                  static_cast<const void*>(original));
        EXPECT_EQ(node.m_tracker.chain.get_share(H(1)).hash(), H(1));
    }
    EXPECT_EQ(live(), live_before) << "a share outlived the node and the batch";
}

// (3) Phase 1 left the hash null (its verification threw): freed.
TEST(DgbIngestOwnership, AShareThatFailedPhaseOneIsFreed)
{
    QuietLog quiet;
    const std::int64_t live_before = live();
    {
        TestNode node;
        const std::uint64_t before = destroyed();
        {
            auto* s = new dgb::PaddingBugfixShare();
            ASSERT_TRUE(s->m_hash.IsNull());
            dgb::HandleSharesData d;
            d.add(var(s), {});
            node.processing_shares_phase2(d, NetService{});
        }
        EXPECT_EQ(destroyed() - before, 1u);
        EXPECT_EQ(node.m_tracker.chain.size(), 0u);
    }
    EXPECT_EQ(live(), live_before) << "a share outlived the node and the batch";
}

// (4) The share getter no longer holds the request (it timed out, or was
// cancelled on disconnect): got_share_reply drops the reply, which frees.
TEST(DgbIngestOwnership, AShareReplyForAnEndedRequestIsFreed)
{
    QuietLog quiet;
    const std::int64_t live_before = live();
    {
        TestNode node;
        const std::uint64_t before = destroyed();
        {
            dgb::ShareReplyData reply;
            auto& owned = reply.owned();
            owned.m_items.push_back(var(mk(H(7), H(6))));
            owned.m_items.push_back(var(mk(H(8), H(7))));
            ASSERT_EQ(reply.size(), 2u);
            node.got_share_reply(H(4242), reply);
        }
        EXPECT_EQ(destroyed() - before, 2u) << "a reply whose request had ended kept its shares";
    }
    EXPECT_EQ(live(), live_before) << "a share outlived the node and the reply";
}

// (5a) A batch queued while the tracker is held moves into the queue whole and
// is adopted when drained; only what the chain does not take is freed.
TEST(DgbIngestOwnership, AQueuedBatchIsAdoptedWhenDrained)
{
    QuietLog quiet;
    TestNode node;
    auto* original = mk(H(10), uint256());
    node.m_tracker.chain.add(original);

    const std::uint64_t before = destroyed();
    auto* fresh = mk(H(11), H(10));
    {
        Holder hold(node);
        dgb::HandleSharesData d;
        d.add(var(mk(H(10), uint256())), {});          // duplicate -> freed
        d.add(var(new dgb::PaddingBugfixShare()), {});  // phase-1 failure -> freed
        d.add(var(fresh), {});                          // new -> adopted
        node.processing_shares_phase2(d, NetService{});
        ASSERT_EQ(node.m_pending_adds.size(), 1u) << "the batch was not queued";
        EXPECT_TRUE(d.m_items.empty()) << "the queued batch left shares in the moved-from batch";
    }
    EXPECT_EQ(destroyed() - before, 0u) << "queueing freed a share";

    node.drain_pending_adds();
    EXPECT_TRUE(node.m_pending_adds.empty());
    EXPECT_EQ(destroyed() - before, 2u);
    ASSERT_TRUE(node.m_tracker.chain.contains(H(11)));
    EXPECT_EQ(dgb::share_ptr_id(node.m_tracker.chain.get_share(H(11))), static_cast<const void*>(fresh));
    EXPECT_EQ(dgb::share_ptr_id(node.m_tracker.chain.get_share(H(10))), static_cast<const void*>(original));
    EXPECT_EQ(node.m_tracker.chain.size(), 2u);
}

// (5b) A queued batch nobody drains is freed with the node.
TEST(DgbIngestOwnership, AQueuedBatchNobodyDrainsIsFreedWithTheNode)
{
    QuietLog quiet;
    const std::int64_t live_before = live();
    const std::uint64_t before = destroyed();
    {
        TestNode node;
        Holder hold(node);
        dgb::HandleSharesData d;
        d.add(var(mk(H(20), uint256())), {});
        d.add(var(mk(H(21), H(20))), {});
        node.processing_shares_phase2(d, NetService{});
        ASSERT_EQ(node.m_pending_adds.size(), 1u);
        hold.release();
    }
    EXPECT_EQ(destroyed() - before, 2u) << "the queued batch's shares outlived the node";
    EXPECT_EQ(live(), live_before) << "a share outlived the node and the queued batch";
}

// (6) Through both phases: phase 1 on the verify pool, phase 2 posted to the
// IO thread. The batch lives until both are done and then frees exactly the
// shares the chain did not take.
TEST(DgbIngestOwnership, BothPhasesFreeOnlyWhatTheChainDoesNotTake)
{
    QuietLog quiet;
    TestNode node;
    boost::asio::io_context ioc;
    node.m_context = &ioc;
    node.m_tracker.chain.add(mk(H(30), uint256()));

    const std::uint64_t before = destroyed();
    auto* fresh = mk(H(31), H(30));
    {
        dgb::HandleSharesData d;
        d.add(var(mk(H(30), uint256())), {});          // duplicate -> freed
        d.add(var(new dgb::PaddingBugfixShare()), {});  // phase 1 throws -> freed
        d.add(var(fresh), {});                          // new -> adopted
        node.processing_shares(d, NetService{});
    }
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (destroyed() - before < 2 && std::chrono::steady_clock::now() < end) {
        ioc.run_for(std::chrono::milliseconds(5));
        if (ioc.stopped())
            ioc.restart();
    }
    EXPECT_EQ(destroyed() - before, 2u);
    ASSERT_TRUE(node.m_tracker.chain.contains(H(31)));
    EXPECT_EQ(dgb::share_ptr_id(node.m_tracker.chain.get_share(H(31))), static_cast<const void*>(fresh));
    EXPECT_EQ(node.m_tracker.chain.get_share(H(31)).prev_hash(), H(30));
    node.m_context = &idle_context();
}

} // namespace
