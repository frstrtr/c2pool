// SPDX-License-Identifier: AGPL-3.0-or-later
//
// IO-thread reads of the share chain take the tracker lock with try_to_lock:
// the peer's best share in the version handler, and the oldest share's parent
// in a share reply. think() and clean_tracker() change the chain on the
// compute thread under the exclusive lock; a read without the lock races
// them. Driven against a REAL ltc::NodeImpl and a real chain.
//
// | Tracker | peer_best_share_held | reply_should_ask_parent |
// |---|---|---|
// | free, share held | true (think runs) | false |
// | free, share missing | false (download runs) | true |
// | busy | false (download runs) | false (no parent this cycle) |
//
// Each busy read is counted (m_io_chain_busy) and logged every 100th.
//
// Folded into the EXISTING share_test target (same rule as
// broadcast_lock_discipline_test.cpp).

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <fstream>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>

#include <core/uint256.hpp>
#include <impl/ltc/node.hpp>
#include <impl/ltc/share.hpp>

namespace {

uint256 H(uint64_t n) { return uint256(n); }

struct TestNode : public ltc::NodeImpl
{
    TestNode() : ltc::NodeImpl() { m_chain = &m_tracker.chain; }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using ltc::NodeImpl::io_chain_contains;
    using ltc::NodeImpl::peer_best_share_held;
    using ltc::NodeImpl::reply_should_ask_parent;
    using ltc::NodeImpl::m_tracker;
    using ltc::NodeImpl::m_io_chain_busy;
    using ltc::NodeImpl::TrackerLockHolderMark;

    void add_share(const uint256& hash, const uint256& prev)
    {
        m_tracker.chain.add(new ltc::MergedMiningShare(hash, prev));
    }
};

// Genesis H(1), then H(2) on it.
std::unique_ptr<TestNode> make_node()
{
    auto node = std::make_unique<TestNode>();
    node->add_share(H(1), uint256::ZERO);
    node->add_share(H(2), H(1));
    return node;
}

// The tracker lock held exclusively on another thread, as think() holds it on
// the compute thread, until destruction (3 s at most: a read that blocks on
// the lock fails the test instead of hanging it).
class ComputeHold
{
public:
    explicit ComputeHold(std::shared_mutex& m)
        : m_thread([this, &m] {
              std::unique_lock<std::shared_mutex> exclusive(m);
              {
                  std::lock_guard<std::mutex> g(m_mu);
                  m_held = true;
              }
              m_cv.notify_all();
              std::unique_lock<std::mutex> g(m_mu);
              m_cv.wait_for(g, std::chrono::seconds(3), [this] { return m_release; });
          })
    {
        std::unique_lock<std::mutex> g(m_mu);
        m_cv.wait(g, [this] { return m_held; });
    }

    ~ComputeHold()
    {
        {
            std::lock_guard<std::mutex> g(m_mu);
            m_release = true;
        }
        m_cv.notify_all();
        m_thread.join();
    }

private:
    std::mutex m_mu;
    std::condition_variable m_cv;
    bool m_held{false};
    bool m_release{false};
    std::thread m_thread;   // last: starts after the members it uses
};

std::string slurp(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace

TEST(LtcIoChainReads, AFreeTrackerAnswersMembership)
{
    auto node = make_node();

    EXPECT_EQ(node->io_chain_contains(H(2)), std::optional<bool>(true));
    EXPECT_EQ(node->io_chain_contains(H(9)), std::optional<bool>(false));

    EXPECT_TRUE(node->peer_best_share_held(H(2)));
    EXPECT_FALSE(node->peer_best_share_held(H(9)));

    EXPECT_TRUE(node->reply_should_ask_parent(H(9)));
    EXPECT_FALSE(node->reply_should_ask_parent(H(2)));
    EXPECT_FALSE(node->reply_should_ask_parent(uint256::ZERO));

    EXPECT_EQ(node->m_io_chain_busy.load(), 0u) << "a free tracker counted a busy read";
}

TEST(LtcIoChainReads, ABusyTrackerIsNotReadAndNothingWaits)
{
    auto node = make_node();
    {
        ComputeHold hold(node->tracker_mutex());
        const auto t0 = std::chrono::steady_clock::now();

        EXPECT_EQ(node->io_chain_contains(H(2)), std::nullopt);
        EXPECT_FALSE(node->peer_best_share_held(H(2)))
            << "a held best share the chain cannot read now: the download path runs";
        EXPECT_FALSE(node->reply_should_ask_parent(H(9)))
            << "a missing parent while the tracker is busy: no parent this cycle";

        EXPECT_LT(std::chrono::steady_clock::now() - t0, std::chrono::milliseconds(1000))
            << "an IO-thread read waited for the compute thread";
        EXPECT_EQ(node->m_io_chain_busy.load(), 3u) << "each busy read is counted once";
    }
    EXPECT_EQ(node->io_chain_contains(H(2)), std::optional<bool>(true));
    EXPECT_TRUE(node->reply_should_ask_parent(H(9)));
    EXPECT_EQ(node->m_io_chain_busy.load(), 3u) << "a read with the lock free counted as busy";
}

TEST(LtcIoChainReads, AThreadHoldingTheLockReadsDirectly)
{
    auto node = make_node();
    std::unique_lock<std::shared_mutex> exclusive(node->tracker_mutex());
    TestNode::TrackerLockHolderMark mark(node.get());

    EXPECT_EQ(node->io_chain_contains(H(2)), std::optional<bool>(true));
    EXPECT_EQ(node->io_chain_contains(H(9)), std::optional<bool>(false));
    EXPECT_EQ(node->m_io_chain_busy.load(), 0u) << "the lock's own holder was refused";
}

// A manual ThreadSanitizer run (CI builds share_test without it): the compute
// thread adds and removes shares under the exclusive lock while the IO thread
// reads. Every read is either refused (busy) or sees the base shares; none
// races the writer. The writer waits (5 s at most) for a locked read before
// round 0 and round 100, so reads interleave with the churn.
TEST(LtcIoChainReads, ReadsDuringChainChurnRaceNothing)
{
    auto node = make_node();
    std::atomic<bool> done{false};
    std::atomic<uint64_t> hits{0};
    auto wait_for_a_read = [&hits] {
        const uint64_t seen = hits.load();
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (hits.load() == seen && std::chrono::steady_clock::now() < until)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    };
    std::thread compute([&] {
        for (uint64_t round = 0; round < 200; ++round) {
            if (round == 0 || round == 100)
                wait_for_a_read();
            {
                std::unique_lock<std::shared_mutex> exclusive(node->tracker_mutex());
                for (uint64_t k = 0; k < 40; ++k)
                    node->add_share(H(1000 + round * 100 + k), H(2));
                for (uint64_t k = 0; k < 40; ++k)
                    node->m_tracker.chain.remove(H(1000 + round * 100 + k));
            }
            std::this_thread::yield();
        }
        done.store(true);
    });

    bool wrong = false;
    do {
        const auto base = node->io_chain_contains(H(2));
        if (base) {
            hits.fetch_add(1);
            if (!*base)
                wrong = true;
        }
        (void)node->peer_best_share_held(H(1005));
        (void)node->reply_should_ask_parent(H(1005));
    } while (!done.load());
    compute.join();

    EXPECT_FALSE(wrong) << "a read saw the chain without its base share";
    EXPECT_GT(hits.load(), 0u) << "no read ever got the lock: nothing was exercised";
    EXPECT_EQ(node->io_chain_contains(H(1005)), std::optional<bool>(false))
        << "a share the churn removed is still held";
    EXPECT_EQ(node->io_chain_contains(H(1000 + 199 * 100 + 39)), std::optional<bool>(false));
    EXPECT_EQ(node->io_chain_contains(H(2)), std::optional<bool>(true));
}

TEST(LtcIoChainReads, TheHandlersReadTheChainThroughTheTryLock)
{
    const std::string src = slurp(C2POOL_IMPL_DIR "/ltc/node.cpp");
    ASSERT_FALSE(src.empty());
    EXPECT_NE(src.find("if (!peer_best_share_held(msg->m_best_share))"), std::string::npos)
        << "the version handler decides download vs think through the try-lock read";
    EXPECT_NE(src.find("if (reply_should_ask_parent(oldest_parent))"), std::string::npos)
        << "the share reply asks for a parent through the try-lock read";
    // No other membership read in either block.
    const auto block = [&src](const std::string& from, const std::string& to) {
        const auto a = src.find(from);
        const auto b = a == std::string::npos ? a : src.find(to, a);
        return b == std::string::npos ? std::string() : src.substr(a, b - a);
    };
    const std::string version_block = block("if (!msg->m_best_share.IsNull())", "run_think();");
    const std::string reply_block = block("const std::uint64_t next_depth = walk_depth + reply_count;",
                                          "walk_may_continue(");
    ASSERT_FALSE(version_block.empty());
    ASSERT_FALSE(reply_block.empty());
    EXPECT_EQ(version_block.find("contains("), std::string::npos) << version_block;
    EXPECT_EQ(reply_block.find("contains("), std::string::npos) << reply_block;
}
