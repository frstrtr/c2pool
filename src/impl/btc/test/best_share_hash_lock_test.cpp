// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// btc::NodeImpl::best_share_hash() keeps the tracker's reader discipline
// (rides btc_share_test). The LTC lane's #2150 (ltc/test/
// best_share_hash_lock_test.cpp) on the BTC node.
//
// It elects the best share from m_best_share_hash and the verified chain
// (verified.contains, verified.get_heads / get_index), which the compute
// thread writes under the EXCLUSIVE tracker lock (run_think: verified.add,
// m_best_share_hash; clean_tracker: think, then the prune). Its callers are
// the IO thread (every stratum job build, through the work source's
// best-share function; the payout and window providers) and the
// merged-mining thread (the NMC payout provider); it read all of that with no
// lock. Now: the compute thread reads directly (it holds the lock), any other
// thread under a shared try-lock, and while the lock is busy it gets the last
// VERIFIED best share published under the lock (never a read of the
// tracker). A caller already holding the lock passes its guard.
//   - while another thread holds the lock exclusively and moves the best
//     share, best_share_hash() returns the published one;
//   - a failed guard gets the published value; a held guard elects under it;
//   - before anything was published, a busy lock gives ZERO;
//   - clean_tracker's best-share decision (Step 1, before its long prune
//     under the same lock) moves the busy fallback: a reader during the
//     prune gets the new best share;
//   - advertised_best_share() reads the tracker under the same rule;
//   - "any peers?" reads a mirror (m_peer_count), not the IO-owned map;
//   - readers on three threads against a compute thread adding verified
//     shares and moving the best share only ever see null or a share already
//     verified when they look, and end on the compute thread's last best
//     share (ThreadSanitizer-clean);
//   - source pins: every m_best_share_hash write publishes under the lock;
//     the callers that hold a guard pass it.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <fstream>
#include <memory>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <boost/log/core.hpp>

#include <core/uint256.hpp>
#include <impl/btc/node.hpp>
#include <impl/btc/share.hpp>

#ifndef BTC_NODE_SRC
#error "BTC_NODE_SRC must be defined to the path of src/impl/btc/node.cpp"
#endif
#ifndef BTC_MAIN_SRC
#error "BTC_MAIN_SRC must be defined to the path of src/c2pool/main_btc.cpp"
#endif

namespace {

uint256 H(uint64_t n) { return uint256(n); }

struct BestNode : public btc::NodeImpl
{
    BestNode() : btc::NodeImpl() { m_chain = &m_tracker.chain; }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using btc::NodeImpl::m_tracker;
    using btc::NodeImpl::m_best_share_hash;
    using btc::NodeImpl::m_peer_count;
    using btc::NodeImpl::publish_snapshot;
    using btc::NodeImpl::publish_best_decision;
    using btc::NodeImpl::publish_loaded_best;

    /// A share on `prev`, in the raw chain and (optionally) verified.
    void add(const uint256& hash, const uint256& prev, bool verified = true)
    {
        auto* s = new btc::MergedMiningShare(hash, prev);
        m_tracker.chain.add(s);
        if (verified)
            m_tracker.verified.add(m_tracker.chain.get_share(hash));
    }

    /// run_think's compute thread: this thread holds the lock exclusively.
    void become_compute_thread() { m_compute_thread_id.store(std::this_thread::get_id()); }
};

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

std::string read_src(const std::string& path)
{
    std::ifstream in(path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

size_t count_of(const std::string& s, const std::string& needle)
{
    size_t n = 0;
    for (size_t at = s.find(needle); at != std::string::npos; at = s.find(needle, at + 1))
        ++n;
    return n;
}

} // namespace

// While another thread holds the tracker lock exclusively and changes the
// best share, a reader gets the best share published under the lock, not a
// read of the tracker mid-update.
TEST(BtcBestShareHash, BusyLockServesThePublishedBestNotTheTracker)
{
    QuietLog quiet;
    BestNode node;
    for (uint64_t i = 1; i <= 20; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.m_best_share_hash = H(20);
    ASSERT_EQ(node.best_share_hash(), H(20)) << "lock free: elected under the shared lock";

    std::atomic<bool> holding{false}, release{false};
    std::thread compute([&] {
        std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
        node.add(H(21), H(20));
        node.m_best_share_hash = H(21);   // think() moved the best share
        holding = true;
        while (!release.load())
            std::this_thread::yield();
    });
    while (!holding.load())
        std::this_thread::yield();

    EXPECT_EQ(node.best_share_hash(), H(20))
        << "read the tracker while the compute thread held it exclusively";
    {
        auto guard = node.read_tracker();
        EXPECT_FALSE(guard);
        EXPECT_EQ(node.best_share_hash(guard), H(20)) << "a failed guard must not read the tracker";
    }
    release = true;
    compute.join();

    EXPECT_EQ(node.best_share_hash(), H(21)) << "lock free again: the new best share";
    {
        auto guard = node.read_tracker();
        ASSERT_TRUE(guard);
        EXPECT_EQ(node.best_share_hash(guard), H(21)) << "elected under the caller's own guard";
    }
}

// Before any verified best share was published, a busy lock gives ZERO (no
// work on an unknown head), never the raw chain.
TEST(BtcBestShareHash, NothingPublishedYetGivesZeroWhileBusy)
{
    QuietLog quiet;
    BestNode node;
    node.add(H(1), uint256(), /*verified=*/false);
    ASSERT_EQ(node.best_share_hash(), H(1))
        << "lock free, genesis, no peers: the raw head (not verified: not published)";
    std::atomic<bool> holding{false}, release{false};
    std::thread compute([&] {
        std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
        holding = true;
        while (!release.load())
            std::this_thread::yield();
    });
    while (!holding.load())
        std::this_thread::yield();
    EXPECT_EQ(node.best_share_hash(), uint256::ZERO);
    release = true;
    compute.join();
    EXPECT_EQ(node.best_share_hash(), H(1)) << "genesis, no peers: the raw head, under the lock";
}

// The compute thread holds the lock exclusively and reads the tracker itself:
// a shared try-lock by the exclusive holder would fail and serve the last
// published decision, one behind.
TEST(BtcBestShareHash, TheComputeThreadReadsTheTrackerItself)
{
    QuietLog quiet;
    BestNode node;
    for (uint64_t i = 1; i <= 5; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.m_best_share_hash = H(5);
    ASSERT_EQ(node.best_share_hash(), H(5)) << "published";
    uint256 got;
    std::thread compute([&] {
        node.become_compute_thread();
        std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
        node.add(H(6), H(5));
        node.m_best_share_hash = H(6);   // think's new decision, not published yet
        got = node.best_share_hash();
    });
    compute.join();
    EXPECT_EQ(got, H(6)) << "the compute thread got the published value, not its own decision";
}

// "Any peers?" is the mirror the IO thread stores (publish_peer_info_snapshot,
// at every peer add and remove), not a read of the IO-owned m_peers map: with
// peers and no verified chain, no work (ZERO); alone, the raw head.
TEST(BtcBestShareHash, PeersWithoutAVerifiedChainGiveZero)
{
    QuietLog quiet;
    BestNode node;
    node.add(H(1), uint256(), /*verified=*/false);
    node.add(H(2), H(1), /*verified=*/false);
    node.m_peer_count.store(2);
    EXPECT_EQ(node.best_share_hash(), uint256::ZERO);
    node.m_peer_count.store(0);
    EXPECT_EQ(node.best_share_hash(), H(2));
}

// clean_tracker Step 1 (node.cpp, compute thread, exclusive lock): think()
// picks a new best share and the decision is published, then the prune runs
// under the same lock for a long time before Step 4's publish_snapshot. A
// reader in that window must get the new best share.
TEST(BtcBestShareHash, CleanTrackerDecisionPublishesTheNewBest)
{
    QuietLog quiet;
    BestNode node;
    for (uint64_t i = 1; i <= 10; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.m_best_share_hash = H(10);
    node.publish_snapshot();   // run_think: best 10 decided and published
    ASSERT_EQ(node.best_share_hash(), H(10));

    std::atomic<bool> in_prune{false}, release{false};
    std::thread compute([&] {
        std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
        node.add(H(11), H(10));          // Step 1: think() picks 11
        node.m_best_share_hash = H(11);
        node.publish_best_decision();    // the decision is published
        in_prune = true;                 // Steps 2-3: the prune, lock held
        while (!release.load())
            std::this_thread::yield();
        node.publish_snapshot();         // Step 4
    });
    while (!in_prune.load())
        std::this_thread::yield();
    const uint256 during = node.best_share_hash();
    release = true;
    compute.join();

    EXPECT_EQ(during, H(11)) << "during the prune the jobs' best share lagged the decision";
    EXPECT_EQ(node.best_share_hash(), H(11));
}

// The wire advert reads the tracker's head and raw chain under the same rule:
// while the lock is busy, the published verified best share.
TEST(BtcBestShareHash, TheAdvertKeepsTheDisciplineToo)
{
    QuietLog quiet;
    BestNode node;
    for (uint64_t i = 1; i <= 5; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.m_best_share_hash = H(5);
    node.publish_snapshot();
    std::atomic<bool> holding{false}, release{false};
    std::thread compute([&] {
        std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
        node.add(H(6), H(5), /*verified=*/false);
        node.m_best_share_hash = H(6);   // think()'s head, not verified yet
        holding = true;
        while (!release.load())
            std::this_thread::yield();
    });
    while (!holding.load())
        std::this_thread::yield();
    EXPECT_EQ(node.advertised_best_share(), H(5)) << "read the tracker while it was held";
    release = true;
    compute.join();
    EXPECT_EQ(node.advertised_best_share(), H(6)) << "lock free: think()'s head, verified or not";
}

// Three reader threads (the IO thread's job build, the merged-mining thread,
// a guarded provider) against the compute thread adding verified shares and
// moving the best share, sometimes onto a share not verified yet (the
// fallback walks the verified heads).
TEST(BtcBestShareHash, ReadersAgainstTheComputeThread)
{
    QuietLog quiet;
    BestNode node;
    constexpr uint64_t kInitial = 50, kRounds = 300;
    for (uint64_t i = 1; i <= kInitial; ++i)
        node.add(H(i), i == 1 ? uint256() : H(i - 1));
    node.m_best_share_hash = H(kInitial);

    // The shares verified so far, kept by the compute thread as it verifies
    // (under the exclusive lock, before it releases it). A best share a
    // reader gets must already be in it when the reader looks.
    std::mutex vmtx;
    std::set<uint256> verified_now;
    for (uint64_t i = 1; i <= kInitial; ++i)
        verified_now.insert(H(i));
    auto mark_verified = [&](const uint256& h) {
        node.m_tracker.verified.add(node.m_tracker.chain.get_share(h));
        std::lock_guard<std::mutex> lk(vmtx);
        verified_now.insert(h);
    };

    std::atomic<bool> done{false};
    std::atomic<bool> writer_waiting{false};
    std::thread compute([&] {
        node.become_compute_thread();
        for (uint64_t r = 1; r <= kRounds; ++r) {
            writer_waiting = true;
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
            writer_waiting = false;
            const uint64_t h = kInitial + r;
            // Every 3rd share reaches the raw chain one round before it is
            // verified, and think() picks it at once (best not verified yet).
            node.add(H(h), H(h - 1), /*verified=*/false);
            node.m_best_share_hash = H(h);
            if (r % 3 == 1 && r > 1)   // last round's share, parent first
                mark_verified(H(h - 1));
            if (r % 3 != 0)
                mark_verified(H(h));
            node.publish_snapshot();
            (void)node.best_share_hash();   // the compute thread reads directly
            lk.unlock();
            std::this_thread::yield();
        }
        // Verify whatever is left so the end state is fully verified.
        std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
        for (uint64_t i = kInitial + 1; i <= kInitial + kRounds; ++i)
            if (!node.m_tracker.verified.contains(H(i)))
                mark_verified(H(i));
        node.publish_snapshot();
        lk.unlock();
        done = true;
    });

    std::atomic<int> bad{0}, nonnull{0}, calls{0};
    auto reader = [&](bool with_guard) {
        while (!done.load()) {
            if (writer_waiting.load()) {
                std::this_thread::yield();
                continue;
            }
            uint256 b;
            if (with_guard) {
                auto guard = node.read_tracker();
                b = node.best_share_hash(guard);
            } else {
                b = node.best_share_hash();
            }
            ++calls;
            if (!b.IsNull()) {
                ++nonnull;
                std::lock_guard<std::mutex> lk(vmtx);
                if (!verified_now.contains(b))
                    ++bad;
            }
        }
    };
    std::thread jobs(reader, false), merged(reader, false), provider(reader, true);
    compute.join();
    jobs.join();
    merged.join();
    provider.join();

    EXPECT_EQ(bad.load(), 0) << "a best share that was not verified yet";
    EXPECT_GT(nonnull.load(), 0);
    EXPECT_GT(calls.load(), 0);
    EXPECT_EQ(node.best_share_hash(), H(kInitial + kRounds));
}

// Startup: the shares loaded from the store, no think yet. The constructor
// publishes their best verified head right after load_persisted_shares(), so
// a job built while the first think holds the lock builds on it, not on ZERO.
TEST(BtcBestShareHash, TheLoadedBestIsPublishedBeforeTheFirstThink)
{
    QuietLog quiet;
    for (const bool publish : {true, false}) {
        BestNode node;
        node.m_peer_count.store(2);   // a node with peers: no raw-chain bootstrap
        for (uint64_t i = 1; i <= 8; ++i)
            node.add(H(i), i == 1 ? uint256() : H(i - 1));
        ASSERT_TRUE(node.m_best_share_hash.IsNull()) << "no think has run";
        if (publish)
            node.publish_loaded_best();

        // The first think holds the lock exclusively.
        std::unique_lock<std::shared_mutex> think(node.tracker_mutex());
        uint256 got;
        std::thread job([&] { got = node.best_share_hash(); });
        job.join();
        if (publish)
            EXPECT_EQ(got, H(8)) << "the loaded best verified head";
        else
            EXPECT_TRUE(got.IsNull()) << "nothing published: the job gets ZERO";
    }

    const std::string node_hpp = read_src(std::string(BTC_NODE_SRC).replace(
        std::string(BTC_NODE_SRC).rfind("node.cpp"), 8, "node.hpp"));
    ASSERT_FALSE(node_hpp.empty());
    EXPECT_EQ(count_of(node_hpp, "load_persisted_shares();\n        publish_loaded_best();"), 1u)
        << "the constructor publishes right after the load";
    EXPECT_EQ(count_of(node_hpp, "publish_loaded_best();"), 1u);
}

// Every m_best_share_hash write publishes the decision under the lock it was
// made under; the callers that already hold a guard pass it; "any peers?"
// reads the mirror.
TEST(BtcBestShareHash, TheNodeAndItsCallersKeepTheRule)
{
    const std::string node_src = read_src(BTC_NODE_SRC);
    ASSERT_FALSE(node_src.empty());
    const std::string write = "m_best_share_hash = result.best;";
    EXPECT_EQ(count_of(node_src, write), 3u) << "run_think, clean_tracker Step 1 and Step 4";
    for (size_t at = node_src.find(write); at != std::string::npos; at = node_src.find(write, at + 1)) {
        const size_t snap = node_src.find("publish_snapshot();", at);
        const size_t decision = node_src.find("publish_best_decision();", at);
        const size_t next = std::min(snap, decision);
        ASSERT_NE(next, std::string::npos);
        EXPECT_LT(next - at, 1500u) << "a best-share write with no publish after it, at " << at;
    }
    const size_t clean = node_src.find("void NodeImpl::clean_tracker(");
    ASSERT_NE(clean, std::string::npos);
    const size_t step1 = node_src.find("publish_best_decision();", clean);
    const size_t prune = node_src.find("// Steps 2-3: Prune", clean);
    ASSERT_NE(step1, std::string::npos);
    ASSERT_NE(prune, std::string::npos);
    EXPECT_LT(step1, prune) << "clean_tracker publishes the decision before the prune";
    {
        const size_t body = node_src.find("uint256 NodeImpl::best_share_hash_locked");
        const size_t body_end = node_src.find("\nuint256 NodeImpl::advertised_best_share", body);
        ASSERT_NE(body, std::string::npos);
        ASSERT_NE(body_end, std::string::npos);
        const std::string election = node_src.substr(body, body_end - body);
        EXPECT_EQ(election.find("m_peers"), std::string::npos)
            << "best_share_hash reads the IO-owned peer map";
        EXPECT_NE(election.find("m_peer_count.load("), std::string::npos);
    }
    {
        // notify_local_share's inline verify publishes under its own lock.
        const size_t body = node_src.find("void NodeImpl::notify_local_share(");
        ASSERT_NE(body, std::string::npos);
        const size_t verify = node_src.find("m_tracker.attempt_verify(share_hash);", body);
        const size_t publish = node_src.find("publish_best_decision();", body);
        const size_t scope_end = node_src.find("run_think();", body);
        ASSERT_NE(verify, std::string::npos);
        ASSERT_NE(publish, std::string::npos);
        ASSERT_NE(scope_end, std::string::npos);
        EXPECT_LT(verify, publish);
        EXPECT_LT(publish, scope_end) << "the inline verify's decision is published under its lock";
    }

    const std::string node_hpp = read_src(std::string(BTC_NODE_SRC).replace(
        std::string(BTC_NODE_SRC).rfind("node.cpp"), 8, "node.hpp"));
    EXPECT_NE(node_hpp.find("m_peer_count.store(m_peers.size(), std::memory_order_relaxed);"),
              std::string::npos);

    const std::string main_src = read_src(BTC_MAIN_SRC);
    ASSERT_FALSE(main_src.empty());
    EXPECT_NE(main_src.find("const uint256 best = p2p_node_raw->best_share_hash(guard);"),
              std::string::npos)
        << "the payout provider holds a guard: it passes it";

    const std::string payouts = read_src(std::string(BTC_NODE_SRC).replace(
        std::string(BTC_NODE_SRC).rfind("node.cpp"), 8, "coin/nmc_payouts.hpp"));
    ASSERT_FALSE(payouts.empty());
    EXPECT_NE(payouts.find("const auto best = node->best_share_hash(guard);"), std::string::npos);
    EXPECT_EQ(payouts.find("node->best_share_hash()"), std::string::npos);
}
