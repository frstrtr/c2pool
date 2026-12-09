// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// NodeImpl::best_share_hash() and advertised_best_share() keep the tracker's
// reader discipline.
//
// It elects the best share from m_best_share_hash and the verified chain,
// which the compute thread (m_think_pool) writes under the EXCLUSIVE tracker
// lock (think: verified.add, m_best_share_hash). Its callers are the IO
// thread (stratum job building through the work source's best-share fn, and
// the best-share-changed refresh). The compute thread reads directly (it holds
// the lock), any other thread under a shared try-lock, and while the lock is
// busy it gets the last VERIFIED best share published under the lock.
//
//   [1] while another thread holds the lock exclusively and moves the best
//       share, best_share_hash() returns the published one; a failed guard
//       gets the published value, a held guard elects under it;
//   [2] nothing published yet and the lock busy: zero; free: the raw head
//       (genesis, no peers);
//   [3] the compute thread's decision (publish_snapshot) moves the busy
//       fallback to the new best share;
//   [4] readers on four threads (one through its own read guard) against a
//       compute thread adding verified shares and moving the best share: the
//       readers do read, get non-null answers, only see null or a share
//       already added, and end on its last best share (run under TSan as
//       well);
//   [5] source: best_share_hash() takes the shared lock without waiting and
//       serves published_best_share() when busy; run_think's decision and
//       clean_tracker's two decisions are published under the lock; the
//       elector's log counters are atomic (readers elect concurrently under
//       the shared lock);
//   [6] a loaded chain: the constructor publishes its best share right after
//       load_persisted_shares(), so a reader while the first think() holds
//       the lock gets the loaded head (source pin + the step run directly);
//   [7] an elected best share that is not verified (genesis raw head, no
//       peers) is not published: the published value stays null and a reader
//       while the lock is busy gets zero;
//   [8] the compute thread, holding the lock exclusively, reads directly: it
//       gets the share it has just elected, not the published one;
//   [9] peers connected (the m_peer_count mirror) and no verified chain: zero;
//       source: the mirror is stored after every m_peers insert/erase;
//  [10] advertised_best_share() follows the same discipline: under the shared
//       lock think()'s best share or the raw head, the published best share
//       while the lock is busy, zero when nothing is published (behaviour +
//       source pins).
//
// Rides bip110_peer_info_snapshot_kat (BIP110_POOL_NODE_SRC); its main() calls
// run_bip110_best_share_lock_checks().
// ---------------------------------------------------------------------------

#include "../node.hpp"
#include "../share.hpp"

#include <core/uint256.hpp>

#include <boost/log/core.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifndef BIP110_POOL_NODE_SRC
#error "BIP110_POOL_NODE_SRC must be defined to the path of src/impl/bip110/pool/node.cpp"
#endif

namespace {

int g_bfail = 0;
void bexpect(const char* name, bool ok)
{
    std::printf("  [%s] %s\n", ok ? "ok" : "FAIL", name);
    if (!ok) ++g_bfail;
}

uint256 H(uint64_t n) { return uint256(n); }

struct BestNode : public bip110::pool::NodeImpl
{
    BestNode() : bip110::pool::NodeImpl() { m_chain = &m_tracker.chain; }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using bip110::pool::NodeImpl::m_tracker;
    using bip110::pool::NodeImpl::m_best_share_hash;
    using bip110::pool::NodeImpl::publish_snapshot;
    using bip110::pool::NodeImpl::best_share_hash_and_publish;
    using bip110::pool::NodeImpl::m_peer_count;

    void add(const uint256& hash, const uint256& prev, bool verified = true)
    {
        auto* s = new bip110::pool::MergedMiningShare(hash, prev);
        m_tracker.chain.add(s);
        if (verified)
            m_tracker.verified.add(m_tracker.chain.get_share(hash));
    }

    /// run_think's compute thread: this thread holds the lock exclusively.
    void become_compute_thread() { m_compute_thread_id.store(std::this_thread::get_id()); }
    void leave_compute_thread() { m_compute_thread_id.store(std::thread::id{}); }
};

/// Another thread runs `under_lock` under the exclusive tracker lock and keeps
/// the lock until release().
struct ExclusiveHolder
{
    std::atomic<bool> holding{false}, releasing{false};
    std::thread worker;

    template <typename F>
    ExclusiveHolder(std::shared_mutex& mtx, F under_lock)
        : worker([this, &mtx, under_lock] {
              std::unique_lock<std::shared_mutex> lk(mtx);
              under_lock();
              holding = true;
              while (!releasing.load())
                  std::this_thread::yield();
          })
    {
        while (!holding.load())
            std::this_thread::yield();
    }
    void release()
    {
        if (!worker.joinable())
            return;
        releasing = true;
        worker.join();
    }
    ~ExclusiveHolder() { release(); }
};

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

std::string function_body(const std::string& src, const std::string& sig)
{
    const auto start = src.find(sig);
    if (start == std::string::npos)
        return "";
    auto end = src.find("\n}\n", start);
    if (end == std::string::npos)
        end = src.size();
    return src.substr(start, end - start);
}

size_t count_of(const std::string& src, const std::string& needle)
{
    size_t n = 0;
    for (auto at = src.find(needle); at != std::string::npos; at = src.find(needle, at + needle.size()))
        ++n;
    return n;
}

} // namespace

int run_bip110_best_share_lock_checks()
{
    std::printf("bip110 best_share_hash: reader discipline on the tracker lock\n");
    QuietLog quiet;
    {
        BestNode node;
        for (uint64_t i = 1; i <= 20; ++i)
            node.add(H(i), i == 1 ? uint256() : H(i - 1));
        node.m_best_share_hash = H(20);
        bexpect("[1] lock free: elected under the shared lock", node.best_share_hash() == H(20));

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
        bexpect("[1] lock held exclusively: the published best share, not a tracker read",
                node.best_share_hash() == H(20));
        {
            auto guard = node.read_tracker();
            bexpect("[1] a failed guard gets the published best share",
                    !guard && node.best_share_hash(guard) == H(20));
        }
        release = true;
        compute.join();
        bexpect("[1] lock free again: the new best share", node.best_share_hash() == H(21));
        {
            auto guard = node.read_tracker();
            bexpect("[1] elected under the caller's own guard", guard && node.best_share_hash(guard) == H(21));
        }
    }
    {
        BestNode node;
        node.add(H(1), uint256(), /*verified=*/false);
        std::atomic<bool> holding{false}, release{false};
        std::thread compute([&] {
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
            holding = true;
            while (!release.load())
                std::this_thread::yield();
        });
        while (!holding.load())
            std::this_thread::yield();
        bexpect("[2] nothing published, lock busy: zero", node.best_share_hash() == uint256::ZERO);
        release = true;
        compute.join();
        bexpect("[2] lock free, genesis, no peers: the raw head", node.best_share_hash() == H(1));
    }
    {
        BestNode node;
        for (uint64_t i = 1; i <= 10; ++i)
            node.add(H(i), i == 1 ? uint256() : H(i - 1));
        node.m_best_share_hash = H(10);
        node.publish_snapshot();
        bexpect("[3] the decision for 10 is published", node.published_best_share() == H(10));
        std::atomic<bool> decided{false}, release{false};
        std::thread compute([&] {
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
            node.add(H(11), H(10));
            node.m_best_share_hash = H(11);
            node.publish_snapshot();     // run_think: the decision, still under the lock
            decided = true;
            while (!release.load())
                std::this_thread::yield();
        });
        while (!decided.load())
            std::this_thread::yield();
        const uint256 during = node.best_share_hash();
        release = true;
        compute.join();
        bexpect("[3] a reader while the compute thread still holds the lock gets the new decision",
                during == H(11));
    }
    {
        BestNode node;
        node.add(H(1), uint256());
        node.m_best_share_hash = H(1);
        node.publish_snapshot();
        constexpr uint64_t kShares = 300;
        constexpr int kReaders = 4;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        std::atomic<uint64_t> added{1};      // the highest share the compute thread has started adding
        std::atomic<bool> done{false};
        std::atomic<int> bad{0}, ready{0};
        std::atomic<uint64_t> calls{0}, nonnull{0};
        // A non-null answer is a share the compute thread has added by then.
        auto check = [&](const uint256& b) {
            const uint64_t seen = added.load();
            ++calls;
            if (b.IsNull())
                return;
            ++nonnull;
            if (b.GetLow64() < 1 || b.GetLow64() > seen || b != H(b.GetLow64()))
                ++bad;
        };
        auto read_until_done = [&](bool own_guard) {
            bool first = true;
            while (!done.load() && std::chrono::steady_clock::now() < deadline) {
                if (own_guard) {
                    auto g = node.read_tracker();
                    check(node.best_share_hash(g));
                } else {
                    check(node.best_share_hash());
                }
                if (std::exchange(first, false))
                    ++ready;
                std::this_thread::yield();   // lets the writer in between reads
            }
        };
        std::vector<std::thread> readers;
        for (int r = 0; r < kReaders; ++r)
            readers.emplace_back(read_until_done, /*own_guard=*/r == 0);
        std::thread compute([&] {
            // Every reader has read once before the first share is added.
            while (ready.load() < kReaders && std::chrono::steady_clock::now() < deadline)
                std::this_thread::yield();
            for (uint64_t i = 2; i <= kShares; ++i) {
                std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
                added = i;
                node.add(H(i), H(i - 1));
                node.m_best_share_hash = H(i);
                node.publish_snapshot();
            }
            done = true;
        });
        compute.join();
        for (auto& t : readers)
            t.join();
        bexpect("[4] every reader read", ready.load() == kReaders && calls.load() >= static_cast<uint64_t>(kReaders));
        bexpect("[4] readers got non-null best shares", nonnull.load() > 0);
        bexpect("[4] concurrent readers only see null or a share already added", bad.load() == 0);
        bexpect("[4] they end on the compute thread's last best share", node.best_share_hash() == H(kShares));
    }
    {
        BestNode node;
        for (uint64_t i = 1; i <= 5; ++i)
            node.add(H(i), i == 1 ? uint256() : H(i - 1));   // what load_persisted_shares leaves
        node.best_share_hash_and_publish();                  // the constructor's step
        std::atomic<bool> holding{false}, release{false};
        std::thread compute([&] {
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());   // the first think()
            holding = true;
            while (!release.load())
                std::this_thread::yield();
        });
        while (!holding.load())
            std::this_thread::yield();
        const uint256 during = node.best_share_hash();
        release = true;
        compute.join();
        bexpect("[6] loaded chain, first think holds the lock: the loaded head, not zero", during == H(5));

        const std::string hdr = std::string(BIP110_POOL_NODE_SRC).substr(
            0, std::string(BIP110_POOL_NODE_SRC).rfind('/')) + "/node.hpp";
        std::ifstream hin(hdr);
        std::stringstream hs;
        hs << hin.rdbuf();
        const std::string h = hs.str();
        const auto at_load = h.find("        load_persisted_shares();\n");
        const auto at_pub = h.find("(void)best_share_hash_and_publish();", at_load);
        bexpect("[6] the constructor publishes right after load_persisted_shares()",
                at_load != std::string::npos && at_pub != std::string::npos && at_pub - at_load < 300);
    }
    {
        BestNode node;
        node.add(H(1), uint256(), /*verified=*/false);
        bexpect("[7] genesis, no peers: the raw head is elected", node.best_share_hash() == H(1));
        bexpect("[7] a best share that is not verified is not published", node.published_best_share().IsNull());
        node.m_best_share_hash = H(1);   // think() picked it; still not verified
        bexpect("[7] think()'s unverified best: the raw head again", node.best_share_hash_and_publish() == H(1));
        bexpect("[7] and still nothing published", node.published_best_share().IsNull());
        ExclusiveHolder holder(node.tracker_mutex(), [] {});
        bexpect("[7] lock busy after an unverified election: zero", node.best_share_hash() == uint256::ZERO);
        {
            auto guard = node.read_tracker();
            bexpect("[7] a failed guard after an unverified election: zero",
                    !guard && node.best_share_hash(guard) == uint256::ZERO);
        }
        holder.release();
    }
    {
        BestNode node;
        for (uint64_t i = 1; i <= 10; ++i)
            node.add(H(i), i == 1 ? uint256() : H(i - 1));
        node.m_best_share_hash = H(10);
        node.publish_snapshot();
        {
            // This thread is the compute thread inside think(): it holds the
            // lock exclusively and has moved the best share, not yet published.
            node.become_compute_thread();
            std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
            node.add(H(11), H(10));
            node.m_best_share_hash = H(11);
            bexpect("[8] the compute thread's advert is the share it has just elected",
                    node.advertised_best_share() == H(11));
            bexpect("[8] the published best share is still the one before", node.published_best_share() == H(10));
            bexpect("[8] the compute thread reads directly: the share it has just elected",
                    node.best_share_hash() == H(11));
            bexpect("[8] its read publishes the decision", node.published_best_share() == H(11));
            {
                auto guard = node.read_tracker();
                bexpect("[8] the compute thread's guard holds without locking",
                        guard && node.best_share_hash(guard) == H(11));
            }
        }
        node.leave_compute_thread();
    }
    {
        BestNode node;
        node.add(H(1), uint256(), /*verified=*/false);
        node.m_peer_count.store(1);   // one peer connected, per the mirror
        bexpect("[9] peers connected, no verified chain: zero", node.best_share_hash() == uint256::ZERO);
        bexpect("[9] nothing published", node.published_best_share().IsNull());
        bexpect("[9] the advert is still the raw head", node.advertised_best_share() == H(1));
        node.m_peer_count.store(0);
        bexpect("[9] no peers: the raw head", node.best_share_hash() == H(1));
    }
    {
        BestNode node;
        for (uint64_t i = 1; i <= 5; ++i)
            node.add(H(i), i == 1 ? uint256() : H(i - 1));
        node.m_best_share_hash = H(5);
        node.publish_snapshot();
        bexpect("[10] lock free: think()'s best share", node.advertised_best_share() == H(5));
        ExclusiveHolder holder(node.tracker_mutex(), [&node] {
            node.add(H(6), H(5), /*verified=*/false);
            node.m_best_share_hash = H(6);   // think() moved the best share
        });
        bexpect("[10] lock held exclusively: the published best share, not a tracker read",
                node.advertised_best_share() == H(5));
        holder.release();
        bexpect("[10] lock free again: think()'s new best share", node.advertised_best_share() == H(6));
    }
    {
        BestNode node;
        node.add(H(1), uint256(), /*verified=*/false);
        node.add(H(2), H(1), /*verified=*/false);
        ExclusiveHolder holder(node.tracker_mutex(), [] {});
        bexpect("[10] nothing published, lock busy: zero", node.advertised_best_share() == uint256::ZERO);
        holder.release();
        bexpect("[10] lock free, no think() yet: the tallest raw head", node.advertised_best_share() == H(2));
    }
    {
        std::ifstream in(BIP110_POOL_NODE_SRC);
        std::stringstream ss;
        ss << in.rdbuf();
        const std::string src = ss.str();
        const std::string body = function_body(src, "uint256 NodeImpl::best_share_hash()");
        bexpect("[5] best_share_hash() takes the shared lock without waiting",
                body.find("std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::try_to_lock);") != std::string::npos);
        bexpect("[5] busy: the published best share",
                body.find("return published_best_share();") != std::string::npos);
        bexpect("[5] it never reads m_tracker itself", body.find("m_tracker.") == std::string::npos);
        // Readers elect concurrently under the shared lock: the elector's
        // counters are atomic.
        const std::string elect = function_body(src, "uint256 NodeImpl::best_share_hash_locked(bool& is_verified)");
        bexpect("[5] the elector keeps no plain static counter",
                !elect.empty() && elect.find("static int ") == std::string::npos);
        const auto at_first = src.find("m_best_share_hash = result.best;\n            }\n");
        const auto at_first_pub = src.find("(void)best_share_hash_and_publish();", at_first);
        bexpect("[5] clean_tracker's first think publishes its decision",
                at_first != std::string::npos && at_first_pub != std::string::npos && at_first_pub - at_first < 400);
        const auto at_think = src.find("\n            best_changed = (m_best_share_hash != result.best);\n");
        const auto at_think_pub = src.find("        publish_snapshot();\n", at_think);
        bexpect("[5] run_think publishes its decision under the lock",
                at_think != std::string::npos && at_think_pub != std::string::npos && at_think_pub - at_think < 300);
        const auto at_clean = src.find("\n            clean_best_changed = (m_best_share_hash != result.best);\n");
        const auto at_clean_pub = src.find("        publish_snapshot();\n", at_clean);
        bexpect("[5] clean_tracker's last think publishes its decision under the lock",
                at_clean != std::string::npos && at_clean_pub != std::string::npos && at_clean_pub - at_clean < 500);

        bexpect("[9] the peer-count mirror is stored after every m_peers insert/erase",
                count_of(src, "m_peer_count.store(m_peers.size(), std::memory_order_relaxed);") == 4);
        bexpect("[9] the elector reads the mirror, not m_peers",
                elect.find("m_peer_count.load(std::memory_order_relaxed)") != std::string::npos
                    && elect.find("m_peers.") == std::string::npos);

        const std::string adv = function_body(src, "uint256 NodeImpl::advertised_best_share()");
        const auto at_lock = adv.find("std::shared_lock<std::shared_mutex> lock(m_tracker_mutex, std::defer_lock);");
        const auto at_try = adv.find(
            "if (!is_compute_thread() && !lock.try_lock())\n        return published_best_share();", at_lock);
        bexpect("[10] advertised_best_share() takes the shared lock without waiting; busy: the published best share",
                at_lock != std::string::npos && at_try != std::string::npos);
        bexpect("[10] it reads m_best_share_hash and m_chain only past the lock",
                at_try != std::string::npos
                    && adv.find("m_best_share_hash") != std::string::npos && adv.find("m_best_share_hash") > at_try
                    && adv.find("m_chain") != std::string::npos && adv.find("m_chain") > at_try);
    }
    return g_bfail;
}
