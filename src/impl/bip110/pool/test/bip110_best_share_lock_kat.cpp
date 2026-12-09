// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// NodeImpl::best_share_hash() keeps the tracker's reader discipline.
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
//   [4] readers on three threads against a compute thread adding verified
//       shares and moving the best share only see null or a share already
//       added, and end on its last best share (run under TSan as well);
//   [5] source: best_share_hash() takes the shared lock without waiting and
//       serves published_best_share() when busy; the think-only branch of
//       run_think publishes its decision; the elector's log counters are
//       atomic (readers elect concurrently under the shared lock);
//   [6] a loaded chain: the constructor publishes its best share right after
//       load_persisted_shares(), so a reader while the first think() holds
//       the lock gets the loaded head (source pin + the step run directly).
//
// Rides bip110_peer_info_snapshot_kat (BIP110_POOL_NODE_SRC); its main() calls
// run_bip110_best_share_lock_checks().
// ---------------------------------------------------------------------------

#include "../node.hpp"
#include "../share.hpp"

#include <core/uint256.hpp>

#include <boost/log/core.hpp>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>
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

    void add(const uint256& hash, const uint256& prev, bool verified = true)
    {
        auto* s = new bip110::pool::MergedMiningShare(hash, prev);
        m_tracker.chain.add(s);
        if (verified)
            m_tracker.verified.add(m_tracker.chain.get_share(hash));
    }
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
        std::atomic<uint64_t> added{1};
        std::atomic<bool> done{false};
        std::atomic<int> bad{0};
        std::thread compute([&] {
            for (uint64_t i = 2; i <= kShares; ++i) {
                std::unique_lock<std::shared_mutex> lk(node.tracker_mutex());
                node.add(H(i), H(i - 1));
                node.m_best_share_hash = H(i);
                node.publish_snapshot();
                added = i;
            }
            done = true;
        });
        std::vector<std::thread> readers;
        for (int r = 0; r < 3; ++r)
            readers.emplace_back([&] {
                while (!done.load()) {
                    const uint256 b = node.best_share_hash();
                    const uint64_t seen = added.load();
                    if (!b.IsNull() && (b.GetLow64() < 1 || b.GetLow64() > seen + 1))
                        ++bad;
                }
            });
        compute.join();
        for (auto& t : readers)
            t.join();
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
        const auto at_think = src.find("m_best_share_hash = result.best;\n            }\n");
        const auto at_pub = src.find("(void)best_share_hash_and_publish();", at_think);
        bexpect("[5] run_think's think-only branch publishes its decision",
                at_think != std::string::npos && at_pub != std::string::npos && at_pub - at_think < 400);
    }
    return g_bfail;
}
