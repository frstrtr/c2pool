// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// run_think()'s IO phase reads the verified chain only through the counts its
// compute phase took under the tracker lock.
//
// The IO phase runs with no lock held. A stratum mint (create_local_share /
// notify_local_share on the HTTP thread) adds a verified share under the
// exclusive lock while that phase runs, so the phase must not read the live
// tracker. The cases:
//   - A share verified after the compute phase released the lock is seen by
//     the next cycle: the epilogue acts on the counts it was handed.
//   - A mint on another thread while the epilogue runs races nothing (a case
//     for a manual ThreadSanitizer build; CI builds share_test without it).
//   - The IO phase's source names no tracker member and not the chain pointer.
//
// Folded into the EXISTING allowlisted `share_test` target (the #769 trap).
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <ctime>
#include <fstream>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <thread>

#include <boost/asio.hpp>
#include <boost/log/core.hpp>

#include <core/uint256.hpp>
#include <impl/ltc/node.hpp>
#include <impl/ltc/share.hpp>

#include "think_pipeline_settle.hpp"

namespace {

using ltc_test::settle;

uint256 H(uint64_t n) { return uint256(0x200000 + n); }

constexpr uint32_t kBits      = 0x1e0fffff;
constexpr uint32_t kBlockBits = 0x1b0fffff;

struct QuietLog {
    bool was;
    QuietLog() : was(boost::log::core::get()->get_logging_enabled())
    {
        boost::log::core::get()->set_logging_enabled(false);
    }
    ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
};

// The default ltc::NodeImpl ctor opens no LevelDB and starts no timers; the
// io_context is the test's, so a cycle's epilogue runs when the test says.
struct CountsNode : public ltc::NodeImpl
{
    explicit CountsNode(boost::asio::io_context& ioc) : ltc::NodeImpl()
    {
        m_chain = &m_tracker.chain;
        m_context = &ioc;
    }

    void handle(std::unique_ptr<RawMessage>, const NetService&) override {}

    using ltc::NodeImpl::m_think_running;
    using ltc::NodeImpl::m_clean_running;
    using ltc::NodeImpl::m_verified_was_empty;
    using ltc::NodeImpl::m_readvert_timer;

    /// A verified share on `prev`, as a mint adds it (caller holds the lock).
    void add_verified(const uint256& h, const uint256& prev)
    {
        const auto now = static_cast<uint32_t>(std::time(nullptr));
        auto* sh = new ltc::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = 36;
        sh->m_bits = kBits;
        sh->m_max_bits = kBits;
        sh->m_timestamp = now;
        sh->m_min_header.m_bits = kBlockBits;
        sh->m_min_header.m_timestamp = now;
        ltc::ShareType st;
        st = sh;
        m_tracker.add(st);
        m_tracker.chain.get_index(h)->time_seen = now;
        m_tracker.verified.add(m_tracker.chain.get_share(h));
    }

    void drop_verified(const uint256& h)
    {
        m_tracker.verified.remove(h, /*owns_data=*/false);   // the chain owns it
        m_tracker.chain.remove(h);
    }
};

// Wait (bounded) until `pred` holds, without running the io_context.
template <typename Pred>
bool wait_for(Pred pred)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (!pred()) {
        if (std::chrono::steady_clock::now() > deadline)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}

// The compute phase is held in the locked-best hook (tracker lock held) until
// `go`; then the mint thread, already waiting for the lock, takes it as soon as
// the compute phase lets go of it.
struct HeldCycle {
    std::atomic<int> decided{0};
    std::atomic<bool> go{false};

    // Declared after the node: a test that returns early lets a held cycle
    // go before the node is destroyed.
    struct Release {
        HeldCycle& cycle;
        ~Release() { cycle.go = true; }
    };

    void arm(CountsNode& node)
    {
        node.set_locked_best_hook([this](ltc::ShareTracker&, const uint256&) {
            decided.fetch_add(1);
            (void)wait_for([this] { return go.load(); });
        });
    }
};

std::string slurp(const char* path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

} // namespace

// The verified chain is empty when the compute phase counts it; a share is
// verified on another thread after the lock is released and before the
// epilogue runs. The epilogue acts on the empty count; the next cycle sees the
// share and schedules the re-advert.
TEST(LtcIoPhaseVerifiedCounts, TheEpilogueActsOnTheCountsTakenUnderTheLock)
{
    QuietLog quiet;
    HeldCycle held;   // outlives the node: its hook reads it
    boost::asio::io_context ioc;
    auto node = std::make_unique<CountsNode>(ioc);
    HeldCycle::Release release{held};
    held.arm(*node);

    node->run_think();
    ASSERT_TRUE(wait_for([&] { return held.decided.load() >= 1; })) << "cycle 1 never decided";
    std::thread mint([&] {
        std::unique_lock<std::shared_mutex> lk(node->tracker_mutex());
        node->add_verified(H(1), uint256());
    });
    held.go = true;
    mint.join();   // the epilogue has not run: nothing runs the io_context yet
    ASSERT_TRUE(node->m_think_running.load()) << "the epilogue must not have run yet";
    ASSERT_TRUE(settle(*node, ioc));

    EXPECT_TRUE(node->m_verified_was_empty)
        << "the epilogue read the live tracker, not the counts its compute phase took";
    EXPECT_EQ(node->m_readvert_timer, nullptr);

    node->run_think();
    ASSERT_TRUE(settle(*node, ioc));
    EXPECT_FALSE(node->m_verified_was_empty) << "the next cycle sees the minted share";
    EXPECT_NE(node->m_readvert_timer, nullptr) << "the re-advert is scheduled";
}

// A manual ThreadSanitizer run (without it the case passes either way; it
// keeps 5 rounds to stay cheap): each round the mint thread adds and removes a
// verified share under the exclusive lock while the test thread runs the
// cycle's epilogue (an empty chain, so the epilogue takes its no-best path).
// No happens-before orders the two, so a read of the live tracker in the
// epilogue is a reported race. Logging stays on: the no-best warning's
// operands are evaluated only when the record is written.
TEST(LtcIoPhaseVerifiedCounts, AMintWhileTheEpilogueRunsRacesNothing)
{
    HeldCycle held;
    boost::asio::io_context ioc;
    auto node = std::make_unique<CountsNode>(ioc);
    HeldCycle::Release release{held};
    held.arm(*node);

    for (int round = 0; round < 5; ++round) {
        held.go = false;
        node->run_think();
        ASSERT_TRUE(wait_for([&] { return held.decided.load() >= round + 1; }))
            << "cycle " << round << " never decided";
        std::thread mint([&] {
            std::unique_lock<std::shared_mutex> lk(node->tracker_mutex());
            node->add_verified(H(100 + round), uint256());
            node->drop_verified(H(100 + round));
        });
        held.go = true;
        const bool settled = static_cast<bool>(settle(*node, ioc));
        mint.join();
        ASSERT_TRUE(settled) << "round " << round;
    }
    EXPECT_TRUE(node->m_verified_was_empty) << "every mint was removed in the same hold";
}

// The IO phase (the epilogue run_think() posts to the io_context) names no
// tracker member and not the chain pointer: what it reads of the verified
// chain arrives in its captures.
TEST(LtcIoPhaseVerifiedCounts, TheIoPhaseReadsNoTrackerMember)
{
    const std::string src = slurp(C2POOL_IMPL_DIR "/ltc/node.cpp");
    ASSERT_FALSE(src.empty());
    const std::string from = "boost::asio::post(*m_context, [this, result = std::move(result),";
    const auto a = src.find(from);
    ASSERT_NE(a, std::string::npos);
    const auto b = src.find("\n      });", a);
    ASSERT_NE(b, std::string::npos);
    const std::string io_phase = src.substr(a, b - a);
    EXPECT_NE(io_phase.find("verified_counts"), std::string::npos);
    EXPECT_EQ(io_phase.find("m_tracker"), std::string::npos) << io_phase;
    EXPECT_EQ(io_phase.find("m_chain"), std::string::npos) << io_phase;
}
