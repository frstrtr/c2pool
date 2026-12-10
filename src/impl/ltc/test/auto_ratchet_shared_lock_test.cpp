// SPDX-License-Identifier: AGPL-3.0-or-later
// ltc_auto_ratchet_shared_lock_test: AutoRatchet::get_share_version called by
// several threads at once, each under a shared lock on the tracker, as the
// node calls it (ref_hash_fn on the IO thread and pplns_fn on the PPLNS
// pre-compute thread both take read_tracker(), a shared lock). The ratchet
// state is read and updated under the ratchet's own mutex.
//
//   VOTING, window too short: the explain-line bookkeeping (log_voting_block).
//   VOTING -> ACTIVATED: one transition, every call returns the target pair,
//     the state file is written once.
//   ACTIVATED: new shares are counted once however many readers see them at
//     one height, and equal to a single caller's count.
//   CONFIRMED (from a state file): the read-only path, the control.
// Under ThreadSanitizer every case runs with 0 reports.

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <impl/ltc/auto_ratchet.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_tracker.hpp>
#include <core/log.hpp>
#include <core/uint256.hpp>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <unistd.h>

using ltc::AutoRatchet;
using ltc::RatchetState;

namespace {

constexpr int64_t TARGET_VERSION = 36;
constexpr int READERS = 4;
constexpr int CALLS_PER_READER = 200;

uint256 hx(const std::string& tail)
{
    uint256 v;
    v.SetHex(std::string(64 - tail.size(), '0') + tail);
    return v;
}

// count shares, all voting TARGET_VERSION, YES-votes spread over `origins`
// distinct non-local peers. Returns the tip.
uint256 build_chain(ltc::ShareTracker& tracker, int32_t count, int origins, size_t salt)
{
    uint256 prev;
    prev.SetNull();
    for (int32_t i = 0; i < count; ++i) {
        char buf[24];
        std::snprintf(buf, sizeof(buf), "%zx",
                      static_cast<size_t>((salt << 20) + 0x7100 + static_cast<size_t>(i)));
        const uint256 h = hx(buf);
        auto* sh = new ltc::MergedMiningShare();
        sh->m_hash = h;
        if (i == 0) sh->m_prev_hash.SetNull(); else sh->m_prev_hash = prev;
        sh->m_desired_version = static_cast<uint64_t>(TARGET_VERSION);
        sh->m_bits     = 0x1e0ffff0;
        sh->m_max_bits = 0x1e0ffff0;
        sh->peer_addr = NetService{"203.0.113." + std::to_string(7 + (i % origins)), 9333};
        ltc::ShareType st;
        st = sh;
        tracker.add(st);
        prev = h;
    }
    return prev;
}

// `count` more shares on `tip`, as build_chain makes them, numbered from `first`.
uint256 extend_chain(ltc::ShareTracker& tracker, const uint256& tip, int32_t first,
                     int32_t count, int origins, size_t salt)
{
    uint256 prev = tip;
    for (int32_t i = first; i < first + count; ++i) {
        char buf[24];
        std::snprintf(buf, sizeof(buf), "%zx",
                      static_cast<size_t>((salt << 20) + 0x7100 + static_cast<size_t>(i)));
        const uint256 h = hx(buf);
        auto* sh = new ltc::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = prev;
        sh->m_desired_version = static_cast<uint64_t>(TARGET_VERSION);
        sh->m_bits     = 0x1e0ffff0;
        sh->m_max_bits = 0x1e0ffff0;
        sh->peer_addr = NetService{"203.0.113." + std::to_string(7 + (i % origins)), 9333};
        ltc::ShareType st;
        st = sh;
        tracker.add(st);
        prev = h;
    }
    return prev;
}

struct TempDir {
    std::filesystem::path path;
    explicit TempDir(const std::string& tag)
        : path(std::filesystem::temp_directory_path() /
               ("c2pool_ltc_ratchet_shared_lock_" + tag + "_" + std::to_string(::getpid())))
    {
        std::filesystem::create_directories(path);
    }
    ~TempDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

// READERS threads, each taking a shared lock per call (as read_tracker()
// does), call get_share_version CALLS_PER_READER times on the same tip.
// Returns the distinct pairs returned.
std::set<std::pair<int64_t, int64_t>> call_from_readers(
    AutoRatchet& ar, ltc::ShareTracker& tracker, const uint256& tip)
{
    // The process-wide logger and logging core are created on first use. The
    // node writes log lines on its main thread before any of these threads
    // start; one line here does the same, so the readers' first log lines do
    // not run that set-up, which ThreadSanitizer cannot see into.
    LOG_INFO << "[test] " << READERS << " readers on one ratchet";
    std::shared_mutex tracker_mutex;
    std::atomic<bool> go{false};
    std::vector<std::vector<std::pair<int64_t, int64_t>>> got(READERS);
    std::vector<std::thread> readers;
    for (int r = 0; r < READERS; ++r) {
        readers.emplace_back([&, r] {
            while (!go.load(std::memory_order_acquire))
                std::this_thread::yield();
            for (int c = 0; c < CALLS_PER_READER; ++c) {
                std::shared_lock<std::shared_mutex> lock(tracker_mutex);
                got[r].push_back(ar.get_share_version(tracker, tip));
            }
        });
    }
    go.store(true, std::memory_order_release);
    for (auto& t : readers)
        t.join();
    std::set<std::pair<int64_t, int64_t>> distinct;
    for (const auto& v : got)
        distinct.insert(v.begin(), v.end());
    return distinct;
}

class LtcRatchetSharedLock : public ::testing::Test
{
protected:
    void SetUp() override
    {
        saved_testnet_ = ltc::PoolConfig::is_testnet;
        ltc::PoolConfig::is_testnet = true;   // chain_length 400
    }
    void TearDown() override { ltc::PoolConfig::is_testnet = saved_testnet_; }
    bool saved_testnet_ = false;
};

TEST_F(LtcRatchetSharedLock, ABlockedVotingWindowFromFourReaders)
{
    ltc::ShareTracker tracker;
    const uint256 tip = build_chain(tracker, 120, 2, 1);   // window 120/400
    AutoRatchet ar("", TARGET_VERSION);

    const auto pairs = call_from_readers(ar, tracker, tip);

    const std::set<std::pair<int64_t, int64_t>> voting{{TARGET_VERSION - 1, TARGET_VERSION}};
    EXPECT_EQ(pairs, voting);
    EXPECT_EQ(ar.state(), RatchetState::VOTING);
}

TEST_F(LtcRatchetSharedLock, AnActivatingWindowFromFourReaders)
{
    TempDir dir("activating");
    const auto state_file = dir.path / "ratchet.json";
    ltc::ShareTracker tracker;
    const uint256 tip = build_chain(tracker, 400, 2, 2);   // full window, 100%, two origins
    AutoRatchet ar(state_file.string(), TARGET_VERSION);
    ASSERT_EQ(ar.state(), RatchetState::VOTING);

    const auto pairs = call_from_readers(ar, tracker, tip);

    // One evaluation activates and returns the target pair; every later one
    // reads ACTIVATED.
    const std::set<std::pair<int64_t, int64_t>> activated{{TARGET_VERSION, TARGET_VERSION}};
    EXPECT_EQ(pairs, activated);
    EXPECT_EQ(ar.state(), RatchetState::ACTIVATED);
    EXPECT_EQ(ar.confirm_count(), 0);       // retroactive = max(0, 400 - 400)
    EXPECT_EQ(ar.save_count(), 1u);         // one transition, one write

    std::ifstream f(state_file);
    nlohmann::json j;
    f >> j;
    EXPECT_EQ(j.value("state", ""), "activated");
}

TEST_F(LtcRatchetSharedLock, NewSharesAreCountedOnceByFourReaders)
{
    ltc::ShareTracker tracker;
    uint256 tip = build_chain(tracker, 400, 2, 4);
    AutoRatchet ar("", TARGET_VERSION);
    AutoRatchet single("", TARGET_VERSION);     // the same calls from one caller
    ar.get_share_version(tracker, tip);
    single.get_share_version(tracker, tip);
    ASSERT_EQ(ar.state(), RatchetState::ACTIVATED);
    ASSERT_EQ(ar.confirm_count(), 0);

    int32_t next = 400, added = 0;
    for (int round = 0; round < 30; ++round) {
        const int32_t k = 1 + round % 3;
        tip = extend_chain(tracker, tip, next, k, 2, 4);
        next += k;
        added += k;
        call_from_readers(ar, tracker, tip);
        single.get_share_version(tracker, tip);
        ASSERT_EQ(ar.confirm_count(), single.confirm_count()) << "round " << round;
        ASSERT_EQ(ar.confirm_count(), added) << "round " << round;
    }
    EXPECT_EQ(ar.state(), RatchetState::ACTIVATED);
}

TEST_F(LtcRatchetSharedLock, AConfirmedRatchetFromFourReaders)
{
    TempDir dir("confirmed");
    const auto state_file = dir.path / "ratchet.json";
    {
        std::ofstream f(state_file);
        f << R"({"state":"confirmed","confirm_count":1})";
    }

    ltc::ShareTracker tracker;
    const uint256 tip = build_chain(tracker, 400, 2, 3);
    AutoRatchet ar(state_file.string(), TARGET_VERSION);
    ASSERT_EQ(ar.state(), RatchetState::CONFIRMED);

    const auto pairs = call_from_readers(ar, tracker, tip);

    const std::set<std::pair<int64_t, int64_t>> confirmed{{TARGET_VERSION, TARGET_VERSION}};
    EXPECT_EQ(pairs, confirmed);
    EXPECT_EQ(ar.state(), RatchetState::CONFIRMED);
    EXPECT_EQ(ar.save_count(), 0u);
}

} // namespace
