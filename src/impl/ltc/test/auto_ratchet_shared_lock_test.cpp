// SPDX-License-Identifier: AGPL-3.0-or-later
// ltc_auto_ratchet_shared_lock_test: AutoRatchet::get_share_version called by
// several threads at once, each under a shared lock on the tracker, as the
// node calls it (ref_hash_fn on the IO thread and pplns_fn on the PPLNS
// pre-compute thread both take read_tracker(), a shared lock).
//
// A case for ThreadSanitizer: the functional checks are that every call
// returns one of the pairs the state allows and that the end state is the one
// a single caller reaches. Whether the ratchet's own members are written by
// two readers at once is what a ThreadSanitizer build reports.
//
//   VOTING, window too short: the explain-line bookkeeping (log_voting_block).
//   VOTING -> ACTIVATED: the transition and the ACTIVATED confirm counters.
//   CONFIRMED (from a state file): the read-only path, the control.

#include <gtest/gtest.h>

#include <impl/ltc/auto_ratchet.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_tracker.hpp>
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

// READERS threads, each taking a shared lock per call (as read_tracker()
// does), call get_share_version CALLS_PER_READER times on the same tip.
// Returns the distinct pairs returned.
std::set<std::pair<int64_t, int64_t>> call_from_readers(
    AutoRatchet& ar, ltc::ShareTracker& tracker, const uint256& tip)
{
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
    ltc::ShareTracker tracker;
    const uint256 tip = build_chain(tracker, 400, 2, 2);   // full window, 100%, two origins
    AutoRatchet ar("", TARGET_VERSION);

    const auto pairs = call_from_readers(ar, tracker, tip);

    // The first evaluation activates; every call returns the target pair
    // after it. A call that ran before the transition returns the voting pair.
    for (const auto& p : pairs) {
        EXPECT_TRUE(p == std::make_pair(TARGET_VERSION, TARGET_VERSION) ||
                    p == std::make_pair(TARGET_VERSION - 1, TARGET_VERSION))
            << p.first << "/" << p.second;
    }
    EXPECT_EQ(ar.state(), RatchetState::ACTIVATED);
}

TEST_F(LtcRatchetSharedLock, AConfirmedRatchetFromFourReaders)
{
    const auto dir = std::filesystem::temp_directory_path() /
                     ("c2pool_ltc_ratchet_shared_lock_" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    const auto state_file = dir / "ratchet.json";
    {
        std::ofstream f(state_file);
        f << R"({"state":"confirmed","confirm_count":1})";
    }

    {
        ltc::ShareTracker tracker;
        const uint256 tip = build_chain(tracker, 400, 2, 3);
        AutoRatchet ar(state_file.string(), TARGET_VERSION);
        ASSERT_EQ(ar.state(), RatchetState::CONFIRMED);

        const auto pairs = call_from_readers(ar, tracker, tip);

        const std::set<std::pair<int64_t, int64_t>> confirmed{{TARGET_VERSION, TARGET_VERSION}};
        EXPECT_EQ(pairs, confirmed);
        EXPECT_EQ(ar.state(), RatchetState::CONFIRMED);
    }
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

} // namespace
