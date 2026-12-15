// SPDX-License-Identifier: AGPL-3.0-or-later
//
// AutoRatchet state file and the distinct-origin rule (#920): every save
// writes "min_distinct_origins": 2. A file without it, or with a lower bar,
// was written before the rule: its ACTIVATED loads as VOTING with the
// activation and the count cleared, its CONFIRMED is kept. A file is read
// whole or not at all.
//
//   EverySaveWritesTheMarker              VOTING -> ACTIVATED -> CONFIRMED and
//                                         ACTIVATED -> VOTING: each write
//                                         carries the marker
//   AnUnmarkedActivatedFileLoadsAsVoting  no marker, or a bar of 1: VOTING,
//                                         count 0; the next activation counts
//                                         afresh and writes the marker
//   AnUnmarkedConfirmedFileStaysConfirmed CONFIRMED kept with or without the
//                                         marker; a marked ACTIVATED is kept
//   ABadFileLoadsNothing                  a field of the wrong type (count,
//                                         marker, state) or a cut file: VOTING
//                                         with every field 0
//
// Testnet ratio: CHAIN_LENGTH 400, CONFIRMED after 2 * 400 counted shares.
// Folded into the existing allowlisted `share_test` target.

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <impl/ltc/auto_ratchet.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_tracker.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

#include <unistd.h>

using ltc::AutoRatchet;
using ltc::RatchetState;

namespace {

constexpr int64_t TARGET = 36;

uint256 hx(size_t n)
{
    char buf[24];
    std::snprintf(buf, sizeof buf, "%zx", n);
    uint256 v;
    v.SetHex(std::string(64 - std::string(buf).size(), '0') + buf);
    return v;
}

// `count` shares on `tip` (null: a new chain), numbered from `first`, voting
// `vote`, from two non-local peers in turn. Returns the new tip.
uint256 grow(ltc::ShareTracker& tracker, uint256 tip, int32_t first, int32_t count,
             int64_t vote, size_t salt)
{
    for (int32_t i = first; i < first + count; ++i) {
        const uint256 h = hx((salt << 24) + 0x920000 + static_cast<size_t>(i));
        auto* sh = new ltc::MergedMiningShare();
        sh->m_hash = h;
        sh->m_prev_hash = tip;
        sh->m_desired_version = static_cast<uint64_t>(vote);
        sh->m_bits = 0x1e0ffff0;
        sh->m_max_bits = 0x1e0ffff0;
        sh->peer_addr = NetService{"198.51.100." + std::to_string(20 + (i % 2)), 9333};
        ltc::ShareType st;
        st = sh;
        tracker.add(st);
        tip = h;
    }
    return tip;
}

nlohmann::json read_json(const std::filesystem::path& p)
{
    std::ifstream f(p);
    nlohmann::json j;
    f >> j;
    return j;
}

void write_text(const std::filesystem::path& p, const std::string& text)
{
    std::ofstream f(p, std::ios::trunc);
    f << text;
}

class LtcRatchetStateFile : public ::testing::Test
{
protected:
    void SetUp() override
    {
        saved_testnet_ = ltc::PoolConfig::is_testnet;
        ltc::PoolConfig::is_testnet = true;   // chain_length 400
        const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
        dir_ = std::filesystem::temp_directory_path() /
               ("c2pool_ltc_ratchet_state_file_" + std::string(info->name()) + "_" +
                std::to_string(::getpid()));
        std::filesystem::create_directories(dir_);
    }
    void TearDown() override
    {
        ltc::PoolConfig::is_testnet = saved_testnet_;
        std::error_code ec;
        std::filesystem::remove_all(dir_, ec);
    }
    std::filesystem::path file(const std::string& name) const { return dir_ / name; }

    bool saved_testnet_ = false;
    std::filesystem::path dir_;
};

TEST_F(LtcRatchetStateFile, EverySaveWritesTheMarker)
{
    ASSERT_EQ(AutoRatchet::MIN_DISTINCT_ORIGINS, 2);
    {
        // 1199 YES shares: the first call activates with 799 retroactive
        // shares; one share more confirms.
        const auto path = file("up.json");
        ltc::ShareTracker tracker;
        uint256 tip = grow(tracker, uint256(), 0, 1199, TARGET, 1);
        AutoRatchet ar(path.string(), TARGET);
        ar.get_share_version(tracker, tip);
        ASSERT_EQ(ar.state(), RatchetState::ACTIVATED);
        ASSERT_EQ(ar.save_count(), 1u);
        auto j = read_json(path);
        EXPECT_EQ(j.value("state", ""), "activated");
        EXPECT_EQ(j.value("min_distinct_origins", 0), 2);

        tip = grow(tracker, tip, 1199, 1, TARGET, 1);
        ar.get_share_version(tracker, tip);
        ASSERT_EQ(ar.state(), RatchetState::CONFIRMED);
        ASSERT_EQ(ar.save_count(), 2u);
        j = read_json(path);
        EXPECT_EQ(j.value("state", ""), "confirmed");
        EXPECT_EQ(j.value("min_distinct_origins", 0), 2);
    }
    {
        // ACTIVATED, then a full window of NO votes: back to VOTING.
        const auto path = file("down.json");
        ltc::ShareTracker tracker;
        uint256 tip = grow(tracker, uint256(), 0, 400, TARGET, 2);
        AutoRatchet ar(path.string(), TARGET);
        ar.get_share_version(tracker, tip);
        ASSERT_EQ(ar.state(), RatchetState::ACTIVATED);
        tip = grow(tracker, tip, 400, 400, TARGET - 1, 2);
        ar.get_share_version(tracker, tip);
        ASSERT_EQ(ar.state(), RatchetState::VOTING);
        ASSERT_EQ(ar.save_count(), 2u);
        const auto j = read_json(path);
        EXPECT_EQ(j.value("state", ""), "voting");
        EXPECT_EQ(j.value("min_distinct_origins", 0), 2);
    }
}

TEST_F(LtcRatchetStateFile, AnUnmarkedActivatedFileLoadsAsVoting)
{
    const auto path = file("pre.json");
    for (const std::string marker : {"", R"(,"min_distinct_origins":1)"}) {
        write_text(path, R"({"state":"activated","activated_at":1700000000,"activated_height":400,)"
                         R"("confirmed_at":0,"confirm_count":37,"target_version":36)" + marker + "}");
        AutoRatchet ar(path.string(), TARGET);
        EXPECT_EQ(ar.state(), RatchetState::VOTING) << marker;
        EXPECT_EQ(ar.confirm_count(), 0) << marker;
        EXPECT_TRUE(ar.discarded_pre_origin_state()) << marker;
        EXPECT_EQ(ar.save_count(), 0u) << marker;   // loading writes nothing
    }

    // A two-origin window activates again: the count starts from this
    // activation (400 shares: 0 retroactive), not from the file's 37, and the
    // file gets the marker.
    ltc::ShareTracker tracker;
    const uint256 tip = grow(tracker, uint256(), 0, 400, TARGET, 3);
    AutoRatchet ar(path.string(), TARGET);
    ar.get_share_version(tracker, tip);
    EXPECT_EQ(ar.state(), RatchetState::ACTIVATED);
    EXPECT_EQ(ar.confirm_count(), 0);
    const auto j = read_json(path);
    EXPECT_EQ(j.value("min_distinct_origins", 0), 2);

    AutoRatchet again(path.string(), TARGET);   // the marked file: kept
    EXPECT_EQ(again.state(), RatchetState::ACTIVATED);
    EXPECT_FALSE(again.discarded_pre_origin_state());
}

TEST_F(LtcRatchetStateFile, AnUnmarkedConfirmedFileStaysConfirmed)
{
    const auto path = file("confirmed.json");
    for (const std::string marker : {"", R"(,"min_distinct_origins":2)"}) {
        write_text(path, R"({"state":"confirmed","activated_at":1700000000,"activated_height":400,)"
                         R"("confirmed_at":1700100000,"confirm_count":812,"target_version":36)" + marker + "}");
        AutoRatchet ar(path.string(), TARGET);
        EXPECT_EQ(ar.state(), RatchetState::CONFIRMED) << marker;
        EXPECT_EQ(ar.confirm_count(), 812) << marker;
        EXPECT_FALSE(ar.discarded_pre_origin_state()) << marker;
        ltc::ShareTracker tracker;
        EXPECT_EQ(ar.get_share_version(tracker, uint256()),
                  (std::pair<int64_t, int64_t>{TARGET, TARGET})) << marker;
    }

    const auto marked = file("marked.json");
    write_text(marked, R"({"state":"activated","activated_at":1700000000,"activated_height":400,)"
                       R"("confirmed_at":0,"confirm_count":37,"target_version":36,"min_distinct_origins":2})");
    AutoRatchet ar(marked.string(), TARGET);
    EXPECT_EQ(ar.state(), RatchetState::ACTIVATED);
    EXPECT_EQ(ar.confirm_count(), 37);
    EXPECT_FALSE(ar.discarded_pre_origin_state());
}

TEST_F(LtcRatchetStateFile, ABadFileLoadsNothing)
{
    const auto path = file("bad.json");
    const std::string head =
        R"({"state":"activated","activated_at":1700000000,"activated_height":400,"confirmed_at":0,)";
    for (const std::string text : {
             head + R"("confirm_count":"37","target_version":36,"min_distinct_origins":2})",
             head + R"("confirm_count":37,"target_version":36,"min_distinct_origins":"2"})",
             std::string(R"({"state":7,"confirm_count":37,"min_distinct_origins":2})"),
             std::string(R"({"state":"confirmed","confirm_count":812,"confirmed_at":"x"})"),
             head + R"("confirm_count":37,"target_vers)"}) {
        write_text(path, text);
        AutoRatchet ar(path.string(), TARGET);
        EXPECT_EQ(ar.state(), RatchetState::VOTING) << text;
        EXPECT_EQ(ar.confirm_count(), 0) << text;
        EXPECT_FALSE(ar.discarded_pre_origin_state()) << text;

        // Nothing of the file survives: a full window activates afresh.
        ltc::ShareTracker tracker;
        const uint256 tip = grow(tracker, uint256(), 0, 400, TARGET, 4);
        ar.get_share_version(tracker, tip);
        EXPECT_EQ(ar.state(), RatchetState::ACTIVATED) << text;
        EXPECT_EQ(ar.confirm_count(), 0) << text;
    }
}

}  // namespace
