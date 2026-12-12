// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// DGB is held at V35 until a flag day (rides dgb_work_source_test).
//
// Operator decision (2026-11-27): the live DGB network is python V35 only
// (SUCCESSOR None: a V36 share "can't follow" a V35 one there), so c2pool-dgb
// must never switch to V36 by itself once its shares fill the ratchet's 95%
// window. dgb::DgbVersionPolicy: without --v36-ratchet the node mints V35 and
// votes 35 (as python does) and reads/writes no ratchet state; a persisted
// state file is ignored. With it, today's AutoRatchet, which since #920 also
// needs the YES-votes to come from two origins (auto_ratchet_origin.hpp) and
// does not honour a state file written before that rule.
// ---------------------------------------------------------------------------

#include <impl/dgb/auto_ratchet_wire.hpp>
#include <impl/dgb/config_pool.hpp>
#include <impl/dgb/params.hpp>
#include <impl/dgb/share.hpp>
#include <impl/dgb/share_check.hpp>
#include <impl/dgb/share_tracker.hpp>

#include "ratchet_test_node.hpp"

#include <core/netaddress.hpp>
#include <core/uint256.hpp>

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

#ifndef DGB_MAIN_SRC
#error "DGB_MAIN_SRC (path of src/c2pool/main_dgb.cpp) is not defined"
#endif

namespace {

// A genesis-rooted chain of `n` V35 shares, every one voting 36: c2pool-only
// mining after python left, the state the ratchet would activate on. With
// `peer` set, every other share came from that peer, stamped after now (a
// second origin, #920).
struct VotingChain {
    dgb::ShareTracker tracker;
    uint256 tip;
    explicit VotingChain(int n, const NetService* peer = nullptr)
    {
        const uint32_t live = static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count() + 3600);
        uint256 prev;
        for (int i = 0; i < n; ++i) {
            auto* s = new dgb::PaddingBugfixShare();
            uint256 h;
            h.SetHex(std::to_string(1000000 + i));
            s->m_hash = h;
            s->m_prev_hash = prev;
            s->m_desired_version = 36;
            s->m_bits = 0x1e0fffff;
            s->m_max_bits = 0x1e0fffff;
            s->m_timestamp = 1790000000u + 15u * static_cast<uint32_t>(i);
            s->m_absheight = static_cast<uint32_t>(i + 1);
            if (peer && i % 2) {
                s->peer_addr = *peer;
                s->m_timestamp = live + 15u * static_cast<uint32_t>(i);
            }
            prev = h;
            tip = h;
            dgb::ShareType st;
            st = s;
            tracker.add(st);
        }
    }
};

std::string tmp_path(const char* tag)
{
    return std::string("/tmp/dgb_v35_hold_") + tag + "_" + std::to_string(::getpid()) + ".json";
}

std::string read_all(const std::string& p)
{
    std::ifstream f(p);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

void write_confirmed(const std::string& path, bool origin_marker)
{
    nlohmann::json j;
    if (origin_marker)
        j["min_distinct_origins"] = 2;
    j["state"] = "confirmed";
    j["activated_at"] = 1;
    j["activated_height"] = 2;
    j["confirmed_at"] = 3;
    j["confirm_count"] = 4;
    std::ofstream(path) << j.dump(2);
}

} // namespace

TEST(DgbV35Hold, FullWindowOfV36VotesStaysV35WhileTheRatchetIsOff)
{
    const int n = static_cast<int>(dgb::PoolConfig::chain_length()) + 20;
    VotingChain c(n);
    ASSERT_GE(c.tracker.chain.get_height(c.tip), static_cast<int32_t>(dgb::PoolConfig::chain_length()));

    const std::string path = tmp_path("off");
    std::remove(path.c_str());
    dgb::DgbVersionPolicy held(/*v36_ratchet=*/false, path);
    EXPECT_FALSE(held.ratchet_enabled());
    for (int i = 0; i < 3; ++i) {
        const auto [mint, vote] = dgb_test::step_with_best(held, c.tracker, c.tip);
        EXPECT_EQ(mint, 35) << "c2pool-dgb switched to V36 by itself";
        EXPECT_EQ(vote, 35) << "a held node votes as python does";
    }
    EXPECT_FALSE(std::filesystem::exists(path)) << "a held node wrote ratchet state";

    // Opt-in: the same window is this node's own votes alone, one origin
    // (#920), so the ratchet keeps voting and minting V35.
    const std::string on_path = tmp_path("on");
    std::remove(on_path.c_str());
    dgb::DgbVersionPolicy on(/*v36_ratchet=*/true, on_path);
    ASSERT_TRUE(on.ratchet_enabled());
    const auto [mint, vote] = dgb_test::step_with_best(on, c.tracker, c.tip);
    EXPECT_EQ(mint, 35) << "a lone node's own votes activated V36";
    EXPECT_EQ(vote, 36);
    std::remove(on_path.c_str());

    // Opt-in with a peer voting 36 too: two origins activate V36.
    const NetService peer{"203.0.113.7", 5024};
    VotingChain two(n, &peer);
    dgb::DgbVersionPolicy on2(/*v36_ratchet=*/true, on_path);
    const auto [mint2, vote2] = dgb_test::step_with_best(on2, two.tracker, two.tip);
    EXPECT_EQ(mint2, 36);
    EXPECT_EQ(vote2, 36);
    std::remove(on_path.c_str());
}

TEST(DgbV35Hold, PersistedRatchetStateIsIgnoredWhileOff)
{
    VotingChain c(10);
    const std::string path = tmp_path("persisted");
    write_confirmed(path, /*origin_marker=*/true);
    const std::string before = read_all(path);

    dgb::DgbVersionPolicy held(false, path);
    EXPECT_TRUE(held.stale_state_file_ignored());
    const auto [mint, vote] = dgb_test::step_with_best(held, c.tracker, c.tip);
    EXPECT_EQ(mint, 35) << "a persisted CONFIRMED state was honoured while the ratchet is off";
    EXPECT_EQ(vote, 35);
    EXPECT_EQ(read_all(path), before) << "the persisted state was rewritten";

    // Opt-in honours a state file the distinct-origin rule wrote, as before.
    dgb::DgbVersionPolicy on(true, path);
    EXPECT_FALSE(on.stale_state_file_ignored());
    const auto [m2, v2] = dgb_test::step_with_best(on, c.tracker, c.tip);
    EXPECT_EQ(m2, 36);
    EXPECT_EQ(v2, 36);

    // A file written before the rule (no marker) is not honoured (#920): the
    // ratchet starts in VOTING.
    write_confirmed(path, /*origin_marker=*/false);
    dgb::DgbVersionPolicy old(true, path);
    const auto [m3, v3] = dgb_test::step_with_best(old, c.tracker, c.tip);
    EXPECT_EQ(m3, 35);
    EXPECT_EQ(v3, 36);
    std::remove(path.c_str());
}

// main_dgb asks the policy (not the ratchet) and builds it from the opt-in.
TEST(DgbV35Hold, MainDgbUsesThePolicy)
{
    std::ifstream f(DGB_MAIN_SRC);
    ASSERT_TRUE(f.good()) << DGB_MAIN_SRC;
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    EXPECT_NE(src.find("std::make_shared<dgb::DgbVersionPolicy>(v36_ratchet, ratchet_path)"), std::string::npos);
    EXPECT_NE(src.find("dgb_versions->step_at_best(p2p_node, guard)"), std::string::npos);
    EXPECT_EQ(src.find("std::make_shared<dgb::AutoRatchet>("), std::string::npos)
        << "main_dgb builds a ratchet outside the policy";
    EXPECT_NE(src.find("\"--v36-ratchet\""), std::string::npos);
}

// While held at V35, a V36 share (which the python V35
// network cannot load) is refused at share_init_verify; with the opt-in it is
// judged as before. main_dgb sets the flag before any share is loaded.
TEST(DgbV35Hold, V36SharesAreRefusedWhileHeld)
{
    const auto params = dgb::make_coin_params(false);
    dgb::MergedMiningShare s;
    s.m_coinbase.m_data = {0x03, 0x01, 0x02, 0x03};
    auto reason = [&]() -> std::string {
        try {
            dgb::share_init_verify(s, params, /*check_pow=*/false);
        } catch (const std::exception& e) {
            return e.what();
        }
        return {};
    };
    dgb::v36_shares_accepted_flag().store(false);
    EXPECT_FALSE(dgb::v36_shares_accepted());
    EXPECT_NE(reason().find("held at V35"), std::string::npos) << reason();
    // With the opt-in the share goes on to the rest of the checks (not run on
    // this empty share here).
    dgb::v36_shares_accepted_flag().store(true);
    EXPECT_TRUE(dgb::v36_shares_accepted());

    std::ifstream f(DGB_MAIN_SRC);
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    const auto set = src.find("dgb::v36_shares_accepted_flag().store(v36_ratchet);");
    ASSERT_NE(set, std::string::npos);
    const auto sig = src.find("bool v36_ratchet = false,");   // run_node's parameter
    ASSERT_NE(sig, std::string::npos);
    EXPECT_GT(set, sig);
    EXPECT_LT(set, src.find("io::io_context ioc;", sig)) << "the flag must be set at the start of run_node";
}
