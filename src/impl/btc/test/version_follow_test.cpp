// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Which share version may follow which on the BTC sharechain
// (version_follow.hpp): the successor table (17, 32, 33, 34 -> 35; 35 -> 36)
// and both history arms, for every (parent, share) pair of
// {17, 32, 33, 34, 35, 36}, then through share_check on a tracker.
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/uint256.hpp>
#include <impl/btc/config_pool.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/share_check.hpp>
#include <impl/btc/share_tracker.hpp>
#include <impl/btc/version_follow.hpp>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <string>

namespace {

const int64_t kVersions[6] = {17, 32, 33, 34, 35, 36};

// Rows: parent; columns: share, in kVersions order. P = ok, M = needs 60% of
// the window, R = can't follow, H = switch without enough history.
const char* const kWithHistory[6] = {
    "PRRRMR",   // 17
    "RPRRMR",   // 32
    "RRPRMR",   // 33
    "RRRPMR",   // 34
    "RRRRPM",   // 35
    "RRRRPP",   // 36
};
const char* const kWithoutHistory[6] = {
    "PPPPHP",   // 17
    "PPPPHP",   // 32
    "PPPPHP",   // 33
    "PPPPHP",   // 34
    "PPPPPH",   // 35
    "PPPPPP",   // 36
};

char code(btc::VersionFollow f)
{
    switch (f) {
    case btc::VersionFollow::Ok:            return 'P';
    case btc::VersionFollow::NeedsMajority: return 'M';
    case btc::VersionFollow::Refused:       return 'R';
    case btc::VersionFollow::NoHistory:     return 'H';
    }
    return '?';
}

using Weights = std::map<uint64_t, uint288>;

// verify_version_follow's message ("ok" when it returns) and how many times it
// read the window.
std::string verdict(int64_t parent, int64_t share, bool history, const Weights& window, int* reads = nullptr)
{
    try {
        btc::verify_version_follow(parent, share, history, [&] {
            if (reads)
                ++*reads;
            return window;
        });
    } catch (const std::exception& e) {
        return e.what();
    }
    return "ok";
}

} // namespace

TEST(BtcShareVersionFollow, TableWithHistory)
{
    for (int a = 0; a < 6; ++a)
        for (int b = 0; b < 6; ++b)
            EXPECT_EQ(code(btc::version_follow(kVersions[a], kVersions[b], true)), kWithHistory[a][b])
                << "V" << kVersions[b] << " after V" << kVersions[a];
}

TEST(BtcShareVersionFollow, TableWithoutHistory)
{
    for (int a = 0; a < 6; ++a)
        for (int b = 0; b < 6; ++b)
            EXPECT_EQ(code(btc::version_follow(kVersions[a], kVersions[b], false)), kWithoutHistory[a][b])
                << "V" << kVersions[b] << " after V" << kVersions[a];
}

TEST(BtcShareVersionFollow, Messages)
{
    const Weights all35{{35, uint288(100)}};
    EXPECT_EQ(verdict(35, 34, true, all35), "a V34 share can't follow a V35 share");
    EXPECT_EQ(verdict(33, 34, true, all35), "a V34 share can't follow a V33 share");
    EXPECT_EQ(verdict(36, 34, true, all35), "a V34 share can't follow a V36 share");
    EXPECT_EQ(verdict(33, 35, false, all35), "switch without enough history");
    EXPECT_EQ(verdict(35, 36, false, all35), "switch without enough history");
    EXPECT_EQ(verdict(33, 34, false, all35), "ok");
    EXPECT_EQ(verdict(36, 35, true, all35), "ok");
    EXPECT_EQ(verdict(36, 35, false, all35), "ok");
}

// A switch reads the window's weight desiring the share's own version, and
// needs floor(total * 60 / 100) of it.
TEST(BtcShareVersionFollow, SwitchNeedsSixtyPercentForTheSharesVersion)
{
    const std::string kLow = "switch without enough hash power upgraded";
    EXPECT_EQ(verdict(33, 35, true, {{35, uint288(60)}, {34, uint288(40)}}), "ok");
    EXPECT_EQ(verdict(33, 35, true, {{35, uint288(59)}, {34, uint288(41)}}), kLow);
    EXPECT_EQ(verdict(33, 35, true, {{34, uint288(100)}}), kLow);
    EXPECT_EQ(verdict(17, 35, true, {{35, uint288(4)}, {17, uint288(3)}}), "ok");   // floor(4.2) = 4
    EXPECT_EQ(verdict(17, 35, true, {{35, uint288(3)}, {17, uint288(4)}}), kLow);
    EXPECT_EQ(verdict(35, 36, true, {{36, uint288(60)}, {35, uint288(40)}}), "ok");
    EXPECT_EQ(verdict(35, 36, true, {{36, uint288(59)}, {35, uint288(41)}}), kLow);

    // The window is read for a switch with history only.
    int reads = 0;
    verdict(33, 35, true, {{35, uint288(1)}}, &reads);
    EXPECT_EQ(reads, 1);
    reads = 0;
    for (int a = 0; a < 6; ++a)
        for (int b = 0; b < 6; ++b) {
            if (kWithHistory[a][b] != 'M')
                verdict(kVersions[a], kVersions[b], true, {}, &reads);
            verdict(kVersions[a], kVersions[b], false, {}, &reads);
        }
    EXPECT_EQ(reads, 0);
}

// ---------------------------------------------------------------------------
// Through share_check, on a tracker with and without a full window.
// ---------------------------------------------------------------------------

namespace {

uint256 hash_of(uint32_t n)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%x", 0x5a000000u + n);
    uint256 v;
    v.SetHex(std::string(64 - std::strlen(buf), '0') + buf);
    return v;
}

template <typename S>
S* make(uint32_t n, const uint256& prev)
{
    auto* s = new S(hash_of(n), prev);
    s->m_bits = 0x1d00ffffu;
    s->m_max_bits = 0x1d00ffffu;
    s->m_min_header.m_bits = 0x1a00ffffu;
    s->m_subsidy = 625000000ULL;
    s->m_donation = 50;
    s->m_desired_version = 35;
    s->m_timestamp = 1700000000u + n;
    s->m_absheight = n;
    if constexpr (requires { s->m_address; }) {
        const std::string a = "16x4JVCsq3EsWvNY53hfQQ63kRSrXWSjnF";
        s->m_address.m_data.assign(a.begin(), a.end());
    }
    return s;
}

// A chain of `count` shares of type S, every one desiring V35; returns the tip.
template <typename S>
uint256 build(btc::ShareTracker& tracker, uint32_t count)
{
    uint256 prev = uint256::ZERO;
    for (uint32_t i = 0; i < count; ++i) {
        tracker.add(make<S>(i, prev));
        prev = hash_of(i);
    }
    return prev;
}

// The message share_check stops with ("" when it returns), for `share` on `prev`.
template <typename S>
std::string check_on(btc::ShareTracker& tracker, uint32_t n, const uint256& prev)
{
    std::unique_ptr<S> s(make<S>(n, prev));
    try {
        btc::share_check(*s, s->m_hash, uint256::ZERO, tracker);
    } catch (const std::exception& e) {
        return e.what();
    }
    return "";
}

bool version_refusal(const std::string& m)
{
    return m.find("can't follow") != std::string::npos || m.find("invalid version jump") != std::string::npos
        || m.find("switch without") != std::string::npos;
}

} // namespace

TEST(BtcShareVersionFollow, ShareCheckWithAFullWindow)
{
    btc::PoolConfig::is_testnet = false;
    const auto len = btc::PoolConfig::chain_length();
    {
        btc::ShareTracker tracker;
        const uint256 tip = build<btc::PaddingBugfixShare>(tracker, len);
        ASSERT_GE(tracker.chain.get_height(tip), static_cast<int32_t>(len));
        EXPECT_EQ(check_on<btc::SegwitMiningShare>(tracker, len + 10, tip), "a V34 share can't follow a V35 share");
        EXPECT_FALSE(version_refusal(check_on<btc::PaddingBugfixShare>(tracker, len + 11, tip)));
        EXPECT_EQ(check_on<btc::MergedMiningShare>(tracker, len + 12, tip), "switch without enough hash power upgraded");

        tracker.add(make<btc::MergedMiningShare>(len, tip));
        const uint256 v36_tip = hash_of(len);
        EXPECT_FALSE(version_refusal(check_on<btc::PaddingBugfixShare>(tracker, len + 13, v36_tip)));
        EXPECT_EQ(check_on<btc::SegwitMiningShare>(tracker, len + 14, v36_tip), "a V34 share can't follow a V36 share");
    }
    {
        btc::ShareTracker tracker;
        const uint256 tip = build<btc::NewShare>(tracker, len);
        ASSERT_GE(tracker.chain.get_height(tip), static_cast<int32_t>(len));
        EXPECT_FALSE(version_refusal(check_on<btc::PaddingBugfixShare>(tracker, len + 10, tip)));
        EXPECT_EQ(check_on<btc::SegwitMiningShare>(tracker, len + 11, tip), "a V34 share can't follow a V33 share");
        EXPECT_EQ(check_on<btc::MergedMiningShare>(tracker, len + 12, tip), "a V36 share can't follow a V33 share");
    }
}

TEST(BtcShareVersionFollow, ShareCheckWithoutAFullWindow)
{
    btc::PoolConfig::is_testnet = false;
    {
        btc::ShareTracker tracker;
        const uint256 tip = build<btc::NewShare>(tracker, 20);
        EXPECT_EQ(check_on<btc::PaddingBugfixShare>(tracker, 100, tip), "switch without enough history");
        EXPECT_FALSE(version_refusal(check_on<btc::SegwitMiningShare>(tracker, 101, tip)));
        EXPECT_FALSE(version_refusal(check_on<btc::MergedMiningShare>(tracker, 102, tip)));
    }
    {
        btc::ShareTracker tracker;
        const uint256 tip = build<btc::PaddingBugfixShare>(tracker, 20);
        EXPECT_FALSE(version_refusal(check_on<btc::SegwitMiningShare>(tracker, 100, tip)));
        EXPECT_EQ(check_on<btc::MergedMiningShare>(tracker, 101, tip), "switch without enough history");
    }
}
