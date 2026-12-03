// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Which share version may follow which on the BTC sharechain
// (version_follow.hpp, core::version_gate): with CHAIN_LENGTH shares of
// history behind the parent, a share follows a share of its own version, the
// version below it (an upgrade, with 60% of the window), or, from a V36 or
// later parent only, the version above it. A V34 share after a V35 one is
// refused (jtoomim/p2pool@ece15b03f data.py:497-510); a V35 share after a V36
// one is admitted (p2pool-merged-v36@3c96a7935 data.py:1494-1498).
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/uint256.hpp>
#include <core/version_gate.hpp>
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

// The whole rule: BTC's own, then the shared one (a full window for an upgrade).
std::string verdict(int64_t parent, int64_t share, bool history)
{
    std::map<uint64_t, uint288> window{{static_cast<uint64_t>(share), uint288(100)}};
    try {
        btc::verify_version_follow(parent, share, history);
        core::version_gate::verify_version_transition<uint288>(parent, share, window, history);
    } catch (const std::exception& e) {
        return e.what();
    }
    return "ok";
}

} // namespace

TEST(BtcShareVersionFollow, WithHistory)
{
    EXPECT_EQ(verdict(35, 35, true), "ok");
    EXPECT_EQ(verdict(36, 36, true), "ok");
    EXPECT_EQ(verdict(34, 35, true), "ok");
    EXPECT_EQ(verdict(35, 36, true), "ok");
    EXPECT_EQ(verdict(36, 35, true), "ok") << "V35 after V36";
    EXPECT_EQ(verdict(35, 34, true), "a V34 share can't follow a V35 share");
    EXPECT_EQ(verdict(34, 33, true), "a V33 share can't follow a V34 share");
    EXPECT_EQ(verdict(35, 33, true), "a V33 share can't follow a V35 share");
    EXPECT_NE(verdict(36, 34, true), "ok");
}

TEST(BtcShareVersionFollow, WithoutHistory)
{
    EXPECT_EQ(verdict(35, 34, false), "ok");
    EXPECT_EQ(verdict(36, 35, false), "ok");
    EXPECT_EQ(verdict(35, 35, false), "ok");
    EXPECT_EQ(verdict(35, 36, false), "switch without enough history");
}

// ---------------------------------------------------------------------------
// share_check on a tracker with a full window.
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

TEST(BtcShareVersionFollow, ShareCheckAppliesItWithAFullWindow)
{
    btc::PoolConfig::is_testnet = false;
    const auto len = btc::PoolConfig::chain_length();
    btc::ShareTracker tracker;
    uint256 prev = uint256::ZERO;
    for (uint32_t i = 0; i < len; ++i) {
        tracker.add(make<btc::PaddingBugfixShare>(i, prev));
        prev = hash_of(i);
    }
    const uint256 v35_tip = prev;
    ASSERT_GE(tracker.chain.get_height(v35_tip), static_cast<int32_t>(len));

    EXPECT_EQ(check_on<btc::SegwitMiningShare>(tracker, len + 10, v35_tip), "a V34 share can't follow a V35 share");
    EXPECT_FALSE(version_refusal(check_on<btc::PaddingBugfixShare>(tracker, len + 11, v35_tip)));

    // A V36 share on top: a V35 share may follow it, a V34 one may not.
    tracker.add(make<btc::MergedMiningShare>(len, v35_tip));
    const uint256 v36_tip = hash_of(len);
    EXPECT_FALSE(version_refusal(check_on<btc::PaddingBugfixShare>(tracker, len + 12, v36_tip)));
    EXPECT_TRUE(version_refusal(check_on<btc::SegwitMiningShare>(tracker, len + 13, v36_tip)));
}

TEST(BtcShareVersionFollow, ShareCheckAdmitsItWithoutAFullWindow)
{
    btc::PoolConfig::is_testnet = false;
    btc::ShareTracker tracker;
    uint256 prev = uint256::ZERO;
    for (uint32_t i = 0; i < 20; ++i) {
        tracker.add(make<btc::PaddingBugfixShare>(i, prev));
        prev = hash_of(i);
    }
    EXPECT_FALSE(version_refusal(check_on<btc::SegwitMiningShare>(tracker, 100, prev)));
}
