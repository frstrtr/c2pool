// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #920: the BTC AutoRatchet activates V36 only when the window's YES-votes
// trace to at least MIN_DISTINCT_ORIGINS (2) distinct origins. Self (port 0:
// minted here or restored from the database) is one origin; each other
// origin is one peer IP address. Driven through AutoRatchet::get_share_version
// on a real ShareTracker holding a full CHAIN_LENGTH window, the call the node
// makes for every job and mint. Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/netaddress.hpp>
#include <core/uint256.hpp>
#include <impl/btc/auto_ratchet.hpp>
#include <impl/btc/config_pool.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/share_tracker.hpp>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>

namespace {

struct Vote {
    int64_t desired;
    NetService from;
};

const NetService kSelf{};                       // minted here
const NetService kSelfAny{"0.0.0.0", 0};        // minted here
const NetService kRestored{"database", 0};      // restored from LevelDB (node.cpp)
const NetService kPeerA{"10.0.0.1", 9333};
const NetService kPeerAOtherPort{"10.0.0.1", 51234};
const NetService kPeerB{"10.0.0.2", 9333};

uint256 hash_of(uint32_t n)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%x", 0x7a000000u + n);
    uint256 v;
    v.SetHex(std::string(64 - std::strlen(buf), '0') + buf);
    return v;
}

struct Outcome {
    btc::RatchetState state;
    int64_t mint;
};

// A full window of V35 shares, share i (0 = oldest) voting vote_of(i); the
// ratchet's verdict on its tip.
Outcome run(const std::function<Vote(uint32_t)>& vote_of)
{
    btc::PoolConfig::is_testnet = false;
    const uint32_t len = btc::PoolConfig::chain_length();
    btc::ShareTracker tracker;
    uint256 prev = uint256::ZERO;
    for (uint32_t i = 0; i < len; ++i) {
        auto* s = new btc::PaddingBugfixShare(hash_of(i), prev);
        s->m_bits = 0x1d00ffffu;
        s->m_max_bits = 0x1d00ffffu;
        s->m_min_header.m_bits = 0x1a00ffffu;
        s->m_subsidy = 625000000ULL;
        s->m_timestamp = 1700000000u + i;
        s->m_absheight = i;
        const Vote v = vote_of(i);
        s->m_desired_version = v.desired;
        s->peer_addr = v.from;
        tracker.add(s);
        prev = hash_of(i);
    }
    EXPECT_GE(tracker.chain.get_height(prev), static_cast<int32_t>(len));
    btc::AutoRatchet ar;   // no state file: starts VOTING
    const auto [mint, vote] = ar.get_share_version(tracker, prev);
    EXPECT_EQ(vote, 36);
    return {ar.state(), mint};
}

bool held(const Outcome& o) { return o.state == btc::RatchetState::VOTING && o.mint == 35; }
bool activated(const Outcome& o) { return o.state == btc::RatchetState::ACTIVATED && o.mint == 36; }

// Alternate two origins share by share.
std::function<Vote(uint32_t)> alternate(NetService a, NetService b)
{
    return [a, b](uint32_t i) { return Vote{36, (i % 2) ? b : a}; };
}

} // namespace

TEST(BtcRatchetDistinctOrigin, OriginCount)
{
    btc::YesVoteOrigins o;
    EXPECT_EQ(o.count(), 0);
    o.add(kSelf);
    o.add(kSelfAny);
    o.add(kRestored);
    EXPECT_EQ(o.count(), 1) << "minted and restored shares are one self origin";
    o.add(kPeerA);
    o.add(kPeerAOtherPort);
    EXPECT_EQ(o.count(), 2) << "one peer IP on two ports is one origin";
    o.add(kPeerB);
    EXPECT_EQ(o.count(), 3);
    EXPECT_EQ(btc::MIN_DISTINCT_ORIGINS, 2);
}

TEST(BtcRatchetDistinctOrigin, SelfAuthoredSupermajorityDoesNotActivate)
{
    EXPECT_TRUE(held(run([](uint32_t) { return Vote{36, kSelf}; })));
}

TEST(BtcRatchetDistinctOrigin, SelfMarkersAreOneOrigin)
{
    EXPECT_TRUE(held(run([](uint32_t i) {
        const NetService m[3] = {kSelf, kSelfAny, kRestored};
        return Vote{36, m[i % 3]};
    })));
}

TEST(BtcRatchetDistinctOrigin, SinglePeerRelayedSupermajorityDoesNotActivate)
{
    EXPECT_TRUE(held(run([](uint32_t) { return Vote{36, kPeerA}; })));
}

TEST(BtcRatchetDistinctOrigin, SamePeerIpOnTwoPortsIsOneOrigin)
{
    EXPECT_TRUE(held(run(alternate(kPeerA, kPeerAOtherPort))));
}

// A peer whose shares vote V35 is not an origin of a V36 supermajority. The
// newest 346 of 8640 shares (4%, outside the oldest-10% tail) come from peer B;
// the rest are self YES-votes, 95% in all.
TEST(BtcRatchetDistinctOrigin, OnlyYesVotesAddOrigins)
{
    const uint32_t len = btc::PoolConfig::chain_length();
    ASSERT_EQ(len, 8640u);
    EXPECT_TRUE(held(run([len](uint32_t i) {
        return i >= len - 346 ? Vote{35, kPeerB} : Vote{36, kSelf};
    })));
    // Control: the same peer voting V36 is a second origin.
    EXPECT_TRUE(activated(run([len](uint32_t i) {
        return i >= len - 346 ? Vote{36, kPeerB} : Vote{36, kSelf};
    })));
}

TEST(BtcRatchetDistinctOrigin, TwoOriginsActivate)
{
    EXPECT_TRUE(activated(run(alternate(kSelf, kPeerA)))) << "two-operator crossing";
    EXPECT_TRUE(activated(run(alternate(kRestored, kPeerA)))) << "restored shares + one peer";
    EXPECT_TRUE(activated(run(alternate(kPeerA, kPeerB)))) << "two peers";
}

// Origins do not override the 95% vote gate: two origins at 94% stay held.
// 8200 of 8640 shares vote V36 (94%), from self and peer A.
TEST(BtcRatchetDistinctOrigin, OriginsDoNotOverrideTheVoteGate)
{
    EXPECT_TRUE(held(run([](uint32_t i) {
        if (i >= 8200)
            return Vote{35, kPeerB};
        return Vote{36, (i % 2) ? kPeerA : kSelf};
    })));
}
