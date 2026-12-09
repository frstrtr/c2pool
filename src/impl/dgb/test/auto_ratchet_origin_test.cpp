// SPDX-License-Identifier: AGPL-3.0-or-later
// #920 distinct-origin precondition for the DGB AutoRatchet
// (auto_ratchet_origin.hpp, the VOTING -> ACTIVATED gate in auto_ratchet.hpp).
// Built into dgb_auto_ratchet_sim_test.
//
// The chain cases run AutoRatchet::get_share_version on a real ShareTracker
// holding a full testnet window (CHAIN_LENGTH 400) of V35 shares, each with a
// desired_version and the peer_addr it was received from. Every case except
// the vote-gate control has a full window at >= 95% YES and a passing tail, so
// the origin rule alone decides whether the ratchet activates.

#include <gtest/gtest.h>

#include <impl/dgb/auto_ratchet.hpp>
#include <impl/dgb/auto_ratchet_origin.hpp>
#include <impl/dgb/config_pool.hpp>
#include <impl/dgb/share.hpp>
#include <impl/dgb/share_tracker.hpp>

#include <core/netaddress.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <functional>
#include <vector>

namespace {

constexpr int64_t BASE   = 35;
constexpr int64_t TARGET = 36;

const NetService SELF_DEFAULT{};                 // minted here
const NetService SELF_ZERO{"0.0.0.0", 0};        // minted here
const NetService RESTORED{"database", 0};        // node.cpp LevelDB reload
const NetService PEER_A{"203.0.113.7", 5024};
const NetService PEER_A_PORT2{"203.0.113.7", 51234};
const NetService PEER_B{"198.51.100.9", 5024};

uint256 share_hash(int i)
{
    std::vector<unsigned char> b(32, 0x00);
    b[0] = static_cast<unsigned char>(i & 0xff);
    b[1] = static_cast<unsigned char>((i >> 8) & 0xff);
    b[2] = 0x5a;
    b[31] = 0x01;
    return uint256(b);
}

// One share of the window: what it votes and where it came from.
struct Vote {
    uint64_t   desired;
    NetService from;
};

// What get_share_version decided: the ratchet state and the (mint, vote) pair.
struct Outcome { dgb::RatchetState state; int64_t mint; int64_t vote; };

// Testnet window (CHAIN_LENGTH 400); restores the network after each case.
class DgbRatchetOrigin : public ::testing::Test {
protected:
    void SetUp() override
    {
        was_testnet_ = dgb::PoolConfig::is_testnet;
        dgb::PoolConfig::is_testnet = true;
    }
    void TearDown() override { dgb::PoolConfig::is_testnet = was_testnet_; }

    static int window() { return static_cast<int>(dgb::PoolConfig::chain_length()); }

    // Builds `n` shares, oldest first; vote(i) gives share i's vote and
    // origin. Returns the tip.
    uint256 build(int n, const std::function<Vote(int)>& vote)
    {
        uint256 prev;
        for (int i = 0; i < n; ++i) {
            const Vote v = vote(i);
            auto* s = new dgb::PaddingBugfixShare(share_hash(i), prev);
            s->m_desired_version = v.desired;
            s->m_bits     = 0x1e0fffff;
            s->m_max_bits = 0x1e0fffff;
            s->m_timestamp = 1718700000u + 15u * static_cast<uint32_t>(i);
            s->m_absheight = 100000u + static_cast<uint32_t>(i);
            s->m_min_header.m_bits = 0x1b0404cb;
            s->peer_addr = v.from;
            dgb::ShareType st;
            st = s;
            tracker_.add(st);
            prev = share_hash(i);
        }
        return prev;
    }

    // A full window plus a margin, so the tail walk has its 400 shares.
    uint256 build_window(const std::function<Vote(int)>& vote)
    {
        return build(window() + 20, vote);
    }

    Outcome run(const uint256& tip)
    {
        dgb::AutoRatchet ar("", TARGET, BASE);
        auto [mint, vote] = ar.get_share_version(tracker_, tip);
        return {ar.state(), mint, vote};
    }

    dgb::ShareTracker tracker_;
    bool was_testnet_ = false;
};

void expect_voting(const Outcome& o)
{
    EXPECT_EQ(o.state, dgb::RatchetState::VOTING);
    EXPECT_EQ(o.mint, BASE);
    EXPECT_EQ(o.vote, TARGET);
}

void expect_activated(const Outcome& o)
{
    EXPECT_EQ(o.state, dgb::RatchetState::ACTIVATED);
    EXPECT_EQ(o.mint, TARGET);
    EXPECT_EQ(o.vote, TARGET);
}

} // namespace

// ---------------------------------------------------------------------------
// The origin count on its own.
// ---------------------------------------------------------------------------
TEST(DgbYesVoteOrigins, ThresholdIsTwo)
{
    EXPECT_EQ(dgb::MIN_DISTINCT_ORIGINS, 2);
}

TEST(DgbYesVoteOrigins, EmptyIsZero)
{
    dgb::YesVoteOrigins o;
    EXPECT_EQ(o.count(), 0);
}

TEST(DgbYesVoteOrigins, SelfMarkersCollapseToOneOrigin)
{
    dgb::YesVoteOrigins o;
    o.add(SELF_DEFAULT);
    o.add(SELF_ZERO);
    o.add(RESTORED);
    EXPECT_EQ(o.count(), 1);
    EXPECT_TRUE(dgb::is_self_origin(SELF_DEFAULT));
    EXPECT_TRUE(dgb::is_self_origin(SELF_ZERO));
    EXPECT_TRUE(dgb::is_self_origin(RESTORED));
    EXPECT_FALSE(dgb::is_self_origin(PEER_A));
}

TEST(DgbYesVoteOrigins, PeerIsKeyedByIpNotPort)
{
    dgb::YesVoteOrigins o;
    o.add(PEER_A);
    o.add(PEER_A_PORT2);
    EXPECT_EQ(o.count(), 1);
    o.add(SELF_DEFAULT);
    EXPECT_EQ(o.count(), 2);
    o.add(PEER_B);
    EXPECT_EQ(o.count(), 3);
}

// ---------------------------------------------------------------------------
// One origin: the ratchet stays in VOTING and mints the V35 baseline.
// ---------------------------------------------------------------------------
TEST_F(DgbRatchetOrigin, SelfAuthoredSupermajorityStaysVoting)
{
    const uint256 tip = build_window([](int) { return Vote{TARGET, SELF_DEFAULT}; });
    expect_voting(run(tip));
}

TEST_F(DgbRatchetOrigin, MintedAndRestoredSharesAreOneOrigin)
{
    const uint256 tip = build_window([](int i) {
        switch (i % 3) {
        case 0:  return Vote{TARGET, RESTORED};
        case 1:  return Vote{TARGET, SELF_ZERO};
        default: return Vote{TARGET, SELF_DEFAULT};
        }
    });
    expect_voting(run(tip));
}

TEST_F(DgbRatchetOrigin, SinglePeerRelayedSupermajorityStaysVoting)
{
    const uint256 tip = build_window([](int) { return Vote{TARGET, PEER_A}; });
    expect_voting(run(tip));
}

TEST_F(DgbRatchetOrigin, SamePeerIpOnTwoPortsStaysVoting)
{
    const uint256 tip = build_window([](int i) {
        return Vote{TARGET, (i % 2) ? PEER_A : PEER_A_PORT2};
    });
    expect_voting(run(tip));
}

// A peer on the chain that votes for the baseline is not an origin of the
// supermajority: every YES-vote here is self's (about 3% of the window, from
// the peer, votes 35; the vote stays >= 95% and the tail passes).
TEST_F(DgbRatchetOrigin, PeerVotingNoIsNotAnOrigin)
{
    const uint256 tip = build_window([](int i) {
        return (i % 30 == 0) ? Vote{BASE, PEER_A} : Vote{TARGET, SELF_DEFAULT};
    });
    expect_voting(run(tip));
}

// Peer YES-votes older than the window do not count: the newest 400 shares
// are all self's.
TEST_F(DgbRatchetOrigin, PeerVotesOutsideTheWindowDoNotCount)
{
    const int older = 20;
    const uint256 tip = build(window() + older, [&](int i) {
        return Vote{TARGET, i < older ? PEER_A : SELF_DEFAULT};
    });
    expect_voting(run(tip));
}

// ---------------------------------------------------------------------------
// Two or more origins: a real crossing still activates.
// ---------------------------------------------------------------------------
TEST_F(DgbRatchetOrigin, TwoOperatorCrossingActivates)
{
    const uint256 tip = build_window([](int i) {
        return Vote{TARGET, (i % 2) ? SELF_DEFAULT : PEER_A};
    });
    expect_activated(run(tip));
}

TEST_F(DgbRatchetOrigin, RestoredSharesPlusOnePeerActivate)
{
    const uint256 tip = build_window([](int i) {
        return Vote{TARGET, (i % 2) ? RESTORED : PEER_A};
    });
    expect_activated(run(tip));
}

TEST_F(DgbRatchetOrigin, TwoPeersActivate)
{
    const uint256 tip = build_window([](int i) {
        return Vote{TARGET, (i % 2) ? PEER_B : PEER_A};
    });
    expect_activated(run(tip));
}

// One YES share from a second origin in the window is enough; the rule counts
// origins, not their share of the vote.
TEST_F(DgbRatchetOrigin, OneShareFromASecondOriginActivates)
{
    const uint256 tip = build_window([](int i) {
        return Vote{TARGET, (i == window() + 10) ? PEER_A : SELF_DEFAULT};
    });
    expect_activated(run(tip));
}

// Origins do not replace the vote gate: two origins at 93% stay in VOTING.
TEST_F(DgbRatchetOrigin, OriginsDoNotOverrideTheVoteGate)
{
    const uint256 tip = build_window([](int i) {
        if (i % 15 == 0)
            return Vote{BASE, SELF_DEFAULT};
        return Vote{TARGET, (i % 2) ? SELF_DEFAULT : PEER_A};
    });
    expect_voting(run(tip));
}
