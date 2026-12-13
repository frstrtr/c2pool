// SPDX-License-Identifier: AGPL-3.0-or-later
//
// DASH accept-floor ratchet (node.cpp apply_min_protocol_ratchet), driven
// through the node over a full CHAIN_LENGTH window on its dash::ShareChain.
// Rule: the ratchet runs only on a best share of share type >= 36; the tally is
// keyed on the best share's desired_version. Expected floors: type-16 window,
// any desired_version: 1700; v36-type window: 3600; isolated v36 chain: 3601.

#include <gtest/gtest.h>

#include "dash_v36_live_fixture.hpp"   // IdentityGuard, ISO_ID, ISO_PFX

#include <impl/dash/auto_ratchet.hpp>
#include <impl/dash/config_pool.hpp>
#include <impl/dash/node.hpp>
#include <impl/dash/share.hpp>
#include <impl/dash/version_negotiation.hpp>

#include <core/netaddress.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <vector>

namespace {

constexpr uint32_t COLD   = 1700;
constexpr uint32_t TARGET = SharechainConfig::NEW_MINIMUM_PROTOCOL_VERSION;  // 3600
constexpr uint32_t ISO_FLOOR = 3601;
constexpr uint32_t VT_BITS = 0x1d00ffffu;

const NetService VT_PEER_A{"10.0.0.1", 8999};
const NetService VT_PEER_B{"10.0.0.2", 8999};

class RatchetNode : public dash::NodeImpl
{
public:
    using dash::NodeImpl::NodeImpl;
    void set_best(const uint256& h) { m_best_share_hash = h; }
};

uint256 vt_hash(uint32_t i)
{
    std::vector<unsigned char> v(32, 0x00);
    v[0] = static_cast<unsigned char>(i & 0xff);
    v[1] = static_cast<unsigned char>((i >> 8) & 0xff);
    v[2] = static_cast<unsigned char>((i >> 16) & 0xff);
    v[29] = 0x76; v[30] = 0x74; v[31] = 0x72;   // "vtr"
    return uint256(v);
}

// CHAIN_LENGTH + 2 shares: the best share's parent has CHAIN_LENGTH ancestors,
// so the [9/10..10/10] window is complete.
uint32_t full_chain_size() { return SharechainConfig::chain_length() + 2; }

// desired_version 16 on every 40th share, 36 on the rest; the best share
// (index CHAIN_LENGTH + 1) has 36.
uint64_t mostly_36(uint32_t i) { return (i % 40 == 0) ? 16u : 36u; }
uint64_t mostly_37(uint32_t i) { return (i % 40 == 0) ? 16u : 37u; }
uint64_t all_16(uint32_t) { return 16u; }

// A chain of `n` shares of type ShareT. Share i has desired_version vote_of(i);
// peer_addr alternates between VT_PEER_A and VT_PEER_B.
template <typename ShareT>
uint256 build_chain(dash::ShareChain& ch, uint32_t n, uint64_t (*vote_of)(uint32_t),
                    NetService (*origin_of)(uint32_t) = nullptr)
{
    uint256 prev;
    for (uint32_t i = 0; i < n; ++i) {
        auto* s = new ShareT();
        s->m_hash = vt_hash(i + 1);
        s->m_prev_hash = prev;
        s->m_bits = s->m_max_bits = VT_BITS;
        s->m_desired_version = vote_of(i);
        s->peer_addr = origin_of ? origin_of(i) : ((i % 2 == 0) ? VT_PEER_A : VT_PEER_B);
        ch.add(s);
        prev = s->m_hash;
    }
    return prev;
}

// Every other share restored from the store, the rest received from VT_PEER_A.
NetService restored_or_peer_a(uint32_t i)
{
    return (i % 2 == 0) ? dash::restored_share_origin() : VT_PEER_A;
}
// Every other share restored, the rest received from VT_PEER_A or VT_PEER_B.
NetService restored_or_two_peers(uint32_t i)
{
    if (i % 2 == 0) return dash::restored_share_origin();
    return (i % 4 == 1) ? VT_PEER_A : VT_PEER_B;
}

int64_t tip_desired(dash::ShareChain& ch, const uint256& tip)
{
    int64_t v = 0;
    ch.get_share(tip).invoke([&](auto* obj) { v = static_cast<int64_t>(obj->m_desired_version); });
    return v;
}

// The pure decision (auto_ratchet.hpp) from 1700 over the window the node reads
// behind `tip`, for the tip's desired_version.
uint32_t window_decision(dash::ShareChain& ch, const uint256& tip)
{
    namespace vn = dash::version_negotiation;
    const int32_t CL = static_cast<int32_t>(SharechainConfig::chain_length());
    const int64_t vote = tip_desired(ch, tip);
    uint256 prev;
    ch.get_share(tip).invoke([&](auto* obj) { prev = obj->m_prev_hash; });
    const int32_t parent_height = ch.get_height(prev);
    const uint256 anchor = ch.get_nth_parent_key(prev, (CL * 9) / 10);
    const auto weights = vn::get_desired_version_weights(ch, anchor, CL / 10);
    const int origins = dash::count_distinct_yes_origins(
        vn::get_desired_version_origins(ch, anchor, CL / 10), vote);
    return dash::apply_min_protocol_ratchet_decision(
        parent_height, CL, weights, vote, COLD, TARGET, origins);
}

}  // namespace

// Type-16 window, desired_version 16 throughout: 1700.
TEST(DashVoteTypeRules, AllSixteenTypeSixteenWindowStaysAt1700)
{
    IdentityGuard guard;
    RatchetNode node;
    ASSERT_EQ(node.runtime_min_protocol_version(), COLD);
    const uint256 tip = build_chain<dash::DashShare>(node.tracker().chain, full_chain_size(), all_16);
    node.set_best(tip);
    node.apply_min_protocol_ratchet();
    EXPECT_EQ(node.runtime_min_protocol_version(), COLD);
}

// Type-16 window, desired_version mostly 36: 1700. Fixture check: the pure
// decision over the same window returns 3600.
TEST(DashVoteTypeRules, TypeSixteenWindowStaysAt1700)
{
    IdentityGuard guard;
    RatchetNode node;
    auto& ch = node.tracker().chain;
    const uint256 tip = build_chain<dash::DashShare>(ch, full_chain_size(), mostly_36);
    ASSERT_EQ(tip_desired(ch, tip), 36);
    ASSERT_EQ(window_decision(ch, tip), TARGET) << "fixture: pure decision over this window";
    node.set_best(tip);
    node.apply_min_protocol_ratchet();
    EXPECT_EQ(node.runtime_min_protocol_version(), COLD);
    node.apply_min_protocol_ratchet();
    EXPECT_EQ(node.runtime_min_protocol_version(), COLD);
}

// v36-type window, same desired_version values: 3600.
TEST(DashVoteTypeRules, V36TypeWindowLiftsTo3600)
{
    IdentityGuard guard;
    RatchetNode node;
    ASSERT_EQ(node.runtime_min_protocol_version(), COLD);
    const uint256 tip = build_chain<dash::DashV36Share>(node.tracker().chain, full_chain_size(), mostly_36);
    node.set_best(tip);
    node.apply_min_protocol_ratchet();
    EXPECT_EQ(node.runtime_min_protocol_version(), TARGET);
}

// v36-type window, desired_version 37 on the best share and the window: 3600
// (the tally is keyed on the best share's desired_version).
TEST(DashVoteTypeRules, V36TypeWindowDesired37LiftsTo3600)
{
    IdentityGuard guard;
    RatchetNode node;
    auto& ch = node.tracker().chain;
    ASSERT_EQ(node.runtime_min_protocol_version(), COLD);
    const uint256 tip = build_chain<dash::DashV36Share>(ch, full_chain_size(), mostly_37);
    ASSERT_EQ(tip_desired(ch, tip), 37);
    node.set_best(tip);
    node.apply_min_protocol_ratchet();
    EXPECT_EQ(node.runtime_min_protocol_version(), TARGET);
}

// v36-type window after a restart: half the shares restored from the store,
// the other half received from ONE peer. The restored shares add no origin, so
// the window has one origin and the floor stays at 1700, although the weights
// (restored votes included) pass the 95% gate.
TEST(DashVoteTypeRules, V36RestoredPlusOnePeerStaysAt1700)
{
    IdentityGuard guard;
    RatchetNode node;
    auto& ch = node.tracker().chain;
    ASSERT_EQ(node.runtime_min_protocol_version(), COLD);
    const uint256 tip = build_chain<dash::DashV36Share>(ch, full_chain_size(), mostly_36, restored_or_peer_a);
    node.set_best(tip);
    node.apply_min_protocol_ratchet();
    EXPECT_EQ(node.runtime_min_protocol_version(), COLD);
}

// COMPANION: the same restored half with two peers in the other half lifts:
// restored votes keep their weight, and the two peers are two origins.
TEST(DashVoteTypeRules, V36RestoredPlusTwoPeersLiftsTo3600)
{
    IdentityGuard guard;
    RatchetNode node;
    auto& ch = node.tracker().chain;
    ASSERT_EQ(node.runtime_min_protocol_version(), COLD);
    const uint256 tip = build_chain<dash::DashV36Share>(ch, full_chain_size(), mostly_36, restored_or_two_peers);
    node.set_best(tip);
    node.apply_min_protocol_ratchet();
    EXPECT_EQ(node.runtime_min_protocol_version(), TARGET);
}

// Restored votes keep their weight: the tally over a window whose shares are all
// restored equals the tally over the same votes received from a peer.
TEST(DashVoteTypeRules, RestoredVotesKeepTheirWeight)
{
    namespace vn = dash::version_negotiation;
    IdentityGuard guard;
    RatchetNode restored, received;
    auto all_restored = [](uint32_t) { return dash::restored_share_origin(); };
    auto all_peer_a   = [](uint32_t) { return VT_PEER_A; };
    const uint256 tr = build_chain<dash::DashV36Share>(restored.tracker().chain, full_chain_size(), mostly_36, all_restored);
    const uint256 tp = build_chain<dash::DashV36Share>(received.tracker().chain, full_chain_size(), mostly_36, all_peer_a);
    ASSERT_EQ(tr, tp);
    const uint64_t CL = SharechainConfig::chain_length();
    const auto wr = vn::get_desired_version_weights(restored.tracker().chain, tr, CL);
    const auto wp = vn::get_desired_version_weights(received.tracker().chain, tp, CL);
    ASSERT_FALSE(wr.empty());
    EXPECT_EQ(wr, wp);
    EXPECT_EQ(dash::count_distinct_yes_origins(
                  vn::get_desired_version_origins(restored.tracker().chain, tr, CL), 36), 0);
    EXPECT_EQ(dash::count_distinct_yes_origins(
                  vn::get_desired_version_origins(received.tracker().chain, tp, CL), 36), 1);
}

// Isolated v36 chain: 3601 before and after, for either window.
TEST(DashVoteTypeRules, IsolatedV36LatchStaysAt3601)
{
    IdentityGuard guard;
    SharechainConfig::set_network_id(ISO_ID, ISO_PFX);
    {
        RatchetNode iso;
        ASSERT_EQ(iso.runtime_min_protocol_version(), ISO_FLOOR);
        const uint256 tip = build_chain<dash::DashV36Share>(iso.tracker().chain, full_chain_size(), mostly_36);
        iso.set_best(tip);
        iso.apply_min_protocol_ratchet();
        EXPECT_EQ(iso.runtime_min_protocol_version(), ISO_FLOOR);
    }
    {
        RatchetNode iso;
        ASSERT_EQ(iso.runtime_min_protocol_version(), ISO_FLOOR);
        const uint256 tip = build_chain<dash::DashV36Share>(iso.tracker().chain, full_chain_size(), all_16);
        iso.set_best(tip);
        iso.apply_min_protocol_ratchet();
        EXPECT_EQ(iso.runtime_min_protocol_version(), ISO_FLOOR);
    }
}
