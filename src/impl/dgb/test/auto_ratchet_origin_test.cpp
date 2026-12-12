// SPDX-License-Identifier: AGPL-3.0-or-later
// #920 distinct-origin precondition for the DGB AutoRatchet
// (auto_ratchet_origin.hpp, the VOTING -> ACTIVATED gate in auto_ratchet.hpp).
// Built into dgb_auto_ratchet_sim_test, which passes DGB_NODE_SRC (node.cpp)
// for the LevelDB reload marker pin.
//
// The chain cases run AutoRatchet::get_share_version on a real ShareTracker
// holding a full testnet window (CHAIN_LENGTH 400) of shares, each with a
// desired_version, the peer_addr it was received from, and a timestamp after
// (live) or before (earlier) the ratchet was built. Every case except the
// vote-gate control has a full window at >= 95% YES and a passing tail, so the
// origin rule alone decides whether the ratchet activates.

#include <gtest/gtest.h>

#include <impl/dgb/auto_ratchet.hpp>
#include <impl/dgb/auto_ratchet_origin.hpp>
#include <impl/dgb/config_pool.hpp>
#include <impl/dgb/share.hpp>
#include <impl/dgb/share_tracker.hpp>

#include <core/netaddress.hpp>
#include <core/uint256.hpp>

#include <boost/asio/ip/address.hpp>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <unistd.h>
#include <vector>

#ifndef DGB_NODE_SRC
#error "DGB_NODE_SRC (path of src/impl/dgb/node.cpp) is not defined"
#endif

namespace {

constexpr int64_t BASE   = 35;
constexpr int64_t TARGET = 36;

const NetService SELF_DEFAULT{};                 // minted here
const NetService SELF_ZERO{"0.0.0.0", 0};        // minted here
const NetService RESTORED = dgb::restored_share_origin();  // LevelDB reload
const NetService PEER_A{"203.0.113.7", 5024};
const NetService PEER_A_PORT2{"203.0.113.7", 51234};
const NetService PEER_B{"198.51.100.9", 5024};
// Peers as the socket gives them (NetService of the remote endpoint): an IPv6
// peer, and PEER_A's host reaching the dual-stack listener as IPv4-mapped.
const NetService PEER_V6{boost::asio::ip::make_address("2001:db8::7"), 5024};
const NetService PEER_A_MAPPED{boost::asio::ip::make_address("::ffff:203.0.113.7"), 40001};

int64_t now_s()
{
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

// Share timestamps: LIVE_T is past the live_since of any ratchet a case builds
// (its start + 600 s), EARLIER_T a day before it, AHEAD_T a share minted before
// the start but stamped 5 minutes ahead of the clock.
const uint32_t LIVE_T    = static_cast<uint32_t>(now_s() + 3600);
const uint32_t EARLIER_T = static_cast<uint32_t>(now_s() - 86400);
const uint32_t AHEAD_T   = static_cast<uint32_t>(now_s() + 300);
// A minute ago by the right clock: shares minted just before a restart.
const uint32_t RECENT_T  = static_cast<uint32_t>(now_s() - 60);

// A wall clock off the system clock by g_wall_offset seconds.
int64_t g_wall_offset = 0;
int64_t test_wall() { return now_s() + g_wall_offset; }

uint256 share_hash(int i)
{
    std::vector<unsigned char> b(32, 0x00);
    b[0] = static_cast<unsigned char>(i & 0xff);
    b[1] = static_cast<unsigned char>((i >> 8) & 0xff);
    b[2] = 0x5a;
    b[31] = 0x01;
    return uint256(b);
}

// One share of the window: what it votes, where it came from, and whether it
// was stamped after the ratchet was built.
enum class Stamp { LIVE, EARLIER, AHEAD, RECENT };
struct Vote {
    uint64_t   desired;
    NetService from;
    Stamp      when = Stamp::LIVE;
};
constexpr Stamp EARLIER = Stamp::EARLIER;
constexpr Stamp AHEAD = Stamp::AHEAD;
constexpr Stamp RECENT = Stamp::RECENT;

// What get_share_version decided: the ratchet state and the (mint, vote) pair.
struct Outcome { dgb::RatchetState state; int64_t mint; int64_t vote; };

std::string state_path(const char* tag)
{
    return std::string("/tmp/dgb_ratchet_origin_") + tag + "_" + std::to_string(::getpid()) + ".json";
}

void write_state(const std::string& path, const char* state, bool marker)
{
    nlohmann::json j;
    j["state"] = state;
    j["activated_at"] = 1;
    j["activated_height"] = 2;
    j["confirmed_at"] = 3;
    j["confirm_count"] = 4;
    if (marker)
        j["min_distinct_origins"] = 2;
    std::ofstream(path) << j.dump(2);
}

nlohmann::json read_state(const std::string& path)
{
    std::ifstream f(path);
    nlohmann::json j = nlohmann::json::object();
    if (f.good())
        f >> j;
    return j;
}

// Testnet window (CHAIN_LENGTH 400); restores the network after each case.
class DgbRatchetOrigin : public ::testing::Test {
protected:
    void SetUp() override
    {
        was_testnet_ = dgb::PoolConfig::is_testnet;
        dgb::PoolConfig::is_testnet = true;
    }
    void TearDown() override
    {
        dgb::PoolConfig::is_testnet = was_testnet_;
        g_wall_offset = 0;
    }

    static int window() { return static_cast<int>(dgb::PoolConfig::chain_length()); }

    // Adds `n` shares of type ShareT on top of tip_, oldest first; vote(i)
    // gives share i's vote, origin and time. Returns the new tip.
    template <typename ShareT = dgb::PaddingBugfixShare>
    uint256 build(int n, const std::function<Vote(int)>& vote)
    {
        for (int i = 0; i < n; ++i, ++count_) {
            const Vote v = vote(i);
            auto* s = new ShareT(share_hash(count_), tip_);
            s->m_desired_version = v.desired;
            s->m_bits     = 0x1e0fffff;
            s->m_max_bits = 0x1e0fffff;
            const uint32_t base = v.when == Stamp::LIVE    ? LIVE_T
                                : v.when == Stamp::AHEAD   ? AHEAD_T
                                : v.when == Stamp::RECENT  ? RECENT_T
                                                           : EARLIER_T;
            s->m_timestamp = base + static_cast<uint32_t>(count_) / 8u;
            s->m_absheight = 100000u + static_cast<uint32_t>(count_);
            s->m_min_header.m_bits = 0x1b0404cb;
            s->peer_addr = v.from;
            dgb::ShareType st;
            st = s;
            tracker_.add(st);
            tip_ = share_hash(count_);
        }
        return tip_;
    }

    // A full window plus a margin, so the tail walk has its 400 shares.
    uint256 build_window(const std::function<Vote(int)>& vote)
    {
        return build(window() + 20, vote);
    }

    static Outcome run(dgb::AutoRatchet& ar, dgb::ShareTracker& t, const uint256& tip)
    {
        auto [mint, vote] = ar.get_share_version(t, tip);
        return {ar.state(), mint, vote};
    }
    Outcome run(const uint256& tip)
    {
        dgb::AutoRatchet ar("", TARGET, BASE);
        return run(ar, tracker_, tip);
    }

    dgb::ShareTracker tracker_;
    uint256 tip_;
    int count_ = 0;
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

// live_since is the start plus the share timestamp lead the accept check
// allows (share_check.hpp:1784).
TEST(DgbYesVoteOrigins, LiveSinceIsTheStartPlusTheTimestampLead)
{
    EXPECT_EQ(dgb::SHARE_TIMESTAMP_LEAD_S, 600);
    const int64_t before = now_s();
    dgb::AutoRatchet ar("", TARGET, BASE);
    const int64_t after = now_s();
    EXPECT_GE(ar.live_since(), before + 600);
    EXPECT_LE(ar.live_since(), after + 600);
}

TEST(DgbYesVoteOrigins, EmptyIsZero)
{
    dgb::YesVoteOrigins o(100);
    EXPECT_EQ(o.count(), 0);
}

// Both markers of a share minted here are one self origin. The restored
// marker is not self: it is port 0 with the restored address.
TEST(DgbYesVoteOrigins, SelfMarkersCollapseToOneOrigin)
{
    dgb::YesVoteOrigins o(100);
    o.add(SELF_DEFAULT, 200);
    o.add(SELF_ZERO, 200);
    EXPECT_EQ(o.count(), 1);
    EXPECT_TRUE(dgb::is_self_origin(SELF_DEFAULT));
    EXPECT_TRUE(dgb::is_self_origin(SELF_ZERO));
    EXPECT_FALSE(dgb::is_self_origin(RESTORED));
    EXPECT_FALSE(dgb::is_self_origin(PEER_A));

    EXPECT_EQ(RESTORED.port(), 0);
    EXPECT_EQ(RESTORED.address(), "database");
    EXPECT_TRUE(dgb::is_restored_origin(RESTORED));
    EXPECT_FALSE(dgb::is_restored_origin(SELF_DEFAULT));
    EXPECT_FALSE(dgb::is_restored_origin(SELF_ZERO));
    EXPECT_FALSE(dgb::is_restored_origin(PEER_A));
    EXPECT_FALSE(dgb::is_restored_origin(NetService{"database", 5024}));
}

// A share restored from LevelDB adds no origin, whatever its stamp: not self,
// and not a peer before, at or after live_since.
TEST(DgbYesVoteOrigins, RestoredOnlyIsZeroOrigins)
{
    dgb::YesVoteOrigins o(100);
    o.add(RESTORED, 1);
    o.add(RESTORED, 100);
    o.add(RESTORED, 200);
    EXPECT_EQ(o.count(), 0);
    o.add(SELF_DEFAULT, 1);
    EXPECT_EQ(o.count(), 1);
    o.add(RESTORED, 300);
    EXPECT_EQ(o.count(), 1);
}

// The LevelDB reload in node.cpp stamps every share it restores with
// restored_share_origin(): each dgb::load_share call in load_persisted_shares
// passes it as the peer_addr. A plain self NetService there would make every
// restored share a self origin again.
TEST(DgbYesVoteOrigins, LevelDbReloadStampsTheRestoredMarker)
{
    std::ifstream f(DGB_NODE_SRC);
    ASSERT_TRUE(f.good()) << DGB_NODE_SRC;
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();

    const auto begin = src.find("\nvoid NodeImpl::load_persisted_shares()\n");
    ASSERT_NE(begin, std::string::npos);
    const auto end = src.find("\n}\n", begin);
    ASSERT_NE(end, std::string::npos);
    std::string body;
    for (char c : src.substr(begin, end - begin))
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r')
            body += c;

    const std::string call = "dgb::load_share(";
    int calls = 0;
    for (auto at = body.find(call); at != std::string::npos; at = body.find(call, at + 1)) {
        ++calls;
        int depth = 0;
        auto close = at + call.size() - 1;
        for (; close < body.size(); ++close) {
            if (body[close] == '(')
                ++depth;
            else if (body[close] == ')' && --depth == 0)
                break;
        }
        ASSERT_LT(close, body.size());
        const std::string args = body.substr(at, close + 1 - at);
        const std::string last = ",dgb::restored_share_origin())";
        EXPECT_TRUE(args.size() > last.size() &&
                    args.compare(args.size() - last.size(), last.size(), last) == 0)
            << args;
    }
    EXPECT_GE(calls, 1);
}

// Keys are address strings as the endpoint gives them: an IPv6 peer is an
// origin, one host seen over IPv4 and over IPv6 is two (two addresses), and
// an IPv4 peer on the dual-stack listener, IPv4-mapped, is keyed by its IPv4
// address and counts once.
TEST(DgbYesVoteOrigins, PeerKeysAreAddressStrings)
{
    EXPECT_EQ(PEER_V6.address(), "2001:db8::7");
    EXPECT_EQ(PEER_A_MAPPED.address(), PEER_A.address());
    EXPECT_FALSE(dgb::is_self_origin(PEER_V6));
    EXPECT_FALSE(dgb::is_restored_origin(PEER_V6));

    dgb::YesVoteOrigins o(100);
    o.add(PEER_V6, 200);
    EXPECT_EQ(o.count(), 1);
    o.add(PEER_A, 200);
    EXPECT_EQ(o.count(), 2);
    o.add(PEER_A_MAPPED, 200);
    EXPECT_EQ(o.count(), 2);
}

TEST(DgbYesVoteOrigins, PeerIsKeyedByIpNotPort)
{
    dgb::YesVoteOrigins o(100);
    o.add(PEER_A, 200);
    o.add(PEER_A_PORT2, 200);
    EXPECT_EQ(o.count(), 1);
    o.add(SELF_DEFAULT, 200);
    EXPECT_EQ(o.count(), 2);
    o.add(PEER_B, 200);
    EXPECT_EQ(o.count(), 3);
}

// live_since only moves later: the start dated by today's wall clock plus the
// lead, or the current value when that is later.
TEST(DgbYesVoteOrigins, LiveSinceOnlyMovesLater)
{
    // wall clock set forward by an hour after a 100 s run
    EXPECT_EQ(dgb::advance_live_since(1600, 1000 + 3600 + 100, 100), 1000 + 3600 + 600);
    // no step
    EXPECT_EQ(dgb::advance_live_since(1600, 1100, 100), 1600);
    // wall clock set back by an hour
    EXPECT_EQ(dgb::advance_live_since(1600, 1100 - 3600, 100), 1600);
}

// A peer share stamped before live_since adds no origin; at live_since it
// does. Self counts whatever the time.
TEST(DgbYesVoteOrigins, PeerSharesBeforeLiveSinceAddNoOrigin)
{
    dgb::YesVoteOrigins o(100);
    o.add(PEER_A, 99);
    EXPECT_EQ(o.count(), 0);
    o.add(SELF_DEFAULT, 1);
    EXPECT_EQ(o.count(), 1);
    o.add(PEER_A, 100);
    EXPECT_EQ(o.count(), 2);
}

// ---------------------------------------------------------------------------
// One origin: the ratchet stays in VOTING and mints the V35 baseline.
// ---------------------------------------------------------------------------
TEST_F(DgbRatchetOrigin, SelfAuthoredSupermajorityStaysVoting)
{
    const uint256 tip = build_window([](int) { return Vote{TARGET, SELF_DEFAULT}; });
    expect_voting(run(tip));
}

// Shares restored from LevelDB add no origin, whatever their stamp; with this
// node's own mints the window is one origin.
TEST_F(DgbRatchetOrigin, RestoredSharesAddNoOrigin)
{
    const uint256 tip = build_window([](int i) {
        switch (i % 4) {
        case 0:  return Vote{TARGET, RESTORED, EARLIER};
        case 1:  return Vote{TARGET, RESTORED};
        case 2:  return Vote{TARGET, SELF_ZERO};
        default: return Vote{TARGET, SELF_DEFAULT};
        }
    });
    expect_voting(run(tip));
}

// After a restart: DGB stores only the shares it received, so the restored
// shares came from other nodes and are no origin, neither self nor a peer,
// whatever their stamp. One live peer on top is one origin.
TEST_F(DgbRatchetOrigin, RestoredSharesPlusOnePeerStayVoting)
{
    const uint256 tip = build_window([](int i) {
        switch (i % 4) {
        case 1:  return Vote{TARGET, RESTORED, EARLIER};
        case 3:  return Vote{TARGET, RESTORED};
        default: return Vote{TARGET, PEER_A};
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

// After a restart: DGB does not store the shares it minted, so they come back
// from the peer carrying its address, all stamped before the restart. With a
// few new self mints on top, that is still one origin.
TEST_F(DgbRatchetOrigin, OwnSharesBackFromAPeerAfterARestartStayVoting)
{
    build_window([](int) { return Vote{TARGET, PEER_A, EARLIER}; });
    const uint256 tip = build(5, [](int) { return Vote{TARGET, SELF_DEFAULT}; });
    expect_voting(run(tip));
}

// The same, with the node's own shares stamped 5 minutes ahead of the clock
// (inherited from a peer's lead through the prev+1 clip): still one origin.
TEST_F(DgbRatchetOrigin, OwnSharesStampedAheadOfTheClockStayVoting)
{
    build_window([](int) { return Vote{TARGET, PEER_A, AHEAD}; });
    const uint256 tip = build(5, [](int) { return Vote{TARGET, SELF_DEFAULT}; });
    expect_voting(run(tip));
}

// The same restart: three evaluations stay in VOTING and the state file never
// leaves "voting"; the peer's first live YES share then activates.
TEST_F(DgbRatchetOrigin, AfterARestartThePeersNextShareActivates)
{
    const std::string path = state_path("restart");
    std::remove(path.c_str());
    build_window([](int) { return Vote{TARGET, PEER_A, EARLIER}; });
    uint256 tip = build(5, [](int) { return Vote{TARGET, SELF_DEFAULT}; });

    dgb::AutoRatchet ar(path, TARGET, BASE);
    for (int i = 0; i < 3; ++i) {
        expect_voting(run(ar, tracker_, tip));
        EXPECT_NE(read_state(path).value("state", std::string("voting")), "activated");
    }
    tip = build(1, [](int) { return Vote{TARGET, PEER_A}; });
    expect_activated(run(ar, tracker_, tip));
    EXPECT_EQ(read_state(path).value("state", std::string()), "activated");
    std::remove(path.c_str());
}

// The host started with its wall clock two hours behind and NTP set it right
// afterwards. The node's own shares from just before the restart (stamped by
// the right clock a minute ago) came back from a peer; at the next evaluation
// live_since follows the corrected clock, so they are still not an origin.
TEST_F(DgbRatchetOrigin, AClockSetForwardAfterTheStartKeepsOwnSharesOut)
{
    build_window([](int) { return Vote{TARGET, PEER_A, RECENT}; });
    const uint256 tip = build(5, [](int) { return Vote{TARGET, SELF_DEFAULT}; });
    g_wall_offset = -7200;
    dgb::AutoRatchet ar("", TARGET, BASE, &test_wall);
    EXPECT_LE(ar.live_since(), now_s() - 7200 + 600);
    g_wall_offset = 0;  // NTP sets the clock right
    expect_voting(run(ar, tracker_, tip));
    EXPECT_GE(ar.live_since(), now_s() + 600 - 2);
}

// A wall clock set back after the start leaves live_since where it was.
TEST_F(DgbRatchetOrigin, AClockSetBackAfterTheStartLeavesLiveSince)
{
    const uint256 tip = build_window([](int) { return Vote{TARGET, SELF_DEFAULT}; });
    dgb::AutoRatchet ar("", TARGET, BASE, &test_wall);
    const int64_t before = ar.live_since();
    g_wall_offset = -7200;
    run(ar, tracker_, tip);
    EXPECT_EQ(ar.live_since(), before);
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

// After a restart, restored shares plus one live peer stay in VOTING; self
// returns with this node's first fresh YES share, which counts whatever its
// stamp (here before live_since), and with the live peer that is two origins.
TEST_F(DgbRatchetOrigin, RestoredPlusSelfPlusPeerActivates)
{
    uint256 tip = build_window([](int i) {
        return (i % 2) ? Vote{TARGET, RESTORED, EARLIER} : Vote{TARGET, PEER_A};
    });
    dgb::AutoRatchet ar("", TARGET, BASE);
    expect_voting(run(ar, tracker_, tip));
    tip = build(1, [](int) { return Vote{TARGET, SELF_DEFAULT, RECENT}; });
    expect_activated(run(ar, tracker_, tip));
}

TEST_F(DgbRatchetOrigin, TwoPeersActivate)
{
    const uint256 tip = build_window([](int i) {
        return Vote{TARGET, (i % 2) ? PEER_B : PEER_A};
    });
    expect_activated(run(tip));
}

// Restored shares add no origin but keep their weight in the 95% vote: here
// they are 80% of the YES-votes, and self plus one live peer are the origins.
TEST_F(DgbRatchetOrigin, RestoredVotesCountInTheVoteGate)
{
    const uint256 tip = build_window([](int i) {
        switch (i % 10) {
        case 0:  return Vote{TARGET, PEER_A};
        case 5:  return Vote{TARGET, SELF_DEFAULT};
        default: return Vote{TARGET, RESTORED, EARLIER};
        }
    });
    expect_activated(run(tip));
}

// A vote above the target (37 while the target is 36) is a YES-vote and its
// sender an origin: the YES test is desired_version >= the target.
TEST_F(DgbRatchetOrigin, VoteAboveTheTargetIsAYesVoteAndAnOrigin)
{
    const uint256 tip = build_window([](int i) {
        return (i % 2) ? Vote{TARGET, SELF_DEFAULT} : Vote{TARGET + 1, PEER_A};
    });
    expect_activated(run(tip));
}

// An IPv6 peer is an origin, and one host seen over IPv4 and over IPv6 is two
// origins: the key is the address string.
TEST_F(DgbRatchetOrigin, SameHostOverIpv4AndIpv6IsTwoOrigins)
{
    const uint256 tip = build_window([](int i) {
        return Vote{TARGET, (i % 2) ? PEER_V6 : PEER_A};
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

// Self's earlier shares count as self: earlier self votes plus one live peer
// share activate.
TEST_F(DgbRatchetOrigin, EarlierSelfSharesPlusALivePeerShareActivate)
{
    const uint256 tip = build_window([](int i) {
        return (i == window() + 10) ? Vote{TARGET, PEER_A} : Vote{TARGET, SELF_DEFAULT, EARLIER};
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

// ---------------------------------------------------------------------------
// The VOTING -> CONFIRMED skip (a late joiner on a deep V36 chain) is behind
// the same rule.
// ---------------------------------------------------------------------------
TEST_F(DgbRatchetOrigin, DeepV36ChainFromOneOriginStaysVoting)
{
    const uint256 tip = build<dgb::MergedMiningShare>(3 * window() + 20, [](int) {
        return Vote{TARGET, PEER_A};
    });
    expect_voting(run(tip));
}

TEST_F(DgbRatchetOrigin, DeepV36ChainFromTwoOriginsSkipsToConfirmed)
{
    const uint256 tip = build<dgb::MergedMiningShare>(3 * window() + 20, [](int i) {
        return Vote{TARGET, (i % 2) ? PEER_B : PEER_A};
    });
    const Outcome o = run(tip);
    EXPECT_EQ(o.state, dgb::RatchetState::CONFIRMED);
    EXPECT_EQ(o.mint, TARGET);
}

// ---------------------------------------------------------------------------
// The state file.
// ---------------------------------------------------------------------------
// A file written before the rule (no marker) that says activated or confirmed
// is not honoured: the ratchet starts in VOTING and a one-origin window keeps
// it there.
TEST_F(DgbRatchetOrigin, StateFileWithoutTheMarkerIsNotHonoured)
{
    const uint256 tip = build_window([](int) { return Vote{TARGET, SELF_DEFAULT}; });
    for (const char* st : {"activated", "confirmed"}) {
        const std::string path = state_path(st);
        write_state(path, st, /*marker=*/false);
        dgb::AutoRatchet ar(path, TARGET, BASE);
        EXPECT_TRUE(ar.discarded_pre_origin_state()) << st;
        EXPECT_EQ(ar.state(), dgb::RatchetState::VOTING) << st;
        expect_voting(run(ar, tracker_, tip));
        std::remove(path.c_str());
    }
}

// A file with a field of the wrong type does not load at all: the ratchet
// starts in VOTING, whichever field is wrong.
TEST_F(DgbRatchetOrigin, StateFileWithAFieldOfTheWrongTypeStartsVoting)
{
    const std::string path = state_path("badtype");
    for (const char* body : {R"({"state":"confirmed","min_distinct_origins":"2"})",
                             R"({"state":"activated","min_distinct_origins":2,"confirm_count":"x"})",
                             R"(["confirmed"])"}) {
        std::ofstream(path) << body;
        dgb::AutoRatchet ar(path, TARGET, BASE);
        EXPECT_EQ(ar.state(), dgb::RatchetState::VOTING) << body;
    }
    std::remove(path.c_str());
}

// A file the rule wrote is honoured as before.
TEST_F(DgbRatchetOrigin, StateFileWithTheMarkerIsHonoured)
{
    const std::string path = state_path("marked");
    write_state(path, "confirmed", /*marker=*/true);
    dgb::AutoRatchet ar(path, TARGET, BASE);
    EXPECT_FALSE(ar.discarded_pre_origin_state());
    EXPECT_EQ(ar.state(), dgb::RatchetState::CONFIRMED);
    std::remove(path.c_str());
}

// An activation writes the marker, so the next start honours it.
TEST_F(DgbRatchetOrigin, ActivationWritesTheMarker)
{
    const std::string path = state_path("written");
    std::remove(path.c_str());
    const uint256 tip = build_window([](int i) {
        return Vote{TARGET, (i % 2) ? SELF_DEFAULT : PEER_A};
    });
    {
        dgb::AutoRatchet ar(path, TARGET, BASE);
        expect_activated(run(ar, tracker_, tip));
    }
    EXPECT_EQ(read_state(path).value("min_distinct_origins", 0), 2);
    dgb::AutoRatchet again(path, TARGET, BASE);
    EXPECT_FALSE(again.discarded_pre_origin_state());
    EXPECT_EQ(again.state(), dgb::RatchetState::ACTIVATED);
    std::remove(path.c_str());
}
