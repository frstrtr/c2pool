// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// #920: the BTC AutoRatchet activates V36 only when the window's YES-votes
// trace to at least MIN_DISTINCT_ORIGINS (2) distinct origins. Self (minted
// here) is one origin; each other origin is one peer IP address, counted only
// for a share stamped at or after the ratchet's live_since (its start plus
// the 600 s timestamp lead); a share restored from the database adds none.
// Driven through AutoRatchet::get_share_version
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

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <sstream>
#include <string>
#include <unistd.h>

namespace {

int64_t now_s()
{
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

// Share timestamps: kLive is past the live_since of any ratchet a case builds
// (its start + 600 s); kRecent a minute ago (shares minted just before a
// restart); kEarlier a day ago.
const uint32_t kLive    = static_cast<uint32_t>(now_s() + 3600);
const uint32_t kRecent  = static_cast<uint32_t>(now_s() - 60);
const uint32_t kEarlier = static_cast<uint32_t>(now_s() - 86400);

// A wall clock off the system clock by g_wall_offset seconds.
int64_t g_wall_offset = 0;
int64_t test_wall() { return now_s() + g_wall_offset; }

struct Vote {
    int64_t desired;
    NetService from;
    uint32_t stamp = kLive;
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

// A chain of V35 shares, share i (0 = oldest) voting vote_of(i), and one
// ratchet (no state file: it starts VOTING).
struct Rig {
    btc::ShareTracker tracker;
    btc::AutoRatchet ratchet;
    uint256 tip = uint256::ZERO;
    uint32_t next = 0;

    explicit Rig(int64_t (*wall_clock)() = nullptr) : ratchet("", 36, wall_clock) {}
    explicit Rig(const std::string& state_file) : ratchet(state_file, 36) {}

    void add(uint32_t count, const std::function<Vote(uint32_t)>& vote_of)
    {
        for (uint32_t k = 0; k < count; ++k, ++next) {
            auto* s = new btc::PaddingBugfixShare(hash_of(next), tip);
            s->m_bits = 0x1d00ffffu;
            s->m_max_bits = 0x1d00ffffu;
            s->m_min_header.m_bits = 0x1a00ffffu;
            s->m_subsidy = 625000000ULL;
            s->m_absheight = next;
            const Vote v = vote_of(next);
            s->m_timestamp = v.stamp;
            s->m_desired_version = v.desired;
            s->peer_addr = v.from;
            tracker.add(s);
            tip = hash_of(next);
        }
    }
    Outcome verdict()
    {
        const auto [mint, vote] = ratchet.get_share_version(tracker, tip);
        EXPECT_EQ(vote, 36);
        return {ratchet.state(), mint};
    }
};

// The ratchet's verdict on a full window.
Outcome run(const std::function<Vote(uint32_t)>& vote_of)
{
    const uint32_t len = btc::PoolConfig::chain_length();
    Rig rig;
    rig.add(len, vote_of);
    EXPECT_GE(rig.tracker.chain.get_height(rig.tip), static_cast<int32_t>(len));
    return rig.verdict();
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
    btc::YesVoteOrigins o(kLive);
    EXPECT_EQ(o.count(), 0);
    o.add(kRestored, kLive);
    EXPECT_EQ(o.count(), 0) << "a restored share adds no origin";
    o.add(kSelf, kLive);
    o.add(kSelfAny, kLive);
    o.add(kRestored, kLive);
    EXPECT_EQ(o.count(), 1) << "minted shares are one self origin";
    EXPECT_TRUE(btc::is_self_origin(kSelf));
    EXPECT_TRUE(btc::is_self_origin(kSelfAny));
    EXPECT_FALSE(btc::is_self_origin(kRestored));
    EXPECT_FALSE(btc::is_self_origin(kPeerA));
    EXPECT_EQ(btc::restored_share_origin(), kRestored);
    o.add(kPeerA, kLive);
    o.add(kPeerAOtherPort, kLive);
    EXPECT_EQ(o.count(), 2) << "one peer IP on two ports is one origin";
    o.add(kPeerB, kLive);
    EXPECT_EQ(o.count(), 3);
    EXPECT_EQ(btc::MIN_DISTINCT_ORIGINS, 2);
}

// A peer share stamped before live_since adds no origin; at live_since it
// does. Self counts whatever its timestamp.
TEST(BtcRatchetDistinctOrigin, PeerSharesBeforeLiveSinceAddNoOrigin)
{
    const int64_t live_since = 1'000'000;
    btc::YesVoteOrigins o(live_since);
    o.add(kPeerA, live_since - 1);
    EXPECT_EQ(o.count(), 0) << "a peer share stamped before live_since";
    o.add(kSelf, live_since - 86400);
    EXPECT_EQ(o.count(), 1) << "self, stamped long before";
    o.add(kPeerA, live_since);
    EXPECT_EQ(o.count(), 2) << "a peer share stamped at live_since";
}

// live_since is the start plus the share timestamp lead the accept check uses.
TEST(BtcRatchetDistinctOrigin, LiveSinceIsTheStartPlusTheTimestampLead)
{
    EXPECT_EQ(btc::SHARE_TIMESTAMP_LEAD_S, 600);
    const int64_t before = now_s();
    btc::AutoRatchet ar;
    const int64_t after = now_s();
    EXPECT_GE(ar.live_since(), before + 600);
    EXPECT_LE(ar.live_since(), after + 600);
}

// live_since only moves later: the start dated by today's wall clock plus the
// lead, or the current value when that is later.
TEST(BtcRatchetDistinctOrigin, LiveSinceOnlyMovesLater)
{
    // started at 1000 by a clock 3600 s behind, corrected since: 100 s later
    // the wall clock reads 1000 + 3600 + 100.
    EXPECT_EQ(btc::advance_live_since(1600, 1000 + 3600 + 100, 100), 1000 + 3600 + 600);
    // the same clock, unchanged
    EXPECT_EQ(btc::advance_live_since(1600, 1100, 100), 1600);
    // a clock set back
    EXPECT_EQ(btc::advance_live_since(1600, 1100 - 3600, 100), 1600);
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
    EXPECT_TRUE(activated(run(alternate(kPeerA, kPeerB)))) << "two peers";
    EXPECT_TRUE(activated(run([](uint32_t i) {
        const NetService m[3] = {kRestored, kSelf, kPeerA};
        return Vote{36, m[i % 3]};
    }))) << "restored + self + one peer";
}

// After a restart the window comes back as restored shares. A node whose only
// other origin was one peer, or a node alone, stays held.
TEST(BtcRatchetDistinctOrigin, RestoredSharesAddNoOrigin)
{
    EXPECT_TRUE(held(run(alternate(kRestored, kPeerA)))) << "restored + one peer";
    EXPECT_TRUE(held(run(alternate(kRestored, kSelf)))) << "restored + own mints";
    EXPECT_TRUE(held(run([](uint32_t) { return Vote{36, kRestored}; }))) << "restored only";
}

// One ratchet on a growing chain: held on a self-only window, it activates
// once a peer's YES-votes enter the window.
TEST(BtcRatchetDistinctOrigin, ActivatesWhenASecondOriginArrives)
{
    const uint32_t len = btc::PoolConfig::chain_length();
    Rig rig;
    rig.add(len, [](uint32_t) { return Vote{36, kSelf}; });
    EXPECT_TRUE(held(rig.verdict()));
    rig.add(10, [](uint32_t) { return Vote{36, kSelf}; });
    EXPECT_TRUE(held(rig.verdict()));
    rig.add(10, [](uint32_t) { return Vote{36, kPeerA}; });
    EXPECT_TRUE(activated(rig.verdict()));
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

// BTC stores only received shares, so after a restart this node's own earlier
// YES-votes come back from its one peer with the peer's address. Stamped
// before the start, they add no peer origin: its new mints alone stay held.
TEST(BtcRatchetDistinctOrigin, ReDownloadedOwnSharesAddNoOrigin)
{
    EXPECT_TRUE(held(run([](uint32_t i) {
        return (i % 2) ? Vote{36, kPeerA, kRecent} : Vote{36, kSelf};
    }))) << "own shares from a minute ago, back from the peer";
    EXPECT_TRUE(held(run([](uint32_t i) {
        return (i % 2) ? Vote{36, kPeerA, kEarlier} : Vote{36, kSelf};
    }))) << "a day ago";
    // Control: the peer's own shares after the start are a second origin.
    EXPECT_TRUE(activated(run(alternate(kSelf, kPeerA))));
}

// The same window grows by the peer's shares minted after the start: a peer
// origin then counts, and the ratchet activates.
TEST(BtcRatchetDistinctOrigin, APeerShareAfterTheStartActivates)
{
    const uint32_t len = btc::PoolConfig::chain_length();
    Rig rig;
    rig.add(len, [](uint32_t i) { return (i % 2) ? Vote{36, kPeerA, kRecent} : Vote{36, kSelf}; });
    EXPECT_TRUE(held(rig.verdict()));
    rig.add(10, [](uint32_t) { return Vote{36, kPeerA}; });
    EXPECT_TRUE(activated(rig.verdict()));
}

// The host started with its wall clock two hours behind and NTP set it right
// afterwards. The node's own shares from just before the restart (stamped by
// the right clock a minute ago) came back from a peer; at the next evaluation
// live_since follows the corrected clock, so they are still not an origin.
TEST(BtcRatchetDistinctOrigin, AClockSetForwardAfterTheStartKeepsOwnSharesOut)
{
    g_wall_offset = -7200;
    Rig rig(&test_wall);
    EXPECT_LE(rig.ratchet.live_since(), now_s() - 7200 + 600);
    rig.add(btc::PoolConfig::chain_length(),
            [](uint32_t i) { return (i % 2) ? Vote{36, kPeerA, kRecent} : Vote{36, kSelf}; });
    g_wall_offset = 0;   // NTP sets the clock right
    EXPECT_TRUE(held(rig.verdict()));
    EXPECT_GE(rig.ratchet.live_since(), now_s() + 600 - 2);
}

// A wall clock set back after the start leaves live_since where it was.
TEST(BtcRatchetDistinctOrigin, AClockSetBackAfterTheStartLeavesLiveSince)
{
    g_wall_offset = 0;
    Rig rig(&test_wall);
    const int64_t before = rig.ratchet.live_since();
    rig.add(btc::PoolConfig::chain_length(), [](uint32_t) { return Vote{36, kSelf}; });
    g_wall_offset = -7200;
    EXPECT_TRUE(held(rig.verdict()));
    EXPECT_EQ(rig.ratchet.live_since(), before);
    g_wall_offset = 0;
}

// ---------------------------------------------------------------------------
// The state file. A build with the guard writes min_distinct_origins on every
// save; a file without it was written before the guard. Its ACTIVATED loads as
// VOTING (the activation fields and the count cleared) and activates again
// only on two origins; its CONFIRMED is kept. The load reads every field
// before keeping any, and does not rewrite the file.
// ---------------------------------------------------------------------------
namespace {

std::string state_path(const char* name)
{
    const char* dir = std::getenv("TMPDIR");
    return std::string(dir ? dir : "/tmp") + "/btc_ratchet_origin_" + name + "_" +
           std::to_string(::getpid()) + ".json";
}

std::string write_state(const char* name, const std::string& body)
{
    const std::string path = state_path(name);
    std::ofstream(path) << body;
    return path;
}

std::string read_file(const std::string& path)
{
    std::ifstream f(path);
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

const char* kUnmarkedActivated =
    R"({"state":"activated","activated_at":5,"activated_height":7,"confirmed_at":0,"confirm_count":9,"target_version":36})";
const char* kMarkedActivated =
    R"({"state":"activated","activated_at":5,"activated_height":7,"confirmed_at":0,"confirm_count":9,"target_version":36,"min_distinct_origins":2})";

} // namespace

TEST(BtcRatchetDistinctOrigin, AnUnmarkedActivatedFileLoadsAsVoting)
{
    const std::string path = write_state("unmarked_activated", kUnmarkedActivated);
    {
        Rig rig(path);
        EXPECT_EQ(rig.ratchet.state(), btc::RatchetState::VOTING);
        EXPECT_EQ(rig.ratchet.mint_version_peek(), 35);
        EXPECT_EQ(rig.ratchet.confirm_count(), 0) << "the count is cleared";
        EXPECT_EQ(rig.ratchet.activated_height(), 0) << "the activation is cleared";
        EXPECT_EQ(read_file(path), kUnmarkedActivated) << "the load does not rewrite the file";
        // A window minted here alone stays held; a peer's YES-votes activate it.
        const uint32_t len = btc::PoolConfig::chain_length();
        rig.add(len, [](uint32_t) { return Vote{36, kSelf}; });
        EXPECT_TRUE(held(rig.verdict()));
        rig.add(10, [](uint32_t) { return Vote{36, kPeerA}; });
        EXPECT_TRUE(activated(rig.verdict()));
    }
    const auto saved = nlohmann::json::parse(read_file(path));
    EXPECT_EQ(saved.value("state", std::string()), "activated");
    EXPECT_EQ(saved.value("min_distinct_origins", 0), btc::MIN_DISTINCT_ORIGINS)
        << "a guarded build marks every save";
    std::remove(path.c_str());
}

TEST(BtcRatchetDistinctOrigin, AnUnmarkedConfirmedFileIsKept)
{
    const std::string body =
        R"({"state":"confirmed","activated_at":5,"activated_height":7,"confirmed_at":11,"confirm_count":4,"target_version":36})";
    const std::string path = write_state("unmarked_confirmed", body);
    btc::AutoRatchet r(path);
    EXPECT_EQ(r.state(), btc::RatchetState::CONFIRMED);
    EXPECT_EQ(r.mint_version_peek(), 36);
    EXPECT_EQ(r.confirm_count(), 4);
    EXPECT_EQ(read_file(path), body) << "kept, not marked: the load does not rewrite the file";
    std::remove(path.c_str());
}

TEST(BtcRatchetDistinctOrigin, AMarkedFileIsHonoured)
{
    {
        const std::string path = write_state("marked_activated", kMarkedActivated);
        btc::AutoRatchet r(path);
        EXPECT_EQ(r.state(), btc::RatchetState::ACTIVATED);
        EXPECT_EQ(r.mint_version_peek(), 36);
        EXPECT_EQ(r.confirm_count(), 9);
        EXPECT_EQ(r.activated_height(), 7);
        std::remove(path.c_str());
    }
    {
        const std::string path = write_state("marked_confirmed",
            R"({"state":"confirmed","confirm_count":4,"target_version":36,"min_distinct_origins":2})");
        btc::AutoRatchet r(path);
        EXPECT_EQ(r.state(), btc::RatchetState::CONFIRMED);
        EXPECT_EQ(r.mint_version_peek(), 36);
        EXPECT_EQ(r.confirm_count(), 4);
        std::remove(path.c_str());
    }
}

// A field that fails to read leaves the ratchet as constructed: nothing of
// the file is kept, not even its state.
TEST(BtcRatchetDistinctOrigin, AFileWithABadFieldLoadsNothing)
{
    const std::string path = write_state("bad_field",
        R"({"state":"confirmed","confirm_count":"four","target_version":36,"min_distinct_origins":2})");
    btc::AutoRatchet r(path);
    EXPECT_EQ(r.state(), btc::RatchetState::VOTING);
    EXPECT_EQ(r.mint_version_peek(), 35);
    EXPECT_EQ(r.confirm_count(), 0);
    std::remove(path.c_str());
}
