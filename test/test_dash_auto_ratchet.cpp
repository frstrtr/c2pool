// SPDX-License-Identifier: AGPL-3.0-or-later
// DASH v36-native MINT-side accept-floor auto-ratchet KAT.
//
// FENCED, additive (no production call site touched -- pins the pure free functions
// in src/impl/dash/auto_ratchet.hpp). Mirrors the dgb-scrypt oracle
// update_min_protocol_version (data.py:715-719):
//     minpver    = getattr(share.net, 'MINIMUM_PROTOCOL_VERSION', 1700)
//     newminpver = getattr(share.net, 'NEW_MINIMUM_PROTOCOL_VERSION', minpver)
//     if (counts is not None) and (minpver < newminpver):
//         if counts.get(share.VERSION, 0) >= sum(counts.itervalues())*95//100:
//             share.net.MINIMUM_PROTOCOL_VERSION = newminpver
//
// counts is the WORK-WEIGHTED get_desired_version_weights map -- each share weighted
// by target_to_average_attempts(target), keyed by desired_version, looked up by the
// best share VERSION. The cold floor 1700 is the DASH oracle net constant
// (frstrtr/p2pool-dash networks/dash.py:23, == config_pool.hpp MINIMUM_PROTOCOL_VERSION).
//
// TARGET below is a v36-successor floor STAND-IN: the DASH oracle has no
// NEW_MINIMUM_PROTOCOL_VERSION, so the concrete ratchet target is a c2pool v36-native
// choice made at the S8 wire-up (see auto_ratchet.hpp ORACLE NOTE). The KAT exercises
// the decision MATH, which is oracle-faithful independent of the target's value.
//
// The window the runtime samples is anchor = nth_parent(prev, CHAIN_LENGTH*9/10),
// size = CHAIN_LENGTH/10 -- the window version_negotiation.hpp negotiation_window
// describes. CL below is a stand-in CHAIN_LENGTH.
//
// Every expectation is hand-derived from the oracle formula. MUST appear in BOTH this
// dir CMakeLists.txt AND the build.yml --target allowlists (there are TWO), or it
// becomes a NOT_BUILT sentinel that silently passes.

#include <impl/dash/auto_ratchet.hpp>
#include <impl/dash/config_pool.hpp>            // COLD 1700 / NEW_MINIMUM 3600 crossing constants
#include <impl/dash/min_protocol_gate.hpp>      // MinProtocolGate — LIVE handshake accept gate
#include <impl/dash/version_activation_latch.hpp> // VOTING->ACTIVATED->CONFIRMED state machine
#include <impl/dash/version_negotiation.hpp>    // 60% weighted successor gate

#include <core/netaddress.hpp>     // NetService (share peer_addr)
#include <core/target_utils.hpp>   // chain::target_to_average_attempts, bits_to_target
#include <core/uint256.hpp>  // uint288

#include <algorithm>
#include <map>
#include <vector>
#include <gtest/gtest.h>

namespace {

uint288 u(uint64_t n) { return uint288(n); }

// 2^k as a uint288 -- the scale of a real target_to_average_attempts (ttaa(2^k-1)
// = 2^(256-k)), so the boundary/overflow cases run at consensus magnitudes.
uint288 pow2(unsigned k) {
    uint288 v = u(1);
    for (unsigned i = 0; i < k; ++i) v = v * uint32_t(2);
    return v;
}

constexpr uint32_t COLD   = 1700;  // DASH oracle dash.py:23 MINIMUM_PROTOCOL_VERSION
constexpr uint32_t TARGET = 3600;  // v36-successor floor STAND-IN (set at S8 wire-up)

// #920: the pre-#920 cases below pin the WEIGHT math, so they run with the distinct-
// origin precondition satisfied (self + one peer). The origin cases are at the end.
constexpr int MULTI = dash::MIN_DISTINCT_ORIGINS;

}  // namespace

// ============================================================================
// Pure ratchet -- dash::ratchet_min_protocol_version (oracle dict-branch)
// ============================================================================

// --- guard: floor already at/above target -> no-op (minpver < newminpver false)
TEST(DashAutoRatchet, AlreadyAtTargetIsNoOp) {
    EXPECT_EQ(dash::ratchet_min_protocol_version({{36, u(100)}}, 36, TARGET, TARGET), TARGET);
    EXPECT_EQ(dash::ratchet_min_protocol_version({{36, u(100)}}, 36, TARGET + 1, TARGET), TARGET + 1);
}

// --- unanimous support -> ratchet cold floor up to target -------------------
TEST(DashAutoRatchet, UnanimousRatchets) {
    EXPECT_EQ(dash::ratchet_min_protocol_version({{36, u(100)}}, 36, COLD, TARGET), TARGET);
}

// --- exactly 95% (sum=100, best=95) -> 95 >= 100*95//100=95 -> ratchet -------
TEST(DashAutoRatchet, Exactly95PercentRatchets) {
    auto w = std::map<uint64_t, uint288>{{36, u(95)}, {35, u(5)}};
    EXPECT_EQ(dash::ratchet_min_protocol_version(w, 36, COLD, TARGET), TARGET);
}

// --- just below 95% (sum=100, best=94) -> 94 >= 95 false -> stays cold -------
TEST(DashAutoRatchet, JustBelow95PercentStaysCold) {
    auto w = std::map<uint64_t, uint288>{{36, u(94)}, {35, u(6)}};
    EXPECT_EQ(dash::ratchet_min_protocol_version(w, 36, COLD, TARGET), COLD);
}

// --- floor-div vs cross-multiply BOUNDARY: sum=101, best=95.
//     oracle floor: 95 >= floor(101*95/100)=floor(95.95)=95 -> RATCHET.
//     cross-mult (best*100 >= sum*95): 9500 >= 9595 false -> would NOT ratchet.
//     Proves the function floor-divides like the oracle, not cross-mults.
TEST(DashAutoRatchet, FloorDivBoundaryRatchets) {
    auto w = std::map<uint64_t, uint288>{{36, u(95)}, {35, u(6)}};  // sum=101
    EXPECT_EQ(dash::ratchet_min_protocol_version(w, 36, COLD, TARGET), TARGET);
}

// --- best version absent from the map -> best_weight 0 -> stays cold ---------
TEST(DashAutoRatchet, BestVersionAbsentStaysCold) {
    EXPECT_EQ(dash::ratchet_min_protocol_version({{35, u(100)}}, 36, COLD, TARGET), COLD);
}

// --- empty window: 0 >= 0*95//100=0 -> oracle ratchets (counts={} != None).
//     The None-guard is the CALL-SITE job; the pure fn mirrors the dict-branch.
TEST(DashAutoRatchet, EmptyWindowMirrorsOracleDictBranch) {
    EXPECT_EQ(dash::ratchet_min_protocol_version({}, 36, COLD, TARGET), TARGET);
}

// --- consensus-magnitude weights (2^256-scale), no overflow in total*95 ------
TEST(DashAutoRatchet, ConsensusMagnitudeNoOverflow) {
    uint288 unit = pow2(256);
    uint288 best = unit; for (int i = 1; i < 96; ++i) best = best + unit;   // 96 * 2^256
    uint288 rest = unit; for (int i = 1; i < 4;  ++i) rest = rest + unit;   //  4 * 2^256
    auto w = std::map<uint64_t, uint288>{{36, best}, {35, rest}};
    EXPECT_EQ(dash::ratchet_min_protocol_version(w, 36, COLD, TARGET), TARGET);
}

// ============================================================================
// THE GAP-CLOSING ASSERT (integrator #357 follow-up #2): the WEIGHTED decision
// must DIVERGE from the PLAIN-COUNT decision on a crafted window. If the ratchet
// ever regressed to consuming a flat count, this test flips red.
// ============================================================================

// Crafted window: v36 is a single HEAVY share (dominant WORK); v35 is ten TINY
// shares (dominant COUNT). Best share VERSION = 36.
//   WEIGHTED: v36=1000, v35=10, total=1010 -> 1000 >= 1010*95//100=959 -> RATCHET.
//   FLAT:     v36=1,    v35=10, total=11   -> 1    >= 11*95//100=10     -> stays COLD.
// Same window, same best_version, full window present -> opposite decisions.
TEST(DashAutoRatchet, WeightedDivergesFromPlainCount) {
    std::vector<dash::VersionWork> window;
    for (int i = 0; i < 10; ++i) window.push_back({35, u(1)});  // 10 tiny v35 shares
    window.push_back({36, u(1000)});                            // 1 heavy v36 share

    auto weighted = dash::accumulate_version_weights(window);
    auto flat     = dash::accumulate_version_counts(window);

    const int32_t CL = 100;  // full window present (parent_height >= CL) for both arms

    const uint32_t weighted_decision =
        dash::apply_min_protocol_ratchet_decision(CL, CL, weighted, 36, COLD, TARGET, MULTI);
    const uint32_t flat_decision =
        dash::apply_min_protocol_ratchet_decision(CL, CL, flat, 36, COLD, TARGET, MULTI);

    EXPECT_EQ(weighted_decision, TARGET);  // work-weighted -> ratchets
    EXPECT_EQ(flat_decision,     COLD);    // plain-count   -> does NOT ratchet
    EXPECT_NE(weighted_decision, flat_decision);  // the divergence is the whole point
}

// ============================================================================
// apply_min_protocol_ratchet_decision -- RUNTIME WIRING full-window guard
// ============================================================================

constexpr int32_t CL = 100;  // stand-in CHAIN_LENGTH for the window guard

// --- FULL-WINDOW GUARD: parent_height < CHAIN_LENGTH -> NEVER lift, even when the
//     partial window is unanimous. Fresh-node bug the wiring exists to prevent.
TEST(DashAutoRatchetWiring, ShortChainNeverLifts) {
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};  // unanimous
    EXPECT_EQ(dash::ratchet_min_protocol_version(w, 36, COLD, TARGET), TARGET);  // pure fn would
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL - 1, CL, w, 36, COLD, TARGET, MULTI), COLD);
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(0,      CL, w, 36, COLD, TARGET, MULTI), COLD);
}

// --- empty window + short chain -> no lift.
TEST(DashAutoRatchetWiring, ShortChainEmptyWindowNoLift) {
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL - 1, CL, {}, 36, COLD, TARGET, MULTI), COLD);
}

// --- FULL WINDOW present (parent_height >= CHAIN_LENGTH) + unanimous -> lift.
TEST(DashAutoRatchetWiring, FullWindowUnanimousLifts) {
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL,     CL, w, 36, COLD, TARGET, MULTI), TARGET);
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL * 5, CL, w, 36, COLD, TARGET, MULTI), TARGET);
}

// --- FULL WINDOW present but best < 95% -> stays cold (delegates to pure fn).
TEST(DashAutoRatchetWiring, FullWindowBelow95StaysCold) {
    auto w = std::map<uint64_t, uint288>{{36, u(94)}, {35, u(6)}};  // sum=100, 94<95
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, COLD, TARGET, MULTI), COLD);
}

// --- already at/above target short-circuits regardless of window/height (latch).
TEST(DashAutoRatchetWiring, AlreadyAtTargetShortCircuits) {
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, TARGET, TARGET, MULTI), TARGET);
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(0,  CL, w, 36, TARGET, TARGET, MULTI), TARGET);
}

// ============================================================================
// RUNTIME WIRE-UP KATs (branch dash/v36-ratchet-wireup). The pure decision above
// is proven; these pin the floor composition around the node.cpp consumer and the
// related pure rules:
//   * the floor constants are the DASH-native 1700 -> 3600 pair,
//   * the LIVE handshake gate (MinProtocolGate + the atomic-runtime max() the node
//     composes in handle_version) admits 1700 and 3600 peers at the 1700 floor and
//     only >= 3600 peers at the 3600 floor,
//   * the node's best_desired>=36 SAFETY GUARD is necessary (the raw decision keyed
//     on desired_version 16 lifts on a window where every share desires 16),
//   * the VOTING->ACTIVATED->CONFIRMED latch driven by the SAME 95% verdict,
//   * the 60% weighted successor rule (version_negotiation.hpp; not part of share
//     admission, which applies the share-type rule).
// ============================================================================

// The wire-up constants ARE the DASH-native crossing pair (config_pool.hpp SSOT).
TEST(DashRatchetCrossing, ConstantsAreDashNativeCrossingPair) {
    EXPECT_EQ(dash::SharechainConfig::MINIMUM_PROTOCOL_VERSION,     COLD);    // 1700 cold
    EXPECT_EQ(dash::SharechainConfig::NEW_MINIMUM_PROTOCOL_VERSION, TARGET);  // 3600 ratchet target
    EXPECT_EQ(dash::SharechainConfig::ADVERTISED_PROTOCOL_VERSION,  TARGET);  // 3600 v36 advert >= target
}

// The effective floor the node's handle_version composes: max(operator knob,
// atomic auto-ratchet floor). Mirrors src/impl/dash/node.hpp handle_version.
static uint32_t effective_floor(uint32_t operator_knob, uint32_t runtime_ratchet) {
    return std::max(operator_knob, runtime_ratchet);
}

// BACKWARD-COMPAT (item 6d): on the public profile both the operator knob and the
// runtime floor sit at the cold 1700 floor (the ratchet runs only on a best share of
// share type >= 36, and the public sharechain is share type 16), so a p2pool-dash
// peer advertising 1700 — and a peer advertising 3600 — are BOTH admitted.
TEST(DashRatchetCrossing, PreCrossingAdmitsLegacyAndV36Peers) {
    dash::MinProtocolGate gate;  // default operator knob = 1700
    const uint32_t runtime = COLD;  // m_runtime_min_protocol_version seed (pre-ratchet)
    const uint32_t floor = effective_floor(gate.min_version, runtime);
    EXPECT_EQ(floor, COLD);
    EXPECT_GE(1700u, floor);            // legacy peer advertising 1700 admitted
    EXPECT_TRUE(1700u >= floor);
    EXPECT_TRUE(3600u >= floor);        // v36-advertising peer admitted too
    EXPECT_FALSE(1699u >= floor);       // genuinely below-floor peer still rejected
}

// FLOOR ENFORCEMENT (item 6c): with the atomic runtime floor at 3600 (the value
// apply_min_protocol_ratchet lifts it to, on a best share of share type >= 36), the
// composed effective floor rejects 1700 peers and admits only >= 3600 (v36) peers.
TEST(DashRatchetCrossing, PostCrossingRejectsLegacyAdmitsV36) {
    dash::MinProtocolGate gate;  // operator knob still cold 1700 (auto-ratchet drives it)
    const uint32_t runtime = TARGET;  // ratchet has lifted the atomic to 3600
    const uint32_t floor = effective_floor(gate.min_version, runtime);
    EXPECT_EQ(floor, TARGET);
    EXPECT_FALSE(1700u >= floor);       // legacy 1700 peer now REJECTED
    EXPECT_FALSE(3599u >= floor);       // just-below-target rejected
    EXPECT_TRUE(3600u >= floor);        // v36 peer admitted
}

// PRIVATE/ISOLATED v36 SHARECHAIN floor (config_pool.hpp ShareProfile): advert
// AND accept floor 3601, strictly above the public ratchet target, so a c2pool-dash
// build without v36 isolated support (advert 3600) is refused at the handshake. The
// pure decision treats it as latched (current >= target: returned unchanged, never
// lowered to 3600), and the composed floor refuses 1700 and 3600 and admits 3601.
// The public profile stays the master pair (cold 1700, advert 3600).
TEST(DashRatchetCrossing, IsolatedFloorAboveTargetLatchedRefuses3600) {
    const auto& iso = dash::SharechainConfig::ISOLATED_V36_PROFILE;
    const auto& pub = dash::SharechainConfig::PUBLIC_PROFILE;
    EXPECT_EQ(iso.ratchet_floor_protocol_version, 3601u);
    EXPECT_EQ(iso.advertised_protocol_version, iso.ratchet_floor_protocol_version);
    EXPECT_GT(iso.ratchet_floor_protocol_version, TARGET);
    EXPECT_GT(iso.advertised_protocol_version, dash::SharechainConfig::ADVERTISED_PROTOCOL_VERSION);
    EXPECT_EQ(pub.ratchet_floor_protocol_version, COLD);
    EXPECT_EQ(pub.advertised_protocol_version, TARGET);
    EXPECT_EQ(dash::SharechainConfig::NEW_MINIMUM_PROTOCOL_VERSION, TARGET);  // public target untouched

    const uint32_t seed = iso.ratchet_floor_protocol_version;
    auto all_v36 = std::map<uint64_t, uint288>{{36, u(100)}};
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, all_v36, 36, seed, TARGET, MULTI), seed);
    EXPECT_EQ(dash::ratchet_min_protocol_version(all_v36, 36, seed, TARGET), seed);

    dash::MinProtocolGate gate;  // default operator knob = 1700 cannot lower it
    const uint32_t floor = effective_floor(gate.min_version, seed);
    EXPECT_EQ(floor, seed);
    EXPECT_FALSE(1700u >= floor);   // p2pool-dash refused
    EXPECT_FALSE(3600u >= floor);   // build without v36 isolated support refused
    EXPECT_TRUE(3601u >= floor);    // this build admitted
}

// SAFETY GUARD RATIONALE: node.cpp apply_min_protocol_ratchet runs only on a best
// share of share type >= 36, keys the tally on that share's m_desired_version VOTE,
// and requires best_desired >= 36. This test proves the desired_version guard is
// NECESSARY: over a window where every share desires v16, the raw decision keyed
// on 16 WOULD lift the floor to 3600. The node's >=36 guard is what prevents that;
// keyed on 36 with a 100%-v16 window the decision stays COLD.
TEST(DashRatchetCrossing, GuardPreventsPreCrossingFalseLift) {
    auto all_v16 = std::map<uint64_t, uint288>{{16, u(100)}};  // unanimous pre-crossing
    // Raw decision keyed on the CURRENT vote (16): weights[16]=100% -> WOULD lift.
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, all_v16, 16, COLD, TARGET, MULTI),
              TARGET);  // <-- the danger the node's best_desired>=36 guard blocks
    // Keyed on the crossing vote (36): weights[36]=0 -> stays COLD (correct).
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, all_v16, 36, COLD, TARGET, MULTI),
              COLD);
}

// STATE MACHINE (item 6a): drives the VOTING->ACTIVATED->CONFIRMED latch
// (version_activation_latch.hpp, no production call site) with the SAME 95%
// work-weighted verdict the accept-floor ratchet decision returns. We synthesize a
// window that has crossed (v36 holds >=95% by work), feed the ratchet's own verdict
// into the latch, and assert the progression + the pre-confirmation revert.
TEST(DashRatchetCrossing, LatchDrivenByRatchetVerdict) {
    namespace val = dash::version_activation_latch;
    // Crossed window: v36 heavy (work 96), v16 light (work 4) -> 96 >= 100*95//100=95.
    auto crossed = std::map<uint64_t, uint288>{{36, u(96)}, {16, u(4)}};
    const bool crossed_active =
        dash::apply_min_protocol_ratchet_decision(CL, CL, crossed, 36, COLD, TARGET, MULTI) == TARGET;
    EXPECT_TRUE(crossed_active);  // the ratchet fires -> the latch's "active" input

    val::ActivationLatch latch;
    latch.confirm_span = 10;  // short span so the KAT need not walk 2*CHAIN_LENGTH
    EXPECT_EQ(latch.state, val::LatchState::Voting);

    latch.observe(crossed_active, /*height=*/100);
    EXPECT_EQ(latch.state, val::LatchState::Activated);
    EXPECT_EQ(latch.activated_height, 100u);

    // Sustained past the span -> CONFIRMED (irreversible).
    latch.observe(crossed_active, /*height=*/111);  // 111-100=11 >= span 10
    EXPECT_EQ(latch.state, val::LatchState::Confirmed);
    latch.observe(false, /*height=*/200);  // a later dip cannot un-confirm
    EXPECT_EQ(latch.state, val::LatchState::Confirmed);

    // A pre-confirmation dip reverts ACTIVATED -> VOTING (crossing was not real).
    val::ActivationLatch latch2;
    latch2.confirm_span = 10;
    latch2.observe(true, 100);
    EXPECT_EQ(latch2.state, val::LatchState::Activated);
    latch2.observe(false, 105);  // dip before the span elapsed
    EXPECT_EQ(latch2.state, val::LatchState::Voting);
}

// 60% WEIGHTED SUCCESSOR RULE (item 6b): successor_switch_allowed consumes the
// WORK-WEIGHTED tally (not a flat count) and clears at exactly 60% by work. Share
// admission does not call it: it applies the share-type rule (share_check.hpp
// verify_version_transition).
TEST(DashRatchetCrossing, SuccessorGateIsSixtyPercentByWork) {
    namespace vn = dash::version_negotiation;
    // Exactly 60% by work -> allowed (have >= total*60/100: 60 >= 60).
    EXPECT_TRUE(vn::successor_switch_allowed({{16, u(40)}, {36, u(60)}}, 36));
    // Just below 60% -> rejected.
    EXPECT_FALSE(vn::successor_switch_allowed({{16, u(41)}, {36, u(59)}}, 36));
    // Empty tally -> rejected (no support window).
    EXPECT_FALSE(vn::successor_switch_allowed({}, 36));
}

// The successor gate is WORK-weighted, not flat-count: one heavy v36 share outvotes
// many tiny v16 shares. Guards the same F10 divergence the accept-floor ratchet does.
TEST(DashRatchetCrossing, SuccessorGateIsWeightedNotFlatCount) {
    namespace vn = dash::version_negotiation;
    // 1 heavy v36 (work 70) vs 9 tiny v16 (work 1 each = 9). By WORK: 70/79 = 88% -> pass.
    // By flat COUNT it would be 1/10 = 10% -> fail. Proves the weighting.
    auto weights = std::map<uint64_t, uint288>{{36, u(70)}, {16, u(9)}};
    EXPECT_TRUE(vn::successor_switch_allowed(weights, 36));
}

// ============================================================================
// #920 DISTINCT-ORIGIN PRECONDITION. A 95% supermajority that traces to ONE origin
// (self alone, or one relaying peer) must NOT lift the floor; a genuine multi-origin
// crossing -- including the legitimate 2-operator pool -- still must.
// ============================================================================

namespace {
const NetService SELF{};                         // locally minted (default, localhost:0)
const NetService SELF_ZERO{"0.0.0.0", 0};        // the other local marker
const NetService RESTORED{"database", 0};        // loaded from the share store (node.cpp)
const NetService PEER_A{"10.0.0.1", 8999};
const NetService PEER_A_NEW_PORT{"10.0.0.1", 51234};  // PEER_A after a reconnect
const NetService PEER_B{"10.0.0.2", 8999};

// n YES-votes (desired 36), all received from `from`.
std::vector<dash::VoteOrigin> yes_window(int n, const NetService& from) {
    return std::vector<dash::VoteOrigin>(n, dash::VoteOrigin{36, from});
}
}  // namespace

TEST(DashRatchetDistinctOrigin, SelfMarkersCollapseToOneOrigin) {
    EXPECT_TRUE(dash::is_self_origin(SELF));
    EXPECT_TRUE(dash::is_self_origin(SELF_ZERO));
    EXPECT_FALSE(dash::is_self_origin(PEER_A));
    EXPECT_FALSE(dash::is_self_origin(PEER_A_NEW_PORT));
    auto w = yes_window(5, SELF);
    auto z = yes_window(5, SELF_ZERO);
    w.insert(w.end(), z.begin(), z.end());
    EXPECT_EQ(dash::count_distinct_yes_origins(w, 36), 1);
}

// The restored marker is the loader's one value, and it is neither self nor a
// peer.
TEST(DashRatchetDistinctOrigin, RestoredMarkerIsNeitherSelfNorPeer) {
    EXPECT_EQ(dash::restored_share_origin(), RESTORED);
    EXPECT_TRUE(dash::is_restored_origin(RESTORED));
    EXPECT_FALSE(dash::is_self_origin(RESTORED));
    EXPECT_FALSE(dash::is_restored_origin(SELF));
    EXPECT_FALSE(dash::is_restored_origin(SELF_ZERO));
    EXPECT_FALSE(dash::is_restored_origin(PEER_A));
    // Same host string on a real port: a peer, not the marker.
    EXPECT_FALSE(dash::is_restored_origin(NetService{"database", 8999}));
}

// A window restored from the store alone has no origin at all.
TEST(DashRatchetDistinctOrigin, RestoredOnlyWindowHasNoOrigin) {
    EXPECT_EQ(dash::count_distinct_yes_origins(yes_window(CL / 10, RESTORED), 36), 0);
}

TEST(DashRatchetDistinctOrigin, OnlyYesVotesCount) {
    // PEER_A votes 16 (NO) and must not count as an origin of the v36 supermajority.
    auto w = yes_window(9, SELF);
    w.push_back({16, PEER_A});
    EXPECT_EQ(dash::count_distinct_yes_origins(w, 36), 1);
    w.push_back({36, PEER_A});
    EXPECT_EQ(dash::count_distinct_yes_origins(w, 36), 2);
    // A YES-vote is a vote for exactly the gate's version: the 95% gate tallies
    // weights[36] alone, so a v37 vote is not part of a v36 supermajority.
    w.push_back({37, PEER_B});
    EXPECT_EQ(dash::count_distinct_yes_origins(w, 36), 2);
}

// RESTART: a node alone on its chain restarts. The older part of the window was
// restored from the share store (peer_addr "database":0), the newer part minted
// since. The restored part adds no origin; the new mints are self: ONE origin,
// and the floor does not lift.
TEST(DashRatchetDistinctOrigin, RestoredSharesPlusOwnMintsAreOneOrigin) {
    auto window = yes_window(CL / 20, RESTORED);
    auto minted = yes_window(CL / 20, SELF);
    window.insert(window.end(), minted.begin(), minted.end());
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};
    const int origins = dash::count_distinct_yes_origins(window, 36);
    EXPECT_EQ(origins, 1);
    EXPECT_EQ(dash::ratchet_min_protocol_version(w, 36, COLD, TARGET), TARGET);  // weight alone would
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, COLD, TARGET, origins), COLD);
}

// RESTART of a node that does not vote YES itself: every YES-vote in its window
// came from ONE peer. The older part is the restored copy of that peer's shares,
// the newer part the same peer's new shares. One author: ONE origin, the floor
// does not lift (the store keeps no origin, so the restored part is not self).
TEST(DashRatchetDistinctOrigin, RestoredSharesPlusSamePeerDoNotLift) {
    auto window = yes_window(CL / 20, RESTORED);
    auto other  = yes_window(CL / 20, PEER_A);
    window.insert(window.end(), other.begin(), other.end());
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};
    const int origins = dash::count_distinct_yes_origins(window, 36);
    EXPECT_EQ(origins, 1);
    EXPECT_EQ(dash::ratchet_min_protocol_version(w, 36, COLD, TARGET), TARGET);  // weight alone would
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, COLD, TARGET, origins), COLD);
}

// COMPANION: after a restart, a fresh mint (self) and one peer still lift; the
// restored part neither helps nor blocks.
TEST(DashRatchetDistinctOrigin, RestoredSharesPlusSelfPlusOnePeerLift) {
    auto window = yes_window(CL / 20, RESTORED);
    auto minted = yes_window(1, SELF);
    auto other  = yes_window(CL / 20, PEER_A);
    window.insert(window.end(), minted.begin(), minted.end());
    window.insert(window.end(), other.begin(), other.end());
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};
    const int origins = dash::count_distinct_yes_origins(window, 36);
    EXPECT_EQ(origins, 2);
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, COLD, TARGET, origins), TARGET);
}

// COMPANION: two peers behind a restored part also lift.
TEST(DashRatchetDistinctOrigin, RestoredSharesPlusTwoPeersLift) {
    auto window = yes_window(CL / 20, RESTORED);
    auto a = yes_window(CL / 40, PEER_A);
    auto b = yes_window(CL / 40, PEER_B);
    window.insert(window.end(), a.begin(), a.end());
    window.insert(window.end(), b.begin(), b.end());
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};
    const int origins = dash::count_distinct_yes_origins(window, 36);
    EXPECT_EQ(origins, 2);
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, COLD, TARGET, origins), TARGET);
}

// Origins are keyed by IP address: one peer seen on two ports is one origin.
TEST(DashRatchetDistinctOrigin, SamePeerIpOnTwoPortsIsOneOrigin) {
    auto window = yes_window(CL / 20, PEER_A);
    auto again  = yes_window(CL / 20, PEER_A_NEW_PORT);
    window.insert(window.end(), again.begin(), again.end());
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};
    const int origins = dash::count_distinct_yes_origins(window, 36);
    EXPECT_EQ(origins, 1);
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, COLD, TARGET, origins), COLD);
}

// THE #920 BUG: a node alone on its sharechain, 100% desired_version=36, full window.
// The weight gate alone lifts; the origin precondition must hold it COLD.
TEST(DashRatchetDistinctOrigin, SelfAuthoredSupermajorityDoesNotLift) {
    auto window = yes_window(CL / 10, SELF);
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};
    const int origins = dash::count_distinct_yes_origins(window, 36);
    EXPECT_EQ(origins, 1);
    EXPECT_EQ(dash::ratchet_min_protocol_version(w, 36, COLD, TARGET), TARGET);  // weight alone would
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, COLD, TARGET, origins), COLD);
}

// The relayed shape: every YES-vote arrives through ONE external peer.
TEST(DashRatchetDistinctOrigin, SinglePeerRelayedSupermajorityDoesNotLift) {
    auto window = yes_window(CL / 10, PEER_A);
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};
    const int origins = dash::count_distinct_yes_origins(window, 36);
    EXPECT_EQ(origins, 1);
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, COLD, TARGET, origins), COLD);
}

// COMPANION: the legitimate 2-operator crossing (self + the other node) still lifts.
TEST(DashRatchetDistinctOrigin, TwoOperatorCrossingLifts) {
    auto window = yes_window(5, SELF);
    auto other  = yes_window(5, PEER_A);
    window.insert(window.end(), other.begin(), other.end());
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};
    const int origins = dash::count_distinct_yes_origins(window, 36);
    EXPECT_EQ(origins, 2);
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, COLD, TARGET, origins), TARGET);
}

// COMPANION: two external origins with no local YES-vote also lifts.
TEST(DashRatchetDistinctOrigin, TwoExternalOriginsLift) {
    auto window = yes_window(5, PEER_A);
    auto other  = yes_window(5, PEER_B);
    window.insert(window.end(), other.begin(), other.end());
    auto w = std::map<uint64_t, uint288>{{36, u(100)}};
    const int origins = dash::count_distinct_yes_origins(window, 36);
    EXPECT_EQ(origins, 2);
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, COLD, TARGET, origins), TARGET);
}

// The origin precondition never substitutes for weight: 2 origins below 95% stays cold.
TEST(DashRatchetDistinctOrigin, OriginsDoNotOverrideWeightGate) {
    auto w = std::map<uint64_t, uint288>{{36, u(94)}, {16, u(6)}};
    EXPECT_EQ(dash::apply_min_protocol_ratchet_decision(CL, CL, w, 36, COLD, TARGET, MULTI), COLD);
}

// ============================================================================
// The node's origin window IS its weight window. apply_min_protocol_ratchet reads
// get_desired_version_weights and get_desired_version_origins at the same
// (anchor, size); both walk version_negotiation.hpp for_each_weighted_window_share
// (same min(size, height) clamp, same live-share filter). Pinned on a real
// dash::ShareChain at a size below, at and above the anchor height.
// ============================================================================

namespace {
uint256 chain_hash(uint8_t tag) {
    std::vector<unsigned char> v(32, 0x00);
    v[0] = tag; v[30] = 0x92; v[31] = 0x0a;
    return uint256(v);
}
}  // namespace

TEST(DashRatchetOriginWindow, OriginWindowIsTheWeightWindow) {
    namespace vn = dash::version_negotiation;
    constexpr uint32_t BITS = 0x1d00ffffu;
    const uint288 per_share = chain::target_to_average_attempts(chain::bits_to_target(BITS));
    const NetService from[] = {RESTORED, SELF, PEER_A, PEER_A_NEW_PORT, PEER_B, SELF_ZERO};

    dash::ShareChain ch;
    uint256 prev;
    std::vector<dash::VoteOrigin> walk;  // expected walk order: tip back to genesis
    constexpr uint8_t N = 12;
    for (uint8_t i = 1; i <= N; ++i) {
        auto* s = new dash::DashShare();
        s->m_hash = chain_hash(i);
        s->m_prev_hash = prev;
        s->m_bits = s->m_max_bits = BITS;
        s->m_desired_version = (i % 4 == 0) ? 16 : 36;
        s->peer_addr = from[i % 6];
        walk.insert(walk.begin(),
                    dash::VoteOrigin{static_cast<int64_t>(s->m_desired_version), s->peer_addr});
        ch.add(s);
        prev = s->m_hash;
    }
    const uint256 tip = prev;
    ASSERT_EQ(ch.get_height(tip), N);

    for (uint64_t dist : {uint64_t(5), uint64_t(N), uint64_t(40)}) {
        SCOPED_TRACE(dist);
        const auto origins = vn::get_desired_version_origins(ch, tip, dist);
        const auto weights = vn::get_desired_version_weights(ch, tip, dist);
        const uint64_t n = std::min<uint64_t>(dist, N);
        ASSERT_EQ(origins.size(), n);

        // Share for share, in walk order: the vote and the reception peer_addr.
        for (uint64_t k = 0; k < n; ++k) {
            EXPECT_EQ(origins[k].desired_version, walk[k].desired_version);
            EXPECT_TRUE(origins[k].peer_addr == walk[k].peer_addr);
        }
        // The weighted tally covers the same shares: same versions, and each
        // version's weight is its origin-list count times the per-share work.
        std::map<uint64_t, uint64_t> per_version;
        for (const auto& o : origins) per_version[static_cast<uint64_t>(o.desired_version)] += 1;
        ASSERT_EQ(weights.size(), per_version.size());
        for (const auto& [v, c] : per_version) {
            ASSERT_TRUE(weights.contains(v));
            EXPECT_TRUE(weights.at(v) == per_share * static_cast<uint32_t>(c));
        }
    }

    // The node's decision over the full window: self (RESTORED, SELF, SELF_ZERO)
    // + 10.0.0.1 (two ports) + 10.0.0.2 = 3 distinct YES origins.
    EXPECT_EQ(dash::count_distinct_yes_origins(
                  vn::get_desired_version_origins(ch, tip, N), 36), 3);
}