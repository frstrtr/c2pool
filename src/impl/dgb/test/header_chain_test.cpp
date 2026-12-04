// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// dgb M3 §7b HeaderChain Scrypt-only validate() + retarget-body guard.
//
// Pins the THIRD INVARIANT (coin/header_chain.hpp) at the validate() level:
//   1. Work-neutrality SSOT — only a Scrypt header credits cumulative work; a
//      continuity (known non-Scrypt) header appends but is work-neutral; an
//      unknown-algo or malformed header is rejected. The work-credit decision
//      and the retarget-window inclusion go through ONE predicate
//      (header_credits_work == is_scrypt_header) so they cannot drift.
//   2. Retarget continuity-skip — a continuity header sitting INSIDE the
//      nominal window is excluded from the Scrypt target computation: it never
//      reaches avg_target nor widens actual_timespan. A naive all-headers
//      window would corrupt both; this proves it can't.
//
// Links the header-only chain helpers + gtest, plus the btclibs Scrypt PoW TU
// set (scrypt.cpp + the SHA256 family) so the M3 7b digest conversion runs
// against the REAL scrypt_1024_1_1_256 hash -- NOT the full btclibs archive,
// NOT the dgb OBJECT lib / transport. MUST appear in BOTH the test/CMakeLists
// dedicated target block AND both build.yml --target allowlists, or it becomes
// a #143 NOT_BUILT sentinel.
// ---------------------------------------------------------------------------

#include <cstdint>
#include <cstring>
#include <limits>

#include <gtest/gtest.h>

#include <impl/dgb/coin/header_chain.hpp>
#include <btclibs/crypto/scrypt.h>

using namespace c2pool::dgb;
using dgb::coin::DGB_BLOCK_VERSION_SCRYPT;
using dgb::coin::DGB_BLOCK_VERSION_SHA256D;
using dgb::coin::DGB_BLOCK_VERSION_SKEIN;

static constexpr int32_t PRIMARY = 0x20000002; // BIP9 top bits | BLOCK_VERSION_DEFAULT (>= 4: no bad-version)
static constexpr int32_t SCRYPT  = PRIMARY | DGB_BLOCK_VERSION_SCRYPT;
static constexpr int32_t SHA256D = PRIMARY | DGB_BLOCK_VERSION_SHA256D;
static constexpr int32_t SKEIN   = PRIMARY | DGB_BLOCK_VERSION_SKEIN;
static constexpr int32_t UNKNOWN_ALGO = PRIMARY | (10 << 8); // not a known codepoint

// The Scrypt-only chain (HeaderPolicy all_algos=false, no V4 nBits check):
// the KATs of its semantics (continuity headers work-neutral and unchecked).
// The all-algos chain is pinned on real headers (DgbAllAlgoHeaders).
const c2pool::dgb::HeaderPolicy kScryptOnly{false, false};

TEST(HeaderChainValidate, ScryptCreditsWorkContinuityIsNeutral)
{
    HeaderChain hc;
    hc.set_policy(kScryptOnly);   // the Scrypt-only chain these KATs pin
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 1000, 100}),
              IngestResult::VALIDATED_SCRYPT);
    const uint64_t after_one = hc.cumulative_work();
    EXPECT_GT(after_one, 0u);

    // Continuity header: appended, but ZERO work credited.
    EXPECT_EQ(hc.validate_and_append({SHA256D, 1075, 999999}),
              IngestResult::ACCEPTED_CONTINUITY);
    EXPECT_EQ(hc.cumulative_work(), after_one);   // work-neutral
    EXPECT_EQ(hc.size(), 2u);                     // but chain extended
}

// A template builds only on a tip whose own PoW the chain verified: a
// continuity header (unchecked) on the tip is no template tip; a verified
// header on top of it is (its proof commits to the chain below); a trusted
// checkpoint header is verified; undoing a fork restores the check each
// header had.
TEST(HeaderChainValidate, AContinuityTipIsNoTemplateTip)
{
    HeaderChain hc;
    hc.set_policy(kScryptOnly);
    HeaderSample x{SCRYPT, 1000, 100};
    x.block_hash = dgb::coin::u256(0x1111);
    ASSERT_EQ(hc.validate_and_append(x), IngestResult::VALIDATED_SCRYPT);
    EXPECT_TRUE(hc.tip_verified());
    ASSERT_TRUE(hc.template_tip_hash().has_value());
    EXPECT_EQ(*hc.template_tip_hash(), dgb::coin::u256(0x1111));

    HeaderSample y{SHA256D, 1075, 999999};   // no work behind it
    y.block_hash = dgb::coin::u256(0x2222);
    ASSERT_EQ(hc.validate_and_append(y), IngestResult::ACCEPTED_CONTINUITY);
    ASSERT_TRUE(hc.tip_hash().has_value());
    EXPECT_EQ(*hc.tip_hash(), dgb::coin::u256(0x2222));
    EXPECT_FALSE(hc.tip_verified());
    EXPECT_FALSE(hc.template_tip_hash().has_value()) << "a continuity header became the template tip";

    const auto tail = hc.tail_after(0);
    hc.truncate_after(0);
    EXPECT_TRUE(hc.tip_verified());
    hc.restore_tail(tail);
    EXPECT_FALSE(hc.tip_verified()) << "a restored continuity header was taken as verified";

    HeaderSample z{SCRYPT, 1150, 100};
    z.block_hash = dgb::coin::u256(0x3333);
    ASSERT_EQ(hc.validate_and_append(z), IngestResult::VALIDATED_SCRYPT);
    ASSERT_TRUE(hc.template_tip_hash().has_value());
    EXPECT_EQ(*hc.template_tip_hash(), dgb::coin::u256(0x3333));
    // A restored verified header stays verified.
    const auto verified_tail = hc.tail_after(1);   // Z
    hc.truncate_after(1);
    EXPECT_FALSE(hc.tip_verified());
    hc.restore_tail(verified_tail);
    EXPECT_TRUE(hc.tip_verified()) << "a restored verified header was taken as unchecked";
    ASSERT_TRUE(hc.template_tip_hash().has_value());
    EXPECT_EQ(*hc.template_tip_hash(), dgb::coin::u256(0x3333));

    HeaderChain seeded;
    HeaderSample t{SCRYPT, 2000, 100};
    t.block_hash = dgb::coin::u256(0x4444);
    ASSERT_TRUE(seeded.seed_trusted({t}, 23'000'000));
    EXPECT_TRUE(seeded.tip_verified()) << "a trusted checkpoint header is no template tip";
}

TEST(HeaderChainValidate, RejectsUnknownAlgoAndMalformedScrypt)
{
    HeaderChain hc;
    EXPECT_EQ(hc.validate_and_append({UNKNOWN_ALGO, 1000, 100}),
              IngestResult::REJECTED);
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 1000, 0}),   // zero target
              IngestResult::REJECTED);
    EXPECT_EQ(hc.size(), 0u);                  // neither appended
    EXPECT_EQ(hc.cumulative_work(), 0u);       // no work credited
}

TEST(HeaderChainValidate, ContinuityHeaderInsideWindowSkippedFromTarget)
{
    // oldest..newest: S(100) , sha(cheap) , S(100) , S(100)
    // The continuity header sits between two Scrypt samples, INSIDE a window=3.
    HeaderChain hc;
    hc.set_policy(kScryptOnly);   // the Scrypt-only chain these KATs pin
    ASSERT_EQ(hc.validate_and_append({SCRYPT,  1000, 100}),    IngestResult::VALIDATED_SCRYPT);
    ASSERT_EQ(hc.validate_and_append({SHA256D, 1075, 999999}), IngestResult::ACCEPTED_CONTINUITY);
    ASSERT_EQ(hc.validate_and_append({SCRYPT,  1150, 100}),    IngestResult::VALIDATED_SCRYPT);
    ASSERT_EQ(hc.validate_and_append({SCRYPT,  1225, 100}),    IngestResult::VALIDATED_SCRYPT);

    const RetargetWindow rw = hc.next_retarget_window(3);

    EXPECT_TRUE(rw.sufficient);
    EXPECT_EQ(rw.scrypt_samples, 3u);
    // Scrypt-only average: (100+100+100)/3 == 100. A naive all-headers window
    // would fold the cheap 999999 target in and blow this up.
    EXPECT_EQ(rw.avg_target, 100u);
    // Timespan spans the newest..oldest SCRYPT samples (1225 - 1000 == 225),
    // NOT the naive newest..3rd-back-header span (1225 - 1075 == 150).
    EXPECT_EQ(rw.actual_timespan, 225);
    EXPECT_NE(rw.actual_timespan, 150);

    // The continuity header was work-neutral: only the 3 Scrypt headers count.
    EXPECT_EQ(hc.size(), 4u);
    EXPECT_EQ(hc.cumulative_work(), 3u * (UINT64_MAX / 100));
}

TEST(HeaderChainValidate, AllScryptWindowIsContiguous)
{
    HeaderChain hc;
    hc.validate_and_append({SCRYPT, 1000, 200});
    hc.validate_and_append({SCRYPT, 1100, 100});
    hc.validate_and_append({SCRYPT, 1200, 300});
    const RetargetWindow rw = hc.next_retarget_window(3);
    EXPECT_TRUE(rw.sufficient);
    EXPECT_EQ(rw.scrypt_samples, 3u);
    EXPECT_EQ(rw.avg_target, (200u + 100u + 300u) / 3u);
    EXPECT_EQ(rw.actual_timespan, 200);   // 1200 - 1000
}

TEST(HeaderChainValidate, InsufficientWindowFlaggedNotSufficient)
{
    // Only 2 Scrypt samples exist; a window of 4 is under-filled (early chain).
    HeaderChain hc;
    hc.validate_and_append({SCRYPT,  1000, 100});
    hc.validate_and_append({SKEIN,   1050, 555});   // continuity
    hc.validate_and_append({SCRYPT,  1100, 100});
    const RetargetWindow rw = hc.next_retarget_window(4);
    EXPECT_FALSE(rw.sufficient);
    EXPECT_EQ(rw.scrypt_samples, 2u);
    EXPECT_EQ(rw.avg_target, 100u);
    EXPECT_EQ(rw.actual_timespan, 100);   // 1100 - 1000, Scrypt-only
}

TEST(HeaderChainValidate, EmptyChainAndZeroWindowAreSafe)
{
    HeaderChain hc;
    EXPECT_FALSE(hc.next_retarget_window(3).sufficient);   // empty chain
    hc.validate_and_append({SCRYPT, 1000, 100});
    const RetargetWindow rw = hc.next_retarget_window(0);  // zero window
    EXPECT_FALSE(rw.sufficient);
    EXPECT_EQ(rw.scrypt_samples, 0u);
}

// ---------------------------------------------------------------------------
// Rolling in-memory window bound (RSS plateau). Appending far more than
// HEADER_WINDOW_CAP headers must NOT grow the in-memory chain without bound:
// size() plateaus at the cap while every ABSOLUTE-height / work accessor stays
// exactly what an unbounded chain would report. This is the unit-level proof
// that dropping ancient headers is observationally invisible to the tip.
// ---------------------------------------------------------------------------
TEST(HeaderChainWindowBound, SizePlateausWhileHeightAndWorkStayExact)
{
    HeaderChain hc;
    const std::size_t CAP = HeaderChain::HEADER_WINDOW_CAP;
    const std::size_t N   = CAP + 5000;   // well past the cap

    // All-Scrypt, strictly increasing time (satisfies the MTP monotonicity
    // gate), constant target 100 (pow_hash 0 <= 100 passes; default-ctor chain
    // leaves the pow_limit ceiling unconfigured).
    for (std::size_t i = 0; i < N; ++i) {
        ASSERT_EQ(hc.validate_and_append({SCRYPT,
                                          static_cast<int64_t>(1000 + i), 100}),
                  IngestResult::VALIDATED_SCRYPT)
            << "append " << i << " unexpectedly rejected";
    }

    // In-memory footprint is bounded, NOT proportional to N.
    EXPECT_EQ(hc.size(), CAP);

    // Absolute height is a pure function of base + index: the front was evicted
    // and m_base_height advanced by the same count, so the tip is still at the
    // Nth block regardless of how many headers were dropped.
    ASSERT_TRUE(hc.tip_height().has_value());
    EXPECT_EQ(hc.tip_height().value(), static_cast<uint32_t>(N - 1));
    EXPECT_EQ(hc.next_block_height(), static_cast<uint32_t>(N));
    EXPECT_EQ(hc.base_height(), static_cast<uint32_t>(N - CAP));

    // cumulative_work is a monotone running scalar: total work ever credited,
    // never decremented for an evicted header.
    EXPECT_EQ(hc.cumulative_work(), static_cast<uint64_t>(N) * (UINT64_MAX / 100));

    // The tail is intact: MedianTimePast reads the last 11 timestamps, which are
    // the newest appended (1000 + N-11 .. 1000 + N-1); median == upper-middle.
    EXPECT_EQ(hc.median_time_past(),
              static_cast<int64_t>(1000 + (N - 1) - HeaderChain::MEDIAN_TIME_SPAN / 2));

    // And validation continues correctly across the eviction boundary: the next
    // header (strictly newer) is accepted and advances the tip by exactly one.
    ASSERT_EQ(hc.validate_and_append({SCRYPT, static_cast<int64_t>(1000 + N), 100}),
              IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.size(), CAP);                                  // still bounded
    EXPECT_EQ(hc.tip_height().value(), static_cast<uint32_t>(N));
}


// ---------------------------------------------------------------------------
// DigiShield/MultiShield damped retarget multiply (digishield_next_target).
// Exercises the amplitude filter + clamp at BOTH rails plus the nominal case,
// and the pow_limit difficulty floor. Inputs are hand-built RetargetWindows so
// the multiply is pinned independently of the (already-tested) Scrypt-only
// window assembly above.
//
//   nominal target_timespan = 60  ->  floor = 60 - 60/4 = 45,
//                                      ceil  = 60 + 60/2 = 90.
// ---------------------------------------------------------------------------
static RetargetWindow make_window(uint64_t avg_target, int64_t actual_timespan)
{
    RetargetWindow rw;
    rw.scrypt_samples  = 3;
    rw.avg_target      = avg_target;
    rw.actual_timespan = actual_timespan;
    rw.sufficient      = true;
    return rw;
}

TEST(DigiShieldRetarget, NominalTimespanLeavesTargetUnchanged)
{
    // actual == nominal -> damped == nominal -> bnNew == avg_target.
    const DigiShieldParams p{60, 0};
    EXPECT_EQ(digishield_next_target(make_window(1000, 60), p), 1000u);
}

TEST(DigiShieldRetarget, CeilingRailCapsTheEasing)
{
    // actual far above nominal: damped = 60 + (1000-60)/8 = 177 -> clamps to 90.
    // bnNew = 1000 * 90 / 60 = 1500 (target relaxes by exactly the 3/2 rail).
    const DigiShieldParams p{60, 0};
    EXPECT_EQ(digishield_next_target(make_window(1000, 1000), p), 1500u);
}

TEST(DigiShieldRetarget, FloorRailCapsTheTightening)
{
    // Sharply negative timespan (out-of-order block times): damped goes well
    // below floor -> clamps to 45. bnNew = 1000 * 45 / 60 = 750 (3/4 rail).
    const DigiShieldParams p{60, 0};
    EXPECT_EQ(digishield_next_target(make_window(1000, -1000), p), 750u);
}

TEST(DigiShieldRetarget, PowLimitFloorsTheTarget)
{
    // Ceiling rail would yield 1500, but pow_limit (easiest target) caps it.
    const DigiShieldParams p{60, 1200};
    EXPECT_EQ(digishield_next_target(make_window(1000, 1000), p), 1200u);
}

TEST(DigiShieldRetarget, EmptyWindowKeepsPriorTarget)
{
    // No Scrypt samples -> 0 sentinel: caller keeps the prior target.
    RetargetWindow rw;            // scrypt_samples == 0
    const DigiShieldParams p{60, 0};
    EXPECT_EQ(digishield_next_target(rw, p), 0u);
    // Degenerate nominal is also rejected (no divide-by-zero).
    EXPECT_EQ(digishield_next_target(make_window(1000, 60), DigiShieldParams{0, 0}), 0u);
}

TEST(DigiShieldRetarget, ConsumesLiveScryptOnlyWindow)
{
    // End-to-end: the same continuity-skipped window the validate() path builds
    // (avg 100, timespan 225 over 3 Scrypt samples) feeds the multiply. With
    // nominal 225 the damped value is exactly nominal -> target unchanged at 100.
    HeaderChain hc;
    hc.validate_and_append({SCRYPT,  1000, 100});
    hc.validate_and_append({SHA256D, 1075, 999999});   // continuity, skipped
    hc.validate_and_append({SCRYPT,  1150, 100});
    hc.validate_and_append({SCRYPT,  1225, 100});
    const RetargetWindow rw = hc.next_retarget_window(3);
    ASSERT_TRUE(rw.sufficient);
    EXPECT_EQ(digishield_next_target(rw, DigiShieldParams{225, 0}), 100u);
}

// ---------------------------------------------------------------------------
// Parent-difficulty retarget gate DEMOTED to a no-op for V36 (integrator
// decision 2026-06-18, operator FYI'd). p2pool-merged-v36 never re-derives
// parent difficulty -- it trusts the declared nBits and checks PoW against it.
// DGB's live retarget is MultiShield V4 (a GLOBAL cross-algo averaging window),
// which a Scrypt-only walk cannot reproduce -> full recompute is V37 5-algo
// scope. So a declared Scrypt target that does NOT equal the single-algo
// DigiShield next-target is NO LONGER rejected by the ingest path; it is
// accepted on the daemon-independent CheckProofOfWork halves alone (pow_limit
// floor + scrypt(header) <= target). digishield_next_target() survives as test
// scaffolding / a reference for the V37 embedded-daemon port.
//
//   window depth 1, nominal 80. Window(1) over a lone Scrypt tip has
//   actual_timespan 0 (front == back) -> damped = 80 + (0-80)/8 = 70, above the
//   floor rail 60 -> reference next target = avg * 70/80 = avg * 7/8.
// ---------------------------------------------------------------------------
TEST(HeaderChainValidate, IngestRetargetGateDemotedToNoOpForV36)
{
    HeaderChain hc(DigiShieldParams{80, 0}, /*retarget_window=*/1);
    hc.set_policy(kScryptOnly);   // the Scrypt-only chain these KATs pin

    // Seed a lone Scrypt tip.
    ASSERT_EQ(hc.validate_and_append({SCRYPT, 1000, 4096}),
              IngestResult::VALIDATED_SCRYPT);

    // The single-algo DigiShield reference next-target over window(1) is
    // 4096 * 7/8 = 3584 -- still computable as V37 embedded-port scaffolding,
    // even though the ingest path no longer enforces it.
    const RetargetWindow rw = hc.next_retarget_window(1);
    EXPECT_EQ(digishield_next_target(rw, DigiShieldParams{80, 0}), 3584u);

    // A header whose declared target does NOT equal that reference (4096 != 3584)
    // is ACCEPTED and credits work: V36 trusts the declared nBits rather than
    // re-deriving and demanding an exact match.
    const uint64_t work_before = hc.cumulative_work();
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 1080, 4096}),
              IngestResult::VALIDATED_SCRYPT);
    EXPECT_GT(hc.cumulative_work(), work_before);

    // The PoW satisfaction half still fires independent of the demoted gate: a
    // header whose scrypt(header) digest exceeds its declared target is rejected
    // without mutating the chain.
    HeaderSample weak{SCRYPT, 1090, 4096};
    weak.pow_hash = 4097;
    const std::size_t size_before = hc.size();
    EXPECT_EQ(hc.validate_and_append(weak), IngestResult::REJECTED);
    EXPECT_EQ(hc.size(), size_before);

    // Continuity headers remain work-neutral and bypass every PoW gate.
    EXPECT_EQ(hc.validate_and_append({SHA256D, 1100, 1}),
              IngestResult::ACCEPTED_CONTINUITY);
}


// Ingest-path minimum-difficulty ceiling: a Scrypt header declaring a target
// EASIER than pow_limit (numerically larger) is consensus-invalid REGARDLESS of
// the retarget window -- it must be rejected even on the bootstrap/empty-window
// path where the nBits-style equality gate is a no-op (expected == 0). Mirrors
// DigiByte Core CheckProofOfWork rejecting when bnTarget > bnPowLimit.
TEST(HeaderChainValidate, IngestGateRejectsTargetAbovePowLimit)
{
    // pow_limit configured, retarget_window 1. Seed empty -> equality gate is a
    // no-op, so only the ceiling can reject this first header.
    HeaderChain hc(DigiShieldParams{80, /*pow_limit=*/4096}, /*window=*/1);

    // target == pow_limit is the easiest ADMISSIBLE target (strict > reject):
    // accepted and credits work, seeding the chain.
    ASSERT_EQ(hc.validate_and_append({SCRYPT, 1000, 4096}),
              IngestResult::VALIDATED_SCRYPT);

    // A target ABOVE pow_limit (easier than the network minimum) must REJECT
    // without mutating the chain -- the ceiling is the sole rejecter here (the
    // single-algo retarget-equality gate is demoted to a no-op in V36).
    const std::size_t size_before = hc.size();
    const uint64_t    work_before = hc.cumulative_work();
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 1080, 4097}),
              IngestResult::REJECTED);
    EXPECT_EQ(hc.size(),            size_before);
    EXPECT_EQ(hc.cumulative_work(), work_before);

    // pow_limit == 0 leaves the ceiling unconfigured: an enormous target is not
    // rejected by THIS gate (legacy default-ctor behaviour preserved).
    HeaderChain unconfigured;  // target_timespan 0, pow_limit 0
    EXPECT_EQ(unconfigured.validate_and_append({SCRYPT, 1000, UINT64_MAX}),
              IngestResult::VALIDATED_SCRYPT);
}

// Ingest-path PoW satisfaction (DigiByte Core CheckProofOfWork second half):
// a Scrypt header whose scrypt(header) digest is NUMERICALLY GREATER than its
// declared target does not meet the work it claims and is consensus-invalid --
// rejected without mutating the chain, independent of the retarget/ceiling
// gates. Mirrors `if (UintToArith256(hash) > bnTarget) return false`. The
// pow_hash field defaults to 0 (every brace-init vector above), which trivially
// satisfies any target, so all chain-helper tests run unchanged; here we set it
// explicitly to drive the gate. A default-ctor chain leaves the retarget gate
// and pow_limit ceiling unconfigured, so ONLY this PoW check can fire.
TEST(HeaderChainValidate, IngestGateRejectsInsufficientScryptPoW)
{
    HeaderChain hc;   // gate + ceiling unconfigured: only the PoW check can fire
    {
        HeaderPolicy all;
        all.all_algos_from_height = 0;   // the all-algos rules at these low heights
        hc.set_policy(all);
    }

    // pow_hash strictly ABOVE the declared target: the header does not satisfy
    // its own difficulty. REJECT, no work credited, chain not extended.
    HeaderSample weak{SCRYPT, 1000, 100};
    weak.pow_hash = 101;
    EXPECT_EQ(hc.validate_and_append(weak), IngestResult::REJECTED);
    EXPECT_EQ(hc.size(), 0u);
    EXPECT_EQ(hc.cumulative_work(), 0u);

    // pow_hash == target is the boundary: hash <= target satisfies the work.
    HeaderSample exact{SCRYPT, 1000, 100};
    exact.pow_hash = 100;
    EXPECT_EQ(hc.validate_and_append(exact), IngestResult::VALIDATED_SCRYPT);

    // pow_hash strictly below target also satisfies (more work than required).
    HeaderSample strong{SCRYPT, 1075, 100};
    strong.pow_hash = 1;
    EXPECT_EQ(hc.validate_and_append(strong), IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.size(), 2u);

    // A non-Scrypt header's PoW is checked too (all algos): a pow_hash above
    // its target is refused. The Scrypt-only chain appends it by continuity
    // without the check.
    HeaderSample cont{SHA256D, 1090, 100};
    cont.pow_hash = UINT64_MAX;
    EXPECT_EQ(hc.validate_and_append(cont), IngestResult::REJECTED);
    HeaderChain scrypt_only;
    scrypt_only.set_policy(kScryptOnly);
    EXPECT_EQ(scrypt_only.validate_and_append(cont), IngestResult::ACCEPTED_CONTINUITY);
}

// ---------------------------------------------------------------------------
// 256-BIT BOUNDARY (M3 §7b — arith_uint256 swap). Proves, not assumes, that
// the DigiShield damped multiply runs at TRUE 256-bit width: a uint64/__int128
// proxy and the full-width path DIVERGE once avg_target leaves the 64-bit range
// or the product overflows 256 bits near pow_limit. mul_div_u256 reproduces
// arith_uint256 multiply-then-divide with 256-bit overflow truncation, which is
// CONSENSUS behaviour in DigiByte Core CalculateNextWorkRequired.
// ---------------------------------------------------------------------------
#include <impl/dgb/coin/dgb_arith256.hpp>
using dgb::coin::u256;
using dgb::coin::mul_div_u256;

static constexpr uint64_t BIT63 = 0x8000000000000000ull; // 2^63

TEST(DigiShield256, Uint64RangeIsBitIdenticalToProxy)
{
    // For every avg in 64-bit range the 256-bit path equals the old __int128
    // proxy (a*m)/d exactly — this is the no-regression guard for the swap.
    const uint64_t cases[][3] = {
        {1000, 60,  60},   // nominal     -> 1000
        {1000, 90,  60},   // ceiling rail-> 1500
        {1000, 45,  60},   // floor rail  -> 750
        {4096, 70,  80},   // window-1 7/8-> 3584
        {999999999ull, 90, 60},
    };
    for (auto& c : cases) {
        const u256 r = mul_div_u256(u256::from_u64(c[0]), c[1], c[2]);
        ASSERT_TRUE(r.fits_u64());
        const unsigned __int128 proxy =
            ((unsigned __int128)c[0] * c[1]) / c[2];
        EXPECT_EQ(r.low64(), (uint64_t)proxy);
    }
}

TEST(DigiShield256, FullWidthAvgDivergesFromUint64Proxy)
{
    // avg_target = 2^64 (limb[1]=1, limb[0]=0): a value the uint64 proxy CANNOT
    // hold — it sees only low64()==0. Full width: 2^64 * 3/2 = 3*2^63.
    u256 avg; avg.limb[1] = 1; avg.limb[0] = 0;        // == 2^64
    const u256 full = mul_div_u256(avg, 3, 2);

    // Full-width result carries the high limb: 3*2^63 = 2^64 + 2^63.
    EXPECT_EQ(full.limb[1], 1u);
    EXPECT_EQ(full.limb[0], BIT63);
    EXPECT_FALSE(full.fits_u64());

    // The proxy, fed the truncated low64()==0, would compute 0 -> divergence.
    const u256 proxy = mul_div_u256(u256::from_u64(avg.low64()), 3, 2);
    EXPECT_TRUE(proxy.is_zero());
    EXPECT_FALSE(full == proxy);
}

TEST(DigiShield256, MultiplyTruncatesAt256BitsLikeArithUint256)
{
    // avg = 2^255 (top bit of the top limb). *4 = 2^257 -> wraps to 0 mod 2^256.
    // A wider/overflow-safe intermediate would yield 2^257 (non-zero); the
    // 256-bit consensus path MUST truncate to 0.
    u256 avg; avg.limb[3] = BIT63;                      // == 2^255
    EXPECT_TRUE(mul_div_u256(avg, 4, 1).is_zero());

    // *3 = 2^256 + 2^255 -> truncates back to 2^255.
    const u256 wrap = mul_div_u256(avg, 3, 1);
    EXPECT_EQ(wrap.limb[3], BIT63);
    EXPECT_EQ(wrap.limb[0], 0u);
    EXPECT_EQ(wrap.limb[1], 0u);
    EXPECT_EQ(wrap.limb[2], 0u);
}

TEST(DigiShield256, NearPowLimitCeilingRailRetargetsAtFullWidth)
{
    // A near-pow_limit avg at the ceiling rail (damped 90, nominal 60 -> *3/2).
    // avg = 2^224 (representative DGB Scrypt pow_limit magnitude); *3/2 stays in
    // range here (no wrap) but lives ENTIRELY in the high limbs the proxy drops.
    u256 avg; avg.limb[3] = 0x0000000100000000ull;     // 2^224
    const u256 full = mul_div_u256(avg, 90, 60);        // *3/2
    // 2^224 * 3/2 = 3 * 2^223 = 2^224 + 2^223; high limb 0x0000000180000000.
    EXPECT_EQ(full.limb[3], 0x0000000180000000ull);
    EXPECT_FALSE(full.fits_u64());
    // Proxy on low64()==0 collapses to 0 — the rail would be computed wrong.
    EXPECT_TRUE(mul_div_u256(u256::from_u64(avg.low64()), 90, 60).is_zero());
}

TEST(DigiShield256, ComparePicksTheLargerFullWidthValue)
{
    // pow_limit cap uses u256 compare; verify ordering across the limb boundary.
    u256 big;   big.limb[3] = 1;                         // 2^192
    u256 small = u256::from_u64(UINT64_MAX);             // 2^64 - 1
    EXPECT_TRUE(small < big);
    EXPECT_TRUE(big > small);
    EXPECT_FALSE(big < small);
}

// ---------------------------------------------------------------------------
// 256-BIT INGEST PATH (M3 7b -- field-shape swap). The swap widened
// HeaderSample::target/pow_hash (and the retarget fields) to u256, so the
// ingest PoW-satisfaction check (h.pow_hash <= h.target) now runs at TRUE
// 256-bit width through validate_and_append -- not only inside
// digishield_next_target. This PROVES it: targets/digests living in the HIGH
// limbs decide acceptance the SAME way arith_uint256 would and DIVERGE from a
// uint64 (low64-only) proxy in BOTH directions. Gate + ceiling stay
// unconfigured (default ctor) so only the PoW satisfaction check can fire.
// ---------------------------------------------------------------------------
TEST(HeaderChainValidate, IngestPoWSatisfactionRunsAtFullWidth)
{
    HeaderChain hc;   // unconfigured: only the PoW satisfaction gate can fire

    // target = 2^192 + 5 (lives in the top limb; low64 == 5).
    u256 target; target.limb[3] = 1; target.limb[0] = 5;

    // pow_hash = 10 (fits u64). Full width: 10 <= 2^192+5 -> PoW SATISFIED, the
    // header is valid. A low64-only proxy would compare 10 > 5 and WRONGLY
    // reject -- so acceptance here proves the check is full-width.
    HeaderSample ok{SCRYPT, 1000};
    ok.target   = target;
    ok.pow_hash = u256::from_u64(10);
    EXPECT_EQ(hc.validate_and_append(ok), IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.size(), 1u);

    // pow_hash = 2^193 (top limb 2, low64 == 0) vs the same 2^192+5 target.
    // Full width: 2^193 > 2^192+5 -> does NOT satisfy -> REJECT. A low64-only
    // proxy would compare 0 > 5 (false) and WRONGLY accept -- divergence the
    // other direction. No mutation on reject.
    HeaderSample weak{SCRYPT, 1075};
    weak.target = target;
    weak.pow_hash.limb[3] = 2;            // 2^193, low64 == 0
    EXPECT_EQ(hc.validate_and_append(weak), IngestResult::REJECTED);
    EXPECT_EQ(hc.size(), 1u);             // unchanged
}

// ---------------------------------------------------------------------------
// 256-BIT DIGEST INGEST (M3 7b) -- bytes -> field conversion. The embedded
// DigiByte Core port produces the Scrypt PoW hash as a 32-byte little-endian
// digest (scrypt_1024_1_1_256 output). u256::from_le_bytes is the bytes->field
// half of dropping that digest into HeaderSample::pow_hash; the scrypt CALL
// itself (btclibs) lands at the ingest boundary in a following slice. Pins the
// little-endian limb mapping (limb[0] = least-significant 8 bytes, matching
// bitcoin UintToArith256) and proves a converted digest feeds the existing
// full-width satisfaction gate with the SAME ordering -- no low64 proxy.
// ---------------------------------------------------------------------------
TEST(HeaderChainValidate, ScryptDigestLittleEndianConversion)
{
    // Byte i = i+1, so each limb is a distinct, easily-checked LE word.
    unsigned char d[32];
    for (int i = 0; i < 32; ++i) d[i] = (unsigned char)(i + 1);
    u256 h = u256::from_le_bytes(d);
    EXPECT_EQ(h.limb[0], 0x0807060504030201ULL);
    EXPECT_EQ(h.limb[1], 0x100f0e0d0c0b0a09ULL);
    EXPECT_EQ(h.limb[2], 0x1817161514131211ULL);
    EXPECT_EQ(h.limb[3], 0x201f1e1d1c1b1a19ULL);

    // All-zero digest -> 0 (trivially satisfies any non-zero target).
    unsigned char zero[32] = {0};
    EXPECT_TRUE(u256::from_le_bytes(zero).is_zero());

    // All-0xff digest -> MAX 256-bit value (every limb saturated), exceeding
    // any real Scrypt target -> would NOT satisfy PoW.
    unsigned char ones[32];
    for (int i = 0; i < 32; ++i) ones[i] = 0xff;
    u256 maxv = u256::from_le_bytes(ones);
    for (int i = 0; i < 4; ++i) EXPECT_EQ(maxv.limb[i], 0xffffffffffffffffULL);

    // Feed a converted digest through the live satisfaction gate: digest 9
    // (low byte) vs target 2^192 + 5 -> 9 <= 2^192+5 at full width -> VALIDATED.
    // Proves the converted value flows the SAME full-width path the field-shape
    // swap widened, not a low64 proxy.
    HeaderChain hc;
    u256 target; target.limb[3] = 1; target.limb[0] = 5;
    unsigned char nine[32] = {0}; nine[0] = 9;
    HeaderSample s{SCRYPT, 1000};
    s.target   = target;
    s.pow_hash = u256::from_le_bytes(nine);
    EXPECT_EQ(hc.validate_and_append(s), IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.size(), 1u);
}


// ---------------------------------------------------------------------------
// REAL SCRYPT DIGEST -> pow_hash, END-TO-END (M3 7b, slice (a)). The prior test
// pins the from_le_bytes limb mapping against SYNTHETIC bytes; this one closes
// the loop by running the ACTUAL btclibs scrypt_1024_1_1_256 PoW hash over an
// 80-byte header, converting the 32-byte little-endian digest via from_le_bytes,
// and feeding it through the live full-width satisfaction gate. Proves the
// conversion primitive is correct against a GENUINE Scrypt digest. It does NOT
// prove scrypt is wired into the production node.cpp ingest path -- that
// (b)-shaped call lands in embedded-daemon Phase A, scoped with an exe-smoke.
// ---------------------------------------------------------------------------
TEST(HeaderChainValidate, RealScryptDigestFeedsSatisfactionGate)
{
    // Deterministic 80-byte header (content arbitrary for the conversion proof;
    // fixed so the digest is a stable self-derived KAT).
    char header[80];
    for (int i = 0; i < 80; ++i) header[i] = (char)(i + 1);

    unsigned char digest[32];
    scrypt_1024_1_1_256(header, reinterpret_cast<char*>(digest));

    // Deterministic: a second run yields the identical digest.
    unsigned char digest2[32];
    scrypt_1024_1_1_256(header, reinterpret_cast<char*>(digest2));
    EXPECT_EQ(0, std::memcmp(digest, digest2, 32));

    // Self-derived KAT: pin the actual scrypt PoW hash for this fixed header so
    // any drift in scrypt OR the LE conversion is caught. limb[0] is the least-
    // significant 8 bytes (from_le_bytes / UintToArith256 ordering).
    u256 h = u256::from_le_bytes(digest);
    EXPECT_EQ(h.limb[0], 0x3863b84a2bd8d4c7ULL);
    EXPECT_EQ(h.limb[1], 0xdbc48fcba50b456bULL);
    EXPECT_EQ(h.limb[2], 0x22185f7f7b983293ULL);
    EXPECT_EQ(h.limb[3], 0x64d9ed52d29c3fbdULL);

    // The real digest, converted, satisfies a max (pow_limit) target -> VALID.
    HeaderChain hc;
    u256 max_target; for (int i = 0; i < 4; ++i) max_target.limb[i] = 0xffffffffffffffffULL;
    HeaderSample ok{SCRYPT, 1000};
    ok.target   = max_target;
    ok.pow_hash = h;
    EXPECT_EQ(hc.validate_and_append(ok), IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.size(), 1u);

    // Same real digest vs a tiny target (value 1): the high limbs are nonzero
    // (0x64d9...) so hash > 1 at full width -> REJECT. A low64-only proxy could
    // not see the high limbs -- this proves the converted digest flows the
    // full-width satisfaction path, not a truncated comparison. No mutation.
    HeaderSample weak{SCRYPT, 1075};
    weak.target.limb[0] = 1;        // value == 1, all high limbs zero
    weak.pow_hash = h;
    EXPECT_EQ(hc.validate_and_append(weak), IngestResult::REJECTED);
    EXPECT_EQ(hc.size(), 1u);        // unchanged
}

// ---------------------------------------------------------------------------
// EXTERNALLY-ANCHORED Scrypt PoW parity KAT (criterion-2 anchor, integrator
// 2026-07-26). The self-derived case above pins drift-freedom; this pins
// CORRECTNESS against an INDEPENDENT expectation on a REAL DGB mainnet header,
// so a scrypt/LE-conversion bug that happened to be stable would still be caught.
//
// Fixture: DigiByte MAINNET genesis block (height 0). DGB launched Scrypt-only
// (multi-algo MultiShield arrived at block 145000), so the genesis PoW is a real
// scrypt_1024_1_1_256 block. Header fields are the authoritative constants from
// upstream DigiByte-Core src/kernel/chainparams.cpp CMainParams @8a3fd47b:
//   nVersion 1, hashPrevBlock 0, nTime 1389388394, nBits 0x1e0ffff0,
//   nNonce 2447652, hashMerkleRoot (display)
//     72ddd9496b004221ed0557358846d9248ecd4c440ebd28ed901efc18757d0fad
// Serialized 80-byte header (little-endian wire form):
//   010000000000000000000000000000000000000000000000000000000000000000000000
//   ad0f7d7518fc1e90ed28bd0e444ccd8e24d94688355705ed2142006b49d9dd72
//   6a62d052f0ff0f1e24592500
// AUTHENTICITY: sha256d(header) reproduces the published genesis block hash
//   7497ea1b465eb39f1c8f507bc877078fe016d6fcb6dfad3a64c98dcc6e1e8496
// (assert in DigiByte-Core chainparams.cpp:185) -- so these 80 bytes ARE the
// real chain block 0, not a fabricated fixture.
//
// EXPECTED DIGEST SOURCE -- independent of our btclibs/crypto/scrypt.cpp: the
// expected value below was computed with OpenSSL scrypt via Python
//   hashlib.scrypt(header, salt=header, n=1024, r=1, p=1, dklen=32)
// which is exactly the canonical Litecoin/DGB scrypt_1024_1_1_256 parameter set.
//   scrypt digest (raw little-endian bytes):
//     80ecb6b7897994e323dce44000845211e1af6091674f5e689b79ebe057010000
// That value also satisfies the genesis nBits target (pow <= target), i.e. it is
// a VALID PoW for block 0 -- a second, chain-level cross-check of the digest.
// ---------------------------------------------------------------------------
TEST(HeaderChainValidate, RealGenesisScryptDigestMatchesIndependentOracle)
{
    // Rebuild the exact 80-byte DGB mainnet genesis header from its wire fields.
    unsigned char header[80];
    std::memset(header, 0, sizeof(header));
    auto put_le32 = [&](int off, uint32_t v) {
        header[off + 0] = (unsigned char)(v);
        header[off + 1] = (unsigned char)(v >> 8);
        header[off + 2] = (unsigned char)(v >> 16);
        header[off + 3] = (unsigned char)(v >> 24);
    };
    put_le32(0, 1u);                 // nVersion
    // hashPrevBlock [4..36) stays zero (genesis).
    // hashMerkleRoot [36..68): internal (LE) order = the display root reversed.
    static const unsigned char merkle_le[32] = {
        0xad,0x0f,0x7d,0x75,0x18,0xfc,0x1e,0x90,0xed,0x28,0xbd,0x0e,0x44,0x4c,0xcd,0x8e,
        0x24,0xd9,0x46,0x88,0x35,0x57,0x05,0xed,0x21,0x42,0x00,0x6b,0x49,0xd9,0xdd,0x72,
    };
    std::memcpy(header + 36, merkle_le, 32);
    put_le32(68, 1389388394u);       // nTime
    put_le32(72, 0x1e0ffff0u);       // nBits
    put_le32(76, 2447652u);          // nNonce

    unsigned char digest[32];
    scrypt_1024_1_1_256(reinterpret_cast<char*>(header),
                        reinterpret_cast<char*>(digest));

    // Byte-parity vs the OpenSSL-computed expectation (independent implementation).
    static const unsigned char expected_le[32] = {
        0x80,0xec,0xb6,0xb7,0x89,0x79,0x94,0xe3,0x23,0xdc,0xe4,0x40,0x00,0x84,0x52,0x11,
        0xe1,0xaf,0x60,0x91,0x67,0x4f,0x5e,0x68,0x9b,0x79,0xeb,0xe0,0x57,0x01,0x00,0x00,
    };
    EXPECT_EQ(0, std::memcmp(digest, expected_le, 32));

    // Same expectation as from_le_bytes limbs (the satisfaction-gate view).
    u256 h = u256::from_le_bytes(digest);
    EXPECT_EQ(h.limb[0], 0xe3947989b7b6ec80ULL);
    EXPECT_EQ(h.limb[1], 0x1152840040e4dc23ULL);
    EXPECT_EQ(h.limb[2], 0x685e4f679160afe1ULL);
    EXPECT_EQ(h.limb[3], 0x00000157e0eb799bULL);

    // The real digest flows the ingest satisfaction gate exactly as a live tip
    // would: against a max target it is VALID and credits work.
    HeaderChain hc;
    u256 max_target; for (int i = 0; i < 4; ++i) max_target.limb[i] = 0xffffffffffffffffULL;
    HeaderSample tip{SCRYPT, 1389388394};
    tip.target   = max_target;
    tip.pow_hash = h;
    EXPECT_EQ(hc.validate_and_append(tip), IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.size(), 1u);
}

// ---------------------------------------------------------------------------
// MTP MONOTONICITY INGEST GUARD (M3 7b -- ContextualCheckBlockHeader
// "time-too-old"). A Scrypt header's nTime must be STRICTLY GREATER than the
// median timestamp of the tip and its (up to) 10 nearest ancestors. This is the
// daemon-independent, Scrypt-only-walk-safe half of header time validation: it
// reads only timestamps already in the local header chain, no difficulty
// re-derivation (the demoted V4-MultiShield recompute). Every appended header of
// EVERY algo contributes to the median exactly as DGB Core's block index does,
// but only the Scrypt-validated path is rejected on it -- continuity headers are
// accept-by-continuity and bypass the gate.
// ---------------------------------------------------------------------------
TEST(HeaderChainMtp, GenesisIsUnconstrained)
{
    // Empty chain -> median_time_past() == INT64_MIN -> any nTime accepted.
    HeaderChain hc;
    EXPECT_EQ(hc.median_time_past(), std::numeric_limits<int64_t>::min());
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 1, 100}),
              IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.size(), 1u);
}

TEST(HeaderChainMtp, RejectsTimeNotStrictlyAboveMedian)
{
    // Seed 5 monotone Scrypt headers; MTP over the last 5 is sorted[2] == 1200.
    HeaderChain hc;
    for (int64_t t : {1000, 1100, 1200, 1300, 1400})
        ASSERT_EQ(hc.validate_and_append({SCRYPT, t, 100}),
                  IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.median_time_past(), 1200);

    const std::size_t size_before = hc.size();
    const uint64_t    work_before = hc.cumulative_work();

    // nTime == median: NOT strictly greater -> reject, no mutation.
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 1200, 100}),
              IngestResult::REJECTED);
    // nTime below median -> reject.
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 1150, 100}),
              IngestResult::REJECTED);
    EXPECT_EQ(hc.size(),            size_before);
    EXPECT_EQ(hc.cumulative_work(), work_before);

    // nTime strictly above median -> accepted.
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 1500, 100}),
              IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.size(), size_before + 1);
}

TEST(HeaderChainMtp, ContinuityTimestampsContributeToMedian)
{
    // A continuity header is NOT MTP-checked (accept-by-continuity), but its
    // timestamp DOES enter the median window -- DGB Core's GetMedianTimePast
    // walks every block of every algo.
    HeaderChain hc;
    hc.set_policy(kScryptOnly);   // the Scrypt-only chain these KATs pin
    ASSERT_EQ(hc.validate_and_append({SCRYPT,  1000, 100}),
              IngestResult::VALIDATED_SCRYPT);
    // Continuity header far in the future: accepted, bypasses MTP.
    ASSERT_EQ(hc.validate_and_append({SHA256D, 5000, 100}),
              IngestResult::ACCEPTED_CONTINUITY);

    // Median over the last 2 headers (1000, 5000) is sorted[1] == 5000. A Scrypt
    // header at 4000 is ABOVE the prior Scrypt time yet <= the continuity-lifted
    // median, so it is rejected -- proving the continuity timestamp feeds it.
    EXPECT_EQ(hc.median_time_past(), 5000);
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 4000, 100}),
              IngestResult::REJECTED);
    // Strictly above the continuity-lifted median -> accepted.
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 6000, 100}),
              IngestResult::VALIDATED_SCRYPT);
}

TEST(HeaderChainMtp, ContinuityHeaderItselfBypassesMtp)
{
    // A continuity header with a time AT or BELOW the median is still accepted:
    // the gate is Scrypt-path only.
    HeaderChain hc;
    hc.set_policy(kScryptOnly);   // the Scrypt-only chain these KATs pin
    ASSERT_EQ(hc.validate_and_append({SCRYPT, 2000, 100}),
              IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.median_time_past(), 2000);
    // A continuity header at 1500 (below the median) is NOT rejected.
    EXPECT_EQ(hc.validate_and_append({SKEIN, 1500, 100}),
              IngestResult::ACCEPTED_CONTINUITY);
    EXPECT_EQ(hc.size(), 2u);
}


// ---------------------------------------------------------------------------
// Absolute block-height tracking (M3 §4c prerequisite). Height is the
// embedded TemplateBuilder's next_h source (subsidy_func(height) + BIP34
// push). DGB counts every block of every algo, so BOTH Scrypt-validated and
// continuity appends advance height; a rejected header never does.
// ---------------------------------------------------------------------------

TEST(HeaderChainBlockHeight, EmptyChainHasNoTipHeight)
{
    HeaderChain hc;
    EXPECT_FALSE(hc.tip_height().has_value());
    EXPECT_EQ(hc.base_height(), 0u);
    EXPECT_EQ(hc.next_block_height(), 0u);  // genesis is the next block
}

TEST(HeaderChainBlockHeight, EveryAlgoAdvancesHeight)
{
    HeaderChain hc;
    hc.set_policy(kScryptOnly);   // the Scrypt-only chain these KATs pin
    // Scrypt block at height 0.
    ASSERT_EQ(hc.validate_and_append({SCRYPT, 1000, 100}),
              IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.tip_height().value(), 0u);
    EXPECT_EQ(hc.next_block_height(), 1u);

    // A continuity (non-Scrypt) block STILL occupies a height -- DGB height
    // counts all five algos, not just the Scrypt-validated subset.
    ASSERT_EQ(hc.validate_and_append({SHA256D, 1500, 100}),
              IngestResult::ACCEPTED_CONTINUITY);
    EXPECT_EQ(hc.tip_height().value(), 1u);
    EXPECT_EQ(hc.next_block_height(), 2u);

    ASSERT_EQ(hc.validate_and_append({SKEIN, 1200, 100}),
              IngestResult::ACCEPTED_CONTINUITY);
    EXPECT_EQ(hc.tip_height().value(), 2u);

    // Another Scrypt block (time strictly above the MTP of {1000,1500,1200}).
    ASSERT_EQ(hc.validate_and_append({SCRYPT, 2000, 100}),
              IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.tip_height().value(), 3u);
    EXPECT_EQ(hc.next_block_height(), 4u);
    EXPECT_EQ(hc.size(), 4u);
}

TEST(HeaderChainBlockHeight, RejectedHeaderNeverAdvancesHeight)
{
    HeaderChain hc;
    ASSERT_EQ(hc.validate_and_append({SCRYPT, 1000, 100}),
              IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.tip_height().value(), 0u);

    // Malformed Scrypt header (zero target) is rejected -- it must not occupy
    // a height. tip/next stay pinned exactly where the last accepted block left
    // them, so the embedded coinbasevalue can never be computed for a phantom
    // block the chain never accepted.
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 1100, 0}),
              IngestResult::REJECTED);
    EXPECT_EQ(hc.tip_height().value(), 0u);
    EXPECT_EQ(hc.next_block_height(), 1u);
    EXPECT_EQ(hc.size(), 1u);

    // The next genuinely-valid block takes the height the reject did NOT.
    ASSERT_EQ(hc.validate_and_append({SCRYPT, 2000, 100}),
              IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.tip_height().value(), 1u);
}

TEST(HeaderChainBlockHeight, CheckpointSeedNumbersFirstHeader)
{
    // Fast-start: seed the absolute height of m_chain[0] before any append.
    HeaderChain hc;
    hc.set_base_height(12345);
    EXPECT_FALSE(hc.tip_height().has_value());
    EXPECT_EQ(hc.next_block_height(), 12345u);  // the seed block itself

    ASSERT_EQ(hc.validate_and_append({SCRYPT, 1000, 100}),
              IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.tip_height().value(), 12345u);
    EXPECT_EQ(hc.next_block_height(), 12346u);
}

// ─────────────────────────────────────────────────────────────────────────────
// tip_hash(): the Scrypt-only HeaderSample now carries a sha256d block-id slot,
// surfaced for the work template's previousblockhash. block_hash == 0 is the
// "not populated here" sentinel (same convention as pow_hash), so the accessor
// reports absence rather than a fabricated all-zero hash.
// ─────────────────────────────────────────────────────────────────────────────

TEST(HeaderChainTipHash, EmptyChainHasNoTipHash)
{
    HeaderChain hc;
    EXPECT_FALSE(hc.tip_hash().has_value());
}

TEST(HeaderChainTipHash, UnpopulatedHashStaysNullopt)
{
    // A header validated/appended WITHOUT a block_hash (the chain-helper path,
    // exactly as every other test here) leaves block_hash == 0 -> nullopt, NOT
    // a zero hash. Guards against previousblockhash being emitted as all-zeros.
    HeaderChain hc;
    ASSERT_EQ(hc.validate_and_append({SCRYPT, 1000, 100}),
              IngestResult::VALIDATED_SCRYPT);
    EXPECT_TRUE(hc.tip_height().has_value());   // height advanced...
    EXPECT_FALSE(hc.tip_hash().has_value());    // ...but no hash carried.
}

TEST(HeaderChainTipHash, ReturnsNewestPopulatedHash)
{
    HeaderChain hc;
    HeaderSample h1{SCRYPT, 1000, 100};
    h1.block_hash = dgb::coin::u256::from_u64(0x1111ull);
    ASSERT_EQ(hc.validate_and_append(h1), IngestResult::VALIDATED_SCRYPT);
    ASSERT_TRUE(hc.tip_hash().has_value());
    EXPECT_TRUE(hc.tip_hash().value() == dgb::coin::u256::from_u64(0x1111ull));

    // A newer header's hash supersedes the prior tip's.
    HeaderSample h2{SCRYPT, 1100, 100};
    h2.block_hash = dgb::coin::u256::from_u64(0x2222ull);
    ASSERT_EQ(hc.validate_and_append(h2), IngestResult::VALIDATED_SCRYPT);
    EXPECT_TRUE(hc.tip_hash().value() == dgb::coin::u256::from_u64(0x2222ull));
}

TEST(HeaderChainTipHash, ContinuityHeaderHashIsTip)
{
    // A non-Scrypt continuity header still extends the chain and becomes the
    // tip, so its block_hash (if carried) is the tip hash -- previousblockhash
    // tracks the actual newest block id regardless of algo.
    HeaderChain hc;
    hc.set_policy(kScryptOnly);   // the Scrypt-only chain these KATs pin
    HeaderSample s1{SCRYPT, 1000, 100};
    s1.block_hash = dgb::coin::u256::from_u64(0xaaaaull);
    ASSERT_EQ(hc.validate_and_append(s1), IngestResult::VALIDATED_SCRYPT);

    HeaderSample c1{SHA256D, 1075, 999999};
    c1.block_hash = dgb::coin::u256::from_u64(0xbbbbull);
    ASSERT_EQ(hc.validate_and_append(c1), IngestResult::ACCEPTED_CONTINUITY);
    EXPECT_TRUE(hc.tip_hash().value() == dgb::coin::u256::from_u64(0xbbbbull));
}
// The all-algos rules apply from the network's Odo activation
// (HeaderPolicy::all_algos_from_height, mainnet 9,112,320): below it the
// Scrypt-only rules, so a sync from genesis passes the GROESTL era (GROESTL
// active there, DigiByte Core IsAlgoActive); from it every known algo is
// validated (GROESTL too: consensus takes a valid one).
TEST(HeaderChainValidate, TheAllAlgosRulesStartAtTheOdoHeight)
{
    HeaderChain hc;   // the default policy: mainnet's Odo height
    EXPECT_EQ(hc.policy().all_algos_from_height, kDgbMainnetOdoHeight);
    hc.set_base_height(kDgbMainnetOdoHeight - 2);
    const int32_t GROESTL = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_GROESTL;
    // Heights 9,112,318 and 9,112,319: GROESTL appended by continuity.
    EXPECT_EQ(hc.validate_and_append({GROESTL, 1000, 100}), IngestResult::ACCEPTED_CONTINUITY);
    EXPECT_EQ(hc.validate_and_append({SCRYPT, 1001, 100}), IngestResult::VALIDATED_SCRYPT);
    // Height 9,112,320: every known algo validated (GROESTL too), unknown
    // algo bits refused.
    EXPECT_EQ(hc.next_block_height(), kDgbMainnetOdoHeight);
    EXPECT_EQ(hc.validate_and_append({UNKNOWN_ALGO, 1002, 100}), IngestResult::REJECTED);
    EXPECT_EQ(hc.validate_and_append({GROESTL, 1002, 100}), IngestResult::VALIDATED);
    EXPECT_EQ(hc.validate_and_append({SHA256D, 1003, 100}), IngestResult::VALIDATED);
    EXPECT_EQ(hc.size(), 4u);
}

// The V4 nBits check and the multi-algo credit across the Odo activation:
// the window below the first headers from 9,112,320 holds pre-Odo headers
// (GROESTL ones appended by continuity) and no ODO one. As DigiByte Core's
// GetNextWorkRequiredV4 (pow.cpp), an algo with no block in the chain gets
// InitialDifficulty(params, algo): ODO's initialTarget ~uint256(0) >> 40
// (kernel/chainparams.cpp), compact 0x1c00ffff.
//  - GROESTL from 9,112,320: V4-checked from its pre-Odo ancestors;
//  - the first SHA256D header: its V4 next bits from its pre-Odo ancestors
//    through the GROESTL ones (other bits refused), credited the multi-algo
//    proof with ODO's InitialDifficulty in the geometric mean;
//  - the first ODO header: nBits must be 0x1c00ffff (other bits refused);
//  - the first SKEIN and QUBIT headers after it: V4-checked, the proof.
TEST(HeaderChainValidate, TheV4CheckAndTheCreditAcrossTheOdoActivation)
{
    HeaderChain hc;   // mainnet policy: from kDgbMainnetOdoHeight, V4 nBits on
    const uint32_t start = kDgbMainnetOdoHeight - 80;
    hc.set_base_height(start);
    const int32_t GROESTL = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_GROESTL;
    const int32_t QUBIT = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_QUBIT;
    const int32_t ODO = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_ODO;
    const int32_t pre_odo[] = {SCRYPT, SHA256D, GROESTL, SKEIN, QUBIT};
    const uint32_t bits = 0x1b0404cb;
    int64_t t = 1'570'000'000;
    const auto sample = [&](int32_t version, uint32_t nbits) {
        HeaderSample s;
        s.n_version = version;
        s.n_time = (t += 15);
        s.n_bits = nbits;
        s.target = dgb::coin::compact_to_target(nbits);
        return s;
    };
    // GetBlockProof from the five algos' next bits after the tip.
    const auto proof_now = [&hc]() {
        u256 avg(1);
        for (auto algo : {dgb::coin::DgbAlgo::SHA256D, dgb::coin::DgbAlgo::SCRYPT, dgb::coin::DgbAlgo::SKEIN,
                          dgb::coin::DgbAlgo::QUBIT, dgb::coin::DgbAlgo::ODO})
            avg = work_detail::mul(avg, approx_nth_root(dgb::coin::compact_to_target(*hc.next_bits(algo)), 5));
        u256 plus = avg;
        plus += u256(1);
        u256 r = work_detail::div(work_detail::bit_not(avg), plus);
        r += u256(1);
        return work_detail::shl(r, 7);
    };
    for (int i = 0; i < 80; ++i)
        ASSERT_NE(hc.validate_and_append(sample(pre_odo[i % 5], bits)), IngestResult::REJECTED) << i;
    ASSERT_EQ(hc.next_block_height(), kDgbMainnetOdoHeight);
    // GROESTL from the Odo height: validated, its V4 next bits from its
    // pre-Odo ancestors (other bits refused).
    const auto groestl_bits = hc.next_bits(dgb::coin::DgbAlgo::GROESTL);
    ASSERT_TRUE(groestl_bits.has_value());
    EXPECT_EQ(hc.validate_and_append(sample(GROESTL, *groestl_bits + 1)), IngestResult::REJECTED);
    // No ODO block yet: ODO's next bits are its InitialDifficulty.
    ASSERT_EQ(hc.next_bits(dgb::coin::DgbAlgo::ODO), std::optional<uint32_t>(0x1c00ffffu));
    // The first SHA256D header.
    const auto sha_bits = hc.next_bits(dgb::coin::DgbAlgo::SHA256D);
    ASSERT_TRUE(sha_bits.has_value()) << "no V4 next bits from the pre-Odo SHA256D ancestors";
    EXPECT_EQ(hc.validate_and_append(sample(SHA256D, *sha_bits + 1)), IngestResult::REJECTED) << "other bits taken";
    const uint64_t unchecked0 = hc.bits_unchecked();
    const u256 want_sha = proof_now();
    ASSERT_EQ(hc.validate_and_append(sample(SHA256D, *sha_bits)), IngestResult::VALIDATED);
    EXPECT_EQ(hc.bits_unchecked(), unchecked0);
    EXPECT_TRUE(hc.work_after(hc.size() - 2) == want_sha)
        << "not the multi-algo proof with ODO's InitialDifficulty in the mean";
    EXPECT_FALSE(want_sha == header_work(dgb::coin::compact_to_target(*sha_bits)));
    // The first ODO header: InitialDifficulty's bits only.
    EXPECT_EQ(hc.validate_and_append(sample(ODO, bits)), IngestResult::REJECTED) << "a first ODO header at other bits";
    const u256 want_odo = proof_now();
    ASSERT_EQ(hc.validate_and_append(sample(ODO, 0x1c00ffffu)), IngestResult::VALIDATED);
    EXPECT_EQ(hc.bits_unchecked(), unchecked0);
    EXPECT_TRUE(hc.work_after(hc.size() - 2) == want_odo);
    // The first SKEIN and QUBIT headers after it.
    for (int32_t v : {SKEIN, QUBIT}) {
        const auto nb = hc.next_bits(dgb::coin::dgb_block_algo(v));
        ASSERT_TRUE(nb.has_value()) << v;
        EXPECT_EQ(hc.validate_and_append(sample(v, *nb + 1)), IngestResult::REJECTED) << v;
        const u256 want = proof_now();
        ASSERT_EQ(hc.validate_and_append(sample(v, *nb)), IngestResult::VALIDATED) << v;
        EXPECT_TRUE(hc.work_after(hc.size() - 2) == want) << v;
    }
}

// An algo with no block in a window that does not hold its whole history: a
// block of it may sit below the window, where Core's V4 eases from it, 4% a
// block, toward PowLimit, reached only after a long enough absence (from
// mainnet's targets about 500 to 1,100 blocks). Below
// kMultiShieldEasedDepth: no next bits (the nBits check skipped, the header
// counted; the credit its own target's work, as for a short window); from
// it: PowLimit (0x1e0fffff), Core's result there.
TEST(HeaderChainValidate, AnAlgoAbsentFromAWindowAboveTheOdoActivation)
{
    HeaderChain hc;   // mainnet policy
    hc.set_base_height(kDgbMainnetOdoHeight + 100);   // the window starts above the activation
    const int32_t QUBIT = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_QUBIT;
    const int32_t ODO = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_ODO;
    const int32_t no_odo[] = {SCRYPT, SHA256D, SKEIN, QUBIT};
    int64_t t = 1'700'000'000;
    const auto sample = [&](int32_t version, uint32_t nbits) {
        HeaderSample s;
        s.n_version = version;
        s.n_time = (t += 15);
        s.n_bits = nbits;
        s.target = dgb::coin::compact_to_target(nbits);
        return s;
    };
    // The first 61 headers fill the window (no nBits check yet).
    for (int i = 0; i < 61; ++i)
        ASSERT_NE(hc.validate_and_append(sample(no_odo[i % 4], 0x1b0404cb)), IngestResult::REJECTED) << i;
    EXPECT_FALSE(hc.next_bits(dgb::coin::DgbAlgo::ODO).has_value()) << "ODO's InitialDifficulty without knowing";
    EXPECT_FALSE(hc.next_bits(dgb::coin::DgbAlgo::GROESTL).has_value()) << "PowLimit without knowing";
    const uint64_t unchecked = hc.bits_unchecked();
    const auto odo = sample(ODO, 0x1b0404cb);
    ASSERT_EQ(hc.validate_and_append(odo), IngestResult::VALIDATED);
    EXPECT_EQ(hc.bits_unchecked(), unchecked + 1);
    EXPECT_TRUE(hc.work_after(hc.size() - 2) == header_work(odo.target))
        << "a multi-algo proof without ODO's next target";
    // With the window reaching back to the activation: InitialDifficulty.
    HeaderChain from_odo;
    from_odo.set_base_height(kDgbMainnetOdoHeight);
    for (int i = 0; i < 61; ++i)
        ASSERT_NE(from_odo.validate_and_append(sample(no_odo[i % 4], 0x1b0404cb)), IngestResult::REJECTED) << i;
    EXPECT_EQ(from_odo.next_bits(dgb::coin::DgbAlgo::ODO), std::optional<uint32_t>(0x1c00ffffu));
}

// ── DigiByte Core v9.26.7 bad-algo (ContextualCheckBlockHeader) ─────────────
// The active-algo set by height (IsAlgoActive(pprev), validation.cpp:2476),
// mainnet and regtest: Scrypt only through multiAlgoDiffChangeTarget, then
// with GROESTL, then with ODO from the Odo switch.
TEST(HeaderChainValidate, TheActiveAlgosFollowIsAlgoActive)
{
    using dgb::coin::DgbAlgo;
    const HeaderPolicy main = dgb_header_policy(DgbNetwork::MAINNET);
    EXPECT_TRUE(dgb_algo_active(main, 145'000u, DgbAlgo::SCRYPT));
    EXPECT_FALSE(dgb_algo_active(main, 145'000u, DgbAlgo::SHA256D));
    EXPECT_TRUE(dgb_algo_active(main, 145'001u, DgbAlgo::SHA256D));
    EXPECT_TRUE(dgb_algo_active(main, 9'112'319u, DgbAlgo::GROESTL));
    EXPECT_FALSE(dgb_algo_active(main, 9'112'319u, DgbAlgo::ODO));
    EXPECT_FALSE(dgb_algo_active(main, 9'112'320u, DgbAlgo::GROESTL));
    EXPECT_TRUE(dgb_algo_active(main, 9'112'320u, DgbAlgo::ODO));
    for (const DgbAlgo a : {DgbAlgo::SHA256D, DgbAlgo::SCRYPT, DgbAlgo::SKEIN, DgbAlgo::QUBIT})
        EXPECT_TRUE(dgb_algo_active(main, 24'000'000u, a)) << static_cast<int>(a);
    EXPECT_FALSE(dgb_algo_active(main, 24'000'000u, DgbAlgo::UNKNOWN));
    // Regtest: algoSwapChangeTarget 600 (pprev >= 600), OdoHeight 600.
    const HeaderPolicy reg = dgb_header_policy(DgbNetwork::REGTEST);
    EXPECT_FALSE(dgb_algo_active(reg, 100u, DgbAlgo::SHA256D));
    EXPECT_TRUE(dgb_algo_active(reg, 101u, DgbAlgo::SHA256D));
    EXPECT_TRUE(dgb_algo_active(reg, 600u, DgbAlgo::GROESTL));
    EXPECT_FALSE(dgb_algo_active(reg, 600u, DgbAlgo::ODO));
    EXPECT_FALSE(dgb_algo_active(reg, 601u, DgbAlgo::GROESTL));
    EXPECT_TRUE(dgb_algo_active(reg, 601u, DgbAlgo::ODO));
}

// The live policies, as literals (main_dgb binds dgb_header_policy).
TEST(HeaderChainValidate, TheNetworkPolicies)
{
    const HeaderPolicy m = dgb_header_policy(DgbNetwork::MAINNET);
    EXPECT_TRUE(m.all_algos);
    EXPECT_TRUE(m.v4_bits);
    EXPECT_TRUE(m.multi_algo_credit);
    EXPECT_EQ(m.all_algos_from_height, 9'112'320u);
    EXPECT_EQ(m.algo_lock_from_height, 23'808'000u);
    EXPECT_EQ(m.multi_algo_change, 145'000u);
    EXPECT_EQ(m.algo_swap_change, 9'100'000u);
    EXPECT_EQ(m.odo_height, 9'112'320u);
    EXPECT_EQ(m.bip34_height, 4'394'880u);
    EXPECT_EQ(m.bip66_height, 4'394'880u);
    EXPECT_EQ(m.bip65_height, 4'394'880u);
    const HeaderPolicy t = dgb_header_policy(DgbNetwork::TESTNET);
    EXPECT_TRUE(t.all_algos);
    EXPECT_FALSE(t.v4_bits);
    EXPECT_FALSE(t.multi_algo_credit);
    EXPECT_EQ(t.all_algos_from_height, 600u);
    EXPECT_EQ(t.algo_lock_from_height, std::numeric_limits<uint32_t>::max());
    EXPECT_EQ(t.multi_algo_change, 100u);
    EXPECT_EQ(t.algo_swap_change, 20'000u);
    EXPECT_EQ(t.odo_height, 600u);
    EXPECT_EQ(t.bip34_height, 500u);
    EXPECT_EQ(t.bip66_height, 1'251u);
    EXPECT_EQ(t.bip65_height, 1'351u);
    const HeaderPolicy r = dgb_header_policy(DgbNetwork::REGTEST);
    EXPECT_FALSE(r.v4_bits);
    EXPECT_FALSE(r.multi_algo_credit);
    EXPECT_EQ(r.all_algos_from_height, 600u);
    EXPECT_EQ(r.algo_lock_from_height, 0u);
    EXPECT_EQ(r.multi_algo_change, 100u);
    EXPECT_EQ(r.algo_swap_change, 600u);
    EXPECT_EQ(r.odo_height, 600u);
    EXPECT_EQ(r.bip34_height, 1u);
    EXPECT_EQ(r.bip66_height, 1u);
    EXPECT_EQ(r.bip65_height, 1u);
}

// Mainnet GROESTL: validated below 23,808,000 (real ones at 23,751,096..
// 23,807,999), refused from it (nGroestlDeactivationHeight); unknown bits
// refused either side; the five active algos validated from it.
TEST(HeaderChainValidate, GroestlIsRefusedFromTheAlgoLockHeight)
{
    using dgb::coin::HeaderDisposition;
    const int32_t GROESTL = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_GROESTL;
    const int32_t QUBIT = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_QUBIT;
    const int32_t ODO = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_ODO;
    HeaderChain hc;   // mainnet policy
    EXPECT_EQ(hc.disposition(GROESTL, 23'751'096u), HeaderDisposition::VALIDATE_ALGO);
    EXPECT_EQ(hc.disposition(GROESTL, 23'807'999u), HeaderDisposition::VALIDATE_ALGO);
    EXPECT_EQ(hc.disposition(GROESTL, 23'808'000u), HeaderDisposition::REJECT);
    EXPECT_EQ(hc.disposition(UNKNOWN_ALGO, 23'807'999u), HeaderDisposition::REJECT);
    EXPECT_EQ(hc.disposition(UNKNOWN_ALGO, 23'808'000u), HeaderDisposition::REJECT);
    EXPECT_EQ(hc.disposition(SCRYPT, 23'808'000u), HeaderDisposition::VALIDATE_SCRYPT);
    for (const int32_t v : {SHA256D, SKEIN, QUBIT, ODO})
        EXPECT_EQ(hc.disposition(v, 23'808'000u), HeaderDisposition::VALIDATE_ALGO) << v;

    // On the chain: a GROESTL header at 23,807,999 is validated (the V4
    // window short: nBits unchecked); at 23,808,000 refused, the chain
    // unchanged; a SHA256D one there validated.
    hc.set_base_height(23'807'999u);
    const auto sample = [](int32_t version, int64_t t) {
        HeaderSample s;
        s.n_version = version;
        s.n_time = t;
        s.n_bits = 0x1b0404cbu;
        s.target = dgb::coin::compact_to_target(s.n_bits);
        return s;
    };
    EXPECT_EQ(hc.validate_and_append(sample(GROESTL, 1'790'000'000)), IngestResult::VALIDATED);
    EXPECT_EQ(hc.next_block_height(), 23'808'000u);
    EXPECT_EQ(hc.validate_and_append(sample(GROESTL, 1'790'000'015)), IngestResult::REJECTED);
    EXPECT_EQ(hc.size(), 1u);
    EXPECT_EQ(hc.validate_and_append(sample(SHA256D, 1'790'000'015)), IngestResult::VALIDATED);
    EXPECT_EQ(hc.size(), 2u);
}

// Regtest's lock runs from genesis (v9 nGroestlDeactivationHeight 0): a
// non-Scrypt header through height 100 and the algo the Odo switch leaves
// out are refused, under the Scrypt-only rules (below 600) too.
TEST(HeaderChainValidate, TheRegtestAlgoLockRunsFromGenesis)
{
    using dgb::coin::HeaderDisposition;
    const int32_t GROESTL = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_GROESTL;
    const int32_t ODO = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_ODO;
    HeaderChain hc;
    hc.set_policy(dgb_header_policy(DgbNetwork::REGTEST));
    EXPECT_EQ(hc.disposition(SHA256D, 100u), HeaderDisposition::REJECT);
    EXPECT_EQ(hc.disposition(SHA256D, 101u), HeaderDisposition::ACCEPT_BY_CONTINUITY);
    EXPECT_EQ(hc.disposition(SCRYPT, 5u), HeaderDisposition::VALIDATE_SCRYPT);
    EXPECT_EQ(hc.disposition(ODO, 600u), HeaderDisposition::REJECT);
    EXPECT_EQ(hc.disposition(GROESTL, 600u), HeaderDisposition::VALIDATE_ALGO);
    EXPECT_EQ(hc.disposition(GROESTL, 601u), HeaderDisposition::REJECT);
    EXPECT_EQ(hc.disposition(ODO, 601u), HeaderDisposition::VALIDATE_ALGO);
    // The testnet c2pool connects to has no lock.
    HeaderChain tn;
    tn.set_policy(dgb_header_policy(DgbNetwork::TESTNET));
    EXPECT_EQ(tn.disposition(GROESTL, 30'000u), HeaderDisposition::VALIDATE_ALGO);
}

// time-too-old needs 11 retained headers on a chain without genesis (base
// 1, the ingest's on genesis's child): fewer are not the real ancestors'
// median. A chain holding genesis (base 0) checks every header.
TEST(HeaderChainValidate, TheMedianTimeWithoutGenesisWaitsFor11)
{
    const auto sample = [](int64_t t) {
        HeaderSample s;
        s.n_version = SCRYPT;
        s.n_time = t;
        s.n_bits = 0x1e0fffffu;
        s.target = dgb::coin::compact_to_target(s.n_bits);
        return s;
    };
    for (const uint32_t base : {0u, 1u}) {
        HeaderChain hc;
        hc.set_base_height(base);
        for (int64_t t : {1000, 1010, 1020})
            ASSERT_NE(hc.validate_and_append(sample(t)), IngestResult::REJECTED) << base;
        // 1005 <= the median (1010) of the three retained.
        const IngestResult r = hc.validate_and_append(sample(1005));
        if (base == 0)
            EXPECT_EQ(r, IngestResult::REJECTED);
        else
            EXPECT_EQ(r, IngestResult::VALIDATED_SCRYPT);
    }
    // Base 1 with 11 retained: checked.
    HeaderChain hc;
    hc.set_base_height(1);
    for (int i = 0; i < 11; ++i)
        ASSERT_NE(hc.validate_and_append(sample(1000 + 10 * i)), IngestResult::REJECTED);
    EXPECT_EQ(hc.validate_and_append(sample(1050)), IngestResult::REJECTED);
}

// bad-version (v9.26.7 ContextualCheckBlockHeader): nVersion below 2, 3, 4
// from the BIP34, BIP66, BIP65 heights (mainnet all 4,394,880; the testnet
// c2pool connects to 500, 1,251, 1,351; regtest 1).
TEST(HeaderChainValidate, AnOutdatedVersionIsRefusedFromTheBipHeights)
{
    using dgb::coin::HeaderDisposition;
    HeaderChain m;   // mainnet policy
    EXPECT_EQ(m.disposition(3, 4'394'879u), HeaderDisposition::VALIDATE_SCRYPT);
    EXPECT_EQ(m.disposition(3, 4'394'880u), HeaderDisposition::REJECT);
    EXPECT_EQ(m.disposition(4, 4'394'880u), HeaderDisposition::VALIDATE_SCRYPT);
    EXPECT_EQ(m.disposition(0x20000002, 24'000'000u), HeaderDisposition::VALIDATE_SCRYPT);
    EXPECT_EQ(m.disposition(static_cast<int32_t>(0x80000002u), 24'000'000u), HeaderDisposition::REJECT)
        << "a negative nVersion is below 4";
    HeaderChain t;
    t.set_policy(dgb_header_policy(DgbNetwork::TESTNET));
    EXPECT_EQ(t.disposition(1, 499u), HeaderDisposition::VALIDATE_SCRYPT);
    EXPECT_EQ(t.disposition(1, 500u), HeaderDisposition::REJECT);
    EXPECT_EQ(t.disposition(2, 1'250u), HeaderDisposition::VALIDATE_SCRYPT);
    EXPECT_EQ(t.disposition(2, 1'251u), HeaderDisposition::REJECT);
    EXPECT_EQ(t.disposition(3, 1'350u), HeaderDisposition::VALIDATE_SCRYPT);
    EXPECT_EQ(t.disposition(3, 1'351u), HeaderDisposition::REJECT);
    HeaderChain r;
    r.set_policy(dgb_header_policy(DgbNetwork::REGTEST));
    EXPECT_EQ(r.disposition(3, 0u), HeaderDisposition::VALIDATE_SCRYPT);
    EXPECT_EQ(r.disposition(3, 1u), HeaderDisposition::REJECT);
    // On the chain: refused, the chain unchanged.
    m.set_base_height(4'394'880u);
    HeaderSample s;
    s.n_version = 3;
    s.n_time = 1000;
    s.n_bits = 0x1e0fffffu;
    s.target = dgb::coin::compact_to_target(s.n_bits);
    EXPECT_EQ(m.validate_and_append(s), IngestResult::REJECTED);
    EXPECT_EQ(m.size(), 0u);
    s.n_version = 4;
    EXPECT_EQ(m.validate_and_append(s), IngestResult::VALIDATED_SCRYPT);
}

// An algo absent from a window kMultiShieldEasedDepth (8192) deep: PowLimit,
// Core's V4 eased from any block of it below; one header less: unknown. A
// chain from genesis (base 0): InitialDifficulty from a full window.
TEST(HeaderChainValidate, AnAlgoAbsentFromADeepWindowGetsPowLimit)
{
    using dgb::coin::DgbAlgo;
    ASSERT_EQ(dgb::coin::kMultiShieldEasedDepth, 8192u);
    const int32_t QUBIT = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_QUBIT;
    const int32_t four[] = {SCRYPT, SHA256D, SKEIN, QUBIT};
    HeaderPolicy p = dgb_header_policy(DgbNetwork::MAINNET);
    p.v4_bits = false;   // the window's bits are arbitrary
    HeaderChain hc;
    hc.set_policy(p);
    hc.set_base_height(20'000'000u);
    int64_t t = 1'700'000'000;
    for (std::size_t i = 0; i + 1 < dgb::coin::kMultiShieldEasedDepth; ++i) {
        HeaderSample s;
        s.n_version = four[i % 4];
        s.n_time = (t += 15);
        s.n_bits = 0x1b0404cbu;
        s.target = dgb::coin::compact_to_target(s.n_bits);
        ASSERT_NE(hc.validate_and_append(s), IngestResult::REJECTED) << i;
    }
    EXPECT_FALSE(hc.next_bits(DgbAlgo::ODO).has_value());
    HeaderSample s;
    s.n_version = SCRYPT;
    s.n_time = (t += 15);
    s.n_bits = 0x1b0404cbu;
    s.target = dgb::coin::compact_to_target(s.n_bits);
    ASSERT_EQ(hc.validate_and_append(s), IngestResult::VALIDATED_SCRYPT);
    ASSERT_EQ(hc.size(), dgb::coin::kMultiShieldEasedDepth);
    EXPECT_EQ(hc.next_bits(DgbAlgo::ODO), std::optional<uint32_t>(0x1e0fffffu));
    EXPECT_TRUE(hc.next_bits(DgbAlgo::QUBIT).has_value());

    // From genesis: absent means none in the chain, InitialDifficulty.
    HeaderChain g;
    g.set_policy(p);
    t = 1'700'000'000;
    for (int i = 0; i < 61; ++i) {
        HeaderSample h;
        h.n_version = SCRYPT;
        h.n_time = (t += 15);
        h.n_bits = 0x1e0fffffu;
        h.target = dgb::coin::compact_to_target(h.n_bits);
        ASSERT_NE(g.validate_and_append(h), IngestResult::REJECTED) << i;
    }
    EXPECT_EQ(g.next_bits(DgbAlgo::SHA256D), std::optional<uint32_t>(0x1e0fffffu));
}

// The nBits check runs from the all-algos height only: below it (mainnet
// 9,112,320) a Scrypt header whose nBits are not the V4 next bits is taken
// with the V4 window full and the check on in the policy.
TEST(HeaderChainValidate, TheNbitsCheckStartsAtTheOdoHeight)
{
    HeaderChain hc;   // mainnet policy: v4_bits on
    ASSERT_TRUE(hc.policy().v4_bits);
    hc.set_base_height(9'000'000u);
    int64_t t = 1'600'000'000;
    const auto scrypt = [&](uint32_t nbits) {
        HeaderSample s;
        s.n_version = SCRYPT;
        s.n_time = (t += 15);
        s.n_bits = nbits;
        s.target = dgb::coin::compact_to_target(nbits);
        return s;
    };
    for (int i = 0; i < 70; ++i)
        ASSERT_EQ(hc.validate_and_append(scrypt(0x1b0404cbu)), IngestResult::VALIDATED_SCRYPT) << i;
    const auto v4 = hc.next_bits(dgb::coin::DgbAlgo::SCRYPT);
    ASSERT_TRUE(v4.has_value()) << "the window is full";
    ASSERT_NE(*v4, 0x1d00ffffu);
    EXPECT_LT(hc.next_block_height(), 9'112'320u);
    EXPECT_EQ(hc.validate_and_append(scrypt(0x1d00ffffu)), IngestResult::VALIDATED_SCRYPT)
        << "the V4 nBits check below the Odo height";
    EXPECT_EQ(hc.bits_unchecked(), 0u);
}

// What a refusal is for (HeaderRefusal), and the checks that need no PoW
// digest (cheap_refusal) giving the same reason validate_and_append would.
TEST(HeaderChainValidate, ARefusalSaysWhatItIsFor)
{
    HeaderChain hc(dgb_live_header_params(false), 0);
    hc.set_base_height(9'000'000u);   // Scrypt-only rules, BIP heights passed
    int64_t t = 1'600'000'000;
    const auto scrypt = [&](uint32_t nbits) {
        HeaderSample s;
        s.n_version = SCRYPT;
        s.n_time = (t += 15);
        s.n_bits = nbits;
        s.target = dgb::coin::compact_to_target(nbits);
        return s;
    };
    for (int i = 0; i < 12; ++i)
        ASSERT_EQ(hc.validate_and_append(scrypt(0x1b0404cbu)), IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.last_refusal(), HeaderRefusal::NONE);
    const uint32_t h = hc.next_block_height();
    // Unknown algo bits / an outdated nVersion.
    auto s = scrypt(0x1b0404cbu);
    s.n_version = UNKNOWN_ALGO;
    EXPECT_EQ(hc.cheap_refusal(s, h, true), HeaderRefusal::BAD_VERSION_OR_ALGO);
    EXPECT_EQ(hc.validate_and_append(s), IngestResult::REJECTED);
    EXPECT_EQ(hc.last_refusal(), HeaderRefusal::BAD_VERSION_OR_ALGO);
    s.n_version = 3;
    EXPECT_EQ(hc.cheap_refusal(s, h, true), HeaderRefusal::BAD_VERSION_OR_ALGO);
    // A target above powLimit.
    s = scrypt(0x207fffffu);
    EXPECT_EQ(hc.cheap_refusal(s, h, true), HeaderRefusal::BAD_TARGET);
    EXPECT_EQ(hc.validate_and_append(s), IngestResult::REJECTED);
    EXPECT_EQ(hc.last_refusal(), HeaderRefusal::BAD_TARGET);
    // A digest above the target: only after the digest.
    s = scrypt(0x1b0404cbu);
    s.pow_hash = s.target;
    s.pow_hash += u256(1);
    EXPECT_EQ(hc.cheap_refusal(s, h, true), HeaderRefusal::NONE);
    EXPECT_EQ(hc.validate_and_append(s), IngestResult::REJECTED);
    EXPECT_EQ(hc.last_refusal(), HeaderRefusal::BAD_POW);
    // time-too-old: on the tip only.
    s = scrypt(0x1b0404cbu);
    s.n_time = 1'600'000'000;
    EXPECT_EQ(hc.cheap_refusal(s, h, true), HeaderRefusal::TIME_TOO_OLD);
    EXPECT_EQ(hc.cheap_refusal(s, h, false), HeaderRefusal::NONE) << "a fork's median time is its own";
    EXPECT_EQ(hc.validate_and_append(s), IngestResult::REJECTED);
    EXPECT_EQ(hc.last_refusal(), HeaderRefusal::TIME_TOO_OLD);
    // time-too-new.
    hc.set_clock([] { return int64_t(1'600'000'000); });
    s = scrypt(0x1b0404cbu);
    s.n_time = 1'600'007'201;
    EXPECT_EQ(hc.cheap_refusal(s, h, true), HeaderRefusal::TIME_TOO_NEW);
    EXPECT_EQ(hc.size(), 12u);
}

// A never-mined algo's absence stays known when the window front is
// trimmed: the chain's history still reaches back to its start (here: ODO,
// none ever, on a chain from genesis whose all-algos rules start at 0):
// InitialDifficulty, not unknown. An algo whose header left the window:
// unknown (PowLimit from a window kMultiShieldEasedDepth deep).
TEST(HeaderChainValidate, ANeverMinedAlgoStaysKnownAbsentAcrossATrim)
{
    using dgb::coin::DgbAlgo;
    HeaderPolicy p = dgb_header_policy(DgbNetwork::MAINNET);
    p.v4_bits = false;
    p.all_algos_from_height = 0;
    p.odo_height = 0;
    p.algo_swap_change = 0;
    p.multi_algo_change = 0;
    const int32_t QUBIT = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_QUBIT;
    const int32_t ODO = PRIMARY | dgb::coin::DGB_BLOCK_VERSION_ODO;
    const auto fill = [&](HeaderChain& hc, bool odo_first, std::size_t n) {
        const int32_t four[] = {SCRYPT, SHA256D, SKEIN, QUBIT};
        int64_t t = 1'700'000'000;
        for (std::size_t i = 0; i < n; ++i) {
            HeaderSample s;
            s.n_version = odo_first && i == 0 ? ODO : four[i % 4];
            s.n_time = (t += 15);
            s.n_bits = 0x1b0404cbu;
            s.target = dgb::coin::compact_to_target(s.n_bits);
            ASSERT_NE(hc.validate_and_append(s), IngestResult::REJECTED) << i;
        }
    };
    HeaderChain none;
    none.set_policy(p);
    fill(none, false, HeaderChain::HEADER_WINDOW_CAP + 20);
    ASSERT_GT(none.base_height(), 1u) << "the front was trimmed";
    EXPECT_EQ(none.next_bits(DgbAlgo::ODO), std::optional<uint32_t>(0x1c00ffffu))
        << "a never-mined ODO is still InitialDifficulty";
    HeaderChain once;
    once.set_policy(p);
    fill(once, true, HeaderChain::HEADER_WINDOW_CAP + 20);
    EXPECT_EQ(once.next_bits(DgbAlgo::ODO), std::optional<uint32_t>(0x1e0fffffu))
        << "an ODO header left the window: Core's V4 eased from it";
}
