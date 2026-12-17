// SPDX-License-Identifier: AGPL-3.0-or-later
/// E1 — daemonless type-6 quorum-commitment sourcing at DKG-window heights
/// (dkg_commitments.hpp). Compiled into the CI-allowlisted
/// test_dash_embedded_gbt executable.
///
/// Axes:
///   * mandatory-slot math (dashcore GetNumCommitmentsRequired parity:
///     windows, rotation fan-out, already-mined suppression, AddLLMQ order);
///   * fail-closed surfaces (header gap, below-V19-floor => PHASE-1 refusal);
///   * null-commitment + qc-tx byte KATs (dashcore CFinalCommitment(params,
///     quorumHash) / GetMineableCommitmentsTx shapes);
///   * FROM-WIRE window-height byte parity: the captured testnet mnlistdiff
///     (block 1518412) -> QuorumManager -> daemonless plan at the WINDOW
///     height 1518420 -> merkleRootQuorums == the root a real dashd
///     committed (all-null plan folds nothing, so the with-block root must
///     equal the PROVEN active-set root byte-for-byte);
///   * with-block root fold for REAL commitments (Phase-L path): non-rotated
///     oldest-eviction at capacity + rotated per-index replacement;
///   * MineableCommitmentCache structural admission + the BLS-verifier gate
///     (verified_for is nullopt until Phase L installs a verifier);
///   * build_embedded_workdata integration: qc txs first, zero-fee, hex body
///     filled, CbTx commits the override root.

#include <gtest/gtest.h>

#include <impl/dash/coin/dkg_commitments.hpp>
#include <impl/dash/coin/dkg_window.hpp>
#include <impl/dash/coin/llmq_type_reconciler.hpp>
#include <impl/dash/coin/quorum_manager.hpp>
#include <impl/dash/coin/quorum_root.hpp>
#include <impl/dash/coin/vendor/llmq_commitment.hpp>
#include <impl/dash/coin/vendor/quorum_tail.hpp>
#include <impl/dash/coin/vendor/smldiff.hpp>

#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <thread>
#include <vector>

using namespace dash::coin;
using dash::coin::vendor::CFinalCommitment;
using dash::coin::vendor::CFinalCommitmentTxPayload;

namespace {

uint256 h256(uint8_t fill)
{
    uint256 u;
    std::memset(u.data(), fill, 32);
    return u;
}

// hash_at_height stub: deterministic per-height pseudo hash.
std::optional<uint256> fake_hash_at(uint32_t h)
{
    uint256 u;
    std::memset(u.data(), 0xAB, 32);
    std::memcpy(u.data(), &h, 4);
    return u;
}

bool never_mined(uint8_t, const uint256&) { return false; }

} // namespace

// ── mandatory-slot math ────────────────────────────────────────────────────

TEST(DashDkgCommitments, MainnetInterval24WindowYieldsOneSlotPerType)
{
    // 1900800 % 24 == 0 and >= the mainnet V19 serve floor (1899072).
    const uint32_t h = 1'900'800u + 12;   // phase 12 in [10,18]
    auto slots = compute_required_qc_slots(
        LlmqNetwork::Mainnet, h, fake_hash_at, never_mined);
    ASSERT_TRUE(slots.has_value());
    // The ONLY interval-24 type enabled on mainnet is LLMQ_100_67 (4).
    // LLMQ_50_60 (1) is in mainnet chainparams but dashd's runtime
    // IsQuorumTypeEnabled disables it at every height >= DIP0024QuorumsHeight
    // (1738698) — far below this serve floor — so it is NOT required and
    // must NOT appear here. 288/576-interval types are at phase 12, outside
    // their windows.
    ASSERT_EQ(slots->size(), 1u);
    EXPECT_EQ((*slots)[0].params.type, 4);
    for (const auto& s : *slots) {
        EXPECT_EQ(s.quorum_index, 0);
        EXPECT_EQ(s.quorum_hash, *fake_hash_at(1'900'800u));
    }
}

TEST(DashDkgCommitments, RotatedWindowFansOutPerQuorumIndexInAddLlmqOrder)
{
    // 1900800 is 0 mod 24/288/576, so at phase 42: LLMQ_60_75's window start
    // ([42,50], 32 rotated slots), LLMQ_400_85's window ([20,48], 1 slot),
    // AND the last interval-24 window height (42 % 24 == 18) — the slot list
    // interleaves per enabled-set order: [60_75 x32, 400_85, 100_67].
    // LLMQ_50_60 is runtime-disabled on mainnet and contributes nothing.
    const uint32_t h = 1'900'800u + 42;
    auto slots = compute_required_qc_slots(
        LlmqNetwork::Mainnet, h, fake_hash_at, never_mined);
    ASSERT_TRUE(slots.has_value());
    ASSERT_EQ(slots->size(), 32u + 1u + 1u);
    for (int i = 0; i < 32; ++i) {
        const auto& s = (*slots)[static_cast<size_t>(i)];
        EXPECT_EQ(s.params.type, 5);
        EXPECT_EQ(s.quorum_index, i);
        // Rotated base blocks: cycleStart + quorumIndex — DISTINCT hashes.
        EXPECT_EQ(s.quorum_hash, *fake_hash_at(1'900'800u + static_cast<uint32_t>(i)));
    }
    EXPECT_EQ((*slots)[32].params.type, 3);
    EXPECT_EQ(slots->back().params.type, 4);
}

TEST(DashDkgCommitments, AlreadyMinedCommitmentSuppressesItsSlot)
{
    const uint32_t h = 1'900'800u + 12;
    // Mainnet's only interval-24 type is 4; mining it empties the set.
    auto mined_type4 = [](uint8_t t, const uint256&) { return t == 4; };
    auto slots = compute_required_qc_slots(
        LlmqNetwork::Mainnet, h, fake_hash_at, mined_type4);
    ASSERT_TRUE(slots.has_value());
    EXPECT_TRUE(slots->empty());
    // Testnet at the same phase keeps types 1 and 6 outstanding — the
    // suppression is per (type, quorumHash), not blanket.
    auto tslots = compute_required_qc_slots(
        LlmqNetwork::Testnet, h, fake_hash_at, mined_type4);
    ASSERT_TRUE(tslots.has_value());
    ASSERT_EQ(tslots->size(), 2u);
    EXPECT_EQ((*tslots)[0].params.type, 1);
    EXPECT_EQ((*tslots)[1].params.type, 6);
}

TEST(DashDkgCommitments, NonWindowHeightYieldsEmptySet)
{
    const uint32_t h = 1'900'800u + 4;    // phase 4 — outside every window
    auto slots = compute_required_qc_slots(
        LlmqNetwork::Mainnet, h, fake_hash_at, never_mined);
    ASSERT_TRUE(slots.has_value());
    EXPECT_TRUE(slots->empty());
}

TEST(DashDkgCommitments, HeaderGapFailsClosed)
{
    const uint32_t h = 1'900'800u + 12;
    auto no_headers = [](uint32_t) -> std::optional<uint256> {
        return std::nullopt;
    };
    EXPECT_FALSE(compute_required_qc_slots(
        LlmqNetwork::Mainnet, h, no_headers, never_mined).has_value());
}

TEST(DashDkgCommitments, BelowServeFloorPreservesPhase1RefusalExactly)
{
    // Below the V19 floor: refuse (nullopt) INSIDE any window, serve-empty
    // outside — i.e. byte-identical routing to the dkg_window.hpp guard.
    for (uint32_t h = 100'000; h < 100'000 + 600; ++h) {
        auto slots = compute_required_qc_slots(
            LlmqNetwork::Mainnet, h, fake_hash_at, never_mined);
        if (is_dkg_commitment_window(h)) {
            EXPECT_FALSE(slots.has_value()) << "h=" << h;
        } else {
            ASSERT_TRUE(slots.has_value()) << "h=" << h;
            EXPECT_TRUE(slots->empty()) << "h=" << h;
        }
    }
}

TEST(DashDkgCommitments, EverySlotHeightIsInsideTheCoarseWindowUnion)
{
    // The served set is a REFINEMENT of the coarse dkg_window union: any
    // height with a non-empty mandatory set must be flagged by the old guard
    // (the reverse is not true — that over-refusal is what E1 removes).
    for (uint32_t h = 1'900'800u; h < 1'900'800u + 1152; ++h) {
        auto slots = compute_required_qc_slots(
            LlmqNetwork::Mainnet, h, fake_hash_at, never_mined);
        ASSERT_TRUE(slots.has_value());
        if (!slots->empty())
            EXPECT_TRUE(is_dkg_commitment_window(h)) << "h=" << h;
    }
}

// ── null commitment + qc tx byte KATs ──────────────────────────────────────

TEST(DashDkgCommitments, NullCommitmentByteShape)
{
    const uint256 qh = h256(0x42);
    auto c = build_null_commitment(kLlmq50_60, qh, 0);
    EXPECT_EQ(c.nVersion, CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION);
    EXPECT_EQ(c.llmqType, 1);
    EXPECT_EQ(c.CountSigners(), 0);
    EXPECT_EQ(c.CountValidMembers(), 0);
    EXPECT_EQ(c.signers.size(), 50u);
    EXPECT_EQ(c.validMembers.size(), 50u);
    // Wire: u16 ver + u8 type + 32B hash + 2 x (CompactSize(50) + 7B bitset)
    //       + 48B pk + 32B vvec + 96B qsig + 96B msig = 323 bytes.
    auto bytes = ::pack(c);
    EXPECT_EQ(bytes.get_span().size(), 323u);

    // Rotated (indexed) variant: +2B quorumIndex, 60-bit bitsets (8B each).
    auto cr = build_null_commitment(kLlmq60_75, qh, 7);
    EXPECT_EQ(cr.nVersion, CFinalCommitment::BASIC_BLS_INDEXED_QUORUM_VERSION);
    EXPECT_EQ(cr.quorumIndex, 7);
    auto rbytes = ::pack(cr);
    EXPECT_EQ(rbytes.get_span().size(), 2u + 1 + 32 + 2 + 2 * (1 + 8) + 48 + 32 + 96 + 96);
}

TEST(DashDkgCommitments, QcTxShapeAndPayloadRoundTrip)
{
    const uint32_t height = 1'900'812u;
    const uint256 qh = h256(0x42);
    auto c = build_null_commitment(kLlmq50_60, qh, 0);
    auto tx = build_qc_tx(height, c);
    EXPECT_EQ(tx.version, 3);
    EXPECT_EQ(tx.type, 6);
    EXPECT_TRUE(tx.vin.empty());
    EXPECT_TRUE(tx.vout.empty());
    EXPECT_EQ(tx.locktime, 0u);
    // Payload: u16 ver(1) + u32 height + commitment(323) = 329 bytes,
    // parseable by the vendored strict-tail parser and field-faithful.
    ASSERT_EQ(tx.extra_payload.size(), 329u);
    CFinalCommitmentTxPayload back;
    ASSERT_TRUE(vendor::parse_qfcommit_payload(tx.extra_payload, back));
    EXPECT_EQ(back.nVersion, 1);
    EXPECT_EQ(back.nHeight, height);
    EXPECT_EQ(back.commitment.quorumHash, qh);
    EXPECT_EQ(::pack(back.commitment).get_span().size(),
              ::pack(c).get_span().size());
    // Full tx wire: 4B version|type + 1B vin cnt + 1B vout cnt + 4B locktime
    //               + CompactSize(329)=3B + 329B payload = 342 bytes.
    auto wire = ::pack(tx);
    ASSERT_EQ(wire.get_span().size(), 342u);
    // version|type dword: 3 | (6 << 16) => LE bytes 03 00 06 00.
    auto sp = wire.get_span();
    const auto* b = reinterpret_cast<const unsigned char*>(sp.data());
    EXPECT_EQ(b[0], 0x03); EXPECT_EQ(b[1], 0x00);
    EXPECT_EQ(b[2], 0x06); EXPECT_EQ(b[3], 0x00);
}

// ── FROM-WIRE window-height byte parity ────────────────────────────────────

namespace {

std::vector<unsigned char> read_mnlistdiff_fixture()
{
    const std::string path =
        std::string(DASH_FIXTURE_DIR) + "/dash_testnet_mnlistdiff_1518412.bin";
    std::ifstream f(path, std::ios::binary);
    EXPECT_TRUE(f.good()) << "cannot open fixture: " << path;
    return std::vector<unsigned char>(std::istreambuf_iterator<char>(f),
                                      std::istreambuf_iterator<char>());
}

// dashd's committed merkleRootQuorums for block 1518413 (same anchor as
// test_dash_mnlistdiff_root_parity.cpp).
const char* kExpQuorumRoot =
    "1901c17202846e585a92ee7b858f5716a5a3c33d0afae06f245ae07e7bff1dfb";

} // namespace

TEST(DashDkgCommitments, FromWireWindowHeightPlanMatchesDashdQuorumRoot)
{
    // Wire -> QuorumManager (the same path the live maintainer runs).
    auto bytes = read_mnlistdiff_fixture();
    ::PackStream in(bytes);
    vendor::CSimplifiedMNListDiff diff;
    in >> diff;
    ASSERT_EQ(in.cursor_size(), 0u);
    vendor::QuorumTail tail;
    ASSERT_TRUE(vendor::parse_quorum_tail(diff.quorum_tail, tail));
    QuorumManager qmgr;
    qmgr.apply(tail);
    ASSERT_GT(qmgr.active_count(), 0u);

    // 1518420 is a DKG mining-window height on testnet (phase 12 of the
    // 24-block cycle => LLMQ_50_60 / LLMQ_100_67 / LLMQ_25_67 windows; the
    // 288/576-cycle types are at phase 84, off-window). Cycle start 1518408.
    const uint32_t next_h = 1'518'420u;
    ASSERT_TRUE(is_dkg_commitment_window(next_h));  // PHASE-1 refused here

    auto height_of = [](const uint256&) -> std::optional<uint32_t> {
        ADD_FAILURE() << "eviction ordering must not be needed for an "
                         "all-null plan";
        return std::nullopt;
    };

    // COMPLETENESS GATE (block-1520106 fix): without positive failed-DKG
    // evidence for the three mandatory slots, null is not provably canonical
    // and the WHOLE height must fail closed — never served with unattested
    // nulls (the old per-slot behaviour is exactly what diverged the root).
    EXPECT_FALSE(build_daemonless_qc_plan(
        LlmqNetwork::Testnet, next_h, qmgr, fake_hash_at, height_of)
            .has_value())
        << "unattested null slots must fail the whole height closed";

    // With attested failed-DKG evidence for every slot, the plan serves and
    // the byte-parity claim below holds.
    auto plan = build_daemonless_qc_plan(
        LlmqNetwork::Testnet, next_h, qmgr, fake_hash_at, height_of,
        /*cache=*/nullptr,
        /*null_evidence=*/[](uint8_t, const uint256&) { return true; });
    ASSERT_TRUE(plan.has_value());

    // The current cycle's quorums cannot be in the (older) fixture set, so
    // all three interval-24 testnet types need a commitment — served as the
    // consensus-valid nulls dashd itself mines without a DKG result.
    ASSERT_EQ(plan->commitments.size(), 3u);
    EXPECT_EQ(plan->commitments[0].llmqType, 1);
    EXPECT_EQ(plan->commitments[1].llmqType, 4);
    EXPECT_EQ(plan->commitments[2].llmqType, 6);
    for (const auto& c : plan->commitments) {
        EXPECT_EQ(c.CountSigners(), 0);
        EXPECT_EQ(c.CountValidMembers(), 0);
        EXPECT_EQ(c.quorumHash, *fake_hash_at(1'518'408u));
    }

    // BYTE PARITY: null commitments fold nothing, so the with-block root the
    // CbTx commits at this WINDOW height must equal the root a real dashd
    // committed over the same wire-fed active set.
    EXPECT_EQ(plan->merkle_root_quorums.GetHex(), kExpQuorumRoot);
    EXPECT_EQ(plan->merkle_root_quorums, compute_merkle_root_quorums(qmgr));
}

// ── with-block fold: real commitments (Phase-L path) ───────────────────────

namespace {

CFinalCommitment real_commitment(const LlmqParamsView& p, const uint256& qh,
                                 int16_t qi, uint8_t seed)
{
    CFinalCommitment c;
    c.nVersion = p.use_rotation
        ? CFinalCommitment::BASIC_BLS_INDEXED_QUORUM_VERSION
        : CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION;
    c.llmqType    = p.type;
    c.quorumHash  = qh;
    c.quorumIndex = qi;
    c.signers.assign(p.size, true);
    c.validMembers.assign(p.size, true);
    c.quorumPublicKey.fill(seed);
    c.quorumVvecHash = h256(seed);
    c.quorumSig.fill(seed);
    c.membersSig.fill(seed);
    return c;
}

} // namespace

TEST(DashDkgCommitments, WithBlockFoldEvictsOldestNonRotatedAtCapacity)
{
    // LLMQ_400_60 (type 2): signingActiveQuorumCount = 4. Fill to capacity,
    // fold one real commitment: the LOWEST-base-height leaf must drop.
    QuorumManager qmgr;
    vendor::QuorumTail tail;
    std::vector<uint256> hashes;
    for (uint8_t i = 0; i < 4; ++i) {
        const uint256 qh = h256(static_cast<uint8_t>(0x10 + i));
        hashes.push_back(qh);
        tail.newQuorums.push_back(real_commitment(kLlmq400_60, qh, 0,
                                                  static_cast<uint8_t>(i + 1)));
    }
    qmgr.apply(tail);
    ASSERT_EQ(qmgr.active_count(), 4u);
    auto height_of = [&](const uint256& qh) -> std::optional<uint32_t> {
        for (size_t i = 0; i < hashes.size(); ++i)
            if (hashes[i] == qh) return 1000u + 288u * static_cast<uint32_t>(i);
        return std::nullopt;
    };
    auto newc = real_commitment(kLlmq400_60, h256(0x99), 0, 0x77);
    auto root = compute_merkle_root_quorums_with_block(
        LlmqNetwork::Mainnet, qmgr, {newc}, height_of);
    ASSERT_TRUE(root.has_value());

    // Expected: leaves of entries 1..3 (entry 0 = lowest height, evicted)
    // + the new commitment, sorted, merkled — via the PROVEN primitives.
    std::vector<uint256> leaves;
    for (size_t i = 1; i < 4; ++i)
        leaves.push_back(hash_commitment(*qmgr.find(2, hashes[i])));
    leaves.push_back(hash_commitment(newc));
    std::sort(leaves.begin(), leaves.end(),
        [](const uint256& a, const uint256& b) {
            return std::memcmp(a.data(), b.data(), 32) < 0;
        });
    EXPECT_EQ(*root, compute_merkle_root_local(leaves));

    // And an unknown base height while eviction is needed => fail closed.
    auto unknown = [](const uint256&) -> std::optional<uint32_t> {
        return std::nullopt;
    };
    EXPECT_FALSE(compute_merkle_root_quorums_with_block(
        LlmqNetwork::Mainnet, qmgr, {newc}, unknown).has_value());
}

TEST(DashDkgCommitments, WithBlockFoldReplacesRotatedSameIndexAndSkipsNulls)
{
    QuorumManager qmgr;
    vendor::QuorumTail tail;
    tail.newQuorums.push_back(real_commitment(kLlmq60_75, h256(0x20), 0, 0x01));
    tail.newQuorums.push_back(real_commitment(kLlmq60_75, h256(0x21), 1, 0x02));
    qmgr.apply(tail);
    ASSERT_EQ(qmgr.active_count(), 2u);
    auto no_heights = [](const uint256&) -> std::optional<uint32_t> {
        return std::nullopt;   // must never be needed for rotated replacement
    };

    // Replace index 1; also carry a NULL commitment — folded root must skip it.
    auto repl = real_commitment(kLlmq60_75, h256(0x31), 1, 0x03);
    auto nullc = build_null_commitment(kLlmq50_60, h256(0x40), 0);
    auto root = compute_merkle_root_quorums_with_block(
        LlmqNetwork::Mainnet, qmgr, {repl, nullc}, no_heights);
    ASSERT_TRUE(root.has_value());

    std::vector<uint256> leaves{
        hash_commitment(*qmgr.find(5, h256(0x20))),
        hash_commitment(repl)};
    std::sort(leaves.begin(), leaves.end(),
        [](const uint256& a, const uint256& b) {
            return std::memcmp(a.data(), b.data(), 32) < 0;
        });
    EXPECT_EQ(*root, compute_merkle_root_local(leaves));

    // All-null fold == the plain PROVEN root (the E1 steady-state identity).
    auto null_only = compute_merkle_root_quorums_with_block(
        LlmqNetwork::Mainnet, qmgr, {nullc}, no_heights);
    ASSERT_TRUE(null_only.has_value());
    EXPECT_EQ(*null_only, compute_merkle_root_quorums(qmgr));
}

// ── MineableCommitmentCache: the Phase-L line ──────────────────────────────

TEST(DashDkgCommitments, MineableCacheStructuralAdmissionAndBlsGate)
{
    // NETWORK: testnet. LLMQ_50_60 (type 1) is enabled on testnet FOREVER
    // (dashd IsQuorumTypeEnabled has an unconditional `network == testnet`
    // disjunct) and is DISABLED on mainnet from DIP0024QuorumsHeight. This
    // test is about admission mechanics at the 50/40/30 size/minSize/threshold
    // shape, so it runs where that shape is real.
    MineableCommitmentCache cache;
    const uint256 qh = h256(0x55);
    auto good = real_commitment(kLlmq50_60, qh, 0, 0x11);

    // Structural rejects: wrong version / short bitsets / below threshold /
    // null crypto fields.
    {
        auto bad = good; bad.nVersion = CFinalCommitment::LEGACY_BLS_NON_INDEXED_QUORUM_VERSION;
        EXPECT_FALSE(cache.ingest(LlmqNetwork::Testnet, bad));
    }
    {
        auto bad = good; bad.signers.assign(10, true);
        EXPECT_FALSE(cache.ingest(LlmqNetwork::Testnet, bad));
    }
    {
        auto bad = good;
        bad.signers.assign(50, false);
        for (int i = 0; i < 29; ++i) bad.signers[static_cast<size_t>(i)] = true;  // below threshold (30)
        EXPECT_FALSE(cache.ingest(LlmqNetwork::Testnet, bad));
    }
    {
        // must-fix: >= threshold (30) but < minSize (40) — cryptographically
        // valid yet bad-qc-invalid to every dashd. MUST reject (else, once
        // member sourcing serves it, the block is lost).
        auto bad = good;
        bad.signers.assign(50, false);
        for (int i = 0; i < 35; ++i) bad.signers[static_cast<size_t>(i)] = true;
        EXPECT_FALSE(cache.ingest(LlmqNetwork::Testnet, bad))
            << "admitted a >=threshold but <minSize commitment (block-losing)";
        auto bad2 = good;
        bad2.validMembers.assign(50, false);
        for (int i = 0; i < 35; ++i) bad2.validMembers[static_cast<size_t>(i)] = true;
        EXPECT_FALSE(cache.ingest(LlmqNetwork::Testnet, bad2));
    }
    {
        auto bad = good; bad.quorumSig.fill(0);
        EXPECT_FALSE(cache.ingest(LlmqNetwork::Testnet, bad));
    }
    EXPECT_EQ(cache.size(), 0u);

    ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet, good));
    EXPECT_EQ(cache.size(), 1u);

    // THE Phase-L line: without a BLS verifier the cache NEVER serves. Under
    // the completeness gate an unverified mandatory slot with no failed-DKG
    // evidence fails the WHOLE height closed (block-1520106 fix)...
    EXPECT_FALSE(cache.has_bls_verifier());
    EXPECT_FALSE(cache.verified_for(1, qh).has_value());
    EXPECT_FALSE(daemonless_qc_commitments(
        LlmqNetwork::Testnet, 1'900'812u, fake_hash_at, never_mined, &cache)
            .has_value())
        << "unverifiable mandatory slots must fail the whole height closed";
    // ...and with attested failed-DKG evidence the consensus-valid nulls are
    // mined (the only case where null is canonical).
    auto plan_commitments = daemonless_qc_commitments(
        LlmqNetwork::Testnet, 1'900'812u, fake_hash_at, never_mined, &cache,
        [](uint8_t, const uint256&) { return true; });
    ASSERT_TRUE(plan_commitments.has_value());
    for (const auto& c : *plan_commitments)
        EXPECT_EQ(c.CountSigners(), 0) << "unverified commitment served";

    // With a (stub) verifier installed the cached commitment is served.
    cache.set_bls_verify_fn([](const CFinalCommitment&) { return true; });
    auto served = cache.verified_for(1, qh);
    ASSERT_TRUE(served.has_value());
    EXPECT_EQ(::pack(*served).get_span().size(), ::pack(good).get_span().size());
    // And a failing verifier withholds it again.
    cache.set_bls_verify_fn([](const CFinalCommitment&) { return false; });
    EXPECT_FALSE(cache.verified_for(1, qh).has_value());
}

// ── block 1520106: HEIGHT-COMPLETENESS KATs (real from-wire vectors) ───────
//
// The definitive-soak bad-cbtx: 1520106 is the FIRST height of the rotated
// LLMQ_60_75 (type 5, DIP-24) mining window (phase 42 of the 288-cycle) AND
// phase 18 of the 24-cycle (types 1/4/6 already mined) AND phase 42 of the
// 576-cycle (type 3 window). dashd mined 33 mandatory qc txs: 29 REAL
// rotated type-5 (idx 0..31 minus {2,3,31}), 3 null type-5 (idx 2/3/31,
// failed DKGs) and 1 null type-3. Pre-fix Phase-L null-served all 33 slots
// (rotated member sourcing unsupported => BLS verify fail-closed), folded
// NOTHING, and committed block 1520105's root verbatim — diverging from
// dashd's with-block root = FAIL_BAD_CBTX.

#include "data/dash_qc_1520106_kat.hpp"

namespace {

CFinalCommitment parse_commitment_hex(const std::string& hex)
{
    ::PackStream s;
    s.from_hex(hex);
    CFinalCommitment c;
    s >> c;
    EXPECT_EQ(s.cursor_size(), 0u) << "trailing bytes in commitment fixture";
    return c;
}

uint256 disp_to_u256(const std::string& disp)
{
    uint256 u;
    u.SetHex(disp);
    return u;
}

std::string span_hex(std::span<const std::byte> sp)
{
    static const char* d = "0123456789abcdef";
    std::string out;
    out.reserve(sp.size() * 2);
    for (auto b : sp) {
        const auto v = std::to_integer<uint8_t>(b);
        out.push_back(d[v >> 4]);
        out.push_back(d[v & 0xf]);
    }
    return out;
}

QuorumManager make_qmgr_1520105()
{
    vendor::QuorumTail tail;
    for (const auto& hex : dash_qc1520106::kActiveCommitmentHex)
        tail.newQuorums.push_back(parse_commitment_hex(hex));
    QuorumManager qmgr;
    qmgr.apply(tail);
    EXPECT_EQ(qmgr.active_count(), 109u);
    return qmgr;
}

std::optional<uint256> hash_at_1520106(uint32_t h)
{
    if (h >= dash_qc1520106::kRotatedCycleBase
        && h < dash_qc1520106::kRotatedCycleBase + 32)
        return disp_to_u256(dash_qc1520106::kBaseHashDisp
                                [h - dash_qc1520106::kRotatedCycleBase]);
    return std::nullopt;   // any other lookup would itself fail closed
}

// The four genuinely-failed DKG slots dashd mined NULL commitments for.
bool failed_dkg_1520106(uint8_t type, const uint256& qh)
{
    using namespace dash_qc1520106;
    if (type == 3) return qh == disp_to_u256(kBaseHashDisp[0]);
    if (type != 5) return false;
    return qh == disp_to_u256(kBaseHashDisp[2])
        || qh == disp_to_u256(kBaseHashDisp[3])
        || qh == disp_to_u256(kBaseHashDisp[31]);
}

} // namespace

TEST(DashDkgCommitments, Block1520106MandatorySlotSetMatchesDashd)
{
    auto qmgr = make_qmgr_1520105();
    auto has_mined = [&qmgr](uint8_t t, const uint256& qh) {
        return qmgr.find(t, qh).has_value();
    };
    // The interval-24 types (1/4/6, cycle base 1520088 = rotated base idx
    // 24) were mined at phase 10 and must be IN the active set — that is
    // what suppresses their slots at phase 18.
    const uint256 base24 = disp_to_u256(dash_qc1520106::kBaseHashDisp[24]);
    for (uint8_t t : {1, 4, 6})
        ASSERT_TRUE(has_mined(t, base24)) << "type " << int(t);

    auto slots = compute_required_qc_slots(
        LlmqNetwork::Testnet, dash_qc1520106::kHeight,
        hash_at_1520106, has_mined);
    ASSERT_TRUE(slots.has_value());
    // Exactly dashd's mined set: 32 rotated type-5 slots then the type-3
    // slot (AddLLMQ order == the block's qc tx order).
    ASSERT_EQ(slots->size(), 33u);
    for (int i = 0; i < 32; ++i) {
        EXPECT_EQ((*slots)[static_cast<size_t>(i)].params.type, 5);
        EXPECT_EQ((*slots)[static_cast<size_t>(i)].quorum_index, i);
        EXPECT_EQ((*slots)[static_cast<size_t>(i)].quorum_hash,
                  disp_to_u256(dash_qc1520106::kBaseHashDisp
                                   [static_cast<size_t>(i)]));
    }
    EXPECT_EQ(slots->back().params.type, 3);
    EXPECT_EQ(slots->back().quorum_index, 0);
    EXPECT_EQ(slots->back().quorum_hash,
              disp_to_u256(dash_qc1520106::kBaseHashDisp[0]));
}

TEST(DashDkgCommitments, Block1520106WithBlockFoldReproducesDashdRoot)
{
    auto qmgr = make_qmgr_1520105();

    // The active-set root IS the root the soak build served at 1520106 —
    // the completeness-gap signature (it folded nothing).
    EXPECT_EQ(compute_merkle_root_quorums(qmgr).GetHex(),
              dash_qc1520106::kQuorumRootActive1520105Disp);

    std::vector<CFinalCommitment> block_qcs;
    for (const auto& hex : dash_qc1520106::kBlockCommitmentHex)
        block_qcs.push_back(parse_commitment_hex(hex));
    ASSERT_EQ(block_qcs.size(), 33u);

    auto height_of = [](const uint256&) -> std::optional<uint32_t> {
        ADD_FAILURE() << "eviction ordering must not be needed (rotated "
                         "replacement + skipped nulls only)";
        return std::nullopt;
    };
    auto root = compute_merkle_root_quorums_with_block(
        LlmqNetwork::Testnet, qmgr, block_qcs, height_of);
    ASSERT_TRUE(root.has_value());
    // BYTE PARITY with the root dashd mined in block 1520106's cbTx.
    EXPECT_EQ(root->GetHex(), dash_qc1520106::kQuorumRootMined1520106Disp);
}

TEST(DashDkgCommitments, Block1520106CompletenessGateFailsClosedThenServes)
{
    auto qmgr = make_qmgr_1520105();
    auto height_of = [](const uint256&) -> std::optional<uint32_t> {
        return std::nullopt;   // must not be needed on any served path here
    };

    // (1) THE SOAK REALITY (fail-before/pass-after): rotated member sourcing
    // unsupported => cache empty/unverifiable => pre-fix the plan null-served
    // all 33 slots and committed the 1520105 root (bad-cbtx). Post-fix the
    // WHOLE height must fail closed — no plan, arm=dashd-fallback.
    RequiredQcSlot gap{};
    EXPECT_FALSE(build_daemonless_qc_plan(
        LlmqNetwork::Testnet, dash_qc1520106::kHeight, qmgr,
        hash_at_1520106, height_of,
        /*cache=*/nullptr, /*null_evidence=*/nullptr, &gap).has_value())
        << "unsourceable rotated slots must fail the whole height closed";
    EXPECT_EQ(gap.params.type, 5);
    EXPECT_EQ(gap.quorum_index, 0);   // first unsatisfiable mandatory slot

    // (2) PARTIAL sourcing: all 29 real rotated commitments BLS-verified,
    // but no failed-DKG evidence for the 4 null slots => still the whole
    // height (null-where-dashd-null cannot be assumed from absence).
    MineableCommitmentCache cache;
    std::vector<CFinalCommitment> block_qcs;
    for (const auto& hex : dash_qc1520106::kBlockCommitmentHex)
        block_qcs.push_back(parse_commitment_hex(hex));
    for (const auto& c : block_qcs)
        if (c.CountSigners() > 0)
            ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet, c));
    EXPECT_EQ(cache.size(), 29u);
    cache.set_bls_verify_fn([](const CFinalCommitment&) { return true; });
    EXPECT_FALSE(build_daemonless_qc_plan(
        LlmqNetwork::Testnet, dash_qc1520106::kHeight, qmgr,
        hash_at_1520106, height_of, &cache,
        /*null_evidence=*/nullptr, &gap).has_value())
        << "an unattested null slot must fail the whole height closed";
    EXPECT_EQ(gap.params.type, 5);
    EXPECT_EQ(gap.quorum_index, 2);   // idx 2 = the first failed-DKG slot

    // (3) COMPLETE sourcing: 29 verified reals + positive failed-DKG
    // evidence for exactly the 4 slots dashd mined null => the height
    // serves, every commitment byte-matches dashd's mined qc tx (including
    // the legitimately-null ones), and the committed root is dashd's.
    auto plan = build_daemonless_qc_plan(
        LlmqNetwork::Testnet, dash_qc1520106::kHeight, qmgr,
        hash_at_1520106, height_of, &cache, failed_dkg_1520106);
    ASSERT_TRUE(plan.has_value());
    ASSERT_EQ(plan->commitments.size(), 33u);
    for (size_t i = 0; i < 33; ++i) {
        auto packed = ::pack(plan->commitments[i]);
        EXPECT_EQ(span_hex(packed.get_span()),
                  dash_qc1520106::kBlockCommitmentHex[i])
            << "commitment " << i << " must byte-match dashd's mined qc";
    }
    EXPECT_EQ(plan->merkle_root_quorums.GetHex(),
              dash_qc1520106::kQuorumRootMined1520106Disp);
}

// ── template integration ───────────────────────────────────────────────────

#include <impl/dash/coin/embedded_gbt.hpp>
#include <impl/dash/coin/mn_state_machine.hpp>
#include <impl/dash/coin/mempool.hpp>

TEST(DashDkgCommitments, EmbeddedWorkdataCarriesQcTxsFirstAndOverrideRoot)
{
    MnStateMachine mnstates;
    Mempool mempool;
    vendor::CSimplifiedMNList sml;   // empty — root ZERO, irrelevant here
    QuorumManager qmgr;

    const uint32_t prev_h = 1'900'811u;
    std::vector<CFinalCommitment> qcs{
        build_null_commitment(kLlmq50_60, h256(0x42), 0),
        build_null_commitment(kLlmq100_67, h256(0x42), 0)};
    const uint256 override_root = h256(0x66);

    auto w = build_embedded_workdata(
        prev_h, h256(0x01), mnstates, mempool,
        /*bits*/ 0x1a012345u, /*mtp*/ 1000u, /*addr_ver*/ 76, /*p2sh*/ 16,
        /*curtime*/ 1234u, /*version*/ 0x20000000u,
        /*underfill*/ nullptr, &sml, &qmgr,
        /*best_cl_height*/ 0, k_zero_cl_sig, /*credit_pool*/ 0,
        &qcs, &override_root);

    // qc txs first, zero-fee, body hex filled for submit-time assembly.
    ASSERT_EQ(w.m_txs.size(), 2u);
    ASSERT_EQ(w.m_tx_hashes.size(), 2u);
    ASSERT_EQ(w.m_tx_fees.size(), 2u);
    ASSERT_EQ(w.m_tx_data_hex.size(), 2u);
    for (size_t i = 0; i < 2; ++i) {
        EXPECT_EQ(w.m_txs[i].type, 6);
        EXPECT_EQ(w.m_tx_fees[i], 0u);
        MutableTransaction expect = build_qc_tx(prev_h + 1, qcs[i]);
        EXPECT_EQ(w.m_txs[i].extra_payload, expect.extra_payload);
        EXPECT_EQ(w.m_tx_hashes[i], dash_txid(expect));
        EXPECT_FALSE(w.m_tx_data_hex[i].empty());
    }

    // The CbTx commits the override (with-block) quorum root.
    vendor::CCbTx cb;
    ASSERT_TRUE(vendor::parse_cbtx(w.m_coinbase_payload, cb));
    EXPECT_EQ(cb.merkleRootQuorums, override_root);

    // Without the qc seams the very same call is byte-identical to pre-E1:
    // no txs, plain (empty-set => ZERO) root.
    auto w0 = build_embedded_workdata(
        prev_h, h256(0x01), mnstates, mempool,
        0x1a012345u, 1000u, 76, 16, 1234u, 0x20000000u,
        nullptr, &sml, &qmgr, 0, k_zero_cl_sig, 0);
    EXPECT_TRUE(w0.m_txs.empty());
    vendor::CCbTx cb0;
    ASSERT_TRUE(vendor::parse_cbtx(w0.m_coinbase_payload, cb0));
    EXPECT_EQ(cb0.merkleRootQuorums, uint256::ZERO);
}

// ── COLD-START HOLE: classified + bounded refusal (mainnet 2026-08-03) ─────
//
// THE INCIDENT, replayed as a KAT. Daemonless mainnet node, binary
// 0.2.4-237-gdf160971, uptime 75 min, ONE qfcommit seen on the wire since
// start (type=4). At next_height 2515381 the type-1 (LLMQ_50_60) mandatory
// slot's commitment had been relayed BEFORE the process connected, so it was
// not in the MineableCommitmentCache; with no attested-null evidence source
// the WHOLE height failed closed and — the fallback arm being unarmed on a
// daemonless node — the stratum surface served an empty h=0 template for 11
// minutes / 14 serves (heights 2515381..2515384), self-healing at 2515385
// when another miner mined the commitment.
//
// PRIOR ART (dashpay/dash v21.1.0, verified): that commitment CANNOT be
// pulled. AddMineableCommitment announces it ONCE by inv at DKG finalize and
// GetMineableCommitmentByHash serves it BY COMMITMENT HASH only — there is
// no (llmqType, quorumHash)-keyed request, and mnlistdiff/qrinfo carry MINED
// commitments only. dashd has the same hole and mines NULL through it; we
// must not (block 1520106). So these KATs pin the two things we DO owe:
//   1. the gate still fails closed on EVERY unsatisfiable shape (no
//      weakening — each case below asserts nullopt), and
//   2. the refusal NAMES which of the five distinct causes fired, carries
//      the measured signer count (n/a, never 0, when nothing is held), and
//      BOUNDS the wait with the DKG mining window.
namespace {

// The incident's real coordinates.
constexpr uint32_t kIncidentHeight    = 2'515'381u;
constexpr uint32_t kIncidentCycleBase = 2'515'368u;   // 2515381 - 2515381%24

// NETWORK NOTE. The incident was LOGGED on mainnet as "type=1 qi=0", but
// type 1 was never actually required there — that report WAS the LLMQ_50_60
// defect (dashd's IsQuorumTypeEnabled disables LLMQ_50_60 on mainnet from
// DIP0024QuorumsHeight=1738698, so the slot could never be satisfied by
// anything). The mainnet coordinates are therefore now a REGRESSION vector
// (see IncidentHeightNoLongerRequiresTheDisabledType), while the cold-start
// NAMING mechanics — which are network-independent and still matter — are
// exercised on TESTNET, where type 1 genuinely is enabled forever.
//
// At kIncidentHeight the interval-24 types are all in phase 13 of [10,18]:
// mainnet has {4}, testnet has {1, 4, 6}. Pin every type EXCEPT 1 as
// already-mined so the type-1 slot is the whole story — exactly the shape
// the incident logged (first gap = type 1, qi 0).
QuorumManager qmgr_with_others_mined()
{
    vendor::QuorumTail tail;
    tail.newQuorums.push_back(
        real_commitment(kLlmq100_67, *fake_hash_at(kIncidentCycleBase), 0, 0x44));
    tail.newQuorums.push_back(
        real_commitment(kLlmq25_67, *fake_hash_at(kIncidentCycleBase), 0, 0x66));
    QuorumManager q;
    q.apply(tail);
    EXPECT_TRUE(q.find(4, *fake_hash_at(kIncidentCycleBase)).has_value());
    EXPECT_TRUE(q.find(6, *fake_hash_at(kIncidentCycleBase)).has_value());
    return q;
}

std::optional<QcBlockPlan> incident_plan(const QuorumManager& qmgr,
                                         const MineableCommitmentCache* cache,
                                         RequiredQcSlot* gap,
                                         LlmqNetwork net = LlmqNetwork::Testnet)
{
    return build_daemonless_qc_plan(
        net, kIncidentHeight, qmgr, fake_hash_at,
        [](const uint256&) -> std::optional<uint32_t> { return std::nullopt; },
        cache, /*null_evidence=*/nullptr, gap);
}

} // namespace

TEST(DashDkgColdStart, WindowBoundIsTheRefusalsUpperBound)
{
    // The measured bound the incident log now prints: LLMQ_50_60 window is
    // [cycleStart+10, cycleStart+18] = [2515378, 2515386].
    auto wb = qc_window_bound(kLlmq50_60, kIncidentHeight);
    EXPECT_EQ(wb.cycle_start, kIncidentCycleBase);
    EXPECT_EQ(wb.first_height, 2'515'378u);
    EXPECT_EQ(wb.last_height, 2'515'386u);
    EXPECT_EQ(wb.heights_remaining, 6u);   // 2515381..2515386 inclusive

    // NEGATIVE TWIN: past the window the slot is not required at all, so the
    // bound must collapse to zero rather than keep counting down forever.
    auto after = qc_window_bound(kLlmq50_60, 2'515'387u);
    EXPECT_EQ(after.heights_remaining, 0u);
    EXPECT_FALSE(is_mining_phase(kLlmq50_60, 2'515'387u));
    EXPECT_TRUE(is_mining_phase(kLlmq50_60, kIncidentHeight));

    // And the window the bound reports is the one the slot actually lives in:
    // every height in [first,last] is a mining phase, the flanks are not.
    for (uint32_t h = wb.first_height; h <= wb.last_height; ++h)
        EXPECT_TRUE(is_mining_phase(kLlmq50_60, h)) << "h=" << h;
    EXPECT_FALSE(is_mining_phase(kLlmq50_60, wb.first_height - 1));
    EXPECT_FALSE(is_mining_phase(kLlmq50_60, wb.last_height + 1));
}

// THE REGRESSION PROOF for the LLMQ_50_60 fix. This test FAILS on the old
// table (which required type 1 on mainnet -> one unsatisfiable slot -> the
// whole height fails closed) and passes on the corrected one.
TEST(DashDkgColdStart, IncidentHeightNoLongerRequiresTheDisabledType)
{
    auto qmgr = qmgr_with_others_mined();
    auto mined = [&qmgr](uint8_t t, const uint256& qh) {
        return qmgr.find(t, qh).has_value();
    };

    // MAINNET at the incident height: phase 13 is inside the interval-24
    // window [10,18], and the ONLY interval-24 type mainnet enables is 4,
    // which is already mined here. So there is no mandatory slot at all...
    auto slots = compute_required_qc_slots(
        LlmqNetwork::Mainnet, kIncidentHeight, fake_hash_at, mined);
    ASSERT_TRUE(slots.has_value());
    EXPECT_TRUE(slots->empty())
        << "mainnet must not require a runtime-disabled llmqType";
    for (const auto& sl : *slots)
        EXPECT_NE(sl.params.type, 1)
            << "LLMQ_50_60 is disabled on mainnet from DIP0024QuorumsHeight";

    // ...and the height SERVES rather than failing closed. This is the
    // 9-in-24 structural outage, gone.
    RequiredQcSlot gap{};
    MineableCommitmentCache empty_cache;
    auto plan = incident_plan(qmgr, &empty_cache, &gap, LlmqNetwork::Mainnet);
    ASSERT_TRUE(plan.has_value())
        << "the mainnet incident height must no longer fail closed";
    EXPECT_TRUE(plan->commitments.empty());

    // NEGATIVE TWIN — this test can still fail for the right reason: with the
    // one genuinely-required mainnet type NOT mined, the height must still
    // fail closed (the completeness gate is untouched by the type fix).
    QuorumManager nothing_mined;
    RequiredQcSlot gap2{};
    EXPECT_FALSE(incident_plan(nothing_mined, &empty_cache, &gap2,
                               LlmqNetwork::Mainnet).has_value());
    EXPECT_EQ(gap2.params.type, 4);
}

TEST(DashDkgColdStart, IncidentReplayFailsClosedNamingTheColdStartCause)
{
    // TESTNET — where type 1 is genuinely required forever, so the cold-start
    // naming mechanics the incident exercised remain covered.
    auto qmgr = qmgr_with_others_mined();

    // Only the type-1 slot is outstanding — the incident's exact shape.
    auto slots = compute_required_qc_slots(
        LlmqNetwork::Testnet, kIncidentHeight, fake_hash_at,
        [&qmgr](uint8_t t, const uint256& qh) {
            return qmgr.find(t, qh).has_value();
        });
    ASSERT_TRUE(slots.has_value());
    ASSERT_EQ(slots->size(), 1u);
    EXPECT_EQ((*slots)[0].params.type, 1);
    EXPECT_EQ((*slots)[0].quorum_index, 0);
    EXPECT_EQ((*slots)[0].quorum_hash, *fake_hash_at(kIncidentCycleBase));
    // A slot handed back in the mandatory set is NOT a gap — its diagnosis
    // fields must read unevaluated, never a fabricated cause or a zero.
    EXPECT_EQ((*slots)[0].gap, QcSlotGap::Unevaluated);
    EXPECT_EQ((*slots)[0].cached_signers, -1);

    // THE COLD START: the commitment predates the process, so the cache is
    // empty for it. FAIL CLOSED — unchanged behaviour — but now named.
    MineableCommitmentCache cache;
    RequiredQcSlot gap{};
    EXPECT_FALSE(incident_plan(qmgr, &cache, &gap).has_value())
        << "a mandatory slot with no commitment must fail the WHOLE height";
    EXPECT_EQ(gap.params.type, 1);
    EXPECT_EQ(gap.quorum_index, 0);
    EXPECT_EQ(gap.gap, QcSlotGap::NoCommitmentCached);
    EXPECT_STREQ(qc_slot_gap_name(gap.gap), "no-commitment-cached");
    // n/a, NOT 0: nothing was held, so no signer count was ever measured.
    EXPECT_EQ(gap.cached_signers, -1);
    EXPECT_EQ(cache.cached_signers(1, *fake_hash_at(kIncidentCycleBase)), -1);
    EXPECT_FALSE(cache.has_commitment(1, *fake_hash_at(kIncidentCycleBase)));

    // No cache wired at all reads the same way (nothing is held either way).
    RequiredQcSlot gap_nocache{};
    EXPECT_FALSE(incident_plan(qmgr, nullptr, &gap_nocache).has_value());
    EXPECT_EQ(gap_nocache.gap, QcSlotGap::NoCommitmentCached);
    EXPECT_EQ(gap_nocache.cached_signers, -1);
}

TEST(DashDkgColdStart, BackFilledCommitmentServesAndItsRemovalFailsClosed)
{
    // THE POSITIVE: whatever fills the cache for a slot whose commitment
    // predates startup — today only live relay; no P2P back-fill exists —
    // the height must serve the moment it is BLS-verifiable, with dashd's
    // real commitment in the plan rather than a null.
    auto qmgr = qmgr_with_others_mined();
    const uint256 qh = *fake_hash_at(kIncidentCycleBase);
    auto real = real_commitment(kLlmq50_60, qh, /*quorumIndex=*/0, 0x11);

    MineableCommitmentCache cache;
    ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet, real));
    cache.set_bls_verify_fn([](const CFinalCommitment&) { return true; });
    cache.set_members_ready_fn([](uint8_t, const uint256&) { return true; });

    RequiredQcSlot gap{};
    auto plan = incident_plan(qmgr, &cache, &gap);
    ASSERT_TRUE(plan.has_value()) << "a verifiable commitment must SERVE";
    ASSERT_EQ(plan->commitments.size(), 1u);
    EXPECT_EQ(plan->commitments[0].llmqType, 1);
    EXPECT_EQ(plan->commitments[0].quorumHash, qh);
    // A REAL commitment, not the null dashd would have mined here.
    EXPECT_EQ(plan->commitments[0].CountSigners(), 50);
    EXPECT_GT(plan->commitments[0].CountSigners(), 0);
    // Measured, not guessed.
    EXPECT_EQ(cache.cached_signers(1, qh), 50);

    // THE NEGATIVE TWIN — the back-fill removed: same qmgr, same height,
    // same verifier, cache emptied. Must fail closed.
    cache.clear();
    RequiredQcSlot gap2{};
    EXPECT_FALSE(incident_plan(qmgr, &cache, &gap2).has_value())
        << "without the commitment the WHOLE height must fail closed";
    EXPECT_EQ(gap2.gap, QcSlotGap::NoCommitmentCached);
    EXPECT_EQ(gap2.cached_signers, -1);
}

TEST(DashDkgColdStart, EveryUnsatisfiableShapeFailsClosedWithItsOwnName)
{
    auto qmgr = qmgr_with_others_mined();
    const uint256 qh = *fake_hash_at(kIncidentCycleBase);
    auto real = real_commitment(kLlmq50_60, qh, 0, 0x11);

    // (1) cached, but NO BLS verifier installed => bls-verifier-absent.
    {
        MineableCommitmentCache cache;
        ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet, real));
        EXPECT_FALSE(cache.has_bls_verifier());
        RequiredQcSlot gap{};
        EXPECT_FALSE(incident_plan(qmgr, &cache, &gap).has_value());
        EXPECT_EQ(gap.gap, QcSlotGap::VerifierAbsent);
        EXPECT_STREQ(qc_slot_gap_name(gap.gap), "bls-verifier-absent");
        // The signer count IS measured here — something is held.
        EXPECT_EQ(gap.cached_signers, 50);
        // No member probe installed => the readiness axis is n/a, not "no".
        EXPECT_FALSE(cache.members_ready(1, qh).has_value());
    }

    // (2) cached + verifier, member set still in flight => member-set-unsourced.
    {
        MineableCommitmentCache cache;
        ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet, real));
        cache.set_bls_verify_fn([](const CFinalCommitment&) { return false; });
        cache.set_members_ready_fn([](uint8_t, const uint256&) { return false; });
        RequiredQcSlot gap{};
        EXPECT_FALSE(incident_plan(qmgr, &cache, &gap).has_value());
        EXPECT_EQ(gap.gap, QcSlotGap::MemberSetUnsourced);
        ASSERT_TRUE(cache.members_ready(1, qh).has_value());
        EXPECT_FALSE(*cache.members_ready(1, qh));
    }

    // (3) cached + verifier + members READY, signature rejected => the
    //     hostile/corrupt-peer case, which must read differently from (2).
    {
        MineableCommitmentCache cache;
        ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet, real));
        cache.set_bls_verify_fn([](const CFinalCommitment&) { return false; });
        cache.set_members_ready_fn([](uint8_t, const uint256&) { return true; });
        RequiredQcSlot gap{};
        EXPECT_FALSE(incident_plan(qmgr, &cache, &gap).has_value());
        EXPECT_EQ(gap.gap, QcSlotGap::BlsVerifyFailed);
        EXPECT_STREQ(qc_slot_gap_name(gap.gap), "bls-verify-failed");
    }

    // (4) verified, but the relayed copy carries a flipped quorumIndex —
    //     serving it is bad-qc-invalid, so the slot stays unsatisfiable and
    //     must NOT be reported as a relay gap.
    {
        MineableCommitmentCache cache;
        auto flipped = real;
        flipped.quorumIndex = 7;    // slot's index is 0
        ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet, flipped));
        cache.set_bls_verify_fn([](const CFinalCommitment&) { return true; });
        cache.set_members_ready_fn([](uint8_t, const uint256&) { return true; });
        RequiredQcSlot gap{};
        EXPECT_FALSE(incident_plan(qmgr, &cache, &gap).has_value());
        EXPECT_EQ(gap.gap, QcSlotGap::QuorumIndexMismatch);
        EXPECT_STREQ(qc_slot_gap_name(gap.gap), "quorum-index-mismatch");
    }

    // (5) THE ONE SERVING SHAPE, for contrast: all four defects absent.
    {
        MineableCommitmentCache cache;
        ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet, real));
        cache.set_bls_verify_fn([](const CFinalCommitment&) { return true; });
        cache.set_members_ready_fn([](uint8_t, const uint256&) { return true; });
        RequiredQcSlot gap{};
        EXPECT_TRUE(incident_plan(qmgr, &cache, &gap).has_value());
        EXPECT_TRUE(cache.verified_for(1, qh).has_value());
        // A served height leaves the gap code UNTOUCHED. There is no "none"
        // code to assert here on purpose: success is reported by the plan
        // existing, never by a status word that could read as "fine" when it
        // was in fact never measured.
        EXPECT_EQ(gap.gap, QcSlotGap::Unevaluated);
        EXPECT_STREQ(qc_slot_gap_name(gap.gap), "n/a");
    }
}

TEST(DashDkgColdStart, DiagnosisNeverInfluencesTheServeDecision)
{
    // The gate must key off verified_for ALONE. A members_ready probe that
    // lies in either direction changes the NAME on the refusal and nothing
    // else — belt-and-braces against the diagnosis seam becoming a bypass.
    auto qmgr = qmgr_with_others_mined();
    const uint256 qh = *fake_hash_at(kIncidentCycleBase);
    auto real = real_commitment(kLlmq50_60, qh, 0, 0x11);

    // Probe says "ready" while the verifier rejects: still fails closed.
    MineableCommitmentCache lying_ready;
    ASSERT_TRUE(lying_ready.ingest(LlmqNetwork::Testnet, real));
    lying_ready.set_bls_verify_fn([](const CFinalCommitment&) { return false; });
    lying_ready.set_members_ready_fn([](uint8_t, const uint256&) { return true; });
    EXPECT_FALSE(incident_plan(qmgr, &lying_ready, nullptr).has_value());

    // Probe says "not ready" while the verifier accepts: still SERVES (the
    // probe is observability, it can never withhold a valid commitment).
    MineableCommitmentCache lying_unready;
    ASSERT_TRUE(lying_unready.ingest(LlmqNetwork::Testnet, real));
    lying_unready.set_bls_verify_fn([](const CFinalCommitment&) { return true; });
    lying_unready.set_members_ready_fn([](uint8_t, const uint256&) { return false; });
    EXPECT_TRUE(incident_plan(qmgr, &lying_unready, nullptr).has_value());
}

TEST(DashDkgColdStart, EveryAdmissionRejectionHasItsOwnName)
{
    // A relayed qfcommit that structural admission drops must SAY SO. Before
    // this, ingest returned bare false and only the accept path logged — so a
    // later "no-commitment-cached" refusal could not be told apart from "the
    // commitment never reached us on the wire". Opposite diagnoses.
    using Adm = MineableCommitmentCache::Admission;
    const uint256 qh = h256(0x55);
    auto good = real_commitment(kLlmq50_60, qh, 0, 0x11);

    MineableCommitmentCache cache;
    // POSITIVE: the good one is accepted and says so.
    EXPECT_EQ(cache.ingest_ex(LlmqNetwork::Testnet, good), Adm::Accepted);
    EXPECT_STREQ(MineableCommitmentCache::admission_name(Adm::Accepted),
                 "accepted");
    EXPECT_EQ(cache.cached_signers(1, qh), 50);

    // NEGATIVE TWINS: one per rejection branch, each named distinctly.
    {
        auto bad = good; bad.llmqType = 99;
        MineableCommitmentCache c2;
        EXPECT_EQ(c2.ingest_ex(LlmqNetwork::Testnet, bad), Adm::UnknownType);
    }
    {
        auto bad = good;
        bad.nVersion = CFinalCommitment::LEGACY_BLS_NON_INDEXED_QUORUM_VERSION;
        MineableCommitmentCache c2;
        EXPECT_EQ(c2.ingest_ex(LlmqNetwork::Testnet, bad), Adm::WrongVersion);
    }
    {
        auto bad = good; bad.signers.assign(10, true);
        MineableCommitmentCache c2;
        EXPECT_EQ(c2.ingest_ex(LlmqNetwork::Testnet, bad),
                  Adm::BitsetSizeMismatch);
    }
    {
        auto bad = good;
        bad.validMembers.assign(50, false);
        for (int i = 0; i < 35; ++i) bad.validMembers[static_cast<size_t>(i)] = true;
        MineableCommitmentCache c2;
        EXPECT_EQ(c2.ingest_ex(LlmqNetwork::Testnet, bad),
                  Adm::ValidMembersBelowMin);
    }
    {
        auto bad = good;
        bad.signers.assign(50, false);
        for (int i = 0; i < 35; ++i) bad.signers[static_cast<size_t>(i)] = true;
        MineableCommitmentCache c2;
        EXPECT_EQ(c2.ingest_ex(LlmqNetwork::Testnet, bad), Adm::SignersBelowMin);
    }
    {
        auto bad = good; bad.membersSig.fill(0);
        MineableCommitmentCache c2;
        EXPECT_EQ(c2.ingest_ex(LlmqNetwork::Testnet, bad),
                  Adm::NullCryptoFields);
    }
    // Keep-best-by-CountSigners: a re-relay of the SAME commitment is not a
    // defect and must not read like one.
    EXPECT_EQ(cache.ingest_ex(LlmqNetwork::Testnet, good),
              Adm::NotBetterThanCached);
    EXPECT_EQ(cache.size(), 1u);

    // Every name is distinct — a shared string would re-collapse the causes.
    const Adm all[] = {Adm::Accepted, Adm::UnknownType, Adm::WrongVersion,
                       Adm::BitsetSizeMismatch, Adm::ValidMembersBelowMin,
                       Adm::SignersBelowMin, Adm::NullCryptoFields,
                       Adm::NotBetterThanCached};
    std::vector<std::string> names;
    for (auto a : all) names.emplace_back(MineableCommitmentCache::admission_name(a));
    std::sort(names.begin(), names.end());
    EXPECT_EQ(std::adjacent_find(names.begin(), names.end()), names.end())
        << "two admission outcomes share a name";

    // And the legacy bool wrapper still means exactly "accepted".
    MineableCommitmentCache c3;
    EXPECT_TRUE(c3.ingest(LlmqNetwork::Testnet, good));
    EXPECT_FALSE(c3.ingest(LlmqNetwork::Testnet, good));
}

// ── enabled-set parity + the LLMQ_50_60 fix ────────────────────────────────
//
// NOTE FOR REVIEWERS: several open PRs append test sections to the END of this
// file. If this block conflicts, it is a pure append-vs-append conflict — take
// both sides.
//
// GROUND TRUTH used below (all re-derivable, none of it guessed):
//   * dashpay/dash v23.1.7 validation.cpp ChainstateManager::IsQuorumTypeEnabled
//     — the RUNTIME predicate CQuorumBlockProcessor::ProcessBlock filters the
//     chainparams AddLLMQ list through (via GetEnabledQuorumParams). LLMQ_50_60:
//       !fDIP0024IsActive || !fHaveDIP0024Quorums || testnet || devnet
//   * chainparams.cpp v23.1.7: mainnet DIP0024QuorumsHeight 1738698,
//     V19Height 1899072; testnet 770730 / 850100, LLMQ_25_67 from 847000.
//   * A live Dash Core 23.1.7 mainnet node at height 2515629: `quorum list`
//     returns exactly {llmq_60_75, llmq_400_60, llmq_400_85, llmq_100_67}, in
//     that order, and nothing else.

TEST(DashLlmqEnabledSet, MainnetMatchesDashdQuorumListExactlyAndInOrder)
{
    // CLAIM: mainnet's enabled set == the four types a live mainnet dashd
    // reports, in dashd's own enumeration order.
    const auto& m = enabled_llmqs(LlmqNetwork::Mainnet);
    ASSERT_EQ(m.size(), 4u);
    EXPECT_EQ(m[0].type, 5);    // llmq_60_75
    EXPECT_EQ(m[1].type, 2);    // llmq_400_60
    EXPECT_EQ(m[2].type, 3);    // llmq_400_85
    EXPECT_EQ(m[3].type, 4);    // llmq_100_67

    // THE DEFECT, named: LLMQ_50_60 is in mainnet CHAINPARAMS but is disabled
    // by the runtime predicate at every height >= 1738698 — 160374 blocks
    // below our serve floor. It must never be required on mainnet.
    for (const auto& p : m)
        EXPECT_NE(p.type, 1)
            << "LLMQ_50_60 is runtime-disabled on mainnet; requiring it emits a"
               " mandatory slot nothing can ever satisfy";
    // ...nor LLMQ_25_67, which is testnet-only.
    for (const auto& p : m) EXPECT_NE(p.type, 6);
}

TEST(DashLlmqEnabledSet, TestnetKeepsLlmq50_60Deliberately)
{
    // CLAIM: the mainnet fix is NOT mirrored to testnet, and that is correct
    // rather than an oversight. IsQuorumTypeEnabled's third disjunct
    // (`NetworkIDString() == TESTNET`) is unconditional and height-independent,
    // so LLMQ_50_60 is enabled on testnet forever — it is also testnet's
    // llmqTypeChainLocks and llmqTypeMnhf. Deleting it here would be a NEW
    // defect wearing the shape of a symmetry fix.
    const auto& t = enabled_llmqs(LlmqNetwork::Testnet);
    ASSERT_EQ(t.size(), 6u);
    EXPECT_EQ(t[0].type, 1);    // llmq_50_60 — STAYS
    EXPECT_EQ(t[1].type, 5);
    EXPECT_EQ(t[2].type, 2);
    EXPECT_EQ(t[3].type, 3);
    EXPECT_EQ(t[4].type, 4);
    EXPECT_EQ(t[5].type, 6);    // llmq_25_67, enabled from testnet h=847000
                                // < the testnet serve floor 850100
    // The two networks genuinely differ — this is not a copy-paste artefact.
    EXPECT_NE(enabled_llmqs(LlmqNetwork::Mainnet).size(), t.size());
}

TEST(DashLlmqEnabledSet, NoMainnetWindowHeightEverRequiresADisabledType)
{
    // CLAIM: the fix holds across the whole height domain, not at one lucky
    // height. Sweep a full 576-block superperiod (lcm of 24/288/576) above the
    // mainnet serve floor: every mandatory slot must name a type the live
    // mainnet node actually reports.
    const std::set<uint8_t> dashd_types{5, 2, 3, 4};
    size_t window_heights = 0, band_24_heights = 0;
    for (uint32_t h = 1'900'800u; h < 1'900'800u + 576u; ++h) {
        auto slots = compute_required_qc_slots(
            LlmqNetwork::Mainnet, h, fake_hash_at, never_mined);
        ASSERT_TRUE(slots.has_value()) << "h=" << h;
        if (!slots->empty()) ++window_heights;
        for (const auto& s : *slots) {
            EXPECT_TRUE(dashd_types.count(s.params.type) != 0)
                << "h=" << h << " requires type "
                << static_cast<int>(s.params.type)
                << " which mainnet dashd does not enable";
            EXPECT_NE(s.params.type, 1) << "h=" << h;
        }
        // The interval-24 band [10,18] is the one the defect blanked: it is
        // still a window band, but now every slot in it is type 4 — a type
        // that IS mined, so the height is satisfiable rather than dead.
        if (h % 24u >= 10u && h % 24u <= 18u) {
            ++band_24_heights;
            bool has24 = false;
            for (const auto& s : *slots)
                if (s.params.type == 4) has24 = true;
            EXPECT_TRUE(has24) << "h=" << h;
        }
    }
    EXPECT_EQ(band_24_heights, 9u * 24u);   // 9 of every 24 heights
    EXPECT_GT(window_heights, 0u);
}

// ── LlmqTypeReconciler: the negative-capable backstop ──────────────────────

namespace {

// A mined-type stream shaped like a healthy chain: every required type shows
// up in the active set at every tip.
std::vector<uint8_t> healthy_types(LlmqNetwork net)
{
    std::vector<uint8_t> v;
    for (const auto& p : enabled_llmqs(net)) v.push_back(p.type);
    return v;
}

std::optional<LlmqTypeFinding> finding_for(
    const std::vector<LlmqTypeFinding>& fs, uint8_t type)
{
    for (const auto& f : fs) if (f.llmq_type == type) return f;
    return std::nullopt;
}

} // namespace

TEST(DashLlmqTypeReconciler, NamesARequiredTypeThatIsNeverMined)
{
    // CLAIM (the guard's whole reason to exist): a type we REQUIRE but that
    // the chain never mines is named LOUDLY, while "not yet arrived" is not.
    // This is the exact pre-fix mainnet shape, reproduced against the REAL
    // table by starving one genuinely-required testnet type (6 / llmq_25_67).
    LlmqTypeReconciler r(LlmqNetwork::Testnet);
    auto stream = healthy_types(LlmqNetwork::Testnet);
    stream.erase(std::remove(stream.begin(), stream.end(), uint8_t{6}),
                 stream.end());
    for (uint32_t h = 850'200u; h <= 850'200u + 48u; ++h)
        r.observe(h, stream);

    auto d = r.defects();
    ASSERT_EQ(d.size(), 1u) << "exactly the starved type must be indicted";
    EXPECT_EQ(d[0].llmq_type, 6);
    EXPECT_EQ(d[0].verdict, LlmqTypeVerdict::NeverObserved);
    EXPECT_TRUE(d[0].required);
    EXPECT_EQ(d[0].sightings, 0u);
    EXPECT_STREQ(llmq_type_verdict_name(d[0].verdict),
                 "REQUIRED-BUT-NEVER-OBSERVED");

    // The rendering must NAME the type — an operator must not have to open a
    // debugger to learn which one.
    const auto said = r.format_defects();
    EXPECT_NE(said.find("type=6"), std::string::npos) << said;
    EXPECT_NE(said.find("REQUIRED-BUT-NEVER-OBSERVED"), std::string::npos)
        << said;

    // Every OTHER required type reads Observed, not "unevaluated" — the check
    // discriminates, it does not merely shrug at everything.
    auto all = r.reconcile();
    for (const auto& p : enabled_llmqs(LlmqNetwork::Testnet)) {
        auto f = finding_for(all, p.type);
        ASSERT_TRUE(f.has_value());
        EXPECT_EQ(f->verdict, p.type == 6 ? LlmqTypeVerdict::NeverObserved
                                          : LlmqTypeVerdict::Observed)
            << "type " << static_cast<int>(p.type);
    }
}

TEST(DashLlmqTypeReconciler, SaysNothingOnAHealthyChain)
{
    // THE NEGATIVE CONTROL. A check that always fires is as useless as one
    // that never can: on a chain that mines every required type, the guard
    // must be SILENT — and format_defects() must return the empty string so
    // no caller is tempted to log a reassuring "ok" it did not earn.
    for (auto net : {LlmqNetwork::Mainnet, LlmqNetwork::Testnet}) {
        LlmqTypeReconciler r(net);
        for (uint32_t h = 1'900'800u; h <= 1'900'800u + 600u; ++h)
            r.observe(h, healthy_types(net));
        EXPECT_TRUE(r.defects().empty());
        EXPECT_TRUE(r.format_defects().empty());
        for (const auto& f : r.reconcile()) {
            EXPECT_EQ(f.verdict, LlmqTypeVerdict::Observed);
            EXPECT_FALSE(is_llmq_type_defect(f.verdict));
        }
    }
}

TEST(DashLlmqTypeReconciler, RefusesToIndictWhenTheChannelItselfIsSilent)
{
    // FALSE-POSITIVE DISCIPLINE. A bootstrapping / drained QuorumManager
    // reports nothing for ANY type. Absence is only evidence when presence was
    // demonstrable on the same channel, so the honest verdict here is
    // Unevaluated for every type — never a blanket indictment of all of them.
    LlmqTypeReconciler r(LlmqNetwork::Mainnet);
    for (uint32_t h = 1'900'800u; h <= 1'900'800u + 600u; ++h)
        r.observe(h, std::vector<uint8_t>{});
    EXPECT_TRUE(r.defects().empty());
    for (const auto& f : r.reconcile()) {
        EXPECT_EQ(f.verdict, LlmqTypeVerdict::Unevaluated);
        EXPECT_STREQ(f.pending_reason, "no-required-type-observed-anywhere");
    }

    // ...and the moment ONE required type is corroborated, the same silence
    // about the others becomes a real finding. The rule buys discrimination,
    // it does not disable the check.
    for (uint32_t h = 1'901'401u; h <= 1'901'401u + 48u; ++h)
        r.observe(h, std::vector<uint8_t>{4});
    auto d = r.defects();
    EXPECT_EQ(d.size(), 3u);   // types 5, 2, 3 — required, still never seen
    for (const auto& f : d)
        EXPECT_EQ(f.verdict, LlmqTypeVerdict::NeverObserved);
}

TEST(DashLlmqTypeReconciler, WaitsForAFullDkgCycleAndSaysWhyItIsWaiting)
{
    // A verdict must not outrun its evidence. Before one full DKG cycle of the
    // starved type has elapsed under observation, the verdict is Unevaluated
    // WITH A NAMED REASON — never a fabricated pass and never a premature
    // indictment.
    LlmqTypeReconciler r(LlmqNetwork::Testnet);
    auto stream = healthy_types(LlmqNetwork::Testnet);
    stream.erase(std::remove(stream.begin(), stream.end(), uint8_t{3}),
                 stream.end());
    // Too few observations first.
    for (uint32_t h = 850'200u; h < 850'200u + 4u; ++h) r.observe(h, stream);
    {
        auto f = finding_for(r.reconcile(), 3);
        ASSERT_TRUE(f.has_value());
        EXPECT_EQ(f->verdict, LlmqTypeVerdict::Unevaluated);
        EXPECT_STREQ(f->pending_reason, "too-few-observations");
    }
    // Enough observations, but LLMQ_400_85's dkgInterval is 576 and the span
    // is far shorter — still not a completed experiment.
    for (uint32_t h = 850'204u; h < 850'204u + 100u; ++h) r.observe(h, stream);
    {
        auto f = finding_for(r.reconcile(), 3);
        ASSERT_TRUE(f.has_value());
        EXPECT_EQ(f->verdict, LlmqTypeVerdict::Unevaluated);
        EXPECT_STREQ(f->pending_reason, "span-shorter-than-one-dkg-cycle");
        EXPECT_TRUE(r.defects().empty());
    }
    // A full 576-block cycle later it IS a completed experiment, and the
    // guard commits to the negative.
    for (uint32_t h = 850'304u; h <= 850'304u + 600u; ++h) r.observe(h, stream);
    {
        auto f = finding_for(r.reconcile(), 3);
        ASSERT_TRUE(f.has_value());
        EXPECT_EQ(f->verdict, LlmqTypeVerdict::NeverObserved);
        EXPECT_STREQ(f->pending_reason, "n/a");
    }
}

TEST(DashLlmqTypeReconciler, NamesAMinedTypeWeDoNotRequire)
{
    // THE OTHER DIRECTION — the half a one-directional check would miss, and
    // the one that makes this survive a future Dash consensus change. If
    // upstream ADDS or RE-ENABLES a type, our blocks silently omit a mandatory
    // commitment (bad-qc-missing) with no local symptom at all. Seeing a mined
    // type we do not require is that symptom.
    LlmqTypeReconciler r(LlmqNetwork::Mainnet);
    auto stream = healthy_types(LlmqNetwork::Mainnet);
    stream.push_back(7);            // a type upstream mines and we do not model
    for (uint32_t h = 1'900'800u; h <= 1'900'800u + 600u; ++h)
        r.observe(h, stream);

    auto d = r.defects();
    ASSERT_EQ(d.size(), 1u);
    EXPECT_EQ(d[0].llmq_type, 7);
    EXPECT_EQ(d[0].verdict, LlmqTypeVerdict::UnexpectedType);
    EXPECT_FALSE(d[0].required);
    EXPECT_GT(d[0].sightings, 0u);
    const auto said = r.format_defects();
    EXPECT_NE(said.find("type=7"), std::string::npos) << said;
    EXPECT_NE(said.find("MINED-BUT-NOT-REQUIRED"), std::string::npos) << said;
}

TEST(DashLlmqTypeReconciler, ReadsTheProductionQuorumManagerSource)
{
    // The production overload must observe the SAME thing the hand-fed one
    // does — otherwise the guard tested here is not the guard that ships.
    // The mnlistdiff-fed active set IS dashd's mined-and-active commitment
    // set (dkg_commitments.hpp header note), so it is the mined-type source.
    QuorumManager qmgr;
    vendor::QuorumTail tail;
    tail.newQuorums.push_back(real_commitment(kLlmq400_60, h256(0x21), 0, 0x01));
    tail.newQuorums.push_back(real_commitment(kLlmq400_85, h256(0x22), 0, 0x02));
    tail.newQuorums.push_back(real_commitment(kLlmq100_67, h256(0x23), 0, 0x03));
    qmgr.apply(tail);

    LlmqTypeReconciler r(LlmqNetwork::Mainnet);
    for (uint32_t h = 1'900'800u; h <= 1'900'800u + 600u; ++h)
        r.observe(h, qmgr);
    EXPECT_EQ(r.observations(), 601u);

    // Types 2/3/4 are in the active set; type 5 (rotated llmq_60_75) is not,
    // and IS required — so it is correctly indicted rather than ignored.
    auto d = r.defects();
    ASSERT_EQ(d.size(), 1u);
    EXPECT_EQ(d[0].llmq_type, 5);
    EXPECT_EQ(d[0].verdict, LlmqTypeVerdict::NeverObserved);
}

namespace {

// One entry per required mainnet type, so every reconciler test below is
// corroborated and no REQUIRED-type finding contaminates the axis under
// test (the MINED-BUT-NOT-REQUIRED side).
void add_required_mainnet_entries(QuorumManager& qmgr, uint8_t seed)
{
    vendor::QuorumTail tail;
    tail.newQuorums.push_back(
        real_commitment(kLlmq60_75,  h256(seed + 0), 0, seed + 0));
    tail.newQuorums.push_back(
        real_commitment(kLlmq400_60, h256(seed + 1), 0, seed + 1));
    tail.newQuorums.push_back(
        real_commitment(kLlmq400_85, h256(seed + 2), 0, seed + 2));
    tail.newQuorums.push_back(
        real_commitment(kLlmq100_67, h256(seed + 3), 0, seed + 3));
    qmgr.apply(tail);
}

} // namespace

TEST(DashLlmqTypeReconciler, ZeroWidthWindowCannotIndictAMinedButNotRequiredType)
{
    // kMinObservations observe() calls accumulate at a SINGLE tip in
    // production (one call per template build, many builds per block), so the
    // observation-count gate alone is satisfiable before any observation
    // window exists. A zero-width window proves nothing about any type: the
    // unexpected side must demand the same thing the required side always
    // has — a window at least one DKG cycle wide — before it indicts.
    LlmqTypeReconciler r(LlmqNetwork::Mainnet);
    auto stream = healthy_types(LlmqNetwork::Mainnet);
    stream.push_back(7);            // a type we do not require
    for (uint32_t i = 0; i < LlmqTypeReconciler::kMinObservations + 4u; ++i)
        r.observe(1'950'000u, stream);          // SAME tip every time: span 0

    EXPECT_EQ(r.span_heights(), 0u);
    EXPECT_TRUE(r.defects().empty())
        << "zero-width window must not indict: " << r.format_defects();
    auto f = finding_for(r.reconcile(), 7);
    ASSERT_TRUE(f.has_value());
    EXPECT_EQ(f->verdict, LlmqTypeVerdict::Unevaluated);
    EXPECT_STREQ(f->pending_reason, "span-shorter-than-one-dkg-cycle");
    EXPECT_EQ(r.format_defects().find("MINED-BUT-NOT-REQUIRED"),
              std::string::npos);

    // The gate DELAYS the verdict, it does not destroy it: once a real
    // window exists (>= one cycle; type 7 is unknown to the params table so
    // the conservative largest-known cycle, 576, applies) the same evidence
    // convicts.
    for (uint32_t h = 1'950'001u; h <= 1'950'000u + 600u; ++h)
        r.observe(h, stream);
    auto d = r.defects();
    ASSERT_EQ(d.size(), 1u);
    EXPECT_EQ(d[0].llmq_type, 7);
    EXPECT_EQ(d[0].verdict, LlmqTypeVerdict::UnexpectedType);
}

TEST(DashLlmqTypeReconciler, StaleDatedEntryIsNeverSightedAtAll)
{
    // The 2026-08-04 soak defect, DATABLE variant. A local active-set entry
    // whose quorum was mined far outside its type's retention window
    // (dkgInterval x signingActiveQuorumCount — the span the chain itself
    // keeps a quorum active) cannot be a currently-active quorum. Observing
    // it must register NOTHING: the defect was stamping such an entry with
    // the CURRENT TIP at every sample, which made one stale entry ring
    // MINED-BUT-NOT-REQUIRED forever with sightings == observations.
    constexpr uint32_t kT0 = 1'950'000u;
    QuorumManager qmgr;
    add_required_mainnet_entries(qmgr, 0x40);
    qmgr.find_mutable(5, h256(0x40))->mining_height = kT0;   // llmq_60_75
    qmgr.find_mutable(2, h256(0x41))->mining_height = kT0;   // llmq_400_60
    qmgr.find_mutable(3, h256(0x42))->mining_height = kT0;   // llmq_400_85
    qmgr.find_mutable(4, h256(0x43))->mining_height = kT0;   // llmq_100_67
    // The stale entry: type 1 (LLMQ_50_60 — mainnet cannot even mine it),
    // dated 2000 blocks before our window; retention for type 1 is
    // 24 x 24 = 576.
    vendor::QuorumTail tail;
    tail.newQuorums.push_back(real_commitment(kLlmq50_60, h256(0x51), 0, 0x51));
    qmgr.apply(tail);
    qmgr.find_mutable(1, h256(0x51))->mining_height = kT0 - 2'000u;

    LlmqTypeReconciler r(LlmqNetwork::Mainnet);
    for (uint32_t h = kT0; h <= kT0 + 700u; ++h) r.observe(h, qmgr);

    // The stale entry never registers a sighting, so type 1 produces no
    // finding at all — and in particular no defect.
    EXPECT_TRUE(r.defects().empty()) << r.format_defects();
    auto f = finding_for(r.reconcile(), 1);
    EXPECT_FALSE(f.has_value())
        << "a stale entry must not manufacture sightings; got sightings="
        << (f ? f->sightings : 0u) << " of " << r.observations()
        << " observations";
}

TEST(DashLlmqTypeReconciler, UndatableStaleEntryAgesOutAndTheAlarmClears)
{
    // The 2026-08-04 soak defect, EXACT measured shape. The stale type-1
    // entry has mining_height 0 (the [QC-MINED] scanner never saw a type-1
    // qfcommit — none exists), so it cannot be dated better than "when WE
    // first saw it". Both soaks measured sightings == observations EXACTLY
    // (1408==1408, 895==895) over ~12 h with zero type-1 qfcommits on chain:
    // the entry re-registered as fresh at every sample, so the alarm could
    // never decay and carried no information. Post-fix the entry dates from
    // first sight, ages out of retention (576 blocks for type 1), sightings
    // FREEZE, and one DKG cycle later the verdict decays to the named
    // non-defect StaleSightings — the alarm CLEARS.
    constexpr uint32_t kT0 = 1'950'000u;
    QuorumManager qmgr;
    add_required_mainnet_entries(qmgr, 0x60);   // mining_height 0: undatable
    vendor::QuorumTail tail;
    tail.newQuorums.push_back(real_commitment(kLlmq50_60, h256(0x71), 0, 0x71));
    qmgr.apply(tail);                            // mining_height stays 0

    LlmqTypeReconciler r(LlmqNetwork::Mainnet);
    for (uint32_t h = kT0; h <= kT0 + 300u; ++h) r.observe(h, qmgr);

    // SEMANTICS SHARPENED for issue #1164 (mode 3): while the undatable entry
    // is inside the retention window it is served but the [QC-MINED] scanner
    // has never dated ANY commitment of its type — delivery is not mining, so
    // the honest verdict is now Unevaluated with the reason named, NOT the
    // alarm. (The old in-retention alarm survived every RESTART indefinitely
    // in production, because first-seen dating is in-memory — see the
    // RestartCannotResurrect test below.)
    {
        auto f = finding_for(r.reconcile(), 1);
        ASSERT_TRUE(f.has_value());
        EXPECT_EQ(f->verdict, LlmqTypeVerdict::Unevaluated);
        EXPECT_STREQ(f->pending_reason, "delivered-but-never-scanner-dated");
        EXPECT_TRUE(r.defects().empty()) << r.format_defects();
    }

    // ...but past first-sight + retention the entry ages out: sightings stop.
    for (uint32_t h = kT0 + 301u; h <= kT0 + 601u; ++h) r.observe(h, qmgr);
    auto f = finding_for(r.reconcile(), 1);
    ASSERT_TRUE(f.has_value());
    EXPECT_EQ(f->verdict, LlmqTypeVerdict::StaleSightings);
    EXPECT_STREQ(llmq_type_verdict_name(f->verdict),
                 "stale-sightings-aged-out");
    EXPECT_FALSE(is_llmq_type_defect(f->verdict));
    EXPECT_TRUE(r.defects().empty())
        << "the alarm must CLEAR once every sighting aged out: "
        << r.format_defects();
    // The measured self-refresh signature — sightings == observations — is
    // structurally impossible now: sightings froze at first-sight+retention.
    EXPECT_LT(f->sightings, r.observations());
    EXPECT_EQ(f->sightings, 577u);              // kT0 .. kT0+576 inclusive
    EXPECT_EQ(f->last_height, kT0 + 576u);
}

TEST(DashLlmqTypeReconciler, RestartCannotResurrectAnUndatedEntryAlarm)
{
    // MODE 3 — the shape MEASURED on the reserve node (issue #1164).
    // The reconciler is in-memory: a restart empties first-seen dating, so a
    // never-mined entry that mnlistdiff keeps delivering was re-dated fresh
    // by every NEW process and rang MINED-BUT-NOT-REQUIRED for a whole
    // retention window after EVERY restart — the alarm survived restarts
    // indefinitely while a full-span chain sweep showed ZERO commitments of
    // the type on-chain. With the scanner-confirmation gate the indictment
    // needs at least one scanner-dated entry, which a never-mined type can
    // never produce — in the first process, or any process after it.
    constexpr uint32_t kT0 = 1'950'000u;
    QuorumManager qmgr;
    add_required_mainnet_entries(qmgr, 0x60);   // undated (mining_height 0)
    vendor::QuorumTail tail;
    tail.newQuorums.push_back(real_commitment(kLlmq50_60, h256(0x91), 0, 0x91));
    qmgr.apply(tail);                            // type 1, never scanner-dated

    // Process 1: a full retention window of observation. No defect, and the
    // reason is named rather than silently fine.
    {
        LlmqTypeReconciler r(LlmqNetwork::Mainnet);
        for (uint32_t h = kT0; h <= kT0 + 600u; ++h) r.observe(h, qmgr);
        EXPECT_TRUE(r.defects().empty()) << r.format_defects();
    }

    // "Restart": a fresh reconciler over the SAME still-served entry, at the
    // heights where the next process would resume. Pre-fix this rang for
    // another 576 blocks; now it must stay silent, with the same named
    // reason, for as many restarts as ever happen.
    LlmqTypeReconciler r2(LlmqNetwork::Mainnet);
    for (uint32_t h = kT0 + 601u; h <= kT0 + 1'200u; ++h) r2.observe(h, qmgr);
    EXPECT_TRUE(r2.defects().empty())
        << "restart resurrected the undated-entry alarm: "
        << r2.format_defects();
    auto f = finding_for(r2.reconcile(), 1);
    ASSERT_TRUE(f.has_value());
    EXPECT_EQ(f->verdict, LlmqTypeVerdict::Unevaluated);
    EXPECT_STREQ(f->pending_reason, "delivered-but-never-scanner-dated");
}

TEST(DashLlmqTypeReconciler, GenuinelyMinedUnexpectedTypeStillAlarms)
{
    // THE BACKSTOP MUST KEEP WORKING — a fix that silences the stale echo by
    // silencing the alarm would trade a false positive for a false negative,
    // and the false negative is worse (bad-qc-missing loses blocks). A type
    // upstream genuinely mines keeps producing NEW quorums with current
    // mined heights; those entries are always inside retention, sightings
    // ride the tip, and the indictment must stand. Same zero-width
    // discipline applies first: no verdict from a one-tip pileup.
    constexpr uint32_t kT0 = 1'950'000u;
    QuorumManager qmgr;
    add_required_mainnet_entries(qmgr, 0x20);
    const LlmqParamsView fake7{7, 50, 40, 30, 24, 10, 18, 24, false};

    LlmqTypeReconciler r(LlmqNetwork::Mainnet);
    // A template-build pileup at one tip: enough CALLS, zero-width WINDOW.
    {
        vendor::QuorumTail tail;
        tail.newQuorums.push_back(real_commitment(fake7, h256(0x80), 0, 0x80));
        qmgr.apply(tail);
        qmgr.find_mutable(7, h256(0x80))->mining_height = kT0;
    }
    for (uint32_t i = 0; i < LlmqTypeReconciler::kMinObservations + 4u; ++i)
        r.observe(kT0, qmgr);
    EXPECT_TRUE(r.defects().empty()) << r.format_defects();

    // The chain keeps mining the type: a new quorum every 24 blocks, each
    // stamped with ITS OWN mined height.
    uint8_t fill = 0x81;
    for (uint32_t h = kT0 + 1u; h <= kT0 + 600u; ++h) {
        if (h % 24u == 0u) {
            vendor::QuorumTail tail;
            tail.newQuorums.push_back(
                real_commitment(fake7, h256(fill), 0, fill));
            qmgr.apply(tail);
            qmgr.find_mutable(7, h256(fill))->mining_height = h;
            ++fill;
        }
        r.observe(h, qmgr);
    }

    auto d = r.defects();
    ASSERT_EQ(d.size(), 1u);
    EXPECT_EQ(d[0].llmq_type, 7);
    EXPECT_EQ(d[0].verdict, LlmqTypeVerdict::UnexpectedType);
    const auto said = r.format_defects();
    EXPECT_NE(said.find("type=7"), std::string::npos) << said;
    EXPECT_NE(said.find("MINED-BUT-NOT-REQUIRED"), std::string::npos) << said;
}

// ── qc_commitment_is_null: the IsNull() exemption of the PoSe pass ─────────
//
// The pre-fix "every listed member valid" predicate (qc_pose_pass_provably_noop)
// is replaced by dashd's own PoSe pass — sml_pose_fold.hpp, KAT'd in
// test_dash_sml_pose_fold.cpp (which keeps the old predicate verbatim as the
// reference model of its fail-closed equivalence proof). What stays here is
// the IsNull() predicate both share.

TEST(DashQcPoseNoopPredicate, NullCommitmentIsExemptByConstruction)
{
    // The arm-synthesized null (all-false bitsets, zero crypto) takes the
    // IsNull() exempt path in every verifier; a real commitment does not.
    const auto null_c = build_null_commitment(kLlmq50_60, h256(0x31), 0);
    EXPECT_TRUE(qc_commitment_is_null(null_c));
    const auto c = real_commitment(kLlmq50_60, h256(0x32), 0, 0x01);
    EXPECT_FALSE(qc_commitment_is_null(c));
}

// ── The BLS aggregate verify is paid ONCE per commitment, not per read ─────
//
// THE INCIDENT (2026-08-07, DASH mainnet): the node served a DEAD height to 26
// rigs for an hour with the main thread pegged at 99.9% in USERSPACE. Every
// read of the cached template on the EMBEDDED arm re-runs the full pre-emit
// consensus gate INLINE on the io thread — work_source.cpp:852-853
//   `if (!template_cache_is_embedded_
//        || coin_state_.embedded_template_emit_ok(*template_cache_))`
// — and the dashd-fallback arm short-circuits it, which is why only the
// embedded arm saturated. That gate re-derives the mandatory qc plan on every
// call (node_coin_state.hpp:889-893 m_qc_plan_fn), which walks
// daemonless_qc_commitments (dkg_commitments.hpp:741) into
// MineableCommitmentCache::verified_for (dkg_commitments.hpp:676), and
// verified_for invoked the installed BLS verifier UNCONDITIONALLY on every
// hit, caching nothing. On mainnet that is a 391-signer LLMQ_400_60 aggregate
// verification re-proved from scratch per call; StratumServer::notify_all
// fans send_notify_work out SERIALLY per session (stratum_server.cpp:379-384),
// so one share arrival cost N x that. One send_notify_work was measured going
// 0.3 ms -> 733 ms at the arm flip.
//
// THE MEMO IS POSITIVE-ONLY AND LATCHED ON THE CACHE ENTRY ITSELF, which is
// what makes its staleness argument by-construction rather than by-discipline:
//   * the verifier's inputs are the commitment bytes and the member set for
//     (llmqType, quorumHash); the bytes cannot change under a live latch,
//     because entry replacement is the ONLY mutation (keep-best,
//     dkg_commitments.hpp:659-665) and it constructs a FRESH entry;
//   * quorumHash IS the quorum base block hash (dkg_commitments.hpp:421-426),
//     so a reorg yields a different key, never a same-key different member
//     set;
//   * FALSE is never latched, so every recovery path (member set arrives, a
//     better commitment lands, a verifier is installed) behaves as before;
//   * set_bls_verify_fn clears every latch, so a verdict proven under one
//     verifier is never served under another.
// Nothing the gate CHECKS is checked less often — only the pairing math
// inside one leaf predicate is reused.
//
// RED ON MASTER: the invocation counters below grow linearly with the number
// of reads (100 and 50 x slots respectively) instead of standing at 1 / one
// per commitment.

namespace {

// A structurally admissible real commitment with a chosen signer count, so a
// strictly BETTER commitment for the same slot can be ingested (keep-best is
// by CountSigners, dkg_commitments.hpp:661-663).
CFinalCommitment real_commitment_signers(const LlmqParamsView& p,
                                         const uint256& qh, int16_t qi,
                                         uint8_t seed, size_t n_signers)
{
    auto c = real_commitment(p, qh, qi, seed);
    c.signers.assign(p.size, false);
    for (size_t i = 0; i < n_signers && i < p.size; ++i) c.signers[i] = true;
    return c;
}

} // namespace

TEST(DashQcVerifyMemo, AggregateVerifyIsPaidOnceAcrossManyServeReads)
{
    // Testnet: LLMQ_50_60 (type 1) is enabled there forever, so the 50/40/30
    // shape is real (same reason as MineableCacheStructuralAdmissionAndBlsGate).
    int calls = 0;
    MineableCommitmentCache cache;
    const uint256 qh = h256(0x71);
    ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet,
                             real_commitment(kLlmq50_60, qh, 0, 0x11)));
    cache.set_bls_verify_fn([&calls](const CFinalCommitment&) {
        ++calls;
        return true;
    });

    // THE SERVE LOOP, abstracted: N reads, inputs unchanged.
    constexpr int kReads = 100;
    for (int i = 0; i < kReads; ++i) {
        auto served = cache.verified_for(1, qh);
        ASSERT_TRUE(served.has_value()) << "read " << i << " withheld a verified commitment";
        EXPECT_EQ(served->quorumHash, qh);
    }
    EXPECT_EQ(calls, 1)
        << "the BLS aggregate verify was re-run on the io thread " << calls
        << " times for " << kReads << " reads of an UNCHANGED commitment "
           "(dkg_commitments.hpp:676) — this is the tip-freeze hot loop";
}

TEST(DashQcVerifyMemo, BetterCommitmentForTheSameSlotReprovesFromScratch)
{
    // The guard against OVER-caching: the latch must die with the entry it was
    // proven for. ingest_ex replaces the entry on keep-best
    // (dkg_commitments.hpp:664), so the replacement is unlatched by
    // construction and the next read must pay a fresh verify — for the NEW
    // bytes.
    int calls = 0;
    MineableCommitmentCache cache;
    const uint256 qh = h256(0x72);
    ASSERT_TRUE(cache.ingest(
        LlmqNetwork::Testnet,
        real_commitment_signers(kLlmq50_60, qh, 0, 0x11, /*n_signers=*/45)));
    cache.set_bls_verify_fn([&calls](const CFinalCommitment&) {
        ++calls;
        return true;
    });

    for (int i = 0; i < 10; ++i) ASSERT_TRUE(cache.verified_for(1, qh).has_value());
    ASSERT_EQ(calls, 1) << "verify not memoised (see the once-across-N case)";
    EXPECT_EQ(cache.cached_signers(1, qh), 45);

    // A strictly better commitment for the SAME slot key.
    ASSERT_TRUE(cache.ingest(
        LlmqNetwork::Testnet,
        real_commitment_signers(kLlmq50_60, qh, 0, 0x11, /*n_signers=*/50)));
    EXPECT_EQ(cache.cached_signers(1, qh), 50);

    auto after = cache.verified_for(1, qh);
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(after->CountSigners(), 50)
        << "served the SUPERSEDED commitment — the memo returned stale bytes";
    EXPECT_EQ(calls, 2)
        << "the replacement commitment was served on a verdict proven for the "
           "PREVIOUS bytes";
    // ...and the new verdict latches in turn.
    for (int i = 0; i < 10; ++i) ASSERT_TRUE(cache.verified_for(1, qh).has_value());
    EXPECT_EQ(calls, 2);
}

TEST(DashQcVerifyMemo, FailedVerdictIsNeverLatched)
{
    // The opposite failure mode of memoising: latching FALSE would make a
    // transient member-set gap permanent. A refusal must stay re-evaluated on
    // every read, exactly as today (dkg_commitments.hpp:673-677 nullopt
    // semantics), so the recovery paths keep working.
    int calls = 0;
    MineableCommitmentCache cache;
    const uint256 qh = h256(0x73);
    ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet,
                             real_commitment(kLlmq50_60, qh, 0, 0x11)));
    cache.set_bls_verify_fn([&calls](const CFinalCommitment&) {
        ++calls;
        return false;
    });

    constexpr int kReads = 20;
    for (int i = 0; i < kReads; ++i)
        EXPECT_FALSE(cache.verified_for(1, qh).has_value()) << "read " << i;
    EXPECT_EQ(calls, kReads)
        << "a FAILED verdict was latched — a transient refusal would become "
           "permanent";
    EXPECT_EQ(cache.diagnose(1, qh), QcSlotGap::BlsVerifyFailed);

    // Recovery: the same commitment verifies once the verifier says so, and
    // only THEN does the positive verdict latch.
    int good_calls = 0;
    cache.set_bls_verify_fn([&good_calls](const CFinalCommitment&) {
        ++good_calls;
        return true;
    });
    ASSERT_TRUE(cache.verified_for(1, qh).has_value());
    EXPECT_EQ(good_calls, 1);
    for (int i = 0; i < 10; ++i) ASSERT_TRUE(cache.verified_for(1, qh).has_value());
    EXPECT_EQ(good_calls, 1) << "positive verdict not latched after recovery";
    EXPECT_EQ(calls, kReads) << "the RETIRED verifier was called again";
}

TEST(DashQcVerifyMemo, InstallingAVerifierClearsEveryLatch)
{
    // A verdict is only ever a proof UNDER THE VERIFIER THAT PRODUCED IT.
    // Swapping the verifier (set_bls_verify_fn, dkg_commitments.hpp:544 — the
    // Phase-L seam main_dash.cpp:4124 installs the real BLS12-381 one through)
    // must invalidate every latch, or a stub's verdict could outlive it.
    int first_calls = 0, second_calls = 0;
    MineableCommitmentCache cache;
    const uint256 qh_a = h256(0x74);
    const uint256 qh_b = h256(0x75);
    ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet,
                             real_commitment(kLlmq50_60, qh_a, 0, 0x11)));
    ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet,
                             real_commitment(kLlmq50_60, qh_b, 0, 0x12)));
    cache.set_bls_verify_fn([&first_calls](const CFinalCommitment&) {
        ++first_calls;
        return true;
    });
    for (int i = 0; i < 5; ++i) {
        ASSERT_TRUE(cache.verified_for(1, qh_a).has_value());
        ASSERT_TRUE(cache.verified_for(1, qh_b).has_value());
    }
    ASSERT_EQ(first_calls, 2) << "verify not memoised (see the once-across-N case)";

    cache.set_bls_verify_fn([&second_calls](const CFinalCommitment&) {
        ++second_calls;
        return true;
    });
    ASSERT_TRUE(cache.verified_for(1, qh_a).has_value());
    ASSERT_TRUE(cache.verified_for(1, qh_b).has_value());
    EXPECT_EQ(second_calls, 2)
        << "a latch survived a verifier swap — a verdict proven under the OLD "
           "verifier was served under the new one";
    EXPECT_EQ(first_calls, 2) << "the RETIRED verifier was called again";
}

TEST(DashQcVerifyMemo, ServePathPlanDerivationPaysTheVerifyOncePerCommitment)
{
    // THE SERVE PATH ITSELF, one level up: daemonless_qc_commitments is what
    // the pre-emit gate's m_qc_plan_fn walks on EVERY cached-template read
    // (node_coin_state.hpp:889-893 <- work_source.cpp:852-853). Re-deriving
    // the plan N times must cost ONE verify per distinct commitment, not N.
    constexpr uint32_t kH = 1'900'812u;   // testnet, inside a mining window
    auto slots = compute_required_qc_slots(LlmqNetwork::Testnet, kH,
                                           fake_hash_at, never_mined);
    ASSERT_TRUE(slots.has_value());
    ASSERT_FALSE(slots->empty());

    int calls = 0;
    MineableCommitmentCache cache;
    for (const auto& s : *slots)
        ASSERT_TRUE(cache.ingest(
            LlmqNetwork::Testnet,
            real_commitment(s.params, s.quorum_hash, s.quorum_index, 0x11)))
            << "fixture commitment not admissible for type "
            << static_cast<int>(s.params.type);
    cache.set_bls_verify_fn([&calls](const CFinalCommitment&) {
        ++calls;
        return true;
    });

    const size_t n_slots = slots->size();
    constexpr int kReads = 50;
    for (int i = 0; i < kReads; ++i) {
        auto plan = daemonless_qc_commitments(LlmqNetwork::Testnet, kH,
                                              fake_hash_at, never_mined, &cache);
        ASSERT_TRUE(plan.has_value()) << "read " << i << " failed the height closed";
        ASSERT_EQ(plan->size(), n_slots);
    }
    EXPECT_EQ(static_cast<size_t>(calls), n_slots)
        << "plan re-derivation re-proved the aggregate signatures: " << calls
        << " verifies for " << kReads << " reads of " << n_slots
        << " unchanged commitments — the io-thread cost the incident measured";
}

// ── C1: the latch is std::atomic<bool>, not a plain bool ───────────────────
//
// The memo's thread-safety was, as first written, an argument you had to READ
// THE CODE to believe: `mutable bool`, no lock, justified by "the only
// production caller is the single coin-state-owning thread"
// (work_source.cpp:823-827). That is the same shape of assumption that
// produced the 2026-08-05 heap corruption on this same money path (the
// oracle-shadow worker racing lockless coin state), so the latch is now a
// relaxed std::atomic<bool> (dkg_commitments.hpp:800). Relaxed is the right
// order and the whole safety argument fits in one line: the latch publishes
// NO data — the commitment bytes it guards are immutable for the entry's
// lifetime, since replacement builds a fresh entry — so there is nothing for
// an acquire/release pair to order, and the worst a concurrent reader can
// suffer is a REDUNDANT re-verify of the same bytes to the same verdict.
//
// HOW THIS TEST IS DEMONSTRATED RED (it is a race-detector test, so it is
// honest to say so: in an ordinary build it passes with a plain bool too —
// a benign-in-practice race is still UB, and the tool that sees UB is TSan):
//
//   g++ -std=c++20 -O1 -g -fsanitize=thread \
//       -I<repo>/include -I<repo>/src ... test/tools/tsan_qc_verify_latch.cpp \
//       -o /tmp/tsan_latch
//   setarch $(uname -m) -R /tmp/tsan_latch
//
//   with `mutable std::atomic<bool> verified` : served=16000/16000
//                                               verifies=4, NO TSan report
//   with `mutable bool verified`              : WARNING: ThreadSanitizer:
//                                               data race — "Write of size 1"
//                                               in verified_for at
//                                               dkg_commitments.hpp:760, two
//                                               reader threads
//
// test/tools/tsan_qc_verify_latch.cpp is that harness, committed alongside so
// the demonstration is reproducible rather than reported. What the gtest below
// pins WITHOUT a sanitizer is the behavioural contract the atomic must keep:
// concurrency must never cost a reader its commitment, and the latch must
// still converge (verifies bounded by the reader count, not by the read
// count).

TEST(DashQcVerifyMemo, ConcurrentServeReadsAlwaysGetTheirCommitmentAndConverge)
{
    MineableCommitmentCache cache;
    const uint256 qh = h256(0x76);
    ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet,
                             real_commitment(kLlmq50_60, qh, 0, 0x11)));
    std::atomic<int> calls{0};
    cache.set_bls_verify_fn([&calls](const CFinalCommitment&) {
        calls.fetch_add(1, std::memory_order_relaxed);
        return true;
    });

    constexpr int kThreads = 8;
    constexpr int kReads   = 2000;
    std::atomic<bool> go{false};
    std::atomic<int> served{0};
    std::vector<std::thread> readers;
    readers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        readers.emplace_back([&] {
            while (!go.load(std::memory_order_acquire)) { }
            for (int i = 0; i < kReads; ++i)
                if (cache.verified_for(1, qh).has_value())
                    served.fetch_add(1, std::memory_order_relaxed);
        });
    }
    go.store(true, std::memory_order_release);
    for (auto& t : readers) t.join();

    EXPECT_EQ(served.load(), kThreads * kReads)
        << "a concurrent read WITHHELD a verified commitment — the latch is "
           "positive-only, so no interleaving may ever turn a verified slot "
           "into a refusal";
    EXPECT_GE(calls.load(), 1);
    EXPECT_LE(calls.load(), kThreads)
        << "the verify ran " << calls.load() << " times for "
        << (kThreads * kReads)
        << " reads: the only tolerable duplication is one racing re-verify "
           "per reader thread at the moment of latching, never per read";
}

// ── #127 NULL ARM (A-upgraded): optimistic null at fresh window-open slots ──
//
// dashd emits a NULL final-commitment for a required, not-yet-mined slot
// whenever HasMinedCommitment==false (GetMineableCommitments,
// llmq/blockprocessor.cpp:748-762 — NO failed-DKG predicate; the only test is
// has_mined==false on a phase-required slot). c2pool's DkgNullEvidenceFn ports
// that rule and ANDs the #94 freshness proof (may I trust has_mined==false,
// i.e. is my active-set view current to pindexPrev?). These KATs pin all four
// terminal classes at a WINDOW-OPEN height (the previously-untested class),
// on the real testnet mnlistdiff wire shape (block 1518412 -> QuorumManager),
// plus OFF-equivalence and the single-snapshot stamp.
//
// The cycle for interval-24 types 1/4/6 is base 1518408; the mining window is
// phases [10,18] = heights 1518418..1518426. 1518418 is WINDOW-OPEN. The
// fixture's active set predates this cycle, so its three interval-24 slots are
// required and not-yet-mined — exactly the null-arm case.
namespace {
constexpr uint32_t kNullArmCycleBase   = 1'518'408u;
constexpr uint32_t kNullArmWindowOpen  = 1'518'418u;   // phase 10
constexpr uint32_t kNullArmWindowLast  = 1'518'426u;   // phase 18

QuorumManager from_wire_qmgr()
{
    auto bytes = read_mnlistdiff_fixture();
    ::PackStream in(bytes);
    vendor::CSimplifiedMNListDiff diff;
    in >> diff;
    EXPECT_EQ(in.cursor_size(), 0u);
    vendor::QuorumTail tail;
    EXPECT_TRUE(vendor::parse_quorum_tail(diff.quorum_tail, tail));
    QuorumManager qmgr;
    qmgr.apply(tail);
    EXPECT_GT(qmgr.active_count(), 0u);
    return qmgr;
}

// The production DkgNullEvidenceFn body, shaped exactly as main_dash wires it:
// null iff the slot is not-yet-mined on the SAME QuorumManager the root fold
// reads AND the active-set view is proven fresh (the freshness bool models the
// NodeCoinState require_sml conjunct, unit-covered separately).
DkgNullEvidenceFn make_null_evidence(const QuorumManager& qmgr, bool fresh)
{
    return [&qmgr, fresh](uint8_t t, const uint256& qh) -> bool {
        const bool not_mined = !qmgr.find(t, qh).has_value();
        return not_mined && fresh;   // dashd :752 + #94 freshness
    };
}

auto null_arm_height_of = [](const uint256&) -> std::optional<uint32_t> {
    ADD_FAILURE() << "all-null / carried-forward fold needs no eviction order";
    return std::nullopt;
};
} // namespace

// (a) REAL-NOT-YET-MINED at window-open -> null emitted, accepted root ==
// carried-forward active-set root (a null folds nothing).
TEST(DashNullArm, WindowOpenRealNotYetMinedServesNullMatchingCarriedRoot)
{
    auto qmgr = from_wire_qmgr();
    ASSERT_TRUE(is_dkg_commitment_window(kNullArmWindowOpen));

    auto plan = build_daemonless_qc_plan(
        LlmqNetwork::Testnet, kNullArmWindowOpen, qmgr,
        fake_hash_at, null_arm_height_of,
        /*cache=*/nullptr, make_null_evidence(qmgr, /*fresh=*/true));
    ASSERT_TRUE(plan.has_value()) << "a fresh, not-yet-mined window-open slot "
                                     "must serve the consensus-valid null";
    ASSERT_EQ(plan->commitments.size(), 3u);
    for (const auto& c : plan->commitments) {
        EXPECT_EQ(c.CountSigners(), 0);        // VerifyNull shape
        EXPECT_EQ(c.CountValidMembers(), 0);
        EXPECT_EQ(c.quorumHash, *fake_hash_at(kNullArmCycleBase));
    }
    // A null block reproduces the carried-forward active-set root exactly
    // (cbtx.cpp:149-152 skips nulls; our folder mirrors it).
    EXPECT_EQ(plan->merkle_root_quorums, compute_merkle_root_quorums(qmgr));
    EXPECT_EQ(plan->merkle_root_quorums.GetHex(), kExpQuorumRoot);
}

// (b) REAL-ALREADY-MINED <= pindexPrev -> NO null for that slot (the
// bad-qc-not-allowed door: compute_required_qc_slots :425 skips has_mined
// slots, so the null_evidence fn is NEVER consulted for one and no null tx is
// produced). We inject a REAL type-4 commitment at the slot's quorumHash so it
// reads already-mined; its slot must vanish while types 1/6 still null-serve.
TEST(DashNullArm, WindowOpenRealAlreadyMinedEmitsNoNullForThatSlot)
{
    // Fresh qmgr carrying exactly one already-mined quorum: type 4 at the
    // cycle-base hash fake_hash_at consults for the type-4 slot (qi 0).
    QuorumManager qmgr;
    vendor::QuorumTail tail;
    tail.newQuorums.push_back(real_commitment(
        kLlmq100_67, *fake_hash_at(kNullArmCycleBase), /*qi=*/0, /*seed=*/0x11));
    qmgr.apply(tail);
    ASSERT_TRUE(qmgr.find(4, *fake_hash_at(kNullArmCycleBase)).has_value());

    // A height_of that CAN resolve the injected leaf's base (the real leaf is
    // folded into the root; eviction never triggers at 1-of-24 capacity).
    auto height_of = [](const uint256& qh) -> std::optional<uint32_t> {
        if (qh == *fake_hash_at(kNullArmCycleBase)) return kNullArmCycleBase;
        return std::nullopt;
    };

    auto plan = build_daemonless_qc_plan(
        LlmqNetwork::Testnet, kNullArmWindowOpen, qmgr,
        fake_hash_at, height_of,
        /*cache=*/nullptr, make_null_evidence(qmgr, /*fresh=*/true));
    ASSERT_TRUE(plan.has_value());
    // Types 1 and 6 still need nulls; type 4 is suppressed (already mined) so
    // NO type-4 commitment appears — emitting one would be bad-qc-not-allowed.
    ASSERT_EQ(plan->commitments.size(), 2u);
    for (const auto& c : plan->commitments) {
        EXPECT_NE(c.llmqType, 4) << "a null for an already-mined slot is "
                                    "bad-qc-not-allowed and must never appear";
        EXPECT_EQ(c.CountSigners(), 0);
    }
    EXPECT_EQ(plan->commitments[0].llmqType, 1);
    EXPECT_EQ(plan->commitments[1].llmqType, 6);
}

// (c) STALE FRESHNESS -> fail closed, no null (worst case = today's gap).
TEST(DashNullArm, WindowOpenStaleFreshnessFailsClosedNoNull)
{
    auto qmgr = from_wire_qmgr();
    RequiredQcSlot gap{};
    QcPlanGap plan_gap{};
    auto plan = build_daemonless_qc_plan(
        LlmqNetwork::Testnet, kNullArmWindowOpen, qmgr,
        fake_hash_at, null_arm_height_of,
        /*cache=*/nullptr, make_null_evidence(qmgr, /*fresh=*/false),
        &gap, /*also_has_mined=*/nullptr, &plan_gap);
    EXPECT_FALSE(plan.has_value())
        << "freshness unproven must fail the WHOLE height closed, never null";
    // Names the first unsatisfiable mandatory slot (a real quorum identity).
    EXPECT_EQ(gap.params.type, 1);
    EXPECT_EQ(plan_gap.stage, QcPlanStage::SlotUnsatisfied);
}

// (d) WINDOW-CLOSED-NULL -> null is canonical at EVERY window height (the DKG
// failed; dashd mines null the whole way). Every phase 10..18 serves all-null
// and reproduces the carried-forward root.
TEST(DashNullArm, WindowClosedNullServesNullAtEveryWindowHeight)
{
    auto qmgr = from_wire_qmgr();
    const uint256 carried = compute_merkle_root_quorums(qmgr);
    for (uint32_t h = kNullArmWindowOpen; h <= kNullArmWindowLast; ++h) {
        ASSERT_TRUE(is_dkg_commitment_window(h)) << "h=" << h;
        auto plan = build_daemonless_qc_plan(
            LlmqNetwork::Testnet, h, qmgr, fake_hash_at, null_arm_height_of,
            /*cache=*/nullptr, make_null_evidence(qmgr, /*fresh=*/true));
        ASSERT_TRUE(plan.has_value()) << "h=" << h;
        ASSERT_EQ(plan->commitments.size(), 3u) << "h=" << h;
        for (const auto& c : plan->commitments)
            EXPECT_EQ(c.CountSigners(), 0) << "h=" << h;
        EXPECT_EQ(plan->merkle_root_quorums, carried) << "h=" << h;
    }
}

// OFF-EQUIVALENCE: with null_evidence == nullptr (flag OFF) the exact
// window-open height that (a) served must FAIL CLOSED, byte-identical to
// master's PHASE-1 refusal. This is the neutering control for (a)/(d): flip
// the arm off and the null disappears.
TEST(DashNullArm, FlagOffIsByteIdenticalRefusalToMaster)
{
    auto qmgr = from_wire_qmgr();
    RequiredQcSlot gap{};
    // nullptr null_evidence == the OFF binary's argument token.
    auto off = build_daemonless_qc_plan(
        LlmqNetwork::Testnet, kNullArmWindowOpen, qmgr,
        fake_hash_at, null_arm_height_of,
        /*cache=*/nullptr, /*null_evidence=*/nullptr, &gap);
    EXPECT_FALSE(off.has_value())
        << "flag OFF must refuse exactly as master did (no null branch)";
    EXPECT_EQ(gap.params.type, 1);   // same first unsatisfiable slot as (c)

    // And an explicit all-false evidence fn is identical to nullptr here.
    auto off2 = build_daemonless_qc_plan(
        LlmqNetwork::Testnet, kNullArmWindowOpen, qmgr,
        fake_hash_at, null_arm_height_of,
        /*cache=*/nullptr,
        DkgNullEvidenceFn([](uint8_t, const uint256&) { return false; }));
    EXPECT_FALSE(off2.has_value());
}

// UPGRADE CADENCE: at window-open a real commitment is not yet verified -> the
// slot null-serves; once the SAME slot's real commitment is BLS-verified in
// the cache, the plan emits the REAL commitment (skipping the null branch) and
// folds it into the root — the null-then-real template upgrade, no new
// mechanism. Proven on one type (4); the other two continue to null-serve.
TEST(DashNullArm, RealArrivalUpgradesTheTemplateFromNullToReal)
{
    // Synthetic EMPTY active set so folding the arriving real type-4 leaf needs
    // no eviction (type 4's capacity is 24; one leaf is far under it), keeping
    // the root fold self-contained. All three interval-24 slots (types 1/4/6)
    // are required and not-yet-mined.
    QuorumManager qmgr;
    const uint256 q4 = *fake_hash_at(kNullArmCycleBase);

    // BEFORE: null for all three (real not yet verified).
    auto before = build_daemonless_qc_plan(
        LlmqNetwork::Testnet, kNullArmWindowOpen, qmgr,
        fake_hash_at, null_arm_height_of,
        /*cache=*/nullptr, make_null_evidence(qmgr, /*fresh=*/true));
    ASSERT_TRUE(before.has_value());
    ASSERT_EQ(before->commitments.size(), 3u);

    // A real type-4 commitment arrives and BLS-verifies for that slot.
    MineableCommitmentCache cache;
    auto real4 = real_commitment(kLlmq100_67, q4, /*qi=*/0, /*seed=*/0x22);
    ASSERT_TRUE(cache.ingest(LlmqNetwork::Testnet, real4));
    cache.set_bls_verify_fn([](const CFinalCommitment&) { return true; });

    // AFTER: type 4 serves the REAL commitment; types 1/6 still null. The real
    // leaf now folds into the root, so it DIFFERS from the all-null root.
    auto after = build_daemonless_qc_plan(
        LlmqNetwork::Testnet, kNullArmWindowOpen, qmgr,
        fake_hash_at, null_arm_height_of,
        &cache, make_null_evidence(qmgr, /*fresh=*/true));
    ASSERT_TRUE(after.has_value());
    ASSERT_EQ(after->commitments.size(), 3u);
    int real_count = 0, null_count = 0;
    for (const auto& c : after->commitments) {
        if (c.CountSigners() > 0) {
            ++real_count;
            EXPECT_EQ(c.llmqType, 4);
            EXPECT_EQ(c.quorumHash, q4);
        } else {
            ++null_count;
        }
    }
    EXPECT_EQ(real_count, 1);
    EXPECT_EQ(null_count, 2);
    EXPECT_NE(after->merkle_root_quorums, before->merkle_root_quorums)
        << "a REAL commitment folds into merkleRootQuorums; the upgraded "
           "template must not carry the all-null root";
}

// SINGLE-SNAPSHOT STAMP: fold_seq() is monotone across every active-set
// mutation, and a stable qmgr never trips the SnapshotRaced guard.
TEST(DashNullArm, FoldSeqIsMonotoneAndStableBuildDoesNotRace)
{
    QuorumManager qmgr;
    const uint64_t s0 = qmgr.fold_seq();
    vendor::QuorumTail tail;   // empty apply still counts as a mutation point
    qmgr.apply(tail);
    const uint64_t s1 = qmgr.fold_seq();
    EXPECT_GT(s1, s0);
    qmgr.clear();
    EXPECT_GT(qmgr.fold_seq(), s1);

    // A synchronous build over a stable snapshot must serve (no race); the
    // stamp is unchanged across the call.
    auto qm = from_wire_qmgr();
    const uint64_t before = qm.fold_seq();
    auto plan = build_daemonless_qc_plan(
        LlmqNetwork::Testnet, kNullArmWindowOpen, qm,
        fake_hash_at, null_arm_height_of,
        /*cache=*/nullptr, make_null_evidence(qm, /*fresh=*/true));
    EXPECT_TRUE(plan.has_value());
    EXPECT_EQ(qm.fold_seq(), before) << "a synchronous build must not mutate "
                                        "the active set";
}

// ── #127 INSTANT-UPGRADE bump decision (qc_ingest_triggers_work_bump) ───────
// The arm serves NULL for a required, not-yet-mined slot and promises to
// "upgrade the template the instant the real commitment arrives". That upgrade
// needs a template REBUILD when the real commitment is ingested off the
// qfcommit push; without it stratum keeps handing out the cached null job
// (~1 s re-notify) until an unrelated tip/state-dirty bump happens to fire.
// main_dash wires bump_work_generation()+stratum notify_all() to fire exactly
// when this pure predicate returns true. These KATs pin that decision: the
// bump FIRES on an armed, Accepted, required-quorum ingest, and does NOT fire
// when the flag is off, on a duplicate/rejected admission, on a non-required
// quorum, on an already-mined slot, or off-window.
//
// RED PROOF (documented neuter): in qc_ingest_triggers_work_bump
// (dkg_commitments.hpp) replace the required-slot match
//     if (s.params.type == llmq_type && s.quorum_hash == quorum_hash)
//         return true;
// with a bare `return false;` (never treat any arrival as a required-slot
// upgrade — i.e. neuter the bump). The three FIRES assertions below go RED
// while every negative case stays green, proving the assertions bind to the
// required-slot decision and not to a constant.
TEST(DashNullArm, InstantUpgradeBumpFiresOnlyForArmedRequiredSlotIngest)
{
    using Adm = MineableCommitmentCache::Admission;
    // Types 1/4/6 (interval-24) share the cycle-base quorumHash at qi 0 — the
    // exact three slots the (a) KAT null-serves at this window-open height.
    const uint256 q = *fake_hash_at(kNullArmCycleBase);
    ASSERT_TRUE(is_dkg_commitment_window(kNullArmWindowOpen));

    // FIRES: armed + Accepted + a required, not-yet-mined slot. All three
    // interval-24 types are required at phase 10 on a not-yet-mined view.
    for (uint8_t t : {uint8_t{1}, uint8_t{4}, uint8_t{6}})
        EXPECT_TRUE(qc_ingest_triggers_work_bump(
            LlmqNetwork::Testnet, kNullArmWindowOpen,
            /*null_arm_armed=*/true, Adm::Accepted, t, q,
            fake_hash_at, never_mined)) << "required type=" << int(t);

    // FLAG OFF: never bump (byte-unchanged when off), identical inputs.
    EXPECT_FALSE(qc_ingest_triggers_work_bump(
        LlmqNetwork::Testnet, kNullArmWindowOpen,
        /*null_arm_armed=*/false, Adm::Accepted, 4, q,
        fake_hash_at, never_mined));

    // DUPLICATE / STRUCTURALLY-REJECTED admission: already cached, or not a
    // commitment at all -> no upgrade owed, no bump.
    for (Adm a : {Adm::NotBetterThanCached, Adm::NullCryptoFields,
                  Adm::SignersBelowMin, Adm::UnknownType})
        EXPECT_FALSE(qc_ingest_triggers_work_bump(
            LlmqNetwork::Testnet, kNullArmWindowOpen,
            /*null_arm_armed=*/true, a, 4, q,
            fake_hash_at, never_mined)) << "adm=" << int(a);

    // NOT A REQUIRED SLOT (wrong quorum): the arriving quorum is outside the
    // mandatory set for this height -> no bump (the anti-bump-storm gate).
    EXPECT_FALSE(qc_ingest_triggers_work_bump(
        LlmqNetwork::Testnet, kNullArmWindowOpen,
        /*null_arm_armed=*/true, Adm::Accepted, 4, h256(0x99),
        fake_hash_at, never_mined));

    // ALREADY MINED: has_mined==true suppresses type 4's slot, so a type-4
    // arrival for that quorum is not required -> no bump...
    auto mined_t4 = [&](uint8_t t, const uint256& qh) {
        return t == 4 && qh == q;
    };
    EXPECT_FALSE(qc_ingest_triggers_work_bump(
        LlmqNetwork::Testnet, kNullArmWindowOpen,
        /*null_arm_armed=*/true, Adm::Accepted, 4, q,
        fake_hash_at, mined_t4));
    // ...but types 1 and 6 at the same quorum are still required -> still bump.
    EXPECT_TRUE(qc_ingest_triggers_work_bump(
        LlmqNetwork::Testnet, kNullArmWindowOpen,
        /*null_arm_armed=*/true, Adm::Accepted, 1, q,
        fake_hash_at, mined_t4));

    // OFF-WINDOW height (phase 4): no interval-24 slot is required -> no bump.
    EXPECT_FALSE(qc_ingest_triggers_work_bump(
        LlmqNetwork::Testnet, kNullArmCycleBase + 4u,
        /*null_arm_armed=*/true, Adm::Accepted, 4, q,
        fake_hash_at, never_mined));
}

// ── Commitment cache bounds: window test + closed-window prune ─────────────
//
// A peer may push any structurally valid final commitment. Only one whose
// quorum base block is known and whose DKG mining window is open or still
// ahead can be needed by a block we build; the cache also drops entries whose
// window closed more than one DKG interval ago, so it stays bounded by the
// live slots instead of keeping every commitment ever admitted.

TEST(DashQcCacheBounds, WindowOpenAtCoversAheadOpenAndClosed)
{
    // LLMQ_400_60: dkgInterval 288, mining window offsets 20..28.
    const uint32_t cs = 288u * 9000u;            // a cycle start
    EXPECT_TRUE(qc_window_open_at(kLlmq400_60, cs, cs - 5));    // window ahead
    EXPECT_TRUE(qc_window_open_at(kLlmq400_60, cs, cs + 5));    // before window start
    EXPECT_TRUE(qc_window_open_at(kLlmq400_60, cs, cs + 20));   // window start
    EXPECT_TRUE(qc_window_open_at(kLlmq400_60, cs, cs + 28));   // last window height
    EXPECT_FALSE(qc_window_open_at(kLlmq400_60, cs, cs + 29));  // closed
    EXPECT_FALSE(qc_window_open_at(kLlmq400_60, cs, cs + 288)); // next cycle

    // Rotated LLMQ_60_75 (dkgInterval 288, window 42..50): quorum index 5 has
    // its base block at cycleStart + 5; the window still counts from the
    // cycle start.
    EXPECT_TRUE(qc_window_open_at(kLlmq60_75, cs + 5, cs + 50));
    EXPECT_FALSE(qc_window_open_at(kLlmq60_75, cs + 5, cs + 51));

    // A params row with no DKG interval never has an open window.
    LlmqParamsView none = kLlmq400_60;
    none.dkg_interval = 0;
    EXPECT_FALSE(qc_window_open_at(none, cs, cs));
}

TEST(DashQcCacheBounds, PruneClosedDropsOnlyEntriesPastWindowPlusOneInterval)
{
    // LLMQ_400_60 is enabled on mainnet (signers/validMembers 400 >= minSize).
    MineableCommitmentCache cache;
    const uint32_t cs0 = 288u * 9000u;
    const uint256 a = h256(0xA1);   // base cs0:         window ends cs0+28,  kept to cs0+316
    const uint256 b = h256(0xB2);   // base cs0+288:     window ends cs0+316, kept to cs0+604
    const uint256 c = h256(0xC3);   // base unknown:     undatable, always kept
    const uint256 d = h256(0xD4);   // base cs0+576:     window still ahead
    for (const auto& [qh, seed] : {std::pair{a, uint8_t{1}}, std::pair{b, uint8_t{2}},
                                   std::pair{c, uint8_t{3}}, std::pair{d, uint8_t{4}}})
        ASSERT_TRUE(cache.ingest(LlmqNetwork::Mainnet, real_commitment(kLlmq400_60, qh, 0, seed)));
    ASSERT_EQ(cache.size(), 4u);

    const auto base_of = [&](const uint256& qh) -> std::optional<uint32_t> {
        if (qh == a) return cs0;
        if (qh == b) return cs0 + 288u;
        if (qh == d) return cs0 + 576u;
        return std::nullopt;
    };

    // At the last height of A's slack nothing is dropped.
    EXPECT_EQ(cache.prune_closed(LlmqNetwork::Mainnet, cs0 + 316u, base_of), 0u);
    EXPECT_EQ(cache.size(), 4u);

    // One height later A is past its window plus one interval: dropped, alone.
    EXPECT_EQ(cache.prune_closed(LlmqNetwork::Mainnet, cs0 + 317u, base_of), 1u);
    EXPECT_FALSE(cache.has_commitment(kLlmq400_60.type, a));
    EXPECT_TRUE(cache.has_commitment(kLlmq400_60.type, b));
    EXPECT_TRUE(cache.has_commitment(kLlmq400_60.type, c));
    EXPECT_TRUE(cache.has_commitment(kLlmq400_60.type, d));

    // Far ahead, every datable entry goes; the undatable one stays.
    EXPECT_EQ(cache.prune_closed(LlmqNetwork::Mainnet, cs0 + 10000u, base_of), 2u);
    EXPECT_EQ(cache.size(), 1u);
    EXPECT_TRUE(cache.has_commitment(kLlmq400_60.type, c));
}
