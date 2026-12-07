// SPDX-License-Identifier: AGPL-3.0-or-later
/// G4 isdlock intake — acquire -> BLS-verify -> use, all fail-closed.
///
/// The four claims this suite pins, in dependency order:
///
///   1. WIRE. `isdlock` is registered in the p2p::Handler type list and its
///      codec decodes the dashd InstantSendLock wire layout byte-exactly
///      (KAT: hand-assembled golden bytes, independent of the codec). A
///      message absent from the registry dies silently at DEBUG — the exact
///      DIP-24 qrinfo failure mode (#1077) — so registry membership gets its
///      own RED-able test, same as test_dash_qrinfo_wire.cpp.
///
///   2. VERIFY (selection half). requestId = SHA256d("islock" || inputs)
///      matches an INDEPENDENTLY computed digest (python hashlib, not this
///      codebase), and the rotated signer-index derivation reproduces dashd's
///      SelectQuorumForSigning rotated arm (llmq/quorumsman.cpp:699-717)
///      including its (64 - n - 1) shift quirk. Cycle-keyed candidate
///      filtering fails closed on every uncertainty.
///
///   3. USE (G4 red/green). Feeding one verified isdlock through the REAL
///      production path (CoinStateMaintainer::on_new_isdlock -> on_islock ->
///      Mempool::add_islock) EXCLUDES a conflicting tx from the selected
///      template and KEEPS a non-conflicting one. The same suite asserts the
///      no-feed baseline INCLUDES the conflicting tx — that assertion is what
///      goes RED when the feed lands and the guard fires, and it is what the
///      feed-half was proven against (observed red with the feed lines
///      commented out; see the PR's result matrix).
///
///   4. FAIL-CLOSED (BLS half, gated on C2POOL_DASH_BLS). A real
///      threshold-signed isdlock verifies end-to-end; a one-bit-tampered
///      signature is REJECTED and add_islock is never called; no verifier
///      registered means nothing is ever adopted.

#include <gtest/gtest.h>

#include <impl/dash/coin/p2p_messages.hpp>
#include <impl/dash/coin/islock_verify.hpp>
#include <impl/dash/coin/coin_state_maintainer.hpp>
#include <impl/dash/coin/node_coin_state.hpp>
#include <impl/dash/coin/mempool.hpp>
#include <impl/dash/coin/utxo_lane.hpp>
#include <impl/dash/coin/quorum_manager.hpp>
#include <impl/dash/coin/vendor/bls_verify.hpp>
#include <impl/dash/coin/islock_store.hpp>
#include <impl/dash/coin/islock_persist.hpp>
#include <impl/dash/coin/locked_tx_request.hpp>
#include <impl/dash/coin/p2p_client.hpp>
#include <impl/dash/config.hpp>

#include <core/netaddress.hpp>
#include <core/uint256.hpp>
#include <btclibs/util/strencodings.h>   // ParseHexBytes (wire-magic bytes)
#include <core/pack.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using dash::coin::CoinStateMaintainer;
using dash::coin::NodeCoinState;
using dash::coin::Mempool;
using dash::coin::MutableTransaction;
using dash::coin::UtxoLane;
using dash::coin::dash_txid;
using dash::coin::LlmqParamsView;
using dash::coin::LlmqNetwork;
using dash::coin::islock::RotatedQuorumCandidate;
using dash::coin::islock::gen_islock_request_id;
using dash::coin::islock::rotated_signer_index;
using dash::coin::islock::select_rotated_quorum;
using dash::coin::islock::build_islock_sign_target;
using dash::coin::islock::islock_params;
using dash::coin::islock::IslockVerifyResult;
using ::bitcoin_family::coin::TxIn;
using ::bitcoin_family::coin::TxOut;

namespace {

// ─── byte helpers ────────────────────────────────────────────────────────────

std::vector<uint8_t> unhex(const std::string& s)
{
    std::vector<uint8_t> o;
    o.reserve(s.size() / 2);
    for (size_t i = 0; i + 1 < s.size(); i += 2)
        o.push_back(static_cast<uint8_t>(std::stoul(s.substr(i, 2), nullptr, 16)));
    return o;
}

/// uint256 whose RAW WIRE BYTES are 32 consecutive values starting at `base`.
uint256 raw256(uint8_t base)
{
    uint256 h;
    for (size_t i = 0; i < 32; ++i)
        h.data()[i] = static_cast<uint8_t>(base + i);
    return h;
}

/// uint256 from little-endian wire hex.
uint256 u256_le(const std::string& le_hex) { return uint256(unhex(le_hex)); }

const LlmqParamsView& p60_75() { return *islock_params(LlmqNetwork::Mainnet); }

// The fixed synthetic lock this suite reuses:
//   inputs = [ (txid bytes 00..1f, vout 7) ], txid = bytes 22..41,
//   cycleHash arbitrary, sig = 96 x 0xab.
std::vector<std::pair<uint256, uint32_t>> kat_inputs()
{
    return {{raw256(0x00), 7u}};
}

// ── INDEPENDENT digests (python hashlib over the hand-assembled preimage,
//    NOT this codebase). Preimage for kat_inputs():
//      06 "islock" 01 <32B txid 00..1f> <07 00 00 00>
//    = 0669736c6f636b01000102...1f07000000
const char* kExpectRequestIdLe =
    "a6ffa135a6a6d7a1e1b5bebf8539fa2587ce4a0af67d2c2cc9cd2e7b81b8d14f";
// Two-input variant (second outpoint: txid bytes 20..3f, vout 0xffffffff):
const char* kExpectRequestId2Le =
    "1b99869c3b93277f4b3aa9a43de6deb0648028a8e97640637a55724ca0bd1c64";
// Signer indices dashd's rotated arm derives from those requestIds
// (n=5, b=GetUint64(3), signer=((1<<5)-1)&(b>>58)) — computed by hand:
//   b  = 0x4fd1b8817b2ecdc9 -> top-6 bits 010011 -> & 0x1f = 19
//   b2 = 0x641cbda04c72557a -> top-6 bits 011001 -> & 0x1f = 25
constexpr uint64_t kExpectSigner  = 19;
constexpr uint64_t kExpectSigner2 = 25;

// ─── wire fixtures ───────────────────────────────────────────────────────────

/// Hand-assemble the golden isdlock wire bytes for kat_inputs() —
/// independently of the codec under test, straight from the dashd layout
/// (instantsend/lock.h SERIALIZE_METHODS):
///   u8 version || CompactSize(#inputs) || (32B txid, u32LE vout)* ||
///   32B txid || 32B cycleHash || 96B sig
std::vector<unsigned char> golden_isdlock_bytes(uint8_t version = 1)
{
    std::vector<unsigned char> w;
    w.push_back(version);
    w.push_back(0x01);                                   // CompactSize(1)
    for (size_t i = 0; i < 32; ++i) w.push_back(static_cast<unsigned char>(i));
    w.push_back(0x07); w.push_back(0); w.push_back(0); w.push_back(0);
    for (size_t i = 0; i < 32; ++i) w.push_back(static_cast<unsigned char>(0x22 + i));
    for (size_t i = 0; i < 32; ++i) w.push_back(static_cast<unsigned char>(0x33 + i));
    for (size_t i = 0; i < 96; ++i) w.push_back(0xab);
    return w;
}

/// Deliver `payload` to the coin p2p Handler exactly as the socket read loop
/// does (mirrors test_dash_qrinfo_wire.cpp): as a RawMessage carrying only a
/// command string and opaque bytes. Throws whatever parse() throws.
dash::coin::p2p::Handler::result_t deliver(const std::string& command,
                                           const std::vector<unsigned char>& payload)
{
    auto raw = std::make_unique<RawMessage>(command, PackStream(payload));
    dash::coin::p2p::Handler handler;
    return handler.parse(raw);
}

/// std::visit + requires, NOT std::get_if — keeps this file compilable on a
/// tree WITHOUT isdlock registered, so a removed registry entry fails as a
/// legible RED test (parse() throw), not a build break.
std::string parsed_command(const dash::coin::p2p::Handler::result_t& r)
{
    return std::visit([](const auto& m) {
        return m ? m->m_command : std::string{};
    }, r);
}

std::optional<uint256> parsed_isdlock_txid(const dash::coin::p2p::Handler::result_t& r)
{
    return std::visit([](const auto& m) -> std::optional<uint256> {
        if constexpr (requires { m->m_cycle_hash; m->m_txid; }) {
            if (m) return m->m_txid;
        }
        return std::nullopt;
    }, r);
}

// ─── mempool fixtures (mirror test_dash_mempool.cpp) ─────────────────────────

uint256 mint_hash(uint32_t seed)
{
    MutableTransaction t;
    t.version = 1;
    t.type = 0;
    t.locktime = 0x51000000u ^ seed;
    auto ps = ::pack(t);
    return ::Hash(ps.get_span());
}

TxIn make_input(const uint256& prev_hash, uint32_t prev_index)
{
    TxIn in;
    in.prevout.hash = prev_hash;
    in.prevout.index = prev_index;
    in.sequence = 0xffffffffu;
    return in;
}

TxOut make_output(int64_t value)
{
    TxOut out;
    out.value = value;
    return out;
}

MutableTransaction make_spend(const uint256& prev_hash, uint32_t prev_index,
                              int64_t out_value, uint32_t salt = 0)
{
    MutableTransaction tx;
    tx.version = 1;
    tx.type = 0;
    tx.locktime = salt;
    tx.vin.push_back(make_input(prev_hash, prev_index));
    tx.vout.push_back(make_output(out_value));
    return tx;
}

MutableTransaction make_coinbase(std::vector<int64_t> values, uint32_t salt)
{
    MutableTransaction tx;
    tx.version = 1;
    tx.type = 0;
    tx.locktime = 0x0cb00000u ^ salt;
    for (int64_t v : values) tx.vout.push_back(make_output(v));
    return tx;
}

dash::coin::BlockType make_block(std::vector<MutableTransaction> txs, uint32_t salt)
{
    dash::coin::BlockType b;
    b.m_nonce = salt;
    b.m_previous_block = mint_hash(0xb10c0000u ^ salt);
    b.m_txs = std::move(txs);
    return b;
}

/// Whether `txid` is in the selected template.
bool selected_contains(Mempool& mp, const uint256& txid)
{
    auto [sel, fees] = mp.get_sorted_txs_with_fees(1u << 20);
    for (const auto& e : sel)
        if (dash_txid(e.tx) == txid) return true;
    return false;
}

} // namespace

// ═══ 1. WIRE ═════════════════════════════════════════════════════════════════

// Registry membership: a message type absent from p2p::Handler is not merely
// unhandled — parse() throws and CoinClient::handle drops the payload at
// DEBUG. This test is the gate that keeps isdlock out of that failure mode.
TEST(DashIsdlockWire, HandlerRegistryDispatchesIsdlock)
{
    dash::coin::p2p::Handler::result_t res;
    ASSERT_NO_THROW(res = deliver("isdlock", golden_isdlock_bytes()))
        << "isdlock is missing from the p2p::Handler type list — every "
           "isdlock reply to our own getdata would be discarded at DEBUG "
           "(the DIP-24 qrinfo silent-drop failure mode, #1077)";
    EXPECT_EQ(parsed_command(res), "isdlock");
    auto txid = parsed_isdlock_txid(res);
    ASSERT_TRUE(txid.has_value());
    EXPECT_EQ(*txid, raw256(0x22));
}

// Codec KAT: golden bytes (hand-assembled from the dashd wire layout, not
// produced by the codec) decode to the expected fields AND re-encode
// byte-exactly.
TEST(DashIsdlockWire, CodecDecodesGoldenBytesAndRoundtrips)
{
    const auto golden = golden_isdlock_bytes();

    PackStream in{golden};
    dash::coin::p2p::message_isdlock msg;
    ASSERT_NO_THROW(in >> msg);

    EXPECT_EQ(msg.m_version, 1u);
    ASSERT_EQ(msg.m_inputs.size(), 1u);
    EXPECT_EQ(msg.m_inputs[0].hash, raw256(0x00));
    EXPECT_EQ(msg.m_inputs[0].index, 7u);
    EXPECT_EQ(msg.m_txid, raw256(0x22));
    EXPECT_EQ(msg.m_cycle_hash, raw256(0x33));
    ASSERT_EQ(msg.m_sig.size(), 96u);
    for (auto b : msg.m_sig) EXPECT_EQ(b, 0xab);

    auto out = ::pack(msg);
    auto sp = out.get_span();
    ASSERT_EQ(sp.size(), golden.size());
    EXPECT_EQ(0, std::memcmp(sp.data(), golden.data(), golden.size()))
        << "re-encode must be byte-identical to the golden wire bytes";
}

// Structural bounds: zero inputs is a decodable-but-refused shape (handler
// refusal, not stream error) — but an inputs count over dashd's MAX_INPUTS
// must refuse at decode, before any allocation of attacker-priced size.
TEST(DashIsdlockWire, DecodeRejectsOversizedInputsVector)
{
    // CompactSize(0xFE + LE32) claiming 2^24 inputs, then nothing.
    std::vector<unsigned char> w;
    w.push_back(1);
    w.push_back(0xfe);
    w.push_back(0); w.push_back(0); w.push_back(0); w.push_back(0x01); // 16777216
    PackStream in{w};
    dash::coin::p2p::message_isdlock msg;
    EXPECT_THROW(in >> msg, std::exception)
        << "an inputs count over MAX_ISDLOCK_INPUTS must be refused at decode";
}

// The inv-type predicate admits isdlock (type 31); the runtime flag gating
// happens at the p2p_client pull site, which is exercised by the flag-OFF
// handler test below and by soak — the PREDICATE must include the type or
// the lane is structurally dark (the pre-#1071 clsig failure).
TEST(DashIsdlockWire, InvTypePredicateAdmitsIsdlock)
{
    using dash::coin::p2p::inv_type_is_pulled;
    using dash::coin::p2p::inventory_type;
    EXPECT_TRUE(inv_type_is_pulled(inventory_type::isdlock));
    EXPECT_EQ(static_cast<uint32_t>(inventory_type::isdlock), 31u)
        << "MSG_ISDLOCK is 31 (dashcore protocol.h:524)";
}

// ═══ 2. VERIFY — selection half (no BLS backend needed) ══════════════════════

TEST(DashIslockVerify, RequestIdMatchesIndependentDigest)
{
    // Single input — digest computed OUTSIDE this codebase (python hashlib
    // over the hand-assembled preimage; see the constants block above).
    EXPECT_EQ(gen_islock_request_id(kat_inputs()), u256_le(kExpectRequestIdLe));

    // Two inputs, max index — order matters and the index is LE.
    std::vector<std::pair<uint256, uint32_t>> two = {
        {raw256(0x00), 7u}, {raw256(0x20), 0xffffffffu}};
    EXPECT_EQ(gen_islock_request_id(two), u256_le(kExpectRequestId2Le));
}

TEST(DashIslockVerify, RotatedSignerIndexMatchesDashdArm)
{
    // The hand-derived indices for the two KAT requestIds.
    EXPECT_EQ(rotated_signer_index(p60_75(), u256_le(kExpectRequestIdLe)),
              kExpectSigner);
    EXPECT_EQ(rotated_signer_index(p60_75(), u256_le(kExpectRequestId2Le)),
              kExpectSigner2);

    // Structural pins of the upstream quirk (quorumsman.cpp:700-704):
    // b = GetUint64(3) = LE64 of wire bytes 24..31; signer = (b >> 58) & 0x1f.
    // All-FF: (0xffff... >> 58) & 0x1f = 0x1f = 31.
    uint256 ff; for (int i = 24; i < 32; ++i) ff.data()[i] = 0xff;
    EXPECT_EQ(rotated_signer_index(p60_75(), ff), 31u);
    // Only the TOP bit set: b = 0x8000...; >>58 = 0x20; & 0x1f = 0 — the top
    // bit is DISCARDED by upstream's (64 - n - 1) shift. Do not "fix" this.
    uint256 top; top.data()[31] = 0x80;
    EXPECT_EQ(rotated_signer_index(p60_75(), top), 0u);
    // Bit 58 alone: b = 0x0400...; >>58 = 1.
    uint256 one; one.data()[31] = 0x04;
    EXPECT_EQ(rotated_signer_index(p60_75(), one), 1u);
}

namespace {

/// A synthetic cycle of rotated candidates: base_height = cycle + index
/// (the rotated-commitment invariant dashd's CFinalCommitment::Verify
/// enforces, commitment.cpp:52). Public keys are DISTINCT per index so a
/// selection mistake cannot silently verify.
std::vector<RotatedQuorumCandidate> synthetic_cycle(uint32_t cycle_height,
                                                    uint8_t key_salt)
{
    std::vector<RotatedQuorumCandidate> v;
    for (uint16_t qi = 0; qi < 32; ++qi) {
        RotatedQuorumCandidate c;
        c.quorum_hash  = mint_hash(cycle_height + qi);
        c.base_height  = cycle_height + qi;
        c.quorum_index = qi;
        for (size_t i = 0; i < c.quorum_public_key.size(); ++i)
            c.quorum_public_key[i] =
                static_cast<uint8_t>(key_salt ^ (qi * 7) ^ i);
        v.push_back(c);
    }
    return v;
}

} // namespace

TEST(DashIslockVerify, SelectionPicksDesignatedIndexWithinCycle)
{
    constexpr uint32_t kCycle = 288 * 8000;   // a dkgInterval boundary
    const uint256 rid = gen_islock_request_id(kat_inputs());

    // Two full cycles present — selection must stay inside the NAMED one.
    auto cands = synthetic_cycle(kCycle, /*key_salt=*/0x10);
    auto prev  = synthetic_cycle(kCycle - 288, /*key_salt=*/0x90);
    cands.insert(cands.end(), prev.begin(), prev.end());

    auto q = select_rotated_quorum(p60_75(), cands, kCycle, rid);
    ASSERT_TRUE(q.has_value());
    EXPECT_EQ(q->quorum_index, kExpectSigner);
    EXPECT_EQ(q->base_height, kCycle + kExpectSigner);
    EXPECT_EQ(q->quorum_hash, mint_hash(kCycle + kExpectSigner));

    // The PREVIOUS cycle resolves to ITS OWN index-19 quorum.
    auto qp = select_rotated_quorum(p60_75(), cands, kCycle - 288, rid);
    ASSERT_TRUE(qp.has_value());
    EXPECT_EQ(qp->base_height, kCycle - 288 + kExpectSigner);
    EXPECT_NE(qp->quorum_hash, q->quorum_hash);

    // Only the designated quorum of the cycle held (others missing, e.g. one
    // index stayed on this cycle after a failed DKG while the rest rotated
    // out): still selected. Upstream's `signer > quorums.size()` guard is
    // taken against the full signing list, never against what we hold.
    std::vector<RotatedQuorumCandidate> only;
    for (const auto& c : synthetic_cycle(kCycle, 0x10))
        if (c.quorum_index == kExpectSigner) only.push_back(c);
    ASSERT_EQ(only.size(), 1u);
    auto q1 = select_rotated_quorum(p60_75(), only, kCycle, rid);
    ASSERT_TRUE(q1.has_value()) << "a held designated quorum refused because the held subset is small";
    EXPECT_EQ(q1->quorum_index, kExpectSigner);
}

TEST(DashIslockVerify, SelectionFailsClosedOnEveryUncertainty)
{
    constexpr uint32_t kCycle = 288 * 8000;
    const uint256 rid = gen_islock_request_id(kat_inputs());
    auto cands = synthetic_cycle(kCycle, 0x10);

    // (a) cycle height not a dkgInterval boundary => nullopt.
    EXPECT_FALSE(select_rotated_quorum(p60_75(), cands, kCycle + 1, rid).has_value());
    // (b) a cycle we hold no candidates for => nullopt.
    EXPECT_FALSE(select_rotated_quorum(p60_75(), cands, kCycle + 288, rid).has_value());
    // (c) the DESIGNATED index missing from an otherwise-full cycle => nullopt
    //     (dashd would fall back to the previous cycle's commitment for that
    //     index; we cannot see mined-until from the active set, so refuse).
    auto missing = cands;
    missing.erase(std::remove_if(missing.begin(), missing.end(),
                                 [](const RotatedQuorumCandidate& c) {
                                     return c.quorum_index == kExpectSigner;
                                 }),
                  missing.end());
    EXPECT_FALSE(select_rotated_quorum(p60_75(), missing, kCycle, rid).has_value());
    // (d) empty inputs / null txid at the target builder => nullopt.
    EXPECT_FALSE(build_islock_sign_target(p60_75(), cands, kCycle, {}, raw256(0x22))
                     .has_value());
    EXPECT_FALSE(build_islock_sign_target(p60_75(), cands, kCycle, kat_inputs(),
                                          uint256{})
                     .has_value());
    // (e) a NON-rotated params view => nullopt (this selector is the rotated
    //     arm only; the score-sort arm lives in chainlock_verify.hpp).
    EXPECT_FALSE(select_rotated_quorum(dash::coin::kLlmq400_60, cands, kCycle, rid)
                     .has_value());
}

// ═══ Retained quorums — locks signed by the previous rotation cycle ══════════
//
// A lock names its signing quorum's own cycle, and for a few blocks after a
// rotation the network still signs with the previous cycle; Dash Core resolves
// the lock's own cycle (net_instantsend.cpp:136-145) and accepts it. Our
// active set drops that cycle at the rotation diff, so every such lock was
// refused (mainnet 11-20: the 8 blocks after each rotation). These pin the
// retained set and the active-then-retained selection, with a stub in place
// of the BLS check.

using dash::coin::QuorumManager;
using dash::coin::islock::IslockVerifyPass;
using dash::coin::islock::RotatedQuorumCandidate;
using dash::coin::islock::verify_islock_two_pass;
using dash::coin::islock::previous_cycle_max_age;

namespace {

uint256 qhash(uint8_t tag, uint8_t index)
{
    uint256 h;
    h.data()[0] = tag;
    h.data()[1] = index;
    h.data()[31] = 0x5a;
    return h;
}

dash::coin::vendor::CFinalCommitment commit(uint8_t type, uint8_t tag, uint8_t index)
{
    dash::coin::vendor::CFinalCommitment c;
    c.llmqType = type;
    c.quorumHash = qhash(tag, index);
    c.quorumIndex = index;
    c.quorumPublicKey[0] = tag;
    c.quorumPublicKey[1] = index;
    return c;
}

// A full rotated cycle: 32 quorums at base cycle_height + i, index i, and a
// pubkey that names the cycle (byte 0) and the index (byte 1).
std::vector<RotatedQuorumCandidate> cycle(uint8_t tag, uint32_t cycle_height)
{
    std::vector<RotatedQuorumCandidate> out;
    for (uint8_t i = 0; i < 32; ++i) {
        RotatedQuorumCandidate c;
        c.quorum_hash = qhash(tag, i);
        c.base_height = cycle_height + i;
        c.quorum_index = i;
        c.quorum_public_key[0] = tag;
        c.quorum_public_key[1] = i;
        out.push_back(c);
    }
    return out;
}

} // namespace

TEST(DashIsdlockPass2, QuorumManagerRetainsRecentlyRetiredQuorumsPerType)
{
    QuorumManager q;
    constexpr uint8_t kIs = 103;   // the rotated type's byte value is irrelevant here
    constexpr uint8_t kCl = 104;
    auto rotate = [&](uint8_t from, uint8_t to, uint8_t first, uint8_t last) {
        dash::coin::vendor::QuorumTail t;
        for (uint8_t i = first; i <= last; ++i) {
            t.deletedQuorums.emplace_back(kIs, qhash(from, i));
            t.newQuorums.push_back(commit(kIs, to, i));
        }
        q.apply(t);
    };
    auto retired_of = [&](uint8_t tag) {
        size_t n = 0;
        for (const auto& e : q.retired_entries())
            n += (e.key.llmqType == kIs && e.key.quorumHash.data()[0] == tag);
        return n;
    };

    dash::coin::vendor::QuorumTail t;
    for (uint8_t i = 0; i < 32; ++i) t.newQuorums.push_back(commit(kIs, 0xA0, i));
    t.newQuorums.push_back(commit(kCl, 0xC0, 0));
    q.apply(t);
    EXPECT_TRUE(q.retired_entries().empty());

    // Rotation A -> B delivered in TWO diffs (31, then a late 1): the whole
    // previous cycle is retained, not just the last diff's part.
    rotate(0xA0, 0xB0, 0, 30);
    rotate(0xA0, 0xB0, 31, 31);
    EXPECT_EQ(retired_of(0xA0), 32u) << "a split rotation lost part of the previous cycle";
    EXPECT_EQ(q.active_count(), 33u) << "retired entries are not in the active set";

    // Another type retiring does not touch the rotated type.
    dash::coin::vendor::QuorumTail r2;
    r2.deletedQuorums.emplace_back(kCl, qhash(0xC0, 0));
    q.apply(r2);
    EXPECT_EQ(retired_of(0xA0), 32u);
    EXPECT_EQ(q.retired_entries().size(), 33u);

    // B -> D: both A and B retained (two cycles = the per-type cap of 64).
    rotate(0xB0, 0xD0, 0, 31);
    EXPECT_EQ(retired_of(0xA0), 32u);
    EXPECT_EQ(retired_of(0xB0), 32u);

    // D -> E: the oldest cycle (A) leaves; B and D stay.
    rotate(0xD0, 0xE0, 0, 31);
    EXPECT_EQ(retired_of(0xA0), 0u) << "the per-type cap must drop the oldest cycle";
    EXPECT_EQ(retired_of(0xB0), 32u);
    EXPECT_EQ(retired_of(0xD0), 32u);

    // A retired quorum that comes back is active again, not retired.
    dash::coin::vendor::QuorumTail r4;
    r4.newQuorums.push_back(commit(kIs, 0xB0, 1));
    q.apply(r4);
    for (const auto& e : q.retired_entries())
        EXPECT_FALSE(e.key == (QuorumManager::ActiveKey{kIs, qhash(0xB0, 1)}));
    EXPECT_EQ(retired_of(0xB0), 31u);

    // A wipe and a warm load both empty the retained set.
    q.clear();
    EXPECT_TRUE(q.retired_entries().empty());
    q.apply(t);
    rotate(0xA0, 0xB0, 0, 31);
    ASSERT_FALSE(q.retired_entries().empty());
    q.replace_state({}, {});
    EXPECT_TRUE(q.retired_entries().empty());
}

// The reorg wipe keeps the retained set and retires the wiped active entries;
// the cold resync's full snapshot brings the current cycle back to the active
// set and out of the retained one, leaving the previous cycle retained.
TEST(DashIsdlockPass2, ReorgWipeKeepsTheRetainedSetThroughTheSnapshot)
{
    QuorumManager q;
    constexpr uint8_t kIs = 103;
    auto retired_of = [&](uint8_t tag) {
        size_t n = 0;
        for (const auto& e : q.retired_entries())
            n += (e.key.llmqType == kIs && e.key.quorumHash.data()[0] == tag);
        return n;
    };
    dash::coin::vendor::QuorumTail a;
    for (uint8_t i = 0; i < 32; ++i) a.newQuorums.push_back(commit(kIs, 0xA0, i));
    q.apply(a);
    dash::coin::vendor::QuorumTail rot;
    for (uint8_t i = 0; i < 32; ++i) {
        rot.deletedQuorums.emplace_back(kIs, qhash(0xA0, i));
        rot.newQuorums.push_back(commit(kIs, 0xB0, i));
    }
    q.apply(rot);
    ASSERT_EQ(retired_of(0xA0), 32u);
    const uint64_t seq = q.fold_seq();

    q.clear_for_reorg();
    EXPECT_EQ(q.active_count(), 0u) << "the wipe empties the active set";
    EXPECT_GT(q.fold_seq(), seq) << "the wipe mutates the active set";
    EXPECT_EQ(retired_of(0xA0), 32u) << "the previous cycle must survive the wipe";
    EXPECT_EQ(retired_of(0xB0), 32u) << "the wiped active cycle is retained too";

    // The snapshot path wipes again before applying a ZERO-base diff.
    q.clear_for_reorg();
    dash::coin::vendor::QuorumTail snap;
    for (uint8_t i = 0; i < 32; ++i) snap.newQuorums.push_back(commit(kIs, 0xB0, i));
    q.apply(snap);
    EXPECT_EQ(q.active_count(), 32u);
    EXPECT_EQ(retired_of(0xB0), 0u) << "a quorum back in the active set is not retained";
    EXPECT_EQ(retired_of(0xA0), 32u);
}

TEST(DashIsdlockPass2, TwoPassSelectsThePreviousCycleOnlyWhenTheLockNamesIt)
{
    const auto* p = islock_params(LlmqNetwork::Mainnet);
    ASSERT_NE(p, nullptr);
    const uint32_t I = p->dkg_interval;
    const uint32_t prev_cycle = I * 9000;          // the retired cycle
    const uint32_t cur_cycle  = I * 9001;          // the active cycle
    const uint32_t tip        = cur_cycle + 40;    // a few blocks after the rotation
    const auto active   = cycle(0xB0, cur_cycle);
    const auto previous = cycle(0xA0, prev_cycle);
    const std::vector<std::pair<uint256, uint32_t>> inputs{{raw256(0x10), 1u}};
    const uint256 txid = raw256(0x20);

    // The stub "BLS check" passes for the quorum of the expected cycle only
    // (pubkey byte 0 names the cycle), and counts how often it runs.
    int calls = 0;
    auto signed_by = [&](uint8_t tag) {
        return [&calls, tag](const auto& pubkey, const uint256&) {
            ++calls;
            return pubkey[0] == tag;
        };
    };

    // A lock signed by the current cycle: pass 1.
    calls = 0;
    EXPECT_EQ(verify_islock_two_pass(*p, active, previous, tip, cur_cycle, inputs, txid, signed_by(0xB0)),
              IslockVerifyPass::Active);
    EXPECT_EQ(calls, 1);

    // A lock signed by the previous cycle: refused by pass 1 (no quorum of
    // that cycle in the active set, so no BLS work), accepted by pass 2.
    calls = 0;
    EXPECT_EQ(verify_islock_two_pass(*p, active, previous, tip, prev_cycle, inputs, txid, signed_by(0xA0)),
              IslockVerifyPass::Previous);
    EXPECT_EQ(calls, 1) << "pass 2 must not add a second BLS check for the same lock";

    // Without the retained set (master): the same lock is refused.
    calls = 0;
    EXPECT_EQ(verify_islock_two_pass(*p, active, {}, tip, prev_cycle, inputs, txid, signed_by(0xA0)),
              IslockVerifyPass::None);
    EXPECT_EQ(calls, 0);

    // A bad signature naming either cycle: refused, one BLS check at most.
    calls = 0;
    EXPECT_EQ(verify_islock_two_pass(*p, active, previous, tip, cur_cycle, inputs, txid, signed_by(0xEE)),
              IslockVerifyPass::None);
    EXPECT_EQ(calls, 1);
    calls = 0;
    EXPECT_EQ(verify_islock_two_pass(*p, active, previous, tip, prev_cycle, inputs, txid, signed_by(0xEE)),
              IslockVerifyPass::None);
    EXPECT_EQ(calls, 1);

    // A cycle in neither set: refused with no BLS work.
    calls = 0;
    EXPECT_EQ(verify_islock_two_pass(*p, active, previous, tip, I * 8000, inputs, txid, signed_by(0xA0)),
              IslockVerifyPass::None);
    EXPECT_EQ(calls, 0);

    // The retained set ages out: base blocks more than previous_cycle_max_age()
    // below the tip are ignored (a rotation diff that never arrived).
    const uint32_t late_tip = prev_cycle + 31 + previous_cycle_max_age(*p) + 1;
    calls = 0;
    EXPECT_EQ(verify_islock_two_pass(*p, active, previous, late_tip, prev_cycle, inputs, txid, signed_by(0xA0)),
              IslockVerifyPass::None);
    EXPECT_EQ(calls, 0);
}

// The per-type cap holds at a wipe: with two rotated-out cycles already
// retained (the cap of 64), the wipe's retired active cycle pushes out the
// oldest one; the cycle just before the active one stays.
TEST(DashIsdlockPass2, ReorgWipeKeepsThePerTypeCap)
{
    QuorumManager q;
    constexpr uint8_t kIs = 103;
    auto retired_of = [&](uint8_t tag) {
        size_t n = 0;
        for (const auto& e : q.retired_entries())
            n += (e.key.llmqType == kIs && e.key.quorumHash.data()[0] == tag);
        return n;
    };
    auto rotate = [&](uint8_t from, uint8_t to) {
        dash::coin::vendor::QuorumTail t;
        for (uint8_t i = 0; i < 32; ++i) {
            t.deletedQuorums.emplace_back(kIs, qhash(from, i));
            t.newQuorums.push_back(commit(kIs, to, i));
        }
        q.apply(t);
    };
    dash::coin::vendor::QuorumTail a;
    for (uint8_t i = 0; i < 32; ++i) a.newQuorums.push_back(commit(kIs, 0xA0, i));
    q.apply(a);
    rotate(0xA0, 0xB0);
    rotate(0xB0, 0xC0);
    ASSERT_EQ(retired_of(0xA0), 32u);
    ASSERT_EQ(retired_of(0xB0), 32u);

    q.clear_for_reorg();
    EXPECT_EQ(q.retired_entries().size(), 64u) << "the per-type cap must hold at a wipe";
    EXPECT_EQ(retired_of(0xA0), 0u) << "the oldest cycle (N-2) leaves";
    EXPECT_EQ(retired_of(0xB0), 32u) << "the cycle before the active one (N-1) stays";
    EXPECT_EQ(retired_of(0xC0), 32u) << "the wiped active cycle is retained";
}

// The live sequence: a rotation, then within a few blocks a reorg wipe and the
// full-snapshot resync. A lock signed by the previous cycle after the reorg is
// accepted by pass 2; with clear() at the wipe it is refused.
TEST(DashIsdlockPass2, PreviousCycleLockVerifiesAfterAReorgWipeRightAfterARotation)
{
    const auto* p = islock_params(LlmqNetwork::Mainnet);
    ASSERT_NE(p, nullptr);
    const uint8_t T = static_cast<uint8_t>(p->type);
    const uint32_t I = p->dkg_interval;
    const uint32_t prev_cycle = I * 9000;
    const uint32_t cur_cycle  = I * 9001;
    const uint32_t tip        = cur_cycle + 40;
    const std::vector<std::pair<uint256, uint32_t>> inputs{{raw256(0x10), 1u}};
    const uint256 txid = raw256(0x20);
    auto signed_by_prev = [](const auto& pubkey, const uint256&) { return pubkey[0] == 0xA0; };

    // The node's candidate build: base height from the quorum's own cycle.
    auto to_cands = [&](const std::vector<QuorumManager::Entry>& entries) {
        std::vector<RotatedQuorumCandidate> out;
        for (const auto& e : entries) {
            if (e.key.llmqType != T) continue;
            RotatedQuorumCandidate c;
            c.quorum_hash = e.key.quorumHash;
            c.base_height = (e.key.quorumHash.data()[0] == 0xA0 ? prev_cycle : cur_cycle)
                            + e.key.quorumHash.data()[1];
            c.quorum_index = static_cast<uint16_t>(e.commitment.quorumIndex);
            c.quorum_public_key = e.commitment.quorumPublicKey;
            out.push_back(c);
        }
        return out;
    };
    auto run = [&](bool keep_retained) {
        QuorumManager q;
        dash::coin::vendor::QuorumTail a;
        for (uint8_t i = 0; i < 32; ++i) a.newQuorums.push_back(commit(T, 0xA0, i));
        q.apply(a);
        dash::coin::vendor::QuorumTail rot;
        for (uint8_t i = 0; i < 32; ++i) {
            rot.deletedQuorums.emplace_back(T, qhash(0xA0, i));
            rot.newQuorums.push_back(commit(T, 0xB0, i));
        }
        q.apply(rot);
        // The reorg wipe, then the ZERO-base snapshot (which wipes again).
        for (int k = 0; k < 2; ++k) {
            if (keep_retained) q.clear_for_reorg(); else q.clear();
        }
        dash::coin::vendor::QuorumTail snap;
        for (uint8_t i = 0; i < 32; ++i) snap.newQuorums.push_back(commit(T, 0xB0, i));
        q.apply(snap);
        return verify_islock_two_pass(*p, to_cands(q.active_entries()), to_cands(q.retired_entries()),
                                      tip, prev_cycle, inputs, txid, signed_by_prev);
    };
    EXPECT_EQ(run(true), IslockVerifyPass::Previous);
    EXPECT_EQ(run(false), IslockVerifyPass::None) << "clear() at the wipe loses the previous cycle";
}

// ═══ 3. USE — the G4 red/green KAT ════════════════════════════════════════════

// THE KAT. One mempool, two priced txs:
//   X spends outpoint O            (the coinbase's output 0)
//   Y spends a different outpoint  (the coinbase's output 1)
// A verified isdlock arrives claiming O is locked to a DIFFERENT txid.
//
// WITHOUT the feed, the selected template contains BOTH X and Y — asserted
// below as the baseline (this exact assertion pair is what was observed to
// FAIL — RED — when the feed ran and to hold on master where the feed cannot
// run; and conversely the exclusion assertions are RED without the feed).
// WITH the feed through the REAL maintainer path, X is EXCLUDED and Y stays.
TEST(DashIsdlockG4, VerifiedIsdlockExcludesConflictKeepsNonConflict)
{
    NodeCoinState st;
    CoinStateMaintainer m(st);
    Mempool& mp = st.mempool();

    UtxoLane lane;
    ASSERT_TRUE(lane.open(""));          // ephemeral cache-only (synthetic mode)
    lane.attach(mp);

    auto cb = make_coinbase({100'000, 90'000}, /*salt=*/1);
    lane.on_block_connected(make_block({cb}, /*salt=*/1), /*height=*/1);
    const uint256 cb_txid = dash_txid(cb);
    const std::pair<uint256, uint32_t> O{cb_txid, 0u};

    auto X = make_spend(cb_txid, 0, 90'000, /*salt=*/11);   // spends O, fee 10k
    auto Y = make_spend(cb_txid, 1, 80'000, /*salt=*/12);   // no conflict, fee 10k
    ASSERT_TRUE(mp.add_tx(X));
    ASSERT_TRUE(mp.add_tx(Y));
    const uint256 x_txid = dash_txid(X);
    const uint256 y_txid = dash_txid(Y);

    // ── BASELINE (no feed): both selected, map empty. The two X-assertions
    // here are the ones the feed flips — they are the "red without the feed"
    // proof in executable form. ──────────────────────────────────────────────
    EXPECT_EQ(mp.islock_outpoint_count(), 0u);
    ASSERT_TRUE(selected_contains(mp, x_txid))
        << "baseline: without an isdlock the conflicting spend is a normal tx";
    ASSERT_TRUE(selected_contains(mp, y_txid));

    // ── FEED: a VERIFIED isdlock locking O to a txid that is NOT X. Stub
    // verifier == true stands in for the BLS gate (the BLS half has its own
    // suite below); the point here is the USE path is the REAL one:
    // on_new_isdlock -> on_islock -> Mempool::add_islock -> G4 guard. ────────
    const uint256 locked_txid = raw256(0x77);   // the network's winner, != X
    m.set_islock_verify_fn(
        [](const std::vector<std::pair<uint256, uint32_t>>&, const uint256&,
           const uint256&, const std::array<uint8_t, 96>&) { return IslockVerifyResult::Verified; });
    std::array<uint8_t, 96> sig{}; sig.fill(0xab);
    m.on_new_isdlock({O}, locked_txid, raw256(0x33), sig);

    // ── GREEN: X (conflicts with the lock) is OUT — evicted by add_islock's
    // defence 1 AND excluded by the G4 selection guard; Y is UNAFFECTED. ─────
    EXPECT_EQ(mp.islock_outpoint_count(), 1u);
    EXPECT_FALSE(selected_contains(mp, x_txid))
        << "G4: a tx spending an outpoint islocked to a DIFFERENT txid must "
           "not be packed (dashd validation.cpp conflict-tx-lock)";
    EXPECT_TRUE(selected_contains(mp, y_txid))
        << "the guard is exclusion-only: a non-conflicting tx must survive";
}

// The same feed with NO verifier registered, and with a REFUSING verifier:
// nothing is adopted, selection is byte-identical to the baseline.
TEST(DashIsdlockG4, UnverifiedIsdlockChangesNothing)
{
    NodeCoinState st;
    CoinStateMaintainer m(st);
    Mempool& mp = st.mempool();

    UtxoLane lane;
    ASSERT_TRUE(lane.open(""));
    lane.attach(mp);
    auto cb = make_coinbase({100'000}, /*salt=*/2);
    lane.on_block_connected(make_block({cb}, /*salt=*/2), /*height=*/1);
    auto X = make_spend(dash_txid(cb), 0, 90'000, /*salt=*/21);
    ASSERT_TRUE(mp.add_tx(X));
    const uint256 x_txid = dash_txid(X);
    std::array<uint8_t, 96> sig{}; sig.fill(0xab);

    // (a) no verifier registered => fail closed, adopt nothing.
    m.on_new_isdlock({{dash_txid(cb), 0u}}, raw256(0x77), raw256(0x33), sig);
    EXPECT_EQ(mp.islock_outpoint_count(), 0u);
    EXPECT_TRUE(selected_contains(mp, x_txid));

    // (b) verifier REFUSES => same.
    m.set_islock_verify_fn(
        [](const std::vector<std::pair<uint256, uint32_t>>&, const uint256&,
           const uint256&, const std::array<uint8_t, 96>&) { return IslockVerifyResult::BadSignature; });
    m.on_new_isdlock({{dash_txid(cb), 0u}}, raw256(0x77), raw256(0x33), sig);
    EXPECT_EQ(mp.islock_outpoint_count(), 0u)
        << "a refused isdlock must leave the map EXACTLY as it was";
    EXPECT_TRUE(selected_contains(mp, x_txid));
}

// ═══ N2 — a lock that arrives while a template carrying the conflict is served ═
//
// Dash Core v24.0.2 rejects a block whose tx conflicts with a known islock
// unless that block is already ChainLocked (validation.cpp:2811-2829,
// conflict-tx-lock). Eviction and the G4 guard above only shape the NEXT
// template; a body built before the lock arrived still carries the tx. These
// pin the three pieces that act on such a body: the pure body scan, the
// verified-only map + sink (a forged relay-lane lock must drive neither), and
// the once-per-second coalescer behind the forced refresh.

using dash::coin::IslockRefreshCoalescer;
using dash::coin::body_conflicts_with_lock;
using dash::coin::Transaction;

TEST(DashIsdlockN2, BodyScanNamesTheConflictingTxAndTheLock)
{
    auto cb = make_coinbase({100'000, 90'000}, /*salt=*/3);
    const uint256 cbid = dash_txid(cb);
    const auto A = make_spend(cbid, 0, 90'000, /*salt=*/31);
    const auto Z = make_spend(cbid, 1, 80'000, /*salt=*/32);
    const uint256 a = dash_txid(A);
    const uint256 z = dash_txid(Z);
    const std::vector<Transaction> body{Transaction(Z), Transaction(A)};
    const std::vector<uint256> ids{z, a};
    const std::vector<std::pair<uint256, uint32_t>> lockO{{cbid, 0u}};

    // O locked to another txid: A (index 1) is the conflict.
    const auto c = body_conflicts_with_lock(body, ids, raw256(0x77), lockO);
    ASSERT_TRUE(c.has_value());
    EXPECT_EQ(c->index, 1u);
    EXPECT_EQ(c->txid, a);
    EXPECT_EQ(c->locked_txid, raw256(0x77));
    EXPECT_EQ(c->outpoint, lockO[0]);

    // O locked to A itself: A IS the locked tx, nothing to do.
    EXPECT_FALSE(body_conflicts_with_lock(body, ids, a, lockO).has_value());

    // Ids not lined up with the body: computed, same verdicts.
    const auto c2 = body_conflicts_with_lock(body, {}, raw256(0x77), lockO);
    ASSERT_TRUE(c2.has_value());
    EXPECT_EQ(c2->txid, a);
    EXPECT_FALSE(body_conflicts_with_lock(body, {}, a, lockO).has_value());

    // A lock on an outpoint the body does not spend: no conflict.
    EXPECT_FALSE(body_conflicts_with_lock(body, ids, raw256(0x77),
                                          {{raw256(0x99), 0u}}).has_value());
}

TEST(DashIsdlockN2, OnlyTheVerifiedLaneArmsTheBeltAndTheRefreshSink)
{
    NodeCoinState st;
    CoinStateMaintainer m(st);
    Mempool& mp = st.mempool();

    UtxoLane lane;
    ASSERT_TRUE(lane.open(""));
    lane.attach(mp);
    auto cb = make_coinbase({100'000, 90'000}, /*salt=*/4);
    lane.on_block_connected(make_block({cb}, /*salt=*/4), /*height=*/1);
    const uint256 cbid = dash_txid(cb);
    const std::pair<uint256, uint32_t> O{cbid, 0u};
    const auto A = make_spend(cbid, 0, 90'000, /*salt=*/41);
    const uint256 a = dash_txid(A);

    // The template being served was built before any lock: it carries A.
    const std::vector<Transaction> served{Transaction(A)};
    const std::vector<uint256> served_ids{a};

    int sink_calls = 0;
    uint256 sink_txid;
    std::vector<std::pair<uint256, uint32_t>> sink_inputs;
    m.set_on_verified_islock(
        [&](const uint256& t, const std::vector<std::pair<uint256, uint32_t>>& in) {
            ++sink_calls;
            sink_txid = t;
            sink_inputs = in;
        });
    std::array<uint8_t, 96> sig{}; sig.fill(0xab);

    // (1) Relay lane (unverified, any peer): the eviction map fills, the
    //     verified map does not, the sink is not called, the belt is quiet.
    m.on_islock(raw256(0x77), {O});
    EXPECT_EQ(mp.islock_outpoint_count(), 1u);
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 0u);
    EXPECT_FALSE(mp.verified_islock_conflict_in(served, served_ids).has_value())
        << "a forged relay-lane lock must not be able to refuse templates";
    EXPECT_EQ(sink_calls, 0)
        << "a forged relay-lane lock must not be able to force clean notifies";

    // (2) BLS verifier refuses: same.
    m.set_islock_verify_fn(
        [](const std::vector<std::pair<uint256, uint32_t>>&, const uint256&,
           const uint256&, const std::array<uint8_t, 96>&) { return IslockVerifyResult::BadSignature; });
    m.on_new_isdlock({O}, raw256(0x77), raw256(0x33), sig);
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 0u);
    EXPECT_EQ(sink_calls, 0);

    // (3) Verified: map + sink (with the lock's own txid and outpoints); the
    //     belt and the sink's served-template check both name A.
    m.set_islock_verify_fn(
        [](const std::vector<std::pair<uint256, uint32_t>>&, const uint256&,
           const uint256&, const std::array<uint8_t, 96>&) { return IslockVerifyResult::Verified; });
    m.on_new_isdlock({O}, raw256(0x77), raw256(0x33), sig);
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 1u);
    ASSERT_EQ(sink_calls, 1);
    EXPECT_EQ(sink_txid, raw256(0x77));
    ASSERT_EQ(sink_inputs.size(), 1u);
    EXPECT_EQ(sink_inputs[0], O);
    const auto c = mp.verified_islock_conflict_in(served, served_ids);
    ASSERT_TRUE(c.has_value());
    EXPECT_EQ(c->txid, a);
    EXPECT_EQ(c->locked_txid, raw256(0x77));
    EXPECT_TRUE(body_conflicts_with_lock(served, served_ids, sink_txid, sink_inputs).has_value());

    // (4) A verified lock on the served tx itself is not a conflict.
    const auto B = make_spend(cbid, 1, 80'000, /*salt=*/42);
    const std::vector<Transaction> served_b{Transaction(B)};
    m.on_new_isdlock({{cbid, 1u}}, dash_txid(B), raw256(0x33), sig);
    EXPECT_FALSE(mp.verified_islock_conflict_in(served_b, {dash_txid(B)}).has_value());

    // (5) The outpoint confirmed in a block: the entry stays until that block
    //     is ChainLocked (Dash Core v24.0.5 lock lifetime; see the
    //     DashIslockLifetime suite below).
    ASSERT_EQ(mp.verified_islock_outpoint_count(), 2u);
    mp.remove_for_block(make_block({make_coinbase({1}, 5), B}, /*salt=*/5));
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 2u)
        << "a block connect does not end a lock; its ChainLock does";
    mp.clear();
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 0u);
}

// The relay lane never overrides an outpoint a VERIFIED lock owns: it does not
// rewrite the entry and does not evict the verified tx. Otherwise selection
// (G4) and the emit belt (verified map) disagree and every freshly built
// template is refused.
TEST(DashIsdlockN2, ARelayLaneLockCannotOverrideAVerifiedOutpoint)
{
    NodeCoinState st;
    CoinStateMaintainer m(st);
    Mempool& mp = st.mempool();
    UtxoLane lane;
    ASSERT_TRUE(lane.open(""));
    lane.attach(mp);
    auto cb = make_coinbase({100'000, 90'000}, /*salt=*/6);
    lane.on_block_connected(make_block({cb}, /*salt=*/6), /*height=*/1);
    const uint256 cbid = dash_txid(cb);
    const std::pair<uint256, uint32_t> O{cbid, 0u};
    const auto A = make_spend(cbid, 0, 90'000, /*salt=*/61);
    const uint256 a = dash_txid(A);
    ASSERT_TRUE(mp.add_tx(A));
    std::array<uint8_t, 96> sig{}; sig.fill(0xab);
    m.set_islock_verify_fn(
        [](const std::vector<std::pair<uint256, uint32_t>>&, const uint256&,
           const uint256&, const std::array<uint8_t, 96>&) { return IslockVerifyResult::Verified; });
    m.on_islock(a, {O});
    m.on_new_isdlock({O}, a, raw256(0x33), sig);
    ASSERT_TRUE(selected_contains(mp, a));

    // A relay-lane lock claiming O for T: A stays (not evicted, still selected).
    const auto T = make_spend(cbid, 0, 80'000, /*salt=*/62);
    const uint256 t = dash_txid(T);
    m.on_islock(t, {O});
    EXPECT_TRUE(selected_contains(mp, a)) << "a relay-lane lock evicted or excluded the verified tx";

    // T itself (if admitted) is never selected: O belongs to the verified A.
    (void)mp.add_tx(T);
    EXPECT_FALSE(selected_contains(mp, t))
        << "selection admitted a tx the emit belt refuses (verified lock on its outpoint)";
}

TEST(DashIsdlockN2, RefreshCoalescerFiresOncePerGapWithOneTrailing)
{
    using C = IslockRefreshCoalescer;
    using std::chrono::milliseconds;
    using std::chrono::seconds;
    C co(seconds(1));
    const auto t0 = C::clock::time_point{} + std::chrono::hours(1);

    EXPECT_EQ(co.on_trigger(t0).act, C::Act::FireNow);
    const auto d = co.on_trigger(t0 + milliseconds(300));
    EXPECT_EQ(d.act, C::Act::ScheduleTrailing);
    EXPECT_TRUE(d.delay == milliseconds(700));
    EXPECT_EQ(co.on_trigger(t0 + milliseconds(500)).act, C::Act::AlreadyPending)
        << "triggers before the trailing refresh are absorbed";
    co.on_trailing_fired(t0 + seconds(1));
    EXPECT_FALSE(co.pending());
    EXPECT_EQ(co.on_trigger(t0 + milliseconds(1500)).act, C::Act::ScheduleTrailing)
        << "the trailing refresh counts as the last fire";
    co.on_trailing_fired(t0 + seconds(2));
    EXPECT_EQ(co.on_trigger(t0 + seconds(3)).act, C::Act::FireNow);
}

// ═══ Revoke on reject — a refused lock keeps no relay-lane effect ════════════
//
// The relay lane applies every isdlock unverified (hold short-circuit, G4
// outpoint exclusion, eviction) before the BLS lane checks it. Dash Core acts
// only on locks it verified, so when the BLS lane refuses a lock its
// relay-lane effects are undone (Mempool::revoke_unverified_islock). The real
// path is driven: on_islock (relay lane) then on_new_isdlock (BLS lane), as the
// isdlock handler does.

namespace {

struct RevokeRig {
    NodeCoinState st;
    CoinStateMaintainer m{st};
    UtxoLane lane;
    uint256 cbid;
    std::array<uint8_t, 96> sig{};
    explicit RevokeRig(uint32_t salt)
    {
        lane.open("");
        lane.attach(st.mempool());
        auto cb = make_coinbase({100'000, 90'000, 80'000, 70'000}, salt);
        lane.on_block_connected(make_block({cb}, salt), /*height=*/1);
        cbid = dash_txid(cb);
        sig.fill(0xab);
    }
    void verifier(bool pass)
    {
        m.set_islock_verify_fn(
            [pass](const std::vector<std::pair<uint256, uint32_t>>&, const uint256&,
                   const uint256&, const std::array<uint8_t, 96>&) {
                return pass ? IslockVerifyResult::Verified : IslockVerifyResult::BadSignature;
            });
    }
    // What the isdlock handler does with one lock: relay lane, then BLS lane.
    void deliver(const uint256& txid, const std::vector<std::pair<uint256, uint32_t>>& in)
    {
        m.on_islock(txid, in);
        m.on_new_isdlock(in, txid, raw256(0x33), sig);
    }
};

} // namespace

TEST(DashIsdlockRevoke, AForgedLockCannotLiftTheHoldOffAYoungTx)
{
    RevokeRig r(7);
    Mempool& mp = r.st.mempool();
    mp.set_instantsend_mining_hold(true);
    // A live feed (an unrelated honest lock) arms the hold.
    r.m.on_islock(raw256(0x44), {{raw256(0x45), 0u}});
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/71);
    ASSERT_TRUE(mp.add_tx(A));
    const uint256 a = dash_txid(A);
    ASSERT_FALSE(selected_contains(mp, a)) << "fixture: a young unlocked tx is held";

    // A forged isdlock(A): the relay lane applies it, the BLS lane refuses it.
    r.verifier(false);
    r.deliver(a, {{r.cbid, 0u}});
    EXPECT_FALSE(mp.islock_txid_known(a)) << "the refused lock must not stay a hold short-circuit";
    EXPECT_FALSE(selected_contains(mp, a))
        << "a refused lock must not lift the 600 s hold";
    // The hold is still ARMED (the revocation did not make the feed look
    // dark): another young unlocked tx is held too.
    const auto Y = make_spend(r.cbid, 3, 60'000, /*salt=*/72);
    ASSERT_TRUE(mp.add_tx(Y));
    EXPECT_FALSE(selected_contains(mp, dash_txid(Y))) << "a revocation disarmed the hold";

    // The same lock, VERIFIED: A is safe to mine at once (dashd IsLocked).
    r.verifier(true);
    r.deliver(a, {{r.cbid, 0u}});
    EXPECT_TRUE(selected_contains(mp, a));

    // A later forged copy naming the verified txid with junk inputs changes nothing.
    r.verifier(false);
    r.deliver(a, {{raw256(0x66), 3u}});
    EXPECT_TRUE(mp.islock_txid_known(a));
    EXPECT_TRUE(selected_contains(mp, a));
}

TEST(DashIsdlockRevoke, AMalformedLockIsNeverApplied)
{
    RevokeRig r(10);
    Mempool& mp = r.st.mempool();
    mp.set_instantsend_mining_hold(true);
    r.m.on_islock(raw256(0x44), {{raw256(0x45), 0u}});   // live feed
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/101);
    ASSERT_TRUE(mp.add_tx(A));
    const uint256 a = dash_txid(A);
    // No inputs: Dash Core's TriviallyValid refuses it; it must not become a
    // hold short-circuit (it never reaches the BLS lane, so nothing revokes it).
    r.m.on_islock(a, {});
    EXPECT_FALSE(mp.islock_txid_known(a));
    EXPECT_FALSE(selected_contains(mp, a));
    // Null txid: no eviction, no exclusion.
    r.m.on_islock(uint256{}, {{r.cbid, 0u}});
    EXPECT_EQ(mp.islock_outpoint_count(), 1u) << "only the live-feed lock's entry";
    mp.set_instantsend_mining_hold(false);
    EXPECT_TRUE(selected_contains(mp, a)) << "a null-txid lock evicted or excluded a tx";
}

TEST(DashIsdlockRevoke, AForgedLocksOutpointExclusionIsCleared)
{
    RevokeRig r(8);
    Mempool& mp = r.st.mempool();
    mp.set_instantsend_mining_hold(false);   // isolate G4 from the hold
    const auto Y = make_spend(r.cbid, 1, 80'000, /*salt=*/81);
    const uint256 y = dash_txid(Y);
    ASSERT_TRUE(mp.add_tx(Y));
    ASSERT_TRUE(selected_contains(mp, y));

    // A forged lock claims Y's outpoint for another txid: the relay lane evicts
    // Y (not undone: it is re-relayed) and excludes the outpoint; the refusal
    // clears the exclusion.
    r.verifier(false);
    r.deliver(raw256(0x77), {{r.cbid, 1u}});
    EXPECT_EQ(mp.islock_outpoint_count(), 0u) << "the forged lock's G4 entry must be cleared";
    ASSERT_TRUE(mp.add_tx(Y)) << "re-relayed";
    EXPECT_TRUE(selected_contains(mp, y)) << "a refused lock must not keep its outpoint excluded";
}

TEST(DashIsdlockRevoke, AForgedLockCannotOverwriteAVerifiedOutpoint)
{
    RevokeRig r(9);
    Mempool& mp = r.st.mempool();
    mp.set_instantsend_mining_hold(false);
    const std::pair<uint256, uint32_t> O{r.cbid, 2u};
    const uint256 x = raw256(0x88);            // the network's verified winner for O

    r.verifier(true);
    r.deliver(x, {O});
    ASSERT_EQ(mp.verified_islock_outpoint_count(), 1u);

    // A refused lock claiming O for W: the relay lane leaves a verified
    // outpoint alone, and after the refusal O still points at X (G4 keeps
    // excluding what the emit belt refuses).
    r.verifier(false);
    r.deliver(raw256(0x99), {O});
    const auto T = make_spend(r.cbid, 2, 70'000, /*salt=*/91);   // spends O, txid != X
    ASSERT_TRUE(mp.add_tx(T));
    EXPECT_FALSE(selected_contains(mp, dash_txid(T)))
        << "O's exclusion must point at the verified lock again after the forged one is refused";
    EXPECT_EQ(mp.islock_outpoint_count(), 1u);
}

// ═══ Lock lifetime — Dash Core v24.0.5 ═══════════════════════════════════════
//
// A lock stays until the block that confirmed its tx (or spent one of its
// inputs with another tx) is ChainLocked (instantsend/net_instantsend.cpp:
// 520-617, instantsend/instantsend.cpp:97-144, :361-371, :537-563): not ended
// by a block connect, by its tx leaving the pool, or by a count of newer locks.
// The rig drives the real paths: the isdlock handler's two lanes (on_islock,
// then on_new_isdlock), CoinStateMaintainer::on_block_connected plus the UTXO
// lane's Mempool::remove_for_block for a connected block, the maintainer's
// chain-switch hook, and on_new_chainlock for a verified ChainLock. `active`
// is the header chain's height index.

namespace {

struct LifetimeRig {
    NodeCoinState st;
    CoinStateMaintainer m{st};
    UtxoLane lane;
    uint256 cbid;
    std::array<uint8_t, 96> sig{};
    std::map<uint32_t, uint256> active;

    explicit LifetimeRig(uint32_t salt)
    {
        lane.open("");
        lane.attach(st.mempool());
        auto cb = make_coinbase({100'000, 90'000, 80'000, 70'000, 60'000, 50'000}, salt);
        lane.on_block_connected(make_block({cb}, salt), /*height=*/1);
        cbid = dash_txid(cb);
        sig.fill(0xab);
        st.mempool().set_instantsend_mining_hold(false);
        m.set_require_seeded_mn_set(true);   // no payee fold in these KATs
        m.set_chain_hash_at_height_fn([this](uint32_t h) -> std::optional<uint256> {
            const auto it = active.find(h);
            if (it == active.end()) return std::nullopt;
            return it->second;
        });
        m.set_islock_verify_fn(
            [](const std::vector<std::pair<uint256, uint32_t>>&, const uint256&,
               const uint256&, const std::array<uint8_t, 96>&) { return IslockVerifyResult::Verified; });
        m.set_chainlock_verify_fn(
            [](int32_t, const uint256&, const std::array<uint8_t, 96>&) { return true; });
    }
    // What the isdlock handler does with one lock: relay lane, then BLS lane.
    void lock(const uint256& txid, const std::vector<std::pair<uint256, uint32_t>>& in)
    {
        m.on_islock(txid, in);
        m.on_new_isdlock(in, txid, raw256(0x33), sig);
    }
    // A merkle-bound block at `h` holding `txs` after its own coinbase.
    dash::coin::BlockType block(uint32_t h, std::vector<MutableTransaction> txs, uint32_t salt)
    {
        txs.insert(txs.begin(), make_coinbase({1'000}, 0x6c000000u ^ (h << 8) ^ salt));
        auto b = make_block(std::move(txs), salt);
        std::vector<uint256> ids;
        for (const auto& tx : b.m_txs) ids.push_back(dash_txid(tx));
        b.m_merkle_root = dash::coin::compute_merkle_root(ids);
        return b;
    }
    static uint256 hash_of(const dash::coin::BlockType& b)
    {
        auto packed = ::pack(static_cast<const bitcoin_family::coin::BlockHeaderType&>(b));
        return dash::crypto::hash_x11(packed.get_span());
    }
    // `b` becomes the active chain's block at `h` and connects: the maintainer
    // leg, then the pool cleanup the UTXO lane runs.
    void connect(const dash::coin::BlockType& b, uint32_t h)
    {
        active[h] = hash_of(b);
        m.on_block_connected(b, h);
        st.mempool().remove_for_block(b);
    }
    void chainlock(uint32_t h, const uint256& hash)
    {
        m.on_new_chainlock(static_cast<int32_t>(h), hash, sig);
    }
};

} // namespace

// T12. The block holding a locked tx is disconnected before it is ChainLocked:
// the lock is still held, so another spend of its input is never selected and
// the emit gate refuses a body carrying it. When the block is back and
// ChainLocked, the lock ends.
TEST(DashIslockLifetime, BlockLeavingTheChainKeepsTheLock)
{
    LifetimeRig r(21);
    Mempool& mp = r.st.mempool();
    const std::pair<uint256, uint32_t> O{r.cbid, 0u};
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/211);
    const uint256 a = dash_txid(A);
    ASSERT_TRUE(mp.add_tx(A));
    r.lock(a, {O});
    ASSERT_EQ(mp.verified_islock_outpoint_count(), 1u);

    const auto blk = r.block(2, {A}, /*salt=*/212);
    r.connect(blk, 2);
    EXPECT_FALSE(mp.contains(a));
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 1u)
        << "a block connect must not end a lock";

    // The other branch holds a different block at h=2.
    r.active[2] = raw256(0xE2);
    r.m.on_sml_reorg();
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 1u)
        << "the lock outlives its confirming block leaving the chain";
    EXPECT_TRUE(mp.islock_txid_known(a));

    const auto B = make_spend(r.cbid, 0, 80'000, /*salt=*/213);
    const uint256 b = dash_txid(B);
    ASSERT_TRUE(mp.add_tx(B));
    EXPECT_FALSE(selected_contains(mp, b))
        << "a tx spending an outpoint locked to another txid entered a template";
    EXPECT_TRUE(mp.verified_islock_conflict_in(
                    std::vector<dash::coin::Transaction>{dash::coin::Transaction(B)},
                    std::vector<uint256>{b}).has_value())
        << "the emit gate must refuse a body carrying it";

    // The block is back on the active chain and gets a verified ChainLock.
    r.active[2] = LifetimeRig::hash_of(blk);
    r.m.on_sml_reorg();
    r.connect(blk, 2);
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 1u);
    r.chainlock(2, LifetimeRig::hash_of(blk));
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 0u)
        << "a ChainLock on the confirming block ends the lock";
    EXPECT_EQ(mp.islock_outpoint_count(), 0u);
    EXPECT_FALSE(mp.islock_txid_known(a));
}

TEST(DashIslockLifetime, VerifiedLockOutlivesItsConfirmingBlockUntilChainLock)
{
    LifetimeRig r(22);
    Mempool& mp = r.st.mempool();
    std::vector<MutableTransaction> t;
    std::vector<uint256> id;
    for (uint32_t i = 0; i < 4; ++i) {
        t.push_back(make_spend(r.cbid, i, 50'000 - i, /*salt=*/220 + i));
        id.push_back(dash_txid(t.back()));
        r.lock(id.back(), {{r.cbid, i}});
    }
    // t[3] in a block at h=2 that then loses h=2 to another block (no chain
    // switch hook in between), t[0] in that other block, t[1] at h=3, t[2]
    // never confirmed.
    const auto x2 = r.block(2, {t[3]}, /*salt=*/225);
    r.connect(x2, 2);
    const auto y2 = r.block(2, {t[0]}, /*salt=*/226);
    r.connect(y2, 2);
    const auto z3 = r.block(3, {t[1]}, /*salt=*/227);
    r.connect(z3, 3);
    ASSERT_TRUE(mp.lock_mined_at(id[3], true).has_value());
    EXPECT_EQ(mp.lock_mined_at(id[3], true)->hash, LifetimeRig::hash_of(x2));
    EXPECT_EQ(mp.lock_mined_at(id[0], true)->height, 2u);
    EXPECT_EQ(mp.verified_locks_awaiting_chainlock(), 3u);
    for (const auto& x : id) EXPECT_TRUE(mp.verified_islock_held(x));

    r.chainlock(2, LifetimeRig::hash_of(y2));
    EXPECT_FALSE(mp.verified_islock_held(id[0])) << "confirmed at the ChainLock height";
    EXPECT_FALSE(mp.islock_txid_known(id[0])) << "the relay-lane copy ends with it";
    EXPECT_TRUE(mp.verified_islock_held(id[1])) << "confirmed above the ChainLock height";
    EXPECT_TRUE(mp.verified_islock_held(id[2])) << "never confirmed";
    EXPECT_TRUE(mp.verified_islock_held(id[3])) << "its block is not on the active chain";
    EXPECT_FALSE(mp.lock_mined_at(id[3], true).has_value())
        << "a position naming a block off the active chain is cleared";

    r.chainlock(3, LifetimeRig::hash_of(z3));
    EXPECT_FALSE(mp.verified_islock_held(id[1]));
    EXPECT_TRUE(mp.verified_islock_held(id[2]));
    EXPECT_TRUE(mp.verified_islock_held(id[3]));

    // A ChainLock on a block that is not ours prunes nothing.
    const auto w4 = r.block(4, {t[2]}, /*salt=*/228);
    r.connect(w4, 4);
    r.chainlock(4, raw256(0xC4));
    EXPECT_TRUE(mp.verified_islock_held(id[2]));
}

// A ChainLock that arrives before the block body: the lock ends when the body
// connects.
TEST(DashIslockLifetime, ChainLockBeforeTheBodyPrunesWhenTheBodyConnects)
{
    LifetimeRig r(33);
    Mempool& mp = r.st.mempool();
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/331);
    const uint256 a = dash_txid(A);
    r.lock(a, {{r.cbid, 0u}});
    const auto blk = r.block(2, {A}, /*salt=*/332);
    r.active[2] = LifetimeRig::hash_of(blk);   // header first
    r.chainlock(2, LifetimeRig::hash_of(blk));
    EXPECT_TRUE(mp.verified_islock_held(a));
    r.connect(blk, 2);
    EXPECT_FALSE(mp.verified_islock_held(a));
}

// A lock adopted after a recorded block already holds its tx takes that block
// as its position: no peer is asked for the tx, and the ChainLock ends it.
TEST(DashIslockLifetime, LockAdoptedAfterItsTxWasMinedTakesThatBlock)
{
    LifetimeRig r(32);
    Mempool& mp = r.st.mempool();
    std::vector<std::pair<uint256, std::string>> asks;
    r.m.set_on_locked_tx_missing(
        [&](const uint256& t, const std::string& p, bool) { asks.emplace_back(t, p); });
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/321);
    const uint256 a = dash_txid(A);
    const auto blk = r.block(2, {A}, /*salt=*/322);
    r.connect(blk, 2);
    r.lock(a, {{r.cbid, 0u}});
    ASSERT_TRUE(mp.lock_mined_at(a, true).has_value());
    EXPECT_EQ(mp.lock_mined_at(a, true)->hash, LifetimeRig::hash_of(blk));
    EXPECT_TRUE(asks.empty()) << "a tx in a block on record is not asked for";
    EXPECT_FALSE(mp.locked_tx_missing(a));
    r.chainlock(2, LifetimeRig::hash_of(blk));
    EXPECT_FALSE(mp.verified_islock_held(a));
}

// A ChainLocked block spending a locked input with another tx removes that
// lock and every lock built on it (Dash Core ConnectBlock ->
// RemoveConflictingLock -> RemoveChainedInstantSendLocks).
TEST(DashIslockLifetime, ChainLockedConflictRemovesTheLockAndTheLocksBuiltOnIt)
{
    LifetimeRig r(23);
    Mempool& mp = r.st.mempool();
    const auto P = make_spend(r.cbid, 0, 90'000, /*salt=*/231);
    const uint256 p = dash_txid(P);
    const auto C = make_spend(p, 0, 80'000, /*salt=*/232);       // spends P's output
    const uint256 c = dash_txid(C);
    const auto G = make_spend(c, 0, 70'000, /*salt=*/233);       // spends C's output
    const uint256 g = dash_txid(G);
    const auto U = make_spend(r.cbid, 1, 80'000, /*salt=*/234);  // unrelated
    const uint256 u = dash_txid(U);
    r.lock(p, {{r.cbid, 0u}});
    r.lock(c, {{p, 0u}});
    r.lock(g, {{c, 0u}});
    r.lock(u, {{r.cbid, 1u}});

    const auto X = make_spend(r.cbid, 0, 85'000, /*salt=*/235);  // another spend of P's input
    const auto blk = r.block(2, {X}, /*salt=*/236);
    r.connect(blk, 2);
    for (const auto& t : {p, c, g, u})
        EXPECT_TRUE(mp.verified_islock_held(t)) << "a block alone decides nothing";

    r.chainlock(2, LifetimeRig::hash_of(blk));
    EXPECT_FALSE(mp.verified_islock_held(p)) << "its input's other spend is ChainLocked";
    EXPECT_FALSE(mp.verified_islock_held(c)) << "built on the removed lock";
    EXPECT_FALSE(mp.verified_islock_held(g)) << "built on a removed lock";
    EXPECT_TRUE(mp.verified_islock_held(u));
    EXPECT_FALSE(mp.islock_txid_known(p));
    EXPECT_FALSE(mp.islock_txid_known(c));
    EXPECT_TRUE(mp.islock_txid_known(u));
}

// Dash Core NetInstantSend::UpdatedBlockTip: with ChainLocks enabled (spork
// 19) and DIP0008 active at the tip's parent, a tip prunes nothing; otherwise
// it prunes the locks confirmed at or below tip - nInstantSendKeepLock.
TEST(DashIslockLifetime, PruneHeightOnTipFollowsChainLocksAndDip0008)
{
    using dash::coin::IslockLifetimeParams;
    using dash::coin::islock_prune_height_on_tip;
    using dash::coin::islock_lifetime_params;
    const IslockLifetimeParams main = islock_lifetime_params(false);
    const IslockLifetimeParams test = islock_lifetime_params(true);
    EXPECT_EQ(main.keep_lock, 24u);
    EXPECT_EQ(main.dip0008_height, 1088640u);
    EXPECT_EQ(test.keep_lock, 6u);
    EXPECT_EQ(test.dip0008_height, 78800u);

    struct Row { bool cl; uint32_t tip; IslockLifetimeParams p; std::optional<uint32_t> want; };
    const Row rows[] = {
        {true,  2'600'000, main, std::nullopt},           // ChainLocks on, DIP0008 active
        {false, 2'600'000, main, 2'600'000u - 24},        // ChainLocks off
        {true,  1'088'641, main, std::nullopt},           // parent exactly at DIP0008
        {true,  1'088'640, main, 1'088'640u - 24},        // parent below DIP0008
        {false, 23,        main, std::nullopt},           // tip shallower than keep-lock
        {false, 24,        main, 0u},                     // GetAncestor(0) = genesis
        {true,  78'801,    test, std::nullopt},
        {true,  78'800,    test, 78'800u - 6},
        {false, 100'000,   test, 100'000u - 6},
    };
    for (const auto& row : rows)
        EXPECT_EQ(islock_prune_height_on_tip(row.cl, row.tip, row.p), row.want)
            << "cl=" << row.cl << " tip=" << row.tip << " keep=" << row.p.keep_lock;
}

TEST(DashIslockLifetime, ChainLocksOffPrunesAtKeepLockDepth)
{
    LifetimeRig r(24);
    Mempool& mp = r.st.mempool();
    bool chainlocks_on = false;
    r.m.set_chainlocks_enabled_fn([&] { return chainlocks_on; });
    r.m.set_islock_lifetime_params({/*keep_lock=*/3, /*dip0008_height=*/1});

    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/241);
    const uint256 a = dash_txid(A);
    r.lock(a, {{r.cbid, 0u}});
    r.connect(r.block(2, {A}, 242), 2);
    r.connect(r.block(3, {}, 243), 3);
    r.connect(r.block(4, {}, 244), 4);
    EXPECT_TRUE(mp.verified_islock_held(a)) << "tip 4 - keep 3 = 1 < 2";
    r.connect(r.block(5, {}, 245), 5);
    EXPECT_FALSE(mp.verified_islock_held(a)) << "tip 5 - keep 3 = 2: confirmed deep enough";

    // ChainLocks on with DIP0008 active: a tip prunes nothing.
    chainlocks_on = true;
    const auto B = make_spend(r.cbid, 1, 80'000, /*salt=*/246);
    const uint256 b = dash_txid(B);
    r.lock(b, {{r.cbid, 1u}});
    r.connect(r.block(6, {B}, 247), 6);
    for (uint32_t h = 7; h <= 12; ++h) r.connect(r.block(h, {}, 260 + h), h);
    EXPECT_TRUE(mp.verified_islock_held(b)) << "with ChainLocks on, only a ChainLock ends a lock";

    // DIP0008 not active at the tip's parent: depth prunes again.
    r.m.set_islock_lifetime_params({/*keep_lock=*/3, /*dip0008_height=*/100});
    r.connect(r.block(13, {}, 273), 13);
    EXPECT_FALSE(mp.verified_islock_held(b));
}

// With ChainLocks off the depth prune ends only locks whose own tx is that
// deep (Dash Core RemoveConfirmedInstantSendLocks); a lock whose input another
// tx spent stays (and still ends at a verified ChainLock on that block).
TEST(DashIslockLifetime, ChainLocksOffDepthPruneKeepsALockWhoseInputAnotherTxSpent)
{
    LifetimeRig r(38);
    Mempool& mp = r.st.mempool();
    bool chainlocks_on = false;
    r.m.set_chainlocks_enabled_fn([&] { return chainlocks_on; });
    r.m.set_islock_lifetime_params({/*keep_lock=*/3, /*dip0008_height=*/1});
    const uint256 a = dash_txid(make_spend(r.cbid, 0, 90'000, /*salt=*/381));
    const auto C = make_spend(a, 0, 80'000, /*salt=*/382);   // built on a's tx
    const uint256 c = dash_txid(C);
    r.lock(a, {{r.cbid, 0u}});
    r.lock(c, {{a, 0u}});
    const auto X = make_spend(r.cbid, 0, 85'000, /*salt=*/383);   // another spend of a's input
    const auto x2 = r.block(2, {X}, 384);
    r.connect(x2, 2);
    for (uint32_t h = 3; h <= 6; ++h) r.connect(r.block(h, {}, 380 + h), h);
    EXPECT_TRUE(mp.verified_islock_held(a)) << "the depth prune ended a lock whose own tx is not mined";
    EXPECT_TRUE(mp.verified_islock_held(c));
    EXPECT_TRUE(mp.islock_txid_known(a));
    // A verified ChainLock on that block still removes it and the lock built on it.
    chainlocks_on = true;
    r.chainlock(2, LifetimeRig::hash_of(x2));
    EXPECT_FALSE(mp.verified_islock_held(a));
    EXPECT_FALSE(mp.verified_islock_held(c));
}

// The verified store's byte cap is a safety bound only: at the cap the locks
// awaiting a ChainLock leave first (oldest first), then the oldest
// unconfirmed ones.
TEST(DashIslockLifetime, ByteCapEvictsLocksAwaitingAChainLockFirst)
{
    LifetimeRig r(25);
    Mempool& mp = r.st.mempool();
    using S = dash::coin::IslockStore;
    mp.set_verified_lock_byte_cap(6 * (S::kLockBytes + S::kInputBytes));
    std::vector<MutableTransaction> t;
    std::vector<uint256> id;
    for (uint32_t i = 0; i < 6; ++i) {
        t.push_back(make_spend(raw256(static_cast<uint8_t>(0x40 + i)), 0, 1'000, /*salt=*/250 + i));
        id.push_back(dash_txid(t.back()));
        r.lock(id.back(), {{raw256(static_cast<uint8_t>(0x40 + i)), 0u}});
    }
    // id[0], id[2], id[4] confirmed (awaiting a ChainLock); id[1], id[3], id[5] not.
    r.connect(r.block(2, {t[0], t[2], t[4]}, 256), 2);
    ASSERT_EQ(mp.verified_lock_count(), 6u);
    ASSERT_EQ(mp.verified_locks_awaiting_chainlock(), 3u);

    auto add = [&](uint8_t tag) {
        const uint256 n = raw256(tag);
        r.lock(n, {{raw256(static_cast<uint8_t>(tag + 1)), 0u}});
        return n;
    };
    const uint256 n1 = add(0x90);
    EXPECT_EQ(mp.verified_lock_count(), 6u);
    EXPECT_FALSE(mp.verified_islock_held(id[0])) << "the oldest lock awaiting a ChainLock leaves first";
    EXPECT_TRUE(mp.verified_islock_held(id[1]));
    EXPECT_TRUE(mp.verified_islock_held(n1));
    add(0x92);
    add(0x94);
    EXPECT_FALSE(mp.verified_islock_held(id[2]));
    EXPECT_FALSE(mp.verified_islock_held(id[4]));
    EXPECT_EQ(mp.verified_locks_awaiting_chainlock(), 0u);
    for (size_t i : {1u, 3u, 5u}) EXPECT_TRUE(mp.verified_islock_held(id[i]));
    add(0x96);
    EXPECT_FALSE(mp.verified_islock_held(id[1])) << "then the oldest unconfirmed lock";
    EXPECT_TRUE(mp.verified_islock_held(id[3]));
    EXPECT_TRUE(mp.verified_islock_held(n1));
    EXPECT_EQ(mp.verified_lock_count(), 6u);
    EXPECT_EQ(mp.verified_locks_cap_evicted(), 4u);
    EXPECT_LE(mp.verified_lock_bytes(), 6 * (S::kLockBytes + S::kInputBytes));
}

// Dash Core PreVerifyIsLock: a second lock on an input that already has a
// verified lock is refused as a whole, before anything changes.
TEST(DashIslockLifetime, ASecondVerifiedLockOnALockedOutpointIsRefusedWithNoEffect)
{
    LifetimeRig r(26);
    Mempool& mp = r.st.mempool();
    const std::pair<uint256, uint32_t> O{r.cbid, 0u};
    const std::pair<uint256, uint32_t> O2{r.cbid, 1u};
    const uint256 a = dash_txid(make_spend(r.cbid, 0, 90'000, /*salt=*/261));
    r.lock(a, {O});
    const auto X = make_spend(r.cbid, 1, 80'000, /*salt=*/262);   // spends O2
    const uint256 x = dash_txid(X);
    ASSERT_TRUE(mp.add_tx(X));
    const size_t relay_outpoints = mp.islock_outpoint_count();

    const uint256 b = raw256(0xB0);
    const auto res = mp.add_verified_islock(b, {O2, O});
    EXPECT_TRUE(res.refused);
    EXPECT_EQ(res.outpoint, O);
    EXPECT_EQ(res.held_by, a);
    EXPECT_TRUE(mp.contains(x)) << "a refused lock evicted a pool tx";
    EXPECT_FALSE(mp.islock_txid_known(b)) << "a refused lock wrote the relay-lane store";
    EXPECT_EQ(mp.islock_outpoint_count(), relay_outpoints);
    EXPECT_FALSE(mp.verified_islock_held(b));
    EXPECT_TRUE(selected_contains(mp, x));

    // Through the isdlock handler's two lanes: refused, the relay lane's copy
    // revoked, and the N2 sink never called.
    int sink_calls = 0;
    r.m.set_on_verified_islock(
        [&](const uint256&, const std::vector<std::pair<uint256, uint32_t>>&) { ++sink_calls; });
    r.lock(b, {O2, O});
    EXPECT_EQ(sink_calls, 0);
    EXPECT_FALSE(mp.verified_islock_held(b));
    EXPECT_FALSE(mp.islock_txid_known(b));
    EXPECT_FALSE(mp.contains(x))
        << "the relay lane runs first for the same message and evicts the spend of"
           " the refused lock's other input";
    EXPECT_EQ(mp.islock_outpoint_count(), relay_outpoints)
        << "the refused lock's relay-lane entries are revoked";
    EXPECT_TRUE(mp.verified_islock_held(a));
    const auto Y = make_spend(r.cbid, 0, 70'000, /*salt=*/263);   // another spend of O
    EXPECT_TRUE(mp.verified_islock_conflict_in(
                    std::vector<dash::coin::Transaction>{dash::coin::Transaction(Y)},
                    std::vector<uint256>{dash_txid(Y)}).has_value())
        << "O stays locked to the first lock";

    // The same lock again is not a second lock.
    EXPECT_FALSE(mp.add_verified_islock(a, {O}).refused);
}

// T5. A locked tx leaves the pool: its lock stays, another spend of its input
// is never selected, and re-asserting the lock evicts that spend.
TEST(DashIslockLifetime, LockedOutpointStaysExcludedAfterItsTxLeavesThePool)
{
    LifetimeRig r(27);
    Mempool& mp = r.st.mempool();
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/271);
    const uint256 a = dash_txid(A);
    ASSERT_TRUE(mp.add_tx(A));
    r.lock(a, {{r.cbid, 0u}});
    mp.remove_tx(a);
    EXPECT_TRUE(mp.verified_islock_held(a)) << "a lock does not depend on its tx being pooled";
    const auto B = make_spend(r.cbid, 0, 80'000, /*salt=*/272);
    const uint256 b = dash_txid(B);
    ASSERT_TRUE(mp.add_tx(B));
    EXPECT_FALSE(selected_contains(mp, b));
    r.lock(a, {{r.cbid, 0u}});
    EXPECT_FALSE(mp.contains(b)) << "re-asserting the lock evicts the other spend";
}

// T6. A verified lock for an unconfirmed tx outlives 100,001 newer locks (no
// count FIFO on the verified store any more).
TEST(DashIslockLifetime, AnUnconfirmedLockOutlivesAHundredThousandNewerLocks)
{
    LifetimeRig r(28);
    Mempool& mp = r.st.mempool();
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/281);
    const uint256 a = dash_txid(A);
    r.lock(a, {{r.cbid, 0u}});
    for (uint32_t i = 0; i < 100'001u; ++i) {
        uint256 t;
        for (size_t k = 0; k < 4; ++k) t.data()[k] = static_cast<uint8_t>(i >> (8 * k));
        t.data()[31] = 0x7e;
        mp.add_verified_islock(t, {{t, 0u}});
    }
    EXPECT_EQ(mp.verified_lock_count(), 100'002u);
    EXPECT_TRUE(mp.verified_islock_held(a));
    const auto B = make_spend(r.cbid, 0, 80'000, /*salt=*/282);
    const uint256 b = dash_txid(B);
    ASSERT_TRUE(mp.add_tx(B));
    EXPECT_FALSE(selected_contains(mp, b)) << "the lock on B's input rolled out";
}

// T11 (maintainer). A verified lock whose tx is neither pooled nor in a block
// on record asks peers for it, the delivering peer first; one whose tx is
// pooled asks nothing.
TEST(DashIslockLifetime, VerifiedLockWithoutItsTxAsksTheDeliveringPeerOnce)
{
    LifetimeRig r(29);
    Mempool& mp = r.st.mempool();
    std::vector<std::pair<uint256, std::string>> asks;
    r.m.set_on_locked_tx_missing(
        [&](const uint256& t, const std::string& p, bool) { asks.emplace_back(t, p); });
    const std::string peer = "198.51.100.7:9999";
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/291);
    const uint256 a = dash_txid(A);
    r.m.on_islock(a, {{r.cbid, 0u}});
    r.m.on_new_isdlock({{r.cbid, 0u}}, a, raw256(0x33), r.sig, peer);
    ASSERT_EQ(asks.size(), 1u);
    EXPECT_EQ(asks[0].first, a);
    EXPECT_EQ(asks[0].second, peer);
    EXPECT_TRUE(mp.locked_tx_missing(a));
    // The same lock delivered again (another peer): held already, no new ask.
    r.m.on_islock(a, {{r.cbid, 0u}});
    r.m.on_new_isdlock({{r.cbid, 0u}}, a, raw256(0x33), r.sig, "198.51.100.8:9999");
    EXPECT_EQ(asks.size(), 1u) << "a held lock asks for its tx once";

    const auto B = make_spend(r.cbid, 1, 80'000, /*salt=*/292);
    ASSERT_TRUE(mp.add_tx(B));
    r.m.on_new_isdlock({{r.cbid, 1u}}, dash_txid(B), raw256(0x33), r.sig, peer);
    EXPECT_EQ(asks.size(), 1u) << "a pooled tx is not asked for";

    // The tx arrives and passes normal admission: no longer missing.
    ASSERT_TRUE(mp.add_tx(A));
    EXPECT_FALSE(mp.locked_tx_missing(a));
    EXPECT_TRUE(selected_contains(mp, a));
}

// T11 (scheduler). One ask at a time, the delivering peer first, a peer not
// asked yet on each retry, retried after the interval, given up after the
// last attempt (the lock stays), dropped once the tx is held.
TEST(DashIslockLifetime, LockedTxAskIsRetriedThenGivenUp)
{
    using Q = dash::coin::LockedTxRequester;
    Q q;
    const uint256 a = raw256(0xA1);
    const std::vector<std::string> peers{"p1:9999", "p2:9999", "p3:9999"};
    ASSERT_TRUE(q.want(a, peers[1]));
    EXPECT_FALSE(q.want(a, peers[0])) << "already wanted";

    auto s = q.tick(1'000, peers);
    ASSERT_EQ(s.size(), 1u);
    EXPECT_EQ(s[0].peer, peers[1]) << "the delivering peer first";
    EXPECT_EQ(s[0].txid, a);
    EXPECT_TRUE(q.tick(1'001, peers).empty()) << "one ask at a time";
    EXPECT_TRUE(q.tick(1'029, peers).empty()) << "not before the retry interval";
    s = q.tick(1'030, peers);
    ASSERT_EQ(s.size(), 1u);
    EXPECT_NE(s[0].peer, peers[1]) << "a retry goes to a peer not asked yet";
    const std::string second = s[0].peer;
    q.on_notfound(second, a);
    EXPECT_EQ(q.outstanding(), 0u);
    EXPECT_TRUE(q.tick(1'031, peers).empty()) << "notfound: the next ask still waits the interval";
    s = q.tick(1'060, peers);
    ASSERT_EQ(s.size(), 1u);
    EXPECT_NE(s[0].peer, peers[1]);
    EXPECT_NE(s[0].peer, second);
    s = q.tick(1'090, peers);
    ASSERT_EQ(s.size(), 1u) << "fourth attempt";
    EXPECT_TRUE(q.tick(1'120, peers).empty());
    EXPECT_EQ(q.tracked(), 0u);
    EXPECT_EQ(q.counters().gave_up, 1u);
    EXPECT_EQ(q.counters().asked, 4u);

    // The tx arrives: nothing more is asked.
    Q q2;
    q2.want(a, peers[0]);
    ASSERT_EQ(q2.tick(0, peers).size(), 1u);
    EXPECT_TRUE(q2.on_tx(a));
    EXPECT_EQ(q2.outstanding(), 0u);
    EXPECT_TRUE(q2.tick(100, peers).empty());
    // A txid no longer wanted when its ask is due is dropped.
    Q q3;
    q3.want(a, peers[0]);
    EXPECT_TRUE(q3.tick(0, peers, [](const uint256&) { return false; }).empty());
    EXPECT_EQ(q3.tracked(), 0u);
}

TEST(DashIslockLifetime, LockedTxAsksAreBoundedPerPeerAndInTotal)
{
    using Q = dash::coin::LockedTxRequester;
    Q::Limits lim;
    lim.total = 40;
    Q q(lim);
    auto txid = [](uint32_t i) {
        uint256 t;
        for (size_t k = 0; k < 4; ++k) t.data()[k] = static_cast<uint8_t>(i >> (8 * k));
        t.data()[31] = 0x5d;
        return t;
    };
    for (uint32_t i = 0; i < 30; ++i) q.want(txid(i), "A");
    auto s = q.tick(0, {"A", "B"});
    EXPECT_EQ(s.size(), 30u);
    EXPECT_EQ(q.outstanding_for("A"), 16u) << "at most 16 asks per peer";
    EXPECT_EQ(q.outstanding_for("B"), 14u);
    for (uint32_t i = 100; i < 130; ++i) q.want(txid(i), "B");
    s = q.tick(1, {"A", "B", "C"});
    EXPECT_EQ(s.size(), 10u);
    EXPECT_EQ(q.outstanding(), 40u) << "at most `total` asks in all";
    for (const char* p : {"A", "B", "C"}) EXPECT_LE(q.outstanding_for(p), 16u) << p;
    q.on_peer_gone("A");
    EXPECT_EQ(q.outstanding_for("A"), 0u);
    EXPECT_EQ(q.outstanding(), 24u);

    Q::Limits small;
    small.max_tracked = 3;
    Q q2(small);
    for (uint32_t i = 0; i < 5; ++i) q2.want(txid(200 + i), "");
    EXPECT_EQ(q2.tracked(), 3u) << "the oldest leave first";
    EXPECT_FALSE(q2.wanted(txid(200)));
    EXPECT_TRUE(q2.wanted(txid(204)));
}

// The confirming block leaves the active chain: its position is cleared, the
// lock stays, and a tx no longer held is asked for. The new branch's block
// holding the tx records the position again.
TEST(DashIslockLifetime, BlockLeavingTheChainClearsItsPositionAndAsksForTheTx)
{
    LifetimeRig r(30);
    Mempool& mp = r.st.mempool();
    std::vector<std::pair<uint256, std::string>> asks;
    r.m.set_on_locked_tx_missing(
        [&](const uint256& t, const std::string& p, bool) { asks.emplace_back(t, p); });
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/301);
    const uint256 a = dash_txid(A);
    ASSERT_TRUE(mp.add_tx(A));
    r.lock(a, {{r.cbid, 0u}});
    EXPECT_TRUE(asks.empty());
    const auto blk = r.block(2, {A}, /*salt=*/302);
    r.connect(blk, 2);
    ASSERT_TRUE(mp.lock_mined_at(a, true).has_value());
    EXPECT_FALSE(mp.locked_tx_missing(a));

    r.active[2] = raw256(0xE3);
    r.m.on_sml_reorg();
    EXPECT_FALSE(mp.lock_mined_at(a, true).has_value());
    EXPECT_FALSE(mp.lock_mined_at(a, false).has_value()) << "the relay-lane copy too";
    EXPECT_TRUE(mp.verified_islock_held(a));
    ASSERT_EQ(asks.size(), 1u);
    EXPECT_EQ(asks[0].first, a);
    EXPECT_TRUE(mp.locked_tx_missing(a));

    const auto blk2 = r.block(2, {A}, /*salt=*/303);
    r.connect(blk2, 2);
    ASSERT_TRUE(mp.lock_mined_at(a, true).has_value());
    EXPECT_EQ(mp.lock_mined_at(a, true)->hash, LifetimeRig::hash_of(blk2));
    EXPECT_FALSE(mp.locked_tx_missing(a));
    EXPECT_EQ(asks.size(), 1u);
}

// The relay-lane (unverified) store follows the same lifetime: a block
// connect does not end its entries; a ChainLock on that block does.
TEST(DashIslockLifetime, RelayLaneLocksFollowTheSameLifetime)
{
    LifetimeRig r(31);
    Mempool& mp = r.st.mempool();
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/311);
    const uint256 a = dash_txid(A);
    ASSERT_TRUE(mp.add_tx(A));
    r.m.on_islock(a, {{r.cbid, 0u}});
    const auto blk = r.block(2, {A}, /*salt=*/312);
    r.connect(blk, 2);
    EXPECT_TRUE(mp.islock_txid_known(a)) << "a block connect ended a relay-lane lock";
    EXPECT_EQ(mp.islock_outpoint_count(), 1u);
    ASSERT_TRUE(mp.lock_mined_at(a, false).has_value());
    EXPECT_EQ(mp.lock_mined_at(a, false)->height, 2u);
    const auto B = make_spend(r.cbid, 0, 80'000, /*salt=*/313);
    ASSERT_TRUE(mp.add_tx(B));
    EXPECT_FALSE(selected_contains(mp, dash_txid(B)));
    r.chainlock(2, LifetimeRig::hash_of(blk));
    EXPECT_FALSE(mp.islock_txid_known(a));
    EXPECT_EQ(mp.islock_outpoint_count(), 0u);
}

// ── Cost of a wide lock ───────────────────────────────────────────────────────
// A lock with MAX_ISDLOCK_INPUTS inputs: removal of a lock input is O(log n)
// and a revoke is one pass. Pinned by IslockStore::input_steps (input-set
// elements visited by removals: at most one per input per path), plus a wall
// bound relative to the same lock's relay-lane add (generous, host-neutral).

namespace {

std::vector<std::pair<uint256, uint32_t>> wide_inputs(uint8_t tag, size_t n)
{
    std::vector<std::pair<uint256, uint32_t>> v;
    v.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        uint256 h;
        for (size_t k = 0; k < 4; ++k) h.data()[k] = static_cast<uint8_t>(i >> (8 * k));
        h.data()[30] = tag;
        h.data()[31] = 0xd5;
        v.emplace_back(h, static_cast<uint32_t>(i & 3));
    }
    return v;
}

double ms_since(std::chrono::steady_clock::time_point t0)
{
    return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
}

constexpr size_t kWideInputs = dash::coin::p2p::MAX_ISDLOCK_INPUTS;
// A path may cost this many times the same lock's relay-lane add, plus slack.
constexpr double kWideRatio = 20.0;
constexpr double kWideSlackMs = 100.0;

} // namespace

// The relay lane applies a lock the BLS lane then refuses: the revoke is one
// pass over the lock.
TEST(DashIslockLifetime, AWideLockIsRevokedInOnePass)
{
    RevokeRig r(91);
    Mempool& mp = r.st.mempool();
    r.verifier(false);
    const auto in = wide_inputs(0x01, kWideInputs);
    const uint256 t = raw256(0xD1);
    auto t0 = std::chrono::steady_clock::now();
    r.m.on_islock(t, in);
    const double add_ms = ms_since(t0);
    ASSERT_EQ(mp.islock_outpoint_count(), kWideInputs);
    const uint64_t steps0 = mp.lock_store_input_steps();
    t0 = std::chrono::steady_clock::now();
    r.m.on_new_isdlock(in, t, raw256(0x33), r.sig);
    const double revoke_ms = ms_since(t0);
    const uint64_t steps = mp.lock_store_input_steps() - steps0;
    EXPECT_EQ(mp.islock_outpoint_count(), 0u);
    EXPECT_FALSE(mp.islock_txid_known(t));
    EXPECT_LE(steps, 2 * kWideInputs) << "input removal must cost O(1) visits per input";
    EXPECT_LE(revoke_ms, kWideRatio * add_ms + kWideSlackMs)
        << "add " << add_ms << " ms, revoke " << revoke_ms << " ms";
}

// A second relay-lane lock names the same inputs and takes them over.
TEST(DashIslockLifetime, AWideLockTakeoverRemovesEachInputOnce)
{
    RevokeRig r(92);
    Mempool& mp = r.st.mempool();
    const auto in = wide_inputs(0x02, kWideInputs);
    auto t0 = std::chrono::steady_clock::now();
    r.m.on_islock(raw256(0xD2), in);
    const double add_ms = ms_since(t0);
    const uint64_t steps0 = mp.lock_store_input_steps();
    t0 = std::chrono::steady_clock::now();
    r.m.on_islock(raw256(0xD3), in);
    const double takeover_ms = ms_since(t0);
    const uint64_t steps = mp.lock_store_input_steps() - steps0;
    EXPECT_EQ(mp.islock_outpoint_count(), kWideInputs);
    EXPECT_LE(steps, 2 * kWideInputs) << "input removal must cost O(1) visits per input";
    EXPECT_LE(takeover_ms, kWideRatio * add_ms + kWideSlackMs)
        << "add " << add_ms << " ms, takeover " << takeover_ms << " ms";
}

// An unverified copy naming a VERIFIED txid with MAX_ISDLOCK_INPUTS inputs:
// its revoke takes the per-input path (the verified lock stays), each input
// removed once.
TEST(DashIslockLifetime, AWideCopyOfAVerifiedTxidIsRevokedPerInputOnce)
{
    RevokeRig r(95);
    Mempool& mp = r.st.mempool();
    const uint256 t = raw256(0xD5);
    r.verifier(true);
    r.deliver(t, {{raw256(0x70), 1u}});
    ASSERT_TRUE(mp.verified_islock_held(t));
    r.verifier(false);
    const auto in = wide_inputs(0x05, kWideInputs);
    auto t0 = std::chrono::steady_clock::now();
    r.m.on_islock(t, in);
    const double add_ms = ms_since(t0);
    const uint64_t steps0 = mp.lock_store_input_steps();
    t0 = std::chrono::steady_clock::now();
    r.m.on_new_isdlock(in, t, raw256(0x33), r.sig);
    const double revoke_ms = ms_since(t0);
    const uint64_t steps = mp.lock_store_input_steps() - steps0;
    EXPECT_EQ(mp.islock_outpoint_count(), 1u) << "only the verified lock's outpoint stays";
    EXPECT_TRUE(mp.verified_islock_held(t));
    EXPECT_TRUE(mp.islock_txid_known(t));
    EXPECT_LE(steps, 2 * kWideInputs) << "input removal must cost O(1) visits per input";
    EXPECT_LE(revoke_ms, kWideRatio * add_ms + kWideSlackMs)
        << "add " << add_ms << " ms, revoke " << revoke_ms << " ms";
}

// A fresh wide lock while the recent-spend record holds 100 blocks: an input
// no recorded block spent costs one lookup.
TEST(DashIslockLifetime, AWideLockWithAFullSpendRecordStaysCheap)
{
    RevokeRig base(93);
    const auto in = wide_inputs(0x03, kWideInputs);
    auto t0 = std::chrono::steady_clock::now();
    base.m.on_islock(raw256(0xD4), in);
    const double base_ms = ms_since(t0);

    RevokeRig r(94);
    r.m.set_require_seeded_mn_set(true);
    for (uint32_t h = 2; h < 102; ++h) {
        MutableTransaction tx;
        tx.version = 1;
        tx.type = 0;
        tx.locktime = 0x7a000000u ^ h;
        for (uint32_t i = 0; i < 1999; ++i) {
            uint256 p;
            for (size_t k = 0; k < 4; ++k) p.data()[k] = static_cast<uint8_t>((h * 2000u + i) >> (8 * k));
            p.data()[31] = 0x9c;
            tx.vin.push_back(make_input(p, i & 7));
        }
        tx.vout.push_back(make_output(1));
        auto blk = make_block({make_coinbase({1'000}, 0x77000000u ^ h), tx}, 0x5000u + h);
        std::vector<uint256> ids;
        for (const auto& x : blk.m_txs) ids.push_back(dash_txid(x));
        blk.m_merkle_root = dash::coin::compute_merkle_root(ids);
        r.m.on_block_connected(blk, h);
    }
    ASSERT_EQ(r.st.mempool().recent_chain_spend_blocks(), 100u);
    t0 = std::chrono::steady_clock::now();
    r.m.on_islock(raw256(0xD4), in);
    const double ring_ms = ms_since(t0);
    EXPECT_LE(ring_ms, kWideRatio * base_ms + kWideSlackMs)
        << "empty record " << base_ms << " ms, full record " << ring_ms << " ms";
}

// A fork body holding a locked tx connects while another block holds its
// height; the chain then switches onto it. The lock takes that block (now on
// the active chain) as its position, and its ChainLock ends the lock.
TEST(DashIslockLifetime, ABodyThatBecomesActiveAfterASwitchConfirmsItsLocks)
{
    LifetimeRig r(34);
    Mempool& mp = r.st.mempool();
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/341);
    const uint256 a = dash_txid(A);
    r.lock(a, {{r.cbid, 0u}});
    const auto y2 = r.block(2, {}, /*salt=*/342);
    r.connect(y2, 2);
    const auto x2 = r.block(2, {A}, /*salt=*/343);
    r.m.on_block_connected(x2, 2);            // arrives while y2 holds h=2
    mp.remove_for_block(x2);
    EXPECT_FALSE(mp.lock_mined_at(a, true).has_value()) << "not the active chain's block yet";

    r.active[2] = LifetimeRig::hash_of(x2);   // the chain switches onto x2
    r.m.on_sml_reorg();
    ASSERT_TRUE(mp.lock_mined_at(a, true).has_value());
    EXPECT_EQ(mp.lock_mined_at(a, true)->hash, LifetimeRig::hash_of(x2));
    ASSERT_TRUE(mp.lock_mined_at(a, false).has_value()) << "the relay-lane copy too";
    EXPECT_TRUE(mp.verified_islock_held(a));
    r.chainlock(2, LifetimeRig::hash_of(x2));
    EXPECT_FALSE(mp.verified_islock_held(a));
}

// A lock adopted when the newest recorded block holding its tx is a fork
// body: a ChainLock clears that position and the lock takes the on-chain block
// holding its tx; it ends only with that block's ChainLock.
TEST(DashIslockLifetime, APositionNamingAForkBodyMovesToTheOnChainBlock)
{
    LifetimeRig r(35);
    Mempool& mp = r.st.mempool();
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/351);
    const uint256 a = dash_txid(A);
    const auto y2 = r.block(2, {A}, /*salt=*/352);
    r.connect(y2, 2);
    const auto x2 = r.block(2, {A}, /*salt=*/353);   // a fork body holding A too
    r.m.on_block_connected(x2, 2);
    r.lock(a, {{r.cbid, 0u}});
    ASSERT_TRUE(mp.lock_mined_at(a, true).has_value());
    EXPECT_EQ(mp.lock_mined_at(a, true)->hash, LifetimeRig::hash_of(x2)) << "the newest recorded block";
    r.active[1] = raw256(0x01);
    r.chainlock(1, raw256(0x01));
    EXPECT_TRUE(mp.verified_islock_held(a)) << "a ChainLock below its block prunes nothing";
    EXPECT_EQ(mp.lock_mined_at(a, true)->hash, LifetimeRig::hash_of(x2));
    const auto z3 = r.block(3, {}, /*salt=*/354);
    r.connect(z3, 3);
    r.chainlock(3, LifetimeRig::hash_of(z3));
    EXPECT_FALSE(mp.verified_islock_held(a))
        << "the fork body's position cleared, y2 (on chain, h=2) taken, ChainLocked at 3";
}

// A verified clsig at a height a block's CbTx committed first (the coinbase
// bestCL is already there) still prunes the locks confirmed at or below it.
TEST(DashIslockLifetime, AVerifiedClsigAtACbTxCommittedHeightPrunes)
{
    LifetimeRig r(36);
    Mempool& mp = r.st.mempool();
    int verified = 0;
    r.m.set_chainlock_verify_fn([&](int32_t, const uint256&, const std::array<uint8_t, 96>&) {
        ++verified;
        return true;
    });
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/361);
    const uint256 a = dash_txid(A);
    r.lock(a, {{r.cbid, 0u}});
    const auto blk = r.block(2, {A}, /*salt=*/362);
    r.connect(blk, 2);
    std::array<uint8_t, 96> s{};
    r.st.set_best_cl(2, s, dash::coin::ClProvenance::ChainCommitted);   // a CbTx committed h=2
    r.chainlock(2, LifetimeRig::hash_of(blk));
    EXPECT_EQ(verified, 1);
    EXPECT_FALSE(mp.verified_islock_held(a));
    EXPECT_EQ(r.st.best_cl_height(), 2) << "the coinbase bestCL rule is unchanged";
    // Not above the last ChainLock pruned at: not even verified.
    r.chainlock(2, LifetimeRig::hash_of(blk));
    EXPECT_EQ(verified, 1);
    // Refused by the verifier: prunes nothing.
    const auto B = make_spend(r.cbid, 1, 80'000, /*salt=*/363);
    const uint256 b = dash_txid(B);
    r.lock(b, {{r.cbid, 1u}});
    const auto blk3 = r.block(3, {B}, /*salt=*/364);
    r.connect(blk3, 3);
    r.m.set_chainlock_verify_fn([](int32_t, const uint256&, const std::array<uint8_t, 96>&) { return false; });
    r.chainlock(3, LifetimeRig::hash_of(blk3));
    EXPECT_TRUE(mp.verified_islock_held(b));
}

// At the byte cap the locks awaiting a ChainLock leave deepest first (lowest
// position height), whatever their adoption order; unconfirmed ones after.
TEST(DashIslockLifetime, ByteCapEvictsTheDeepestConfirmedLockFirst)
{
    LifetimeRig r(37);
    Mempool& mp = r.st.mempool();
    using S = dash::coin::IslockStore;
    mp.set_verified_lock_byte_cap(4 * (S::kLockBytes + S::kInputBytes));
    // u0 unconfirmed (oldest), m5 confirmed at h=5 (adopted second), m3
    // confirmed at h=3 (adopted third), u1 unconfirmed.
    auto make = [&](uint32_t vout, uint32_t salt) {
        const auto tx = make_spend(r.cbid, vout, 40'000, salt);
        r.lock(dash_txid(tx), {{r.cbid, vout}});
        return tx;
    };
    const auto U0 = make(0, 371);
    const auto M5 = make(1, 372);
    const auto M3 = make(2, 373);
    const auto U1 = make(3, 374);
    r.connect(r.block(2, {}, 375), 2);
    r.connect(r.block(3, {M3}, 376), 3);
    r.connect(r.block(4, {}, 377), 4);
    r.connect(r.block(5, {M5}, 378), 5);
    ASSERT_EQ(mp.verified_lock_count(), 4u);
    ASSERT_EQ(mp.verified_locks_awaiting_chainlock(), 2u);

    r.lock(raw256(0xE1), {{raw256(0xE2), 0u}});
    EXPECT_FALSE(mp.verified_islock_held(dash_txid(M3))) << "the deepest confirmed lock first";
    EXPECT_TRUE(mp.verified_islock_held(dash_txid(M5)));
    r.lock(raw256(0xE3), {{raw256(0xE4), 0u}});
    EXPECT_FALSE(mp.verified_islock_held(dash_txid(M5)));
    EXPECT_TRUE(mp.verified_islock_held(dash_txid(U0))) << "confirmed locks before unconfirmed ones";
    r.lock(raw256(0xE5), {{raw256(0xE6), 0u}});
    EXPECT_FALSE(mp.verified_islock_held(dash_txid(U0))) << "then the oldest unconfirmed lock";
    EXPECT_TRUE(mp.verified_islock_held(dash_txid(U1)));
    EXPECT_EQ(mp.verified_locks_cap_evicted(), 3u);
}

// A tx given up on is not asked for again when its lock comes back, for a
// while; a position clear (its confirming block left the chain) asks again.
TEST(DashIslockLifetime, AGivenUpLockedTxIsNotAskedForAgainSoon)
{
    using Q = dash::coin::LockedTxRequester;
    Q q;
    const uint256 a = raw256(0xA7);
    const std::vector<std::string> peers{"p1:9999"};
    ASSERT_TRUE(q.want(a, peers[0], 1'000));
    for (int64_t now = 1'000; now <= 1'120; now += 30) q.tick(now, peers);
    ASSERT_EQ(q.counters().gave_up, 1u);
    EXPECT_FALSE(q.want(a, peers[0], 1'200)) << "given up on lately";
    EXPECT_EQ(q.counters().held_back, 1u);
    EXPECT_TRUE(q.want(a, "", 1'210, /*after_clear=*/true)) << "its confirming block left the chain";
    Q q2;
    q2.want(a, peers[0], 0);
    for (int64_t now = 0; now <= 120; now += 30) q2.tick(now, peers);
    ASSERT_EQ(q2.gave_up_remembered(), 1u);
    EXPECT_TRUE(q2.want(a, peers[0], 120 + q2.limits().gave_up_secs)) << "after gave_up_secs";
}

// The store on its own: index, positions, eviction order, children.
TEST(DashIslockLifetime, LockStoreKeepsItsIndexesConsistent)
{
    using S = dash::coin::IslockStore;
    using dash::coin::ChainPos;
    S s;
    const uint256 t1 = raw256(0x11), t2 = raw256(0x22), t3 = raw256(0x33);
    const S::Outpoint o1{raw256(0x01), 0}, o2{raw256(0x02), 1}, c1{t1, 0};
    EXPECT_TRUE(s.add(t1));
    EXPECT_FALSE(s.add(t1));
    s.claim(t1, o1);
    s.claim(t1, o2);
    EXPECT_EQ(s.bytes(), S::kLockBytes + 2 * S::kInputBytes);
    s.add(t2);
    EXPECT_EQ(s.claim(t2, o2), std::optional<uint256>(t1)) << "an overwrite names the previous lock";
    EXPECT_EQ(s.find(t1)->inputs.size(), 1u);
    s.add(t3);
    s.claim(t3, c1);                                    // spends t1's output
    EXPECT_EQ(s.children_of(t1), std::vector<uint256>{t3});
    const ChainPos p5{5, raw256(0x55)}, p6{6, raw256(0x66)};
    s.set_mined(t1, p5);
    s.set_conflict(t2, p5);
    s.set_mined(t3, p6);
    EXPECT_EQ(s.blocks(5u).size(), 1u);
    EXPECT_EQ(s.blocks().size(), 2u);
    EXPECT_EQ(s.at_block({5, raw256(0x55)}).size(), 2u);
    EXPECT_EQ(s.awaiting_chainlock_count(), 3u);
    EXPECT_EQ(s.eviction_candidate(uint256{}), std::optional<uint256>(t1));
    EXPECT_EQ(s.clear_block({5, raw256(0x55)}), std::vector<uint256>{t1});
    EXPECT_EQ(s.awaiting_chainlock_count(), 1u);
    EXPECT_EQ(s.eviction_candidate(uint256{}), std::optional<uint256>(t3)) << "awaiting first";
    EXPECT_TRUE(s.erase(t1));
    EXPECT_EQ(s.owner(o1), nullptr);
    EXPECT_NE(s.owner(o2), nullptr);
    EXPECT_EQ(s.blocks().size(), 1u);
    EXPECT_TRUE(s.erase(t3));
    EXPECT_TRUE(s.blocks().empty());
    EXPECT_TRUE(s.erase(t2));
    EXPECT_EQ(s.bytes(), 0u);
    EXPECT_EQ(s.outpoint_count(), 0u);
}

// ═══ Unverifiable locks — the signing quorum is not held ═══════════════════
//
// A lock that passes every check Dash Core runs before signature work
// (instantsend/net_instantsend.cpp:238-288@v24.0.5) but names a signing quorum
// we do not hold (an older cycle; the previous cycle while the retained set is
// empty, e.g. after a restart between rotations) keeps its relay-lane outpoint
// exclusion, exclusion-only: no hold short-circuit, nothing in the verified
// store. A verified ChainLock, the expiry, the sub-cap or a verified lock on
// the outpoint releases it. A bad signature against a quorum we hold, or a
// failed pre-signature check, still revokes everything.

using dash::coin::islock::classify_islock;
using dash::coin::islock::islock_passes_prechecks;
using dash::coin::islock::kIslockMaxInputs;

static_assert(kIslockMaxInputs == dash::coin::p2p::MAX_ISDLOCK_INPUTS,
              "the pre-signature input bound is the decode bound (Dash Core MAX_INPUTS)");

namespace {

/// The lifetime rig with the verifier's answer chosen per lock; the N2 sink
/// and the locked-tx request are counted.
struct UnkqRig : LifetimeRig {
    IslockVerifyResult verdict{IslockVerifyResult::QuorumNotHeld};
    int sink_calls{0};
    int missing_calls{0};
    explicit UnkqRig(uint32_t salt) : LifetimeRig(salt)
    {
        m.set_islock_verify_fn(
            [this](const std::vector<std::pair<uint256, uint32_t>>&, const uint256&,
                   const uint256&, const std::array<uint8_t, 96>&) { return verdict; });
        m.set_on_verified_islock(
            [this](const uint256&, const std::vector<std::pair<uint256, uint32_t>>&) { ++sink_calls; });
        m.set_on_locked_tx_missing(
            [this](const uint256&, const std::string&, bool) { ++missing_calls; });
    }
    void lock_as(IslockVerifyResult v, const uint256& txid,
                 const std::vector<std::pair<uint256, uint32_t>>& in)
    {
        verdict = v;
        lock(txid, in);
    }
    std::pair<uint256, uint32_t> op(uint32_t i) const { return {cbid, i}; }
};

/// The production classification (classify_islock) behind the maintainer,
/// with the BLS check stubbed: it passes for a quorum whose pubkey byte 0 is
/// `signer_tag`. A cycle hash resolves through `cycles` (absent: a block the
/// header chain does not hold).
struct ClassifyingRig : UnkqRig {
    std::map<uint256, uint32_t>         cycles;
    std::vector<RotatedQuorumCandidate> active, previous;
    uint32_t                            tip{0};
    uint8_t                             signer_tag{0};
    explicit ClassifyingRig(uint32_t salt) : UnkqRig(salt)
    {
        m.set_islock_verify_fn(
            [this](const std::vector<std::pair<uint256, uint32_t>>& inputs, const uint256& txid,
                   const uint256& cycle_hash, const std::array<uint8_t, 96>&) {
                std::optional<uint32_t> h;
                if (const auto it = cycles.find(cycle_hash); it != cycles.end()) h = it->second;
                return classify_islock(*islock_params(LlmqNetwork::Mainnet), active, previous,
                                       tip, h, inputs, txid,
                                       [this](const auto& pubkey, const uint256&) {
                                           return pubkey[0] == signer_tag;
                                       })
                    .result;
            });
    }
    // What the isdlock handler does with one lock: relay lane, then BLS lane.
    void deliver(const uint256& txid, const std::vector<std::pair<uint256, uint32_t>>& in,
                 const uint256& cycle_hash)
    {
        m.on_islock(txid, in);
        m.on_new_isdlock(in, txid, cycle_hash, sig);
    }
};

} // namespace

// The verifier's classification: Dash Core's pre-signature checks first
// (Invalid), then BadSignature only when a quorum we hold was selected and
// QuorumNotHeld only when none could be.
TEST(DashIsdlockUnknownQuorum, ClassifierTellsTheFourOutcomesApart)
{
    using R = IslockVerifyResult;
    const auto& p = *islock_params(LlmqNetwork::Mainnet);
    const uint32_t I = p.dkg_interval;
    const uint32_t prev_cycle = I * 9000;
    const uint32_t cur_cycle  = I * 9001;
    const uint32_t tip        = cur_cycle + 40;
    const auto active   = cycle(0xB0, cur_cycle);
    const auto previous = cycle(0xA0, prev_cycle);
    const std::vector<std::pair<uint256, uint32_t>> inputs{{raw256(0x10), 1u}};
    const uint256 txid = raw256(0x20);

    int bls = 0, sets = 0;
    auto run = [&](const std::vector<RotatedQuorumCandidate>& act,
                   const std::vector<RotatedQuorumCandidate>& prev, uint32_t at_tip,
                   std::optional<uint32_t> cyc,
                   const std::vector<std::pair<uint256, uint32_t>>& in, const uint256& id,
                   uint8_t tag) {
        bls = 0;
        sets = 0;
        return classify_islock(
            p, [&]() -> const std::vector<RotatedQuorumCandidate>& { ++sets; return act; },
            [&] { ++sets; return prev; }, at_tip, cyc, in, id,
            [&bls, tag](const auto& pubkey, const uint256&) { ++bls; return pubkey[0] == tag; });
    };

    // Pre-signature checks: Invalid, before any candidate set is read.
    EXPECT_EQ(run(active, previous, tip, std::nullopt, inputs, txid, 0xB0).result, R::Invalid)
        << "unknown cycleHash";
    EXPECT_EQ(sets, 0);
    EXPECT_EQ(run(active, previous, tip, cur_cycle + 1, inputs, txid, 0xB0).result, R::Invalid)
        << "cycleHash not on a dkgInterval boundary";
    EXPECT_EQ(sets, 0);
    EXPECT_EQ(run(active, previous, tip, cur_cycle, inputs, uint256{}, 0xB0).result, R::Invalid)
        << "null txid";
    EXPECT_EQ(run(active, previous, tip, cur_cycle, {}, txid, 0xB0).result, R::Invalid)
        << "no inputs";
    EXPECT_EQ(run(active, previous, tip, cur_cycle,
                  {inputs[0], {raw256(0x11), 0u}, inputs[0]}, txid, 0xB0).result, R::Invalid)
        << "an input twice";
    std::vector<std::pair<uint256, uint32_t>> wide;
    wide.reserve(kIslockMaxInputs + 1);
    for (uint32_t i = 0; i <= kIslockMaxInputs; ++i) wide.emplace_back(raw256(0x30), i);
    EXPECT_EQ(run(active, previous, tip, cur_cycle, wide, txid, 0xB0).result, R::Invalid)
        << "more than MAX_INPUTS inputs";
    EXPECT_EQ(sets, 0);
    EXPECT_EQ(bls, 0);
    wide.pop_back();
    EXPECT_TRUE(islock_passes_prechecks(p, wide, txid, cur_cycle)) << "MAX_INPUTS inputs pass";

    // QuorumNotHeld: the checks pass and no quorum we hold is selectable.
    EXPECT_EQ(run(active, previous, tip, I * 8000, inputs, txid, 0xB0).result, R::QuorumNotHeld)
        << "an older cycle";
    EXPECT_EQ(bls, 0);
    EXPECT_EQ(run(active, {}, tip, prev_cycle, inputs, txid, 0xA0).result, R::QuorumNotHeld)
        << "the previous cycle with an empty retained set";
    EXPECT_EQ(bls, 0);
    const uint32_t late_tip = prev_cycle + 31 + previous_cycle_max_age(p) + 1;
    EXPECT_EQ(run(active, previous, late_tip, prev_cycle, inputs, txid, 0xA0).result,
              R::QuorumNotHeld)
        << "the retained set aged out";
    const uint64_t signer = rotated_signer_index(p, gen_islock_request_id(inputs));
    std::vector<RotatedQuorumCandidate> missing;
    for (const auto& c : active)
        if (c.quorum_index != signer) missing.push_back(c);
    EXPECT_EQ(run(missing, previous, tip, cur_cycle, inputs, txid, 0xB0).result,
              R::QuorumNotHeld)
        << "the designated index missing from the set";
    EXPECT_EQ(bls, 0);

    // BadSignature: a quorum we hold was selected, and the signature fails.
    EXPECT_EQ(run(active, previous, tip, cur_cycle, inputs, txid, 0xEE).result, R::BadSignature)
        << "a quorum of the active set";
    EXPECT_EQ(bls, 1);
    EXPECT_EQ(run(active, previous, tip, prev_cycle, inputs, txid, 0xEE).result, R::BadSignature)
        << "a quorum of the retained set";
    EXPECT_EQ(bls, 1);

    // Verified, with its pass.
    auto v = run(active, previous, tip, cur_cycle, inputs, txid, 0xB0);
    EXPECT_EQ(v.result, R::Verified);
    EXPECT_EQ(v.pass, IslockVerifyPass::Active);
    v = run(active, previous, tip, prev_cycle, inputs, txid, 0xA0);
    EXPECT_EQ(v.result, R::Verified);
    EXPECT_EQ(v.pass, IslockVerifyPass::Previous);
}

// KAT 1: an unverifiable lock keeps its outpoint exclusion (a spend of the
// outpoint by another txid stays out of the template) and nothing else: no
// hold short-circuit for its txid, no verified-store entry, no N2 sink, no
// emit-gate belt, no request for its tx.
TEST(DashIsdlockUnknownQuorum, AnUnverifiableLockKeepsItsExclusionAndNothingElse)
{
    UnkqRig r(41);
    Mempool& mp = r.st.mempool();
    mp.set_instantsend_mining_hold(true);
    r.m.on_islock(raw256(0x44), {{raw256(0x45), 0u}});   // a live feed arms the hold
    const auto O = r.op(0);
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/411);
    const uint256 a = dash_txid(A);
    ASSERT_TRUE(mp.add_tx(A));
    ASSERT_FALSE(selected_contains(mp, a)) << "fixture: a young unlocked tx is held";

    r.lock_as(IslockVerifyResult::QuorumNotHeld, a, {O});
    EXPECT_TRUE(mp.unverifiable_islock_kept(a));
    EXPECT_EQ(mp.islock_owner(O), std::optional<uint256>(a)) << "the outpoint exclusion must stay";
    EXPECT_FALSE(mp.islock_txid_known(a)) << "an unverifiable lock must not lock its txid";
    EXPECT_FALSE(selected_contains(mp, a)) << "the 600 s hold still applies to its tx";
    EXPECT_FALSE(mp.verified_islock_held(a));
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 0u);
    EXPECT_EQ(r.sink_calls, 0) << "no forced refresh for an unverifiable lock";
    EXPECT_EQ(r.missing_calls, 0) << "no request for its tx";
    const auto B = make_spend(r.cbid, 0, 80'000, /*salt=*/412);   // another spend of O
    const uint256 b = dash_txid(B);
    EXPECT_FALSE(mp.verified_islock_conflict_in(
                     std::vector<dash::coin::Transaction>{dash::coin::Transaction(B)},
                     std::vector<uint256>{b}).has_value())
        << "no emit-gate belt for an unverifiable lock";

    // The G4 guard alone: B stays out, a spend of another outpoint is selected.
    mp.set_instantsend_mining_hold(false);
    mp.remove_tx(a);
    ASSERT_TRUE(mp.add_tx(B));
    EXPECT_FALSE(selected_contains(mp, b))
        << "a spend of a kept outpoint by another txid entered a template";
    const auto C = make_spend(r.cbid, 1, 80'000, /*salt=*/413);
    ASSERT_TRUE(mp.add_tx(C));
    EXPECT_TRUE(selected_contains(mp, dash_txid(C))) << "the exclusion is per outpoint";
}

// KAT 2 and the verifier rows end to end: the production classification
// behind the maintainer, one lock per row, then a spend of its outpoint by
// another txid. The retained set is empty (a restart between rotations).
TEST(DashIsdlockUnknownQuorum, EachOutcomeActsOnTheRelayLaneLockByItsRule)
{
    using R = IslockVerifyResult;
    const auto& p = *islock_params(LlmqNetwork::Mainnet);
    const uint32_t I = p.dkg_interval;
    const uint32_t prev_cycle = I * 9000;
    const uint32_t cur_cycle  = I * 9001;
    struct Row {
        const char*             what;
        std::optional<uint32_t> cycle_height;
        uint8_t                 signer_tag;
        R                       expect;
    };
    const Row rows[] = {
        {"unknown cycleHash", std::nullopt, 0xB0, R::Invalid},
        {"cycleHash not on a dkgInterval boundary", cur_cycle + 1, 0xB0, R::Invalid},
        {"boundary cycle, signing quorum not held", I * 8000, 0xB0, R::QuorumNotHeld},
        {"previous cycle, retained set empty", prev_cycle, 0xA0, R::QuorumNotHeld},
        {"quorum held, bad signature", cur_cycle, 0xEE, R::BadSignature},
        {"quorum held, signature verifies", cur_cycle, 0xB0, R::Verified},
    };
    uint32_t salt = 50;
    for (const Row& row : rows) {
        SCOPED_TRACE(row.what);
        ClassifyingRig r(++salt);
        Mempool& mp = r.st.mempool();
        r.active = cycle(0xB0, cur_cycle);
        r.tip = cur_cycle + 40;
        r.signer_tag = row.signer_tag;
        const uint256 cycle_hash = raw256(0xC1);
        if (row.cycle_height) r.cycles[cycle_hash] = *row.cycle_height;
        const auto O = r.op(0);
        const uint256 k = dash_txid(make_spend(r.cbid, 0, 90'000, /*salt=*/500 + salt));
        r.deliver(k, {O}, cycle_hash);

        const auto B = make_spend(r.cbid, 0, 80'000, /*salt=*/600 + salt);
        ASSERT_TRUE(mp.add_tx(B));
        const bool excluded = !selected_contains(mp, dash_txid(B));
        switch (row.expect) {
        case R::Invalid:
        case R::BadSignature:
            EXPECT_FALSE(excluded) << "a refused lock must not keep its outpoint excluded";
            EXPECT_EQ(mp.islock_stats().revoked, row.expect == R::BadSignature ? 1u : 0u)
                << "revoked counts bad signatures against a held quorum";
            EXPECT_EQ(mp.islock_outpoint_count(), 0u);
            EXPECT_FALSE(mp.unverifiable_islock_kept(k));
            EXPECT_FALSE(mp.islock_txid_known(k));
            EXPECT_FALSE(mp.verified_islock_held(k));
            break;
        case R::QuorumNotHeld:
            EXPECT_TRUE(excluded) << "the kept exclusion must refuse the other spend";
            EXPECT_EQ(mp.islock_owner(O), std::optional<uint256>(k));
            EXPECT_TRUE(mp.unverifiable_islock_kept(k));
            EXPECT_FALSE(mp.islock_txid_known(k));
            EXPECT_FALSE(mp.verified_islock_held(k));
            break;
        case R::Verified:
            EXPECT_TRUE(excluded);
            EXPECT_TRUE(mp.verified_islock_held(k));
            EXPECT_TRUE(mp.islock_txid_known(k));
            EXPECT_FALSE(mp.unverifiable_islock_kept(k));
            break;
        }
    }
}

// KAT 3: a verified ChainLock on a block of the active chain at or below its
// height that confirms the locked tx, or spends a locked outpoint with another
// tx, releases the kept exclusion (the lock lifetime of the relay-lane store).
TEST(DashIsdlockUnknownQuorum, AVerifiedChainLockReleasesTheKeptExclusion)
{
    UnkqRig r(42);
    Mempool& mp = r.st.mempool();

    // Its own tx confirmed at h=3: a ChainLock at h=2 leaves it, at h=3 ends it.
    const auto O = r.op(0);
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/421);
    const uint256 a = dash_txid(A);
    r.lock_as(IslockVerifyResult::QuorumNotHeld, a, {O});
    ASSERT_TRUE(mp.unverifiable_islock_kept(a));
    const auto b2 = r.block(2, {}, /*salt=*/422);
    r.connect(b2, 2);
    const auto b3 = r.block(3, {A}, /*salt=*/423);
    r.connect(b3, 3);
    EXPECT_TRUE(mp.unverifiable_islock_kept(a)) << "a block connect does not end it";
    ASSERT_TRUE(mp.lock_mined_at(a, false).has_value());
    EXPECT_EQ(mp.lock_mined_at(a, false)->height, 3u);
    r.chainlock(2, LifetimeRig::hash_of(b2));
    EXPECT_TRUE(mp.unverifiable_islock_kept(a)) << "a ChainLock below its block does not end it";
    r.chainlock(3, LifetimeRig::hash_of(b3));
    EXPECT_FALSE(mp.unverifiable_islock_kept(a)) << "the ChainLock on its block releases it";
    EXPECT_FALSE(mp.islock_owner(O).has_value());

    // Another tx spends its outpoint at h=4: a ChainLock at h=5 releases it.
    const auto O2 = r.op(1);
    const uint256 k = raw256(0x5c);
    r.lock_as(IslockVerifyResult::QuorumNotHeld, k, {O2});
    ASSERT_TRUE(mp.unverifiable_islock_kept(k));
    const auto B2 = make_spend(r.cbid, 1, 80'000, /*salt=*/424);
    const auto b4 = r.block(4, {B2}, /*salt=*/425);
    r.connect(b4, 4);
    const auto b5 = r.block(5, {}, /*salt=*/426);
    r.connect(b5, 5);
    EXPECT_TRUE(mp.unverifiable_islock_kept(k));
    r.chainlock(5, LifetimeRig::hash_of(b5));
    EXPECT_FALSE(mp.unverifiable_islock_kept(k))
        << "a ChainLocked spend of its outpoint by another tx releases it";
    EXPECT_FALSE(mp.islock_owner(O2).has_value());
    EXPECT_EQ(mp.unverifiable_lock_count(), 0u);
    EXPECT_EQ(mp.relay_lock_count(), 0u);
    EXPECT_EQ(mp.islock_stats().released_chainlock, 2u);
    EXPECT_EQ(mp.islock_stats().released_expiry, 0u);
}

// The expiry: an exclusion kept longer than UNVERIFIABLE_LOCK_KEEP_SECS
// (336 h, Dash Core DEFAULT_MEMPOOL_EXPIRY_HOURS) is released, strictly older
// only (CTxMemPool::Expire); every block connect of the active chain runs it.
TEST(DashIsdlockUnknownQuorum, TheExpiryReleasesAKeptExclusion)
{
    UnkqRig r(43);
    Mempool& mp = r.st.mempool();
    constexpr int64_t kKeep = Mempool::UNVERIFIABLE_LOCK_KEEP_SECS;
    static_assert(kKeep == 336 * 3600, "Dash Core DEFAULT_MEMPOOL_EXPIRY_HOURS");

    const auto O = r.op(0);
    const uint256 k = raw256(0x5d);
    const int64_t t0 = std::time(nullptr);
    r.lock_as(IslockVerifyResult::QuorumNotHeld, k, {O});
    ASSERT_TRUE(mp.unverifiable_islock_kept(k));
    EXPECT_EQ(mp.expire_unverifiable_islocks(t0 + kKeep), 0u) << "not older than the expiry yet";
    EXPECT_TRUE(mp.unverifiable_islock_kept(k));
    EXPECT_EQ(mp.expire_unverifiable_islocks(t0 + kKeep + 60), 1u);
    EXPECT_FALSE(mp.unverifiable_islock_kept(k));
    EXPECT_FALSE(mp.islock_owner(O).has_value());
    const auto B = make_spend(r.cbid, 0, 80'000, /*salt=*/431);
    ASSERT_TRUE(mp.add_tx(B));
    EXPECT_TRUE(selected_contains(mp, dash_txid(B))) << "an expired exclusion kept a spend out";

    // The boundary, at a fixed mark.
    const auto O2 = r.op(1);
    const uint256 k2 = raw256(0x5e);
    constexpr int64_t T = 1'000'000'000;
    mp.add_islock(k2, {O2});
    ASSERT_TRUE(mp.keep_unverifiable_islock(k2, {O2}, T).kept);
    EXPECT_EQ(mp.expire_unverifiable_islocks(T + kKeep), 0u);
    EXPECT_EQ(mp.expire_unverifiable_islocks(T + kKeep + 1), 1u);

    // A block connect runs the expiry: a lock marked longer ago leaves, one
    // marked now stays.
    const auto O3 = r.op(2);
    const auto O4 = r.op(3);
    const uint256 k3 = raw256(0x5f);
    const uint256 k4 = raw256(0x60);
    r.lock_as(IslockVerifyResult::QuorumNotHeld, k4, {O4});
    mp.add_islock(k3, {O3});
    ASSERT_TRUE(mp.keep_unverifiable_islock(k3, {O3}, std::time(nullptr) - kKeep - 10).kept);
    r.connect(r.block(2, {}, /*salt=*/432), 2);
    EXPECT_FALSE(mp.unverifiable_islock_kept(k3)) << "a block connect must run the expiry";
    EXPECT_TRUE(mp.unverifiable_islock_kept(k4));
    EXPECT_EQ(mp.unverifiable_locks_released(), 3u);
    EXPECT_EQ(mp.islock_stats().released_expiry, 3u);
    EXPECT_EQ(mp.islock_stats().released_cap, 0u);
}

// KAT 4 and the sub-cap: past MAX_UNVERIFIABLE_LOCK_OUTPOINTS the oldest
// exclusion-only locks leave, and only they: every verified lock, its
// relay-lane copy and another relay-lane lock stay, within the relay-lane
// store's bounds.
TEST(DashIsdlockUnknownQuorum, TheSubCapReleasesTheOldestKeptLocksAndNothingElse)
{
    UnkqRig r(44);
    Mempool& mp = r.st.mempool();
    constexpr size_t kCap = Mempool::MAX_UNVERIFIABLE_LOCK_OUTPOINTS;
    static_assert(kCap == 25'000, "a quarter of the relay-lane store's 100,000 outpoints");

    // The oldest locks of the relay-lane store: three verified, one relay-lane only.
    std::vector<uint256> v;
    for (uint32_t i = 0; i < 3; ++i) {
        v.push_back(raw256(static_cast<uint8_t>(0x80 + i)));
        r.lock_as(IslockVerifyResult::Verified, v.back(), {r.op(i)});
    }
    const uint256 relay_only = raw256(0x90);
    r.m.on_islock(relay_only, {r.op(3)});
    ASSERT_EQ(mp.verified_islock_outpoint_count(), 3u);

    auto kept_txid = [](uint32_t i) {
        uint256 t;
        for (size_t k = 0; k < 4; ++k) t.data()[k] = static_cast<uint8_t>(i >> (8 * k));
        t.data()[31] = 0x6e;
        return t;
    };
    const int64_t t0 = std::time(nullptr);
    for (uint32_t i = 0; i < kCap + 10; ++i) {
        const uint256 t = kept_txid(i);
        mp.add_islock(t, {{t, 0u}});
        mp.keep_unverifiable_islock(t, {{t, 0u}}, t0);
    }
    EXPECT_EQ(mp.unverifiable_lock_outpoints(), kCap);
    EXPECT_EQ(mp.unverifiable_lock_count(), kCap);
    EXPECT_EQ(mp.unverifiable_locks_released(), 10u);
    const auto st = mp.islock_stats();
    EXPECT_EQ(st.released_cap, 10u);
    EXPECT_EQ(st.released_expiry, 0u);
    EXPECT_EQ(st.unverified_kept, kCap);
    EXPECT_EQ(st.unverified_cap, kCap);
    EXPECT_EQ(st.verified_held, 3u);
    for (uint32_t i = 0; i < 10; ++i)
        EXPECT_FALSE(mp.unverifiable_islock_kept(kept_txid(i))) << "the oldest leave first";
    EXPECT_TRUE(mp.unverifiable_islock_kept(kept_txid(10)));
    EXPECT_TRUE(mp.unverifiable_islock_kept(kept_txid(kCap + 9)));

    for (uint32_t i = 0; i < 3; ++i) {
        EXPECT_TRUE(mp.verified_islock_held(v[i]));
        EXPECT_TRUE(mp.islock_txid_known(v[i])) << "a verified lock's relay-lane copy left";
        EXPECT_EQ(mp.islock_owner(r.op(i)), std::optional<uint256>(v[i]));
    }
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 3u);
    EXPECT_TRUE(mp.islock_txid_known(relay_only)) << "a relay-lane lock left at the sub-cap";
    EXPECT_EQ(mp.islock_owner(r.op(3)), std::optional<uint256>(relay_only));
    EXPECT_EQ(mp.relay_lock_count(), kCap + 4);
    EXPECT_LE(mp.relay_lock_count(), 100'000u);
    EXPECT_LE(mp.islock_outpoint_count(), 100'000u);
    const auto B = make_spend(r.cbid, 0, 80'000, /*salt=*/441);   // spends a verified-locked outpoint
    ASSERT_TRUE(mp.add_tx(B));
    EXPECT_FALSE(selected_contains(mp, dash_txid(B)));
}

// KAT 5: a later verified copy of the same lock locks it as usual; a verified
// lock by another txid on a kept outpoint takes it, and the kept lock leaves
// whole. A refused lock by another txid on a kept outpoint leaves the kept
// lock in place; an unverifiable one co-claims the outpoint (contested).
TEST(DashIsdlockUnknownQuorum, AVerifiedCopyLocksItAndAVerifiedLockTakesItsOutpoint)
{
    UnkqRig r(45);
    Mempool& mp = r.st.mempool();
    mp.set_instantsend_mining_hold(true);
    r.m.on_islock(raw256(0x44), {{raw256(0x45), 0u}});   // a live feed arms the hold

    // (1) The same lock, verified later.
    const auto O = r.op(0);
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/451);
    const uint256 a = dash_txid(A);
    ASSERT_TRUE(mp.add_tx(A));
    r.lock_as(IslockVerifyResult::QuorumNotHeld, a, {O});
    ASSERT_TRUE(mp.unverifiable_islock_kept(a));
    ASSERT_FALSE(selected_contains(mp, a));
    r.lock_as(IslockVerifyResult::Verified, a, {O});
    EXPECT_FALSE(mp.unverifiable_islock_kept(a));
    EXPECT_TRUE(mp.islock_txid_known(a));
    EXPECT_TRUE(mp.verified_islock_held(a));
    EXPECT_EQ(mp.islock_owner(O), std::optional<uint256>(a));
    EXPECT_EQ(mp.verified_islock_outpoint_count(), 1u);
    EXPECT_TRUE(selected_contains(mp, a)) << "the verified copy lifts the hold";
    EXPECT_EQ(r.sink_calls, 1);
    EXPECT_EQ(r.missing_calls, 0) << "its tx is pooled";

    // (2) A verified lock by another txid on one of a kept lock's outpoints:
    //     the kept lock leaves whole.
    const auto O2 = r.op(1);
    const auto O3 = r.op(2);
    const uint256 k = raw256(0x6a);
    r.lock_as(IslockVerifyResult::QuorumNotHeld, k, {O2, O3});
    ASSERT_EQ(mp.unverifiable_lock_outpoints(), 2u);
    const auto V = make_spend(r.cbid, 1, 80'000, /*salt=*/452);   // spends O2
    const uint256 v = dash_txid(V);
    ASSERT_TRUE(mp.add_tx(V));
    r.lock_as(IslockVerifyResult::Verified, v, {O2});
    EXPECT_EQ(mp.islock_owner(O2), std::optional<uint256>(v)) << "the verified lock wins the outpoint";
    EXPECT_TRUE(selected_contains(mp, v));
    EXPECT_FALSE(mp.unverifiable_islock_kept(k)) << "the kept lock must leave whole";
    EXPECT_FALSE(mp.islock_owner(O3).has_value()) << "its other outpoint must go with it";
    EXPECT_EQ(mp.unverifiable_lock_count(), 0u);

    // (3) Another txid's lock on a kept outpoint.
    const auto O4 = r.op(3);
    const auto O5 = r.op(4);
    const uint256 k3 = raw256(0x7a);
    r.lock_as(IslockVerifyResult::QuorumNotHeld, k3, {O4});
    ASSERT_TRUE(mp.unverifiable_islock_kept(k3));
    r.lock_as(IslockVerifyResult::BadSignature, raw256(0x7b), {O4});
    EXPECT_EQ(mp.islock_owner(O4), std::optional<uint256>(k3))
        << "a bad-signature lock lifted a kept exclusion";
    EXPECT_FALSE(mp.islock_txid_known(raw256(0x7b)));
    r.lock_as(IslockVerifyResult::Invalid, raw256(0x7b), {O4});
    EXPECT_EQ(mp.islock_owner(O4), std::optional<uint256>(k3));
    r.lock_as(IslockVerifyResult::QuorumNotHeld, raw256(0x7c), {O4});
    EXPECT_EQ(mp.islock_owner(O4), std::optional<uint256>(k3));
    EXPECT_TRUE(mp.unverifiable_islock_kept(raw256(0x7c))) << "it co-claims the outpoint";
    EXPECT_TRUE(mp.islock_contested(O4));
    // A refused copy naming the kept txid changes nothing.
    r.lock_as(IslockVerifyResult::BadSignature, k3, {O5});
    EXPECT_TRUE(mp.unverifiable_islock_kept(k3));
    EXPECT_EQ(mp.islock_owner(O4), std::optional<uint256>(k3));
    EXPECT_FALSE(mp.islock_owner(O5).has_value());
}

// The store: an exclusion-only lock keeps its claims, is not locked, and is
// counted and ordered for the sub-cap; a verified copy locks it again.
TEST(DashIsdlockUnknownQuorum, LockStoreKeepsExclusionOnlyBookkeepingConsistent)
{
    using S = dash::coin::IslockStore;
    S s;
    const uint256 t1 = raw256(0x11), t2 = raw256(0x22);
    const S::Outpoint o1{raw256(0x01), 0}, o2{raw256(0x02), 1}, o3{raw256(0x03), 2};
    s.add(t1);
    s.claim(t1, o1);
    s.claim(t1, o2);
    s.add(t2);
    s.claim(t2, o3);
    EXPECT_TRUE(s.set_exclusion_only(t2, 200));
    EXPECT_TRUE(s.set_exclusion_only(t1, 300));
    EXPECT_FALSE(s.set_exclusion_only(t1, 100)) << "a marked lock keeps its first mark";
    EXPECT_FALSE(s.is_locked(t1));
    EXPECT_TRUE(s.has(t1));
    EXPECT_EQ(s.owner(o1) ? *s.owner(o1) : uint256{}, t1);
    EXPECT_EQ(s.exclusion_only_count(), 2u);
    EXPECT_EQ(s.exclusion_only_outpoints(), 3u);
    ASSERT_TRUE(s.oldest_exclusion_only().has_value());
    EXPECT_EQ(s.oldest_exclusion_only()->txid, t2);
    EXPECT_EQ(s.oldest_exclusion_only()->marked_at, 200);
    EXPECT_TRUE(s.release(o2, t1));
    EXPECT_EQ(s.exclusion_only_outpoints(), 2u);
    EXPECT_TRUE(s.clear_exclusion_only(t1));
    EXPECT_TRUE(s.is_locked(t1));
    EXPECT_EQ(s.exclusion_only_outpoints(), 1u);
    EXPECT_TRUE(s.erase(t2));
    EXPECT_EQ(s.exclusion_only_count(), 0u);
    EXPECT_EQ(s.exclusion_only_outpoints(), 0u);
    EXPECT_FALSE(s.oldest_exclusion_only().has_value());
}

// Two unverified claims on an outpoint for different txids, one of them kept:
// the outpoint is contested and the G4 guard refuses every spend of it, in
// either order; a verified lock on it then rules as before.
TEST(DashIsdlockUnknownQuorum, TwoUnverifiedClaimsOnAnOutpointExcludeEverySpender)
{
    constexpr auto QNH = IslockVerifyResult::QuorumNotHeld;
    for (const bool swapped : {false, true}) {
        SCOPED_TRACE(swapped ? "swapped" : "as listed");
        UnkqRig r(swapped ? 94 : 92);
        Mempool& mp = r.st.mempool();
        const auto O = r.op(0);
        const auto X = make_spend(r.cbid, 0, 90'000, /*salt=*/921);
        const uint256 x = dash_txid(X);
        const auto A = make_spend(r.cbid, 0, 80'000, /*salt=*/922);
        const uint256 a = dash_txid(A);
        ASSERT_TRUE(mp.add_tx(X));
        r.lock_as(QNH, swapped ? a : x, {O});
        r.lock_as(QNH, swapped ? x : a, {O});
        EXPECT_TRUE(mp.islock_contested(O));
        EXPECT_TRUE(mp.unverifiable_islock_kept(x));
        EXPECT_TRUE(mp.unverifiable_islock_kept(a));
        EXPECT_EQ(mp.islock_stats().contested, 1u);
        if (!mp.contains(x)) ASSERT_TRUE(mp.add_tx(X));
        EXPECT_FALSE(selected_contains(mp, x)) << "a spend of a contested outpoint entered a template";
        mp.remove_tx(x);
        ASSERT_TRUE(mp.add_tx(A));
        EXPECT_FALSE(selected_contains(mp, a)) << "every spend of a contested outpoint is refused";

        r.lock_as(IslockVerifyResult::Verified, a, {O});
        EXPECT_FALSE(mp.islock_contested(O)) << "a verified lock settles the outpoint";
        EXPECT_FALSE(mp.unverifiable_islock_kept(x)) << "a kept lock of another txid leaves whole";
        EXPECT_EQ(mp.islock_owner(O), std::optional<uint256>(a));
        EXPECT_TRUE(selected_contains(mp, a));
    }
}

// A later copy of a kept txid naming other outpoints claims them too; a
// verified copy then drops the outpoints it does not name.
TEST(DashIsdlockUnknownQuorum, AKeptTxidClaimsTheOutpointsOfALaterCopy)
{
    UnkqRig r(93);
    Mempool& mp = r.st.mempool();
    const auto O = r.op(0);
    const auto Oo = r.op(5);
    const auto X = make_spend(r.cbid, 0, 90'000, /*salt=*/931);   // spends O
    const uint256 x = dash_txid(X);
    ASSERT_TRUE(mp.add_tx(X));
    const uint256 a = dash_txid(make_spend(r.cbid, 0, 80'000, /*salt=*/932));
    r.lock_as(IslockVerifyResult::QuorumNotHeld, a, {Oo});
    r.lock_as(IslockVerifyResult::QuorumNotHeld, a, {O});
    EXPECT_EQ(mp.islock_owner(O), std::optional<uint256>(a)) << "the later copy's outpoint must be claimed";
    EXPECT_EQ(mp.islock_owner(Oo), std::optional<uint256>(a));
    EXPECT_EQ(mp.unverifiable_lock_outpoints(), 2u);
    EXPECT_FALSE(mp.islock_txid_known(a));
    EXPECT_FALSE(selected_contains(mp, x)) << "a spend of the later copy's outpoint entered a template";

    r.lock_as(IslockVerifyResult::Verified, a, {O});
    EXPECT_FALSE(mp.islock_owner(Oo).has_value())
        << "an outpoint the verified lock does not name stayed claimed";
    EXPECT_EQ(mp.islock_owner(O), std::optional<uint256>(a));
    EXPECT_TRUE(mp.islock_txid_known(a));
    EXPECT_FALSE(mp.contains(x)) << "the verified lock evicts the other spend";
    EXPECT_EQ(mp.unverifiable_lock_count(), 0u);
}

// The contested mark goes with the last lock claiming the outpoint: it stays
// while one of them is held. A ChainLock on a block spending the outpoint
// releases every claimant.
TEST(DashIsdlockUnknownQuorum, AContestedOutpointIsReleasedWithItsLastLock)
{
    constexpr int64_t kKeep = Mempool::UNVERIFIABLE_LOCK_KEEP_SECS;
    {
        SCOPED_TRACE("expiry");
        UnkqRig r(95);
        Mempool& mp = r.st.mempool();
        const auto O = r.op(0);
        const uint256 k1 = raw256(0xa1);
        const uint256 k2 = raw256(0xa2);
        constexpr int64_t T = 1'000'000'000;
        mp.add_islock(k1, {O});
        ASSERT_TRUE(mp.keep_unverifiable_islock(k1, {O}, T).kept);
        mp.add_islock(k2, {O});
        ASSERT_TRUE(mp.keep_unverifiable_islock(k2, {O}, T + 100).kept);
        ASSERT_TRUE(mp.islock_contested(O));
        const auto B = make_spend(r.cbid, 0, 80'000, /*salt=*/951);
        const uint256 b = dash_txid(B);
        ASSERT_TRUE(mp.add_tx(B));
        EXPECT_FALSE(selected_contains(mp, b));
        EXPECT_EQ(mp.expire_unverifiable_islocks(T + kKeep + 1), 1u);
        EXPECT_FALSE(mp.unverifiable_islock_kept(k1));
        EXPECT_TRUE(mp.islock_contested(O)) << "the mark stays while a claimant is held";
        EXPECT_FALSE(selected_contains(mp, b));
        EXPECT_EQ(mp.expire_unverifiable_islocks(T + kKeep + 101), 1u);
        EXPECT_FALSE(mp.islock_contested(O)) << "the mark goes with the last lock";
        EXPECT_FALSE(mp.islock_owner(O).has_value());
        EXPECT_TRUE(selected_contains(mp, b));
        EXPECT_EQ(mp.islock_stats().contested, 0u);
    }
    {
        SCOPED_TRACE("ChainLock");
        UnkqRig r(96);
        Mempool& mp = r.st.mempool();
        const auto O = r.op(1);
        const auto X = make_spend(r.cbid, 1, 90'000, /*salt=*/961);
        const uint256 x = dash_txid(X);
        const uint256 a = raw256(0xa3);
        r.lock_as(IslockVerifyResult::QuorumNotHeld, x, {O});
        r.lock_as(IslockVerifyResult::QuorumNotHeld, a, {O});
        ASSERT_TRUE(mp.islock_contested(O));
        const auto b2 = r.block(2, {X}, /*salt=*/962);
        r.connect(b2, 2);
        EXPECT_TRUE(mp.islock_contested(O)) << "a block connect does not end it";
        r.chainlock(2, LifetimeRig::hash_of(b2));
        EXPECT_FALSE(mp.unverifiable_islock_kept(x)) << "its tx is ChainLocked";
        EXPECT_FALSE(mp.unverifiable_islock_kept(a))
            << "a ChainLocked spend of its outpoint by another tx releases it";
        EXPECT_FALSE(mp.islock_contested(O));
        EXPECT_EQ(mp.islock_stats().released_chainlock, 2u);
    }
}

// A lock whose own outpoints exceed the sub-cap is not kept (revoked as a
// refused lock) and releases nothing: the kept locks stay.
TEST(DashIsdlockUnknownQuorum, ALockWiderThanTheSubCapIsNotKeptAndTheKeptSetStays)
{
    UnkqRig r(91);
    Mempool& mp = r.st.mempool();
    constexpr size_t kCap = Mempool::MAX_UNVERIFIABLE_LOCK_OUTPOINTS;
    const int64_t t0 = std::time(nullptr);
    std::vector<uint256> kept;
    for (uint32_t i = 0; i < 100; ++i) {
        uint256 t;
        for (size_t b = 0; b < 4; ++b) t.data()[b] = static_cast<uint8_t>(i >> (8 * b));
        t.data()[31] = 0x5e;
        mp.add_islock(t, {{t, 0u}});
        ASSERT_TRUE(mp.keep_unverifiable_islock(t, {{t, 0u}}, t0).kept);
        kept.push_back(t);
    }
    const auto wide = wide_inputs(0x77, kCap + 1);
    const uint256 w = raw256(0x99);
    mp.add_islock(w, wide);
    const auto res = mp.keep_unverifiable_islock(w, wide, t0 + 1);
    EXPECT_FALSE(res.kept);
    EXPECT_TRUE(res.over_cap);
    EXPECT_EQ(res.released, 0u);
    EXPECT_FALSE(mp.islock_txid_known(w));
    EXPECT_FALSE(mp.islock_owner(wide.front()).has_value()) << "the wide lock must be revoked";
    EXPECT_EQ(mp.unverifiable_lock_count(), 100u) << "the kept locks must stay";
    for (const auto& t : kept) EXPECT_TRUE(mp.unverifiable_islock_kept(t));
    EXPECT_EQ(mp.islock_stats().released_cap, 0u);

    // One that fits beside them, through the maintainer, is kept.
    const auto fits = wide_inputs(0x78, kCap - 100);
    r.lock_as(IslockVerifyResult::QuorumNotHeld, raw256(0x98), fits);
    EXPECT_TRUE(mp.unverifiable_islock_kept(raw256(0x98)));
    EXPECT_EQ(mp.unverifiable_lock_outpoints(), kCap);
    EXPECT_EQ(mp.unverifiable_lock_count(), 101u);
}

// A cycle whose quorum at the designated index is not held is QuorumNotHeld,
// also with that index's quorum of the previous cycle held (Dash Core's
// per-index fallback is a separate item).
TEST(DashIsdlockUnknownQuorum, ACycleWithoutTheDesignatedIndexIsNotHeld)
{
    const auto& p = *islock_params(LlmqNetwork::Mainnet);
    const uint32_t cyc = p.dkg_interval * 8000u;
    const std::vector<std::pair<uint256, uint32_t>> in{{raw256(0x21), 0u}};
    const uint64_t idx = rotated_signer_index(p, gen_islock_request_id(in));
    std::vector<RotatedQuorumCandidate> active, previous;
    for (const auto& c : cycle(0xB0, cyc))
        if (c.quorum_index != idx) active.push_back(c);
    for (const auto& c : cycle(0xA0, cyc - p.dkg_interval))
        if (c.quorum_index == idx) previous.push_back(c);
    ASSERT_EQ(previous.size(), 1u);
    int bls = 0;
    const auto out = classify_islock(p, active, previous, cyc + 20, cyc, in, raw256(0x22),
                                     [&bls](const auto&, const uint256&) { ++bls; return true; });
    EXPECT_EQ(out.result, IslockVerifyResult::QuorumNotHeld);
    EXPECT_EQ(bls, 0) << "no quorum may be selected for it";
}

// An exclusion-only lock the relay-lane count bound releases is counted.
TEST(DashIsdlockUnknownQuorum, TheRelayBoundCountsTheKeptLocksItReleases)
{
    UnkqRig r(97);
    Mempool& mp = r.st.mempool();
    const uint256 kept = raw256(0xb1);
    r.lock_as(IslockVerifyResult::QuorumNotHeld, kept, {r.op(0)});
    ASSERT_TRUE(mp.unverifiable_islock_kept(kept));
    for (uint32_t i = 0; i < 100'000u; ++i) {
        uint256 t;
        for (size_t b = 0; b < 4; ++b) t.data()[b] = static_cast<uint8_t>(i >> (8 * b));
        t.data()[31] = 0x7f;
        mp.add_islock(t, {{t, 0u}});
    }
    EXPECT_FALSE(mp.unverifiable_islock_kept(kept)) << "the oldest lock leaves at the count bound";
    EXPECT_EQ(mp.islock_stats().released_relay_bound, 1u);
    EXPECT_EQ(mp.relay_lock_count(), 100'000u);
}

// The store's contested claims: a co-claim sits in the lock's input set, a
// claim on a contested outpoint keeps the others, the owner leaving hands the
// entry to a co-claimant, and the mark goes with the last claim.
TEST(DashIsdlockUnknownQuorum, LockStoreKeepsContestedClaimsConsistent)
{
    using S = dash::coin::IslockStore;
    S s;
    const uint256 t1 = raw256(0x11), t2 = raw256(0x22), t3 = raw256(0x33);
    const S::Outpoint o{raw256(0x01), 0};
    s.add(t1);
    s.add(t2);
    s.add(t3);
    s.claim(t1, o);
    EXPECT_FALSE(s.co_claim(t1, o)) << "the owner does not co-claim";
    EXPECT_TRUE(s.co_claim(t2, o));
    EXPECT_TRUE(s.contested(o));
    EXPECT_EQ(s.claimants(o), (std::vector<uint256>{t1, t2}));
    EXPECT_EQ(s.find(t2)->inputs.count(o), 1u);
    EXPECT_EQ(s.bytes(), 3 * S::kLockBytes + 2 * S::kInputBytes);
    EXPECT_FALSE(s.claim(t3, o).has_value()) << "no claim is dropped on a contested outpoint";
    EXPECT_EQ(*s.owner(o), t3);
    EXPECT_EQ(s.claimants(o).size(), 3u);
    EXPECT_TRUE(s.erase(t3));
    ASSERT_NE(s.owner(o), nullptr);
    EXPECT_TRUE(s.contested(o));
    EXPECT_TRUE(s.release(o, t1));
    EXPECT_EQ(s.claimants(o), std::vector<uint256>{t2});
    EXPECT_TRUE(s.contested(o)) << "the mark stays while a claim does";
    EXPECT_TRUE(s.erase(t2));
    EXPECT_FALSE(s.contested(o));
    EXPECT_EQ(s.owner(o), nullptr);
    EXPECT_EQ(s.contested_count(), 0u);
    EXPECT_EQ(s.outpoint_count(), 0u);
}

// The guard's precedence: a verified lock on an outpoint decides alone (its
// tx stays eligible, every other spender is refused), also on a contested
// outpoint; without one a contested outpoint refuses every spender.
TEST(DashIsdlockUnknownQuorum, AVerifiedLockOnAnOutpointDecidesTheGuardAlone)
{
    using S = dash::coin::IslockStore;
    using dash::coin::islock_g4_refuses;
    S verified, relay;
    const S::Outpoint o{raw256(0x01), 0};
    const uint256 v = raw256(0x0a), k1 = raw256(0x0b), k2 = raw256(0x0c), other = raw256(0x0d);
    relay.add(k1);
    relay.add(k2);
    relay.claim(k1, o);
    ASSERT_TRUE(relay.co_claim(k2, o));
    ASSERT_TRUE(relay.contested(o));
    for (const auto& t : {v, k1, k2, other})
        EXPECT_TRUE(islock_g4_refuses(verified, relay, o, t)) << "a contested outpoint refuses every spender";
    verified.add(v);
    verified.claim(v, o);
    EXPECT_FALSE(islock_g4_refuses(verified, relay, o, v))
        << "a verified lock's tx must stay eligible on a contested outpoint";
    for (const auto& t : {k1, k2, other})
        EXPECT_TRUE(islock_g4_refuses(verified, relay, o, t));
    S none, single;
    single.add(k1);
    single.claim(k1, o);
    EXPECT_FALSE(islock_g4_refuses(none, single, o, k1));
    EXPECT_TRUE(islock_g4_refuses(none, single, o, other));
    EXPECT_FALSE(islock_g4_refuses(none, none, o, other));
}

// A verified lock and unverifiable locks of other txids on one outpoint, in
// either order: the verified lock's tx stays eligible, every other spender
// is refused, and the outpoint is not contested.
TEST(DashIsdlockUnknownQuorum, AVerifiedLockKeepsItsTxEligibleInEitherOrder)
{
    constexpr auto QNH = IslockVerifyResult::QuorumNotHeld;
    for (const bool verified_later : {false, true}) {
        SCOPED_TRACE(verified_later ? "unverifiable, then verified" : "verified, then unverifiable");
        UnkqRig r(verified_later ? 99 : 98);
        Mempool& mp = r.st.mempool();
        const auto O = r.op(0);
        const auto O2 = r.op(1);
        const auto V = make_spend(r.cbid, 0, 90'000, /*salt=*/981);   // the verified lock's tx
        const uint256 v = dash_txid(V);
        const uint256 u = raw256(0xc5);
        const uint256 u2 = raw256(0xc6);
        if (verified_later) {
            r.lock_as(QNH, u, {O, O2});
            r.lock_as(QNH, u2, {O});
            ASSERT_TRUE(mp.islock_contested(O));
        }
        r.lock_as(IslockVerifyResult::Verified, v, {O});
        if (!verified_later) {
            r.lock_as(QNH, u, {O, O2});
            r.lock_as(QNH, u2, {O});
        }
        EXPECT_EQ(mp.islock_owner(O), std::optional<uint256>(v));
        EXPECT_FALSE(mp.islock_contested(O)) << "an outpoint a verified lock owns is not contested";
        EXPECT_FALSE(mp.unverifiable_islock_kept(u2)) << "its only outpoint belongs to the verified lock";
        if (verified_later) {
            EXPECT_FALSE(mp.unverifiable_islock_kept(u)) << "a kept lock of another txid leaves whole";
            EXPECT_FALSE(mp.islock_owner(O2).has_value());
        } else {
            EXPECT_TRUE(mp.unverifiable_islock_kept(u)) << "it keeps its other outpoint";
            EXPECT_EQ(mp.islock_owner(O2), std::optional<uint256>(u));
        }
        if (!mp.contains(v)) ASSERT_TRUE(mp.add_tx(V));
        EXPECT_TRUE(selected_contains(mp, v)) << "the verified lock's tx must stay eligible";
        mp.remove_tx(v);
        const auto W = make_spend(r.cbid, 0, 80'000, /*salt=*/982);   // another spend of O
        ASSERT_TRUE(mp.add_tx(W));
        EXPECT_FALSE(selected_contains(mp, dash_txid(W)));
    }
}

// ═══ Locks held at start: the lock drain ═════════════════════════════════════
//
// A node starts with empty lock stores. Dash Core re-serves the ISDLOCK invs
// of the txs in its pool only in reply to `mempool` (net_processing.cpp:
// 6635-6673@v24.0.5); the coin-P2P client's lock drain asks for it and pulls
// the isdlock invs of the reply only. The locks reach the maintainer through
// the isdlock handler, wired as main_dash wires it: a drained lock arms the
// outpoint guard and its tx is not asked for.

namespace {

struct DrainNodeRig : LifetimeRig {
    boost::asio::io_context                                     ioc;
    dash::interfaces::Node                                      coin_state;
    dash::Config                                                config{"dash-islock-drain-kat"};
    dash::coin::p2p::CoinClient<dash::Config>                   client{&ioc, &coin_state, &config,
                                                                       "ISLOCK-DRAIN-KAT"};
    std::vector<std::shared_ptr<void>>                          subs;
    int64_t                                                     now{2'000'000};
    NetService                                                  peer{"192.0.2.31", 19999};
    NetService                                                  relay_peer{"192.0.2.32", 19999};
    std::vector<std::string>                                    commands;   // written to `peer`
    std::vector<std::pair<uint32_t, uint256>>                   asked;      // getdata entries, `peer`
    std::vector<std::pair<std::string, uint256>>                tx_asks;    // getdata(MSG_TX), any peer
    std::map<uint256, std::vector<unsigned char>>               locks;      // inv hash -> isdlock payload

    explicit DrainNodeRig(uint32_t salt) : LifetimeRig(salt)
    {
        config.coin()->m_p2p.prefix = ParseHexBytes("cee2caff");   // testnet magic
        client.set_now_fn([this] { return now; });
        client.set_tx_pull(true);
        client.set_isdlock_pull(true);
        client.set_lock_drain(true);
        // The isdlock legs and the locked-tx sink, as main_dash wires them.
        subs.push_back(coin_state.new_islock.subscribe(
            [this](const dash::interfaces::Node::IslockSeen& e) { m.on_islock(e.txid, e.inputs); }));
        subs.push_back(coin_state.new_isdlock.subscribe(
            [this](const dash::interfaces::Node::IsdLockEvent& e) {
                m.on_new_isdlock(e.inputs, e.txid, e.cycle_hash, e.sig, e.peer,
                                 /*ask_for_tx=*/!e.from_drain);
            }));
        m.set_on_locked_tx_missing(
            [this](const uint256& txid, const std::string& from, bool after_clear) {
                boost::asio::post(ioc, [this, txid, from, after_clear]() {
                    client.request_locked_tx(txid, from, after_clear);
                });
            });
        client.set_write_tap_for_test([this](const std::string& key, const RawMessage& msg) {
            if (key == peer.to_string()) commands.push_back(msg.m_command);
            if (msg.m_command != "getdata") return;
            PackStream ps = msg.m_data;
            auto sp = ps.get_span();
            const auto* p = reinterpret_cast<const unsigned char*>(sp.data());
            const size_t n = sp.empty() ? 0 : p[0];   // small counts only
            for (size_t i = 0; i < n && 1 + (i + 1) * 36 <= sp.size(); ++i) {
                const unsigned char* q = p + 1 + i * 36;
                uint256 h;
                std::memcpy(h.data(), q + 4, 32);
                const uint32_t type = q[0] | (q[1] << 8) | (q[2] << 16) | (uint32_t(q[3]) << 24);
                if (key == peer.to_string()) asked.emplace_back(type, h);
                if (type == 1) tx_asks.emplace_back(key, h);
            }
        });
    }
    void handle(std::unique_ptr<RawMessage> msg, const NetService& from)
    {
        client.handle(std::move(msg), from);
    }
    void handshake(const NetService& who)
    {
        client.attach_peer_for_test(who);
        const uint64_t services = 1u | (1u << 2);   // NODE_NETWORK | NODE_BLOOM
        handle(dash::coin::p2p::message_version::make_raw(
                   70230, services, 1234567890ull, addr_t{services, who}, addr_t{services, who},
                   0x1122334455667788ull, "/Dash Core:24.0.5/", 2),
               who);
        handle(dash::coin::p2p::message_verack::make_raw(), who);
    }
    /// The isdlock a peer holds for `txid`; returns its inv hash
    /// (SerializeHash of the payload).
    uint256 hold_lock(const uint256& txid, const std::vector<std::pair<uint256, uint32_t>>& in)
    {
        std::vector<dash::coin::p2p::GovOutPoint> ops;
        for (const auto& [h, i] : in) {
            dash::coin::p2p::GovOutPoint o;
            o.hash = h;
            o.index = i;
            ops.push_back(o);
        }
        auto msg = dash::coin::p2p::message_isdlock::make_raw(uint8_t{1}, ops, txid, raw256(0x33),
                                                              std::vector<uint8_t>(96, 0xab));
        PackStream ps = msg->m_data;
        const auto sp = ps.get_span();
        const uint256 h = ::Hash(sp);
        const auto* b = reinterpret_cast<const unsigned char*>(sp.data());
        locks[h].assign(b, b + sp.size());
        return h;
    }
    /// `who` answers a getdata(isdlock) for `h` with the lock.
    void serve_lock(const uint256& h, const NetService& who)
    {
        handle(std::make_unique<RawMessage>("isdlock", PackStream(locks.at(h))), who);
    }
    /// The drain's peer answers every getdata(isdlock) asked of it so far.
    void serve_asked_locks()
    {
        for (const auto& [type, h] : asked)
            if (type == 31 && locks.count(h)) serve_lock(h, peer);
    }
    /// Run what the locked-tx sink posted, then a pool tick (which sends the
    /// asks it queued).
    void settle()
    {
        ioc.poll();
        ioc.restart();
        client.tick_for_test();
    }
};

} // namespace

// The drain's reply carries an ISDLOCK inv for every locked tx in the peer's
// pool: an unconfirmed one, and one whose block left the active chain (its tx
// is in the peers' pools again). Their isdlocks are asked for and adopted; no
// tx is asked for, and none is pulled from the reply. Another spend of a
// locked outpoint, offered after the lock arrived, stays out of the template.
// A lock relayed live (not drained) still asks for its tx.
//
// The drain cannot carry a lock whose tx is in a block that has no ChainLock
// yet and is still on the chain: Dash Core's reply lists its pool txs only
// (net_processing.cpp:6636-6665@v24.0.5). Such a lock outlives a restart only
// through the saved lock stores.
TEST(DashIslockRestart, DrainedIsdlocksArmTheOutpointGuard)
{
    DrainNodeRig r(95);
    Mempool& mp = r.st.mempool();
    const std::pair<uint256, uint32_t> O1{r.cbid, 0u}, O2{r.cbid, 1u}, O3{r.cbid, 2u};
    const auto A1 = make_spend(r.cbid, 0, 90'000, /*salt=*/951);
    const auto A2 = make_spend(r.cbid, 1, 80'000, /*salt=*/952);
    const auto A3 = make_spend(r.cbid, 2, 70'000, /*salt=*/957);
    const uint256 a1 = dash_txid(A1), a2 = dash_txid(A2), a3 = dash_txid(A3);
    const auto X = r.block(2, {A2}, /*salt=*/953);
    r.connect(X, 2);
    r.active[2] = raw256(0xE2);   // X leaves the active chain
    r.m.on_sml_reorg();

    r.handshake(r.peer);
    r.handshake(r.relay_peer);
    r.now += decltype(r.client)::LOCK_DRAIN_SETTLE_SEC;
    r.client.tick_for_test();
    ASSERT_EQ(std::count(r.commands.begin(), r.commands.end(), std::string("mempool")), 1);

    const uint256 l1 = r.hold_lock(a1, {O1});
    const uint256 l2 = r.hold_lock(a2, {O2});
    std::vector<dash::coin::p2p::inventory_type> reply{
        {dash::coin::p2p::inventory_type::tx, a1}, {dash::coin::p2p::inventory_type::isdlock, l1},
        {dash::coin::p2p::inventory_type::tx, a2}, {dash::coin::p2p::inventory_type::isdlock, l2}};
    r.handle(dash::coin::p2p::message_inv::make_raw(reply), r.peer);
    r.serve_asked_locks();
    r.settle();

    for (const auto& [type, h] : r.asked) EXPECT_EQ(type, 31u) << "only isdlocks are asked for";
    EXPECT_EQ(r.asked.size(), 2u);
    EXPECT_EQ(r.client.tx_pull_sent_count(), 0u) << "no tx of the reply is pulled";
    EXPECT_TRUE(r.tx_asks.empty()) << "a drained lock does not ask for its tx";
    EXPECT_EQ(r.client.locked_tx_getdata_count(), 0u);
    EXPECT_TRUE(mp.verified_islock_held(a1));
    EXPECT_TRUE(mp.verified_islock_held(a2));
    EXPECT_TRUE(mp.locked_tx_missing(a1)) << "held without its tx, and not asked for";

    // Other spends of the locked outpoints, offered after the locks arrived.
    const auto B1 = make_spend(r.cbid, 0, 70'000, /*salt=*/954);
    const auto B2 = make_spend(r.cbid, 1, 60'000, /*salt=*/955);
    ASSERT_TRUE(mp.add_tx(B1));
    ASSERT_TRUE(mp.add_tx(B2));
    for (const auto& b : {dash_txid(B1), dash_txid(B2)}) {
        EXPECT_TRUE(mp.contains(b));
        EXPECT_FALSE(selected_contains(mp, b))
            << "a spend of an outpoint locked to another txid entered a template";
    }

    // A lock relayed live by another peer asks for its tx, as before.
    const uint256 l3 = r.hold_lock(a3, {O3});
    r.handle(dash::coin::p2p::message_inv::make_raw(std::vector<dash::coin::p2p::inventory_type>{
                 {dash::coin::p2p::inventory_type::isdlock, l3}}),
             r.relay_peer);
    r.serve_lock(l3, r.relay_peer);
    r.settle();
    EXPECT_TRUE(mp.verified_islock_held(a3));
    ASSERT_EQ(r.tx_asks.size(), 1u);
    EXPECT_EQ(r.tx_asks[0].second, a3);
    EXPECT_EQ(r.tx_asks[0].first, r.relay_peer.to_string()) << "the delivering peer first";
}

// A verified lock whose block leaves the active chain asks for its tx again
// (after_clear), unless it is a drained lock: that one never asks.
TEST(DashIslockLifetime, AskForTxFollowsTheLockWhenItsBlockLeavesTheChain)
{
    LifetimeRig r(98);
    std::vector<std::pair<uint256, bool>> asks;   // (txid, after_clear)
    r.m.set_on_locked_tx_missing(
        [&](const uint256& t, const std::string&, bool after_clear) { asks.emplace_back(t, after_clear); });
    const auto A = make_spend(r.cbid, 0, 90'000, /*salt=*/981);   // relayed live
    const auto D = make_spend(r.cbid, 1, 80'000, /*salt=*/982);   // drained
    const uint256 a = dash_txid(A), d = dash_txid(D);
    r.m.on_islock(a, {{r.cbid, 0u}});
    r.m.on_new_isdlock({{r.cbid, 0u}}, a, raw256(0x33), r.sig, "p", /*ask_for_tx=*/true);
    r.m.on_islock(d, {{r.cbid, 1u}});
    r.m.on_new_isdlock({{r.cbid, 1u}}, d, raw256(0x33), r.sig, "p", /*ask_for_tx=*/false);
    ASSERT_EQ(asks.size(), 1u);
    EXPECT_EQ(asks[0].first, a) << "only the relayed lock asks at adoption";

    const auto X = r.block(2, {A, D}, /*salt=*/983);
    r.connect(X, 2);
    ASSERT_TRUE(r.st.mempool().lock_mined_at(d, true).has_value());
    r.active[2] = raw256(0xE2);   // X leaves the active chain
    r.m.on_sml_reorg();
    ASSERT_EQ(asks.size(), 2u);
    EXPECT_EQ(asks[1].first, a);
    EXPECT_TRUE(asks[1].second) << "after its block left the chain";
    EXPECT_TRUE(r.st.mempool().verified_islock_held(d)) << "the drained lock stays, without an ask";
}

TEST(DashIslockVerify, CheckerReadyNeedsTheSigningSetAndTheTip)
{
    using dash::coin::islock::islock_checker_ready;
    const auto& p = p60_75();
    const size_t full = p.signing_active_quorum_count;
    EXPECT_TRUE(islock_checker_ready(full, p, 1000, 1000));
    EXPECT_TRUE(islock_checker_ready(full, p, 998, 1000)) << "within the slack";
    EXPECT_FALSE(islock_checker_ready(full, p, 997, 1000)) << "the header tip behind";
    EXPECT_FALSE(islock_checker_ready(full - 1, p, 1000, 1000)) << "not a full signing set";
    EXPECT_FALSE(islock_checker_ready(full, p, 1000, 0)) << "no peer height known";
}

// ═══ Locks held at start: the lock file ══════════════════════════════════════
//
// The held locks are written to the data dir (islock_persist.hpp) and read
// back at start: the ones a ChainLock on the active chain ended leave; the
// rest are held exclusion-only at once (restore_islocks) and verified again in
// slices once the lock checker is ready (verify_restored_islocks); no tx is
// asked for; a damaged, oversized or old file is ignored as a whole; the file
// is not written again until the read-back locks are verified or a verified
// ChainLock came.

namespace {

using dash::coin::IslockFile;
using dash::coin::IslockRecord;
using dash::coin::IslockFileSaver;
using dash::coin::ChainPos;
using RestoreStats = CoinStateMaintainer::IslockRestore;
using Steady = std::chrono::steady_clock;

IslockRecord lock_record(const uint256& txid, std::vector<std::pair<uint256, uint32_t>> in)
{
    IslockRecord r;
    r.txid = txid;
    r.inputs = std::move(in);
    r.cycle_hash = raw256(0x33);
    r.sig.fill(0xab);
    return r;
}
IslockRecord kept_record(const uint256& txid, std::vector<std::pair<uint256, uint32_t>> in,
                         int64_t marked_at)
{
    IslockRecord r = lock_record(txid, in);
    r.exclusion_only = true;
    r.marked_at = marked_at;
    r.claims = std::move(in);
    return r;
}

std::optional<IslockFile> decode_bytes(const std::string& s)
{
    return dash::coin::decode_islock_file(
        std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(s.data()), s.size()));
}

/// A lock file around `payload` with a matching length and checksum.
std::string wrap_payload(const std::string& payload)
{
    using namespace dash::coin::islock_file;
    Writer w;
    w.bytes(kMagic.data(), kMagic.size());
    w.u32(kVersion);
    w.u64(payload.size());
    w.str() += payload;
    w.h256(checksum(reinterpret_cast<const unsigned char*>(payload.data()), payload.size()));
    return w.str();
}

void write_file(const std::string& path, const std::string& bytes)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << bytes;
}

std::string read_bytes(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

/// The lifetime rig with the verifier's answer chosen per txid (Verified when
/// absent), counting the verifier's calls and the asks for a tx (the
/// locked-tx sink).
struct VerdictRig : LifetimeRig {
    std::map<uint256, IslockVerifyResult> verdicts;
    int verify_calls{0};
    std::vector<uint256> asks;
    explicit VerdictRig(uint32_t salt) : LifetimeRig(salt)
    {
        m.set_islock_verify_fn(
            [this](const std::vector<std::pair<uint256, uint32_t>>&, const uint256& txid,
                   const uint256&, const std::array<uint8_t, 96>&) {
                ++verify_calls;
                const auto it = verdicts.find(txid);
                return it == verdicts.end() ? IslockVerifyResult::Verified : it->second;
            });
        m.set_on_locked_tx_missing(
            [this](const uint256& t, const std::string&, bool) { asks.push_back(t); });
    }
    void lock_as(IslockVerifyResult v, const uint256& txid,
                 const std::vector<std::pair<uint256, uint32_t>>& in)
    {
        verdicts[txid] = v;
        lock(txid, in);
    }
    /// Verify every read-back lock again (the checker ready).
    void verify_all()
    {
        while (m.verify_restored_islocks(1000, true, Steady::now(), std::chrono::hours(1)) > 0) {}
    }
};

} // namespace

TEST(DashIslockPersist, FileRoundTripKeepsEveryField)
{
    IslockFile f;
    f.saved_at = 1'800'000'000;
    f.chainlock = ChainPos{5, raw256(0xc5)};
    auto a = lock_record(raw256(0x01), {{raw256(0x11), 3u}, {raw256(0x10), 0u}});
    a.mined = ChainPos{4, raw256(0xb4)};
    auto b = kept_record(raw256(0x02), {{raw256(0x12), 1u}}, 1'700'000'123);
    b.conflict = ChainPos{3, raw256(0xb3)};
    b.claims.emplace_back(raw256(0x14), 9u);   // a later copy's outpoint
    auto c = lock_record(raw256(0x03), {{raw256(0x13), 7u}});
    c.mined = ChainPos{6, raw256(0xb6)};
    c.conflict = ChainPos{6, raw256(0xb6)};
    c.sig[95] = 0x01;
    f.locks = {a, b, c};
    const auto back = decode_bytes(dash::coin::encode_islock_file(f));
    ASSERT_TRUE(back.has_value());
    EXPECT_EQ(back->saved_at, f.saved_at);
    EXPECT_EQ(back->chainlock, f.chainlock);
    EXPECT_EQ(back->locks, f.locks);

    const auto empty = decode_bytes(dash::coin::encode_islock_file(IslockFile{}));
    ASSERT_TRUE(empty.has_value());
    EXPECT_FALSE(empty->chainlock.has_value());
    EXPECT_TRUE(empty->locks.empty());
}

// Every truncation, every one-byte change and a trailing byte refuse the whole
// file; so does a payload that breaks the layout under a valid checksum, a
// file over the size bound (not read) and a file saved too long ago. Reading
// a damaged or missing file restores nothing, and a valid tx is selected as
// before.
TEST(DashIslockPersist, ADamagedFileIsIgnoredWhole)
{
    using namespace dash::coin::islock_file;
    const int64_t now = 1'800'000'000;
    IslockFile f;
    f.saved_at = now - 60;
    f.chainlock = ChainPos{9, raw256(0xc9)};
    auto a = lock_record(raw256(0x21), {{raw256(0x31), 0u}, {raw256(0x32), 1u}});
    a.mined = ChainPos{8, raw256(0xb8)};
    f.locks = {a, kept_record(raw256(0x22), {{raw256(0x33), 2u}}, 42)};
    const std::string good = dash::coin::encode_islock_file(f);
    ASSERT_TRUE(decode_bytes(good).has_value());
    for (size_t n = 0; n < good.size(); ++n)
        EXPECT_FALSE(decode_bytes(good.substr(0, n)).has_value()) << "truncated to " << n;
    for (size_t i = 0; i < good.size(); ++i) {
        std::string bad = good;
        bad[i] = static_cast<char>(bad[i] ^ 0x01);
        EXPECT_FALSE(decode_bytes(bad).has_value()) << "byte " << i << " changed";
    }
    EXPECT_FALSE(decode_bytes(good + std::string(1, '\0')).has_value()) << "a trailing byte";

    // A valid checksum over a payload that breaks the layout.
    auto lock_bytes = [](const IslockRecord& l, uint32_t n_inputs, uint8_t flags) {
        Writer w;
        w.h256(l.txid);
        w.u8(flags);
        w.h256(l.cycle_hash);
        w.bytes(l.sig.data(), l.sig.size());
        w.u32(n_inputs);
        for (uint32_t i = 0; i < n_inputs && i < l.inputs.size(); ++i) {
            w.h256(l.inputs[i].first);
            w.u32(l.inputs[i].second);
        }
        return w.str();
    };
    auto payload = [&](uint32_t count, const std::string& locks, const std::string& tail = {}) {
        Writer w;
        w.u64(static_cast<uint64_t>(now));
        w.u8(0);
        w.u32(count);
        w.str() += locks;
        w.str() += tail;
        return w.str();
    };
    const auto one = lock_record(raw256(0x41), {{raw256(0x51), 0u}});
    ASSERT_TRUE(decode_bytes(wrap_payload(payload(1, lock_bytes(one, 1, 0)))).has_value());
    const struct { const char* what; std::string bytes; } malformed[] = {
        {"a lock count past the locks", wrap_payload(payload(2, lock_bytes(one, 1, 0)))},
        {"no inputs", wrap_payload(payload(1, lock_bytes(one, 0, 0)))},
        {"an input count past the inputs", wrap_payload(payload(1, lock_bytes(one, 2, 0)))},
        {"an unknown flag", wrap_payload(payload(1, lock_bytes(one, 1, 8)))},
        {"a txid twice", wrap_payload(payload(2, lock_bytes(one, 1, 0) + lock_bytes(one, 1, 0)))},
        {"bytes after the last lock", wrap_payload(payload(1, lock_bytes(one, 1, 0), "x"))},
        {"an input count past the bound", wrap_payload(payload(1, lock_bytes(one, kMaxInputs + 1, 0)))},
    };
    for (const auto& m : malformed)
        EXPECT_FALSE(decode_bytes(m.bytes).has_value()) << m.what;
    {   // times past INT64_MAX read back negative: refused before any arithmetic
        Writer neg_saved;
        neg_saved.u64(1ULL << 63);
        neg_saved.u8(0);
        neg_saved.u32(0);
        EXPECT_FALSE(decode_bytes(wrap_payload(neg_saved.str())).has_value()) << "a negative save time";
        Writer neg_mark;
        neg_mark.u64(static_cast<uint64_t>(now));
        neg_mark.u8(0);
        neg_mark.u32(1);
        neg_mark.h256(one.txid);
        neg_mark.u8(4);
        neg_mark.u64(1ULL << 63);
        neg_mark.u32(1);
        neg_mark.h256(one.inputs[0].first);
        neg_mark.u32(one.inputs[0].second);
        neg_mark.h256(one.cycle_hash);
        neg_mark.bytes(one.sig.data(), one.sig.size());
        neg_mark.u32(1);
        neg_mark.h256(one.inputs[0].first);
        neg_mark.u32(one.inputs[0].second);
        EXPECT_FALSE(decode_bytes(wrap_payload(neg_mark.str())).has_value()) << "a negative mark time";
    }

    const std::string dir = ::testing::TempDir();
    const std::string path = dir + "/dash_islocks_damaged.dat";
    write_file(path, good.substr(0, good.size() - 7));
    auto rd = dash::coin::read_islock_file(path, now);
    EXPECT_TRUE(rd.damaged);
    EXPECT_FALSE(rd.why.empty());
    EXPECT_FALSE(rd.file.has_value());

    const std::string big = dir + "/dash_islocks_big.dat";
    write_file(big, good);
    std::filesystem::resize_file(big, kMaxFileBytes + 1);   // sparse
    rd = dash::coin::read_islock_file(big, now);
    EXPECT_TRUE(rd.damaged);
    EXPECT_EQ(rd.why, "file larger than the bound, not read");
    std::filesystem::remove(big);

    const std::string old_path = dir + "/dash_islocks_old.dat";
    IslockFile old = f;
    old.saved_at = now - kMaxAgeSecs - 1;
    write_file(old_path, dash::coin::encode_islock_file(old));
    rd = dash::coin::read_islock_file(old_path, now);
    EXPECT_TRUE(rd.stale) << "saved longer ago than the bound";
    EXPECT_FALSE(rd.file.has_value());
    old.saved_at = now - kMaxAgeSecs;
    write_file(old_path, dash::coin::encode_islock_file(old));
    EXPECT_TRUE(dash::coin::read_islock_file(old_path, now).file.has_value()) << "at the bound";
    old.saved_at = now + 3600;
    write_file(old_path, dash::coin::encode_islock_file(old));
    EXPECT_TRUE(dash::coin::read_islock_file(old_path, now).file.has_value())
        << "a save time ahead of the clock counts as just saved";

    const auto none = dash::coin::read_islock_file(dir + "/dash_islocks_absent.dat", now);
    EXPECT_TRUE(none.missing);
    EXPECT_FALSE(none.damaged);

    LifetimeRig r(97);
    Mempool& mp = r.st.mempool();
    const auto T = make_spend(r.cbid, 0, 90'000, /*salt=*/971);
    ASSERT_TRUE(mp.add_tx(T));
    EXPECT_TRUE(selected_contains(mp, dash_txid(T)));
    EXPECT_EQ(mp.islock_outpoint_count(), 0u);
}

// The saved ChainLock on the active chain ends the locks confirmed at or below
// it, the locks an input of which another tx spends there, and the locks built
// on those, and becomes the last verified ChainLock; a position naming a block
// the header chain does not hold there is cleared; a saved ChainLock off the
// active chain ends nothing.
TEST(DashIslockPersist, LoadDropsLocksAtOrBelowTheChainLock)
{
    for (const bool cl_on_chain : {true, false}) {
        SCOPED_TRACE(cl_on_chain ? "ChainLock on the active chain" : "ChainLock off the active chain");
        VerdictRig r(cl_on_chain ? 61 : 62);
        Mempool& mp = r.st.mempool();
        r.active = {{2, raw256(0xa2)}, {3, raw256(0xa3)}, {4, raw256(0xa4)}};
        IslockFile f;
        f.chainlock = ChainPos{3, cl_on_chain ? raw256(0xa3) : raw256(0xdd)};
        const uint256 c1 = raw256(0x41), c2 = raw256(0x42), c3 = raw256(0x43), c4 = raw256(0x44),
                      c5 = raw256(0x45), c6 = raw256(0x46), c7 = raw256(0x47);
        auto l1 = lock_record(c1, {{r.cbid, 0u}});
        l1.mined = ChainPos{2, raw256(0xa2)};
        auto l2 = lock_record(c2, {{r.cbid, 1u}});
        l2.mined = ChainPos{3, raw256(0xa3)};          // at the ChainLock height
        auto l3 = lock_record(c3, {{r.cbid, 2u}});
        l3.mined = ChainPos{4, raw256(0xa4)};          // above it
        auto l4 = lock_record(c4, {{r.cbid, 3u}});
        l4.conflict = ChainPos{3, raw256(0xa3)};       // an input spent by another tx there
        auto l5 = lock_record(c5, {{c4, 0u}});         // built on l4
        auto l6 = lock_record(c6, {{r.cbid, 4u}});     // unconfirmed
        auto l7 = lock_record(c7, {{r.cbid, 5u}});
        l7.mined = ChainPos{2, raw256(0xee)};          // a block not on the active chain
        f.locks = {l1, l2, l3, l4, l5, l6, l7};

        const RestoreStats res = r.m.restore_islocks(f);
        EXPECT_EQ(res.read, 7u);
        EXPECT_EQ(r.verify_calls, 0) << "no signature is checked before the batches";
        if (cl_on_chain) {
            ASSERT_TRUE(res.chainlock_height.has_value());
            EXPECT_EQ(*res.chainlock_height, 3u);
            EXPECT_EQ(res.confirmed, 2u);
            EXPECT_EQ(res.conflicting, 1u);
            EXPECT_EQ(res.chained, 1u);
            EXPECT_FALSE(r.m.last_verified_chainlock().has_value())
                << "the saved ChainLock is not taken as a verified one";
            EXPECT_EQ(r.m.islock_file_snapshot().chainlock, f.chainlock) << "it is saved again";
        } else {
            EXPECT_FALSE(res.chainlock_height.has_value());
            EXPECT_EQ(res.confirmed + res.conflicting + res.chained, 0u);
            EXPECT_FALSE(r.m.last_verified_chainlock().has_value());
        }
        EXPECT_EQ(res.positions_cleared, 1u) << "l7's block is not on the active chain";
        r.verify_all();
        const std::vector<uint256> gone{c1, c2, c4, c5};
        for (const auto& t : {c1, c2, c3, c4, c5, c6, c7}) {
            const bool left = cl_on_chain && std::find(gone.begin(), gone.end(), t) != gone.end();
            EXPECT_EQ(mp.verified_islock_held(t), !left);
        }
        ASSERT_TRUE(mp.lock_mined_at(c3, true).has_value());
        EXPECT_EQ(*mp.lock_mined_at(c3, true), (ChainPos{4, raw256(0xa4)}));
        EXPECT_FALSE(mp.lock_mined_at(c7, true).has_value());
        EXPECT_FALSE(mp.lock_mined_at(c6, true).has_value());
    }
}

// Every read-back lock still held goes through the verifier again, whatever
// it was saved as, and only in the slices: Verified -> the verified store;
// signing quorum not held -> stays exclusion-only (a saved mark time stays,
// never later than now, and the expiry runs from it); refused -> its outpoint
// is no longer excluded. One its expiry released while it waited is passed
// over.
TEST(DashIslockPersist, LoadVerifiesEveryLockAgain)
{
    using R = IslockVerifyResult;
    VerdictRig r(63);
    Mempool& mp = r.st.mempool();
    const int64_t now = 1'800'000'000;
    const int64_t recent = now - 3600;
    const int64_t stale = now - Mempool::UNVERIFIABLE_LOCK_KEEP_SECS - 1;
    struct Row { const char* what; uint256 txid; bool saved_kept; int64_t mark; R verdict; const char* expect; };
    const Row rows[] = {
        {"saved verified, verifies",            raw256(0x51), false, 0,          R::Verified,      "verified"},
        {"saved verified, quorum not held",     raw256(0x52), false, 0,          R::QuorumNotHeld, "kept"},
        {"saved verified, bad signature",       raw256(0x53), false, 0,          R::BadSignature,  "none"},
        {"saved verified, invalid",             raw256(0x54), false, 0,          R::Invalid,       "none"},
        {"saved exclusion-only, verifies",      raw256(0x55), true,  recent,     R::Verified,      "verified"},
        {"saved exclusion-only, kept, expired", raw256(0x56), true,  stale,      R::QuorumNotHeld, "none"},
        {"saved exclusion-only, kept",          raw256(0x57), true,  recent,     R::QuorumNotHeld, "kept"},
        {"saved exclusion-only, marked ahead",  raw256(0x58), true,  now + 7200, R::QuorumNotHeld, "kept"},
    };
    IslockFile f;
    uint32_t vout = 0;
    for (const Row& row : rows) {
        f.locks.push_back(row.saved_kept ? kept_record(row.txid, {{raw256(0x5f), vout}}, row.mark)
                                         : lock_record(row.txid, {{raw256(0x5f), vout}}));
        ++vout;
        r.verdicts[row.txid] = row.verdict;
    }
    const RestoreStats res = r.m.restore_islocks(f, now);
    EXPECT_EQ(r.verify_calls, 0);
    EXPECT_EQ(res.held, 7u);
    EXPECT_EQ(res.released, 1u) << "a saved mark time past the expiry";
    EXPECT_EQ(r.m.restored_islocks_pending(), 8u);
    for (const Row& row : rows)
        EXPECT_FALSE(mp.verified_islock_held(row.txid)) << row.what << ": not verified before the slices";
    EXPECT_EQ(r.m.verify_restored_islocks(100, true, Steady::now(), std::chrono::hours(1)), 0u);
    EXPECT_EQ(r.verify_calls, 7) << "every lock still held is verified again";
    const RestoreStats& done = r.m.islock_restore_stats();
    EXPECT_EQ(done.verified, 2u);
    EXPECT_EQ(done.kept, 3u);
    EXPECT_EQ(done.refused, 2u) << "refused by the verifier";
    EXPECT_EQ(done.gone, 1u) << "released by its expiry while it waited";

    vout = 0;
    for (const Row& row : rows) {
        SCOPED_TRACE(row.what);
        const std::pair<uint256, uint32_t> O{raw256(0x5f), vout++};
        const std::string expect = row.expect;
        EXPECT_EQ(mp.verified_islock_held(row.txid), expect == "verified");
        EXPECT_EQ(mp.unverifiable_islock_kept(row.txid), expect == "kept");
        EXPECT_EQ(mp.islock_owner(O),
                  expect == "none" ? std::nullopt : std::optional<uint256>(row.txid));
    }
    EXPECT_TRUE(r.asks.empty()) << "a read-back lock never asks for its tx";
    for (const auto& s : mp.islock_records()) {
        if (s.txid == raw256(0x57)) EXPECT_EQ(s.marked_at, recent) << "the saved mark time stays";
        if (s.txid == raw256(0x58)) EXPECT_EQ(s.marked_at, now) << "never later than now";
        if (s.txid == raw256(0x52)) EXPECT_EQ(s.marked_at, now) << "marked when it was read back";
    }
}

// The file holds the verified locks and the exclusion-only ones with the
// isdlocks they came from (inputs in the signed order); an exclusion-only one
// with every outpoint its copies claimed; a lock a ChainLock ended and a
// refused lock are not in it; the proofs of locks no longer held are dropped
// once they outnumber the held locks.
TEST(DashIslockPersist, SnapshotHoldsTheHeldLocksWithTheirIsdlocks)
{
    using R = IslockVerifyResult;
    VerdictRig r(64);
    Mempool& mp = r.st.mempool();
    const std::vector<std::pair<uint256, uint32_t>> vin{{r.cbid, 1u}, {r.cbid, 0u}};
    const uint256 v = raw256(0x61), k = raw256(0x63), x = raw256(0x64);
    r.lock_as(R::Verified, v, vin);
    const auto W = make_spend(r.cbid, 2, 50'000, /*salt=*/641);
    const uint256 wid = dash_txid(W);
    r.lock_as(R::Verified, wid, {{r.cbid, 2u}});
    const auto blk = r.block(2, {W}, /*salt=*/642);
    r.connect(blk, 2);
    r.lock_as(R::QuorumNotHeld, k, {{r.cbid, 3u}});
    r.lock_as(R::QuorumNotHeld, k, {{r.cbid, 5u}});   // a later copy naming another outpoint
    r.lock_as(R::BadSignature, x, {{r.cbid, 4u}});
    r.chainlock(2, LifetimeRig::hash_of(blk));
    ASSERT_FALSE(mp.verified_islock_held(wid));

    const auto f = r.m.islock_file_snapshot();
    ASSERT_TRUE(f.chainlock.has_value());
    EXPECT_EQ(f.chainlock->height, 2u);
    ASSERT_EQ(f.locks.size(), 2u);
    EXPECT_EQ(f.locks[0].txid, v);
    EXPECT_FALSE(f.locks[0].exclusion_only);
    EXPECT_EQ(f.locks[0].inputs, vin) << "the inputs in the signed order";
    EXPECT_EQ(f.locks[0].cycle_hash, raw256(0x33));
    EXPECT_EQ(f.locks[0].sig, r.sig);
    EXPECT_EQ(f.locks[1].txid, k);
    EXPECT_TRUE(f.locks[1].exclusion_only);
    const std::vector<std::pair<uint256, uint32_t>> union_claims{{r.cbid, 3u}, {r.cbid, 5u}};
    EXPECT_EQ(f.locks[1].claims, union_claims) << "every outpoint its copies claimed";

    // Proofs of locks no longer held go once they outnumber the held ones.
    std::vector<MutableTransaction> many;
    for (uint32_t i = 0; i < 1100; ++i) {
        many.push_back(make_spend(raw256(0x70), i, 1'000, /*salt=*/6400 + i));
        r.lock_as(R::Verified, dash_txid(many.back()), {{raw256(0x70), i}});
    }
    const auto blk3 = r.block(3, many, /*salt=*/643);
    r.connect(blk3, 3);
    r.chainlock(3, LifetimeRig::hash_of(blk3));
    EXPECT_GE(mp.islock_proof_count(), 1100u);
    r.lock_as(R::Verified, raw256(0x65), {{r.cbid, 4u}});
    EXPECT_EQ(mp.islock_proof_count(), 3u) << "v, k and the new lock";
}

// The locks read back claim at most kRestoreOutpointBudget outpoints, the
// verified ones first and the newest first; the slices verify at most their
// size each, and nothing while the lock checker is not ready.
TEST(DashIslockPersist, RestoreIsBoundedAndVerifiesInSlices)
{
    const size_t max = CoinStateMaintainer::kRestoreOutpointBudget;
    const int64_t now = 1'800'000'000;
    VerdictRig r(65);
    Mempool& mp = r.st.mempool();
    IslockFile f;
    for (uint32_t i = 0; i < max + 5; ++i)
        f.locks.push_back(lock_record(dash_txid(make_spend(raw256(0x80), i, 1, 8000 + i)),
                                      {{raw256(0x80), i}}));
    f.locks.push_back(kept_record(raw256(0x81), {{raw256(0x82), 0u}}, now - 60));
    const Steady::time_point t0 = Steady::now();
    const RestoreStats res = r.m.restore_islocks(f, now);
    EXPECT_EQ(res.over_budget, 6u) << "the five oldest verified ones and the exclusion-only one";
    EXPECT_EQ(res.held, max);
    EXPECT_EQ(r.m.restored_islocks_pending(), max);
    for (uint32_t i = 0; i < 5; ++i)
        EXPECT_FALSE(mp.islock_owner({raw256(0x80), i}).has_value()) << "an oldest one, past the budget";
    EXPECT_TRUE(mp.islock_owner({raw256(0x80), 5u}).has_value());
    EXPECT_FALSE(mp.islock_owner({raw256(0x82), 0u}).has_value());

    EXPECT_EQ(r.m.verify_restored_islocks(500, /*checker_ready=*/false, t0 + std::chrono::seconds(1)), max);
    EXPECT_EQ(r.verify_calls, 0) << "nothing before the checker is ready";
    EXPECT_FALSE(r.m.islock_file_writable());
    EXPECT_EQ(r.m.verify_restored_islocks(500, true, t0 + std::chrono::seconds(2), std::chrono::hours(1)),
              max - 500);
    EXPECT_EQ(r.verify_calls, 500);
    EXPECT_FALSE(r.m.islock_file_writable());
    r.verify_all();
    EXPECT_EQ(r.verify_calls, static_cast<int>(max));
    EXPECT_EQ(r.m.islock_restore_stats().verified, max);
    EXPECT_TRUE(r.m.islock_file_writable());
}

// A wide read-back stays below the exclusion-only sub-cap: the budget counts
// outpoints, so locks of many inputs are taken newest first up to it, none of
// them is released at the sub-cap, and live traffic keeps the other half.
TEST(DashIslockPersist, RestoreBudgetStaysBelowTheSubCap)
{
    const int64_t now = 1'800'000'000;
    VerdictRig r(66);
    Mempool& mp = r.st.mempool();
    const size_t each = 3'000;   // ten of them exceed the sub-cap
    ASSERT_GT(10 * each, Mempool::MAX_UNVERIFIABLE_LOCK_OUTPOINTS);
    IslockFile f;
    for (uint32_t k = 0; k < 10; ++k) {
        std::vector<std::pair<uint256, uint32_t>> in;
        for (uint32_t i = 0; i < each; ++i) in.emplace_back(raw256(0x90 + k), i);
        f.locks.push_back(lock_record(raw256(0xa0 + k), in));
    }
    const RestoreStats res = r.m.restore_islocks(f, now);
    const size_t fit = CoinStateMaintainer::kRestoreOutpointBudget / each;
    EXPECT_EQ(res.held, fit);
    EXPECT_EQ(res.over_budget, 10 - fit);
    EXPECT_EQ(res.released, 0u) << "nothing released at the sub-cap";
    EXPECT_LE(mp.unverifiable_lock_outpoints(), CoinStateMaintainer::kRestoreOutpointBudget);
    for (uint32_t k = 0; k < 10; ++k)
        EXPECT_EQ(mp.unverifiable_islock_kept(raw256(0xa0 + k)), k >= 10 - fit) << "lock " << k;
    r.verify_all();
    EXPECT_EQ(r.m.islock_restore_stats().verified, fit);
    EXPECT_EQ(r.m.islock_restore_stats().gone, 0u);
}

// The read-back waits for the lock checker at most kRestoreReadyWaitSecs: a
// checker that is never ready does not hold it back for good.
TEST(DashIslockPersist, RestoreVerifiesAfterTheReadyWait)
{
    const int64_t now = 1'800'000'000;
    VerdictRig r(71);
    IslockFile f;
    f.locks = {lock_record(raw256(0xe1), {{r.cbid, 0u}})};
    const Steady::time_point t0 = Steady::now();
    r.m.restore_islocks(f, now);
    const auto wait = std::chrono::seconds(CoinStateMaintainer::kRestoreReadyWaitSecs);
    EXPECT_EQ(r.m.verify_restored_islocks(10, /*checker_ready=*/false, t0), 1u) << "the wait starts";
    EXPECT_EQ(r.m.verify_restored_islocks(10, /*checker_ready=*/false, t0 + wait - std::chrono::seconds(1)),
              1u);
    EXPECT_EQ(r.verify_calls, 0);
    EXPECT_EQ(r.m.verify_restored_islocks(10, false, t0 + wait), 0u) << "after the wait it runs";
    EXPECT_EQ(r.verify_calls, 1);
    EXPECT_TRUE(r.st.mempool().verified_islock_held(raw256(0xe1)));
    EXPECT_TRUE(r.m.islock_file_writable());
}

// The ready wait runs on the steady clock: the read-back started when the wall
// clock read `now`; a later step of the wall clock (here a day back) neither
// holds it past kRestoreReadyWaitSecs of steady time nor ends it sooner.
TEST(DashIslockPersist, ReadyWaitIgnoresAWallClockStep)
{
    const int64_t now = 1'800'000'000;
    VerdictRig r(76);
    IslockFile f;
    f.locks = {lock_record(raw256(0xf1), {{r.cbid, 0u}})};
    const Steady::time_point t0 = Steady::time_point{} + std::chrono::hours(1);
    r.m.restore_islocks(f, now);
    const int64_t stepped = now - 86'400;   // the wall clock after the step
    ASSERT_LT(stepped, now);
    const auto wait = std::chrono::seconds(CoinStateMaintainer::kRestoreReadyWaitSecs);
    EXPECT_EQ(r.m.verify_restored_islocks(10, /*checker_ready=*/false, t0), 1u) << "the wait starts";
    EXPECT_EQ(r.m.verify_restored_islocks(10, /*checker_ready=*/false, t0 + wait - std::chrono::seconds(1)),
              1u);
    EXPECT_EQ(r.verify_calls, 0);
    EXPECT_EQ(r.m.verify_restored_islocks(10, false, t0 + wait), 0u)
        << "600 s of steady time after the start, whatever the wall clock reads";
    EXPECT_EQ(r.verify_calls, 1);
    EXPECT_TRUE(r.st.mempool().verified_islock_held(raw256(0xf1)));
}

// A read-back lock verified again with "signing quorum not held" stays held
// with the outpoints the read-back budget counted (its claims), not with the
// others its saved isdlock names: the read-back stays within the budget.
TEST(DashIslockPersist, AKeptReadBackLockStaysWithinTheBudget)
{
    const int64_t now = 1'800'000'000;
    VerdictRig r(77);
    Mempool& mp = r.st.mempool();
    const size_t n = 8, each = 500;   // 8 x (500 claims + 1,000 saved inputs) = 12,000
    ASSERT_LE(n * 3 * each, CoinStateMaintainer::kRestoreOutpointBudget);
    IslockFile f;
    for (uint32_t k = 0; k < n; ++k) {
        std::vector<std::pair<uint256, uint32_t>> claims, in;
        for (uint32_t i = 0; i < each; ++i) claims.emplace_back(raw256(0xc0 + k), i);
        IslockRecord rec = kept_record(raw256(0xd0 + k), claims, now - 60);
        in = claims;   // the saved isdlock names each claim and as many more outpoints
        for (uint32_t i = 0; i < each; ++i) in.emplace_back(raw256(0xc8 + k), i);
        rec.inputs = in;
        f.locks.push_back(rec);
        r.verdicts[rec.txid] = IslockVerifyResult::QuorumNotHeld;
    }
    const RestoreStats res = r.m.restore_islocks(f, now);
    EXPECT_EQ(res.held, n) << "the budget counts the claims and the saved inputs";
    EXPECT_EQ(mp.unverifiable_lock_outpoints(), n * each);
    r.verify_all();
    EXPECT_EQ(r.m.islock_restore_stats().kept, n);
    EXPECT_EQ(mp.unverifiable_lock_outpoints(), n * each) << "the same outpoints after the verdict";
    for (uint32_t k = 0; k < n; ++k) {
        EXPECT_TRUE(mp.unverifiable_islock_kept(raw256(0xd0 + k)));
        EXPECT_EQ(mp.islock_owner({raw256(0xc0 + k), 0u}), std::optional<uint256>(raw256(0xd0 + k)));
        EXPECT_FALSE(mp.islock_owner({raw256(0xc8 + k), 0u}).has_value()) << "not a claim: not held";
    }
}

// A read-back lock is verified only against the hold restore_islocks made for
// it. When that hold left and another one of the same txid took its place (a
// live copy, here also with the signing quorum not held; or one marked in the
// same second), the read-back lock is passed over: a later refusal of the
// saved copy leaves the new hold's outpoints alone.
TEST(DashIslockPersist, ARefusedReadBackLockLeavesALaterHoldOfItsTxid)
{
    const int64_t now = std::time(nullptr);   // a live copy is marked on the wall clock
    VerdictRig r(78);
    Mempool& mp = r.st.mempool();
    const uint256 a = raw256(0xf2), b = raw256(0xf3);
    const std::vector<std::pair<uint256, uint32_t>> a_in{{raw256(0xf4), 0u}, {raw256(0xf4), 1u}};
    const std::vector<std::pair<uint256, uint32_t>> b_in{{raw256(0xf5), 0u}};
    IslockFile f;
    f.locks = {kept_record(a, a_in, now - 60), lock_record(b, b_in)};
    r.m.restore_islocks(f, now);
    ASSERT_TRUE(mp.unverifiable_islock_kept(a));
    ASSERT_TRUE(mp.unverifiable_islock_kept(b));
    const auto b_hold = mp.unverifiable_islock_hold(b);
    ASSERT_TRUE(b_hold.has_value());
    EXPECT_EQ(b_hold->marked_at, now);
    // Both holds leave at their expiry while the read-back waits.
    mp.expire_unverifiable_islocks(now + Mempool::UNVERIFIABLE_LOCK_KEEP_SECS + 1);
    ASSERT_FALSE(mp.unverifiable_islock_kept(a));
    ASSERT_FALSE(mp.unverifiable_islock_kept(b));
    // b held again, marked in the same second as the read-back's hold.
    r.m.on_islock(b, b_in);
    ASSERT_TRUE(mp.keep_unverifiable_islock(b, b_in, now).kept);
    ASSERT_EQ(mp.unverifiable_islock_hold(b)->marked_at, now);
    ASSERT_NE(mp.unverifiable_islock_hold(b), b_hold) << "another adoption order";
    // A live copy of a, signing quorum not held: a new hold.
    r.lock_as(IslockVerifyResult::QuorumNotHeld, a, a_in);
    ASSERT_TRUE(mp.unverifiable_islock_kept(a));
    ASSERT_TRUE(mp.unverifiable_islock_kept(b));
    const int calls = r.verify_calls;
    r.verdicts[a] = IslockVerifyResult::BadSignature;
    r.verdicts[b] = IslockVerifyResult::BadSignature;
    r.verify_all();
    EXPECT_EQ(r.verify_calls, calls) << "neither read-back lock is verified";
    EXPECT_EQ(r.m.islock_restore_stats().gone, 2u);
    EXPECT_EQ(r.m.islock_restore_stats().refused, 0u);
    for (const auto& op : a_in) EXPECT_EQ(mp.islock_owner(op), std::optional<uint256>(a));
    EXPECT_EQ(mp.islock_owner(b_in[0]), std::optional<uint256>(b));
    EXPECT_TRUE(mp.unverifiable_islock_kept(a));
    EXPECT_TRUE(mp.unverifiable_islock_kept(b));
}

// A slice stops once its time budget is spent (the first lock always runs).
TEST(DashIslockPersist, VerifySlicesAreTimeBoxed)
{
    const int64_t now = 1'800'000'000;
    LifetimeRig r(72);
    int calls = 0;
    r.m.set_islock_verify_fn([&](const std::vector<std::pair<uint256, uint32_t>>&, const uint256&,
                                 const uint256&, const std::array<uint8_t, 96>&) {
        ++calls;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        return IslockVerifyResult::Verified;
    });
    IslockFile f;
    for (uint32_t i = 0; i < 10; ++i) f.locks.push_back(lock_record(raw256(0x10 + i), {{raw256(0xe5), i}}));
    r.m.restore_islocks(f, now);
    const size_t left = r.m.verify_restored_islocks(100, true, Steady::now(), std::chrono::milliseconds(50));
    EXPECT_GE(calls, 1);
    EXPECT_LE(calls, 4) << "a 50 ms slice of 20 ms checks";
    EXPECT_EQ(left, 10u - static_cast<size_t>(calls));
}

// The verified-lock callback sees a read-back lock once it is verified again,
// as it sees a live one: a template served meanwhile may spend one of its
// outpoints.
TEST(DashIslockPersist, AVerifiedReadBackLockReachesTheVerifiedLockCallback)
{
    const int64_t now = 1'800'000'000;
    VerdictRig r(73);
    std::vector<uint256> sink;
    r.m.set_on_verified_islock([&](const uint256& t, const std::vector<std::pair<uint256, uint32_t>>&) {
        sink.push_back(t);
    });
    IslockFile f;
    f.locks = {lock_record(raw256(0xe2), {{r.cbid, 0u}}),
               kept_record(raw256(0xe3), {{r.cbid, 1u}}, now - 60)};
    r.verdicts[raw256(0xe3)] = IslockVerifyResult::QuorumNotHeld;
    r.m.restore_islocks(f, now);
    EXPECT_TRUE(sink.empty()) << "not before it is verified";
    r.verify_all();
    ASSERT_EQ(sink.size(), 1u);
    EXPECT_EQ(sink[0], raw256(0xe2));
    EXPECT_TRUE(r.asks.empty());
}

// A refused read-back lock releases only the outpoints the refused copy
// names; the others its copies claimed stay held until the mark expires.
TEST(DashIslockPersist, ARefusedReadBackLockReleasesOnlyItsOwnOutpoints)
{
    const int64_t now = 1'800'000'000;
    VerdictRig r(74);
    Mempool& mp = r.st.mempool();
    const uint256 k = raw256(0xe4);
    IslockRecord rec = kept_record(k, {{raw256(0xe6), 0u}}, now - 60);   // the saved copy names A
    rec.claims = {{raw256(0xe6), 0u}, {raw256(0xe6), 1u}};              // its copies claimed A and B
    IslockFile f;
    f.locks = {rec};
    r.verdicts[k] = IslockVerifyResult::BadSignature;
    r.m.restore_islocks(f, now);
    ASSERT_EQ(mp.islock_owner({raw256(0xe6), 1u}), std::optional<uint256>(k));
    r.verify_all();
    EXPECT_EQ(r.m.islock_restore_stats().refused, 1u);
    EXPECT_FALSE(mp.islock_owner({raw256(0xe6), 0u}).has_value()) << "the refused copy's outpoint";
    EXPECT_EQ(mp.islock_owner({raw256(0xe6), 1u}), std::optional<uint256>(k)) << "another copy's outpoint";
    EXPECT_TRUE(mp.unverifiable_islock_kept(k));
    mp.expire_unverifiable_islocks(now - 60 + Mempool::UNVERIFIABLE_LOCK_KEEP_SECS + 1);
    EXPECT_FALSE(mp.unverifiable_islock_kept(k)) << "until its mark expires";
}

// A read-back lock waits for its slice: one a ChainLock pruned meanwhile is
// passed over, and a saved position whose block left the chain meanwhile is
// not put back.
TEST(DashIslockPersist, RestoreSkipsLocksThatLeftWhileQueued)
{
    const int64_t now = 1'800'000'000;
    VerdictRig r(75);
    Mempool& mp = r.st.mempool();
    const auto X = r.block(2, {}, /*salt=*/751);
    const auto Y = r.block(3, {}, /*salt=*/752);
    r.active[2] = LifetimeRig::hash_of(X);
    r.active[3] = LifetimeRig::hash_of(Y);
    auto a = lock_record(raw256(0xe7), {{r.cbid, 0u}});
    a.mined = ChainPos{2, LifetimeRig::hash_of(X)};
    auto b = lock_record(raw256(0xe8), {{r.cbid, 1u}});
    b.mined = ChainPos{3, LifetimeRig::hash_of(Y)};
    IslockFile f;
    f.locks = {a, b};
    r.m.restore_islocks(f, now);
    ASSERT_TRUE(mp.unverifiable_islock_kept(a.txid));
    r.chainlock(2, LifetimeRig::hash_of(X));   // prunes a while it waits
    EXPECT_FALSE(mp.unverifiable_islock_kept(a.txid));
    r.active[3] = raw256(0xE3);                // Y leaves the active chain
    r.m.on_sml_reorg();
    r.verify_all();
    EXPECT_EQ(r.verify_calls, 1) << "only the lock still held is verified";
    EXPECT_EQ(r.m.islock_restore_stats().gone, 1u);
    EXPECT_FALSE(mp.verified_islock_held(a.txid)) << "a pruned lock does not come back";
    EXPECT_TRUE(mp.verified_islock_held(b.txid));
    EXPECT_FALSE(mp.lock_mined_at(b.txid, true).has_value()) << "its block left the chain";
}

// Reading locks back is not a lock feed: the feed-liveness tick stays.
TEST(DashIslockPersist, RestoreLeavesTheFeedTick)
{
    VerdictRig r(67);
    Mempool& mp = r.st.mempool();
    mp.set_islock_feed_seen_at(12'345);
    IslockFile f;
    f.locks = {lock_record(raw256(0xb1), {{r.cbid, 0u}}),
               kept_record(raw256(0xb2), {{r.cbid, 1u}}, 1'700'000'000)};
    r.m.restore_islocks(f, 1'800'000'000);
    EXPECT_EQ(mp.islock_feed_seen_at(), 12'345);
    r.verify_all();
    EXPECT_EQ(mp.islock_feed_seen_at(), 12'345);
    EXPECT_TRUE(mp.verified_islock_held(raw256(0xb1)));
}

// A start that read locks back does not write the file until they are
// verified again or a verified ChainLock came; a start without a file writes
// at once.
TEST(DashIslockPersist, ColdStateDoesNotShrinkTheFile)
{
    const std::string path = ::testing::TempDir() + "/dash_islocks_cold.dat";
    IslockFile saved;
    saved.saved_at = 1'800'000'000;
    saved.locks = {lock_record(raw256(0xc1), {{raw256(0xc2), 0u}}),
                   lock_record(raw256(0xc3), {{raw256(0xc4), 0u}})};
    for (const bool by_chainlock : {false, true}) {
        SCOPED_TRACE(by_chainlock ? "a verified ChainLock" : "the read-back locks verified");
        write_file(path, dash::coin::encode_islock_file(saved));
        const std::string before = read_bytes(path);
        VerdictRig r(by_chainlock ? 68 : 69);
        r.m.restore_islocks(saved, saved.saved_at + 10);
        IslockFileSaver saver(path, [&] { return r.m.islock_file_snapshot(); },
                              [&] { return r.m.islock_file_writable(); });
        EXPECT_FALSE(saver.on_tick(saved.saved_at + 20));
        EXPECT_FALSE(saver.on_shutdown(saved.saved_at + 21));
        EXPECT_EQ(saver.held_back(), 2u);
        EXPECT_EQ(read_bytes(path), before) << "the file is left as it was";
        if (by_chainlock) {
            const auto b = r.block(2, {}, /*salt=*/690);
            r.connect(b, 2);
            r.chainlock(2, LifetimeRig::hash_of(b));
        } else {
            r.verify_all();
        }
        EXPECT_TRUE(r.m.islock_file_writable());
        EXPECT_TRUE(saver.on_tick(saved.saved_at + 30));
        const auto rd = dash::coin::read_islock_file(path, saved.saved_at + 40);
        ASSERT_TRUE(rd.file.has_value());
        EXPECT_EQ(rd.file->locks.size(), 2u) << "the locks it read back, saved again";
    }
    VerdictRig fresh(70);
    EXPECT_TRUE(fresh.m.islock_file_writable()) << "no locks read back";
}

// The writer writes on every tick (its timer sets the pace) and at shutdown,
// with the save time; a wall clock that steps back does not stop it; the
// temp file is renamed over the target.
TEST(DashIslockPersist, SaverWritesOnEveryTickAndAtShutdown)
{
    const std::string path = ::testing::TempDir() + "/dash_islocks_saver.dat";
    std::filesystem::remove(path);
    IslockFile content;
    content.chainlock = ChainPos{12, raw256(0xcc)};
    content.locks = {lock_record(raw256(0xd1), {{raw256(0xd2), 1u}})};
    bool writable = true;
    IslockFileSaver saver(path, [&] { return content; }, [&] { return writable; });
    const int64_t t = 1'800'000'000;
    EXPECT_TRUE(saver.on_tick(t));
    EXPECT_TRUE(saver.on_tick(t - 3600)) << "the wall clock stepped back an hour";
    EXPECT_TRUE(saver.on_tick(t + 60));
    EXPECT_EQ(saver.writes(), 3u);
    EXPECT_FALSE(std::filesystem::exists(path + ".tmp")) << "the temp file is renamed over the target";
    auto rd = dash::coin::read_islock_file(path, t + 61);
    ASSERT_TRUE(rd.file.has_value());
    EXPECT_EQ(rd.file->saved_at, t + 60);
    EXPECT_EQ(rd.file->locks, content.locks);
    EXPECT_EQ(rd.file->chainlock, content.chainlock);

    content.locks.push_back(lock_record(raw256(0xd3), {{raw256(0xd4), 2u}}));
    writable = false;
    EXPECT_FALSE(saver.on_tick(t + 120));
    EXPECT_FALSE(saver.on_shutdown(t + 121));
    writable = true;
    EXPECT_TRUE(saver.on_shutdown(t + 122));
    rd = dash::coin::read_islock_file(path, t + 123);
    ASSERT_TRUE(rd.file.has_value());
    EXPECT_EQ(rd.file->saved_at, t + 122);
    EXPECT_EQ(rd.file->locks.size(), 2u);
}

// The file holds what a read-back would take: within kRestoreOutpointBudget,
// the newest verified locks first.
TEST(DashIslockPersist, SnapshotStaysWithinTheReadBackBudget)
{
    VerdictRig r(76);
    const size_t each = 2'000;
    const size_t locks = CoinStateMaintainer::kRestoreOutpointBudget / each + 1;
    std::vector<uint256> ids;
    for (uint32_t k = 0; k < locks; ++k) {
        std::vector<std::pair<uint256, uint32_t>> in;
        for (uint32_t i = 0; i < each; ++i) in.emplace_back(raw256(0x40 + k), i);
        ids.push_back(raw256(0xf0 + k));
        r.lock_as(IslockVerifyResult::Verified, ids.back(), in);
    }
    ASSERT_EQ(r.st.mempool().verified_lock_count(), locks);
    const auto f = r.m.islock_file_snapshot();
    ASSERT_EQ(f.locks.size(), locks - 1);
    EXPECT_EQ(f.locks.front().txid, ids[1]) << "the oldest is left out";
    EXPECT_EQ(f.locks.back().txid, ids.back());
}
namespace {
/// A txid from a tag and a number.
uint256 id256(uint8_t tag, uint32_t n)
{
    uint256 h;
    h.data()[0] = tag;
    std::memcpy(h.data() + 1, &n, sizeof n);
    return h;
}
} // namespace

// The ready wait runs from the first verify_restored_islocks call (the first
// tick of the running node), not from the read-back: a start that takes long
// does not use up the wait.
TEST(DashIslockPersist, ReadyWaitStartsAtTheFirstTick)
{
    VerdictRig r(79);
    IslockFile f;
    f.locks = {lock_record(raw256(0xf6), {{r.cbid, 0u}})};
    r.m.restore_islocks(f, 1'800'000'000);
    const Steady::time_point tick = Steady::now() + std::chrono::hours(1);   // a long start
    const auto wait = std::chrono::seconds(CoinStateMaintainer::kRestoreReadyWaitSecs);
    EXPECT_EQ(r.m.verify_restored_islocks(10, /*checker_ready=*/false, tick), 1u);
    EXPECT_EQ(r.m.verify_restored_islocks(10, false, tick + wait - std::chrono::seconds(1)), 1u);
    EXPECT_EQ(r.verify_calls, 0);
    EXPECT_EQ(r.m.verify_restored_islocks(10, false, tick + wait), 0u);
    EXPECT_EQ(r.verify_calls, 1);
}

// Read-back holds waiting for their slice are passed over by the sub-cap
// release: live exclusion-only locks past the other half of the sub-cap
// release each other, oldest first; every read-back lock is verified.
TEST(DashIslockPersist, ReadBackHoldsStayUntilTheirSliceUnderTheSubCap)
{
    const int64_t now = std::time(nullptr) - 100;   // read back before the live locks come
    VerdictRig r(80);
    Mempool& mp = r.st.mempool();
    const size_t n = 5, each = CoinStateMaintainer::kRestoreOutpointBudget / 5;
    IslockFile f;
    for (uint32_t k = 0; k < n; ++k) {
        std::vector<std::pair<uint256, uint32_t>> in;
        for (uint32_t i = 0; i < each; ++i) in.emplace_back(raw256(0x60 + k), i);
        f.locks.push_back(lock_record(raw256(0x70 + k), in));
    }
    ASSERT_EQ(r.m.restore_islocks(f, now).held, n);
    const size_t live = 7'000;
    for (uint32_t k = 0; k < 2; ++k) {
        std::vector<std::pair<uint256, uint32_t>> in;
        for (uint32_t i = 0; i < live; ++i) in.emplace_back(raw256(0x68 + k), i);
        r.lock_as(IslockVerifyResult::QuorumNotHeld, raw256(0x78 + k), in);
    }
    ASSERT_GT(n * each + 2 * live, Mempool::MAX_UNVERIFIABLE_LOCK_OUTPOINTS);
    EXPECT_FALSE(mp.unverifiable_islock_kept(raw256(0x78))) << "the older live lock leaves";
    EXPECT_TRUE(mp.unverifiable_islock_kept(raw256(0x79)));
    EXPECT_LE(mp.unverifiable_lock_outpoints(), Mempool::MAX_UNVERIFIABLE_LOCK_OUTPOINTS);
    for (uint32_t k = 0; k < n; ++k) EXPECT_TRUE(mp.unverifiable_islock_kept(raw256(0x70 + k))) << k;
    r.verify_all();
    EXPECT_EQ(r.m.islock_restore_stats().verified, n);
    EXPECT_EQ(r.m.islock_restore_stats().gone, 0u);
}

// The isdlock kept for an exclusion-only hold is its first one: a later copy
// of the txid does not replace it, and a copy past the sub-cap (which claims
// nothing) is not kept at all.
TEST(DashIslockPersist, AnExclusionOnlyHoldKeepsItsFirstIsdlock)
{
    VerdictRig r(81);
    Mempool& mp = r.st.mempool();
    const uint256 x = raw256(0x91);
    const std::pair<uint256, uint32_t> a{raw256(0x92), 0u}, b{raw256(0x92), 1u};
    r.lock_as(IslockVerifyResult::QuorumNotHeld, x, {a});
    ASSERT_TRUE(mp.unverifiable_islock_kept(x));
    EXPECT_EQ(mp.islock_proof_inputs(), 1u);
    r.lock_as(IslockVerifyResult::QuorumNotHeld, x, {a, b});   // claims b too
    std::vector<std::pair<uint256, uint32_t>> wide;
    for (uint32_t i = 0; i <= Mempool::MAX_UNVERIFIABLE_LOCK_OUTPOINTS; ++i) wide.emplace_back(raw256(0x93), i);
    r.lock_as(IslockVerifyResult::QuorumNotHeld, x, wide);     // past the sub-cap
    EXPECT_TRUE(mp.unverifiable_islock_kept(x));
    EXPECT_EQ(mp.islock_proof_inputs(), 1u) << "the first isdlock only";
    const auto snap = r.m.islock_file_snapshot();
    ASSERT_EQ(snap.locks.size(), 1u);
    EXPECT_EQ(snap.locks[0].inputs, (std::vector<std::pair<uint256, uint32_t>>{a}));
    EXPECT_EQ(snap.locks[0].claims.size(), 2u);
}

// The remembered isdlocks are bounded by their inputs: those of locks no
// longer held are dropped to make room, and one that would still go past the
// held locks' outpoints plus the slack is not kept.
TEST(DashIslockPersist, TheIsdlocksKeptForTheFileAreBoundedByInputs)
{
    VerdictRig r(82);
    Mempool& mp = r.st.mempool();
    auto proof = [](const uint256& base, size_t n) {
        Mempool::IslockProof p;
        for (uint32_t i = 0; i < n; ++i) p.inputs.emplace_back(base, i);
        p.cycle_hash = raw256(0x33);
        return p;
    };
    for (uint32_t k = 0; k < 20; ++k)   // 200,000 inputs of locks not held
        EXPECT_TRUE(mp.remember_islock_proof(id256(1, k), proof(id256(2, k), 10'000))) << k;
    EXPECT_LE(mp.islock_proof_inputs(), 100'000u);
    EXPECT_FALSE(mp.remember_islock_proof(id256(3, 0), proof(id256(4, 0), 100'001)))
        << "past the slack with nothing left to drop";
    EXPECT_LE(mp.islock_proof_inputs(), 100'000u);
}

// The isdlocks of verified locks have their own bound: exclusion-only holds
// whose claims dropped after their isdlock was kept do not keep a verified
// lock's isdlock, and so the lock, out of the file.
TEST(DashIslockPersist, AVerifiedLockIsSavedAfterExclusionOnlyHoldsShrank)
{
    VerdictRig r(84);
    Mempool& mp = r.st.mempool();
    const int64_t now = std::time(nullptr);
    for (uint32_t k = 0; k < 6; ++k) {   // 6 isdlocks of 20,000 inputs, each hold left with 1
        std::vector<std::pair<uint256, uint32_t>> in;
        for (uint32_t i = 0; i < 20'000; ++i) in.emplace_back(id256(8, k), i);
        const uint256 x = id256(9, k);
        r.m.on_islock(x, in);
        ASSERT_TRUE(mp.keep_unverifiable_islock(x, in, now).kept) << k;
        Mempool::IslockProof p;
        p.inputs = in;
        ASSERT_TRUE(mp.remember_islock_proof(x, p)) << k;
        in.pop_back();
        ASSERT_EQ(mp.release_refused_restored_islock(x, in), 19'999u) << k;
        ASSERT_TRUE(mp.unverifiable_islock_kept(x)) << k;
    }
    ASSERT_EQ(mp.unverifiable_lock_outpoints(), 6u);
    ASSERT_GT(mp.islock_proof_inputs(), 6u + 100'000u);
    const uint256 w = id256(10, 0);
    std::vector<std::pair<uint256, uint32_t>> w_in;
    for (uint32_t i = 0; i < 5; ++i) w_in.emplace_back(id256(11, 0), i);
    r.lock_as(IslockVerifyResult::Verified, w, w_in);
    ASSERT_TRUE(mp.verified_islock_held(w));
    const auto snap = r.m.islock_file_snapshot();
    EXPECT_TRUE(std::any_of(snap.locks.begin(), snap.locks.end(),
                            [&](const IslockRecord& l) { return l.txid == w && !l.exclusion_only; }))
        << "the verified lock is saved";
}

// A read-back hold waiting for its slice gains no claims from a live copy of
// its txid (as a hold over the sub-cap); after its slice it is an ordinary
// hold again.
TEST(DashIslockPersist, AReadBackHoldGainsNoClaimsBeforeItsSlice)
{
    VerdictRig r(85);
    Mempool& mp = r.st.mempool();
    const uint256 x = raw256(0x9a);
    const std::pair<uint256, uint32_t> a{raw256(0x9b), 0u}, b{raw256(0x9b), 1u};
    IslockFile f;
    f.locks = {kept_record(x, {a}, std::time(nullptr) - 60)};
    r.verdicts[x] = IslockVerifyResult::QuorumNotHeld;
    ASSERT_EQ(r.m.restore_islocks(f, std::time(nullptr)).held, 1u);
    r.lock_as(IslockVerifyResult::QuorumNotHeld, x, {a, b});
    EXPECT_FALSE(mp.islock_owner(b).has_value()) << "no claim before its slice";
    EXPECT_EQ(mp.unverifiable_lock_outpoints(), 1u);
    std::vector<bool> pinned_at_verdict;   // the hold stays pinned through its own verdict
    r.m.set_islock_verify_fn([&](const std::vector<std::pair<uint256, uint32_t>>&, const uint256& t,
                                 const uint256&, const std::array<uint8_t, 96>&) {
        pinned_at_verdict.push_back(mp.restored_islock_pinned(t));
        return IslockVerifyResult::QuorumNotHeld;
    });
    r.verify_all();
    EXPECT_EQ(r.m.islock_restore_stats().kept, 1u);
    EXPECT_EQ(pinned_at_verdict, std::vector<bool>{true});
    EXPECT_FALSE(mp.restored_islock_pinned(x)) << "unpinned after its slice";
    r.lock_as(IslockVerifyResult::QuorumNotHeld, x, {a, b});
    EXPECT_EQ(mp.islock_owner(b), std::optional<uint256>(x)) << "after it, as any hold";
}

// The read-back budget, and so the file, counts every outpoint the file holds
// for a lock: an exclusion-only lock counts its claims and its isdlock's
// inputs (here inputs a verified lock owns, which it does not claim).
TEST(DashIslockPersist, TheSnapshotBudgetCountsTheSavedInputs)
{
    VerdictRig r(83);
    std::vector<std::pair<uint256, uint32_t>> owned;
    for (uint32_t i = 0; i < 6'000; ++i) owned.emplace_back(raw256(0x94), i);
    r.lock_as(IslockVerifyResult::Verified, raw256(0x95), owned);
    for (uint32_t k = 0; k < 3; ++k) {
        auto in = owned;
        in.emplace_back(raw256(0x96), k);
        r.lock_as(IslockVerifyResult::QuorumNotHeld, raw256(0x97 + k), in);
        ASSERT_TRUE(r.st.mempool().unverifiable_islock_kept(raw256(0x97 + k)));
    }
    const auto snap = r.m.islock_file_snapshot();
    size_t counted = 0, kept = 0;
    for (const auto& l : snap.locks) {
        counted += dash::coin::islock_record_outpoints(l);
        if (l.exclusion_only) {
            ++kept;
            EXPECT_EQ(l.claims.size(), 1u);
            EXPECT_EQ(l.inputs.size(), 6'001u);
        }
    }
    EXPECT_EQ(snap.locks.size(), 2u) << "the verified lock and the newest exclusion-only one";
    EXPECT_EQ(kept, 1u);
    EXPECT_LE(counted, CoinStateMaintainer::kRestoreOutpointBudget);
}

namespace {
/// plan_islock_restore over `locks` with a ChainLock at height 3 on the active
/// chain {3: 0xa3}.
dash::coin::IslockRestorePlan plan_at_cl3(const std::vector<IslockRecord>& locks)
{
    auto active = [](uint32_t h) -> std::optional<uint256> {
        if (h == 3) return raw256(0xa3);
        return std::nullopt;
    };
    return dash::coin::plan_islock_restore(locks, ChainPos{3, raw256(0xa3)}, active, 1'800'000'000,
                                           CoinStateMaintainer::kRestoreOutpointBudget);
}
} // namespace

// The locks built on a removed one leave with it, and the ones built on
// those, to any depth, whatever the file order (here the reverse one).
TEST(DashIslockPersist, ChainsDeeperThanOneLevelLeaveWhole)
{
    auto c = lock_record(raw256(0xb0), {{raw256(0xbf), 0u}});
    c.conflict = ChainPos{3, raw256(0xa3)};
    const auto l1 = lock_record(raw256(0xb1), {{raw256(0xb0), 0u}});
    const auto l2 = lock_record(raw256(0xb2), {{raw256(0xb1), 0u}});
    const auto l3 = lock_record(raw256(0xb3), {{raw256(0xb2), 0u}});
    const auto other = lock_record(raw256(0xb4), {{raw256(0xbe), 0u}});
    const auto plan = plan_at_cl3({l3, l2, other, l1, c});
    EXPECT_EQ(plan.conflicting, 1u);
    EXPECT_EQ(plan.chained, 3u);
    ASSERT_EQ(plan.keep.size(), 1u);
    EXPECT_EQ(plan.keep[0].txid, other.txid);
}

// The locks built on a removed one are found in one pass: each leaves once,
// also when it is built on several removed ones (here each lock spends the two
// before it, in the reverse order).
TEST(DashIslockPersist, BuiltOnLocksAreClosedInOnePass)
{
    auto c = lock_record(raw256(0xc0), {{raw256(0xcf), 0u}});
    c.conflict = ChainPos{3, raw256(0xa3)};
    const size_t depth = 20;
    std::vector<IslockRecord> locks{c};
    for (uint32_t i = 1; i <= depth; ++i) {
        const uint256 p1 = locks[i - 1].txid;
        const uint256 p2 = locks[i >= 2 ? i - 2 : 0].txid;
        locks.push_back(lock_record(id256(5, i), {{p1, 0u}, {p2, 1u}}));
    }
    std::reverse(locks.begin(), locks.end());
    const auto plan = plan_at_cl3(locks);
    EXPECT_EQ(plan.conflicting, 1u);
    EXPECT_EQ(plan.chained, depth);
    EXPECT_TRUE(plan.keep.empty());
}

// A file holds at most kMaxLocks locks (the writer's maximum: each saved lock
// counts at least one outpoint against the read-back budget).
TEST(DashIslockPersist, AFileOverTheLockCountIsRefused)
{
    using dash::coin::islock_file::kMaxLocks;
    ASSERT_EQ(kMaxLocks, CoinStateMaintainer::kRestoreOutpointBudget);
    IslockFile f;
    f.saved_at = 1'800'000'000;
    for (uint32_t i = 0; i < kMaxLocks; ++i)
        f.locks.push_back(lock_record(id256(6, i), {{id256(7, 0), i}}));
    EXPECT_TRUE(decode_bytes(dash::coin::encode_islock_file(f)).has_value()) << "at the bound";
    f.locks.push_back(lock_record(id256(6, kMaxLocks), {{id256(7, 0), kMaxLocks}}));
    EXPECT_FALSE(decode_bytes(dash::coin::encode_islock_file(f)).has_value()) << "one past it";
}

// Under a valid checksum: a ChainLock flag other than 0 or 1, and a claims
// count of 0 or past the input bound, are refused.
TEST(DashIslockPersist, TheChainLockFlagAndTheClaimsAreBounded)
{
    using namespace dash::coin::islock_file;
    const IslockRecord one = lock_record(raw256(0x41), {{raw256(0x51), 0u}});
    auto file = [&](uint8_t cl_flag, uint32_t n_claims) {
        Writer w;
        w.u64(1'800'000'000);
        w.u8(cl_flag);
        if (cl_flag != 0) {
            w.u32(3);
            w.h256(raw256(0xa3));
        }
        w.u32(1);
        w.h256(one.txid);
        w.u8(4);
        w.u64(1'799'999'000);
        w.u32(n_claims);
        for (uint32_t i = 0; i < n_claims; ++i) {
            w.h256(raw256(0x52));
            w.u32(i);
        }
        w.h256(one.cycle_hash);
        w.bytes(one.sig.data(), one.sig.size());
        w.u32(1);
        w.h256(one.inputs[0].first);
        w.u32(one.inputs[0].second);
        return wrap_payload(w.str());
    };
    EXPECT_TRUE(decode_bytes(file(0, 1)).has_value());
    EXPECT_TRUE(decode_bytes(file(1, kMaxInputs)).has_value()) << "at the bounds";
    EXPECT_FALSE(decode_bytes(file(2, 1)).has_value()) << "a ChainLock flag of 2";
    EXPECT_FALSE(decode_bytes(file(0, 0)).has_value()) << "no claims";
    EXPECT_FALSE(decode_bytes(file(0, kMaxInputs + 1)).has_value()) << "claims past the bound";
}

// A node saves its locks and starts again. Before any peer is heard from, the
// locks it read back keep another spend of their outpoints, offered after the
// read-back, out of the template: an unconfirmed verified lock, an
// exclusion-only lock, and a verified lock whose tx is in a block with no
// ChainLock (its position comes back with it; once verified again it outlives
// that block leaving the chain, and the spend offered after that stays out).
// No tx is asked for, also not when the block leaves.
TEST(DashIslockRestart, LoadedLocksArmTheOutpointGuardAtStart)
{
    using R = IslockVerifyResult;
    std::string bytes;
    uint256 a1, a2, x_hash;
    const uint256 k3 = raw256(0x83);
    {
        VerdictRig before(96);
        const auto A1 = make_spend(before.cbid, 0, 90'000, /*salt=*/961);
        const auto A2 = make_spend(before.cbid, 1, 80'000, /*salt=*/962);
        a1 = dash_txid(A1);
        a2 = dash_txid(A2);
        before.lock_as(R::Verified, a1, {{before.cbid, 0u}});
        before.lock_as(R::Verified, a2, {{before.cbid, 1u}});
        before.lock_as(R::QuorumNotHeld, k3, {{before.cbid, 2u}});
        const auto X = before.block(2, {A2}, /*salt=*/963);
        before.connect(X, 2);
        x_hash = LifetimeRig::hash_of(X);
        ASSERT_TRUE(before.st.mempool().lock_mined_at(a2, true).has_value());
        auto f = before.m.islock_file_snapshot();
        f.saved_at = static_cast<int64_t>(std::time(nullptr));   // the keep marks use the clock
        bytes = dash::coin::encode_islock_file(f);
    }

    VerdictRig after(96);   // the same chain: the same coinbase
    after.verdicts[k3] = R::QuorumNotHeld;
    after.active[2] = x_hash;
    Mempool& mp = after.st.mempool();
    const auto f = decode_bytes(bytes);
    ASSERT_TRUE(f.has_value());
    const RestoreStats res = after.m.restore_islocks(*f, f->saved_at + 30);
    EXPECT_EQ(res.held, 3u);

    // At once, before the read-back locks are verified again.
    const auto B1 = make_spend(after.cbid, 0, 30'000, /*salt=*/9701);
    const auto B3 = make_spend(after.cbid, 2, 30'000, /*salt=*/9703);
    ASSERT_TRUE(mp.add_tx(B1));
    ASSERT_TRUE(mp.add_tx(B3));
    for (const auto& b : {dash_txid(B1), dash_txid(B3)}) {
        EXPECT_TRUE(mp.contains(b));
        EXPECT_FALSE(selected_contains(mp, b))
            << "a spend of an outpoint locked to another txid entered a template";
    }

    after.verify_all();
    EXPECT_TRUE(mp.verified_islock_held(a1));
    EXPECT_TRUE(mp.verified_islock_held(a2));
    EXPECT_TRUE(mp.unverifiable_islock_kept(k3));
    ASSERT_TRUE(mp.lock_mined_at(a2, true).has_value());
    EXPECT_EQ(mp.lock_mined_at(a2, true)->hash, x_hash);

    after.active[2] = raw256(0xE2);   // X leaves the active chain
    after.m.on_sml_reorg();
    EXPECT_TRUE(mp.verified_islock_held(a2)) << "the lock outlives its block leaving the chain";
    EXPECT_FALSE(mp.lock_mined_at(a2, true).has_value());
    const auto B2 = make_spend(after.cbid, 1, 30'000, /*salt=*/9702);
    ASSERT_TRUE(mp.add_tx(B2));
    EXPECT_TRUE(mp.contains(dash_txid(B2)));
    EXPECT_FALSE(selected_contains(mp, dash_txid(B2)))
        << "a spend of an outpoint locked to another txid entered a template";
    EXPECT_TRUE(after.asks.empty()) << "a read-back lock never asks for its tx";
}

// ═══ 4. FAIL-CLOSED — real BLS (gated on the dashbls backend) ════════════════

#ifdef C2POOL_DASH_BLS

#include <dashbls/bls.hpp>
#include <dashbls/schemes.hpp>
#include <dashbls/elements.hpp>

namespace {

struct MintedQuorum {
    std::vector<RotatedQuorumCandidate> candidates;   // one full cycle
    std::array<uint8_t, 96>             sig{};        // valid threshold sig
    uint32_t                            cycle{288 * 9000};
    uint256                             txid = raw256(0x22);
    uint256                             locked_cycle_hash;
};

/// Mint a real BLS key for the DESIGNATED signer slot of kat_inputs()'s
/// requestId, produce a genuinely valid signature over the isdlock sign
/// hash, and return the cycle's candidate set carrying that real pubkey.
MintedQuorum mint_signed_isdlock()
{
    MintedQuorum mq;
    mq.candidates = synthetic_cycle(mq.cycle, /*key_salt=*/0x10);

    const uint256 rid    = gen_islock_request_id(kat_inputs());
    const uint64_t signer = rotated_signer_index(p60_75(), rid);
    EXPECT_EQ(signer, kExpectSigner);

    std::vector<uint8_t> seed(32, 0x5a);
    auto sk = bls::BasicSchemeMPL().KeyGen(bls::Bytes(seed.data(), seed.size()));
    auto pk_bytes = sk.GetG1Element().Serialize(/*fLegacy=*/false);
    EXPECT_EQ(pk_bytes.size(), 48u);
    for (auto& c : mq.candidates)
        if (c.quorum_index == signer)
            for (size_t i = 0; i < 48; ++i) c.quorum_public_key[i] = pk_bytes[i];

    auto target = build_islock_sign_target(p60_75(), mq.candidates, mq.cycle,
                                           kat_inputs(), mq.txid);
    EXPECT_TRUE(target.has_value());
    if (target) {
        auto s = bls::BasicSchemeMPL().Sign(
            sk, bls::Bytes(target->sign_hash.data(), 32));
        auto sb = s.Serialize(/*fLegacy=*/false);
        EXPECT_EQ(sb.size(), 96u);
        for (size_t i = 0; i < 96; ++i) mq.sig[i] = sb[i];
    }
    return mq;
}

/// The production verifier body, minus the header-chain lookups (candidates
/// and cycle height injected directly — the header chain is exercised live).
bool verify_isdlock(const MintedQuorum& mq,
                    const std::vector<std::pair<uint256, uint32_t>>& inputs,
                    const uint256& txid, const std::array<uint8_t, 96>& sig)
{
    auto t = build_islock_sign_target(p60_75(), mq.candidates, mq.cycle,
                                      inputs, txid);
    if (!t) return false;
    return dash::coin::vendor::verify_chainlock_sig(
        t->quorum.quorum_public_key, t->sign_hash, sig);
}

} // namespace

TEST(DashIsdlockBls, RealSignatureVerifiesEndToEnd)
{
    auto mq = mint_signed_isdlock();
    EXPECT_TRUE(verify_isdlock(mq, kat_inputs(), mq.txid, mq.sig))
        << "a threshold signature from the DESIGNATED rotated quorum must "
           "verify end-to-end";
}

// ** THE LOAD-BEARING NEGATIVE ** — a verifier that accepts everything would
// pass RealSignatureVerifiesEndToEnd trivially. Flip bits; every flip must
// be REJECTED, and through the maintainer add_islock must NEVER be called.
TEST(DashIsdlockBls, TamperedSignatureIsRejectedAndNeverReachesMempool)
{
    auto mq = mint_signed_isdlock();

    for (size_t byte_i : {0u, 7u, 31u, 48u, 64u, 95u}) {
        auto t = mq.sig;
        t[byte_i] ^= 0x20;
        EXPECT_FALSE(verify_isdlock(mq, kat_inputs(), mq.txid, t))
            << "bit-tampered isdlock signature verified at byte " << byte_i;
    }

    // Wrong txid under the REAL signature: the sign hash commits to the
    // txid, so a peer cannot re-point a real lock at a different victim tx.
    EXPECT_FALSE(verify_isdlock(mq, kat_inputs(), raw256(0x55), mq.sig));
    // Wrong inputs: requestId changes => different designated quorum and
    // different sign hash => rejected.
    EXPECT_FALSE(verify_isdlock(mq, {{raw256(0x20), 1u}}, mq.txid, mq.sig));

    // End-to-end through the maintainer gate with the REAL BLS verifier:
    // tampered => add_islock never called; genuine => folded.
    NodeCoinState st;
    CoinStateMaintainer m(st);
    m.set_islock_verify_fn(
        [&mq](const std::vector<std::pair<uint256, uint32_t>>& inputs,
              const uint256& txid, const uint256& /*cycle*/,
              const std::array<uint8_t, 96>& sig) {
            return verify_isdlock(mq, inputs, txid, sig) ? IslockVerifyResult::Verified
                                                         : IslockVerifyResult::BadSignature;
        });

    auto bad = mq.sig; bad[0] ^= 0x20;
    m.on_new_isdlock(kat_inputs(), mq.txid, mq.locked_cycle_hash, bad);
    EXPECT_EQ(st.mempool().islock_outpoint_count(), 0u)
        << "a BLS-rejected isdlock must never reach Mempool::add_islock";

    m.on_new_isdlock(kat_inputs(), mq.txid, mq.locked_cycle_hash, mq.sig);
    EXPECT_EQ(st.mempool().islock_outpoint_count(), 1u)
        << "the genuine signature must pass the same gate";
}

// The classification with the real BLS check: the designated quorum's real
// signature is Verified, a tampered one BadSignature, the same lock with that
// cycle's quorums not held QuorumNotHeld, and failed pre-signature checks
// Invalid.
TEST(DashIsdlockBls, ClassifierOnARealSignature)
{
    auto mq = mint_signed_isdlock();
    auto classify = [&mq](const std::vector<RotatedQuorumCandidate>& active,
                          std::optional<uint32_t> cycle_height,
                          const std::array<uint8_t, 96>& sig) {
        return dash::coin::islock::classify_islock(
                   p60_75(), active, std::vector<RotatedQuorumCandidate>{}, mq.cycle + 40,
                   cycle_height, kat_inputs(), mq.txid,
                   [&sig](const auto& pubkey, const uint256& sign_hash) {
                       return dash::coin::vendor::verify_chainlock_sig(pubkey, sign_hash, sig);
                   })
            .result;
    };
    EXPECT_EQ(classify(mq.candidates, mq.cycle, mq.sig), IslockVerifyResult::Verified);
    auto bad = mq.sig;
    bad[0] ^= 0x20;
    EXPECT_EQ(classify(mq.candidates, mq.cycle, bad), IslockVerifyResult::BadSignature);
    EXPECT_EQ(classify({}, mq.cycle, mq.sig), IslockVerifyResult::QuorumNotHeld)
        << "the cycle's quorums not held";
    EXPECT_EQ(classify(mq.candidates, mq.cycle - 288 * 4, mq.sig), IslockVerifyResult::QuorumNotHeld)
        << "an older cycle";
    EXPECT_EQ(classify(mq.candidates, mq.cycle + 3, mq.sig), IslockVerifyResult::Invalid);
    EXPECT_EQ(classify(mq.candidates, std::nullopt, mq.sig), IslockVerifyResult::Invalid);
}

#endif // C2POOL_DASH_BLS
