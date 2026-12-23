// SPDX-License-Identifier: AGPL-3.0-or-later
/// Phase C-PAY (S7 mn_state_machine leaf) — Dash masternode state-machine
/// unit tests.
///
/// Exercises the three vendored / derived components that turn the
/// SimplifiedMNList leaf (#309) into a live, auto-maintained DMN list the
/// embedded_gbt payee projection consumes:
///
///   - vendor/providertx.hpp : CProRegTx / CProUpServTx / CProUpRegTx /
///     CProUpRevTx wire (de)serialization + nVersion/nType field gating +
///     parse_protx_payload full-consume / trailing-garbage rejection.
///   - mn_state_db.hpp : MNState internal persistence wire round-trip.
///   - mn_state_machine.hpp : apply_block RebuildListFromBlock semantics
///     (register / update-service / update-registrar / revoke / collateral
///     spend / payee resolution), find_expected_payee +
///     pick_paid_mn memcmp tiebreak, and sync_validity_from_sml.
///
/// KAT philosophy (mirrors test_dash_simplifiedmns.cpp): every assertion is
/// either a structural round-trip (serialize -> deserialize -> EQ), a
/// bit-exact preimage rebuilt independently and double-SHA256d, or a
/// self-consistency property of the algorithm. No "expected" hashes are
/// fabricated.
///
/// SCOPE NOTE (honest): the end-to-end cross-check — "apply_block over a
/// REAL Dash mainnet block produces the SAME per-MN nLastPaidHeight /
/// find_expected_payee as dashd protx list" — requires a live Dash node
/// oracle (mnlistdiff + a real special-tx-bearing block) and is deferred to
/// the embedded_gbt integration leaf. It is NOT claimed here. The
/// compute_tx_hash KAT below asserts the SHA256d-of-serialized-tx property
/// is self-consistent and stable, not equality with a dashd-reported txid
/// (which would need the node oracle).

#include <gtest/gtest.h>

#include <boost/log/core.hpp>

#include <impl/dash/coin/mn_state_machine.hpp>
#include <impl/dash/coin/mn_seed.hpp>
#include <impl/dash/coin/mn_checkpoint.hpp>
#include <nlohmann/json.hpp>
#ifdef C2POOL_DASH_BLS
#include <dashbls/bls.hpp>
#endif
#include <impl/dash/coin/mn_state_db.hpp>
#include <impl/dash/coin/vendor/providertx.hpp>
#include <impl/dash/coin/vendor/simplifiedmns.hpp>
#include <impl/dash/coin/vendor/llmq_commitment.hpp>
#include <impl/dash/coin/transaction.hpp>
#include <impl/dash/coin/block.hpp>

#include <core/uint256.hpp>
#include <core/pack.hpp>
#include <core/hash.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

using dash::coin::MNState;
using dash::coin::MnStateMachine;
using dash::coin::BlockType;
using dash::coin::MutableTransaction;
using dash::coin::vendor::CProRegTx;
using dash::coin::vendor::CProUpServTx;
using dash::coin::vendor::CProUpRegTx;
using dash::coin::vendor::CProUpRevTx;
using dash::coin::vendor::CSimplifiedMNList;
using dash::coin::vendor::CSimplifiedMNListEntry;
namespace ProTxVersion = dash::coin::vendor::ProTxVersion;
namespace MnType = dash::coin::vendor::MnType;
using dash::coin::vendor::parse_protx_payload;
using bitcoin_family::coin::TxPrevOut;
using bitcoin_family::coin::TxIn;
using bitcoin_family::coin::TxOut;

// ─── helpers ────────────────────────────────────────────────────────────────

static uint256 raw256(uint8_t base) {
    uint256 h;
    std::array<uint8_t, 32> p{};
    for (size_t i = 0; i < 32; ++i) p[i] = static_cast<uint8_t>(base + i);
    std::memcpy(h.data(), p.data(), 32);
    return h;
}

static uint256 raw256_byte(size_t idx, uint8_t val) {
    uint256 h;
    std::array<uint8_t, 32> p{};
    p[idx] = val;
    std::memcpy(h.data(), p.data(), 32);
    return h;
}

static uint160 raw160(uint8_t base) {
    uint160 h;
    std::array<uint8_t, 20> p{};
    for (size_t i = 0; i < 20; ++i) p[i] = static_cast<uint8_t>(base + i);
    std::memcpy(h.data(), p.data(), 20);
    return h;
}

template <size_t N>
static std::array<uint8_t, N> seq_array(uint8_t base) {
    std::array<uint8_t, N> a{};
    for (size_t i = 0; i < N; ++i) a[i] = static_cast<uint8_t>(base + i);
    return a;
}

// generic round-trip: pack(in) then >> into a fresh out; reports wire len.
template <typename T>
static T roundtrip(const T& in, size_t* wire_len) {
    auto ps = ::pack(in);
    if (wire_len) *wire_len = ps.size();
    T out;
    ps >> out;
    return out;
}

// a 33-output coinbase-style script pattern (opaque bytes; the machine only
// memcmp-compares m_data, never interprets it).
static std::vector<unsigned char> script_bytes(uint8_t tag, size_t n = 25) {
    std::vector<unsigned char> v(n);
    for (size_t i = 0; i < n; ++i) v[i] = static_cast<unsigned char>(tag + i);
    return v;
}


// A real, valid canonical-BASIC mainnet operator key (from the h=2522504
// checkpoint, proTxHash 0019bb2a...; first byte 0xae >= 0x80). Used by the
// #154 E2d apply-path regression lock below to derive a genuine LEGACY wire
// re-encoding of the SAME G1 point via opkey_for_leaf().
static std::array<uint8_t, 48> opkey_from_hex(const char* hex) {
    std::array<uint8_t, 48> a{};
    for (size_t i = 0; i < 48; ++i) {
        auto nyb = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return 0;
        };
        a[i] = static_cast<uint8_t>((nyb(hex[2 * i]) << 4) | nyb(hex[2 * i + 1]));
    }
    return a;
}

// ════════════════════════════════════════════════════════════════════════
// ProTx wire round-trips + field gating
// ════════════════════════════════════════════════════════════════════════

static CProRegTx make_proreg(uint16_t nVersion, uint16_t nType) {
    CProRegTx p;
    p.nVersion = nVersion;
    p.nType = nType;
    p.nMode = 0;
    p.collateralOutpoint.hash = raw256(0x10);
    p.collateralOutpoint.index = 7;
    p.netInfo.ip = seq_array<16>(0x20);
    p.netInfo.port_be = 0x2334;            // 9011
    p.keyIDOwner = raw160(0x30);
    p.pubKeyOperator = seq_array<48>(0x40);
    p.keyIDVoting = raw160(0x50);
    p.nOperatorReward = 250;
    p.scriptPayout.m_data = script_bytes(0x76, 25);
    p.inputsHash = raw256(0x60);
    p.vchSig = {0xde, 0xad, 0xbe, 0xef};
    if (nType == MnType::EVO) {
        p.platformNodeID = raw160(0x70);
        p.platformP2PPort = 0x6f4c;        // 28492
        p.platformHTTPPort = 0x6f4d;
    }
    return p;
}

TEST(DashMnState, ProRegTxRoundTripRegular) {
    auto p = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    size_t len = 0;
    auto out = roundtrip(p, &len);
    EXPECT_EQ(out.nVersion, p.nVersion);
    EXPECT_EQ(out.nType, p.nType);
    EXPECT_EQ(out.collateralOutpoint.hash, p.collateralOutpoint.hash);
    EXPECT_EQ(out.collateralOutpoint.index, p.collateralOutpoint.index);
    EXPECT_EQ(out.netInfo.ip, p.netInfo.ip);
    EXPECT_EQ(out.netInfo.port_be, p.netInfo.port_be);
    EXPECT_EQ(out.keyIDOwner, p.keyIDOwner);
    EXPECT_EQ(out.pubKeyOperator, p.pubKeyOperator);
    EXPECT_EQ(out.keyIDVoting, p.keyIDVoting);
    EXPECT_EQ(out.nOperatorReward, p.nOperatorReward);
    EXPECT_EQ(out.scriptPayout.m_data, p.scriptPayout.m_data);
    EXPECT_EQ(out.inputsHash, p.inputsHash);
    EXPECT_EQ(out.vchSig, p.vchSig);
}

TEST(DashMnState, ProRegTxRoundTripEvoCarriesPlatformFields) {
    auto p = make_proreg(ProTxVersion::BASIC_BLS, MnType::EVO);
    size_t len_evo = 0, len_reg = 0;
    auto out = roundtrip(p, &len_evo);
    EXPECT_EQ(out.platformNodeID, p.platformNodeID);
    EXPECT_EQ(out.platformP2PPort, p.platformP2PPort);
    EXPECT_EQ(out.platformHTTPPort, p.platformHTTPPort);
    // EVO wire is strictly longer than REGULAR (platformNodeID(20) +
    // 2 BE ports(4) = +24 bytes); proves the nType==EVO gate fired.
    auto preg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    (void)roundtrip(preg, &len_reg);
    EXPECT_EQ(len_evo, len_reg + 24u);
}

TEST(DashMnState, ProRegTxEmptyScriptAndSigKnownLength) {
    // Deterministic wire length with empty scriptPayout + empty vchSig
    // (each a single 0x00 CompactSize byte), REGULAR (no platform fields):
    //   nVersion(2) nType(2) nMode(2) collateral(36) netInfo(18)
    //   keyIDOwner(20) pubKeyOperator(48) keyIDVoting(20)
    //   nOperatorReward(2) scriptPayout(1) inputsHash(32) vchSig(1) = 184
    auto p = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    p.scriptPayout.m_data.clear();
    p.vchSig.clear();
    size_t len = 0;
    auto out = roundtrip(p, &len);
    EXPECT_EQ(len, 184u);
    EXPECT_TRUE(out.scriptPayout.m_data.empty());
    EXPECT_TRUE(out.vchSig.empty());
}

TEST(DashMnState, ProUpServTxRoundTrip) {
    CProUpServTx p;
    p.nVersion = ProTxVersion::BASIC_BLS;
    p.nType = MnType::REGULAR;
    p.proTxHash = raw256(0x11);
    p.netInfo.ip = seq_array<16>(0x22);
    p.netInfo.port_be = 0x2334;
    p.scriptOperatorPayout.m_data = script_bytes(0x88, 22);
    p.inputsHash = raw256(0x33);
    p.sig = seq_array<96>(0x44);
    size_t len = 0;
    auto out = roundtrip(p, &len);
    EXPECT_EQ(out.nVersion, p.nVersion);
    EXPECT_EQ(out.proTxHash, p.proTxHash);
    EXPECT_EQ(out.netInfo.port_be, p.netInfo.port_be);
    EXPECT_EQ(out.scriptOperatorPayout.m_data, p.scriptOperatorPayout.m_data);
    EXPECT_EQ(out.inputsHash, p.inputsHash);
    EXPECT_EQ(out.sig, p.sig);
}

TEST(DashMnState, ProUpRegTxRoundTrip) {
    CProUpRegTx p;
    p.nVersion = ProTxVersion::BASIC_BLS;
    p.proTxHash = raw256(0x12);
    p.nMode = 0;
    p.pubKeyOperator = seq_array<48>(0x55);
    p.keyIDVoting = raw160(0x66);
    p.scriptPayout.m_data = script_bytes(0x99, 25);
    p.inputsHash = raw256(0x34);
    p.vchSig = {0x01, 0x02, 0x03};
    size_t len = 0;
    auto out = roundtrip(p, &len);
    EXPECT_EQ(out.proTxHash, p.proTxHash);
    EXPECT_EQ(out.pubKeyOperator, p.pubKeyOperator);
    EXPECT_EQ(out.keyIDVoting, p.keyIDVoting);
    EXPECT_EQ(out.scriptPayout.m_data, p.scriptPayout.m_data);
    EXPECT_EQ(out.inputsHash, p.inputsHash);
    EXPECT_EQ(out.vchSig, p.vchSig);
}

TEST(DashMnState, ProUpRevTxRoundTripAndKnownLength) {
    CProUpRevTx p;
    p.nVersion = ProTxVersion::BASIC_BLS;
    p.proTxHash = raw256(0x13);
    p.nReason = CProUpRevTx::REASON_COMPROMISED_KEYS;
    p.inputsHash = raw256(0x35);
    p.sig = seq_array<96>(0x77);
    // nVersion(2) proTxHash(32) nReason(2) inputsHash(32) sig(96) = 164
    size_t len = 0;
    auto out = roundtrip(p, &len);
    EXPECT_EQ(len, 164u);
    EXPECT_EQ(out.proTxHash, p.proTxHash);
    EXPECT_EQ(out.nReason, CProUpRevTx::REASON_COMPROMISED_KEYS);
    EXPECT_EQ(out.inputsHash, p.inputsHash);
    EXPECT_EQ(out.sig, p.sig);
}

// ─── parse_protx_payload: full-consume + trailing-garbage rejection ─────────

TEST(DashMnState, ParseProtxPayloadFullConsume) {
    auto p = make_proreg(ProTxVersion::BASIC_BLS, MnType::EVO);
    auto ps = ::pack(p);
    auto sp = ps.get_span();
    std::vector<uint8_t> payload(
        reinterpret_cast<const uint8_t*>(sp.data()),
        reinterpret_cast<const uint8_t*>(sp.data()) + sp.size());

    CProRegTx out;
    EXPECT_TRUE(parse_protx_payload(payload, out));
    EXPECT_EQ(out.platformNodeID, p.platformNodeID);
    EXPECT_EQ(out.scriptPayout.m_data, p.scriptPayout.m_data);
}

TEST(DashMnState, ParseProtxPayloadRejectsTrailingGarbage) {
    auto p = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    auto ps = ::pack(p);
    auto sp = ps.get_span();
    std::vector<uint8_t> payload(
        reinterpret_cast<const uint8_t*>(sp.data()),
        reinterpret_cast<const uint8_t*>(sp.data()) + sp.size());
    payload.push_back(0xAB);   // one trailing byte -> not fully consumed
    CProRegTx out;
    EXPECT_FALSE(parse_protx_payload(payload, out));
}

TEST(DashMnState, ParseProtxPayloadRejectsEmpty) {
    std::vector<uint8_t> empty;
    CProRegTx out;
    EXPECT_FALSE(parse_protx_payload(empty, out));
}

// ════════════════════════════════════════════════════════════════════════
// MNState internal persistence wire round-trip
// ════════════════════════════════════════════════════════════════════════

TEST(DashMnState, MNStatePersistenceRoundTrip) {
    MNState s;
    s.nVersion = ProTxVersion::BASIC_BLS;
    s.nType = MnType::EVO;
    s.collateralOutpoint.hash = raw256(0x01);
    s.collateralOutpoint.index = 3;
    s.keyIDOwner = raw160(0x02);
    s.pubKeyOperator = seq_array<48>(0x03);
    s.keyIDVoting = raw160(0x04);
    s.nOperatorReward = 500;
    s.scriptPayout.m_data = script_bytes(0x05, 25);
    s.netInfo.ip = seq_array<16>(0x06);
    s.netInfo.port_be = 0x2334;
    s.scriptOperatorPayout.m_data = script_bytes(0x07, 22);
    s.nRegisteredHeight = 2400000;
    s.nLastPaidHeight = 2450123;
    s.nPoSeRevivedHeight = 2440000;
    s.nPoSeBanHeight = 0;
    s.nConsecutivePayments = 4;
    s.nRevocationReason = CProUpRevTx::REASON_NOT_SPECIFIED;
    s.isValid = true;
    s.platformNodeID = raw160(0x08);
    s.platformP2PPort = 0x6f4c;
    s.platformHTTPPort = 0x6f4d;

    size_t len = 0;
    auto out = roundtrip(s, &len);
    EXPECT_TRUE(s == out) << "MNState persistence round-trip mismatch";
    // operator== already covers every persisted field; double-check a few
    // that are easy to silently drop.
    EXPECT_EQ(out.nLastPaidHeight, 2450123u);
    EXPECT_EQ(out.nConsecutivePayments, 4u);
    EXPECT_EQ(out.platformHTTPPort, 0x6f4d);
}

// ════════════════════════════════════════════════════════════════════════
// MnStateMachine::apply_block — RebuildListFromBlock semantics
// ════════════════════════════════════════════════════════════════════════

// Serialize a ProTx variant into the wire payload bytes the machine parses.
template <typename T>
static std::vector<unsigned char> protx_payload(const T& p) {
    auto ps = ::pack(p);
    auto sp = ps.get_span();
    return std::vector<unsigned char>(
        reinterpret_cast<const unsigned char*>(sp.data()),
        reinterpret_cast<const unsigned char*>(sp.data()) + sp.size());
}

// Build a special tx carrying `type` + the given payload. extra_payload
// must be non-empty AND type != 0 for the machine to look at it.
static MutableTransaction special_tx(uint16_t type,
                                     const std::vector<unsigned char>& payload) {
    MutableTransaction tx;
    // DIP2 special txs (ProReg/ProUpReg/ProUpRev/ProUpServ/CbTx) are nVersion==3;
    // dashd (primitives/transaction.h) only (de)serializes vExtraPayload when
    // nVersion==3 && nType!=0, so the extra_payload only affects the tx hash for
    // a nVersion==3 tx. Build the fixture the way the chain actually carries it.
    tx.version = 3;
    tx.type = type;
    tx.extra_payload = payload;
    // one dummy input (collateral spends test uses real prevouts instead)
    TxIn in; in.prevout.hash = uint256{}; in.prevout.index = 0xFFFFFFFF;
    in.sequence = 0xFFFFFFFF;
    tx.vin.push_back(in);
    return tx;
}

// A coinbase tx (index 0) with the given output scripts.
static MutableTransaction coinbase_tx(
    const std::vector<std::vector<unsigned char>>& out_scripts) {
    MutableTransaction cb;
    cb.type = 0;
    TxIn in; in.prevout.hash = uint256{}; in.prevout.index = 0xFFFFFFFF;
    in.sequence = 0xFFFFFFFF;
    cb.vin.push_back(in);
    for (const auto& s : out_scripts) {
        TxOut o; o.value = 100000; o.scriptPubKey.m_data = s;
        cb.vout.push_back(o);
    }
    return cb;
}

// Reproduce MnStateMachine::compute_tx_hash independently (SHA256d of the
// MutableTransaction serialization) so the test can predict the
// proRegTxHash the machine will assign.
static uint256 tx_hash(const MutableTransaction& tx) {
    ::PackStream s;
    s << tx;
    auto sp = s.get_span();
    uint256 h;
    CHash256()
        .Write(std::span<const unsigned char>(
            reinterpret_cast<const unsigned char*>(sp.data()), sp.size()))
        .Finalize(std::span<unsigned char>(h.data(), 32));
    return h;
}

TEST(DashMnState, ComputeTxHashSelfConsistentAndStable) {
    // SCOPE NOTE: asserts SHA256d-of-serialized-tx is deterministic and
    // changes with the payload — NOT equality with a dashd-reported txid
    // (that needs the node oracle). Registering this tx in apply_block must
    // key the MN under exactly this hash (verified in RegisterAddsMN).
    auto reg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    auto tx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
    uint256 h1 = tx_hash(tx);
    uint256 h2 = tx_hash(tx);
    EXPECT_EQ(h1, h2);
    EXPECT_FALSE(h1.IsNull());
    // mutate the payload -> different hash
    reg.nOperatorReward = 999;
    auto tx2 = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
    EXPECT_NE(tx_hash(tx2), h1);
}

TEST(DashMnState, RegisterAddsMNKeyedByTxHash) {
    auto reg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    auto regtx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
    uint256 expected_hash = tx_hash(regtx);

    BlockType blk;
    blk.m_txs.push_back(coinbase_tx({script_bytes(0xC0)}));  // cb at index 0
    blk.m_txs.push_back(regtx);

    MnStateMachine m;
    auto r = m.apply_block(blk, 2400000);
    EXPECT_EQ(r.registered, 1u);
    EXPECT_EQ(m.size(), 1u);
    auto it = m.entries().find(expected_hash);
    ASSERT_NE(it, m.entries().end()) << "MN must be keyed by compute_tx_hash";
    EXPECT_EQ(it->second.nRegisteredHeight, 2400000u);
    EXPECT_EQ(it->second.scriptPayout.m_data, reg.scriptPayout.m_data);
    EXPECT_TRUE(it->second.isValid);
    // null collateral hash -> resolved to the tx own hash.
    EXPECT_EQ(it->second.collateralOutpoint.hash, reg.collateralOutpoint.hash);
}

TEST(DashMnState, RegisterNullCollateralResolvesToOwnHash) {
    auto reg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    reg.collateralOutpoint.hash = uint256{};   // null -> own tx output
    reg.collateralOutpoint.index = 1;
    auto regtx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
    uint256 own = tx_hash(regtx);

    BlockType blk;
    blk.m_txs.push_back(coinbase_tx({script_bytes(0xC1)}));
    blk.m_txs.push_back(regtx);
    MnStateMachine m;
    m.apply_block(blk, 2400001);
    auto it = m.entries().find(own);
    ASSERT_NE(it, m.entries().end());
    EXPECT_EQ(it->second.collateralOutpoint.hash, own);
    EXPECT_EQ(it->second.collateralOutpoint.index, 1u);
    // collateral index must resolve back to the MN.
    auto by_coll = m.find_by_collateral(it->second.collateralOutpoint);
    ASSERT_TRUE(by_coll.has_value());
    EXPECT_EQ(*by_coll, own);
}

TEST(DashMnState, UpdateRegistrarKeyChangeBansMN) {
    auto reg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    auto regtx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
    uint256 h = tx_hash(regtx);

    BlockType b1;
    b1.m_txs.push_back(coinbase_tx({script_bytes(0xC2)}));
    b1.m_txs.push_back(regtx);
    MnStateMachine m;
    m.apply_block(b1, 2400010);
    ASSERT_TRUE(m.entries().at(h).isValid);

    // ProUpReg with a DIFFERENT operator key -> ResetOperatorFields + ban.
    CProUpRegTx upreg;
    upreg.nVersion = ProTxVersion::BASIC_BLS;
    upreg.proTxHash = h;
    upreg.pubKeyOperator = seq_array<48>(0xEE);   // changed
    upreg.keyIDVoting = raw160(0x66);
    upreg.scriptPayout.m_data = script_bytes(0x9A, 25);
    upreg.inputsHash = raw256(0x34);
    upreg.vchSig = {0x01};
    BlockType b2;
    b2.m_txs.push_back(coinbase_tx({script_bytes(0xC3)}));
    b2.m_txs.push_back(special_tx(CProUpRegTx::SPECIALTX_TYPE, protx_payload(upreg)));
    auto r = m.apply_block(b2, 2400011);
    EXPECT_EQ(r.updated, 1u);
    EXPECT_FALSE(m.entries().at(h).isValid);
    EXPECT_EQ(m.entries().at(h).nPoSeBanHeight, 2400011u);
    EXPECT_EQ(m.entries().at(h).scriptPayout.m_data, upreg.scriptPayout.m_data);
}

#ifdef C2POOL_DASH_BLS
// ════════════════════════════════════════════════════════════════════════
// #154 legacy<->basic opkey — E2d MN-CKPT apply-path regression lock
// ════════════════════════════════════════════════════════════════════════
// mn_state_machine case-3 (PROVIDER_UPDATE_REGISTRAR) stores the operator key
// canonical-BASIC and compares canonical-vs-canonical. A v1 (LEGACY_BLS)
// ProUpReg payload carries the SAME G1 point in the legacy wire encoding
// (mainnet h=2525069: 04c4.. wire vs the 84c4.. basic store). Byte-comparing
// the raw wire against a basic-stored key manufactures a phantom operator
// change -> spurious dashd-semantics PoSe-ban (dashd compares deserialized
// points via CBLSLazyPublicKey and never bans) -> the SML fold revives the MN
// and re-orders the payment queue -> payee desync one cycle later (first
// observable mainnet slot h=2526494). Guarded on C2POOL_DASH_BLS because
// opkey_to_basic / opkey_for_leaf are identity no-ops without a BLS backend,
// so the legacy re-encoding cannot be produced and the defect is untestable —
// the exact reason it stayed invisible to the BLS-OFF CI jobs.
TEST(DashMnState, LegacyProUpRegSamePointDoesNotBan) {
    const std::array<uint8_t, 48> basic = opkey_from_hex(
        "aef878fcb417bd993366d8bf42e8aa079bd93ebc207072e7b5c9f973b232091e"
        "3001416816b7f06750daa2274a57981d");

    // The LEGACY (pre-v19) wire encoding of the SAME underlying G1 point.
    const std::array<uint8_t, 48> legacy =
        dash::coin::vendor::opkey_for_leaf(basic, /*want_legacy=*/true);
    ASSERT_NE(legacy, basic)
        << "legacy re-encoding must differ byte-wise from basic (else this "
           "point cannot exercise the scheme-mismatch defect)";
    // Canonicalizing the legacy wire recovers the basic store form (injective).
    ASSERT_EQ(dash::coin::vendor::opkey_to_basic(legacy, /*wire_legacy=*/true),
              basic);

    // Register the MN with the BASIC key (a v2 ProReg stores canonical basic).
    auto reg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    reg.pubKeyOperator = basic;
    auto regtx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
    uint256 h = tx_hash(regtx);
    BlockType b1;
    b1.m_txs.push_back(coinbase_tx({script_bytes(0xC2)}));
    b1.m_txs.push_back(regtx);
    MnStateMachine m;
    m.apply_block(b1, 2400010);
    ASSERT_TRUE(m.entries().at(h).isValid);
    ASSERT_EQ(m.entries().at(h).pubKeyOperator, basic);

    // v1 (LEGACY_BLS) ProUpReg carrying the SAME point in legacy encoding,
    // changing only the payout script — dashd does NOT ban (same point).
    CProUpRegTx upreg;
    upreg.nVersion = ProTxVersion::LEGACY_BLS;   // == 1
    upreg.proTxHash = h;
    upreg.pubKeyOperator = legacy;               // legacy wire of the same point
    upreg.keyIDVoting = raw160(0x66);
    upreg.scriptPayout.m_data = script_bytes(0x9A, 25);
    upreg.inputsHash = raw256(0x34);
    upreg.vchSig = {0x01};
    BlockType b2;
    b2.m_txs.push_back(coinbase_tx({script_bytes(0xC3)}));
    b2.m_txs.push_back(
        special_tx(CProUpRegTx::SPECIALTX_TYPE, protx_payload(upreg)));
    auto r = m.apply_block(b2, 2400011);
    EXPECT_EQ(r.updated, 1u);

    // THE LOCK: same G1 point => key_changed=false => NO ban, entry stays valid
    // (pre-fix: raw byte-compare sees 2e.. != ae.. -> spurious ban).
    EXPECT_TRUE(m.entries().at(h).isValid)
        << "legacy-encoded same-point ProUpReg spuriously banned the MN "
           "(raw byte-compare regression #154, h=2526494 payee-desync class)";
    EXPECT_EQ(m.entries().at(h).nPoSeBanHeight, 0u);
    // Store stays canonical BASIC; the payout update still applies.
    EXPECT_EQ(m.entries().at(h).pubKeyOperator, basic);
    EXPECT_EQ(m.entries().at(h).scriptPayout.m_data, upreg.scriptPayout.m_data);
}
#endif // C2POOL_DASH_BLS

TEST(DashMnState, UpdateServiceRevivesBannedMN) {
    auto reg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    auto regtx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
    uint256 h = tx_hash(regtx);
    BlockType b1;
    b1.m_txs.push_back(coinbase_tx({script_bytes(0xD0)}));
    b1.m_txs.push_back(regtx);
    MnStateMachine m;
    m.apply_block(b1, 2400020);

    // Revoke -> ban.
    CProUpRevTx rev;
    rev.nVersion = ProTxVersion::BASIC_BLS;
    rev.proTxHash = h;
    rev.nReason = CProUpRevTx::REASON_COMPROMISED_KEYS;
    rev.inputsHash = raw256(0x35);
    rev.sig = seq_array<96>(0x77);
    BlockType b2;
    b2.m_txs.push_back(coinbase_tx({script_bytes(0xD1)}));
    b2.m_txs.push_back(special_tx(CProUpRevTx::SPECIALTX_TYPE, protx_payload(rev)));
    auto rr = m.apply_block(b2, 2400021);
    EXPECT_EQ(rr.revoked, 1u);
    ASSERT_FALSE(m.entries().at(h).isValid);
    EXPECT_EQ(m.entries().at(h).nPoSeBanHeight, 2400021u);

    // ProUpServ -> revive.
    CProUpServTx ups;
    ups.nVersion = ProTxVersion::BASIC_BLS;
    ups.nType = MnType::REGULAR;
    ups.proTxHash = h;
    ups.netInfo.ip = seq_array<16>(0x22);
    ups.netInfo.port_be = 0x2334;
    ups.inputsHash = raw256(0x36);
    ups.sig = seq_array<96>(0x44);
    BlockType b3;
    b3.m_txs.push_back(coinbase_tx({script_bytes(0xD2)}));
    b3.m_txs.push_back(special_tx(CProUpServTx::SPECIALTX_TYPE, protx_payload(ups)));
    auto r3 = m.apply_block(b3, 2400022);
    EXPECT_EQ(r3.updated, 1u);
    EXPECT_TRUE(m.entries().at(h).isValid);
    EXPECT_EQ(m.entries().at(h).nPoSeBanHeight, 0u);
    EXPECT_EQ(m.entries().at(h).nPoSeRevivedHeight, 2400022u);
}

// ── Dash Core v23.1.9 port: the live lane refuses blocks dashd rejects ──
// A block carrying a negative-nVersion tx (07494dd62, bad-txns-version) or a
// ProUpServTx whose nType is invalid / not the registered one (#7488) is
// refused WHOLE, before any mutation: the cursor stays on the previous block
// and the valid block at that height still applies.
namespace {
MnStateMachine v2319_one_regular_mn(uint256& pro, uint32_t at)
{
    auto reg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    auto regtx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
    pro = tx_hash(regtx);
    BlockType b;
    b.m_txs.push_back(coinbase_tx({script_bytes(0xD0)}));
    b.m_txs.push_back(regtx);
    MnStateMachine m;
    m.apply_block(b, at);
    return m;
}
CProUpServTx v2319_serv(const uint256& pro, uint16_t nType)
{
    CProUpServTx ups;
    ups.nVersion = ProTxVersion::BASIC_BLS;
    ups.nType = nType;
    ups.proTxHash = pro;
    ups.netInfo.ip = seq_array<16>(0x66);
    ups.netInfo.port_be = 0x2334;
    ups.inputsHash = raw256(0x37);
    if (nType == MnType::EVO) {
        ups.platformNodeID = raw160(0x71);
        ups.platformP2PPort = 0x6f4c;
        ups.platformHTTPPort = 0x6f4d;
    }
    return ups;
}
} // namespace

TEST(DashMnState, NegativeVersionBlockIsRefusedWhole) {
    uint256 h;
    MnStateMachine m = v2319_one_regular_mn(h, 2400030);
    const MNState before = m.entries().at(h);

    MutableTransaction neg;
    neg.version = 0xFFFF;                  // int16 nVersion -1
    TxIn in; in.prevout.hash = raw256(0x91); in.prevout.index = 0; in.sequence = 0xFFFFFFFF;
    neg.vin.push_back(in);
    BlockType b;
    b.m_txs.push_back(coinbase_tx({script_bytes(0xD1)}));
    b.m_txs.push_back(special_tx(CProUpServTx::SPECIALTX_TYPE,
                                 protx_payload(v2319_serv(h, MnType::REGULAR))));
    b.m_txs.push_back(neg);
    auto r = m.apply_block(b, 2400031);
    EXPECT_NE(r.refused.find("bad-txns-version"), std::string::npos) << r.refused;
    EXPECT_EQ(r.updated, 0u) << "nothing of the refused block is applied";
    EXPECT_EQ(m.last_applied_height(), 2400030u);
    EXPECT_EQ(m.entries().at(h).netInfo.ip, before.netInfo.ip);

    BlockType valid;
    valid.m_txs.push_back(coinbase_tx({script_bytes(0xD2)}));
    auto r2 = m.apply_block(valid, 2400031);
    EXPECT_TRUE(r2.refused.empty()) << r2.refused;
    EXPECT_EQ(m.last_applied_height(), 2400031u);
}

TEST(DashMnState, ProUpServTxInvalidOrMismatchedTypeRefusesTheBlock) {
    uint256 h;
    MnStateMachine m = v2319_one_regular_mn(h, 2400040);
    auto block_with = [&](uint16_t nType) {
        BlockType b;
        b.m_txs.push_back(coinbase_tx({script_bytes(0xD3)}));
        b.m_txs.push_back(special_tx(CProUpServTx::SPECIALTX_TYPE,
                                     protx_payload(v2319_serv(h, nType))));
        return b;
    };
    auto mismatch = m.apply_block(block_with(MnType::EVO), 2400041);
    EXPECT_NE(mismatch.refused.find("bad-protx-type-mismatch"), std::string::npos)
        << mismatch.refused;
    auto invalid = m.apply_block(block_with(2), 2400041);
    EXPECT_NE(invalid.refused.find("bad-protx-type"), std::string::npos) << invalid.refused;
    EXPECT_EQ(invalid.refused.find("mismatch"), std::string::npos) << invalid.refused;
    EXPECT_EQ(m.last_applied_height(), 2400040u);
    auto ok = m.apply_block(block_with(MnType::REGULAR), 2400041);
    EXPECT_TRUE(ok.refused.empty()) << ok.refused;
    EXPECT_EQ(ok.updated, 1u);
}

// Control: the contextual rules are post-DIP3 only.
TEST(DashMnState, NegativeVersionBeforeDip3IsOutsideTheRule) {
    uint256 h;
    MnStateMachine m = v2319_one_regular_mn(h, 2400050);
    m.set_dip0003_height(2400052);         // DIP3 active from 2400052 on
    MutableTransaction neg;
    neg.version = 0xFFFF;
    BlockType b;
    b.m_txs.push_back(coinbase_tx({script_bytes(0xD4)}));
    b.m_txs.push_back(neg);
    auto r = m.apply_block(b, 2400051);
    EXPECT_TRUE(r.refused.empty()) << r.refused;
    EXPECT_EQ(m.last_applied_height(), 2400051u);
}

// ── Dash Core v24 fail-closed rule (the B4 hotfix of the v24 design) ──
// A provider tx the payee state model cannot fold exactly refuses the WHOLE
// block, before any mutation, instead of being logged and skipped (which let
// the payee set drift from dashd's): a v3 (ExtAddr) payload, a payload that
// does not parse or has an unknown version, a ProTx naming a v3 state, and a
// v24 type 10-12. A valid v2 update of the same masternode still folds.
TEST(DashMnState, V24UnfoldableProviderTxRefusesTheBlockNeverSkips) {
    namespace vv = dash::coin::vendor;
    uint256 h;
    MnStateMachine m = v2319_one_regular_mn(h, 2400060);
    const MNState before = m.entries().at(h);
    auto apply_with = [&](MnStateMachine& sm, MutableTransaction tx, uint32_t at) {
        BlockType b;
        b.m_txs.push_back(coinbase_tx({script_bytes(0xD5)}));
        b.m_txs.push_back(std::move(tx));
        return sm.apply_block(b, at);
    };
    auto expect_refused = [&](MnStateMachine& sm, MutableTransaction tx, uint32_t at,
                              const char* why) {
        const uint32_t cursor = sm.last_applied_height();
        auto r = apply_with(sm, std::move(tx), at);
        EXPECT_NE(r.refused.find(why), std::string::npos) << r.refused;
        EXPECT_EQ(r.registered + r.updated, 0u) << "nothing of the refused block is applied";
        EXPECT_EQ(sm.last_applied_height(), cursor);
    };

    // (a) ProRegTx v3: a payout list this MNState cannot hold.
    auto reg3 = make_proreg(ProTxVersion::EXT_ADDR, MnType::REGULAR);
    reg3.collateralOutpoint.hash = raw256(0x11);
    vv::MasternodePayoutShare po;
    po.scriptPayout.m_data = script_bytes(0x76, 25);
    reg3.payouts = {po};
    expect_refused(m, special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg3)), 2400061,
                   "unfoldable: ProRegTx nVersion=3");
    // (b) An unparseable ProUpRegTx (truncated payload): refused, not skipped.
    CProUpRegTx upreg;
    upreg.nVersion = ProTxVersion::BASIC_BLS;
    upreg.proTxHash = h;
    auto bad = protx_payload(upreg);
    bad.pop_back();
    expect_refused(m, special_tx(CProUpRegTx::SPECIALTX_TYPE, bad), 2400061,
                   "unfoldable: ProUpRegTx payload does not parse");
    // (c) A ProUpRevTx with a version no codec knows (4).
    CProUpRevTx rev;
    rev.nVersion = 4;
    rev.proTxHash = h;
    expect_refused(m, special_tx(CProUpRevTx::SPECIALTX_TYPE, protx_payload(rev)), 2400061,
                   "unfoldable: ProUpRevTx payload does not parse");
    // (d) A v24 type 10 ProDisTx: bad-txns-type at DIP3 heights (v23.1.9
    //     whitelist), and still refused below DIP3.
    vv::CProDisTx dis;
    dis.proTxHash = h;
    dis.vchSigs.resize(1);
    expect_refused(m, special_tx(10, protx_payload(dis)), 2400061, "bad-txns-type");
    {
        MnStateMachine pre;
        pre.set_dip0003_height(3'000'000);
        expect_refused(pre, special_tx(10, protx_payload(dis)), 2400061,
                       "unfoldable: v24 provider tx type 10");
    }
    EXPECT_EQ(m.entries().at(h), before);
    // (e) A v2 ProUpServTx for a masternode whose state is v3.
    {
        MNState st3 = before;
        st3.nVersion = ProTxVersion::EXT_ADDR;
        MnStateMachine m3;
        m3.load({{h, st3}}, 2400060);
        expect_refused(m3, special_tx(CProUpServTx::SPECIALTX_TYPE,
                                      protx_payload(v2319_serv(h, MnType::REGULAR))),
                       2400061, "whose state is nVersion=3");
    }
    // Control: the valid v2 update of the same masternode folds.
    auto ok = apply_with(m, special_tx(CProUpServTx::SPECIALTX_TYPE,
                                       protx_payload(v2319_serv(h, MnType::REGULAR))), 2400061);
    EXPECT_TRUE(ok.refused.empty()) << ok.refused;
    EXPECT_EQ(ok.updated, 1u);
    EXPECT_EQ(m.last_applied_height(), 2400061u);
}

// The legacy services Dash Core reads as an EMPTY MnNetInfo although their
// bytes are not all zero (CNetAddr::SetLegacyIPv6 + IsValid; confirmed with
// dashd 24.0.0 decoderawtransaction: `addresses` is {} for each).
static std::vector<std::pair<const char*, dash::coin::vendor::LegacyNetService>> core_empty_services()
{
    using L = dash::coin::vendor::LegacyNetService;
    auto mk = [](std::array<uint8_t, 16> ip, uint16_t port) { L l; l.ip = ip; l.port_be = port; return l; };
    std::array<uint8_t, 16> m4{};
    m4[10] = 0xff; m4[11] = 0xff;
    auto none = m4; none[12] = none[13] = none[14] = none[15] = 0xff;
    std::array<uint8_t, 16> tor{0xfd, 0x87, 0xd8, 0x7e, 0xeb, 0x43, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    std::array<uint8_t, 16> internal{0xfd, 0x6b, 0x88, 0xc0, 0x87, 0x24, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    std::array<uint8_t, 16> doc{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return {{"::ffff:0.0.0.0:9999", mk(m4, 9999)},
            {"::ffff:255.255.255.255:9999", mk(none, 9999)},
            {"[::]:9999", mk({}, 9999)},
            {"TORv2-in-IPv6", mk(tor, 9999)},
            {"internal-in-IPv6", mk(internal, 9999)},
            {"[2001:db8::1]:9999", mk(doc, 9999)}};
}

// P-1: Dash Core's empty-service rule in the payee projection. A registration
// whose address is invalid (non-zero bytes included) starts BANNED with an
// empty service, as in Core; a valid one is unchanged.
TEST(DashMnState, InvalidNonZeroServiceRegistersBanned) {
    for (const auto& [name, svc] : core_empty_services()) {
        SCOPED_TRACE(name);
        auto reg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
        reg.netInfo = svc;
        auto regtx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
        BlockType b;
        b.m_txs.push_back(coinbase_tx({script_bytes(0xD7)}));
        b.m_txs.push_back(regtx);
        MnStateMachine m;
        auto r = m.apply_block(b, 2400200);
        ASSERT_EQ(r.registered, 1u);
        const auto& e = m.entries().at(tx_hash(regtx));
        EXPECT_FALSE(e.isValid);
        EXPECT_EQ(e.nPoSeBanHeight, 2400200u);
        EXPECT_EQ(e.netInfo, dash::coin::vendor::LegacyNetService{});
    }
    uint256 h;
    MnStateMachine m = v2319_one_regular_mn(h, 2400210);
    EXPECT_TRUE(m.entries().at(h).isValid) << "a valid address registers valid, unchanged";
    EXPECT_EQ(m.entries().at(h).nPoSeBanHeight, 0u);
}

// The predicate itself, against the forms Core reads.
TEST(DashMnState, LegacyServiceAddressValidityMatchesCore) {
    using dash::coin::vendor::legacy_service_address_valid;
    for (const auto& [name, svc] : core_empty_services())
        EXPECT_FALSE(legacy_service_address_valid(svc.ip)) << name;
    std::array<uint8_t, 16> v4{};
    v4[10] = 0xff; v4[11] = 0xff; v4[12] = 1; v4[13] = 2; v4[14] = 3; v4[15] = 4;
    EXPECT_TRUE(legacy_service_address_valid(v4));
    std::array<uint8_t, 16> v6{0x2a, 0x01, 0x04, 0xf8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    EXPECT_TRUE(legacy_service_address_valid(v6));
    dash::coin::vendor::LegacyNetService port0;
    port0.ip = v4;
    port0.port_be = 0;
    EXPECT_FALSE(port0.IsEmpty()) << "the port plays no part in Core's emptiness";
}

// ── P-3: operator keys are canonical BASIC at every ingest ──────────────────
// dashd prints a v1 key in the LEGACY scheme (protx list JSON, the checkpoint
// rows). A projection that stored those bytes saw a ProUpRegTx carrying the
// SAME point as an operator change (reset, ban, cleared operator payout --
// Core changes nothing). A byte rule accepting both forms is no fix: legacy
// and basic encodings overlap, so a rotation to the NEGATED key -P reads as
// "unchanged" for half of all keys (Core: changed, reset, ban). The fix:
// every ingest converts to canonical basic; the compare is on those bytes.
// Keys: secret {8, 0, ..., 0} in both encodings, and secret 1.
namespace p3 {
using Key = std::array<uint8_t, 48>;
using OptKey = std::optional<Key>;
std::array<uint8_t, 48> kh48(const char* h)
{
    std::array<uint8_t, 48> a{};
    for (size_t i = 0; i < 48; ++i) a[i] = static_cast<uint8_t>(std::stoul(std::string(h + 2 * i, 2), nullptr, 16));
    return a;
}
const char* K8L = "16f73d53f6a4f1239713e45716f347dba9566937430c21b849f5e1fa028e5d0bad2bd7b65719356ece764dad57fdabe4";
const char* K8B = "96f73d53f6a4f1239713e45716f347dba9566937430c21b849f5e1fa028e5d0bad2bd7b65719356ece764dad57fdabe4";
const char* K1B = "a1fc56c400756e2f053ea015d7a61606f668a10f5ee0808f86df9443778021b802174b1d9cdb0cde3c3a4fe5803d02b5";

MNState v1_mn(const std::array<uint8_t, 48>& stored_key)
{
    MNState st;
    st.nVersion = ProTxVersion::LEGACY_BLS;
    st.nType = MnType::REGULAR;
    st.collateralOutpoint.hash = raw256(0x41);
    st.collateralOutpoint.index = 1;
    st.keyIDOwner = raw160(0x21);
    st.keyIDVoting = raw160(0x51);
    st.pubKeyOperator = stored_key;
    st.nOperatorReward = 500;
    st.scriptPayout.m_data = script_bytes(0x61);
    st.scriptOperatorPayout.m_data = script_bytes(0x62);
    st.payoutSplitProvenance = MNState::SPLIT_KNOWN;
    st.netInfo.ip = seq_array<16>(0x11);
    st.netInfo.ip[10] = 0xff; st.netInfo.ip[11] = 0xff;
    st.netInfo.port_be = 9999;
    st.nRegisteredHeight = 2000000;
    st.isValid = true;
    return st;
}

// The store a dashd `protx list` row seeds for a v1 masternode whose key
// dashd prints as `printed` (the seed path, mn_seed.hpp).
std::optional<std::array<uint8_t, 48>> seeded_key(const std::string& printed)
{
    const std::string row =
        "[{\"type\":\"Regular\",\"proTxHash\":\"" + std::string(64, 'a') + "\","
        "\"collateralHash\":\"" + std::string(64, 'b') + "\",\"collateralIndex\":1,"
        "\"operatorReward\":0,\"state\":{\"version\":1,\"service\":\"1.2.3.4:9999\","
        "\"registeredHeight\":100,\"lastPaidHeight\":0,\"consecutivePayments\":0,\"PoSePenalty\":0,"
        "\"PoSeRevivedHeight\":-1,\"PoSeBanHeight\":-1,\"revocationReason\":0,"
        "\"ownerAddress\":\"yQxgY6sdiHRWmi8STNftizktwqy4zhndfS\","
        "\"votingAddress\":\"yQxgY6sdiHRWmi8STNftizktwqy4zhndfS\","
        "\"payoutAddress\":\"yVXDAM73Tg6A44Bm3qduXsMCYxzuqBCT48\","
        "\"pubKeyOperator\":\"" + printed + "\"}}]";
    const auto seed = dash::coin::parse_protx_list_seed(nlohmann::json::parse(row), 140, 19);
    if (seed.size() != 1) return std::nullopt;
    return seed[0].second.pubKeyOperator;
}

// Applies a ProUpRegTx (payload version, key) to a one-MN set whose store
// holds `stored` (canonical basic, as every ingest now writes it).
MNState apply_upreg(const std::array<uint8_t, 48>& stored, uint16_t payload_version,
                    const std::array<uint8_t, 48>& payload_key)
{
    MnStateMachine m;
    const uint256 pro = raw256(0x31);
    m.load({{pro, v1_mn(stored)}}, 2400110);
    CProUpRegTx ur;
    ur.nVersion = payload_version;
    ur.proTxHash = pro;
    ur.pubKeyOperator = payload_key;
    ur.keyIDVoting = raw160(0x51);
    ur.scriptPayout.m_data = script_bytes(0x63);
    BlockType b;
    b.m_txs.push_back(coinbase_tx({script_bytes(0xC9)}));
    b.m_txs.push_back(special_tx(CProUpRegTx::SPECIALTX_TYPE, protx_payload(ur)));
    m.apply_block(b, 2400111);
    return m.entries().at(pro);
}

void expect_unchanged(const MNState& e)
{
    EXPECT_EQ(e.nPoSeBanHeight, 0u) << "Core: same point, not an operator change -> no ban";
    EXPECT_TRUE(e.isValid);
    EXPECT_EQ(e.scriptOperatorPayout.m_data, script_bytes(0x62)) << "Core keeps the operator payout";
    EXPECT_EQ(e.netInfo, v1_mn(kh48(K8B)).netInfo) << "Core keeps the service";
    EXPECT_EQ(e.scriptPayout.m_data, script_bytes(0x63));
}

void expect_changed(const MNState& e)
{
    EXPECT_EQ(e.nPoSeBanHeight, 2400111u);
    EXPECT_FALSE(e.isValid);
    EXPECT_TRUE(e.scriptOperatorPayout.m_data.empty());
    EXPECT_EQ(e.netInfo, dash::coin::vendor::LegacyNetService{});
}
} // namespace p3

// Same point in a v2 payload (basic bytes) against the canonical store.
TEST(DashMnState, SameOperatorPointV2PayloadIsNoOperatorChange) {
    p3::expect_unchanged(p3::apply_upreg(p3::kh48(p3::K8B), ProTxVersion::BASIC_BLS, p3::kh48(p3::K8B)));
}

// Control: a different point IS an operator change: reset and ban.
TEST(DashMnState, DifferentOperatorKeyStillResetsAndBans) {
    p3::expect_changed(p3::apply_upreg(p3::kh48(p3::K8B), ProTxVersion::BASIC_BLS, p3::kh48(p3::K1B)));
}

#ifdef C2POOL_DASH_BLS
// The seed path stores a v1 row's LEGACY key as canonical BASIC bytes, keeps
// a null key null, and refuses (aborts the seed on) a v1 key that is not a
// canonical legacy encoding -- no fallback.
TEST(DashMnState, SeedStoresAV1OperatorKeyAsCanonicalBasic) {
    EXPECT_EQ(p3::seeded_key(p3::K8L), p3::OptKey{p3::kh48(p3::K8B)});
    EXPECT_EQ(p3::seeded_key(std::string(96, '0')), p3::OptKey{p3::Key{}});
    EXPECT_EQ(p3::seeded_key(std::string(96, 'f')), std::nullopt) << "not a point: seed aborted";
}

// The ingest helpers the seed and the checkpoint parser share: a v1 key in
// dashd's (legacy) form -> the canonical basic store, null stays null, v2+
// keys pass through, a v1 key that is not canonical legacy is refused; and
// the canonical-basic check self-derived checkpoints and the cursor use.
TEST(DashMnState, OperatorKeyIngestCanonicalization) {
    namespace vv = dash::coin::vendor;
    const auto L = p3::kh48(p3::K8L), B = p3::kh48(p3::K8B);
    EXPECT_EQ(vv::opkey_canonical_from_own_scheme(L, 1), p3::OptKey{B});
    EXPECT_EQ(vv::opkey_canonical_from_own_scheme(B, 2), p3::OptKey{B});
    EXPECT_EQ(vv::opkey_canonical_from_own_scheme(p3::Key{}, 1),
              p3::OptKey{p3::Key{}});
    std::array<uint8_t, 48> junk;
    junk.fill(0xff);
    EXPECT_EQ(vv::opkey_canonical_from_own_scheme(junk, 1), std::nullopt);
    EXPECT_TRUE(vv::opkey_is_canonical_basic_or_null(B));
    EXPECT_TRUE(vv::opkey_is_canonical_basic_or_null(p3::Key{}));
    EXPECT_FALSE(vv::opkey_is_canonical_basic_or_null(junk));
}

// Checkpoints: the key encoding follows the producer named by the `source`
// line. The compiled mainnet anchor is self-derived (c2pool's dumper): its
// keys are canonical basic and are kept. The testnet fixture is dashd-
// derived (gen_mn_checkpoint.py): its v1 keys are legacy and are converted.
// Either way the store ends up canonical basic.
TEST(DashMnState, CheckpointKeysEndCanonicalBasicWhateverTheProducer) {
    namespace vv = dash::coin::vendor;
    static const char* const kMainnet =
#include <impl/dash/coin/checkpoints/dash_mn_checkpoint_mainnet.inc>
    ;
    static const char* const kTestnetFixture =
#include "dash_mn_checkpoint_testnet_1519543.inc"
    ;
    const auto m = dash::coin::parse_mn_checkpoint(kMainnet, "mainnet");
    ASSERT_TRUE(m.ok) << m.error;
    ASSERT_EQ(m.source.rfind("self-derived", 0), 0u);
    size_t v1 = 0;
    for (const auto& [h, st] : m.entries) {
        EXPECT_TRUE(vv::opkey_is_canonical_basic_or_null(st.pubKeyOperator)) << h.GetHex();
        v1 += st.nVersion == 1;
    }
    EXPECT_GT(v1, 1000u) << "the anchor carries v1 masternodes";
    const auto t = dash::coin::parse_mn_checkpoint(kTestnetFixture, "testnet");
    ASSERT_TRUE(t.ok) << t.error;
    ASSERT_NE(t.source.rfind("self-derived", 0), 0u);
    for (const auto& [h, st] : t.entries)
        EXPECT_TRUE(vv::opkey_is_canonical_basic_or_null(st.pubKeyOperator)) << h.GetHex();
}

// End to end: a dashd-seeded v1 masternode and a ProUpRegTx carrying the
// same point, in a v1 payload (legacy bytes) and in a v2 payload (basic):
// no operator change (the live mainnet case, a3296ab3 / cf5649c6).
TEST(DashMnState, SeededV1KeySamePointIsNoOperatorChange) {
    const auto stored = p3::seeded_key(p3::K8L);
    ASSERT_TRUE(stored.has_value());
    p3::expect_unchanged(p3::apply_upreg(*stored, ProTxVersion::LEGACY_BLS, p3::kh48(p3::K8L)));
    p3::expect_unchanged(p3::apply_upreg(*stored, ProTxVersion::BASIC_BLS, p3::kh48(p3::K8B)));
}

// VERIFY-P3: a deliberate rotation to the NEGATED key -P is an operator
// change (Core: reset + ban) for every key, whichever way the key entered
// the store (the dashd seed path, or written by the projection) and in
// either payload version. Secrets {s, 0, ..., 0}, s = 1..64.
TEST(DashMnState, NegatedKeyRotationIsAnOperatorChange) {
    for (const bool via_seed : {true, false})
        for (const uint16_t pv : {ProTxVersion::LEGACY_BLS, ProTxVersion::BASIC_BLS}) {
            size_t wrong = 0;
            for (int sk = 1; sk <= 64; ++sk) {
                std::vector<uint8_t> skb(32, 0);
                skb[0] = static_cast<uint8_t>(sk);
                const auto priv = bls::PrivateKey::FromBytes(bls::Bytes(skb.data(), skb.size()));
                const bls::G1Element P = priv.GetG1Element();
                const bls::G1Element N = P.Negate();
                auto arr = [](const std::vector<uint8_t>& v) {
                    std::array<uint8_t, 48> a{};
                    std::copy_n(v.begin(), 48, a.begin());
                    return a;
                };
                std::array<uint8_t, 48> stored = arr(P.Serialize(/*legacy=*/false));
                if (via_seed) {
                    std::string hex;
                    for (uint8_t c : P.Serialize(/*legacy=*/true)) {
                        static const char* d = "0123456789abcdef";
                        hex += d[c >> 4];
                        hex += d[c & 15];
                    }
                    const auto s = p3::seeded_key(hex);
                    ASSERT_TRUE(s.has_value()) << sk;
                    stored = *s;
                }
                const auto e = p3::apply_upreg(stored, pv, arr(N.Serialize(pv == ProTxVersion::LEGACY_BLS)));
                if (e.nPoSeBanHeight == 0) ++wrong;
            }
            EXPECT_EQ(wrong, 0u) << (via_seed ? "seeded" : "projection-written") << " store, payload v" << pv;
        }
}
#endif

// ── Dash Core v24 (slice S3): the payee projection's v24 transitions ──
// Gated on set_v24_height; below it every path is the pre-v24 one (the
// whole suite above runs with the default "never").
namespace {
namespace vv = dash::coin::vendor;
MutableTransaction shared_reg_tx(MNState* want = nullptr)
{
    CProRegTx p;
    p.nVersion = ProTxVersion::EXT_ADDR;
    p.collateralOutpoint.index = 0;
    p.extNetInfo.set(vv::NetInfoPurpose::CORE_P2P, {vv::NetInfoEntry{vv::NetService::ipv4(1, 2, 3, 9, 9999)}});
    p.pubKeyOperator = seq_array<48>(0x41);
    p.keyIDVoting = raw160(0x42);
    vv::CCollateralShare a, b;
    a.amount = 600 * vv::CCollateralShare::COIN;
    a.scriptRefund.m_data = script_bytes(0xa1);
    a.keyIDOwner = raw160(0xb1);
    b.amount = 400 * vv::CCollateralShare::COIN;
    b.scriptRefund.m_data = script_bytes(0xa2);
    b.keyIDOwner = raw160(0xb2);
    p.shares = {a, b};
    p.vchJoinSigs.resize(2);
    auto tx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(p));
    TxOut coll;
    coll.value = 1000 * vv::CCollateralShare::COIN;
    coll.scriptPubKey.m_data = dash::coin::v24::shared_collateral_script();
    tx.vout = {coll};
    if (want) want->v24.shares = p.shares;
    return tx;
}
BlockType block_of(std::vector<MutableTransaction> txs)
{
    BlockType b;
    b.m_txs.push_back(coinbase_tx({script_bytes(0xD6)}));
    for (auto& t : txs) b.m_txs.push_back(std::move(t));
    return b;
}
} // namespace

TEST(DashMnState, V24SharedMasternodeLifecycle) {
    MnStateMachine m;
    m.set_v24_height(2400100);
    MNState want;
    const auto reg = shared_reg_tx(&want);
    const uint256 pro = tx_hash(reg);
    auto r = m.apply_block(block_of({reg}), 2400100);
    ASSERT_TRUE(r.refused.empty()) << r.refused;
    ASSERT_EQ(r.registered, 1u);
    const auto& e = m.entries().at(pro);
    EXPECT_EQ(e.nVersion, ProTxVersion::EXT_ADDR);
    EXPECT_EQ(e.v24.shares, want.v24.shares);
    EXPECT_TRUE(e.keyIDOwner.IsNull());
    EXPECT_EQ(e.collateralOutpoint.hash, pro);

    vv::CProUpShareTx us;
    us.proTxHash = pro;
    us.shareIndex = 1;
    us.scriptReward.m_data = script_bytes(0xc3);
    r = m.apply_block(block_of({special_tx(11, protx_payload(us))}), 2400101);
    ASSERT_TRUE(r.refused.empty()) << r.refused;
    EXPECT_EQ(m.entries().at(pro).v24.shares[1].scriptReward.m_data, script_bytes(0xc3));

    vv::CProUpSharedRegTx sr;
    sr.proTxHash = pro;
    sr.pubKeyOperator = seq_array<48>(0x51);
    sr.keyIDVoting = raw160(0x52);
    sr.vchSigs.resize(2);
    r = m.apply_block(block_of({special_tx(12, protx_payload(sr))}), 2400102);
    ASSERT_TRUE(r.refused.empty()) << r.refused;
    EXPECT_EQ(m.entries().at(pro).nPoSeBanHeight, 2400102u) << "operator change bans";
    EXPECT_FALSE(m.entries().at(pro).isValid);
    EXPECT_EQ(m.entries().at(pro).nVersion, ProTxVersion::EXT_ADDR);

    vv::CProDisTx dis;
    dis.proTxHash = pro;
    dis.vchSigs.resize(2);
    auto dtx = special_tx(10, protx_payload(dis));
    dtx.vin[0].prevout.hash = pro;
    dtx.vin[0].prevout.index = 0;
    r = m.apply_block(block_of({dtx}), 2400103);
    ASSERT_TRUE(r.refused.empty()) << r.refused;
    EXPECT_EQ(m.entries().count(pro), 0u) << "dissolved: the collateral spend removes it";
}

TEST(DashMnState, V24ServiceUpdateRaisesAndMigratesThePayout) {
    uint256 h;
    MnStateMachine m = v2319_one_regular_mn(h, 2400110);
    m.set_v24_height(2400111);
    const auto old_payout = m.entries().at(h).scriptPayout;
    CProUpServTx up;
    up.nVersion = ProTxVersion::EXT_ADDR;
    up.proTxHash = h;
    up.extNetInfo.set(vv::NetInfoPurpose::CORE_P2P, {vv::NetInfoEntry{vv::NetService::ipv4(5, 6, 7, 8, 9999)}});
    const auto r = m.apply_block(block_of({special_tx(CProUpServTx::SPECIALTX_TYPE, protx_payload(up))}), 2400111);
    ASSERT_TRUE(r.refused.empty()) << r.refused;
    const auto& e = m.entries().at(h);
    EXPECT_EQ(e.nVersion, ProTxVersion::EXT_ADDR);
    ASSERT_EQ(e.v24.payouts.size(), 1u);
    EXPECT_EQ(e.v24.payouts[0].scriptPayout, old_payout);
    EXPECT_EQ(e.v24.payouts[0].reward, 10000);
    EXPECT_TRUE(e.scriptPayout.m_data.empty());
    EXPECT_EQ(e.v24.extNetInfo, up.extNetInfo);
}

// The payload rules (v24_rules.hpp) are template-selection only: the payee
// projection folds a mined ProUpServTx whose signature the rules refuse
// (BLS build: bad-protx-payload, Core cannot decode it; stub build:
// unverifiable). See DashReplayFoldV24.MinedBlockFoldNeverRunsTheBlsPayloadRules.
TEST(DashMnState, V24MinedBlockFoldNeverRunsTheBlsPayloadRules) {
    uint256 h;
    MnStateMachine m = v2319_one_regular_mn(h, 2400110);
    m.set_v24_height(2400111);
    CProUpServTx up;
    up.nVersion = ProTxVersion::EXT_ADDR;
    up.proTxHash = h;
    up.extNetInfo.set(vv::NetInfoPurpose::CORE_P2P, {vv::NetInfoEntry{vv::NetService::ipv4(5, 6, 7, 8, 9999)}});
    up.sig.fill(0xff);
    const auto payload = protx_payload(up);
    auto rules = dash::coin::ProviderTxRules::for_block(dash::coin::DashNetwork::MAINNET, 2400111);
    rules.v24_active = true;
    const auto why = dash::coin::provider_payload_refusal(CProUpServTx::SPECIALTX_TYPE, payload, rules);
    ASSERT_TRUE(why.has_value()) << "the rules must refuse this payload";
    EXPECT_TRUE(*why == "bad-protx-payload" || why->rfind("unverifiable-", 0) == 0) << *why;
    const auto r = m.apply_block(block_of({special_tx(CProUpServTx::SPECIALTX_TYPE, payload)}), 2400111);
    ASSERT_TRUE(r.refused.empty()) << r.refused;
    EXPECT_EQ(r.updated, 1u);
    EXPECT_EQ(m.entries().at(h).v24.extNetInfo, up.extNetInfo);
}

// MF-1 of VERIFY-S3 on the v24 path: a legacy-seeded key and a ProUpRegTx
// carrying the same point (v2 payload, basic bytes; v1 payload, legacy
// bytes) is no operator change at v24 either; the version follows the
// payload (target max(state, tx)).
#ifdef C2POOL_DASH_BLS
TEST(DashMnState, V24LegacySeededKeySamePointIsNoOperatorChange) {
    // The dashd seed stores the v1 key canonical basic (P-3); a ProUpRegTx
    // carrying the same point (v2 payload: basic bytes; v1 payload: legacy
    // bytes) is no operator change at v24, and the version follows the
    // payload (target max(state, tx)).
    const auto stored = p3::seeded_key(p3::K8L);
    ASSERT_TRUE(stored.has_value());
    struct Case { uint16_t v; const char* key; };
    const Case cases[] = {{ProTxVersion::BASIC_BLS, p3::K8B}, {ProTxVersion::LEGACY_BLS, p3::K8L}};
    for (const auto& c : cases) {
        SCOPED_TRACE(c.v);
        MnStateMachine m;
        const uint256 pro = raw256(0x31);
        m.load({{pro, p3::v1_mn(*stored)}}, 2400110);
        m.set_v24_height(2400111);
        CProUpRegTx ur;
        ur.nVersion = c.v;
        ur.proTxHash = pro;
        ur.pubKeyOperator = p3::kh48(c.key);
        ur.keyIDVoting = raw160(0x51);
        ur.scriptPayout.m_data = script_bytes(0x63);
        BlockType b;
        b.m_txs.push_back(coinbase_tx({script_bytes(0xC9)}));
        b.m_txs.push_back(special_tx(CProUpRegTx::SPECIALTX_TYPE, protx_payload(ur)));
        const auto r = m.apply_block(b, 2400111);
        ASSERT_TRUE(r.refused.empty()) << r.refused;
        const auto& e = m.entries().at(pro);
        EXPECT_EQ(e.nPoSeBanHeight, 0u);
        EXPECT_TRUE(e.isValid);
        EXPECT_EQ(e.scriptOperatorPayout.m_data, script_bytes(0x62));
        EXPECT_EQ(e.netInfo, p3::v1_mn(*stored).netInfo);
        EXPECT_EQ(e.nVersion, c.v);
    }
}
#endif

// VERIFY-S3 should-fix 1 / nit 2: at v24 the projection refuses (fail
// closed, before any mutation) an update naming a masternode its set does
// not hold, and a ProDisTx whose target is unknown or not shared.
TEST(DashMnState, V24UnknownTargetAndNonSharedProDisTxRefuse) {
    uint256 h;
    MnStateMachine m = v2319_one_regular_mn(h, 2400110);
    m.set_v24_height(2400111);
    const MNState before = m.entries().at(h);
    auto expect = [&](MutableTransaction tx, const char* why) {
        const auto r = m.apply_block(block_of({std::move(tx)}), 2400111);
        EXPECT_NE(r.refused.find(why), std::string::npos) << r.refused;
        EXPECT_EQ(m.last_applied_height(), 2400110u);
        EXPECT_EQ(m.entries().at(h), before);
    };
    CProUpRegTx ur;
    ur.nVersion = ProTxVersion::BASIC_BLS;
    ur.proTxHash = raw256(0x7e);                 // not in the set
    ur.keyIDVoting = raw160(0x51);
    expect(special_tx(CProUpRegTx::SPECIALTX_TYPE, protx_payload(ur)), "this set does not hold");
    CProUpRevTx rv;
    rv.nVersion = ProTxVersion::BASIC_BLS;
    rv.proTxHash = raw256(0x7e);
    expect(special_tx(CProUpRevTx::SPECIALTX_TYPE, protx_payload(rv)), "this set does not hold");
    vv::CProDisTx dis;
    dis.proTxHash = h;                           // a regular, non-shared MN
    dis.vchSigs.resize(1);
    expect(special_tx(10, protx_payload(dis)), "bad-prodis-not-shared");
    dis.proTxHash = raw256(0x7e);
    expect(special_tx(10, protx_payload(dis)), "bad-prodis-hash");
}

// S4: a v3 payee is paid at its payout list, which the projection's paid
// check must recognise. After the v3 raise the state has no scriptPayout;
// the pre-S4 check read scriptPayout and raised a false payee desync.
TEST(DashMnState, V24ProjectionRecognisesAV3PayeePaidAtItsPayoutList) {
    uint256 h;
    MnStateMachine m = v2319_one_regular_mn(h, 2400110);
    m.set_v24_height(2400111);
    const auto old_payout = m.entries().at(h).scriptPayout.m_data;
    CProUpServTx up;
    up.nVersion = ProTxVersion::EXT_ADDR;
    up.proTxHash = h;
    up.extNetInfo.set(vv::NetInfoPurpose::CORE_P2P, {vv::NetInfoEntry{vv::NetService::ipv4(5, 6, 7, 8, 9999)}});
    BlockType b1;
    b1.m_txs.push_back(coinbase_tx({old_payout}));   // pays the pre-block (v2) script
    b1.m_txs.push_back(special_tx(CProUpServTx::SPECIALTX_TYPE, protx_payload(up)));
    const auto r1 = m.apply_block(b1, 2400111);
    ASSERT_TRUE(r1.refused.empty()) << r1.refused;
    ASSERT_FALSE(r1.payee_desync);
    ASSERT_TRUE(m.entries().at(h).scriptPayout.m_data.empty());
    ASSERT_EQ(m.find_expected_payee(), std::optional<uint256>{h});
    BlockType b;
    b.m_txs.push_back(coinbase_tx({script_bytes(0xC7), old_payout}));   // miner, then the payout
    const auto r = m.apply_block(b, 2400112);
    EXPECT_FALSE(r.payee_desync);
    EXPECT_EQ(m.entries().at(h).nLastPaidHeight, 2400112u);
}

TEST(DashMnState, V24RefusalsBeforeAnyMutation) {
    MnStateMachine m;
    m.set_v24_height(2400120);
    const auto reg = shared_reg_tx();
    const uint256 pro = tx_hash(reg);
    ASSERT_TRUE(m.apply_block(block_of({reg}), 2400120).refused.empty());
    auto expect_refused = [&](MutableTransaction tx, const char* why) {
        const MNState before = m.entries().at(pro);
        const uint32_t cursor = m.last_applied_height();
        const auto r = m.apply_block(block_of({std::move(tx)}), cursor + 1);
        EXPECT_NE(r.refused.find(why), std::string::npos) << r.refused;
        EXPECT_EQ(m.last_applied_height(), cursor);
        EXPECT_EQ(m.entries().at(pro), before);
    };
    // A shared collateral spent by a normal tx.
    MutableTransaction spend;
    TxIn in;
    in.prevout.hash = pro;
    in.prevout.index = 0;
    in.sequence = 0xFFFFFFFF;
    spend.vin.push_back(in);
    expect_refused(spend, "bad-shared-collateral-spend");
    // ProUpRegTx for a shared masternode (dry run of the transition).
    CProUpRegTx up;
    up.nVersion = ProTxVersion::EXT_ADDR;
    up.proTxHash = pro;
    up.pubKeyOperator = seq_array<48>(0x41);
    up.keyIDVoting = raw160(0x42);
    vv::MasternodePayoutShare po;
    po.scriptPayout.m_data = script_bytes(0x77);
    up.payouts = {po};
    expect_refused(special_tx(CProUpRegTx::SPECIALTX_TYPE, protx_payload(up)), "bad-protx-shared-mn");
    // A legacy-scheme registration after DEPLOYMENT_V24.
    auto legacy = make_proreg(ProTxVersion::LEGACY_BLS, MnType::REGULAR);
    expect_refused(special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(legacy)), "bad-protx-version-disallowed");
    // A template output outside a shared registration.
    MutableTransaction t;
    t.vin.push_back(in);
    t.vin[0].prevout.hash = raw256(0x5a);
    TxOut o;
    o.value = 1;
    o.scriptPubKey.m_data = dash::coin::v24::shared_collateral_script();
    t.vout.push_back(o);
    expect_refused(t, "bad-shared-collateral-create");
}

TEST(DashMnState, CollateralSpendRemovesMN) {
    auto reg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    // external collateral (non-null hash) so we can spend it precisely.
    reg.collateralOutpoint.hash = raw256(0xAA);
    reg.collateralOutpoint.index = 2;
    auto regtx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
    uint256 h = tx_hash(regtx);
    BlockType b1;
    b1.m_txs.push_back(coinbase_tx({script_bytes(0xE0)}));
    b1.m_txs.push_back(regtx);
    MnStateMachine m;
    m.apply_block(b1, 2400030);
    ASSERT_EQ(m.size(), 1u);

    // a tx that spends the collateral outpoint.
    MutableTransaction spend;
    spend.type = 0;
    TxIn in; in.prevout.hash = raw256(0xAA); in.prevout.index = 2;
    in.sequence = 0xFFFFFFFF;
    spend.vin.push_back(in);
    BlockType b2;
    b2.m_txs.push_back(coinbase_tx({script_bytes(0xE1)}));
    b2.m_txs.push_back(spend);
    auto r = m.apply_block(b2, 2400031);
    EXPECT_EQ(r.spent, 1u);
    EXPECT_EQ(m.size(), 0u);
    EXPECT_FALSE(m.find_by_collateral(reg.collateralOutpoint).has_value());
}

// ─── payee resolution + selection tiebreak ──────────────────────────────────

TEST(DashMnState, PayeeResolutionSetsLastPaidHeight) {
    auto reg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    auto payout = reg.scriptPayout.m_data;     // the script the coinbase pays
    auto regtx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
    uint256 h = tx_hash(regtx);

    BlockType b1;
    b1.m_txs.push_back(coinbase_tx({script_bytes(0xF0)}));
    b1.m_txs.push_back(regtx);
    MnStateMachine m;
    m.apply_block(b1, 2400040);
    EXPECT_EQ(m.entries().at(h).nLastPaidHeight, 0u);

    // next block: coinbase pays the MN payout script.
    BlockType b2;
    b2.m_txs.push_back(coinbase_tx(std::vector<std::vector<unsigned char>>{payout}));
    auto r = m.apply_block(b2, 2400041);
    EXPECT_EQ(r.paid, 1u);
    EXPECT_EQ(m.entries().at(h).nLastPaidHeight, 2400041u);
}

TEST(DashMnState, PayeeResolutionNeverRollsBackward) {
    auto reg = make_proreg(ProTxVersion::BASIC_BLS, MnType::REGULAR);
    auto payout = reg.scriptPayout.m_data;
    auto regtx = special_tx(CProRegTx::SPECIALTX_TYPE, protx_payload(reg));
    uint256 h = tx_hash(regtx);
    BlockType b1;
    b1.m_txs.push_back(coinbase_tx({script_bytes(0xF1)}));
    b1.m_txs.push_back(regtx);
    MnStateMachine m;
    m.apply_block(b1, 2400050);

    // (contiguity-cursor fix: folds must be sequential — a gapped fold is
    // now REFUSED outright, which is even stronger no-rollback protection.)
    BlockType bhi;
    bhi.m_txs.push_back(coinbase_tx(std::vector<std::vector<unsigned char>>{payout}));
    m.apply_block(bhi, 2400051);
    EXPECT_EQ(m.entries().at(h).nLastPaidHeight, 2400051u);

    // out-of-order lower height must NOT roll lastPaid backwards (the
    // whole apply is skipped by the forward-only guard).
    BlockType blo;
    blo.m_txs.push_back(coinbase_tx(std::vector<std::vector<unsigned char>>{payout}));
    auto rlo = m.apply_block(blo, 2400050);
    EXPECT_TRUE(rlo.skipped_out_of_order);
    EXPECT_EQ(m.entries().at(h).nLastPaidHeight, 2400051u);

    // and a GAPPED higher fold is refused too (never mutate on a
    // non-contiguous delivery — E4 re-soak contiguity fix).
    auto rg = m.apply_block(bhi, 2400060);
    EXPECT_TRUE(rg.gap_detected);
    EXPECT_EQ(m.entries().at(h).nLastPaidHeight, 2400051u);
}

// pick_paid_mn / find_expected_payee tiebreak: when two MNs share a payout
// script with equal scoring height, the memcmp-smaller proRegTxHash wins.
// We seed two MNState entries directly via load() to control the hashes.
TEST(DashMnState, PickPaidMnMemcmpTiebreak) {
    MnStateMachine m;
    auto shared = script_bytes(0x42, 25);

    MNState a;
    a.scriptPayout.m_data = shared;
    a.isValid = true;
    a.nRegisteredHeight = 2400000;
    a.nLastPaidHeight = 0;     // scores to nRegisteredHeight
    MNState b = a;             // identical scoring

    // hashA memcmp-smaller than hashB.
    uint256 hashA = raw256_byte(0, 0x01);
    uint256 hashB = raw256_byte(0, 0x02);
    ASSERT_LT(std::memcmp(hashA.data(), hashB.data(), 32), 0);

    std::vector<std::pair<uint256, MNState>> entries{{hashB, b}, {hashA, a}};
    m.load(entries);

    auto picked = m.pick_paid_mn(shared);
    ASSERT_TRUE(picked.has_value());
    EXPECT_EQ(*picked, hashA) << "memcmp-smaller proRegTxHash must win tiebreak";

    // find_expected_payee uses the same CompareByLastPaid scan.
    auto exp = m.find_expected_payee();
    ASSERT_TRUE(exp.has_value());
    EXPECT_EQ(*exp, hashA);
}

TEST(DashMnState, FindExpectedPayeeNormalizesSentinelLastPaid) {
    // UINT32_MAX (dashd protx -1 sentinel) must NOT beat real heights.
    MnStateMachine m;
    MNState sentinel;
    sentinel.isValid = true;
    sentinel.nRegisteredHeight = 2400000;
    sentinel.nLastPaidHeight = std::numeric_limits<uint32_t>::max(); // bug sentinel
    MNState real;
    real.isValid = true;
    real.nRegisteredHeight = 2400000;
    real.nLastPaidHeight = 10;     // genuinely oldest-paid -> should win

    uint256 hSent = raw256_byte(0, 0x01);   // memcmp-smaller
    uint256 hReal = raw256_byte(0, 0x02);
    std::vector<std::pair<uint256, MNState>> e{{hSent, sentinel}, {hReal, real}};
    m.load(e);
    auto exp = m.find_expected_payee();
    ASSERT_TRUE(exp.has_value());
    // sentinel normalized to 0 -> scores to nRegisteredHeight(2400000);
    // real scores to 10 -> real is oldest-unpaid -> real wins despite
    // being memcmp-larger.
    EXPECT_EQ(*exp, hReal) << "UINT32_MAX sentinel must not win payee selection";
}

TEST(DashMnState, FindExpectedPayeeSkipsInvalid) {
    MnStateMachine m;
    MNState valid, invalid;
    valid.isValid = true;   valid.nRegisteredHeight = 100; valid.nLastPaidHeight = 50;
    invalid.isValid = false; invalid.nRegisteredHeight = 1; invalid.nLastPaidHeight = 1; // would win if counted
    std::vector<std::pair<uint256, MNState>> e{
        {raw256_byte(0, 0x05), valid}, {raw256_byte(0, 0x06), invalid}};
    m.load(e);
    auto exp = m.find_expected_payee();
    ASSERT_TRUE(exp.has_value());
    EXPECT_EQ(*exp, raw256_byte(0, 0x05));
}

// ─── projection attribution (soak-found bad-cb-payee class, 2026-07-22) ────
//
// E4 re-soak evidence (run/e4-e1e2b, binary 0b6cd2bb): 13/124 embedded serves
// REJECTED by dashd with bad-cb-payee. Root cause: the old OBSERVATION
// attribution (scan coinbase outputs -> pick_paid_mn per match) is not
// idempotent — ONE duplicated attribution pass over an already-applied block
// re-picks inside a shared-payoutAddress group (53 testnet MNs share one
// address) and marks the NEXT MN of the group. The group's payment cursor
// then runs one slot ahead of dashd's DIP-3 schedule FOREVER, emitting the
// wrong coinbase payee at every height where the shifted cursor changes the
// projected address (~10% of serves). Exhaustive replay of the soak's 129
// embedded emissions reproduced ALL of them (129/129, incl. all 13 fails)
// from exactly two such duplicated attributions.
//
// Fix under test: dashd-exact PROJECTION attribution
// (evo/deterministicmns.cpp BuildNewListFromBlock: mark
// GetMNPayee(pindexPrev), never an output-scan inference) + whole-apply
// forward-only guard + payee-desync fail-closed.

// THE regression KAT (fails on the pre-fix machine, passes post-fix): a
// duplicated apply of one block must NOT advance a shared-payoutAddress
// group's payment cursor. Uses only the pre-fix API surface so it compiles
// against both implementations.
TEST(DashMnState, SharedPayoutGroupCursorSurvivesDuplicateApply) {
    MnStateMachine m;
    auto shared = script_bytes(0x42, 25);   // A and B share this payout
    auto other  = script_bytes(0x43, 25);   // C pays elsewhere

    MNState a; a.isValid = true; a.scriptPayout.m_data = shared;
    a.nRegisteredHeight = 1'000'000; a.nLastPaidHeight = 1'519'100;
    MNState b = a; b.nLastPaidHeight = 1'519'200;
    MNState c = a; c.scriptPayout.m_data = other; c.nLastPaidHeight = 1'519'300;
    // Distinct collaterals (load() keys a collateral index).
    a.collateralOutpoint.hash = raw256_byte(0, 0xA1);
    b.collateralOutpoint.hash = raw256_byte(0, 0xB1);
    c.collateralOutpoint.hash = raw256_byte(0, 0xC1);

    uint256 hA = raw256_byte(0, 0x01);
    uint256 hB = raw256_byte(0, 0x02);
    uint256 hC = raw256_byte(0, 0x03);
    m.load(std::vector<std::pair<uint256, MNState>>{{hA, a}, {hB, b}, {hC, c}});

    // dashd schedule: A (oldest) is the payee at H; the block pays `shared`.
    BlockType blk;
    blk.m_txs.push_back(coinbase_tx(std::vector<std::vector<unsigned char>>{shared}));
    auto r1 = m.apply_block(blk, 1'520'000);
    EXPECT_EQ(r1.paid, 1u);
    EXPECT_EQ(m.entries().at(hA).nLastPaidHeight, 1'520'000u);

    // DUPLICATE delivery of the same block. Pre-fix: pick_paid_mn skips the
    // just-marked A and spuriously marks B (the soak corruption). Post-fix:
    // the whole apply is skipped (forward-only) — no mutation.
    m.apply_block(blk, 1'520'000);
    EXPECT_EQ(m.entries().at(hB).nLastPaidHeight, 1'519'200u)
        << "duplicate apply must not mark the next MN of the shared group";

    // The projected next payee must still be B (dashd's schedule), not C.
    auto exp = m.find_expected_payee();
    ASSERT_TRUE(exp.has_value());
    EXPECT_EQ(*exp, hB)
        << "group cursor ran one slot ahead after a duplicate apply";
}

// Projection attribution marks exactly the projected MN and reports it —
// and an out-of-order (height <=) delivery is skipped whole.
TEST(DashMnState, ApplyBlockIsForwardOnlyAndReportsSkip) {
    MnStateMachine m;
    auto shared = script_bytes(0x44, 25);
    MNState a; a.isValid = true; a.scriptPayout.m_data = shared;
    a.nRegisteredHeight = 1'000'000; a.nLastPaidHeight = 1'519'100;
    a.collateralOutpoint.hash = raw256_byte(0, 0xA2);
    uint256 hA = raw256_byte(0, 0x01);
    m.load(std::vector<std::pair<uint256, MNState>>{{hA, a}});
    EXPECT_EQ(m.last_applied_height(), 0u);

    BlockType blk;
    blk.m_txs.push_back(coinbase_tx(std::vector<std::vector<unsigned char>>{shared}));
    auto r1 = m.apply_block(blk, 1'520'000);
    EXPECT_FALSE(r1.skipped_out_of_order);
    EXPECT_EQ(r1.paid, 1u);
    EXPECT_EQ(m.last_applied_height(), 1'520'000u);

    auto r2 = m.apply_block(blk, 1'520'000);     // duplicate
    EXPECT_TRUE(r2.skipped_out_of_order);
    EXPECT_EQ(r2.paid, 0u);
    auto r3 = m.apply_block(blk, 1'519'999);     // out-of-order
    EXPECT_TRUE(r3.skipped_out_of_order);
    EXPECT_EQ(m.last_applied_height(), 1'520'000u);
}

// A coinbase that does NOT pay the projected MN is a payee DESYNC: nothing is
// attributed (never guess) and the apply reports payee_desync so the caller
// fails closed. The old code silently marked whatever MN matched any output.
TEST(DashMnState, CoinbaseNotPayingProjectedMnReportsDesyncNoGuess) {
    MnStateMachine m;
    auto sA = script_bytes(0x45, 25);
    auto sB = script_bytes(0x46, 25);
    MNState a; a.isValid = true; a.scriptPayout.m_data = sA;
    a.nRegisteredHeight = 1'000'000; a.nLastPaidHeight = 1'519'100;  // projected
    MNState b = a; b.scriptPayout.m_data = sB; b.nLastPaidHeight = 1'519'200;
    a.collateralOutpoint.hash = raw256_byte(0, 0xA3);
    b.collateralOutpoint.hash = raw256_byte(0, 0xB3);
    uint256 hA = raw256_byte(0, 0x01);
    uint256 hB = raw256_byte(0, 0x02);
    m.load(std::vector<std::pair<uint256, MNState>>{{hA, a}, {hB, b}});

    // Block pays B's script while the projection says A -> desync, no mark.
    BlockType blk;
    blk.m_txs.push_back(coinbase_tx(std::vector<std::vector<unsigned char>>{sB}));
    auto r = m.apply_block(blk, 1'520'000);
    EXPECT_TRUE(r.payee_desync);
    EXPECT_EQ(r.paid, 0u);
    EXPECT_EQ(m.entries().at(hA).nLastPaidHeight, 1'519'100u);
    EXPECT_EQ(m.entries().at(hB).nLastPaidHeight, 1'519'200u)
        << "desync must not attribute the payment to the observed-match MN";
}


// ─── seed-gap contiguity (soak-found bad-cb-payee class #2, 2026-07-23) ────
//
// E4 re-soak evidence (run/e4-e1e2c, binary 7daa4d61, testnet dashd
// @192.168.86.52): the E2c seed was fetched as-of h=1519820; blocks 1519821
// and 1519822 were mined during header sync and NEVER folded; the first live
// full-block fold was 1519823. dashd advanced its DIP-3 payment cursor at
// the two skipped blocks (both paid yeRZB…-group MNs: 6d1b185b…, 8e11eb78…);
// c2pool's queue did not, so every subsequent fold marked a 2-slots-behind
// MN of the SAME shared payout address (invisible to the pass-3 script
// cross-check). At 1519827 dashd's head crossed into the yVXDA… group
// (617d72f6…) while our lagged head was still yeRZB…-member 05b68797… —
// bad-cb-payee served for the whole 1519826→1519827 window; the desync net
// only fired at 1519827-connect, one block too late by construction.
//
// Fix under test: load(entries, as_of) seeds the forward-contiguous apply
// cursor; apply_block REFUSES a non-contiguous fold (gap_detected, no
// mutation) so the caller fails closed + re-seeds instead of silently
// advancing a stale queue.

// The seed's as-of height IS the cursor: duplicate/old folds are skipped,
// a gapped fold is refused, only as_of+1 advances.
TEST(DashMnState, SeedAsOfHeightSeedsContiguityCursor) {
    MnStateMachine m;
    auto shared = script_bytes(0x47, 25);
    MNState a; a.isValid = true; a.scriptPayout.m_data = shared;
    a.nRegisteredHeight = 1'000'000; a.nLastPaidHeight = 1'519'100;
    a.collateralOutpoint.hash = raw256_byte(0, 0xA4);
    uint256 hA = raw256_byte(0, 0x01);
    m.load(std::vector<std::pair<uint256, MNState>>{{hA, a}}, 1'519'820);
    EXPECT_EQ(m.last_applied_height(), 1'519'820u);

    BlockType blk;
    blk.m_txs.push_back(coinbase_tx(std::vector<std::vector<unsigned char>>{shared}));

    // At/below the seed: duplicate/out-of-order, skipped whole.
    auto r0 = m.apply_block(blk, 1'519'820);
    EXPECT_TRUE(r0.skipped_out_of_order);

    // Beyond as_of+1: a gap — blocks 1'519'821..822 would be skipped and the
    // cursor would go stale. PRE-FIX the machine folded this silently (the
    // incident); POST-FIX it refuses with gap_detected and no mutation.
    auto r2 = m.apply_block(blk, 1'519'823);
    EXPECT_TRUE(r2.gap_detected);
    EXPECT_EQ(r2.paid, 0u);
    EXPECT_EQ(m.last_applied_height(), 1'519'820u);
    EXPECT_EQ(m.entries().at(hA).nLastPaidHeight, 1'519'100u)
        << "a gapped apply must not attribute anything";

    // Exactly as_of+1: contiguous, folds normally.
    auto r1 = m.apply_block(blk, 1'519'821);
    EXPECT_FALSE(r1.gap_detected);
    EXPECT_EQ(r1.paid, 1u);
    EXPECT_EQ(m.last_applied_height(), 1'519'821u);
}

// ─── FROM-WIRE vector: testnet 1519826 → 1519827 (E4 re-soak incident) ─────
//
// Real data captured from dashd testnet @192.168.86.52:
//   - kMnSetAsOf1519825: `protx list valid true 1519825` (85 valid MNs;
//     payout-address groups: 53x yVXDAM73…, 28x yeRZBWYf…, 4 singles);
//   - the two coinbase payout scripts from `getblock <hash> 2` at 1519826
//     (block 0000004c14c66f9f…, MN output 1.11618884 → yeRZBWYf…) and
//     1519827 (block 0000001cb3001858…, MN output 1.11611384 → yVXDAM73…);
//   - ground truth specific payees: `protx list valid true <h>` shows
//     lastPaidHeight==1519826 for ff261d2c… (yeRZB group) and
//     lastPaidHeight==1519827 for 617d72f6… (yVXDA group).

#include "dash_mn_set_1519825.inc"

static std::vector<unsigned char> hexscript(const char* h) {
    std::vector<unsigned char> v;
    auto nib = [](char c) -> unsigned {
        return (c >= '0' && c <= '9') ? unsigned(c - '0') : unsigned(c - 'a' + 10);
    };
    for (const char* p = h; p[0] && p[1]; p += 2)
        v.push_back(static_cast<unsigned char>((nib(p[0]) << 4) | nib(p[1])));
    return v;
}

static std::vector<std::pair<uint256, MNState>> mn_set_as_of_1519825() {
    std::vector<std::pair<uint256, MNState>> v;
    for (const auto& e : kMnSetAsOf1519825) {
        MNState s;
        s.isValid            = true;
        s.scriptPayout.m_data = hexscript(e.script);
        s.nLastPaidHeight    = e.last_paid;
        s.nRegisteredHeight  = e.registered;
        s.nPoSeRevivedHeight = e.revived;
        // distinct collaterals (load() keys a collateral index); the proTx
        // hash itself is unique per MN so reuse it.
        s.collateralOutpoint.hash  = uint256S(e.protx);
        s.collateralOutpoint.index = 0;
        v.emplace_back(uint256S(e.protx), s);
    }
    return v;
}

// The specific proTxHashes dashd paid (ground truth, see header above).
static const char* kPaidAt1519826 =
    "ff261d2c1c76907a2ad8aeb6c5611796f03b5cbd88ae92452a4727e13f4f4ac9";
static const char* kPaidAt1519827 =
    "617d72f6941af02ef5f2ceaa2ac0315ed5db0979c45391398f74b0fadc100ca6";
// The two shared MN payout scripts (P2PKH of yeRZBWYf… / yVXDAM73…).
static const char* kScriptYeRZB =
    "76a914c69a0bda7daaae481be8def95e5f347a1d00a4b488ac";
static const char* kScriptYVXDA =
    "76a91464f2b2b84f62d68a2cd7f7f5fb2b5aa75ef716d788ac";

// The real coinbase payout scripts (all outputs, in order, from the wire).
static MutableTransaction coinbase_1519826() {
    return coinbase_tx(std::vector<std::vector<unsigned char>>{
        hexscript("76a9142629e1bbb4960da4c86226c876019e55c7c0346288ac"),
        hexscript("6a"),
        hexscript(kScriptYeRZB),
        hexscript("76a91420cb5c22b1e4d5947e5c112c7696b51ad9af3c6188ac"),
        hexscript("6a28de5d37566ad5bab938ddbe82c123bd051d3ec7c47fbaa641f9"
                  "0fc9032a5acadf0000000000000000")});
}
static MutableTransaction coinbase_1519827() {
    return coinbase_tx(std::vector<std::vector<unsigned char>>{
        hexscript("76a914b489115851ca07a26a5ad8bac3cec3c7dbebd83188ac"),
        hexscript("6a"),
        hexscript(kScriptYVXDA)});
}

// (i) After the REAL 1519826 block folds on the REAL 1519825 list, the
// projection must advance to the SPECIFIC proTxHash dashd pays at 1519827 —
// 617d72f6… across the shared-address-group boundary into the yVXDA group —
// exactly mirroring dashd BuildNewListFromBlock + GetMNPayee(pindexPrev).
TEST(DashMnState, FromWire1519826To1519827AdvancesSpecificProTxAcrossGroupBoundary) {
    MnStateMachine m;
    m.load(mn_set_as_of_1519825(), 1'519'825);

    // Projection for 1519826 from the as-of-1519825 list: dashd paid
    // ff261d2c… (yeRZB group) there.
    auto p26 = m.find_expected_payee();
    ASSERT_TRUE(p26.has_value());
    EXPECT_EQ(p26->GetHex(), kPaidAt1519826);

    BlockType b26;
    b26.m_txs.push_back(coinbase_1519826());
    auto r26 = m.apply_block(b26, 1'519'826);
    EXPECT_FALSE(r26.gap_detected);
    EXPECT_FALSE(r26.payee_desync);
    EXPECT_EQ(r26.paid, 1u);
    EXPECT_EQ(m.entries().at(uint256S(kPaidAt1519826)).nLastPaidHeight,
              1'519'826u)
        << "the SPECIFIC projected MN (not just any yeRZB-address MN) must "
           "carry the payment mark";

    // THE incident assertion: the projection for 1519827 is 617d72f6…
    // (yVXDA), NOT a yeRZB-group member (the soak binary projected
    // 05b68797… / yeRZB and served bad-cb-payee).
    auto p27 = m.find_expected_payee();
    ASSERT_TRUE(p27.has_value());
    EXPECT_EQ(p27->GetHex(), kPaidAt1519827);
    EXPECT_EQ(m.entries().at(*p27).scriptPayout.m_data, hexscript(kScriptYVXDA));
}

// The incident mechanism itself, from-wire: folding the real 1519826 block
// over a cursor that missed blocks (the soak missed 1519821+1519822) is
// REFUSED. PRE-FIX this folded silently — the coinbase pays yeRZB, our
// (stale) projection is also a yeRZB-group member, so the script cross-check
// passed and the WRONG specific MN was marked (paid=1, no desync): the
// silent cursor lag that surfaced as bad-cb-payee at 1519827.
TEST(DashMnState, FromWireGappedFoldIsRefusedNotSilentlyMisattributed) {
    MnStateMachine m;
    m.load(mn_set_as_of_1519825(), 1'519'823);   // cursor claims two blocks behind

    BlockType b26;
    b26.m_txs.push_back(coinbase_1519826());
    auto r = m.apply_block(b26, 1'519'826);
    EXPECT_TRUE(r.gap_detected);
    EXPECT_FALSE(r.payee_desync);
    EXPECT_EQ(r.paid, 0u)
        << "a gapped fold must never attribute the payment (pre-fix it "
           "marked a wrong same-address MN here)";
    EXPECT_EQ(m.last_applied_height(), 1'519'823u);
    EXPECT_EQ(m.entries().at(uint256S(kPaidAt1519826)).nLastPaidHeight,
              1'519'741u)
        << "no mutation on a refused apply (1519741 = ff261d2c…'s from-wire "
           "lastPaidHeight in the 1519825 snapshot)";
}

// (ii) If the queue is nonetheless wrong (any residual divergence source),
// the desync net MUST fire the moment the network shows a coinbase that does
// not pay our projected MN: at 1519827 the projection (617d72f6…/yVXDA after
// a correct 1519826 fold) vs a coinbase paying yeRZB (what the incident
// binary emitted) is a DESYNC — nothing attributed, caller fails closed.
TEST(DashMnState, FromWireWrongGroupCoinbaseFiresDesyncNoAttribution) {
    MnStateMachine m;
    m.load(mn_set_as_of_1519825(), 1'519'825);
    BlockType b26;
    b26.m_txs.push_back(coinbase_1519826());
    ASSERT_EQ(m.apply_block(b26, 1'519'826).paid, 1u);

    BlockType bad27;   // the incident binary's wrong-group coinbase
    bad27.m_txs.push_back(coinbase_tx(std::vector<std::vector<unsigned char>>{
        hexscript("76a914b489115851ca07a26a5ad8bac3cec3c7dbebd83188ac"),
        hexscript("6a"),
        hexscript(kScriptYeRZB)}));
    auto r = m.apply_block(bad27, 1'519'827);
    EXPECT_TRUE(r.payee_desync);
    EXPECT_EQ(r.paid, 0u);
    EXPECT_EQ(m.entries().at(uint256S(kPaidAt1519827)).nLastPaidHeight,
              1'519'742u)
        << "desync must not attribute (1519742 = 617d72f6…'s from-wire "
           "lastPaidHeight in the 1519825 snapshot)";
}

// ─── sync_validity_from_sml (Bug 12/14 triple-field reconciliation) ─────────

TEST(DashMnState, SyncValidityFromSmlBansAndRevives) {
    MnStateMachine m;
    uint256 h = raw256_byte(0, 0x09);
    MNState s;
    s.isValid = true;
    s.nRegisteredHeight = 2400000;
    s.nPoSeBanHeight = 0;
    s.nPoSeRevivedHeight = 0;
    std::vector<std::pair<uint256, MNState>> e{{h, s}};
    m.load(e);

    // SML says this MN is now invalid (implicit PoSe ban, no tx observed).
    CSimplifiedMNListEntry sml_e;
    sml_e.proRegTxHash = h;
    sml_e.isValid = false;
    CSimplifiedMNList sml_ban(std::vector<CSimplifiedMNListEntry>{sml_e});
    auto r1 = m.sync_validity_from_sml(sml_ban, 2450000);
    EXPECT_EQ(r1.matched, 1u);
    EXPECT_EQ(r1.flipped_to_invalid, 1u);
    EXPECT_EQ(r1.ban_height_set, 1u);
    EXPECT_FALSE(m.entries().at(h).isValid);
    EXPECT_EQ(m.entries().at(h).nPoSeBanHeight, 2450000u);

    // SML later says valid again (revive).
    CSimplifiedMNListEntry sml_e2;
    sml_e2.proRegTxHash = h;
    sml_e2.isValid = true;
    CSimplifiedMNList sml_rev(std::vector<CSimplifiedMNListEntry>{sml_e2});
    auto r2 = m.sync_validity_from_sml(sml_rev, 2460000);
    EXPECT_EQ(r2.flipped_to_valid, 1u);
    EXPECT_EQ(r2.revived_height_set, 1u);
    EXPECT_TRUE(m.entries().at(h).isValid);
    EXPECT_EQ(m.entries().at(h).nPoSeBanHeight, 0u);
    EXPECT_EQ(m.entries().at(h).nPoSeRevivedHeight, 2460000u);
}

TEST(DashMnState, SyncValidityFromSmlIdempotentAndSmlOnly) {
    MnStateMachine m;
    uint256 h = raw256_byte(0, 0x0A);
    MNState s; s.isValid = true; s.nRegisteredHeight = 2400000;
    m.load(std::vector<std::pair<uint256, MNState>>{{h, s}});

    // matching validity -> no flips (idempotent).
    CSimplifiedMNListEntry same; same.proRegTxHash = h; same.isValid = true;
    auto r = m.sync_validity_from_sml(
        CSimplifiedMNList(std::vector<CSimplifiedMNListEntry>{same}), 2450000);
    EXPECT_EQ(r.matched, 1u);
    EXPECT_EQ(r.flipped_to_invalid, 0u);
    EXPECT_EQ(r.flipped_to_valid, 0u);

    // SML entry not in our set -> sml_only, no crash.
    CSimplifiedMNListEntry only; only.proRegTxHash = raw256_byte(0, 0x0B);
    only.isValid = true;
    auto r2 = m.sync_validity_from_sml(
        CSimplifiedMNList(std::vector<CSimplifiedMNListEntry>{only}), 2450001);
    EXPECT_EQ(r2.sml_only, 1u);
    EXPECT_EQ(r2.matched, 0u);
}


// --------------------------------------------------------------------------
// Bug 14 selection-path guard. nPoSeBanHeight is write-only when picking a
// payee, so a divergent persisted snapshot (isValid==true alongside a live
// ban height -- reachable after a consensus PoSe ban that never appears as a
// special tx) must be fail-closed OUT of BOTH selection scans, never paid on
// the boolean alone. Pairs with the maintainer caller-guard tests
// (MnlistdiffBanReconcilesOntoPayeeAxis / SeedReconcileAppliesAlreadyPresentSmlBan)
// that prove sync_validity_from_sml() keeps a production caller.
// --------------------------------------------------------------------------
TEST(DashMnState, SelectionGuardExcludesValidButBannedSnapshot) {
    MnStateMachine m;
    uint256 banned = raw256_byte(0, 0x0A);
    uint256 clean  = raw256_byte(0, 0x0B);

    MNState sb; sb.isValid = true; sb.nRegisteredHeight = 2400000;
    sb.nPoSeBanHeight = 2513418;               // live ban, yet bool left true
    sb.scriptPayout.m_data = script_bytes(0x76, 25);

    MNState sc; sc.isValid = true; sc.nRegisteredHeight = 2400001;
    sc.nPoSeBanHeight = 0;                      // genuinely valid
    sc.scriptPayout.m_data = script_bytes(0x77, 25);

    m.load(std::vector<std::pair<uint256, MNState>>{{banned, sb}, {clean, sc}});

    // find_expected_payee must skip the banned snapshot and pick the clean MN.
    auto exp = m.find_expected_payee();
    ASSERT_TRUE(exp.has_value());
    EXPECT_EQ(*exp, clean);

    // pick_paid_mn on the banned MN's own script must refuse it outright...
    EXPECT_FALSE(m.pick_paid_mn(sb.scriptPayout.m_data).has_value());
    // ...but still serve the clean MN on its script.
    auto pk = m.pick_paid_mn(sc.scriptPayout.m_data);
    ASSERT_TRUE(pk.has_value());
    EXPECT_EQ(*pk, clean);
}

// The -1 / UINT32_MAX "never banned" sentinel must NOT read as a live ban --
// the guard normalizes it exactly as the height scoring does.
TEST(DashMnState, SelectionGuardTreatsSentinelBanHeightAsNeverBanned) {
    MnStateMachine m;
    uint256 h = raw256_byte(0, 0x0C);
    MNState s; s.isValid = true; s.nRegisteredHeight = 2400000;
    s.nPoSeBanHeight = 0xFFFFFFFFu;            // dashd protx -1 sentinel
    s.scriptPayout.m_data = script_bytes(0x78, 25);
    m.load(std::vector<std::pair<uint256, MNState>>{{h, s}});

    auto exp = m.find_expected_payee();
    ASSERT_TRUE(exp.has_value());
    EXPECT_EQ(*exp, h);
    auto pk = m.pick_paid_mn(s.scriptPayout.m_data);
    ASSERT_TRUE(pk.has_value());
    EXPECT_EQ(*pk, h);
}

// ════════════════════════════════════════════════════════════════════════
// Ranked payee candidates + the SML-attested PoSe-ban recovery walk.
//
// PoSe bans are consensus-driven and never appear as a special tx, so
// apply_block cannot observe one at any price. A masternode banned after a
// snapshot/anchor was taken keeps the head of our payment queue forever; the
// block pays the NEXT eligible node and pass 3 reports payee_desync. The SML
// is the only carrier of that ban, so it is the only thing that may license a
// repair. These pin the mechanism at the unit boundary; the production-seam
// coverage (a real MnCheckpointLane driven through pump()/on_block_connected)
// lives in test_dash_mn_checkpoint.cpp.
// ════════════════════════════════════════════════════════════════════════

static MNState payee_mn(uint32_t last_paid,
                        const std::vector<unsigned char>& script) {
    MNState s;
    s.isValid             = true;
    s.nRegisteredHeight   = 2400000;
    s.nLastPaidHeight     = last_paid;
    s.scriptPayout.m_data = script;
    return s;
}

// A hook answering from an explicit table; anything absent answers nullopt,
// which is the "no opinion" state the walk must refuse to act on.
static MnStateMachine::SmlValidityFn attest(
    std::vector<std::pair<uint256, bool>> table) {
    return [table](const uint256& h) -> std::optional<bool> {
        for (const auto& [k, v] : table)
            if (k == h) return v;
        return std::nullopt;
    };
}

TEST(DashMnState, RankPayeeCandidatesMirrorsCompareByLastPaid) {
    MnStateMachine m;
    // Two ties at 1000 to exercise the proTxHash memcmp tiebreak, then two
    // distinct heights above them.
    uint256 a = raw256_byte(0, 0x01), b = raw256_byte(0, 0x02);
    uint256 c = raw256_byte(0, 0x03), d = raw256_byte(0, 0x04);
    m.load(std::vector<std::pair<uint256, MNState>>{
        {d, payee_mn(1002, script_bytes(0x40, 25))},
        {b, payee_mn(1000, script_bytes(0x41, 25))},
        {c, payee_mn(1001, script_bytes(0x42, 25))},
        {a, payee_mn(1000, script_bytes(0x43, 25))}});

    auto ranked = m.rank_payee_candidates(4);
    ASSERT_EQ(ranked.size(), 4u);
    EXPECT_EQ(ranked[0], a) << "tie at 1000 breaks on proTxHash memcmp ascending";
    EXPECT_EQ(ranked[1], b);
    EXPECT_EQ(ranked[2], c);
    EXPECT_EQ(ranked[3], d);

    // The winner is find_expected_payee() BY CONSTRUCTION -- the two share one
    // scan, so they can never drift apart.
    auto exp = m.find_expected_payee();
    ASSERT_TRUE(exp.has_value());
    EXPECT_EQ(*exp, ranked.front());

    // Truncation keeps the FRONT of the queue, not an arbitrary subset.
    auto top2 = m.rank_payee_candidates(2);
    ASSERT_EQ(top2.size(), 2u);
    EXPECT_EQ(top2[0], a);
    EXPECT_EQ(top2[1], b);
    EXPECT_TRUE(m.rank_payee_candidates(0).empty());
}

TEST(DashMnState, RankPayeeCandidatesExcludesInvalidAndBanned) {
    MnStateMachine m;
    uint256 a = raw256_byte(0, 0x01), b = raw256_byte(0, 0x02),
            c = raw256_byte(0, 0x03);
    MNState sa = payee_mn(1000, script_bytes(0x50, 25)); sa.isValid = false;
    MNState sb = payee_mn(1001, script_bytes(0x51, 25)); sb.nPoSeBanHeight = 2500000;
    MNState sc = payee_mn(1002, script_bytes(0x52, 25));
    m.load(std::vector<std::pair<uint256, MNState>>{{a, sa}, {b, sb}, {c, sc}});

    auto ranked = m.rank_payee_candidates(MnStateMachine::kPayeeCandidates);
    ASSERT_EQ(ranked.size(), 1u) << "neither an invalid nor a live-banned"
                                    " masternode may be a payee candidate";
    EXPECT_EQ(ranked[0], c);
}

// The default posture: no hook, so a mismatch is a desync and nothing else.
// This is the guarantee that every pre-existing caller and KAT is untouched.
TEST(DashMnState, NullSmlHookLeavesPayeeDesyncExactlyAsBefore) {
    MnStateMachine m;
    uint256 a = raw256_byte(0, 0x01), b = raw256_byte(0, 0x02);
    auto s1 = script_bytes(0x60, 25);
    auto s2 = script_bytes(0x61, 25);
    m.load(std::vector<std::pair<uint256, MNState>>{
               {a, payee_mn(1000, s1)}, {b, payee_mn(1001, s2)}},
           2400000);
    EXPECT_FALSE(m.has_sml_validity_fn());

    BlockType blk;
    blk.m_txs.push_back(coinbase_tx({s2}));      // pays queue slot 2
    auto r = m.apply_block(blk, 2400001);

    EXPECT_TRUE(r.payee_desync);
    EXPECT_EQ(r.paid, 0u);
    EXPECT_EQ(r.sml_recovered, 0u);
    ASSERT_TRUE(r.projected_payee.has_value());
    EXPECT_EQ(*r.projected_payee, a);
    EXPECT_TRUE(m.entries().at(a).isValid) << "no hook, no exclusion";
    EXPECT_EQ(m.entries().at(a).nPoSeBanHeight, 0u);
    EXPECT_EQ(m.entries().at(b).nLastPaidHeight, 1001u)
        << "a desync attributes NOTHING";
}

TEST(DashMnState, SmlAttestedBanDemotesPermanentlyAndAttributesToTheNext) {
    MnStateMachine m;
    uint256 a = raw256_byte(0, 0x01), b = raw256_byte(0, 0x02);
    auto s1 = script_bytes(0x62, 25);
    auto s2 = script_bytes(0x63, 25);
    m.load(std::vector<std::pair<uint256, MNState>>{
               {a, payee_mn(1000, s1)}, {b, payee_mn(1001, s2)}},
           2400000);
    m.set_sml_validity_fn(attest({{a, false}, {b, true}}));
    m.set_sml_recovery_cap(4);

    BlockType blk;
    blk.m_txs.push_back(coinbase_tx({s2}));
    auto r = m.apply_block(blk, 2400001);

    EXPECT_FALSE(r.payee_desync);
    EXPECT_EQ(r.paid, 1u);
    EXPECT_EQ(r.sml_recovered, 1u);
    EXPECT_EQ(m.sml_recovered_total(), 1u);
    EXPECT_FALSE(m.entries().at(a).isValid);
    EXPECT_EQ(m.entries().at(a).nPoSeBanHeight, 2400001u);
    EXPECT_EQ(m.entries().at(a).nLastPaidHeight, 1000u);
    EXPECT_EQ(m.entries().at(b).nLastPaidHeight, 2400001u);
}

// The acceptance side is EXACT script equality, never "the only unexplained
// output". A coinbase that pays nobody in the set must not be attributed to
// whichever candidate happens to be next, no matter how many bans are attested.
TEST(DashMnState, SmlAttestedBanStillNeedsAnExactCoinbaseScriptMatch) {
    MnStateMachine m;
    uint256 a = raw256_byte(0, 0x01), b = raw256_byte(0, 0x02);
    auto s1 = script_bytes(0x64, 25);
    auto s2 = script_bytes(0x65, 25);
    m.load(std::vector<std::pair<uint256, MNState>>{
               {a, payee_mn(1000, s1)}, {b, payee_mn(1001, s2)}},
           2400000);
    m.set_sml_validity_fn(attest({{a, false}, {b, false}}));
    m.set_sml_recovery_cap(4);

    BlockType blk;
    blk.m_txs.push_back(coinbase_tx({script_bytes(0x66, 25)}));  // nobody's
    auto r = m.apply_block(blk, 2400001);

    EXPECT_TRUE(r.payee_desync);
    EXPECT_EQ(r.sml_recovered, 0u);
    EXPECT_TRUE(m.entries().at(a).isValid)
        << "a refused walk must leave NO partial exclusion behind";
    EXPECT_TRUE(m.entries().at(b).isValid);
}

// The cap discriminator. IDENTICAL input either side; the only difference is
// the budget, so a pass/fail split here can only be the cap.
TEST(DashMnState, SmlRecoveryCapIsTheOnlyDifferenceAtTheBoundary) {
    uint256 a = raw256_byte(0, 0x01), b = raw256_byte(0, 0x02),
            c = raw256_byte(0, 0x03), d = raw256_byte(0, 0x04);
    auto shared = script_bytes(0x70, 25);   // a, b, c all pay this
    auto lone   = script_bytes(0x71, 25);   // d alone

    auto build = [&](MnStateMachine& m, size_t cap) {
        m.load(std::vector<std::pair<uint256, MNState>>{
                   {a, payee_mn(1000, shared)}, {b, payee_mn(1001, shared)},
                   {c, payee_mn(1002, shared)}, {d, payee_mn(1003, lone)}},
               2400000);
        m.set_sml_validity_fn(attest({{a, false}, {b, false}, {c, false},
                                      {d, true}}));
        m.set_sml_recovery_cap(cap);
    };
    BlockType blk;
    blk.m_txs.push_back(coinbase_tx({lone}));   // dashd paid queue slot 4

    // Budget 2 < the 3 exclusions the walk needs: refuse, mutate nothing.
    MnStateMachine tight;
    build(tight, 2);
    auto r_tight = tight.apply_block(blk, 2400001);
    EXPECT_TRUE(r_tight.payee_desync);
    EXPECT_EQ(r_tight.sml_recovered, 0u);
    EXPECT_TRUE(tight.entries().at(a).isValid);
    EXPECT_EQ(tight.entries().at(d).nLastPaidHeight, 1003u);

    // Budget 3 == what it needs: accept.
    MnStateMachine roomy;
    build(roomy, 3);
    auto r_roomy = roomy.apply_block(blk, 2400001);
    EXPECT_FALSE(r_roomy.payee_desync);
    EXPECT_EQ(r_roomy.sml_recovered, 3u);
    EXPECT_EQ(roomy.sml_recovered_total(), 3u);
    for (const auto& h : {a, b, c}) {
        EXPECT_FALSE(roomy.entries().at(h).isValid) << h.GetHex();
        EXPECT_EQ(roomy.entries().at(h).nPoSeBanHeight, 2400001u);
    }
    EXPECT_EQ(roomy.entries().at(d).nLastPaidHeight, 2400001u);
}

// The walk stops at the FIRST candidate the SML does not attest invalid. An
// attested-valid runner-up is counter-evidence: the mismatch is a genuine
// desync and must be reported as one even though a deeper candidate would
// have matched the coinbase.
TEST(DashMnState, SmlRecoveryStopsAtTheFirstUnattestedCandidate) {
    MnStateMachine m;
    uint256 a = raw256_byte(0, 0x01), b = raw256_byte(0, 0x02),
            c = raw256_byte(0, 0x03);
    auto s1 = script_bytes(0x72, 25);
    auto s2 = script_bytes(0x73, 25);
    auto s3 = script_bytes(0x74, 25);
    m.load(std::vector<std::pair<uint256, MNState>>{
               {a, payee_mn(1000, s1)}, {b, payee_mn(1001, s2)},
               {c, payee_mn(1002, s3)}},
           2400000);
    // a is banned, b is LIVE, and the coinbase pays c.
    m.set_sml_validity_fn(attest({{a, false}, {b, true}, {c, false}}));
    m.set_sml_recovery_cap(8);

    BlockType blk;
    blk.m_txs.push_back(coinbase_tx({s3}));
    auto r = m.apply_block(blk, 2400001);

    EXPECT_TRUE(r.payee_desync);
    EXPECT_EQ(r.sml_recovered, 0u);
    EXPECT_TRUE(m.entries().at(a).isValid);
    EXPECT_EQ(m.entries().at(c).nLastPaidHeight, 1002u);
}

// Permanence is the whole point: a one-shot skip would put the banned node
// back at the head of the queue at its next turn and desync the replay again.
TEST(DashMnState, SmlRecoveryExclusionSurvivesTheNextQueueTurn) {
    MnStateMachine m;
    uint256 a = raw256_byte(0, 0x01), b = raw256_byte(0, 0x02);
    auto s1 = script_bytes(0x75, 25);
    auto s2 = script_bytes(0x76, 25);
    m.load(std::vector<std::pair<uint256, MNState>>{
               {a, payee_mn(1000, s1)}, {b, payee_mn(1001, s2)}},
           2400000);
    m.set_sml_validity_fn(attest({{a, false}, {b, true}}));
    m.set_sml_recovery_cap(4);

    BlockType blk;
    blk.m_txs.push_back(coinbase_tx({s2}));
    ASSERT_FALSE(m.apply_block(blk, 2400001).payee_desync);

    // b now has the newest lastPaidHeight, so an un-excluded `a` would be back
    // at the head of the queue. It must not be a candidate at all.
    EXPECT_TRUE(m.rank_payee_candidates(8).empty()
                || m.rank_payee_candidates(8).front() != a);
    auto r2 = m.apply_block(blk, 2400002);
    EXPECT_EQ(r2.sml_recovered, 0u) << "no SECOND exclusion should be needed";
    EXPECT_FALSE(r2.payee_desync);
    EXPECT_EQ(m.sml_recovered_total(), 1u);
    EXPECT_EQ(m.entries().at(b).nLastPaidHeight, 2400002u);
}

// ═══════════════════════════════════════════════════════════════════════════
// THE BAN WE NEVER MEASURED — ProUpServTx revive gate vs fold sampling
// ═══════════════════════════════════════════════════════════════════════════
//
// dashcore revives on a ProUpServTx iff the masternode IsBanned() in the
// PRE-BLOCK list. This machine mirrors that gate against ITS OWN belief about
// who is banned — and that belief only ever changes at a fold. A PoSe ban is
// consensus-computed, never a transaction, so a ban that starts AND ends
// between two folds never enters the belief, the gate reads false, and
// nPoSeRevivedHeight is left at the masternode's stale last payment while
// dashd moves it to the revive height.
//
// TRACED ON MAINNET (2026-08-03, anchor 2513000, fold interval 500): proTx
// 80b4892b… banned at 2514570, revived by a ProUpServTx at 2514574 — four
// blocks, entirely inside the 2514150..2514650 fold interval. We scored it
// 2513453 (its last payment); dashd scored it 2514574. That put it at the head
// of OUR queue at 2515511 and at rank 1116 of dashd's.
//
// The obvious repair — set nPoSeRevivedHeight on EVERY ProUpServTx — is
// refuted by the same window: 2 of its 22 ProUpServTx came from masternodes
// that were NOT banned (d07e1f49… at 2515068, ban height -1, PoSe penalty 0)
// and dashd set no revive height for them. So the machine must MEASURE the
// gate, and where it cannot, say so.

namespace {

// A masternode set holding one entry that is valid and unbanned — the state in
// which a ProUpServTx's outcome depends entirely on a ban we may not have seen.
struct ReviveFixture {
    MnStateMachine m;
    uint256        mn;
    BlockType      blk;      // coinbase pays `mn`, plus a ProUpServTx for it

    explicit ReviveFixture(uint32_t last_paid = 2513453)
    {
        mn = raw256_byte(0, 0x5A);
        MNState s;
        s.isValid             = true;
        s.nRegisteredHeight   = 2400000;
        s.nLastPaidHeight     = last_paid;
        s.nPoSeBanHeight      = 0;
        s.nPoSeRevivedHeight  = 0;
        s.scriptPayout.m_data = script_bytes(0xE1);
        m.load(std::vector<std::pair<uint256, MNState>>{{mn, s}}, 2514573);

        CProUpServTx ups;
        ups.nVersion  = ProTxVersion::BASIC_BLS;
        ups.nType     = MnType::REGULAR;
        ups.proTxHash = mn;
        ups.netInfo.ip = seq_array<16>(0x22);
        ups.netInfo.port_be = 0x2334;
        ups.inputsHash = raw256(0x41);
        ups.sig        = seq_array<96>(0x42);
        blk.m_txs.push_back(coinbase_tx({script_bytes(0xE1)}));
        blk.m_txs.push_back(
            special_tx(CProUpServTx::SPECIALTX_TYPE, protx_payload(ups)));
    }

    // Fold a list dated at `height` attesting `mn` valid/invalid.
    void fold(uint32_t height, bool valid)
    {
        CSimplifiedMNListEntry e;
        e.proRegTxHash = mn;
        e.isValid      = valid;
        m.sync_validity_from_sml(
            CSimplifiedMNList(std::vector<CSimplifiedMNListEntry>{e}), height);
    }
};

} // namespace

// ── CASE A. No fold dated at the pre-block height: the revive outcome is
// UNKNOWN and must be counted as such. Nothing is guessed in either direction.
TEST(DashMnReviveBanState, UnmeasuredBanIsCountedNotGuessed) {
    ReviveFixture f;
    ASSERT_EQ(f.m.ban_state_measured_at(), 0u);
    ASSERT_FALSE(f.m.ban_state_measured_for(2514574));

    const auto r = f.m.apply_block(f.blk, 2514574);
    EXPECT_EQ(r.revive_unmeasured, 1u)
        << "a ProUpServTx whose revive turns on a ban state this set never"
           " measured is a BLIND SPOT and has to be counted as one";
    ASSERT_EQ(r.revive_unmeasured_protx.size(), 1u);
    EXPECT_EQ(r.revive_unmeasured_protx.front(), f.mn)
        << "the report must NAME the masternode, not just count it";
    EXPECT_EQ(r.revived, 0u);
    EXPECT_EQ(r.revive_declined_measured, 0u);
    EXPECT_EQ(r.updated, 1u) << "the service update itself still applies";
    // The refuted repair, pinned: nothing is written to the revive height on a
    // ban we did not measure. Mutating the else-branch into
    // `nPoSeRevivedHeight = height` reds exactly here.
    EXPECT_EQ(f.m.entries().at(f.mn).nPoSeRevivedHeight, 0u)
        << "mainnet d07e1f49… sent a ProUpServTx at 2515068 while NOT banned"
           " (ban height -1, PoSe penalty 0) and dashd set no revive height."
           " Guessing one there moves the masternode 1568 blocks DOWN the"
           " queue — a divergence in the other direction, not a fix.";
    // This very block pays the masternode, so it stood first before the block
    // and was not banned: its place is certain again.
    EXPECT_EQ(r.paid, 1u);
    EXPECT_TRUE(f.m.entries().at(f.mn).place_certain());
}

// ── CASE B. A list dated EXACTLY at the pre-block height attesting the
// masternode NOT banned. dashcore revives nothing here and neither do we — but
// this zero is a MEASUREMENT and gets its own counter.
TEST(DashMnReviveBanState, MeasuredNotBannedIsADifferentZero) {
    ReviveFixture f;
    f.fold(2514573, /*valid=*/true);
    ASSERT_EQ(f.m.ban_state_measured_at(), 2514573u);
    ASSERT_TRUE(f.m.ban_state_measured_for(2514574));

    const auto r = f.m.apply_block(f.blk, 2514574);
    EXPECT_EQ(r.revive_declined_measured, 1u);
    EXPECT_EQ(r.revive_unmeasured, 0u)
        << "'the list at h-1 says not banned' and 'we never looked' are"
           " different facts and must not share a counter";
    EXPECT_TRUE(r.revive_unmeasured_protx.empty());
    EXPECT_EQ(r.revived, 0u);
    EXPECT_EQ(f.m.entries().at(f.mn).nPoSeRevivedHeight, 0u);
}

// ── CASE C. The same list dated at the same height, attesting the masternode
// BANNED. That is the mainnet 80b4892b… shape, and the revive must land with
// dashd's height.
TEST(DashMnReviveBanState, MeasuredBanAtThePreBlockHeightLandsTheRevive) {
    ReviveFixture f;
    f.fold(2514573, /*valid=*/false);
    ASSERT_FALSE(f.m.entries().at(f.mn).isValid);
    ASSERT_EQ(f.m.entries().at(f.mn).nPoSeBanHeight, 2514573u);

    const auto r = f.m.apply_block(f.blk, 2514574);
    EXPECT_EQ(r.revived, 1u);
    EXPECT_EQ(r.revive_unmeasured, 0u);
    EXPECT_EQ(r.revive_declined_measured, 0u);
    const MNState& back = f.m.entries().at(f.mn);
    EXPECT_TRUE(back.isValid);
    EXPECT_EQ(back.nPoSeBanHeight, 0u);
    EXPECT_EQ(back.nPoSeRevivedHeight, 2514574u)
        << "dashd scores this masternode by its revive height from here on;"
           " scoring it by its last payment (2513453) puts it at the head of"
           " our queue ~1100 blocks before dashd will pay it";
    EXPECT_EQ(MnStateMachine::payee_score(back), 2514574);
}

// ── CASE D. A list dated at the WRONG height is not a measurement of this
// block's gate. h-2 cannot speak for h-1: the ban we are looking for is
// exactly the kind that lasts four blocks.
TEST(DashMnReviveBanState, AListDatedOffByOneIsNotAMeasurement) {
    ReviveFixture f;
    f.fold(2514572, /*valid=*/true);          // one block too early
    EXPECT_FALSE(f.m.ban_state_measured_for(2514574));
    const auto r = f.m.apply_block(f.blk, 2514574);
    EXPECT_EQ(r.revive_unmeasured, 1u);
    EXPECT_EQ(r.revive_declined_measured, 0u);
}

// ── CASE E. The pre-scan and the apply must agree about what a block contains,
// because the whole repair is "ask BEFORE applying". They share the predicate;
// this pins that they cannot drift.
TEST(DashMnReviveBanState, PreScanAgreesWithTheApply) {
    {
        ReviveFixture f;
        const auto cands = f.m.unmeasured_revive_candidates(f.blk, 2514574);
        ASSERT_EQ(cands.size(), 1u);
        EXPECT_EQ(cands.front(), f.mn);
        EXPECT_EQ(f.m.apply_block(f.blk, 2514574).revive_unmeasured,
                  cands.size());
    }
    {   // measured at h-1: nothing to ask about
        ReviveFixture f;
        f.fold(2514573, true);
        EXPECT_TRUE(f.m.unmeasured_revive_candidates(f.blk, 2514574).empty());
        EXPECT_EQ(f.m.apply_block(f.blk, 2514574).revive_unmeasured, 0u);
    }
    {   // already believed banned: the gate is decided, no ambiguity
        ReviveFixture f;
        f.fold(2514573, false);
        EXPECT_TRUE(f.m.unmeasured_revive_candidates(f.blk, 2514574).empty());
        const auto r = f.m.apply_block(f.blk, 2514574);
        EXPECT_EQ(r.revive_unmeasured, 0u);
        EXPECT_EQ(r.revived, 1u);
    }
    {   // proTxHash we do not hold at all: that is revive_dropped_unknown, a
        // DIFFERENT defect (seed completeness) with its own counter. A probe
        // would tell us nothing, so it must not be requested.
        ReviveFixture f;
        f.m.load(std::vector<std::pair<uint256, MNState>>{}, 2514573);
        EXPECT_TRUE(f.m.unmeasured_revive_candidates(f.blk, 2514574).empty());
        const auto r = f.m.apply_block(f.blk, 2514574);
        EXPECT_EQ(r.revive_unmeasured, 0u);
        EXPECT_EQ(r.revive_dropped_unknown, 1u);
    }
}

// ── CASE F. A measurement describes the ENTRIES it was folded into. Replacing
// them (a re-seed / re-arm) retires it — otherwise a re-armed bridge would
// believe it had measured a set it has never looked at.
TEST(DashMnReviveBanState, LoadRetiresTheMeasurement) {
    ReviveFixture f;
    f.fold(2514573, true);
    ASSERT_TRUE(f.m.ban_state_measured_for(2514574));

    MNState s;
    s.isValid             = true;
    s.nRegisteredHeight   = 2400000;
    s.nLastPaidHeight     = 2513453;
    s.scriptPayout.m_data = script_bytes(0xE1);
    f.m.load(std::vector<std::pair<uint256, MNState>>{{f.mn, s}}, 2514573);
    EXPECT_EQ(f.m.ban_state_measured_at(), 0u);
    EXPECT_FALSE(f.m.ban_state_measured_for(2514574));
    EXPECT_EQ(f.m.apply_block(f.blk, 2514574).revive_unmeasured, 1u);
}

// ════════════════════════════════════════════════════════════════════════
// More than one possible place in the payment queue (MNState::laterPlaces)
// ════════════════════════════════════════════════════════════════════════
//
// A ProUpServTx on a masternode whose ban state before that block is unknown
// leaves two possible places: the one it has, or the height of the update if it
// was banned and the update revived it. The set keeps both, serves nothing
// while such a masternode stands first, and lets the paid blocks settle it.

namespace {

/// One masternode of a small network: where it stands, what it is paid to.
struct PlaceMn { uint256 id; uint32_t at; uint8_t script; bool ok{true}; };

MNState place_state(const PlaceMn& m)
{
    MNState s;
    s.nVersion            = ProTxVersion::BASIC_BLS;
    s.nType               = MnType::REGULAR;
    s.isValid             = m.ok;
    s.nRegisteredHeight   = 1;
    s.nLastPaidHeight     = m.at;
    s.nPoSeBanHeight      = m.ok ? 0 : m.at;
    s.collateralOutpoint.hash = m.id;
    s.pubKeyOperator      = seq_array<48>(0x41);
    s.keyIDOwner          = raw160(0x42);
    s.keyIDVoting         = raw160(0x43);
    s.netInfo.ip          = seq_array<16>(0x22);
    s.netInfo.port_be     = 0x2334;
    s.payoutSplitProvenance = MNState::SPLIT_KNOWN;
    s.scriptPayout.m_data = script_bytes(m.script);
    return s;
}

void load_places(MnStateMachine& m, const std::vector<PlaceMn>& mns, uint32_t height)
{
    std::vector<std::pair<uint256, MNState>> v;
    for (const auto& mn : mns) v.emplace_back(mn.id, place_state(mn));
    m.load(std::move(v), height);
    m.set_v24_height(1);          // the rules of every new mainnet block
}

MutableTransaction service_update(const uint256& mn)
{
    CProUpServTx p;
    p.nVersion  = ProTxVersion::BASIC_BLS;
    p.nType     = MnType::REGULAR;
    p.proTxHash = mn;
    p.netInfo.ip = seq_array<16>(0x22);
    p.netInfo.port_be = 0x2334;
    p.inputsHash = raw256(0x41);
    p.sig        = seq_array<96>(0x42);
    return special_tx(CProUpServTx::SPECIALTX_TYPE, protx_payload(p));
}

MutableTransaction revocation(const uint256& mn)
{
    CProUpRevTx p;
    p.nVersion  = ProTxVersion::BASIC_BLS;
    p.proTxHash = mn;
    p.nReason   = 1;
    p.inputsHash = raw256(0x44);
    p.sig        = seq_array<96>(0x45);
    return special_tx(CProUpRevTx::SPECIALTX_TYPE, protx_payload(p));
}

MutableTransaction new_operator_key(const uint256& mn, uint8_t script, uint8_t key)
{
    CProUpRegTx p;
    p.nVersion  = ProTxVersion::BASIC_BLS;
    p.proTxHash = mn;
    p.pubKeyOperator = seq_array<48>(key);
    p.keyIDVoting    = raw160(0x43);
    p.scriptPayout.m_data = script_bytes(script);
    p.inputsHash = raw256(0x46);
    return special_tx(CProUpRegTx::SPECIALTX_TYPE, protx_payload(p));
}

/// A quorum commitment with `failed` of its eight members marked as failed.
MutableTransaction commitment(size_t failed)
{
    dash::coin::vendor::CFinalCommitmentTxPayload p;
    p.nHeight = 1;
    p.commitment.nVersion = dash::coin::vendor::CFinalCommitment::BASIC_BLS_NON_INDEXED_QUORUM_VERSION;
    p.commitment.llmqType = dash::coin::vendor::CFinalCommitment::LLMQ_50_60;
    p.commitment.quorumHash = raw256(0x47);
    p.commitment.signers.assign(8, true);
    p.commitment.validMembers.assign(8, true);
    for (size_t i = 0; i < failed; ++i) p.commitment.validMembers[i] = false;
    return special_tx(dash::coin::vendor::CFinalCommitmentTxPayload::SPECIALTX_TYPE, protx_payload(p));
}

BlockType paying(std::vector<uint8_t> scripts, std::vector<MutableTransaction> txs = {})
{
    std::vector<std::vector<unsigned char>> outs;
    for (const uint8_t t : scripts) outs.push_back(script_bytes(t));
    BlockType b;
    b.m_txs.push_back(coinbase_tx(outs));
    for (auto& t : txs) b.m_txs.push_back(std::move(t));
    return b;
}

CSimplifiedMNList list_of(const std::vector<std::pair<uint256, bool>>& valid)
{
    std::vector<CSimplifiedMNListEntry> v;
    for (const auto& [h, ok] : valid) {
        CSimplifiedMNListEntry e;
        e.proRegTxHash = h;
        e.isValid      = ok;
        v.push_back(e);
    }
    return CSimplifiedMNList(std::move(v));
}

/// A, B, C, D stand in this order; scripts 0xA0, 0xB0, 0xC0, 0xD0 unless said.
struct FourPlaces {
    uint256 A{raw256(0x01)}, B{raw256(0x21)}, C{raw256(0x41)}, D{raw256(0x61)};
    MnStateMachine m;

    explicit FourPlaces(bool a_ok = true, uint8_t a_script = 0xA0, uint8_t b_script = 0xB0)
    {
        load_places(m, {{A, 10, a_script, a_ok}, {B, 20, b_script}, {C, 30, 0xC0}, {D, 40, 0xD0}}, 100);
    }
    void list(uint32_t height, bool a, bool b = true)
    {
        m.sync_validity_from_sml(list_of({{A, a}, {B, b}, {C, true}, {D, true}}), height);
    }
    const MNState& a() const { return m.entries().at(A); }
    const MNState& b() const { return m.entries().at(B); }
    uint32_t at(const uint256& h) const
    { return static_cast<uint32_t>(MnStateMachine::payee_score(m.entries().at(h))); }
    using Later = std::vector<uint32_t>;
};

} // namespace

// No list is dated before the update: both places stay. Once A is first, the
// next payee is not certain; the block that pays B settles A at its update.
TEST(DashMnPlaces, AnUnknownBanKeepsBothPlacesAndTheNextBlockSettlesIt) {
    FourPlaces f;
    f.list(100, true);
    ASSERT_EQ(f.m.apply_block(paying({0xA0}), 101).paid, 1u);
    ASSERT_EQ(f.m.apply_block(paying({0xB0}), 102).paid, 1u);
    const auto r3 = f.m.apply_block(paying({0xC0}, {service_update(f.A)}), 103);
    ASSERT_FALSE(r3.payee_desync);
    EXPECT_EQ(r3.paid, 1u);
    EXPECT_EQ(r3.revive_unmeasured, 1u);
    EXPECT_EQ(f.at(f.A), 101u) << "it stands at its earliest possible place";
    EXPECT_EQ(f.a().laterPlaces, FourPlaces::Later{103});
    EXPECT_EQ(f.m.uncertain_places(), 1u);
    EXPECT_EQ(f.m.uncertain_payee(), std::nullopt) << "D stands first, and D is certain";
    ASSERT_EQ(f.m.apply_block(paying({0xD0}), 104).paid, 1u);
    EXPECT_EQ(f.m.uncertain_payee(), std::optional<uint256>{f.A});
    {   // B is paid: A had been banned and stands behind B
        MnStateMachine m = f.m;
        const auto r = m.apply_block(paying({0xB0}), 105);
        EXPECT_FALSE(r.payee_desync);
        EXPECT_EQ(r.paid, 1u);
        EXPECT_EQ(r.places_moved, 1u);
        EXPECT_EQ(m.entries().at(f.B).nLastPaidHeight, 105u);
        EXPECT_EQ(MnStateMachine::payee_score(m.entries().at(f.A)), 103);
        EXPECT_EQ(m.uncertain_places(), 0u);
    }
    {   // A is paid: it had not been banned
        MnStateMachine m = f.m;
        const auto r = m.apply_block(paying({0xA0}), 105);
        EXPECT_FALSE(r.payee_desync);
        EXPECT_EQ(m.entries().at(f.A).nLastPaidHeight, 105u);
        EXPECT_TRUE(m.entries().at(f.A).place_certain());
    }
}

TEST(DashMnPlaces, ASkippedMasternodeMovesToItsNextPlace) {
    FourPlaces f;
    f.m.restore_measurement_ledgers(100, {{f.A, 50}, {f.A, 60}});
    ASSERT_EQ(f.a().laterPlaces, (FourPlaces::Later{50, 60}));
    const auto r = f.m.apply_block(paying({0xB0}), 101);
    EXPECT_FALSE(r.payee_desync);
    EXPECT_EQ(r.places_moved, 1u);
    EXPECT_EQ(r.paid, 1u);
    EXPECT_EQ(f.at(f.A), 50u);
    EXPECT_EQ(f.a().laterPlaces, FourPlaces::Later{60}) << "one step only: 50 is still possible";
    EXPECT_EQ(f.m.find_expected_payee(), std::optional<uint256>{f.C});
}

// A certain masternode in between had to be paid: a real difference, and
// nothing is changed for it.
TEST(DashMnPlaces, ACertainMasternodeInBetweenIsARealDifference) {
    FourPlaces f;
    f.m.restore_measurement_ledgers(100, {{f.A, 50}});
    const auto r = f.m.apply_block(paying({0xC0}), 101);     // B was certain and first behind A
    EXPECT_TRUE(r.payee_desync);
    EXPECT_EQ(r.paid, 0u);
    EXPECT_EQ(f.at(f.A), 10u);
    EXPECT_EQ(f.a().laterPlaces, FourPlaces::Later{50});
    EXPECT_EQ(f.at(f.C), 30u);
    FourPlaces g;
    EXPECT_TRUE(g.m.apply_block(paying({0xB0}), 101).payee_desync) << "a certain head, as before";
}

// A and B share their payout script. The payment fits both and proves nothing:
// each may have been paid now, and only A loses the place it had.
TEST(DashMnPlaces, ASharedPaymentLeavesBothPlacesOpen) {
    FourPlaces f(true, 0xB0, 0xB0);
    f.m.restore_measurement_ledgers(100, {{f.A, 50}});
    const auto r = f.m.apply_block(paying({0xB0}), 101);
    EXPECT_FALSE(r.payee_desync);
    EXPECT_TRUE(r.payee_ambiguous);
    EXPECT_EQ(r.paid, 0u);
    EXPECT_EQ(f.at(f.A), 50u);
    EXPECT_EQ(f.a().laterPlaces, FourPlaces::Later{101});
    EXPECT_EQ(f.at(f.B), 20u);
    EXPECT_EQ(f.b().laterPlaces, FourPlaces::Later{101});
    EXPECT_EQ(f.m.uncertain_payee(), std::optional<uint256>{f.B});
    {   // C is paid next: B was paid at 101
        MnStateMachine m = f.m;
        ASSERT_FALSE(m.apply_block(paying({0xC0}), 102).payee_desync);
        EXPECT_EQ(MnStateMachine::payee_score(m.entries().at(f.B)), 101);
        EXPECT_TRUE(m.entries().at(f.B).place_certain());
    }
    {   // B is paid next: it had not been paid at 101
        MnStateMachine m = f.m;
        ASSERT_FALSE(m.apply_block(paying({0xB0}), 102).payee_desync);
        EXPECT_EQ(m.entries().at(f.B).nLastPaidHeight, 102u);
        EXPECT_TRUE(m.entries().at(f.B).place_certain());
    }
}

// The commitment in front of the update may have banned A in this very block.
// Both lists say "valid", so only the transactions show it.
TEST(DashMnPlaces, ACommitmentWithAFailedMemberBeforeTheUpdateKeepsBothPlaces) {
    struct Case { std::vector<MutableTransaction> txs; bool open; const char* what; };
    FourPlaces id;
    const Case cases[] = {
        {{commitment(1), service_update(id.B)}, true,  "failed member, then the update"},
        {{service_update(id.B), commitment(1)}, false, "the update came first"},
        {{commitment(0), service_update(id.B)}, false, "nobody failed"},
        {{commitment(8), service_update(id.B)}, true,  "everybody failed, signers set"},
    };
    for (const auto& c : cases) {
        SCOPED_TRACE(c.what);
        FourPlaces f;
        f.list(100, true);
        const auto r = f.m.apply_block(paying({0xA0}, c.txs), 101);
        ASSERT_TRUE(r.refused.empty()) << r.refused;
        ASSERT_FALSE(r.payee_desync);
        EXPECT_EQ(f.b().laterPlaces, c.open ? FourPlaces::Later{101} : FourPlaces::Later{});
        EXPECT_EQ(r.revive_unmeasured, c.open ? 1u : 0u);
        EXPECT_EQ(r.revive_declined_measured, c.open ? 0u : 1u);
    }
    // A payload that does not parse is no proof that nobody failed.
    FourPlaces f;
    f.list(100, true);
    auto broken = commitment(0);
    broken.extra_payload.resize(5);
    f.m.apply_block(paying({0xA0}, {broken, service_update(f.B)}), 101);
    EXPECT_EQ(f.b().laterPlaces, FourPlaces::Later{101});
    // A null commitment punishes nobody.
    dash::coin::vendor::CFinalCommitmentTxPayload none;
    none.commitment.signers.assign(8, false);
    none.commitment.validMembers.assign(8, false);
    EXPECT_FALSE(MnStateMachine::commitment_may_ban(special_tx(6, protx_payload(none))));
    EXPECT_TRUE(MnStateMachine::commitment_may_ban(commitment(3)));
    EXPECT_FALSE(MnStateMachine::commitment_may_ban(service_update(f.A)));
}

// The list of the new tip may arrive before its block. It calls A valid again;
// the block behind it holds the update that did it, and that is A's place.
TEST(DashMnPlaces, AListAheadOfItsBlocksIsSettledByTheirUpdates) {
    FourPlaces f(false);                      // A is banned
    f.list(100, false);
    f.list(103, true);                        // three blocks in one list
    ASSERT_TRUE(f.a().isValid);
    ASSERT_FALSE(f.m.apply_block(paying({0xB0}), 101).payee_desync);
    auto r = f.m.apply_block(paying({0xC0}, {service_update(f.A)}), 102);
    EXPECT_EQ(r.revived, 1u);
    EXPECT_EQ(f.at(f.A), 102u) << "the update height, not the height of the list";
    EXPECT_TRUE(f.a().place_certain());
    r = f.m.apply_block(paying({0xD0}, {service_update(f.A)}), 103);
    EXPECT_EQ(r.revive_unmeasured, 1u) << "it may have been banned again in between";
    EXPECT_EQ(f.at(f.A), 102u);
    EXPECT_EQ(f.a().laterPlaces, FourPlaces::Later{103});
    // One list per block: the same update is certain.
    FourPlaces g;
    g.list(100, true);
    g.list(101, true);
    r = g.m.apply_block(paying({0xA0}, {service_update(g.B)}), 101);
    EXPECT_EQ(r.revive_declined_measured, 1u);
    EXPECT_TRUE(g.b().place_certain());
}

// A masternode a list already revived IN the block to be paid is not in the
// queue of that block: dashd pays from the list before it.
TEST(DashMnPlaces, APlaceInTheBlockItselfIsNotInItsQueue) {
    MnStateMachine m;
    const uint256 A = raw256(0x01), B = raw256(0x21);
    load_places(m, {{A, 10, 0xA0, false}, {B, 100, 0xB0}}, 100);
    m.sync_validity_from_sml(list_of({{A, false}, {B, true}}), 100);
    m.sync_validity_from_sml(list_of({{A, true}, {B, true}}), 101);
    EXPECT_FALSE(m.apply_block(paying({0xB0}, {service_update(A)}), 101).payee_desync);
    EXPECT_EQ(m.entries().at(B).nLastPaidHeight, 101u);
    EXPECT_EQ(m.entries().at(A).nPoSeRevivedHeight, 101u);
    // Alone and revived in this very block, it could not be paid by it: the
    // block pays no masternode, and that is no difference.
    MnStateMachine lone;
    load_places(lone, {{A, 10, 0xA0, false}}, 100);
    lone.sync_validity_from_sml(list_of({{A, false}}), 100);
    lone.sync_validity_from_sml(list_of({{A, true}}), 101);
    EXPECT_FALSE(lone.apply_block(paying({0xEE}, {service_update(A)}), 101).payee_desync);
    EXPECT_EQ(lone.entries().at(A).nPoSeRevivedHeight, 101u);
    EXPECT_FALSE(lone.apply_block(paying({0xA0}), 102).payee_desync);
}

// A ban, a revocation or a new operator key takes the masternode out of the
// queue, and a later revive is exact: nothing stays open.
TEST(DashMnPlaces, ABanEndsTheOpenPlaces) {
    auto open = [](FourPlaces& f) {
        f.m.restore_measurement_ledgers(100, {{f.B, 50}});
        ASSERT_FALSE(f.b().place_certain());
    };
    {
        FourPlaces f; open(f);
        f.list(100, true, false);
        EXPECT_TRUE(f.b().place_certain());
        EXPECT_FALSE(f.b().isValid);
    }
    for (const bool revoke : {true, false}) {
        FourPlaces f; open(f);
        const auto r = f.m.apply_block(
            paying({0xA0}, {revoke ? revocation(f.B) : new_operator_key(f.B, 0xB0, 0x91)}), 101);
        ASSERT_TRUE(r.refused.empty()) << r.refused;
        EXPECT_FALSE(f.b().isValid);
        EXPECT_TRUE(f.b().place_certain());
        const auto r2 = f.m.apply_block(paying({0xC0}, {service_update(f.B)}), 102);
        EXPECT_EQ(r2.revived, revoke ? 0u : 1u) << "an empty operator key revives nothing";
        EXPECT_EQ(f.b().isValid, !revoke);
        EXPECT_TRUE(f.b().place_certain());
        if (!revoke) EXPECT_EQ(f.at(f.B), 102u);
        // A block before v24 takes another way through the code.
        FourPlaces g; open(g);
        g.m.set_v24_height(1000000);
        g.m.apply_block(paying({0xA0}, {revoke ? revocation(g.B) : new_operator_key(g.B, 0xB0, 0x91)}), 101);
        EXPECT_FALSE(g.b().isValid);
        EXPECT_TRUE(g.b().place_certain());
    }
}

// The update rides the block that should have paid A. No list is dated before
// it, so A may have been out of the queue already: a place is open, no desync.
// With a list dated there, A had to be paid.
TEST(DashMnPlaces, AnUpdateInThePaidBlockOpensThePlaceBeforeIt) {
    FourPlaces f;
    const auto r = f.m.apply_block(paying({0xB0}, {service_update(f.A)}), 101);
    EXPECT_FALSE(r.payee_desync);
    EXPECT_EQ(f.at(f.A), 101u);
    EXPECT_TRUE(f.a().place_certain());
    FourPlaces g;
    g.list(100, true);
    EXPECT_TRUE(g.m.apply_block(paying({0xB0}, {commitment(1), service_update(g.A)}), 101).payee_desync)
        << "banned IN the block means payable before it";
    // A new operator key and the update in one block: the revive is exact, but
    // the place before the block is as open as above.
    FourPlaces k;
    const auto rk = k.m.apply_block(
        paying({0xB0}, {new_operator_key(k.A, 0xA0, 0x91), service_update(k.A)}), 101);
    EXPECT_FALSE(rk.payee_desync);
    EXPECT_EQ(k.at(k.B), 101u);
    EXPECT_EQ(k.at(k.A), 101u);
    EXPECT_TRUE(k.a().place_certain());
}

// A and B share a payout script and A was banned without our noticing. Block
// 101 paid B, we wrote it to A. The list that shows A banned takes it back.
TEST(DashMnPlaces, ABanFoundLaterReopensThePaymentForTheNextOfTheSameScript) {
    FourPlaces f(true, 0xB0, 0xB0);
    f.m.mark_ban_state_measured(98);
    ASSERT_FALSE(f.m.apply_block(paying({0xB0}), 101).payee_desync);
    ASSERT_EQ(f.at(f.A), 101u);
    {   // the list at the same height: B may have been paid, so it is not certain
        FourPlaces g(true, 0xB0, 0xB0);
        g.m.mark_ban_state_measured(98);
        g.m.apply_block(paying({0xB0}), 101);
        g.list(101, false);
        EXPECT_EQ(g.m.uncertain_payee(), std::optional<uint256>{g.B});
        EXPECT_EQ(g.b().laterPlaces, FourPlaces::Later{101});
        EXPECT_FALSE(g.m.apply_block(paying({0xC0}), 102).payee_desync);
        EXPECT_EQ(g.at(g.B), 101u);
    }
    // No list yet: block 102 pays C, B looks skipped. The list of 102 settles it.
    const auto blk = paying({0xC0});
    ASSERT_TRUE(f.m.apply_block(blk, 102).payee_desync);
    const auto sml = list_of({{f.A, false}, {f.B, true}, {f.C, true}, {f.D, true}});
    f.m.sync_validity_from_sml(sml, 102);
    const auto rr = f.m.readjudicate_payee(blk, 102, sml);
    EXPECT_TRUE(rr.recovered) << rr.refusal;
    EXPECT_EQ(rr.excluded, 0u);
    EXPECT_EQ(f.at(f.B), 101u);
    EXPECT_EQ(f.at(f.C), 102u);
    EXPECT_TRUE(f.b().place_certain());
    // With the list of block 100 in hand A's payment is proven: B had to be paid.
    FourPlaces h(true, 0xB0, 0xB0);
    h.m.mark_ban_state_measured(100);
    h.m.apply_block(paying({0xB0}), 101);
    h.list(101, false);
    EXPECT_TRUE(h.b().place_certain());
    // A payment the loaded set came with is proven as well.
    FourPlaces k(true, 0xB0, 0xB0);
    k.m.apply_block(paying({0xB0}), 101);
    k.list(101, false);
    EXPECT_TRUE(k.b().place_certain()) << "loaded at 100: the set itself says A was payable at 101";
}

// How far two lists as of the same block differ in who is paid when, and to what.
TEST(DashMnPlaces, CountsWhoStandsElsewhereInAnotherList)
{
    FourPlaces f;
    const auto as_list = [&] {
        std::vector<std::pair<uint256, MNState>> v;
        for (const auto& [id, s] : f.m.entries()) v.emplace_back(id, s);
        return v;
    };
    EXPECT_EQ(f.m.payment_queue_differences(as_list()), 0u);
    const auto with = [&](auto edit) {
        auto v = as_list();
        for (auto& [id, s] : v) if (id == f.B) edit(s);
        return f.m.payment_queue_differences(v);
    };
    EXPECT_EQ(with([](MNState& s) { s.nLastPaidHeight = 21; }), 1u);
    EXPECT_EQ(with([](MNState& s) { s.nPoSeRevivedHeight = 25; }), 1u);
    EXPECT_EQ(with([](MNState& s) { s.nPoSeRevivedHeight = 15; }), 0u) << "it stands where it was paid last";
    EXPECT_EQ(with([](MNState& s) { s.isValid = false; }), 1u);
    EXPECT_EQ(with([](MNState& s) { s.scriptPayout.m_data = script_bytes(0xE0); }), 1u);
    EXPECT_EQ(with([](MNState& s) { s.keyIDVoting = raw160(0x99); }), 0u) << "nobody is paid by it";
    auto fewer = as_list(); fewer.pop_back();
    EXPECT_EQ(f.m.payment_queue_differences(fewer), 1u);
    auto more = as_list(); more.emplace_back(raw256(0x81), more.back().second);
    EXPECT_EQ(f.m.payment_queue_differences(more), 1u);
    f.list(100, false);                       // A is banned here: its place counts no more
    auto banned = as_list();
    for (auto& [id, s] : banned) if (id == f.A) s.nLastPaidHeight = 77;
    EXPECT_EQ(f.m.payment_queue_differences(banned), 0u);
}

// Both places of A stand in front of B, and the block pays B: A had to be paid
// if it was payable. The list calls it banned, so it leaves the queue, and
// nothing stays open.
TEST(DashMnPlaces, ABannedOneWithNoPlaceLeftLeavesTheQueue) {
    FourPlaces f;
    f.m.restore_measurement_ledgers(100, {{f.A, 15}});
    ASSERT_EQ(f.m.uncertain_payee(), std::optional<uint256>{f.A});
    f.m.set_sml_validity_fn(attest({{f.A, false}, {f.B, true}, {f.C, true}, {f.D, true}}));
    f.m.set_sml_recovery_cap(4);
    ASSERT_FALSE(f.m.apply_block(paying({0xB0}), 101).payee_desync);
    EXPECT_FALSE(f.a().isValid);
    EXPECT_EQ(f.at(f.B), 101u);
    EXPECT_FALSE(f.m.uncertain_payee());
    EXPECT_EQ(f.m.uncertain_places(), 0u);
    EXPECT_FALSE(f.m.apply_block(paying({0xC0}), 102).payee_desync);
}

// A payment is reopened up to the first certain masternode and no further: B
// was payable in block 101, so the payee does not stand behind it, and C keeps
// its one place although it has A's script. D, open for another reason, makes
// the walk look further than B.
TEST(DashMnPlaces, AReopenedPaymentStopsAtTheFirstCertainMasternode) {
    MnStateMachine m;
    const uint256 A = raw256(0x01), B = raw256(0x21), C = raw256(0x41), D = raw256(0x61);
    load_places(m, {{A, 10, 0xB0}, {B, 20, 0xC0}, {C, 30, 0xB0}, {D, 40, 0xD0}}, 100);
    m.restore_measurement_ledgers(98, {{D, 60}});
    ASSERT_FALSE(m.apply_block(paying({0xB0}), 101).payee_desync);
    m.sync_validity_from_sml(list_of({{A, false}, {B, true}, {C, true}, {D, true}}), 101);
    ASSERT_FALSE(m.entries().at(D).place_certain());
    EXPECT_TRUE(m.entries().at(B).place_certain());
    EXPECT_TRUE(m.entries().at(C).place_certain());
    EXPECT_FALSE(m.uncertain_payee());
    EXPECT_FALSE(m.apply_block(paying({0xC0}), 102).payee_desync);
    EXPECT_FALSE(m.uncertain_payee()) << "C is next, and its place is certain";
}

// The same with the list of 103 in front of its blocks: A was banned in 101 and
// revived in 103, and B was paid in 102. The list of 100 is the last one that
// says something about A at 102.
TEST(DashMnPlaces, AnUpdateReopensThePaymentAlsoUnderAListAhead) {
    FourPlaces f(true, 0xB0, 0xB0);
    load_places(f.m, {{f.A, 10, 0xB0}, {f.B, 20, 0xB0}, {f.C, 30, 0xC0}, {f.D, 5, 0xD0}}, 100);
    f.list(100, true);
    f.list(103, true);
    ASSERT_FALSE(f.m.apply_block(paying({0xD0}, {commitment(1)}), 101).payee_desync);
    ASSERT_FALSE(f.m.apply_block(paying({0xB0}), 102).payee_desync);
    ASSERT_EQ(f.at(f.A), 102u);
    ASSERT_FALSE(f.m.apply_block(paying({0xB0}, {service_update(f.A)}), 103).payee_desync);
    EXPECT_EQ(f.a().laterPlaces, FourPlaces::Later{103});
    EXPECT_EQ(f.at(f.B), 103u) << "B is paid here, whether or not it was paid at 102";
    FourPlaces g(true, 0xB0, 0xB0);
    load_places(g.m, {{g.A, 10, 0xB0}, {g.B, 20, 0xB0}, {g.C, 30, 0xC0}, {g.D, 5, 0xD0}}, 100);
    g.list(100, true);
    g.list(103, true);
    g.m.apply_block(paying({0xD0}, {commitment(1)}), 101);
    g.m.apply_block(paying({0xB0}), 102);
    ASSERT_FALSE(g.m.apply_block(paying({0xC0}, {service_update(g.A)}), 103).payee_desync)
        << "B was paid at 102, so C is the payee of 103";
    EXPECT_EQ(g.at(g.B), 102u);
    EXPECT_EQ(g.at(g.C), 103u);
}

// The record of the bridge keeps every place, and a restored set holds what the
// running one held. Places a payment has overtaken are dropped.
TEST(DashMnPlaces, TheLedgerCarriesEveryPlace) {
    FourPlaces f;
    f.m.restore_measurement_ledgers(100, {{f.A, 50}, {f.A, 60}, {f.C, 25}, {f.C, 70}, {raw256(0x99), 70}});
    const std::vector<std::pair<uint256, uint32_t>> want{{f.A, 50}, {f.A, 60}, {f.C, 70}};
    EXPECT_EQ(f.m.later_places(), want);
    MnStateMachine g;
    g.load(f.m.snapshot(), 100);
    EXPECT_EQ(g.later_places(), want) << "the places ride inside the entries";
    g.restore_measurement_ledgers(100, {});
    EXPECT_EQ(g.uncertain_places(), 0u);
}

// ── Random small networks ─────────────────────────────────────────────────
//
// The truth follows Dash Core: the payee comes from the list before the block,
// transactions act in block order, only a service update revives, and only with
// an operator key set. The machine sees blocks and masternode lists, nothing
// else. After every list it either names the right payee, or it says that the
// payee is not certain. A wrong payee and a false stop are both failures.
namespace {

struct TruthMn { uint32_t at; uint8_t script; bool ok; bool key; uint8_t keyno; };
using Truth = std::map<uint256, TruthMn>;

bool truth_before(const Truth& t, const uint256& a, const uint256& b)
{
    const uint32_t x = t.at(a).at, y = t.at(b).at;
    return x != y ? x < y : std::memcmp(a.data(), b.data(), 32) < 0;
}
std::optional<uint256> truth_payee(const Truth& t)
{
    std::optional<uint256> best;
    for (const auto& [h, m] : t)
        if (m.ok && (!best || truth_before(t, h, *best))) best = h;
    return best;
}
CSimplifiedMNList truth_list(const Truth& t)
{
    std::vector<std::pair<uint256, bool>> v;
    for (const auto& [h, m] : t) v.emplace_back(h, m.ok);
    return list_of(v);
}

struct PlacesTally {
    size_t served{0}, refused{0}, wrong{0}, stops{0}, lost{0}, ambiguous{0}, moved{0}, unmeasured{0}, ranges{0}, blocks{0}, ondemand{0};
    std::string first;      // the first failure: seed, height, what
    void note(uint32_t seed, uint32_t h, const std::string& what)
    { if (first.empty()) first = "seed " + std::to_string(seed) + " h " + std::to_string(h) + ": " + what; }
};

struct MinedRange { std::vector<BlockType> blocks; std::vector<CSimplifiedMNList> lists; bool paid_then_out{false}; bool hidden_ban{false}; };

/// `len` blocks on top of `h`, with bans, service updates, revocations and new
/// operator keys in random order. Some blocks pay one more output, to a script
/// from `extra` on: the masternodes' scripts start at 0xA0.
MinedRange mine_range(std::mt19937& g, Truth& t, uint32_t h, uint32_t len, uint8_t n_scripts, uint8_t extra)
{
    auto p = [&g](double x) { return (g() >> 5) < x * (1u << 27); };
    MinedRange r;
    std::set<uint256> paid, updated;
    for (uint32_t i = 1; i <= len; ++i) {
        const uint32_t at = h + i;
        const auto payee = truth_payee(t);
        std::vector<uint8_t> outs;
        if (payee) outs.push_back(t.at(*payee).script);
        if (p(0.15)) outs.push_back(static_cast<uint8_t>(extra + g() % n_scripts));
        if (payee) paid.insert(*payee);
        size_t valid = 0;
        for (const auto& [id, m] : t) valid += m.ok;
        struct Ev { char kind; uint256 id; };
        std::vector<Ev> ev;
        for (const auto& [id, m] : t) {
            if (m.ok && valid > 2 && p(0.03)) ev.push_back({'b', id});
            if (m.key && p(m.ok ? 0.05 : 0.10)) ev.push_back({'u', id});
            if (m.key && valid > 2 && p(0.02)) ev.push_back({'v', id});
            if (p(m.key ? 0.01 : 0.15)) ev.push_back({'r', id});
        }
        if (p(0.05)) ev.push_back({'n', {}});        // a failed member, but nobody is banned
        for (size_t k = ev.size(); k > 1; --k) std::swap(ev[k - 1], ev[g() % k]);
        std::vector<MutableTransaction> txs;
        for (const auto& e : ev) {
            if (e.kind == 'n') { txs.push_back(commitment(1)); continue; }
            TruthMn& m = t.at(e.id);
            // One masternode stays: a block without a payee tells nothing.
            if (e.kind != 'u' && m.ok) {
                if (valid < 2) continue;
                --valid;
            }
            if (e.kind == 'b') { txs.push_back(commitment(1)); m.ok = false; }
            else if (e.kind == 'v') { txs.push_back(revocation(e.id)); m.ok = false; m.key = false; }
            else if (e.kind == 'r') {
                m.keyno = static_cast<uint8_t>(m.keyno == 0xFF ? 1 : m.keyno + 1);
                txs.push_back(new_operator_key(e.id, m.script, m.keyno));
                m.ok = false; m.key = true;
            } else {
                txs.push_back(service_update(e.id));
                updated.insert(e.id);
                if (!m.ok && m.key) { m.ok = true; m.at = at; ++valid; }
            }
            if (e.kind != 'u') {
                r.hidden_ban |= i < len;
                r.paid_then_out |= paid.count(e.id) != 0 || updated.count(e.id) != 0;
            }
        }
        if (payee) t.at(*payee).at = std::max(t.at(*payee).at, at);
        r.blocks.push_back(paying(outs, std::move(txs)));
        r.lists.push_back(truth_list(t));
    }
    return r;
}

/// Which lists the machine gets for a range of blocks.
enum class Feed { ListAfterEachBlock, ListBeforeEachBlock, OneListAfter, OneListBefore };

void run_network(uint32_t seed, Feed feed, uint32_t max_len, PlacesTally& n, bool own_scripts = false)
{
    std::mt19937 g(seed);
    const size_t   count   = 4 + g() % 11;
    const uint8_t  scripts = static_cast<uint8_t>(own_scripts ? count : 1 + g() % 6);
    Truth t;
    std::vector<std::pair<uint256, MNState>> set;
    std::vector<std::pair<uint256, uint32_t>> open;
    for (size_t i = 0; i < count; ++i) {
        uint256 id;
        for (size_t b = 0; b < 32; ++b) id.data()[b] = static_cast<uint8_t>(g());
        TruthMn m{1 + g() % 900, static_cast<uint8_t>(0xA0 + (own_scripts ? i : g() % scripts)), g() % 5 != 0, true, 0x41};
        set.emplace_back(id, place_state({id, m.at, m.script, m.ok}));
        // Some start with an update nobody measured; the truth is one of the places.
        if (m.ok && g() % 5 < 2) {
            const uint32_t u1 = 901 + g() % 49, u2 = 950 + g() % 49;
            open.emplace_back(id, u1);
            const bool two = g() % 2;
            if (two) open.emplace_back(id, u2);
            const uint32_t pick = g() % (two ? 3 : 2);
            if (pick) m.at = pick == 1 ? u1 : u2;
        }
        t.emplace(id, m);
    }
    MnStateMachine m;
    m.load(std::move(set), 1000);
    m.set_v24_height(1);
    m.restore_measurement_ledgers(1000, open);
    for (uint32_t h = 1000; h < 1400; ) {
        const uint32_t len = 1 + g() % max_len;
        const bool one_list_before = feed == Feed::OneListBefore || feed == Feed::ListBeforeEachBlock;
        // The other output of a block may go to a masternode's script. If that
        // masternode was banned in a block no list is dated at, the block looks
        // like its payment, and nothing in it says otherwise. So a range with
        // one list pays its other outputs to strangers.
        const bool strangers = feed == Feed::OneListAfter || (feed == Feed::OneListBefore && own_scripts);
        const MinedRange r = mine_range(g, t, h, len, scripts, strangers ? 0xC0 : 0xA0);
        // A list ahead of its blocks also shows what they do at their end.
        // Whoever was paid or updated first and left the queue after that is
        // today's case of the tip, not this rule: then list by list.
        Feed f = feed;
        if (one_list_before && r.paid_then_out) f = Feed::ListAfterEachBlock;
        // A ban no list shows, and masternodes of one script on both sides of
        // the banned one: then a payment alone does not say who got it.
        const bool one_list = f == Feed::OneListAfter || f == Feed::OneListBefore;
        if (one_list && !own_scripts && r.hidden_ban) f = Feed::ListAfterEachBlock;
        if (f == Feed::OneListBefore) m.sync_validity_from_sml(r.lists.back(), h + len);
        for (uint32_t i = 0; i < len; ++i) {
            const uint32_t at = h + i + 1;
            if (f == Feed::ListBeforeEachBlock) m.sync_validity_from_sml(r.lists[i], at);
            const auto res = m.apply_block(r.blocks[i], at);
            ASSERT_TRUE(res.refused.empty()) << res.refused;
            n.ambiguous += res.payee_ambiguous;
            n.moved += res.places_moved;
            n.unmeasured += res.revive_unmeasured;
            if (f == Feed::ListAfterEachBlock || (f == Feed::OneListAfter && i + 1 == len))
                m.sync_validity_from_sml(r.lists[i], at);
            if (res.payee_desync) {
                // The replay asks for the list of exactly this block.
                m.sync_validity_from_sml(r.lists[i], at);
                ++n.ondemand;
                const auto rr = m.readjudicate_payee(r.blocks[i], at, r.lists[i]);
                if (!rr.recovered) { ++n.stops; n.note(seed, at, "stop, " + rr.refusal); return; }
            }
        }
        h += len;
        ++n.ranges;
        n.blocks += len;
        const auto want = truth_payee(t), got = m.find_expected_payee();
        ASSERT_EQ(want.has_value(), got.has_value()) << "seed " << seed << " h " << h;
        if (want) {
            if (m.uncertain_payee()) ++n.refused;
            else {
                ++n.served;
                if (t.at(*want).script != t.at(*got).script) { ++n.wrong; n.note(seed, h, "wrong payee"); }
            }
        }
        // The true place is always among the places the machine holds possible.
        for (const auto& [id, x] : t) {
            if (!x.ok) continue;
            const MNState& st = m.entries().at(id);
            const auto& l = st.laterPlaces;
            if (static_cast<uint32_t>(MnStateMachine::payee_score(st)) != x.at
                && std::find(l.begin(), l.end(), x.at) == l.end()) {
                ++n.lost;
                n.note(seed, h, "the true place " + std::to_string(x.at) + " is not among the possible ones");
            }
        }
    }
}

} // namespace

TEST(DashMnPlaces, RandomNetworksNameTheRightPayeeOrNone) {
    struct Run { const char* what; Feed feed; uint32_t len; bool own; };
    const Run runs[] = {
        {"one list after every block",             Feed::ListAfterEachBlock,  1, false},
        {"one list before every block",            Feed::ListBeforeEachBlock, 1, false},
        {"one list after up to 3 blocks",          Feed::OneListAfter,        3, false},
        {"one list after up to 12, own scripts",   Feed::OneListAfter,       12, true},
        {"one list before up to 3 blocks",         Feed::OneListBefore,       3, false},
        {"one list before up to 12, own scripts",  Feed::OneListBefore,      12, true},
    };
    // Two million log lines would take longer than the networks themselves.
    struct QuietLog {
        bool was = boost::log::core::get()->set_logging_enabled(false);
        ~QuietLog() { boost::log::core::get()->set_logging_enabled(was); }
    } quiet;
    for (const auto& run : runs) {
        SCOPED_TRACE(run.what);
        PlacesTally n;
        for (uint32_t seed = 1; seed <= 100 && !::testing::Test::HasFatalFailure(); ++seed)
            run_network(seed, run.feed, run.len, n, run.own);
        EXPECT_EQ(n.wrong, 0u) << n.first;
        EXPECT_EQ(n.stops, 0u) << n.first;
        EXPECT_EQ(n.lost, 0u) << n.first;
        EXPECT_GT(n.served, 3000u);
        // The run did meet what it is for.
        EXPECT_GT(n.refused, 100u);
        EXPECT_GT(n.unmeasured, 100u);
        EXPECT_GT(n.moved, 100u);
        if (!run.own) EXPECT_GT(n.ambiguous, 100u);
        std::printf("[ places   ] %-38s served %zu refused %zu wrong %zu stops %zu lost %zu shared %zu moved %zu open %zu on-demand %zu\n",
                    run.what, n.served, n.refused, n.wrong, n.stops, n.lost, n.ambiguous, n.moved, n.unmeasured, n.ondemand);
    }
}

// --- same-block self-ProUpReg: pay the PRE-block script (dashd ordering) ----
// Mainnet h=2525714 (proTx f5a49888ec1d00db...): the projected payee's OWN
// ProUpRegTx rides the very block it is paid in, moving its payout script
// a7f7252d -> Xv4Ys1mi. dashd pays block H's masternode from the list AS OF H-1
// (payments.cpp GetBlockTxOuts reads oldList.GetMNPayee(pindexPrev)->pdmnState->
// scriptPayout BEFORE the block's special txs fold in BuildNewListFromBlock), so
// the coinbase correctly pays the PRE-block a7f7252d. Cross-checking the entry
// pass 1 just rewrote (Xv4Ys1mi) is a FALSE payee_desync that fail-closes the
// daemonless bridge. RED before the pass-0 snapshot fix, GREEN after.
TEST(DashMnState, ProjectedPayeePaidByPreBlockScriptWhenSelfProUpRegSameBlock) {
    MnStateMachine m;
    auto s_old  = script_bytes(0xA7, 25);   // pre-block payout, paid by coinbase
    auto s_new  = script_bytes(0x54, 25);   // in-block ProUpReg's new payout
    auto op_key = seq_array<48>(0x55);       // UNCHANGED operator key -> no ban

    MNState a;
    a.isValid                 = true;
    a.scriptPayout.m_data     = s_old;
    a.pubKeyOperator          = op_key;
    a.nRegisteredHeight       = 2'500'940;
    a.nLastPaidHeight         = 2'521'534;   // oldest paid -> projected winner
    a.collateralOutpoint.hash = raw256_byte(0, 0xA7);
    uint256 hA = raw256_byte(0, 0x01);

    // A more-recently-paid MN so the ranked queue has a runner-up and the
    // projection is unambiguous (A is the sole eligible winner this block).
    MNState b = a;
    b.scriptPayout.m_data     = script_bytes(0xB0, 25);
    b.nLastPaidHeight         = 2'525'000;
    b.collateralOutpoint.hash = raw256_byte(0, 0xB0);
    uint256 hB = raw256_byte(0, 0x02);

    m.load(std::vector<std::pair<uint256, MNState>>{{hA, a}, {hB, b}});

    // Block H=2525714: coinbase pays A's PRE-block script (s_old); A's OWN
    // ProUpRegTx (same operator key -> no ResetOperatorFields/ban) rewrites its
    // payout to s_new within the same block.
    CProUpRegTx upreg;
    upreg.nVersion            = ProTxVersion::BASIC_BLS;
    upreg.proTxHash           = hA;
    upreg.pubKeyOperator      = op_key;      // unchanged -> stays valid, stays payee
    upreg.keyIDVoting         = raw160(0x66);
    upreg.scriptPayout.m_data = s_new;
    upreg.inputsHash          = raw256(0x34);
    upreg.vchSig              = {0x01};

    BlockType blk;
    blk.m_txs.push_back(coinbase_tx(std::vector<std::vector<unsigned char>>{s_old}));
    blk.m_txs.push_back(special_tx(CProUpRegTx::SPECIALTX_TYPE, protx_payload(upreg)));

    auto r = m.apply_block(blk, 2'525'714);

    // The ProUpReg applied: post-block state carries the new payout...
    EXPECT_EQ(r.updated, 1u);
    EXPECT_EQ(m.entries().at(hA).scriptPayout.m_data, s_new)
        << "post-block state must carry the in-block ProUpReg's new payout";

    // ...but the payment is attributed to A on its PRE-block script -- no desync.
    EXPECT_FALSE(r.payee_desync)
        << "coinbase pays the script dashd pays from the H-1 list; cross-checking "
           "the mutated post-block script is a false payee_desync (h=2525714 class)";
    EXPECT_EQ(r.paid, 1u);
    ASSERT_TRUE(r.projected_payee.has_value());
    EXPECT_EQ(*r.projected_payee, hA);
    EXPECT_EQ(m.entries().at(hA).nLastPaidHeight, 2'525'714u)
        << "the projected payee must be marked paid at this height";
}
