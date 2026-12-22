// SPDX-License-Identifier: AGPL-3.0-or-later
/// E-SUPERBLOCK — daemonless superblock payee sourcing KATs.
///
/// Pins the reused dashcore superblock logic (governance-classes.cpp
/// CSuperblock::ParsePaymentSchedule + ParsePaymentAmount +
/// CSuperblockManager::GetSuperblockPayments + CalcSuperblockBudget,
/// governance/common.cpp Governance::Object::GetHash, governance/vote.h vote
/// digests) against FROM-WIRE testnet vectors captured from dashd
/// @192.168.86.52 (RPC 19998):
///
///   validateaddress yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A
///     -> scriptPubKey 76a914c69a0bda7daaae481be8def95e5f347a1d00a4b488ac
///   validateaddress 8xXa3NUojYA423boXJFnBx7CfjySQL7BRX          (P2SH, ver 19)
///     -> scriptPubKey a914c69a0bda7daaae481be8def95e5f347a1d00a4b487
///   validateaddress 7kWm63awbzmRZkBYT3FpjaHqnECcBZXEwT (mainnet P2SH, ver 16)
///     -> INVALID on testnet ("Invalid prefix") — chain-strictness vector
///   block 1519800 coinbase vout[0] ycn2gNExGVmcwJALr4PciWqWuN1DEsUBEN
///     -> scriptPubKey 76a914b489115851ca07a26a5ad8bac3cec3c7dbebd83188ac
///   getsuperblockbudget 1519824  -> 14.28625704 DASH == 1428625704 duffs (cycle 24)
///   getgovernanceinfo -> superblockcycle 24, fundingthreshold 17,
///                        governanceminquorum 1
///   gobject list all -> two governance objects pinning govobject_hash
///   gobject getcurrentvotes -> two votes pinning govvote_identity_hash
///
/// Tests:
///   1. ParsePaymentSchedule: a trigger's plaintext JSON -> the exact
///      (scriptPubKey, amount) vector dashd would place in the coinbase,
///      incl. P2SH payees (mainnet '7…' treasury-class + testnet '8…') and
///      CHAIN-STRICT wrong-chain rejection.
///   2. core::address_to_script DASH-P2SH regression (R1 shared-core fix) +
///      cross-coin non-collision (LTC/DOGE/BTC/DASH byte-exact).
///   3. govobject_hash / govvote_identity_hash byte-exact vs from-wire dashd
///      data (R2); govvote_signature_hash structural pin (R3 digest).
///   4. superblock_budget == dashd getsuperblockbudget.
///   5. GetBestSuperblock fail-closed ladder: weight-seam unset, sub-threshold
///      tally, unknown threshold, over-budget — all refuse; EvoNode 4x weight
///      + membership-at-tally + max(minQuorum, weighted/10) threshold (R4).
///   6. ParsePaymentAmount grammar (dashcore-exact) + malformed triggers.
///   7. build_embedded_workdata emits the superblock outputs + augments the
///      coinbase value at a funded superblock height (template wiring).
///   8. R5 completeness gate: provider + flag alone can NEVER open the serve
///      path; the sync-complete predicate must be present AND true.
///   9. R6 superblock desync cross-check: mismatched coinbase at a superblock
///      height clears + latches; no false-fire off superblock heights.

#include <limits>
#include <gtest/gtest.h>

#include <impl/dash/coin/utxo_adapter.hpp>          // dash_txid (subsidy.hpp template dep)
#include <impl/dash/coin/governance_object.hpp>
#include <impl/dash/coin/governance_store.hpp>
#include <impl/dash/coin/govsync_status.hpp>        // R5 completeness determination
#include <impl/dash/coin/superblock.hpp>
#include <impl/dash/coin/embedded_gbt.hpp>
#include <impl/dash/coin/mn_state_machine.hpp>
#include <impl/dash/coin/mempool.hpp>
#include <impl/dash/coin/node_coin_state.hpp>
#include <impl/dash/coin/coin_state_maintainer.hpp>
#include <impl/dash/coin/govsync_ingest.hpp>         // wire_govobject_ingest (creation time carried)
#include <impl/dash/coin/trigger_rate_check.hpp>
#include <impl/dash/coin/block_producer.hpp>        // compute_merkle_root (block binding)

#include <core/uint256.hpp>
#include <core/address_utils.hpp>                   // core::address_to_script (R1 KAT)

#include <array>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

using namespace dash::coin;

namespace {

// Hex-encode a plaintext string (to build RPC-style DataHex).
std::string to_hex(const std::string& s) {
    static const char* H = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() * 2);
    for (unsigned char c : s) { out.push_back(H[c >> 4]); out.push_back(H[c & 0xf]); }
    return out;
}

// RPC-displayed hash hex (big-endian display) -> internal uint256 bytes.
uint256 uint256_from_rpc_hex(const std::string& hex) {
    uint256 h;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    };
    for (size_t i = 0; i < 32 && i * 2 + 1 < hex.size(); ++i) {
        int hi = nib(hex[i * 2]), lo = nib(hex[i * 2 + 1]);
        h.data()[31 - i] = static_cast<unsigned char>((hi << 4) | lo);
    }
    return h;
}

std::vector<uint8_t> plain_bytes(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

// Real from-wire scripts (see file header).
const std::vector<uint8_t> kScriptYeRZ = {
    0x76,0xa9,0x14,0xc6,0x9a,0x0b,0xda,0x7d,0xaa,0xae,0x48,0x1b,0xe8,
    0xde,0xf9,0x5e,0x5f,0x34,0x7a,0x1d,0x00,0xa4,0xb4,0x88,0xac};
const std::vector<uint8_t> kScriptYcn2 = {
    0x76,0xa9,0x14,0xb4,0x89,0x11,0x58,0x51,0xca,0x07,0xa2,0x6a,0x5a,
    0xd8,0xba,0xc3,0xce,0xc3,0xc7,0xdb,0xeb,0xd8,0x31,0x88,0xac};
// P2SH script over the same hash160 as yeRZ… — dashd-confirmed byte-exact:
// validateaddress 8xXa3NUojYA423boXJFnBx7CfjySQL7BRX (testnet, ver 19).
const std::vector<uint8_t> kScriptP2Sh = {
    0xa9,0x14,0xc6,0x9a,0x0b,0xda,0x7d,0xaa,0xae,0x48,0x1b,0xe8,
    0xde,0xf9,0x5e,0x5f,0x34,0x7a,0x1d,0x00,0xa4,0xb4,0x87};

// Base58check forms of hash160 c69a0bda7daaae481be8def95e5f347a1d00a4b4 under
// the version bytes of every supported coin family (checksums verified):
const char* kDashP2ShMain   = "7kWm63awbzmRZkBYT3FpjaHqnECcBZXEwT";  // ver 0x10
const char* kDashP2ShTest   = "8xXa3NUojYA423boXJFnBx7CfjySQL7BRX";  // ver 0x13
const char* kDashP2PkhMain  = "XtnxAZUECpZzdkYjvDEwq6d3YVfCszttB2";  // ver 0x4c
const char* kLtcP2Sh        = "MS1GZjijk8XDNUvVHJafDqYbBNxgRVUr9z";  // ver 0x32
const char* kLtcP2Pkh       = "LdL4bX8AKmbTjceKETv2Fb11vNSnzPBnaJ";  // ver 0x30
const char* kDogeP2Sh       = "AAYNzhNfs5YgUM24bZFjeKvZZFkGU4X5gJ";  // ver 0x16
const char* kBtcP2Sh        = "3Ko8FrJmo1fnZyebBRbKQCJBrgNELkTuaS";  // ver 0x05

// A syntactically-valid proposal hash (64 hex chars) for trigger JSON.
const char* kPropHash =
    "38e7621be9ca265288095a324dc185b6ba739fe3846858e3133f775c12a91306";

uint256 hash_of(uint64_t n) {
    uint256 h;
    h.data()[0] = static_cast<unsigned char>(n & 0xff);
    h.data()[1] = static_cast<unsigned char>((n >> 8) & 0xff);
    return h;
}

// Weight fn granting every outpoint key regular (1x) weight — the KAT stand-in
// for a wired membership seam (production default is UNSET => weight 0).
int weight_all_regular(const std::string&) { return DASH_VOTE_WEIGHT_REGULAR; }

std::string trigger_json(int height, const std::string& addrs,
                         const std::string& amts, const std::string& props) {
    return std::string("{\"event_block_height\":") + std::to_string(height) +
           ",\"payment_addresses\":\"" + addrs + "\",\"payment_amounts\":\"" +
           amts + "\",\"proposal_hashes\":\"" + props + "\",\"type\":2}";
}

} // namespace

// ── 1. ParsePaymentSchedule (single payee, from-wire script) ────────────────
TEST(DashSuperblock, ParseSinglePayeeMatchesWireScript) {
    const std::string json = trigger_json(
        1519824, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "5.00000000", kPropHash);
    auto trig = parse_superblock_trigger(json, hash_of(1), /*testnet=*/true);
    ASSERT_TRUE(trig.has_value());
    EXPECT_EQ(trig->event_block_height, 1519824);
    ASSERT_EQ(trig->payments.size(), 1u);
    EXPECT_EQ(trig->payments[0].script, kScriptYeRZ);        // byte-exact vs dashd
    EXPECT_EQ(trig->payments[0].amount, 500'000'000LL);      // 5 DASH
}

// ── 1b. Multi-payee ordered schedule ────────────────────────────────────────
TEST(DashSuperblock, ParseMultiPayeeOrdered) {
    const std::string json = trigger_json(
        1519824,
        "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A|ycn2gNExGVmcwJALr4PciWqWuN1DEsUBEN",
        "1.11626384|0.59531072",
        std::string(kPropHash) + "|" + kPropHash);
    auto trig = parse_superblock_trigger(json, hash_of(2), /*testnet=*/true);
    ASSERT_TRUE(trig.has_value());
    ASSERT_EQ(trig->payments.size(), 2u);
    EXPECT_EQ(trig->payments[0].script, kScriptYeRZ);
    EXPECT_EQ(trig->payments[0].amount, 111'626'384LL);
    EXPECT_EQ(trig->payments[1].script, kScriptYcn2);
    EXPECT_EQ(trig->payments[1].amount, 59'531'072LL);
    EXPECT_EQ(trig->total_amount(), 171'157'456LL);
}

// ── 1c. P2SH payees (R1) — the mainnet treasury-multisig class ──────────────
TEST(DashSuperblock, ParseP2ShPayeeByteExact) {
    // Testnet '8…' P2SH — script dashd-confirmed via validateaddress.
    {
        const std::string json =
            trigger_json(1519824, kDashP2ShTest, "5.0", kPropHash);
        auto trig = parse_superblock_trigger(json, hash_of(3), /*testnet=*/true);
        ASSERT_TRUE(trig.has_value());
        ASSERT_EQ(trig->payments.size(), 1u);
        EXPECT_EQ(trig->payments[0].script, kScriptP2Sh);    // a914…87, NOT 76a9…88ac
    }
    // Mainnet '7…' P2SH (same hash160) under the mainnet chain.
    {
        const std::string json =
            trigger_json(2128896, kDashP2ShMain, "5.0", kPropHash);
        auto trig = parse_superblock_trigger(json, hash_of(4), /*testnet=*/false);
        ASSERT_TRUE(trig.has_value());
        ASSERT_EQ(trig->payments.size(), 1u);
        EXPECT_EQ(trig->payments[0].script, kScriptP2Sh);
    }
    // Mainnet 'X…' P2PKH under the mainnet chain -> P2PKH script.
    {
        const std::string json =
            trigger_json(2128896, kDashP2PkhMain, "5.0", kPropHash);
        auto trig = parse_superblock_trigger(json, hash_of(5), /*testnet=*/false);
        ASSERT_TRUE(trig.has_value());
        EXPECT_EQ(trig->payments[0].script, kScriptYeRZ);    // same h160 => same P2PKH
    }
}

// ── 1d. CHAIN-STRICT rejection (dashd DecodeDestination parity) ─────────────
TEST(DashSuperblock, ChainStrictRejectsWrongChainAddresses) {
    // Mainnet '7…' on testnet: dashd-confirmed "Invalid prefix" => trigger fails.
    EXPECT_FALSE(parse_superblock_trigger(
        trigger_json(1519824, kDashP2ShMain, "5.0", kPropHash),
        hash_of(6), /*testnet=*/true).has_value());
    // Testnet 'y…' P2PKH on mainnet: reject.
    EXPECT_FALSE(parse_superblock_trigger(
        trigger_json(2128896, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "5.0", kPropHash),
        hash_of(7), /*testnet=*/false).has_value());
    // Testnet '8…' P2SH on mainnet: reject.
    EXPECT_FALSE(parse_superblock_trigger(
        trigger_json(2128896, kDashP2ShTest, "5.0", kPropHash),
        hash_of(8), /*testnet=*/false).has_value());
    // Another coin's base58 (LTC 'M…' P2SH) on either chain: reject.
    EXPECT_FALSE(parse_superblock_trigger(
        trigger_json(2128896, kLtcP2Sh, "5.0", kPropHash),
        hash_of(9), /*testnet=*/false).has_value());
    // bech32 (no DASH concept): reject.
    EXPECT_FALSE(parse_superblock_trigger(
        trigger_json(2128896, "bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqs2907q", "5.0",
                     kPropHash),
        hash_of(10), /*testnet=*/false).has_value());
}

// ── 2. R1 shared-core regression: core::address_to_script DASH P2SH ─────────
// Before the fix, DASH P2SH versions 0x10/0x13 fell through the core P2SH
// whitelist to "p2pkh" and produced 76a914<scripthash>88ac — a scriptPubKey
// dashd rejects at a superblock height (bad superblock payee => lost block).
TEST(DashSuperblock, CoreAddressToScriptHandlesDashP2Sh) {
    auto expect_script = [](const char* addr, const std::vector<uint8_t>& want) {
        auto got = ::core::address_to_script(addr);
        ASSERT_EQ(got.size(), want.size()) << addr;
        EXPECT_TRUE(std::equal(want.begin(), want.end(), got.begin())) << addr;
    };
    const std::vector<uint8_t> p2pkh = kScriptYeRZ;   // 76a914<h160>88ac
    const std::vector<uint8_t> p2sh  = kScriptP2Sh;   // a914<h160>87
    // DASH P2SH — the fix under test (mainnet 0x10 + testnet 0x13).
    expect_script(kDashP2ShMain, p2sh);
    expect_script(kDashP2ShTest, p2sh);
    // Cross-coin non-collision: every other supported coin's version byte
    // must keep decoding EXACTLY as before (same hash160 pinned throughout).
    expect_script(kDashP2PkhMain, p2pkh);  // DASH mainnet P2PKH 0x4c
    expect_script(kLtcP2Sh,  p2sh);        // LTC  mainnet P2SH  0x32
    expect_script(kLtcP2Pkh, p2pkh);       // LTC  mainnet P2PKH 0x30
    expect_script(kDogeP2Sh, p2sh);        // DOGE mainnet P2SH  0x16
    expect_script(kBtcP2Sh,  p2sh);        // BTC  mainnet P2SH  0x05
    expect_script("yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", p2pkh); // DASH testnet P2PKH 0x8c
}

// ── 3. govobject_hash — dashcore Governance::Object::GetHash (R2) ───────────
// Byte-exact against two FROM-WIRE testnet governance objects (`gobject list
// all`, dashd @192.168.86.52). Proposals carry hashParent=0, revision=1,
// time=CreationTime, a default masternodeOutpoint (null txid, index
// 0xffffffff) and an empty vchSig — every preimage component except vchData
// content is exercised, including the legacy dummy bytes and the
// HexStr(vchData) string layer.
TEST(DashSuperblock, GovObjectHashMatchesDashd) {
    const uint256 null_txid;   // default outpoint hash
    // Object 1: 4fe428f7… time 1784231522. vchData = the RPC DataString bytes
    // (the wire's plaintext; RPC DataHex is hex OF these bytes).
    {
        const std::string plain_json =
            "{\"name\":\"infraclaw-delete-test-20260716\","
            "\"url\":\"https://www.dash.org\","
            "\"payment_address\":\"yayNmZ5cFj14wPdWeG4DWu7zrnsVuF3XJC\","
            "\"payment_amount\":1,\"start_epoch\":1784231522,"
            "\"end_epoch\":1784836322,\"type\":1}";
        auto h = govobject_hash(uint256(), 1, 1784231522, plain_bytes(plain_json),
                                null_txid, 0xffffffffu, {});
        EXPECT_EQ(h.GetHex(),
            "4fe428f7b538ce0b3c08caf187894afcd7c867877495d0b28872c9f9e7e4140f");
    }
    // Object 2: c6f5059c… time 1748276768.
    {
        const std::string plain_json =
            "{\"end_epoch\":1800847498,\"name\":\"testing\","
            "\"payment_address\":\"yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A\","
            "\"payment_amount\":20,\"start_epoch\":1749337898,\"type\":1,"
            "\"url\":\"https://secondarytesting.com\"}";
        auto h = govobject_hash(uint256(), 1, 1748276768, plain_bytes(plain_json),
                                null_txid, 0xffffffffu, {});
        EXPECT_EQ(h.GetHex(),
            "c6f5059ca0055fb327a6a0b15b9dd80c64b8c0956c1621061b294f8b93edab7f");
    }
}

// ── 3b. govvote_identity_hash — dashcore CGovernanceVote::GetHash ───────────
// Byte-exact against two FROM-WIRE testnet votes (`gobject getcurrentvotes
// c6f5059c…`): the RPC map key IS the vote identity hash.
TEST(DashSuperblock, GovVoteIdentityHashMatchesDashd) {
    const uint256 parent = uint256_from_rpc_hex(
        "c6f5059ca0055fb327a6a0b15b9dd80c64b8c0956c1621061b294f8b93edab7f");
    {
        const uint256 outpoint_txid = uint256_from_rpc_hex(
            "3efc16d756edba48884ae59974ea4496244ed6433fef111adf4b7496e23d6673");
        auto h = govvote_identity_hash(outpoint_txid, 0, parent,
                                       VOTE_OUTCOME_YES, VOTE_SIGNAL_FUNDING,
                                       1760356129);
        EXPECT_EQ(h.GetHex(),
            "10937cb513fbe8317b739ae00081b506cb41b580d6f2313057add15efce329df");
    }
    {
        const uint256 outpoint_txid = uint256_from_rpc_hex(
            "4ee3ff5074723d995f4cb957a954587c6c637a42655ada8f4054037b28d1e7a8");
        auto h = govvote_identity_hash(outpoint_txid, 18, parent,
                                       VOTE_OUTCOME_YES, VOTE_SIGNAL_FUNDING,
                                       1748357340);
        EXPECT_EQ(h.GetHex(),
            "6b8c21da906ecd08926ccfbd761a5a44e652ed2d08e1423a49e03fd944e0a62b");
    }
}

// ── 3c. govvote_signature_hash — structural pin (R3 digest) ─────────────────
// The BLS signing digest = the vote serialization minus vchSig (outcome BEFORE
// signal, NO legacy dummies). Every field encoding is already proven by the
// identity-hash KAT above (same encoders); this pins the field ORDER so a
// silent swap breaks the build. End-to-end BLS verification against a
// from-wire vote + operator-key pair is the gated follow-up (the verifier
// seam stays UNSET until then).
TEST(DashSuperblock, GovVoteSignatureHashPinned) {
    const uint256 parent = uint256_from_rpc_hex(
        "c6f5059ca0055fb327a6a0b15b9dd80c64b8c0956c1621061b294f8b93edab7f");
    const uint256 outpoint_txid = uint256_from_rpc_hex(
        "3efc16d756edba48884ae59974ea4496244ed6433fef111adf4b7496e23d6673");
    auto h = govvote_signature_hash(outpoint_txid, 0, parent,
                                    VOTE_OUTCOME_YES, VOTE_SIGNAL_FUNDING,
                                    1760356129);
    EXPECT_EQ(h.GetHex(),
        "3d4eeb64f79150a5007e54cae3f2bd3c3c55e850a31e04bc2c54eabbd43e49f2");
    // And it must differ from the identity hash (different preimages).
    auto id = govvote_identity_hash(outpoint_txid, 0, parent,
                                    VOTE_OUTCOME_YES, VOTE_SIGNAL_FUNDING,
                                    1760356129);
    EXPECT_NE(h, id);
}

// ── 2b. vchData hex round-trip (RPC DataHex vector helper) ──────────────────
TEST(DashSuperblock, GovDataHexRoundTrip) {
    const std::string json = trigger_json(
        1519824, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "5.00000000", kPropHash);
    auto plain = govdata_hex_to_plain(to_hex(json));
    ASSERT_TRUE(plain.has_value());
    EXPECT_EQ(*plain, json);
    auto trig = parse_superblock_trigger(*plain, hash_of(11), /*testnet=*/true);
    ASSERT_TRUE(trig.has_value());
    EXPECT_EQ(trig->payments[0].script, kScriptYeRZ);
}

// ── 4. superblock_budget == dashd getsuperblockbudget ───────────────────────
TEST(DashSuperblock, BudgetMatchesDashd) {
    // Testnet: getsuperblockbudget 1519824 == 14.28625704 DASH, cycle 24.
    EXPECT_EQ(superblock_budget(1519824, DASH_SUPERBLOCK_CYCLE_TESTNET),
              1'428'625'704LL);
    // Mainnet cycle 16616: a large but well-defined value; assert positive and
    // formula-stable (a from-daemon mainnet pin is a soak-scope item).
    EXPECT_GT(superblock_budget(2'128'896, DASH_SUPERBLOCK_CYCLE_MAINNET), 0);
}

// ── 5. GetBestSuperblock + FAIL-CLOSED ladder (R4 tally semantics) ──────────
TEST(DashSuperblock, FailClosedUntilFundingThreshold) {
    GovernanceStore store;
    store.set_funding_threshold(17);   // dashd getgovernanceinfo.fundingthreshold

    const std::string json = trigger_json(
        1519824, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "5.00000000", kPropHash);
    auto trig = parse_superblock_trigger(json, hash_of(20), /*testnet=*/true);
    ASSERT_TRUE(trig.has_value());
    ASSERT_TRUE(store.add_trigger(*trig));

    const int64_t budget = superblock_budget(1519824, DASH_SUPERBLOCK_CYCLE_TESTNET);

    // Weight/membership seam UNSET (production default): even a flood of
    // "verified" votes counts 0 -> FAIL CLOSED.
    for (int i = 0; i < 40; ++i)
        store.add_verified_funding_vote(hash_of(20), "mn-" + std::to_string(i),
                                        VOTE_OUTCOME_YES, 1000 + i);
    EXPECT_EQ(store.absolute_yes_count(hash_of(20)), 0);
    EXPECT_FALSE(get_superblock_payments(store, 1519824, budget).has_value());

    // Seam wired (all-regular weights): 40 yes-votes now tally.
    store.set_vote_weight_fn(weight_all_regular);
    EXPECT_EQ(store.absolute_yes_count(hash_of(20)), 40);
    auto pay = get_superblock_payments(store, 1519824, budget);
    ASSERT_TRUE(pay.has_value());
    ASSERT_EQ(pay->size(), 1u);
    EXPECT_EQ((*pay)[0].script, kScriptYeRZ);
    EXPECT_EQ((*pay)[0].amount, 500'000'000LL);

    // Fresh store: walk the threshold boundary exactly.
    GovernanceStore s2;
    s2.set_funding_threshold(17);
    s2.set_vote_weight_fn(weight_all_regular);
    ASSERT_TRUE(s2.add_trigger(*trig));
    for (int i = 0; i < 16; ++i)
        s2.add_verified_funding_vote(hash_of(20), "mn-" + std::to_string(i),
                                     VOTE_OUTCOME_YES, 1000 + i);
    EXPECT_EQ(s2.absolute_yes_count(hash_of(20)), 16);
    EXPECT_FALSE(get_superblock_payments(s2, 1519824, budget).has_value());
    s2.add_verified_funding_vote(hash_of(20), "mn-16", VOTE_OUTCOME_YES, 2000);
    EXPECT_EQ(s2.absolute_yes_count(hash_of(20)), 17);
    EXPECT_TRUE(get_superblock_payments(s2, 1519824, budget).has_value());
    // A NO vote drops the absolute-yes tally back below threshold -> refuse.
    s2.add_verified_funding_vote(hash_of(20), "mn-no", VOTE_OUTCOME_NO, 3000);
    EXPECT_EQ(s2.absolute_yes_count(hash_of(20)), 16);
    EXPECT_FALSE(get_superblock_payments(s2, 1519824, budget).has_value());
}

// ── 5b. EvoNode 4x weight + membership-at-tally (R4) ────────────────────────
TEST(DashSuperblock, WeightedTallyEvoAndMembership) {
    GovernanceStore store;
    store.set_funding_threshold(5);
    const std::string json = trigger_json(
        1519824, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "5.0", kPropHash);
    auto trig = parse_superblock_trigger(json, hash_of(21), /*testnet=*/true);
    ASSERT_TRUE(store.add_trigger(*trig));
    store.add_verified_funding_vote(hash_of(21), "evo-1", VOTE_OUTCOME_YES, 1);
    store.add_verified_funding_vote(hash_of(21), "reg-1", VOTE_OUTCOME_YES, 2);

    // 1 EvoNode (4x) + 1 regular (1x) = 5 >= threshold 5.
    bool evo_in_set = true;
    store.set_vote_weight_fn([&evo_in_set](const std::string& k) {
        if (k == "evo-1") return evo_in_set ? DASH_VOTE_WEIGHT_EVO : 0;
        return DASH_VOTE_WEIGHT_REGULAR;
    });
    EXPECT_EQ(store.absolute_yes_count(hash_of(21)), 5);
    EXPECT_TRUE(store.get_best_superblock(1519824).has_value());

    // The EvoNode leaves the valid set: its vote no longer counts (dashcore
    // membership-at-tally) -> 1 < 5 -> refuse.
    evo_in_set = false;
    EXPECT_EQ(store.absolute_yes_count(hash_of(21)), 1);
    EXPECT_FALSE(store.get_best_superblock(1519824).has_value());
}

// ── 5c. Threshold formula (R4) — dashcore UpdateSentinelVariables ───────────
TEST(DashSuperblock, FundingThresholdFormula) {
    // Live testnet posture: fundingthreshold 17 == weighted/10 with minQuorum 1.
    EXPECT_EQ(governance_funding_threshold(170, DASH_GOV_MIN_QUORUM_TESTNET), 17);
    EXPECT_EQ(governance_funding_threshold(179, DASH_GOV_MIN_QUORUM_TESTNET), 17);
    // Mainnet min-quorum floor: a tiny list still needs 10 weighted yes.
    EXPECT_EQ(governance_funding_threshold(50, DASH_GOV_MIN_QUORUM_MAINNET), 10);
    EXPECT_EQ(governance_funding_threshold(5000, DASH_GOV_MIN_QUORUM_MAINNET), 500);
    // Unknown inputs => 0 => fail closed (get_best_superblock refuses on 0).
    EXPECT_EQ(governance_funding_threshold(0, DASH_GOV_MIN_QUORUM_MAINNET), 0);
    EXPECT_EQ(governance_funding_threshold(-1, DASH_GOV_MIN_QUORUM_MAINNET), 0);
    EXPECT_EQ(governance_funding_threshold(100, 0), 0);  // gov params never set
}

// ── 5d. Unknown threshold (0) always fails closed ───────────────────────────
TEST(DashSuperblock, UnknownThresholdFailsClosed) {
    GovernanceStore store;   // threshold defaults to 0 => unknown
    store.set_vote_weight_fn(weight_all_regular);
    const std::string json = trigger_json(
        1519824, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "5.0", kPropHash);
    auto trig = parse_superblock_trigger(json, hash_of(22), /*testnet=*/true);
    ASSERT_TRUE(trig.has_value());
    ASSERT_TRUE(store.add_trigger(*trig));
    for (int i = 0; i < 100; ++i)
        store.add_verified_funding_vote(hash_of(22), "mn-" + std::to_string(i),
                                        VOTE_OUTCOME_YES, i);
    EXPECT_FALSE(store.get_best_superblock(1519824).has_value());
}

// ── 5e. Over-budget trigger rejected ────────────────────────────────────────
TEST(DashSuperblock, OverBudgetRejected) {
    GovernanceStore store;
    store.set_funding_threshold(1);
    store.set_vote_weight_fn(weight_all_regular);
    const std::string json = trigger_json(
        1519824, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "1000.0", kPropHash);
    auto trig = parse_superblock_trigger(json, hash_of(23), /*testnet=*/true);
    ASSERT_TRUE(trig.has_value());
    ASSERT_TRUE(store.add_trigger(*trig));
    store.add_verified_funding_vote(hash_of(23), "mn-0", VOTE_OUTCOME_YES, 1);
    const int64_t budget = superblock_budget(1519824, DASH_SUPERBLOCK_CYCLE_TESTNET);
    EXPECT_FALSE(get_superblock_payments(store, 1519824, budget).has_value());
}

// ── 5e2. The schedule total against the budget ─────────────────────────────
TEST(DashSuperblock, ScheduleTotalBoundedByBudget) {
    const int64_t budget = superblock_budget(1519824, DASH_SUPERBLOCK_CYCLE_TESTNET);
    ASSERT_EQ(budget, 1'428'625'704LL);   // 14.28625704 DASH
    auto paid = [&](uint64_t id, const char* amts) {
        GovernanceStore store;
        store.set_funding_threshold(1);
        store.set_vote_weight_fn(weight_all_regular);
        const std::string addr = "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A";
        auto trig = parse_superblock_trigger(
            trigger_json(1519824, addr + "|" + addr, amts,
                         std::string(kPropHash) + "|" + kPropHash),
            hash_of(id), /*testnet=*/true);
        EXPECT_TRUE(trig.has_value()) << amts;
        if (!trig) return false;
        EXPECT_TRUE(store.add_trigger(*trig));
        store.add_verified_funding_vote(hash_of(id), "mn-0", VOTE_OUTCOME_YES, 1);
        return get_superblock_payments(store, 1519824, budget).has_value();
    };
    EXPECT_TRUE(paid(31, "10.00000000|4.28625704")) << "a total exactly at the budget is paid";
    EXPECT_FALSE(paid(32, "10.00000000|4.28625705")) << "one duff over the budget is refused";
    EXPECT_FALSE(paid(33, "14.28625705|0.00000001")) << "the first entry alone over the budget is refused";
}

// ── 5e3. A trigger's total amount ────────────────────────────────────────────
TEST(DashSuperblock, TriggerTotalAmountIsBounded) {
    GovernanceTrigger t;
    const std::vector<uint8_t> s = kScriptYeRZ;
    t.payments = {{s, 7}, {s, 8}};
    EXPECT_EQ(t.total_amount(), 15);
    const int64_t max = std::numeric_limits<int64_t>::max();
    t.payments = {{s, max - 5}, {s, 5}};
    EXPECT_EQ(t.total_amount(), max);
    t.payments = {{s, max - 5}, {s, 10}};
    EXPECT_EQ(t.total_amount(), max);
    t.payments = {{s, max}, {s, 1}, {s, 1}};
    EXPECT_EQ(t.total_amount(), max);
}

// ── 5f. Highest-yes trigger wins among competitors ──────────────────────────
TEST(DashSuperblock, BestSuperblockPicksHighestYes) {
    GovernanceStore store;
    store.set_funding_threshold(2);
    store.set_vote_weight_fn(weight_all_regular);
    auto mk = [&](uint64_t id, const char* amt, int yes) {
        auto t = parse_superblock_trigger(
            trigger_json(1519824, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", amt,
                         kPropHash),
            hash_of(id), /*testnet=*/true);
        ASSERT_TRUE(t.has_value());
        ASSERT_TRUE(store.add_trigger(*t));
        for (int i = 0; i < yes; ++i)
            store.add_verified_funding_vote(hash_of(id),
                                            "mn-" + std::to_string(id * 100 + i),
                                            VOTE_OUTCOME_YES, i);
    };
    mk(30, "1.0", 3);
    mk(31, "2.0", 9);   // most yes -> winner
    mk(32, "3.0", 5);
    auto best = store.get_best_superblock(1519824);
    ASSERT_TRUE(best.has_value());
    EXPECT_EQ(best->object_hash, hash_of(31));
    EXPECT_EQ(best->payments[0].amount, 200'000'000LL);
}

// ── 5g. Trigger store is bounded (F2) ───────────────────────────────────────
TEST(DashSuperblock, TriggerStoreBounded) {
    GovernanceStore store;
    GovernanceTrigger t;
    t.event_block_height = 1519824;
    t.payments.push_back({kScriptYeRZ, 1});
    for (size_t i = 0; i < GovernanceStore::MAX_TRIGGERS; ++i) {
        t.object_hash = hash_of(1000 + i);
        EXPECT_TRUE(store.add_trigger(t));
    }
    t.object_hash = hash_of(5000);
    EXPECT_FALSE(store.add_trigger(t)) << "store must reject past the bound";
    EXPECT_EQ(store.trigger_count(), GovernanceStore::MAX_TRIGGERS);
    // Re-adding a KNOWN hash is still fine (idempotent update, no growth).
    t.object_hash = hash_of(1000);
    EXPECT_TRUE(store.add_trigger(t));
    EXPECT_EQ(store.trigger_count(), GovernanceStore::MAX_TRIGGERS);
    // prune_executed frees the cycle.
    store.prune_executed(1519824);
    EXPECT_EQ(store.trigger_count(), 0u);
}

// ── 6. Malformed trigger inputs fail closed (dashd-reject parity) ───────────
TEST(DashSuperblock, MalformedFailsClosed) {
    const bool tn = true;
    // not a trigger (type 1 = proposal)
    EXPECT_FALSE(parse_superblock_trigger(
        R"({"event_block_height":1,"payment_addresses":"yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A","payment_amounts":"1.0","proposal_hashes":")"
            + std::string(kPropHash) + R"(","type":1})",
        hash_of(40), tn).has_value());
    // type MISSING (dashd: obj["type"].getInt() throws)
    EXPECT_FALSE(parse_superblock_trigger(
        R"({"event_block_height":1,"payment_addresses":"yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A","payment_amounts":"1.0","proposal_hashes":")"
            + std::string(kPropHash) + R"("})",
        hash_of(41), tn).has_value());
    // proposal_hashes MISSING (dashd: get_str() throws)
    EXPECT_FALSE(parse_superblock_trigger(
        R"({"event_block_height":1,"payment_addresses":"yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A","payment_amounts":"1.0","type":2})",
        hash_of(42), tn).has_value());
    // proposal_hashes count mismatch
    EXPECT_FALSE(parse_superblock_trigger(
        trigger_json(1, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "1.0",
                     std::string(kPropHash) + "|" + kPropHash),
        hash_of(43), tn).has_value());
    // proposal hash not a valid uint256 hex ("abc" — a trigger dashd REJECTS)
    EXPECT_FALSE(parse_superblock_trigger(
        trigger_json(1, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "1.0", "abc"),
        hash_of(44), tn).has_value());
    // address/amount count mismatch
    EXPECT_FALSE(parse_superblock_trigger(
        trigger_json(1,
            "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A|ycn2gNExGVmcwJALr4PciWqWuN1DEsUBEN",
            "1.0", kPropHash),
        hash_of(45), tn).has_value());
    // bad address
    EXPECT_FALSE(parse_superblock_trigger(
        trigger_json(1, "not_an_address", "1.0", kPropHash),
        hash_of(46), tn).has_value());
    // missing event_block_height
    EXPECT_FALSE(parse_superblock_trigger(
        R"({"payment_addresses":"yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A","payment_amounts":"1.0","proposal_hashes":")"
            + std::string(kPropHash) + R"(","type":2})",
        hash_of(47), tn).has_value());
    // event_block_height as a STRING (dashd getInt<int> throws on strings)
    EXPECT_FALSE(parse_superblock_trigger(
        R"({"event_block_height":"1519824","payment_addresses":"yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A","payment_amounts":"1.0","proposal_hashes":")"
            + std::string(kPropHash) + R"(","type":2})",
        hash_of(48), tn).has_value());
    // legacy nested-array form: REJECTED outright (dead format, fail closed)
    EXPECT_FALSE(parse_superblock_trigger(
        R"([["trigger",{"event_block_height":1519824,"payment_addresses":"yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A","payment_amounts":"1.0","proposal_hashes":")"
            + std::string(kPropHash) + R"(","type":2}]])",
        hash_of(49), tn).has_value());
    // zero amount ("0" parses in dashd's grammar but a zero payment is refused)
    EXPECT_FALSE(parse_superblock_trigger(
        trigger_json(1, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "0", kPropHash),
        hash_of(50), tn).has_value());
    // non-JSON
    EXPECT_FALSE(parse_superblock_trigger("not json at all", hash_of(51), tn)
                     .has_value());
    // odd-length hex (RPC DataHex helper)
    EXPECT_FALSE(govdata_hex_to_plain("abc").has_value());
}

// ── 6b. ParsePaymentAmount grammar — dashcore-exact (parser hardening) ──────
TEST(DashSuperblock, PaymentAmountGrammar) {
    // Accepted by dashd's grammar:
    EXPECT_EQ(parse_payment_amount("1").value(), 100'000'000LL);
    EXPECT_EQ(parse_payment_amount("1.0").value(), 100'000'000LL);
    EXPECT_EQ(parse_payment_amount("0.5").value(), 50'000'000LL);
    EXPECT_EQ(parse_payment_amount("0.00000001").value(), 1LL);
    EXPECT_EQ(parse_payment_amount("14.28625704").value(), 1'428'625'704LL);
    EXPECT_EQ(parse_payment_amount("21000000").value(), DASH_MAX_MONEY);
    EXPECT_EQ(parse_payment_amount("0").value(), 0LL);  // parses; trigger rejects 0
    // Rejected by dashd (ParsePaymentAmount / ParseFixedPoint):
    EXPECT_FALSE(parse_payment_amount("").has_value());
    EXPECT_FALSE(parse_payment_amount("+5.0").has_value());   // '+' not in charset
    EXPECT_FALSE(parse_payment_amount("-1.0").has_value());   // '-' not in charset
    EXPECT_FALSE(parse_payment_amount(".5").has_value());     // leading '.'
    EXPECT_FALSE(parse_payment_amount("5.").has_value());     // no digits after '.'
    EXPECT_FALSE(parse_payment_amount("007").has_value());    // leading zeros
    EXPECT_FALSE(parse_payment_amount("01.0").has_value());   // leading zero
    EXPECT_FALSE(parse_payment_amount("1.234567890").has_value()); // 9 frac digits
    EXPECT_FALSE(parse_payment_amount("1.2.3").has_value());  // two dots
    EXPECT_FALSE(parse_payment_amount("1e8").has_value());    // exponent
    EXPECT_FALSE(parse_payment_amount("1 0").has_value());    // space
    EXPECT_FALSE(parse_payment_amount("21000001").has_value());     // > MoneyRange
    EXPECT_FALSE(parse_payment_amount("123456789012345678901").has_value()); // >20 chars
    EXPECT_FALSE(parse_payment_amount("abc").has_value());
}

// ── 7. build_embedded_workdata emits superblock outputs + bumps value ───────
TEST(DashSuperblock, TemplateEmitsSuperblockOutputs) {
    MnStateMachine mn;   // empty MN set (no MN payee) — isolates the superblock path
    Mempool mp;

    const uint32_t next_h = 1519824;
    // Baseline (no superblock schedule): capture coinbase value.
    DashWorkData base = build_embedded_workdata(
        next_h - 1, uint256::ZERO, mn, mp,
        /*bits*/0x1e0ffff0, /*mtp*/1'700'000'000u,
        /*addr_ver*/140, /*addr_p2sh*/19,
        /*curtime*/1'700'000'100u, /*version*/0x20000000u,
        /*underfill*/nullptr, /*sml*/nullptr, /*qmgr*/nullptr,
        /*bestcl_h*/0, k_zero_cl_sig, /*credit_pool*/0,
        /*qc_commitments*/nullptr, /*quorum_root_override*/nullptr,
        DASH_MN_RR_HEIGHT_TESTNET, /*superblock_payments*/nullptr);

    // Funded superblock: one payee of 5 DASH.
    std::vector<SuperblockPayment> sched = {{kScriptYeRZ, 500'000'000LL}};
    DashWorkData sb = build_embedded_workdata(
        next_h - 1, uint256::ZERO, mn, mp,
        0x1e0ffff0, 1'700'000'000u, 140, 19,
        1'700'000'100u, 0x20000000u,
        nullptr, nullptr, nullptr, 0, k_zero_cl_sig, 0,
        /*qc_commitments*/nullptr, /*quorum_root_override*/nullptr,
        DASH_MN_RR_HEIGHT_TESTNET, &sched);

    // Coinbase value augmented by exactly the superblock total.
    EXPECT_EQ(sb.m_coinbase_value, base.m_coinbase_value + 500'000'000ULL);
    // The superblock payee output is present (base58 form of yeRZ...).
    bool found = false;
    for (const auto& pp : sb.m_packed_payments)
        if (pp.amount == 500'000'000ULL &&
            pp.payee == "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A")
            found = true;
    EXPECT_TRUE(found);
    // And it is an ADDED output vs baseline.
    EXPECT_EQ(sb.m_packed_payments.size(), base.m_packed_payments.size() + 1);
}

// ═══════════════════════════════════════════════════════════════════════════
// HISTORICAL BYTE-PARITY (the acceptance gate) — MAINNET superblock 2525632.
//
// Ground truth (Mauritius oracle dashd 192.168.86.165:9998, verbosity-2
// getblock 0000000000000017221e577f37bb5d47a54b403e34ea1c5655e0cdf45b7328a1):
// the on-chain coinbase txid 79030312ea976c901fa5e0d223ff1edecf71649b7f3e7f8e10f0c356f60ce3e1
// pays vout[0]=miner, vout[1]=OP_RETURN(platform), vout[2]=MN, and
// vout[3..16]= the 14 governance/treasury outputs of the funded superblock.
// This KAT reconstructs the winning trigger's payment schedule from that
// on-chain payee set (faithful because dashd validates a superblock coinbase
// against exactly ParsePaymentSchedule(vchData), and address->script is
// deterministic — the winning-trigger gobject itself is cycle-ephemeral and
// long since erased network-wide), feeds it through the daemonless pipeline
// parse_superblock_trigger -> GovernanceStore -> get_superblock_payments ->
// build_embedded_workdata, and asserts the produced superblock coinbase
// outputs are BYTE-IDENTICAL to the real vout[3..16] slice: same scripts,
// same amounts, same ORDER (including the duplicate P2SH 7mUyau75… at
// positions 4 and 12), same 20% treasury total (6817 DASH), under the
// getsuperblockbudget cap (6828.26378160 DASH).
// ═══════════════════════════════════════════════════════════════════════════
namespace {

// hex scriptPubKey -> raw bytes (the coinbase-serialized script form).
std::vector<uint8_t> hb(const std::string& hex) {
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    };
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
    return out;
}

// The 14 governance outputs of superblock 2525632 in ON-CHAIN ORDER:
//   {mainnet payee address, DASH-amount string, on-chain scriptPubKey hex,
//    duffs}. Note the SAME P2SH payee (7mUyau75…) appears at index 3 and 11.
struct SbVec { const char* addr; const char* amt; const char* spk; int64_t duffs; };
const std::vector<SbVec> kSb2525632 = {
    {"XoLMVTXpDWvLe4yKcj989nZ2vddE2zJQ6q","60",   "76a9148ab9a867903e835e86d0e4f417d968c5c78fa7ba88ac",  6000000000LL},
    {"XgNfgrEB9n6uCY9Pi1hb2foimxPdtiZ4Z2","350",  "76a9143e60cc82015c846a4ff43fc80e587850dd248e8d88ac", 35000000000LL},
    {"Xebhp13RsUPU8sqzAPiurHUh1kGCJ7zabs","200",  "76a9142ae7ba2caf2a0578aa1b4ee9431dcaac2c56805388ac", 20000000000LL},
    {"7mUyau75ATy1c6LoZeG3D57jKBkR4iHJkE","4832", "a914d13bc5c4b8ca8073d08e12baf57690d3eebc6f7987",    483200000000LL},
    {"Xx1DY36sQjrmvRTPw7kyTZ9Xg9dyVp3h7C","45",   "76a914e9d43ee3ac25faf34f1776f1d1e23e6ea28543ac88ac", 4500000000LL},
    {"XjRx5Xj9G4kE4gvLT6GQKmvWMrtGPtUjkS","530",  "76a9145fe81b4ddaafdffbd6f70cdb7464b9567e15301d88ac", 53000000000LL},
    {"XogmURyyvkE8DXdhZGUd1qgYwgvwZ8WCxR","100",  "76a9148e95ff1957118b3209f4b40b8e63f5bc42edd5bb88ac", 10000000000LL},
    {"XjdnZBUedF4q8EzgWWAGsZrHteEgEUybbo","250",  "76a914622526095b3f27d9b8f7a6f975956d9a63586a9c88ac", 25000000000LL},
    {"Xhf1d5nmRreWC3YkvQXWswFbPdpGyU6rRB","1",    "76a9144c7038928ca5ad481a348a4dc74270026f82568c88ac", 100000000LL},
    {"Xr3EjtyMzJRcb5dkshjbjg6zXd2EY1662Y","85",   "76a914a865540d8b036f34b8fd60f328177a4c22f39a4d88ac", 8500000000LL},
    {"XvQMESjyfJEW2hsSXNRvbXwBVizZgdNXkw","32",   "76a914d843fc6fdfd071c2fab8b94dcd8143cec67dcb1788ac", 3200000000LL},
    {"7mUyau75ATy1c6LoZeG3D57jKBkR4iHJkE","200",  "a914d13bc5c4b8ca8073d08e12baf57690d3eebc6f7987",     20000000000LL},
    {"XoccKgfVCBRWqu2GYWctDAdLGRybr2zbhP","82",   "76a9148dccb1a4f3d32a7bdb997d18ff53bea78723ab2488ac", 8200000000LL},
    {"XcAY5amfZ4qr8WrzppGxLQ3uGpCYFb19zC","50",   "76a9141034f40bf6fe1543f2290d9c3e515b6698dff80f88ac", 5000000000LL},
};

std::string join_pipe(const std::vector<std::string>& v) {
    std::string out;
    for (size_t i = 0; i < v.size(); ++i) { if (i) out += "|"; out += v[i]; }
    return out;
}

} // namespace

TEST(DashSuperblockHistorical, Mainnet2525632CoinbaseBytesMatchOnChain) {
    constexpr int32_t H = 2'525'632;
    // 1) Reconstruct the winning trigger's plaintext JSON schedule from the
    //    on-chain payee set (mainnet addresses, chain order). proposal_hashes
    //    is a well-formed-but-arbitrary per-payee filler (the dashd parser
    //    requires one valid uint256 hex per payee; it never affects the payee
    //    math — get_superblock_payments consumes only script+amount).
    std::vector<std::string> addrs, amts, props;
    for (const auto& e : kSb2525632) {
        addrs.emplace_back(e.addr);
        amts.emplace_back(e.amt);
        props.emplace_back(kPropHash);
    }
    const std::string json =
        trigger_json(H, join_pipe(addrs), join_pipe(amts), join_pipe(props));

    // 2) Parse via the daemonless dashd-exact parser (MAINNET chain-strict).
    auto trig = parse_superblock_trigger(json, hash_of(2525632), /*testnet=*/false);
    ASSERT_TRUE(trig.has_value()) << "mainnet trigger must parse";
    ASSERT_EQ(trig->event_block_height, H);
    ASSERT_EQ(trig->payments.size(), kSb2525632.size());

    // 3) Feed the GovernanceStore and resolve the winning schedule under the
    //    real getsuperblockbudget cap. superblock_budget(2525632, 16616) is
    //    KAT-pinned below to the oracle's 6828.26378160 DASH.
    const int64_t budget = superblock_budget(H, DASH_SUPERBLOCK_CYCLE_MAINNET);
    EXPECT_EQ(budget, 682'826'378'160LL);  // dashd getsuperblockbudget 2525632

    GovernanceStore store;
    ASSERT_TRUE(store.add_trigger(*trig));
    store.set_funding_threshold(1);
    store.set_vote_weight_fn(weight_all_regular);
    store.add_verified_funding_vote(hash_of(2525632), "mn-0", VOTE_OUTCOME_YES, 1);

    auto sched = get_superblock_payments(store, H, budget);
    ASSERT_TRUE(sched.has_value()) << "trigger-confident schedule must resolve";
    ASSERT_EQ(sched->size(), kSb2525632.size());

    // 4) BYTE-PARITY: the resolved (scriptPubKey, amount) vector is exactly the
    //    on-chain coinbase vout[3..16] slice — order-exact, incl. the duplicate
    //    P2SH at positions 3 and 11, to the duff.
    int64_t total = 0;
    for (size_t i = 0; i < kSb2525632.size(); ++i) {
        const auto expected_script = hb(kSb2525632[i].spk);
        EXPECT_EQ((*sched)[i].script, expected_script)
            << "payee " << i << " (" << kSb2525632[i].addr
            << ") scriptPubKey diverges from on-chain coinbase";
        EXPECT_EQ((*sched)[i].amount, kSb2525632[i].duffs)
            << "payee " << i << " amount diverges from on-chain coinbase";
        total += kSb2525632[i].duffs;
    }
    // 20% treasury total: 6817 DASH, under the 6828.26378160 DASH budget.
    EXPECT_EQ(total, 681'700'000'000LL);
    EXPECT_LE(total, budget);

    // 5) TEMPLATE WIRING: the embedded coinbase builder appends those payees as
    //    ADDED outputs (mainnet address versions 76 / 16) and augments
    //    coinbasevalue by exactly the treasury total — a valid CreateNewBlock-
    //    equivalent superblock coinbase built daemonlessly.
    MnStateMachine mn;   // empty MN set isolates the superblock outputs
    Mempool mp;
    DashWorkData base = build_embedded_workdata(
        static_cast<uint32_t>(H) - 1, uint256::ZERO, mn, mp,
        /*bits*/0x1a0ffff0, /*mtp*/1'700'000'000u,
        /*addr_ver*/76, /*addr_p2sh*/16,
        /*curtime*/1'700'000'100u, /*version*/0x20000000u,
        /*underfill*/nullptr, /*sml*/nullptr, /*qmgr*/nullptr,
        /*bestcl_h*/0, k_zero_cl_sig, /*credit_pool*/0,
        /*qc_commitments*/nullptr, /*quorum_root_override*/nullptr,
        DASH_MN_RR_HEIGHT_MAINNET, /*superblock_payments*/nullptr);
    DashWorkData sb = build_embedded_workdata(
        static_cast<uint32_t>(H) - 1, uint256::ZERO, mn, mp,
        0x1a0ffff0, 1'700'000'000u, 76, 16,
        1'700'000'100u, 0x20000000u,
        nullptr, nullptr, nullptr, 0, k_zero_cl_sig, 0,
        nullptr, nullptr, DASH_MN_RR_HEIGHT_MAINNET, &*sched);

    EXPECT_EQ(sb.m_coinbase_value,
              base.m_coinbase_value + static_cast<uint64_t>(total));
    ASSERT_EQ(sb.m_packed_payments.size(),
              base.m_packed_payments.size() + kSb2525632.size());
    // The appended superblock outputs are in schedule order, each carrying the
    // exact on-chain amount for its position (the duplicate 200-DASH / 4832-DASH
    // P2SH pair distinguishes an order-preserving append from a set-merge).
    const size_t off = base.m_packed_payments.size();
    for (size_t i = 0; i < kSb2525632.size(); ++i) {
        EXPECT_EQ(sb.m_packed_payments[off + i].amount,
                  static_cast<uint64_t>(kSb2525632[i].duffs))
            << "appended superblock output " << i << " amount/order diverges";
    }

    // 6) OBSERVABILITY MIRROR: m_superblock_payments is exactly the appended
    //    tail of m_packed_payments (same payee, amount, order) and nothing else
    //    -- the masternode payee / platform burn ahead of it are not reported
    //    as treasury outputs. /embedded_template reads this field.
    EXPECT_TRUE(base.m_superblock_payments.empty())
        << "an ordinary block must report no superblock outputs";
    ASSERT_EQ(sb.m_superblock_payments.size(), kSb2525632.size());
    for (size_t i = 0; i < kSb2525632.size(); ++i) {
        EXPECT_EQ(sb.m_superblock_payments[i].payee,
                  sb.m_packed_payments[off + i].payee) << "mirror payee " << i;
        EXPECT_EQ(sb.m_superblock_payments[i].amount,
                  sb.m_packed_payments[off + i].amount) << "mirror amount " << i;
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// R5 / R6 — NodeCoinState + CoinStateMaintainer harness
// ═══════════════════════════════════════════════════════════════════════════
namespace {

uint256 raw256(uint8_t base) {
    uint256 h;
    for (size_t i = 0; i < 32; ++i)
        h.data()[i] = static_cast<unsigned char>(base + i);
    return h;
}

std::vector<unsigned char> p2pkh_script(uint8_t hashseed) {
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    for (int i = 0; i < 20; ++i) s.push_back(static_cast<unsigned char>(hashseed + i));
    s.push_back(0x88); s.push_back(0xac);
    return s;
}

std::vector<std::pair<uint256, MNState>> single_mn(
    const std::vector<unsigned char>& payout) {
    MNState s;
    s.isValid = true;
    s.nRegisteredHeight = 1'519'000;
    s.nLastPaidHeight = 0;
    s.scriptPayout.m_data = payout;
    // Hand-seeded fixture: zero operator split, declared PROVEN as every
    // real ingest path does (h=2516595 serve gate).
    s.payoutSplitProvenance = MNState::SPLIT_KNOWN;
    return {{raw256(0x01), s}};
}

void bind_block(BlockType& b) {
    std::vector<uint256> ids;
    for (const auto& tx : b.m_txs) ids.push_back(dash_txid(tx));
    b.m_merkle_root = compute_merkle_root(ids);
}

MutableTransaction make_cb(int64_t value,
                           const std::vector<unsigned char>& script) {
    MutableTransaction tx;
    tx.version = 1; tx.type = 0; tx.locktime = 0;
    ::bitcoin_family::coin::TxIn in;
    in.prevout.hash = uint256::ZERO; in.prevout.index = 0xffffffffu;
    in.sequence = 0xffffffffu;
    tx.vin.push_back(in);
    ::bitcoin_family::coin::TxOut o;
    o.value = value;
    o.scriptPubKey.m_data = script;
    tx.vout.push_back(o);
    return tx;
}

constexpr uint32_t SBH = 1'519'824;  // the superblock height under test

// Arm a maintainer's governance view so superblock_schedule(SBH) resolves.
void arm_trigger_confident(CoinStateMaintainer& m) {
    m.set_gov_params(/*testnet=*/true, DASH_GOV_MIN_QUORUM_TESTNET);
    m.set_superblock_ctx(
        [](uint32_t h) { return h == SBH; },
        [](uint32_t h) {
            return superblock_budget(h, DASH_SUPERBLOCK_CYCLE_TESTNET);
        });
    auto trig = parse_superblock_trigger(
        trigger_json(static_cast<int>(SBH),
                     "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "5.0", kPropHash),
        hash_of(60), /*testnet=*/true);
    ASSERT_TRUE(trig.has_value());
    ASSERT_TRUE(m.gov_store().add_trigger(*trig));
    // set_gov_params reseeded the threshold from the (empty) SML => 0; pin a
    // known threshold + weight seam for the KAT so the trigger is confident.
    m.gov_store().set_funding_threshold(1);
    m.gov_store().set_vote_weight_fn(weight_all_regular);
    m.gov_store().add_verified_funding_vote(hash_of(60), "mn-0",
                                            VOTE_OUTCOME_YES, 1);
    ASSERT_TRUE(m.superblock_schedule(SBH).has_value());
}

} // namespace

// ── 8. R5: the completeness gate is structural ──────────────────────────────
// Wiring the provider + flipping --embedded-superblock (and even a confident
// trigger) must NOT open the serve path: without the sync-complete predicate
// the superblock height still refuses to the dashd fallback. This is the
// invariant that makes "vote-verify lands alone" incapable of serving.
TEST(DashSuperblock, CompletenessGateIsRequiredToServe) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 1, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 /*addr_ver*/140, /*addr_p2sh*/19, 1'700'000'100u, 0x20000000u);
    ASSERT_TRUE(m.live());
    ASSERT_TRUE(st.make_embedded_work_inputs().viable()) << "baseline viable";

    // Superblock height guard alone (old behaviour): refuse.
    st.set_is_superblock_fn([](uint32_t h) { return h == SBH; });
    EXPECT_FALSE(st.make_embedded_work_inputs().viable());

    // Provider + flag + trigger-confident view — but NO completeness fn:
    // R5 requires this to STILL refuse.
    arm_trigger_confident(m);
    st.set_superblock_provider([&m](uint32_t h) { return m.superblock_schedule(h); });
    st.set_require_superblock_provider(true);
    EXPECT_FALSE(st.make_embedded_work_inputs().viable())
        << "provider+flag without the completeness gate must NOT serve (R5)";

    // Completeness fn present but FALSE: still refuse.
    bool complete = false;
    st.set_superblock_sync_complete_fn([&complete]() { return complete; });
    EXPECT_FALSE(st.make_embedded_work_inputs().viable());

    // Completeness proven: the arm may serve, and the template carries the
    // trigger's schedule.
    complete = true;
    auto e = st.make_embedded_work_inputs();
    ASSERT_TRUE(e.viable());
    ASSERT_EQ(e.superblock_payments.size(), 1u);
    EXPECT_EQ(e.superblock_payments[0].script, kScriptYeRZ);
    EXPECT_EQ(e.superblock_payments[0].amount, 500'000'000LL);
}

// ── 8a. R5: the GovSyncStatus completeness DETERMINATION (production logic) ──
// Unit-drive the real predicate (dashcore CMasternodeSync governance-phase
// model): completeness requires peer coverage + a settle floor + quiescence.
// Every under-covered / not-settled / not-quiesced view is INCOMPLETE.
TEST(DashSuperblock, GovSyncStatusCompletenessDetermination) {
    GovSyncStatus s;
    // min_peers=2, settle=60s, quiesce=30s (the mainnet-ish defaults).
    s.set_params(/*min_peers=*/2, /*settle=*/60, /*quiesce=*/30);

    const int64_t t0 = 1'700'000'000;
    // Default (nothing requested) => INCOMPLETE.
    EXPECT_FALSE(s.is_complete(t0));

    // One peer requested; even long after, one peer can never be complete
    // (partial-view hazard: a single peer may withhold the winning trigger).
    s.note_govsync_requested("peerA", t0);
    EXPECT_FALSE(s.is_complete(t0 + 10'000)) << "single-peer view is never complete";

    // Two peers REQUESTED but SILENT (pruned / -disablegovernance / unsynced
    // dashd return before answering, net_governance.cpp:86-91): an empty
    // store behind them must NEVER read as complete.
    s.note_govsync_requested("peerB", t0 + 5);
    EXPECT_FALSE(s.is_complete(t0 + 10'000))
        << "requested-but-silent peers must not count as coverage";
    EXPECT_EQ(s.answered_peer_count(), 0u);

    // Both ANSWER (ssc + every announced object received), but the settle
    // floor has not elapsed.
    s.note_govsync_answered("peerA", t0 + 6);
    s.note_govsync_answered("peerB", t0 + 7);
    EXPECT_FALSE(s.is_complete(t0 + 30)) << "not settled (60s floor since first req)";

    // Settled, but an object was just accepted => not quiesced.
    s.note_accepted(t0 + 61);
    EXPECT_FALSE(s.is_complete(t0 + 70)) << "a recently accepted object re-arms quiescence";

    // Settled AND quiesced (>=30s since last activity) AND >=2 peers => COMPLETE.
    EXPECT_TRUE(s.is_complete(t0 + 61 + 30));

    // A freshly accepted vote re-opens the sync (mid-stream again) => INCOMPLETE.
    s.note_accepted(t0 + 200);
    EXPECT_FALSE(s.is_complete(t0 + 210));
    EXPECT_TRUE(s.is_complete(t0 + 200 + 30)) << "quiesces again after the vote";

    // A fresh prime re-opens that peer's proof: one answered peer left.
    s.note_govsync_requested("peerB", t0 + 300);
    EXPECT_FALSE(s.is_complete(t0 + 1'000)) << "re-primed peer must answer again";
    s.note_govsync_answered("peerB", t0 + 301);
    EXPECT_TRUE(s.is_complete(t0 + 1'000));
    s.note_govsync_unanswered("peerA");
    EXPECT_FALSE(s.is_complete(t0 + 1'000)) << "a lapsed proof (disconnect) uncovers";

    // reset() (desync / reorg) forces the view back to INCOMPLETE.
    s.reset();
    EXPECT_FALSE(s.is_complete(t0 + 100'000));
    EXPECT_EQ(s.requested_peer_count(), 0u);
}

// ── 8b. R5: the maintainer's PRODUCTION predicate drives the serve path ──────
// End-to-end: wire NodeCoinState::set_superblock_sync_complete_fn to the REAL
// maintainer->gov_sync_complete() (as main_dash does), with an injected clock.
// A mid-sync governance view REFUSES; only a peer-covered + settled + quiesced
// view lets the trigger-confident superblock serve.
TEST(DashSuperblock, MaintainerGovSyncCompleteGatesServe) {
    NodeCoinState st;
    CoinStateMaintainer m(st);

    // Injected clock so settle/quiesce windows are deterministic.
    int64_t now = 1'700'000'000;
    m.set_now_fn([&now]() { return now; });
    m.set_gov_sync_params(/*min_peers=*/2, /*settle=*/60, /*quiesce=*/30);

    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 1, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 /*addr_ver*/140, /*addr_p2sh*/19, 1'700'000'100u, 0x20000000u);
    ASSERT_TRUE(m.live());

    // Trigger-confident view + provider + flag, and the PRODUCTION completeness
    // predicate (not a fake toggle).
    arm_trigger_confident(m);
    st.set_is_superblock_fn([](uint32_t h) { return h == SBH; });
    st.set_superblock_provider([&m](uint32_t h) { return m.superblock_schedule(h); });
    st.set_require_superblock_provider(true);
    st.set_superblock_sync_complete_fn([&m]() { return m.gov_sync_complete(); });

    // Nothing synced yet => INCOMPLETE => refuse.
    EXPECT_FALSE(st.make_embedded_work_inputs().viable())
        << "no govsync => incomplete => must refuse";

    // One peer only => still incomplete (under-covered).
    m.note_govsync_requested("peerA");
    now += 10'000;
    EXPECT_FALSE(st.make_embedded_work_inputs().viable())
        << "single-peer govsync is never complete";

    // Second peer requested — both SILENT so far: never complete.
    m.note_govsync_requested("peerB");
    now += 10'000;
    EXPECT_FALSE(st.make_embedded_work_inputs().viable())
        << "requested-but-silent peers => incomplete => refuse";
    EXPECT_EQ(st.describe_decline().value, "govsync-incomplete");

    // Both answer; not yet quiesced.
    m.note_govsync_answered("peerA");
    m.note_govsync_answered("peerB");
    EXPECT_FALSE(st.make_embedded_work_inputs().viable())
        << "answered but not quiesced => refuse";

    // Settle + quiesce elapse with no new arrivals => COMPLETE => serve.
    now += 100;
    auto e = st.make_embedded_work_inputs();
    ASSERT_TRUE(e.viable()) << "peer-covered + settled + quiesced => serve";
    ASSERT_EQ(e.superblock_payments.size(), 1u);
    EXPECT_EQ(e.superblock_payments[0].script, kScriptYeRZ);

    // A verified trigger (the next cycle's) is accepted and stored: the stream
    // is delivering again, so the production predicate re-opens and the height
    // refuses with govsync-incomplete until the view quiesces again.
    m.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
        return CoinStateMaintainer::GovSigCheck::Valid;
    });
    // The trigger carries its creation time (nTime): a verified trigger passes
    // the per-masternode rate check only when created within two superblock
    // cycles of the clock, so it is created at the injected clock's now.
    CoinStateMaintainer::GovObjectContext next;
    next.object_hash = hash_of(98);
    next.object_type = GOVERNANCE_OBJECT_TRIGGER;
    next.vch_data    = plain_bytes(trigger_json(static_cast<int>(SBH) + 24,
                                                "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A",
                                                "5.0", kPropHash));
    next.time        = now;
    m.on_govobject(next);
    ASSERT_TRUE(m.gov_store().has_trigger(hash_of(98)));
    EXPECT_FALSE(m.gov_sync_complete()) << "an accepted trigger must re-arm R5";
    EXPECT_FALSE(st.make_embedded_work_inputs().viable())
        << "an accepted item re-opens the view => refuse";
    EXPECT_EQ(st.describe_decline().value, "govsync-incomplete");
    now += 30;
    ASSERT_TRUE(st.make_embedded_work_inputs().viable()) << "quiesced again => serve";

    // A late unverifiable govobject re-arms nothing (only accepted objects
    // do), but the held record blocks the height => refuse.
    m.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
        return CoinStateMaintainer::GovSigCheck::CannotVerify;
    });
    m.on_govobject(hash_of(99), GOVERNANCE_OBJECT_TRIGGER, {});
    EXPECT_TRUE(m.gov_sync_complete()) << "an unverifiable object must not re-arm R5";
    EXPECT_FALSE(st.make_embedded_work_inputs().viable())
        << "a held unverifiable trigger blocks the superblock height => refuse";
}

// ── 9. R6: superblock desync cross-check ────────────────────────────────────
// A network-accepted block at a superblock height whose coinbase does NOT
// carry our trigger-confident schedule proves our governance view wrong: the
// maintainer must clear the store, LATCH the superblock arm closed, and
// demote — never serve a guessed superblock schedule again.
TEST(DashSuperblock, SuperblockDesyncClearsLatchesAndDemotes) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 1, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    ASSERT_TRUE(m.live());
    arm_trigger_confident(m);
    EXPECT_FALSE(m.gov_desync_latched());

    // The accepted superblock coinbase pays the projected MN (so the MN
    // payee-desync axis stays quiet) but NOT our superblock payee.
    BlockType blk;
    blk.m_txs.push_back(make_cb(500'000'000, p2pkh_script(0x30)));
    bind_block(blk);
    m.on_block_connected(blk, SBH);

    EXPECT_TRUE(m.gov_desync_latched()) << "mismatch must latch the desync";
    EXPECT_EQ(m.gov_store().trigger_count(), 0u) << "store must be cleared";
    EXPECT_FALSE(m.superblock_schedule(SBH).has_value())
        << "a latched arm must never resolve a schedule";
    // The latch PERSISTS: even a freshly re-ingested trigger with a passing
    // tally must not re-open the superblock path (only a restart / an explicit
    // future re-proof path may unlatch — a proven-wrong view is never trusted
    // again by accretion).
    auto trig2 = parse_superblock_trigger(
        trigger_json(static_cast<int>(SBH) + 24,
                     "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", "5.0", kPropHash),
        hash_of(61), /*testnet=*/true);
    ASSERT_TRUE(trig2.has_value());
    ASSERT_TRUE(m.gov_store().add_trigger(*trig2));
    m.gov_store().set_funding_threshold(1);
    m.gov_store().set_vote_weight_fn(weight_all_regular);
    m.gov_store().add_verified_funding_vote(hash_of(61), "mn-0",
                                            VOTE_OUTCOME_YES, 1);
    EXPECT_FALSE(m.superblock_schedule(SBH + 24).has_value())
        << "the desync latch must survive re-ingestion";
    // The MN axis is untouched (the coinbase paid the projected MN): the
    // embedded arm may keep serving NON-superblock heights; superblock
    // heights refuse via the latch (superblock_schedule => nullopt =>
    // NodeCoinState resolve_superblock fails closed to dashd).
}

// ── 9b. R6: an ACCEPTED block matching our schedule does not latch ──────────
TEST(DashSuperblock, SuperblockMatchDoesNotLatchAndPrunes) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 1, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    ASSERT_TRUE(m.live());
    arm_trigger_confident(m);

    // Coinbase carries the MN payment AND our exact superblock (script,amount).
    BlockType blk;
    auto cb = make_cb(500'000'000, p2pkh_script(0x30));
    ::bitcoin_family::coin::TxOut sb_out;
    sb_out.value = 500'000'000LL;
    sb_out.scriptPubKey.m_data.assign(kScriptYeRZ.begin(), kScriptYeRZ.end());
    cb.vout.push_back(sb_out);
    blk.m_txs.push_back(cb);
    bind_block(blk);
    m.on_block_connected(blk, SBH);

    EXPECT_FALSE(m.gov_desync_latched()) << "a matching coinbase must not latch";
    // The executed trigger stays resolvable for the reorg-keep depth (a re-
    // fold of this block must see the same view), then is pruned (store
    // bounded across cycles).
    EXPECT_EQ(m.gov_store().trigger_count(), 1u);
    BlockType later;
    later.m_txs.push_back(make_cb(500'000'000, p2pkh_script(0x30)));
    bind_block(later);
    m.on_block_connected(later, SBH + 32);
    EXPECT_EQ(m.gov_store().trigger_count(), 0u);
}

// ── 9c. R6: no false-fire off superblock heights ────────────────────────────
TEST(DashSuperblock, DesyncCheckDoesNotFireOffSuperblockHeights) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 2, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    ASSERT_TRUE(m.live());
    arm_trigger_confident(m);

    // A NON-superblock height whose coinbase (naturally) lacks the superblock
    // payee: the predicate guard must keep the cross-check silent.
    BlockType blk;
    blk.m_txs.push_back(make_cb(500'000'000, p2pkh_script(0x30)));
    bind_block(blk);
    m.on_block_connected(blk, SBH - 1);

    EXPECT_FALSE(m.gov_desync_latched());
    EXPECT_EQ(m.gov_store().trigger_count(), 1u) << "no pruning off-cycle";
    EXPECT_TRUE(m.superblock_schedule(SBH).has_value());
}

// ── MAINNET live superblock 2542248 — DERIVATION KAT (not comparison) ────────
// Observed from dashd v230107 (winning trigger 0db58cd0, AbsoluteYesCount 3134):
// 15 payees, total 6810.00000000 DASH = 681000000000 duffs, mixed P2PKH+P2SH,
// repeated addresses, order-sensitive. This test proves c2pool DERIVES the
// superblock from state: (1) the scriptPubKeys from the addresses (byte-exact vs
// dashd validateaddress), (2) WHICH trigger wins by weighted-yes tally, and it is
// falsifiable — flipping the tally changes the selected winner.
TEST(DashSuperblock, MainnetSuperblock2542248DerivedAndSelected) {
    const std::string addrs =
        "XogmURyyvkE8DXdhZGUd1qgYwgvwZ8WCxR|XjRx5Xj9G4kE4gvLT6GQKmvWMrtGPtUjkS|"
        "XoLMVTXpDWvLe4yKcj989nZ2vddE2zJQ6q|XjdnZBUedF4q8EzgWWAGsZrHteEgEUybbo|"
        "XotUg4YUzzRNhXhC4tvg72d8guh2Sg6WJJ|XeACkWmBosZSxPYNH8YTfQurKXuGNGv9B8|"
        "Xebhp13RsUPU8sqzAPiurHUh1kGCJ7zabs|7mUyau75ATy1c6LoZeG3D57jKBkR4iHJkE|"
        "Xx1DY36sQjrmvRTPw7kyTZ9Xg9dyVp3h7C|XjRx5Xj9G4kE4gvLT6GQKmvWMrtGPtUjkS|"
        "Xhf1d5nmRreWC3YkvQXWswFbPdpGyU6rRB|XvQMESjyfJEW2hsSXNRvbXwBVizZgdNXkw|"
        "7mUyau75ATy1c6LoZeG3D57jKBkR4iHJkE|XykqpKJsXDCENcqXpm8iAeAwbHqNoezQ3C|"
        "XogmURyyvkE8DXdhZGUd1qgYwgvwZ8WCxR";
    const std::string amts =
        "200.00000000|530.00000000|60.00000000|100.00000000|200.00000000|"
        "60.00000000|200.00000000|4832.00000000|45.00000000|200.00000000|"
        "1.00000000|32.00000000|200.00000000|100.00000000|50.00000000";
    std::string props;
    for (int i = 0; i < 15; ++i) props += (i ? "|" : "") + std::string(kPropHash);

    // (1) DERIVE scripts+amounts from the trigger (mainnet => testnet=false).
    auto trig = parse_superblock_trigger(
        trigger_json(2542248, addrs, amts, props), hash_of(0xDB58), /*testnet=*/false);
    ASSERT_TRUE(trig.has_value());
    EXPECT_EQ(trig->event_block_height, 2542248);
    ASSERT_EQ(trig->payments.size(), 15u);
    const char* exp_script[15] = {
        "76a9148e95ff1957118b3209f4b40b8e63f5bc42edd5bb88ac",  // XogmU  200
        "76a9145fe81b4ddaafdffbd6f70cdb7464b9567e15301d88ac",  // XjRx5  530
        "76a9148ab9a867903e835e86d0e4f417d968c5c78fa7ba88ac",  // XoLMV   60
        "76a914622526095b3f27d9b8f7a6f975956d9a63586a9c88ac",  // XjdnZ  100
        "76a91490ccf6eb1b5c26c28b6cd5640d4c97e4b89db3aa88ac",  // XotUg  200
        "76a914261511ed18435168874a24bb32768fc7d77a14bb88ac",  // XeACk   60
        "76a9142ae7ba2caf2a0578aa1b4ee9431dcaac2c56805388ac",  // Xebhp  200
        "a914d13bc5c4b8ca8073d08e12baf57690d3eebc6f7987",      // 7mUya P2SH 4832
        "76a914e9d43ee3ac25faf34f1776f1d1e23e6ea28543ac88ac",  // Xx1DY   45
        "76a9145fe81b4ddaafdffbd6f70cdb7464b9567e15301d88ac",  // XjRx5  200 (repeat)
        "76a9144c7038928ca5ad481a348a4dc74270026f82568c88ac",  // Xhf1d    1
        "76a914d843fc6fdfd071c2fab8b94dcd8143cec67dcb1788ac",  // XvQME   32
        "a914d13bc5c4b8ca8073d08e12baf57690d3eebc6f7987",      // 7mUya P2SH 200 (repeat)
        "76a914fd0c8b1b8361a389bdcd96359fb84d64bf480f0088ac",  // Xykqp  100
        "76a9148e95ff1957118b3209f4b40b8e63f5bc42edd5bb88ac",  // XogmU   50 (repeat)
    };
    const int64_t exp_amount[15] = {
        20000000000LL, 53000000000LL, 6000000000LL, 10000000000LL, 20000000000LL,
        6000000000LL, 20000000000LL, 483200000000LL, 4500000000LL, 20000000000LL,
        100000000LL, 3200000000LL, 20000000000LL, 10000000000LL, 5000000000LL,
    };
    auto hx = [](const char* h) {
        auto nyb = [](char c) { return (c <= '9') ? (c - '0') : ((c | 0x20) - 'a' + 10); };
        std::vector<uint8_t> v;
        for (size_t i = 0; h[i] && h[i + 1]; i += 2)
            v.push_back(static_cast<uint8_t>((nyb(h[i]) << 4) | nyb(h[i + 1])));
        return v;
    };
    for (size_t i = 0; i < 15; ++i) {
        EXPECT_EQ(trig->payments[i].script, hx(exp_script[i])) << "payee " << i;
        EXPECT_EQ(trig->payments[i].amount, exp_amount[i]) << "payee " << i;
    }
    EXPECT_EQ(trig->total_amount(), 681000000000LL);  // 6810.0 DASH

    // (2) DERIVE the winning trigger by weighted-yes tally: the real trigger beats
    //     a synthetic competitor at the SAME height with FEWER yes votes.
    auto other = parse_superblock_trigger(
        trigger_json(2542248, "XjRx5Xj9G4kE4gvLT6GQKmvWMrtGPtUjkS", "1.00000000", kPropHash),
        hash_of(0x4553), /*testnet=*/false);
    ASSERT_TRUE(other.has_value());
    GovernanceStore store;
    store.set_funding_threshold(2);
    store.set_vote_weight_fn(weight_all_regular);
    ASSERT_TRUE(store.add_trigger(*trig));
    ASSERT_TRUE(store.add_trigger(*other));
    for (int i = 0; i < 9; ++i)
        store.add_verified_funding_vote(hash_of(0xDB58), "mn-real-" + std::to_string(i), VOTE_OUTCOME_YES, i);
    for (int i = 0; i < 3; ++i)
        store.add_verified_funding_vote(hash_of(0x4553), "mn-other-" + std::to_string(i), VOTE_OUTCOME_YES, i);
    auto best = store.get_best_superblock(2542248);
    ASSERT_TRUE(best.has_value());
    EXPECT_EQ(best->object_hash, hash_of(0xDB58));       // selected the REAL winner
    EXPECT_EQ(best->payments.size(), 15u);
    EXPECT_EQ(best->total_amount(), 681000000000LL);

    // (4) FALSIFIABILITY: flip the tally so the competitor wins -> selection changes.
    //     Proves (2) tests derivation, not a hardcoded answer.
    GovernanceStore flip;
    flip.set_funding_threshold(2);
    flip.set_vote_weight_fn(weight_all_regular);
    ASSERT_TRUE(flip.add_trigger(*trig));
    ASSERT_TRUE(flip.add_trigger(*other));
    for (int i = 0; i < 2; ++i)
        flip.add_verified_funding_vote(hash_of(0xDB58), "r" + std::to_string(i), VOTE_OUTCOME_YES, i);
    for (int i = 0; i < 9; ++i)
        flip.add_verified_funding_vote(hash_of(0x4553), "o" + std::to_string(i), VOTE_OUTCOME_YES, i);
    auto flipbest = flip.get_best_superblock(2542248);
    ASSERT_TRUE(flipbest.has_value());
    EXPECT_EQ(flipbest->object_hash, hash_of(0x4553));   // winner changed with the tally
}

// ── Dash Core v24 (S4): payee multiplicity at a superblock ──────────────────
// From v24 each expected masternode output consumes a DISTINCT coinbase output
// (payments.cpp FindUnmatchedMasternodePayment, strict) and each superblock
// payment is matched from the output after the previous match
// (superblock.cpp CSuperblock::IsValid, is_v24). A v3 payee whose operator
// takes 50% at the payout script (two equal MN outputs at one script) and a
// superblock with two identical payments: the template's packed payments --
// emitted one output each by every builder (compute_dash_payouts,
// build_v36_gentx) -- satisfy both checks.
TEST(DashSuperblock, V24PayoutSetAndDuplicateSuperblockPaymentsUnderStrictMultiplicity) {
    MNState st;
    st.isValid = true;
    st.nRegisteredHeight = 1;
    st.nVersion = 3;
    vendor::MasternodePayoutShare p;
    p.scriptPayout.m_data = kScriptYcn2;
    p.reward = 10000;
    st.v24.payouts = {p};
    st.nOperatorReward = 5000;
    st.scriptOperatorPayout.m_data = kScriptYcn2;
    st.payoutSplitProvenance = MNState::SPLIT_KNOWN;
    MnStateMachine mn;
    uint256 pro;
    pro.SetHex("51238bb9e2b68fc8000000000000000000000000000000000000000000000001");
    mn.load(std::vector<std::pair<uint256, MNState>>{{pro, st}});
    Mempool mp;
    std::vector<SuperblockPayment> sched = {{kScriptYeRZ, 500'000'000LL}, {kScriptYeRZ, 500'000'000LL}};
    DashWorkData w = build_embedded_workdata(
        1519824 - 1, uint256::ZERO, mn, mp,
        0x1e0ffff0, 1'700'000'000u, 140, 19,
        1'700'000'100u, 0x20000000u,
        nullptr, nullptr, nullptr, 0, k_zero_cl_sig, 0,
        nullptr, nullptr, DASH_MN_RR_HEIGHT_TESTNET, &sched);

    struct Out { int64_t value; OPScript scriptPubKey; };
    std::vector<Out> vout;
    vout.push_back({1, {}});                                   // the miners' output(s)
    vout.back().scriptPubKey.m_data = kScriptYcn2;             // even at a payee's script
    for (const auto& pp : w.m_packed_payments) {
        Out o;
        o.value = static_cast<int64_t>(pp.amount);
        o.scriptPubKey.m_data = pp.payee == "!6a" ? std::vector<unsigned char>{0x6a}
                                                  : ::core::address_to_script(pp.payee);
        ASSERT_FALSE(o.scriptPubKey.m_data.empty()) << pp.payee;
        vout.push_back(o);
    }
    // Strict masternode match: both equal halves need their own output.
    const auto R = v24::match_mn_payment(st, vout);
    ASSERT_TRUE(R.has_value());
    EXPECT_EQ(*R, static_cast<int64_t>(w.m_payment_amount));
    const auto due = v24::expected_mn_outputs(st, *R);
    ASSERT_EQ(due.size(), 2u);
    EXPECT_EQ(due[0], due[1]) << "two equal outputs at one script";
    // The v24 superblock scan: each payment past the previous match.
    int idx = -1;
    for (const auto& sp : sched) {
        bool found = false;
        for (int j = idx + 1; j < static_cast<int>(vout.size()); ++j) {
            if (vout[j].scriptPubKey.m_data == sp.script && vout[j].value == sp.amount) {
                idx = j;
                found = true;
                break;
            }
        }
        EXPECT_TRUE(found) << "superblock payment not matched past index " << idx;
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// TRI-STATE superblock verdict (Triggered / NotTriggered / Unknown)
// Dash Core v24: FillBlockPayments adds superblock outputs only when
// IsSuperblockTriggered (masternode/payments.cpp:448-454); a synced validator
// with nothing triggered accepts a normal coinbase (payments.cpp:365-373).
// A wrong verdict either way is a rejected block, so the unfunded verdict is
// asserted only when PROVABLE: threshold known, R5 complete, nothing held
// aside (C2/C3), strict absence (C1).
// ═══════════════════════════════════════════════════════════════════════════
namespace {

constexpr int32_t TSH = 1'519'824;   // a testnet superblock height (cycle 24)

GovernanceTrigger mk_trig(uint64_t id, int32_t h, const char* amt = "5.0") {
    auto t = parse_superblock_trigger(
        trigger_json(h, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", amt, kPropHash),
        hash_of(id), /*testnet=*/true);
    EXPECT_TRUE(t.has_value());
    return t ? *t : GovernanceTrigger{};
}

int64_t tbudget(int32_t h) { return superblock_budget(h, DASH_SUPERBLOCK_CYCLE_TESTNET); }

std::string trig_plain(int32_t h, const char* amt = "5.0") {
    return trigger_json(h, "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A", amt, kPropHash);
}

// Each trigger has its own masternode and is created at the shared test clock
// base, so the per-masternode trigger rate check passes it.
constexpr int64_t kTrigTime = 1'700'000'000;
CoinStateMaintainer::GovObjectContext trig_obj(uint64_t id, const std::string& plain) {
    CoinStateMaintainer::GovObjectContext o;
    o.object_hash = hash_of(id);
    o.object_type = GOVERNANCE_OBJECT_TRIGGER;
    o.vch_data    = plain_bytes(plain);
    o.mn_outpoint_hash = hash_of(0x7000000000000000ULL + id);
    o.time        = kTrigTime;
    return o;
}

CoinStateMaintainer::GovVoteContext fund_vote(const uint256& parent, int32_t outcome,
                                             int64_t t = 100) {
    CoinStateMaintainer::GovVoteContext v;
    v.parent_hash = parent;
    v.outcome     = outcome;
    v.signal      = VOTE_SIGNAL_FUNDING;
    v.time        = t;
    return v;
}

// Maintainer with the superblock ctx wired (cycle-24 predicate), a pinned
// threshold + weight seam, and an injected clock driving R5 to COMPLETE
// (two distinct peers, settled, quiesced). `now` must outlive `m`.
void arm_tristate(CoinStateMaintainer& m, int64_t& now, int threshold = 1) {
    m.set_now_fn([&now]() { return now; });
    m.set_gov_sync_params(/*min_peers=*/2, /*settle=*/60, /*quiesce=*/30);
    m.set_gov_params(/*testnet=*/true, DASH_GOV_MIN_QUORUM_TESTNET);
    m.set_superblock_ctx(
        [](uint32_t h) { return h % DASH_SUPERBLOCK_CYCLE_TESTNET == 0; },
        [](uint32_t h) { return superblock_budget(h, DASH_SUPERBLOCK_CYCLE_TESTNET); });
    m.gov_store().set_funding_threshold(threshold);
    m.gov_store().set_vote_weight_fn(weight_all_regular);
    m.set_not_triggered_enabled(true);       // testnet posture
    m.note_govsync_requested("peerA");
    m.note_govsync_requested("peerB");
    now += 100;
    ASSERT_FALSE(m.gov_sync_complete()) << "requested-but-silent is not coverage";
    m.note_govsync_answered("peerA");
    m.note_govsync_answered("peerB");
    now += 100;
    ASSERT_TRUE(m.gov_sync_complete());
}

} // namespace

// ── T1. every branch of the tri-state, store level ───────────────────────────
TEST(DashSuperblockTriState, EachVerdictBranch) {
    GovernanceStore s;
    // Threshold unknown => Unknown, whatever else holds.
    auto r = resolve_superblock_payments(s, TSH, tbudget(TSH), /*sync_complete=*/true);
    EXPECT_EQ(r.verdict, SuperblockVerdict::Unknown);
    EXPECT_EQ(r.reason, "trigger-threshold-unknown");

    s.set_funding_threshold(2);
    s.set_vote_weight_fn(weight_all_regular);
    // Empty store, R5 incomplete => Unknown (a missing trigger is not proof).
    r = resolve_superblock_payments(s, TSH, tbudget(TSH), false);
    EXPECT_EQ(r.verdict, SuperblockVerdict::Unknown);
    EXPECT_EQ(r.reason, "govsync-incomplete");
    // The optional view defaults sync_complete=false: never the unfunded verdict.
    EXPECT_FALSE(get_superblock_payments(s, TSH, tbudget(TSH)).has_value());

    // Empty store, R5 complete => NotTriggered => {} (normal coinbase).
    r = resolve_superblock_payments(s, TSH, tbudget(TSH), true);
    EXPECT_EQ(r.verdict, SuperblockVerdict::NotTriggered);
    EXPECT_EQ(r.reason, "not-triggered");
    auto ov = get_superblock_payments(s, TSH, tbudget(TSH), true);
    ASSERT_TRUE(ov.has_value());
    EXPECT_TRUE(ov->empty());

    // A funded trigger => Triggered => its schedule.
    ASSERT_TRUE(s.add_trigger(mk_trig(70, TSH)));
    s.add_verified_funding_vote(hash_of(70), "mn-1", VOTE_OUTCOME_YES, 1);
    s.add_verified_funding_vote(hash_of(70), "mn-2", VOTE_OUTCOME_YES, 1);
    r = resolve_superblock_payments(s, TSH, tbudget(TSH), true);
    ASSERT_EQ(r.verdict, SuperblockVerdict::Triggered);
    ASSERT_EQ(r.payments.size(), 1u);
    EXPECT_EQ(r.payments[0].script, kScriptYeRZ);
    EXPECT_EQ(r.payments[0].amount, 500'000'000LL);
    // A different superblock height is unaffected by it.
    EXPECT_EQ(resolve_superblock_payments(s, TSH + 24, tbudget(TSH + 24), true).verdict,
              SuperblockVerdict::NotTriggered);

    // Funded but over budget => Unknown, never paid (CSuperblock::IsValid).
    GovernanceStore ob;
    ob.set_funding_threshold(1);
    ob.set_vote_weight_fn(weight_all_regular);
    ASSERT_TRUE(ob.add_trigger(mk_trig(71, TSH, "1000.0")));
    ob.add_verified_funding_vote(hash_of(71), "mn-1", VOTE_OUTCOME_YES, 1);
    r = resolve_superblock_payments(ob, TSH, tbudget(TSH), true);
    EXPECT_EQ(r.verdict, SuperblockVerdict::Unknown);
    EXPECT_EQ(r.reason, "trigger-invalid-best");
    // An unknown (0) budget cap is never "no cap".
    r = resolve_superblock_payments(s, TSH, /*budget_cap=*/0, true);
    EXPECT_EQ(r.verdict, SuperblockVerdict::Unknown);
}

// ── T2. C1 strict absence: ANY held trigger at H makes "unfunded" unprovable ─
// Our tally can lag or be partial — votes not yet streamed, or a peer that
// relays a trigger's NO votes while withholding its YES votes — so a stored
// trigger at H blocks the unfunded verdict whatever its visible votes.
TEST(DashSuperblockTriState, StrictAbsenceAnyHeldTriggerBlocksC1) {
    auto fresh = []() {
        GovernanceStore s;
        s.set_funding_threshold(5);
        s.set_vote_weight_fn(weight_all_regular);
        return s;
    };
    auto verdict = [](const GovernanceStore& s) {
        return resolve_superblock_payments(s, TSH, tbudget(TSH), true);
    };
    // No votes at all.
    {
        auto s = fresh();
        ASSERT_TRUE(s.add_trigger(mk_trig(72, TSH)));
        EXPECT_EQ(verdict(s).verdict, SuperblockVerdict::Unknown);
        EXPECT_EQ(verdict(s).reason, "trigger-present");
    }
    // Sub-threshold yes (abs 2 < 5).
    {
        auto s = fresh();
        ASSERT_TRUE(s.add_trigger(mk_trig(73, TSH)));
        s.add_verified_funding_vote(hash_of(73), "mn-1", VOTE_OUTCOME_YES, 1);
        s.add_verified_funding_vote(hash_of(73), "mn-2", VOTE_OUTCOME_YES, 1);
        EXPECT_EQ(verdict(s).reason, "trigger-present");
    }
    // ONLY NO votes visible (the withheld-YES variant): still unprovable.
    {
        auto s = fresh();
        ASSERT_TRUE(s.add_trigger(mk_trig(76, TSH)));
        for (int i = 0; i < 20; ++i)
            s.add_verified_funding_vote(hash_of(76), "mn-" + std::to_string(i),
                                        VOTE_OUTCOME_NO, 1);
        EXPECT_LT(s.absolute_yes_count(hash_of(76)), 0);
        EXPECT_EQ(verdict(s).verdict, SuperblockVerdict::Unknown);
        EXPECT_EQ(verdict(s).reason, "trigger-present");
    }
    // A trigger for ANOTHER height never blocks H.
    {
        auto s = fresh();
        ASSERT_TRUE(s.add_trigger(mk_trig(77, TSH + 24)));
        s.add_verified_funding_vote(hash_of(77), "mn-1", VOTE_OUTCOME_YES, 1);
        EXPECT_EQ(verdict(s).verdict, SuperblockVerdict::NotTriggered);
    }
    // An unverifiable vote blocks the TRIGGERED verdict as well: its weight
    // could put a competitor ahead of our winner.
    {
        auto s = fresh();
        s.set_funding_threshold(1);
        ASSERT_TRUE(s.add_trigger(mk_trig(78, TSH)));
        s.add_verified_funding_vote(hash_of(78), "mn-1", VOTE_OUTCOME_YES, 1);
        ASSERT_EQ(verdict(s).verdict, SuperblockVerdict::Triggered);
        ASSERT_TRUE(s.add_trigger(mk_trig(79, TSH, "4.0")));
        s.note_unverifiable_vote(hash_of(79), "mn-9");
        EXPECT_EQ(verdict(s).reason, "trigger-unverified-votes");
        // a verified vote from that voter supersedes the unverifiable record
        s.add_verified_funding_vote(hash_of(79), "mn-9", VOTE_OUTCOME_NO, 2);
        EXPECT_EQ(verdict(s).verdict, SuperblockVerdict::Triggered);
    }
}

// ── T2b. RemoveInvalidVotes parity (MED-4): a vote counts only under the
// voter's CURRENT operator key ──────────────────────────────────────────────
TEST(DashSuperblockTriState, VoteDroppedWhenOperatorKeyChangesMED4) {
    GovernanceStore s;
    s.set_funding_threshold(2);
    s.set_vote_weight_fn(weight_all_regular);
    std::map<std::string, uint256> keys{{"mn-1", hash_of(901)}, {"mn-2", hash_of(902)}};
    s.set_signer_fp_fn([&keys](const std::string& k) -> std::optional<uint256> {
        auto it = keys.find(k);
        if (it == keys.end()) return std::nullopt;
        return it->second;
    });
    ASSERT_TRUE(s.add_trigger(mk_trig(95, TSH)));
    s.add_verified_funding_vote(hash_of(95), "mn-1", VOTE_OUTCOME_YES, 1);
    s.add_verified_funding_vote(hash_of(95), "mn-2", VOTE_OUTCOME_YES, 1);
    EXPECT_EQ(s.absolute_yes_count(hash_of(95)), 2);
    EXPECT_TRUE(s.get_best_superblock(TSH).has_value());
    // ProUpRegTx: mn-2's operator key changes — its old vote no longer verifies.
    keys["mn-2"] = hash_of(903);
    EXPECT_EQ(s.absolute_yes_count(hash_of(95)), 1);
    EXPECT_FALSE(s.get_best_superblock(TSH).has_value());
    // mn-1 leaves the list.
    keys.erase("mn-1");
    EXPECT_EQ(s.absolute_yes_count(hash_of(95)), 0);
    // A fresh vote under the new key counts again.
    s.add_verified_funding_vote(hash_of(95), "mn-2", VOTE_OUTCOME_YES, 5);
    EXPECT_EQ(s.absolute_yes_count(hash_of(95)), 1);
}

// ── T3. C2/C3 outstanding objects block BOTH verdicts, and clear by cycle ────
TEST(DashSuperblockTriState, OutstandingObjectsBlockBothVerdicts) {
    GovernanceStore s;
    s.set_funding_threshold(1);
    s.set_vote_weight_fn(weight_all_regular);
    auto verdict = [&s](int32_t h) {
        return resolve_superblock_payments(s, h, tbudget(h), true);
    };
    ASSERT_EQ(verdict(TSH).verdict, SuperblockVerdict::NotTriggered);

    // Unparsed (unknown height): every height of the cycle is Unknown...
    s.note_outstanding(hash_of(90), GovOutstandingKind::Unparsed, 0);
    EXPECT_EQ(verdict(TSH).reason, "trigger-unparsed");
    EXPECT_EQ(verdict(TSH + 24).reason, "trigger-unparsed");
    // ...including a height our store holds a FUNDED trigger for.
    ASSERT_TRUE(s.add_trigger(mk_trig(91, TSH)));
    s.add_verified_funding_vote(hash_of(91), "mn-1", VOTE_OUTCOME_YES, 1);
    EXPECT_EQ(verdict(TSH).verdict, SuperblockVerdict::Unknown);
    // The superblock connects: the cycle's unknown-height records end.
    s.prune_cycle();
    EXPECT_EQ(verdict(TSH).verdict, SuperblockVerdict::Triggered);
    s.prune_executed(TSH);
    ASSERT_EQ(verdict(TSH + 24).verdict, SuperblockVerdict::NotTriggered);

    // Height-bound records (store full / pending) block only their height and
    // are pruned with it.
    s.note_outstanding(hash_of(92), GovOutstandingKind::StoreFull, TSH + 24);
    s.note_outstanding(hash_of(93), GovOutstandingKind::UnverifiedPending, TSH + 48);
    EXPECT_EQ(verdict(TSH + 24).reason, "trigger-store-full");
    EXPECT_EQ(verdict(TSH + 48).reason, "trigger-unverified-pending");
    EXPECT_EQ(verdict(TSH + 72).verdict, SuperblockVerdict::NotTriggered);
    s.prune_executed(TSH + 24);
    EXPECT_EQ(verdict(TSH + 24).verdict, SuperblockVerdict::NotTriggered);
    EXPECT_EQ(verdict(TSH + 48).reason, "trigger-unverified-pending");
    EXPECT_TRUE(s.is_erased(hash_of(92)));

    // Overflow of the outstanding ledger is itself a blocker.
    GovernanceStore o;
    o.set_funding_threshold(1);
    for (size_t i = 0; i <= GovernanceStore::MAX_OUTSTANDING; ++i)
        o.note_outstanding(hash_of(5000 + i), GovOutstandingKind::StoreFull, TSH + 2400);
    EXPECT_TRUE(o.outstanding_overflow());
    EXPECT_EQ(resolve_superblock_payments(o, TSH, tbudget(TSH), true).reason,
              "trigger-outstanding-overflow");
    o.prune_cycle();
    EXPECT_FALSE(o.outstanding_overflow());
}

// ── T4. dashd tie-break: memcmp order of the raw hash, not arithmetic ────────
TEST(DashSuperblockTriState, TieBreakFollowsDashdMemcmpOrder) {
    // a: low byte 0x02, nothing else  => arithmetically SMALL, memcmp LARGE
    // b: low byte 0x01, top byte 0x01 => arithmetically LARGE, memcmp SMALL
    uint256 a, b;
    a.data()[0] = 0x02;
    b.data()[0] = 0x01;
    b.data()[31] = 0x01;
    ASSERT_TRUE(a < b) << "fixture: arithmetic order";
    ASSERT_TRUE(gov_hash_less_dashd(b, a)) << "fixture: memcmp order";

    GovernanceStore s;
    s.set_funding_threshold(1);
    s.set_vote_weight_fn(weight_all_regular);
    auto ta = mk_trig(0, TSH, "1.0"); ta.object_hash = a;
    auto tb = mk_trig(0, TSH, "2.0"); tb.object_hash = b;
    ASSERT_TRUE(s.add_trigger(ta));
    ASSERT_TRUE(s.add_trigger(tb));
    s.add_verified_funding_vote(a, "mn-1", VOTE_OUTCOME_YES, 1);
    s.add_verified_funding_vote(b, "mn-2", VOTE_OUTCOME_YES, 1);
    auto best = s.get_best_superblock(TSH);
    ASSERT_TRUE(best.has_value());
    EXPECT_EQ(best->object_hash, b)
        << "dashd keeps the first max in std::map<uint256> (memcmp) order";
    EXPECT_EQ(best->payments[0].amount, 200'000'000LL);
}

// ── T5. govobject_signature_hash — CGovernanceObject::GetSignatureHash ───────
// Governance::Object serialized WITHOUT vchSig (Dash Core v24
// governance/common.h:73-87): hashParent, revision(i32), time(i64),
// collateralHash, vchData (compactsize + RAW bytes), type(i32), outpoint.
// Assembled independently here byte by byte; also distinct from the identity
// hash of the same object.
TEST(DashSuperblockTriState, GovObjectSignatureHashPreimage) {
    const uint256 parent;                       // root object
    const uint256 collateral;                   // triggers carry no fee tx
    const uint256 op_hash = uint256_from_rpc_hex(
        "4ee3ff5074723d995f4cb957a954587c6c637a42655ada8f4054037b28d1e7a8");
    const uint32_t op_index = 95;
    const std::string json = trig_plain(TSH);
    const auto data = plain_bytes(json);
    const int64_t t = 1784232979;

    std::vector<unsigned char> pre;
    auto put = [&pre](const void* p, size_t n) {
        const auto* c = static_cast<const unsigned char*>(p);
        pre.insert(pre.end(), c, c + n);
    };
    auto le32 = [&put](uint32_t v) {
        unsigned char b[4] = {static_cast<unsigned char>(v), static_cast<unsigned char>(v >> 8),
                              static_cast<unsigned char>(v >> 16), static_cast<unsigned char>(v >> 24)};
        put(b, 4);
    };
    put(parent.data(), 32);
    le32(1);                                                       // revision
    le32(static_cast<uint32_t>(t)); le32(static_cast<uint32_t>(static_cast<uint64_t>(t) >> 32));
    put(collateral.data(), 32);
    ASSERT_LT(data.size(), 253u);
    pre.push_back(static_cast<unsigned char>(data.size()));       // compactsize
    put(data.data(), data.size());                                 // RAW, not hex
    le32(static_cast<uint32_t>(GOVERNANCE_OBJECT_TRIGGER));        // type
    put(op_hash.data(), 32);
    le32(op_index);
    const uint256 want = ::Hash(std::span<const unsigned char>(pre.data(), pre.size()));

    const uint256 got = govobject_signature_hash(parent, 1, t, collateral, data,
                                                 GOVERNANCE_OBJECT_TRIGGER, op_hash, op_index);
    EXPECT_EQ(got, want);
    EXPECT_NE(got, govobject_hash(parent, 1, t, data, op_hash, op_index, {}))
        << "the signing digest is not the identity hash";
    // Every signed field moves it.
    EXPECT_NE(got, govobject_signature_hash(parent, 2, t, collateral, data,
                                            GOVERNANCE_OBJECT_TRIGGER, op_hash, op_index));
    EXPECT_NE(got, govobject_signature_hash(parent, 1, t, collateral, data,
                                            GOVERNANCE_OBJECT_PROPOSAL, op_hash, op_index));
    EXPECT_NE(got, govobject_signature_hash(parent, 1, t, collateral, data,
                                            GOVERNANCE_OBJECT_TRIGGER, op_hash, op_index + 1));
}

// ── T6. maintainer: NotTriggered serves a normal coinbase end to end ─────────
TEST(DashSuperblockTriState, ProvenUnfundedHeightServesNormalCoinbase) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = 1'700'000'000;
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 1, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    ASSERT_TRUE(m.live());
    arm_tristate(m, now);

    st.set_is_superblock_fn([](uint32_t h) { return h == SBH; });
    st.set_superblock_resolver([&m](uint32_t h) { return m.superblock_resolution(h); });
    st.set_require_superblock_provider(true);
    st.set_superblock_sync_complete_fn([&m]() { return m.gov_sync_complete(); });

    auto e = st.make_embedded_work_inputs();
    ASSERT_TRUE(e.viable()) << "a PROVEN unfunded superblock height must serve: "
                            << st.describe_decline().value;
    EXPECT_TRUE(e.superblock_payments.empty()) << "normal coinbase, no treasury outputs";
    EXPECT_EQ(m.gov_not_triggered_served_height(), SBH);

    // A trigger for H shows up (no votes yet) => no longer provable => refuse,
    // and the decline names the gate.
    m.gov_store().add_trigger(mk_trig(80, static_cast<int32_t>(SBH)));
    auto d = st.describe_decline();
    EXPECT_FALSE(d.viable);
    EXPECT_EQ(d.cause, "superblock-refused");
    EXPECT_EQ(d.value, "trigger-present");
}

// ── T6b. MAINNET default: the unfunded verdict is never served ──────────────
// Without the explicit opt-in (main_dash enables it on testnet only, or with
// --embedded-superblock-unfunded-mainnet) a PROVEN-unfunded superblock height
// is still refused — exactly master's behaviour. The Triggered path is not
// affected.
TEST(DashSuperblockTriState, MainnetDefaultNeverServesNotTriggered) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = 1'700'000'000;
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 1, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    arm_tristate(m, now);
    m.set_not_triggered_enabled(false);          // the maintainer's own default
    {
        NodeCoinState fresh_st;
        CoinStateMaintainer fresh(fresh_st);
        EXPECT_FALSE(fresh.not_triggered_enabled()) << "default must be OFF";
    }
    st.set_is_superblock_fn([](uint32_t h) { return h == SBH; });
    st.set_superblock_resolver([&m](uint32_t h) { return m.superblock_resolution(h); });
    st.set_require_superblock_provider(true);
    st.set_superblock_sync_complete_fn([&m]() { return m.gov_sync_complete(); });

    auto r = m.superblock_resolution(SBH);
    EXPECT_EQ(r.verdict, SuperblockVerdict::Unknown);
    EXPECT_EQ(r.reason, "not-triggered-disabled");
    EXPECT_FALSE(st.make_embedded_work_inputs().viable());
    EXPECT_EQ(st.describe_decline().value, "not-triggered-disabled");
    EXPECT_EQ(m.gov_not_triggered_served_height(), 0u);

    // A funded trigger still serves (the gate is on the unfunded verdict only).
    ASSERT_TRUE(m.gov_store().add_trigger(mk_trig(96, static_cast<int32_t>(SBH))));
    m.gov_store().add_verified_funding_vote(hash_of(96), "mn-1", VOTE_OUTCOME_YES, 1);
    auto e = st.make_embedded_work_inputs();
    ASSERT_TRUE(e.viable()) << st.describe_decline().value;
    EXPECT_EQ(e.superblock_payments.size(), 1u);
}

// ── T7. C2 at the maintainer: signed-but-unparseable / store-full recorded ───
TEST(DashSuperblockTriState, MaintainerRecordsUnparsedAndStoreFullC2) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = 1'700'000'000;
    arm_tristate(m, now);
    m.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
        return CoinStateMaintainer::GovSigCheck::Valid;
    });
    ASSERT_EQ(m.superblock_resolution(SBH).verdict, SuperblockVerdict::NotTriggered);

    // A masternode-signed TRIGGER our parser rejects (here: the legacy nested
    // form dashd still unwraps): NotTriggered becomes impossible this cycle.
    m.on_govobject(trig_obj(81, "[[\"trigger\"," + trig_plain(static_cast<int32_t>(SBH)) + "]]"));
    now += 100;   // let R5 re-quiesce: the refusal must come from the record
    ASSERT_TRUE(m.gov_sync_complete());
    EXPECT_EQ(m.gov_store().trigger_count(), 0u);
    EXPECT_EQ(m.superblock_resolution(SBH).reason, "trigger-unparsed");
    EXPECT_EQ(m.superblock_resolution(SBH + 24).reason, "trigger-unparsed");

    // Store full: the 65th distinct trigger is recorded, not silently dropped.
    NodeCoinState st2;
    CoinStateMaintainer m2(st2);
    int64_t now2 = 1'700'000'000;
    arm_tristate(m2, now2);
    m2.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
        return CoinStateMaintainer::GovSigCheck::Valid;
    });
    for (size_t i = 0; i < GovernanceStore::MAX_TRIGGERS; ++i)
        ASSERT_TRUE(m2.gov_store().add_trigger(mk_trig(6000 + i, static_cast<int32_t>(SBH) + 240)));
    m2.on_govobject(trig_obj(82, trig_plain(static_cast<int32_t>(SBH))));
    now2 += 100;
    EXPECT_FALSE(m2.gov_store().has_trigger(hash_of(82)));
    EXPECT_EQ(m2.superblock_resolution(SBH).reason, "trigger-store-full");
}

// ── T8. C3: the masternode signature gates admission ────────────────────────
TEST(DashSuperblockTriState, MaintainerSignatureGateC3) {
    using Sig = CoinStateMaintainer::GovSigCheck;
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = 1'700'000'000;
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 3, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    arm_tristate(m, now);
    Sig answer = Sig::Invalid;
    m.set_object_verifier([&answer](const CoinStateMaintainer::GovObjectContext&) {
        return answer;
    });

    // A forged trigger (bad signature) is dropped exactly like dashd drops it:
    // not stored, not recorded — a forgery can neither win nor block the
    // unfunded verdict.
    for (uint64_t i = 0; i < 100; ++i)
        m.on_govobject(trig_obj(7000 + i, trig_plain(static_cast<int32_t>(SBH))));
    now += 100;
    EXPECT_EQ(m.gov_store().trigger_count(), 0u);
    EXPECT_EQ(m.gov_store().outstanding_count(), 0u);
    EXPECT_EQ(m.gov_triggers_rejected(), 100u);
    EXPECT_EQ(m.superblock_resolution(SBH).verdict, SuperblockVerdict::NotTriggered);

    // Not yet verifiable (signer outside a current DMN view): held aside,
    // never stored, and its height is Unknown.
    answer = Sig::CannotVerify;
    m.on_govobject(trig_obj(83, trig_plain(static_cast<int32_t>(SBH))));
    now += 100;
    EXPECT_EQ(m.gov_store().trigger_count(), 0u);
    EXPECT_EQ(m.gov_pending_objects(), 1u);
    EXPECT_EQ(m.superblock_resolution(SBH).reason, "trigger-unverified-pending");

    // The view catches up: the next connected block retries and admits it.
    answer = Sig::Valid;
    BlockType blk;
    blk.m_txs.push_back(make_cb(500'000'000, p2pkh_script(0x30)));
    bind_block(blk);
    m.on_block_connected(blk, SBH - 2);
    EXPECT_TRUE(m.gov_store().has_trigger(hash_of(83)));
    EXPECT_EQ(m.gov_pending_objects(), 0u);
    EXPECT_EQ(m.gov_store().outstanding_count(), 0u);
    // A stored trigger with no votes: present (C1), never "unfunded".
    EXPECT_EQ(m.superblock_resolution(SBH).reason, "trigger-present");

    // Unset verifier (production default before wiring): CannotVerify, never stored.
    NodeCoinState st2;
    CoinStateMaintainer m2(st2);
    int64_t now2 = 1'700'000'000;
    arm_tristate(m2, now2);
    m2.on_govobject(trig_obj(84, trig_plain(static_cast<int32_t>(SBH))));
    EXPECT_EQ(m2.gov_store().trigger_count(), 0u);
    EXPECT_EQ(m2.gov_store().outstanding_count(), 1u);
}

// ── T9. C4: per-trigger vote re-sync at H - window and H - 2; orphans ───────
TEST(DashSuperblockTriState, MaintainerVoteResyncAndOrphansC4) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = 1'700'000'000;
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 10, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    arm_tristate(m, now);
    m.set_superblock_maturity_window(DASH_SUPERBLOCK_MATURITY_WINDOW_TESTNET);
    std::vector<uint256> resync, fetched;
    m.set_on_trigger_vote_resync([&resync](const uint256& h) { resync.push_back(h); });
    m.set_on_gov_object_fetch([&fetched](const uint256& h) { fetched.push_back(h); });
    m.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
        return CoinStateMaintainer::GovSigCheck::Valid;
    });
    m.set_vote_verifier([](const CoinStateMaintainer::GovVoteContext&) { return true; });

    // ORPHAN: a funding YES arrives before its trigger. dashd keeps it; so do
    // we, and the unfunded verdict is unprovable until the parent lands.
    m.on_govvote(fund_vote(hash_of(85), VOTE_OUTCOME_YES), "mn-1");
    now += 100;
    EXPECT_EQ(m.gov_orphan_votes(), 1u);
    EXPECT_EQ(m.superblock_resolution(SBH).reason, "trigger-orphan-votes");
    ASSERT_EQ(fetched.size(), 1u);
    EXPECT_EQ(fetched[0], hash_of(85)) << "the missing parent is fetched";
    // A vote on a known PROPOSAL is never an orphan.
    m.on_govobject(hash_of(86), GOVERNANCE_OBJECT_PROPOSAL, plain_bytes("{}"));
    m.on_govvote(fund_vote(hash_of(86), VOTE_OUTCOME_YES), "mn-1");
    EXPECT_EQ(m.gov_orphan_votes(), 1u);

    // The parent arrives later: its buffered vote is tallied without any
    // re-download (the inv dedup cannot starve it).
    m.on_govobject(trig_obj(85, trig_plain(static_cast<int32_t>(SBH))));
    now += 100;
    EXPECT_EQ(m.gov_orphan_votes(), 0u);
    EXPECT_EQ(m.gov_store().absolute_yes_count(hash_of(85)), 1);
    auto r = m.superblock_resolution(SBH);
    ASSERT_EQ(r.verdict, SuperblockVerdict::Triggered) << r.reason;

    // C4 legs: tip H - window (A) and H - 2 (C, after the deferred 24.0.1 NO
    // votes) re-request the held trigger's votes. Leg B (H - late_lead = H-3
    // on testnet) re-primes (nProp=0) and leaves its vote re-sync to leg C on
    // the next block: the client's 360 s per-(peer, object) window would
    // otherwise suppress leg C. H-1 asks nothing (its vote burst would
    // re-open R5 right before H).
    int reprimes = 0;
    m.set_on_gov_reprime([&reprimes]() { ++reprimes; });
    ASSERT_EQ(m.late_lead(), 3);
    ASSERT_EQ(m.last_call_lead(), 2);
    auto connect = [&m](uint32_t h) {
        BlockType blk;
        blk.m_txs.push_back(make_cb(500'000'000, p2pkh_script(0x30)));
        bind_block(blk);
        m.on_block_connected(blk, h);
    };
    for (uint32_t h = SBH - 9; h <= SBH - 1; ++h) {
        connect(h);
        const size_t want =
            h < SBH - DASH_SUPERBLOCK_MATURITY_WINDOW_TESTNET ? 0u
            : h < SBH - 2                                     ? 1u
                                                              : 2u;
        ASSERT_EQ(resync.size(), want) << "after connecting h=" << h;
        ASSERT_EQ(reprimes, h < SBH - 3 ? 0 : 1) << "after connecting h=" << h;
    }
    EXPECT_EQ(resync[0], hash_of(85));
    EXPECT_EQ(resync[1], hash_of(85));
}

// ── T9b/T9c/T9d. C4 leg C: the deferred 24.0.1 NO votes move the verdict ────
// Dash Core 24.0.1 (#8131, governance/signing.cpp VoteGovernanceTriggers): a
// masternode whose own candidate matches no trigger (and that holds no YES
// vote in memory) holds its NO-FUNDING votes while nHeight +
// NO_VOTE_DEADLINE_BLOCKS (3) < H, then votes NO on every active trigger it
// has not voted on yet — at tip H-3. A masternode that votes YES NOs every
// other active trigger in the same call, and keeps NO-ing new triggers at
// once while its YES is in memory. A node that missed the relay of the H-3
// NOs keeps a stale tally and builds H from it: with superblock outputs the
// network no longer pays (T9b), or with the wrong trigger's outputs (T9c);
// dashd rejects either block. Leg C re-asks the triggers' votes at tip H-2,
// after the NOs exist. The rig's peers answer a re-sync asked on block t
// with the votes cast BEFORE block t (a vote cast on block t itself is still
// in flight) that they never announced to us. Master asks at H-8 and H-3
// only and keeps the stale tally.
namespace {

struct LateNoRig {
    NodeCoinState st;
    CoinStateMaintainer m{st};
    int64_t now{1'700'000'000};
    struct NetVote { uint256 parent; std::string key; uint32_t cast_at; };
    std::vector<NetVote> missed;                     // never relayed to us
    std::vector<std::pair<uint256, uint32_t>> asked; // (object, tip asked on)
    uint32_t tip{0};

    LateNoRig() {
        m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
        m.on_new_tip(SBH - 10, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                     140, 19, 1'700'000'100u, 0x20000000u);
        arm_tristate(m, now);
        m.set_superblock_maturity_window(DASH_SUPERBLOCK_MATURITY_WINDOW_TESTNET);
        m.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
            return CoinStateMaintainer::GovSigCheck::Valid;
        });
        m.set_vote_verifier([](const CoinStateMaintainer::GovVoteContext&) { return true; });
        m.set_on_trigger_vote_resync([this](const uint256& h) { asked.emplace_back(h, tip); });
    }
    void trigger(uint64_t id, const char* amt) {
        m.on_govobject(trig_obj(id, trig_plain(static_cast<int32_t>(SBH), amt)));
        ASSERT_TRUE(m.gov_store().has_trigger(hash_of(id)));
    }
    void vote(uint64_t id, int mn, int32_t outcome) {
        m.on_govvote(fund_vote(hash_of(id), outcome, 100), "mn-" + std::to_string(mn));
    }
    // mn's NO on trigger `id`, cast on block H-3 and missed by relay.
    void late_no(uint64_t id, int mn) {
        missed.push_back({hash_of(id), "mn-" + std::to_string(mn), static_cast<uint32_t>(SBH - 3)});
    }
    BlockType block() const {
        BlockType blk;
        blk.m_txs.push_back(make_cb(500'000'000, p2pkh_script(0x30)));
        bind_block(blk);
        return blk;
    }
    // Connect H-9 .. H-1; after each block the peers answer the re-syncs.
    void run_to_h_minus_1() {
        for (tip = SBH - 9; tip <= SBH - 1; ++tip) {
            m.on_block_connected(block(), tip);
            for (const auto& [h, at] : asked)
                for (const auto& v : missed)
                    if (v.parent == h && v.cast_at < at)
                        m.on_govvote(fund_vote(v.parent, VOTE_OUTCOME_NO, 200), v.key);
            asked.clear();
            now += 100;   // a block interval: R5 quiesces after any new votes
        }
    }
};

} // namespace

// T9b: the common case. mn-8 and mn-9 have no trigger of their own and NO
// the only trigger at H-3: it falls below the threshold, the network pays no
// superblock, and a held trigger at H means we cannot prove that either.
TEST(DashSuperblockTriState, LateNoVotesDropTheTriggerBelowThresholdC4) {
    LateNoRig r;
    r.trigger(93, "4.0");
    r.vote(93, 4, VOTE_OUTCOME_YES);
    r.vote(93, 5, VOTE_OUTCOME_YES);
    r.now += 100;
    ASSERT_EQ(r.m.superblock_resolution(SBH).verdict, SuperblockVerdict::Triggered);
    r.late_no(93, 8);
    r.late_no(93, 9);
    r.run_to_h_minus_1();
    EXPECT_EQ(r.m.gov_store().absolute_yes_count(hash_of(93)), 0) << "the H-3 NOs reached us";
    const auto res = r.m.superblock_resolution(SBH);
    EXPECT_NE(res.verdict, SuperblockVerdict::Triggered)
        << "serving the unfunded trigger's outputs loses the block";
    EXPECT_EQ(res.verdict, SuperblockVerdict::Unknown) << res.reason;
    EXPECT_EQ(res.reason, "trigger-present");
}

// T9c: the winner flips (a vote set Core 24.0.1 produces). mn-1..5 vote YES
// on B (and B is the only trigger then). mn-1..3 restart (the 24.0.1 upgrade
// is a restart) after the approved proposal set moved: the YES is no longer
// in their memory, their candidate matches no trigger, so they defer. A
// appears: mn-4 and mn-5 still hold their YES in memory and NO A at once;
// mn-6..9 back A, voting YES A and NO B. Before H-3: A = 4 - 2 = 2 leads
// B = 5 - 4 = 1. At H-3 mn-1..3 NO every trigger they have not voted on — A,
// not B: A = -1, B = 1 wins.
TEST(DashSuperblockTriState, LateNoVotesFlipTheWinnerC4) {
    LateNoRig r;
    r.trigger(91, "3.0");   // B
    for (int mn = 1; mn <= 5; ++mn) r.vote(91, mn, VOTE_OUTCOME_YES);
    r.trigger(92, "4.0");   // A
    for (int mn = 4; mn <= 5; ++mn) r.vote(92, mn, VOTE_OUTCOME_NO);
    for (int mn = 6; mn <= 9; ++mn) {
        r.vote(92, mn, VOTE_OUTCOME_YES);
        r.vote(91, mn, VOTE_OUTCOME_NO);
    }
    r.now += 100;
    ASSERT_EQ(r.m.gov_store().absolute_yes_count(hash_of(92)), 2);
    ASSERT_EQ(r.m.gov_store().absolute_yes_count(hash_of(91)), 1);
    auto best = r.m.gov_store().get_best_superblock(static_cast<int32_t>(SBH));
    ASSERT_TRUE(best.has_value());
    ASSERT_EQ(best->object_hash, hash_of(92)) << "before H-3 the network agrees: A leads";
    for (int mn = 1; mn <= 3; ++mn) r.late_no(92, mn);
    r.run_to_h_minus_1();
    EXPECT_EQ(r.m.gov_store().absolute_yes_count(hash_of(92)), -1) << "the H-3 NOs reached us";
    EXPECT_EQ(r.m.gov_store().absolute_yes_count(hash_of(91)), 1);
    best = r.m.gov_store().get_best_superblock(static_cast<int32_t>(SBH));
    ASSERT_TRUE(best.has_value());
    EXPECT_EQ(best->object_hash, hash_of(91)) << "serving A's outputs loses the block";
    const auto res = r.m.superblock_resolution(SBH);
    ASSERT_EQ(res.verdict, SuperblockVerdict::Triggered) << res.reason;
    ASSERT_EQ(res.payments.size(), 1u);
    EXPECT_EQ(res.payments[0].amount, 300'000'000LL) << "B's payment (3 DASH), not A's (4)";
}

// T9d: the healthy node. A re-sync answered with votes we already hold
// (production votes carry their id) is memo hits only: R5 stays complete on
// every block, including right after leg C, so H still serves. Only a NEW
// vote re-arms the quiescence window.
TEST(DashSuperblockTriState, LegCRedeliveryOfKnownVotesKeepsR5CompleteC4) {
    LateNoRig r;
    r.trigger(94, "4.0");
    std::vector<std::pair<CoinStateMaintainer::GovVoteContext, std::string>> held;
    for (int mn = 1; mn <= 3; ++mn) {
        auto v = fund_vote(hash_of(94), VOTE_OUTCOME_YES, 100);
        v.vote_id = hash_of(1000 + mn);
        held.emplace_back(v, "mn-" + std::to_string(mn));
        r.m.on_govvote(v, held.back().second);
    }
    r.now += 100;
    ASSERT_TRUE(r.m.gov_sync_complete());
    const uint64_t hits0 = r.m.gov_votes_memo_hits();
    int asks = 0;
    for (r.tip = SBH - 9; r.tip <= SBH - 1; ++r.tip) {
        r.now += 100;
        r.m.on_block_connected(r.block(), r.tip);
        if (!r.asked.empty()) ++asks;
        for (const auto& [h, at] : r.asked)
            for (const auto& [v, key] : held)
                if (v.parent_hash == h) r.m.on_govvote(v, key);
        r.asked.clear();
        EXPECT_TRUE(r.m.gov_sync_complete())
            << "re-delivered known votes must not re-arm R5 (after h=" << r.tip << ")";
    }
    EXPECT_EQ(asks, 2) << "legs A (H-8) and C (H-2)";
    EXPECT_EQ(r.m.gov_votes_memo_hits() - hits0, 6u);
    EXPECT_EQ(r.m.superblock_resolution(SBH).verdict, SuperblockVerdict::Triggered);
    // A NEW vote is news: R5 re-arms for the quiescence window (30 s here).
    auto v = fund_vote(hash_of(94), VOTE_OUTCOME_YES, 300);
    v.vote_id = hash_of(1009);
    r.m.on_govvote(v, "mn-9");
    EXPECT_FALSE(r.m.gov_sync_complete());
    r.now += 31;
    EXPECT_TRUE(r.m.gov_sync_complete());
}

// ── T10. executed triggers are history: never stored, pruned every block ─────
TEST(DashSuperblockTriState, ExecutedTriggerIsHistoryAndPruned) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = 1'700'000'000;
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    // Restart AFTER the superblock at SBH executed (mainnet tenant: the
    // executed 2558864 trigger re-synced and sat in the store).
    // (Beyond the reorg-keep depth: within it a trigger stays resolvable.)
    m.on_new_tip(SBH + 40, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    arm_tristate(m, now);
    m.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
        return CoinStateMaintainer::GovSigCheck::Valid;
    });
    m.set_vote_verifier([](const CoinStateMaintainer::GovVoteContext&) { return true; });
    m.on_govobject(trig_obj(87, trig_plain(static_cast<int32_t>(SBH))));
    EXPECT_EQ(m.gov_store().trigger_count(), 0u) << "an executed trigger is not stored";
    EXPECT_TRUE(m.gov_store().is_erased(hash_of(87)));
    // Its re-synced votes are history too: no orphan, no blocker.
    m.on_govvote(fund_vote(hash_of(87), VOTE_OUTCOME_YES), "mn-1");
    EXPECT_EQ(m.gov_orphan_votes(), 0u);
    EXPECT_EQ(m.gov_store().outstanding_count(), 0u);

    // A trigger held for SBH+48 survives the reorg-keep depth past its
    // height, then is pruned by the next block — even a NON-superblock block
    // (the restart case never crosses H itself).
    ASSERT_TRUE(m.gov_store().add_trigger(mk_trig(88, static_cast<int32_t>(SBH) + 48)));
    BlockType blk;
    blk.m_txs.push_back(make_cb(500'000'000, p2pkh_script(0x30)));
    bind_block(blk);
    m.on_block_connected(blk, SBH + 48 + 31);
    EXPECT_EQ(m.gov_store().trigger_count(), 1u) << "kept within the reorg depth";
    m.on_block_connected(blk, SBH + 48 + 32);
    EXPECT_EQ(m.gov_store().trigger_count(), 0u);
    EXPECT_TRUE(m.gov_store().is_erased(hash_of(88)));
}

// ── T11. C5 reverse R6: the network paid a superblock we called absent ──────
// A not-triggered superblock height's coinbase is capped at subsidy + fees
// (dashd payments.cpp:365-373). Fee-free ceiling from the coinbase's OWN
// masternode payment: R = GetMasternodePayment(h, subsidy + fees) =
// (subsidy + fees) * 3 / 4, paid as [platform OP_RETURN P] + MN outputs
// (payments.cpp:131-199), so subsidy + fees <= (4R + 3) / 3.
namespace {
constexpr uint32_t SBH2 = 2'160'000;   // cycle-24 multiple, past mainnet MN_RR (P > 0)

struct C5Rig {
    NodeCoinState st;
    CoinStateMaintainer m{st};
    int64_t now{1'700'000'000};
    int64_t P{0};
    explicit C5Rig() {
        m.on_mn_list_update(single_mn(p2pkh_script(0x30)), /*as_of_height=*/SBH2 - 1);
        m.on_new_tip(SBH2 - 1, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                     140, 19, 1'700'000'100u, 0x20000000u);
        arm_tristate(m, now);
        P = compute_dash_platform_reward_post_v20_mn_rr(SBH2, st.mn_rr_height());
    }
    // [miner, OP_RETURN P, MN (R - P)] (+ extra)
    BlockType block(int64_t miner, int64_t R,
                    const std::vector<std::pair<int64_t, std::vector<unsigned char>>>& extra = {},
                    bool with_platform = true) {
        BlockType blk;
        auto cb = make_cb(miner, p2pkh_script(0x40));
        ::bitcoin_family::coin::TxOut o;
        if (with_platform) {
            o.value = P;
            o.scriptPubKey.m_data = {0x6a};
            cb.vout.push_back(o);
        }
        o.value = R - P;
        o.scriptPubKey.m_data = p2pkh_script(0x30);
        cb.vout.push_back(o);
        for (const auto& [v, s] : extra) {
            o.value = v;
            o.scriptPubKey.m_data = s;
            cb.vout.push_back(o);
        }
        blk.m_txs.push_back(cb);
        bind_block(blk);
        return blk;
    }
};
} // namespace

TEST(DashSuperblockTriState, ReverseCheckConfirmsUnfundedCoinbaseC5) {
    C5Rig rig;
    ASSERT_GT(rig.P, 0);
    ASSERT_EQ(rig.m.superblock_resolution(SBH2).verdict, SuperblockVerdict::NotTriggered);
    // R = 3e9 => block value <= 4e9 + 1. Miner 1e9 => total 4e9: a normal block.
    rig.m.on_block_connected(rig.block(1'000'000'000, 3'000'000'000LL), SBH2);
    EXPECT_FALSE(rig.m.gov_desync_latched()) << rig.m.gov_desync_reason();
}

TEST(DashSuperblockTriState, ReverseCheckLatchesOnPaidSuperblockC5) {
    C5Rig rig;
    ASSERT_EQ(rig.m.superblock_resolution(SBH2).verdict, SuperblockVerdict::NotTriggered);
    // Same block plus a 5 DASH treasury output: total 4.5e9 > ceiling.
    rig.m.on_block_connected(
        rig.block(1'000'000'000, 3'000'000'000LL,
                  {{500'000'000, std::vector<unsigned char>(kScriptYeRZ.begin(), kScriptYeRZ.end())}}),
        SBH2);
    EXPECT_TRUE(rig.m.gov_desync_latched());
    EXPECT_NE(rig.m.gov_desync_reason().find("paid a superblock"), std::string::npos)
        << rig.m.gov_desync_reason();
    // Fail closed for every later cycle.
    EXPECT_EQ(rig.m.superblock_resolution(SBH2 + 24).reason, "trigger-latched");
}

TEST(DashSuperblockTriState, ReverseCheckUnprovableIsLoggedNotLatchedC5) {
    C5Rig rig;
    // No platform OP_RETURN: our own MN view cannot re-derive the payment.
    // That is not evidence about governance — counted + logged, NOT latched
    // (MED-5); the latch needs positive evidence of a paid superblock.
    rig.m.on_block_connected(rig.block(1'000'000'000, 3'000'000'000LL, {}, false), SBH2);
    EXPECT_FALSE(rig.m.gov_desync_latched()) << rig.m.gov_desync_reason();
    EXPECT_EQ(rig.m.gov_c5_unverified(), 1u);
}

TEST(DashSuperblockTriState, ReverseCheckMnViewNotAtParentIsNotLatchedC5) {
    C5Rig rig;
    // The payee view is one block behind (not at the parent): not latched.
    rig.m.on_mn_list_update(single_mn(p2pkh_script(0x30)), SBH2 - 2);
    rig.m.on_block_connected(
        rig.block(1'000'000'000, 3'000'000'000LL,
                  {{500'000'000, std::vector<unsigned char>(kScriptYeRZ.begin(), kScriptYeRZ.end())}}),
        SBH2);
    EXPECT_FALSE(rig.m.gov_desync_latched()) << rig.m.gov_desync_reason();
    EXPECT_EQ(rig.m.gov_c5_unverified(), 1u);
}

// ── MED-5: the desync latch lasts one following cycle, not until restart ───
TEST(DashSuperblockTriState, DesyncLatchLiftsAfterTheNextCycle) {
    C5Rig rig;
    rig.m.on_block_connected(
        rig.block(1'000'000'000, 3'000'000'000LL,
                  {{500'000'000, std::vector<unsigned char>(kScriptYeRZ.begin(), kScriptYeRZ.end())}}),
        SBH2);
    ASSERT_TRUE(rig.m.gov_desync_latched());
    // The whole following cycle refuses...
    EXPECT_EQ(rig.m.superblock_resolution(SBH2 + 24).reason, "trigger-latched");
    BlockType nb;
    nb.m_txs.push_back(make_cb(500'000'000, p2pkh_script(0x30)));
    bind_block(nb);
    rig.m.on_block_connected(nb, SBH2 + 10);
    EXPECT_TRUE(rig.m.gov_desync_latched()) << "not lifted mid-cycle";
    // ...and the latch lifts once that cycle's superblock has connected.
    rig.m.on_block_connected(nb, SBH2 + 24);
    EXPECT_FALSE(rig.m.gov_desync_latched());
    EXPECT_NE(rig.m.superblock_resolution(SBH2 + 48).reason, "trigger-latched");
}

// ── MED-5: a reorg re-folding the superblock block sees the same view ──────
TEST(DashSuperblockTriState, ReorgRefoldOfSuperblockDoesNotFalseLatch) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 1, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    arm_trigger_confident(m);
    BlockType blk;
    auto cb = make_cb(500'000'000, p2pkh_script(0x30));
    ::bitcoin_family::coin::TxOut sb_out;
    sb_out.value = 500'000'000LL;
    sb_out.scriptPubKey.m_data.assign(kScriptYeRZ.begin(), kScriptYeRZ.end());
    cb.vout.push_back(sb_out);
    blk.m_txs.push_back(cb);
    bind_block(blk);
    m.on_block_connected(blk, SBH);
    ASSERT_FALSE(m.gov_desync_latched());
    EXPECT_EQ(m.gov_store().trigger_count(), 1u) << "kept for the reorg depth";
    // The same superblock block is folded again (reorg): still Triggered, still
    // matching — no NotTriggered re-resolution, no false latch.
    m.on_block_connected(blk, SBH);
    EXPECT_FALSE(m.gov_desync_latched()) << m.gov_desync_reason();
}

TEST(DashSuperblockTriState, ReverseCheckSkippedWhenNeverServableC5) {
    // R5 never completed and the unfunded verdict was never handed out: the
    // structural view is not evidence of anything we served — no latch.
    NodeCoinState st;
    CoinStateMaintainer m(st);
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)), SBH2 - 1);
    m.on_new_tip(SBH2 - 1, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    m.set_gov_params(true, DASH_GOV_MIN_QUORUM_TESTNET);
    m.set_superblock_ctx([](uint32_t h) { return h % 24 == 0; },
                         [](uint32_t h) { return superblock_budget(h, 24); });
    m.gov_store().set_funding_threshold(1);
    BlockType blk;
    auto cb = make_cb(4'500'000'000LL, p2pkh_script(0x40));
    blk.m_txs.push_back(cb);
    bind_block(blk);
    m.on_block_connected(blk, SBH2);
    EXPECT_FALSE(m.gov_desync_latched());
}

// ── MED-3: a settled vote is never re-verified and never re-arms R5 ────────
TEST(DashSuperblockTriState, VerifiedVoteMemoSkipsReverifyAndR5MED3) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = 1'700'000'000;
    arm_tristate(m, now);
    int verifies = 0;
    m.set_vote_verifier([&verifies](const CoinStateMaintainer::GovVoteContext&) {
        ++verifies;
        return true;
    });
    ASSERT_TRUE(m.gov_store().add_trigger(mk_trig(97, static_cast<int32_t>(SBH))));
    auto v = fund_vote(hash_of(97), VOTE_OUTCOME_YES);
    v.vote_id = hash_of(9701);
    m.on_govvote(v, "mn-1");
    EXPECT_EQ(verifies, 1);
    now += 100;
    ASSERT_TRUE(m.gov_sync_complete());
    // The per-object re-sync delivers it again: no BLS work, no R5 re-arm.
    for (int i = 0; i < 50; ++i) m.on_govvote(v, "mn-1");
    EXPECT_EQ(verifies, 1);
    EXPECT_EQ(m.gov_votes_memo_hits(), 50u);
    EXPECT_TRUE(m.gov_sync_complete()) << "a known vote must not reopen the sync";
    // A NEW vote still counts (and re-arms).
    auto v2 = fund_vote(hash_of(97), VOTE_OUTCOME_YES);
    v2.vote_id = hash_of(9702);
    m.on_govvote(v2, "mn-2");
    EXPECT_EQ(verifies, 2);
    EXPECT_FALSE(m.gov_sync_complete());
    EXPECT_EQ(m.gov_store().absolute_yes_count(hash_of(97)), 2);
}

// ── LOW-6: orphan-vote BLS work is bounded per peer ─────────────────────────
TEST(DashSuperblockTriState, OrphanVoteVerifyBudgetPerPeerLOW6) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = 1'700'000'000;
    arm_tristate(m, now);
    int verifies = 0;
    m.set_vote_verifier([&verifies](const CoinStateMaintainer::GovVoteContext&) {
        ++verifies;
        return false;                       // junk: every signature is bad
    });
    for (uint64_t i = 0; i < 4100; ++i) {
        auto v = fund_vote(hash_of(20000 + i), VOTE_OUTCOME_YES);
        v.vote_id = hash_of(30000 + i);
        v.peer_key = "hostile";
        v.vch_sig.assign(96, 0x11);           // BLS-shaped junk: costs a pairing
        m.on_govvote(v, "mn-x");
    }
    EXPECT_EQ(verifies, 4096) << "per-peer BLS budget";
    EXPECT_EQ(m.gov_orphans_dropped(), 4u);
    EXPECT_EQ(m.gov_store().outstanding_count(), 0u) << "junk never becomes a blocker";
    auto v = fund_vote(hash_of(40000), VOTE_OUTCOME_YES);
    v.vote_id = hash_of(40001);
    v.peer_key = "honest";
    v.vch_sig.assign(96, 0x22);
    m.on_govvote(v, "mn-y");
    EXPECT_EQ(verifies, 4097) << "another peer has its own budget";
}

// ── LOW-6: startup-window records are re-fetched once the view exists ──────
TEST(DashSuperblockTriState, StartupHeldRecordsRefetchedWhenViewCurrentLOW6) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = 1'700'000'000;
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 10, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    arm_tristate(m, now);
    bool current = false;
    m.set_gov_view_current_fn([&current]() { return current; });
    std::vector<uint256> fetched;
    m.set_on_gov_object_fetch([&fetched](const uint256& h) { fetched.push_back(h); });
    // A held record whose object did not fit the buffer (startup flood).
    m.gov_store().note_outstanding(hash_of(98), GovOutstandingKind::UnverifiedPending,
                                   static_cast<int32_t>(SBH));
    BlockType blk;
    blk.m_txs.push_back(make_cb(500'000'000, p2pkh_script(0x30)));
    bind_block(blk);
    m.on_block_connected(blk, SBH - 9);
    EXPECT_TRUE(fetched.empty()) << "nothing to gain before the view exists";
    EXPECT_EQ(m.superblock_resolution(SBH).reason, "trigger-unverified-pending");
    current = true;
    m.on_block_connected(blk, SBH - 8);
    ASSERT_EQ(fetched.size(), 1u);
    EXPECT_EQ(fetched[0], hash_of(98));
    // MED-C: the record is KEPT until the object really arrives — a fetch that
    // never delivers must not make us forget a real competing trigger.
    EXPECT_EQ(m.gov_store().outstanding_count(), 1u);
    EXPECT_EQ(m.superblock_resolution(SBH).reason, "trigger-unverified-pending");
    m.on_block_connected(blk, SBH - 7);
    EXPECT_EQ(fetched.size(), 1u) << "fetched once per cycle, not every block";
    // The object arrives and verifies: admitted, record released.
    m.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
        return CoinStateMaintainer::GovSigCheck::Valid;
    });
    m.on_govobject(trig_obj(98, trig_plain(static_cast<int32_t>(SBH))));
    EXPECT_TRUE(m.gov_store().has_trigger(hash_of(98)));
    EXPECT_EQ(m.gov_store().outstanding_count(), 0u);
}

// MED-C: a held record that already has a masternode YES becomes an
// orphan-YES parent when re-fetched (cycle-wide blocker), and an Invalid
// re-arrival keeps it.
TEST(DashSuperblockTriState, HeldRecordWithOrphanYesBecomesOrphanYesParentMEDC) {
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = 1'700'000'000;
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    m.on_new_tip(SBH - 10, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    arm_tristate(m, now);
    m.set_gov_view_current_fn([]() { return true; });
    std::vector<uint256> fetched;
    m.set_on_gov_object_fetch([&fetched](const uint256& h) { fetched.push_back(h); });
    m.set_vote_verifier([](const CoinStateMaintainer::GovVoteContext&) { return true; });
    m.gov_store().note_outstanding(hash_of(99), GovOutstandingKind::UnverifiedPending,
                                   static_cast<int32_t>(SBH));
    auto v = fund_vote(hash_of(99), VOTE_OUTCOME_YES);
    v.vote_id = hash_of(9901);
    m.on_govvote(v, "mn-1");
    ASSERT_EQ(m.gov_orphan_votes(), 1u);
    BlockType blk;
    blk.m_txs.push_back(make_cb(500'000'000, p2pkh_script(0x30)));
    bind_block(blk);
    m.on_block_connected(blk, SBH - 9);
    EXPECT_EQ(m.gov_store().outstanding_kind(hash_of(99)), GovOutstandingKind::OrphanYesVote);
    EXPECT_EQ(m.superblock_resolution(SBH + 24).reason, "trigger-orphan-votes")
        << "an orphan-YES parent blocks the whole cycle";
    // The object comes back with a bad signature: still blocked (a real
    // masternode wanted it funded — our check disagrees with the network).
    m.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
        return CoinStateMaintainer::GovSigCheck::Invalid;
    });
    m.on_govobject(trig_obj(99, trig_plain(static_cast<int32_t>(SBH))));
    EXPECT_EQ(m.gov_store().outstanding_kind(hash_of(99)), GovOutstandingKind::OrphanYesVote);
}

// ── Trigger height admission (Dash Core v24.0.6) ────────────────────────────
// dashd stores a trigger only when its event height is a valid superblock
// height (CSuperblock::IsValidBlockHeight, governance/superblock.cpp:122-127,
// checked by the constructor at :96-98) and is at most two cycles ahead of the
// tip (CSuperblock::IsExpired, :370-373, applied by AddTrigger at :479 with the
// tip height). Mainnet: start 614,820, cycle 16,616; testnet: 4,200 / 24;
// regtest values are taken from dash_superblock_start_block/_cycle.
namespace {

constexpr int32_t kMainSb    = 2'592'096;   // 156 x 16,616: a mainnet superblock
constexpr int32_t kMainCycle = DASH_SUPERBLOCK_CYCLE_MAINNET;

// A maintainer with the network's governance params, every trigger signature
// verifying, and (tip >= 0) a serve tip at height `tip`. Regtest rides the
// testnet identity (testnet true, regtest true), as main_dash passes it.
struct AdmitRig {
    NodeCoinState st;
    CoinStateMaintainer m{st};
    bool testnet;

    explicit AdmitRig(bool tn, int64_t tip = -1, bool regtest = false) : testnet(tn) {
        m.set_now_fn([]() { return kTrigTime; });   // the triggers' creation time
        m.set_gov_params(testnet, testnet ? DASH_GOV_MIN_QUORUM_TESTNET
                                          : DASH_GOV_MIN_QUORUM_MAINNET, regtest);
        m.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
            return CoinStateMaintainer::GovSigCheck::Valid;
        });
        m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
        if (tip >= 0) set_tip(static_cast<uint32_t>(tip));
    }
    void set_tip(uint32_t h) {
        m.on_new_tip(h, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                     testnet ? 140 : 76, testnet ? 19 : 16, 1'700'000'100u, 0x20000000u);
    }
    // Deliver a verified trigger for `h` as object `id`; true when it was stored.
    bool offer(uint64_t id, int32_t h) {
        const std::string addr = testnet ? "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A" : kDashP2PkhMain;
        m.on_govobject(trig_obj(id, trigger_json(h, addr, "5.0", kPropHash)));
        return m.gov_store().has_trigger(hash_of(id));
    }
};

} // namespace

// A verified mainnet trigger at 2,592,097 (one past a superblock height) is
// not stored and leaves no record; the superblock height itself is; a cycle
// multiple below the start block is not.
TEST(DashSuperblockTriState, TriggerAtNonSuperblockHeightNotAdmitted) {
    AdmitRig r(/*testnet=*/false, /*tip=*/kMainSb - 2'096);   // tip 2,590,000
    EXPECT_FALSE(r.offer(1101, kMainSb + 1)) << "a verified trigger at 2,592,097 was stored";
    EXPECT_EQ(r.m.gov_store().outstanding_count(), 0u) << "a trigger not admitted must not block";
    EXPECT_FALSE(r.m.gov_store().is_erased(hash_of(1101)));
    EXPECT_EQ(r.m.gov_triggers_height_refused(), 1u);
    EXPECT_TRUE(r.offer(1102, kMainSb)) << "the superblock height itself is admitted";
    EXPECT_EQ(r.m.gov_triggers_height_refused(), 1u);
    // No tip: only IsValidBlockHeight applies.
    AdmitRig n(/*testnet=*/false);
    EXPECT_FALSE(n.offer(1103, 37 * kMainCycle)) << "614,792: a cycle multiple below 614,820";
    EXPECT_TRUE(n.offer(1104, 38 * kMainCycle)) << "631,408: the first mainnet superblock";
}

// h == tip + 2 cycles is admitted (IsExpired's comparison is strict); one
// block less of tip rejects it. The rule is checked against the tip at
// delivery, so the same object delivered again once the tip has moved is
// admitted.
TEST(DashSuperblockTriState, TriggerMoreThanTwoCyclesAheadNotAdmitted) {
    AdmitRig at(/*testnet=*/false, kMainSb - 2 * kMainCycle);
    EXPECT_TRUE(at.offer(1111, kMainSb)) << "tip + 2 cycles exactly must be admitted";
    AdmitRig past(/*testnet=*/false, kMainSb - 2 * kMainCycle - 1);
    EXPECT_FALSE(past.offer(1112, kMainSb)) << "tip + 2 cycles + 1 must not be admitted";
    EXPECT_EQ(past.m.gov_store().outstanding_count(), 0u);
    AdmitRig tip(/*testnet=*/false, kMainSb);
    EXPECT_TRUE(tip.offer(1113, kMainSb + 2 * kMainCycle));
    EXPECT_FALSE(tip.offer(1114, kMainSb + 3 * kMainCycle));
    past.set_tip(kMainSb - 2 * kMainCycle);
    EXPECT_TRUE(past.offer(1112, kMainSb)) << "an ahead-of-tip rejection must not be final";
}

// Testnet uses its own start block and cycle (4,200 / 24).
TEST(DashSuperblockTriState, TriggerHeightAdmissionUsesTestnetParams) {
    AdmitRig r(/*testnet=*/true, /*tip=*/TSH - 48);
    EXPECT_TRUE(r.offer(1121, TSH)) << "tip + 2 testnet cycles is admitted";
    EXPECT_FALSE(r.offer(1122, TSH + 24)) << "tip + 3 testnet cycles is too far ahead";
    EXPECT_FALSE(r.offer(1123, TSH - 12)) << "not a multiple of the testnet cycle";
    AdmitRig past(/*testnet=*/true, TSH - 49);
    EXPECT_FALSE(past.offer(1124, TSH));
    AdmitRig n(/*testnet=*/true);
    EXPECT_FALSE(n.offer(1125, 4'176)) << "a cycle multiple below the testnet start block";
    EXPECT_TRUE(n.offer(1126, 4'200)) << "the testnet start block is a superblock height";
}

// Regtest uses its own start block and cycle (set_gov_params' regtest flag).
TEST(DashSuperblockTriState, TriggerHeightAdmissionUsesRegtestParams) {
    const int start = dash_superblock_start_block(/*testnet=*/true, /*regtest=*/true);
    const int cycle = dash_superblock_cycle(/*testnet=*/true, /*regtest=*/true);
    AdmitRig r(/*testnet=*/true, /*tip=*/start, /*regtest=*/true);
    EXPECT_TRUE(r.offer(1151, start + cycle)) << "a regtest superblock height was not admitted";
    EXPECT_TRUE(r.offer(1152, start + 2 * cycle)) << "tip + 2 regtest cycles is admitted";
    EXPECT_FALSE(r.offer(1153, start + 3 * cycle)) << "tip + 3 regtest cycles is too far ahead";
    EXPECT_FALSE(r.offer(1154, start + cycle + 1)) << "not a multiple of the regtest cycle";
    EXPECT_FALSE(r.offer(1155, start - cycle)) << "a cycle multiple below the regtest start block";
    EXPECT_EQ(r.m.gov_triggers_height_refused(), 3u);
}

// The ahead-of-tip rule keeps the last serve tip height after the serve tip
// is invalidated; it is skipped only before the first serve tip.
TEST(DashSuperblockTriState, TriggerAheadOfLastTipNotAdmittedAfterInvalidate) {
    AdmitRig r(/*testnet=*/false, kMainSb - 2 * kMainCycle);
    r.m.on_invalidate();
    ASSERT_FALSE(r.m.have_tip());
    EXPECT_FALSE(r.offer(1161, kMainSb + kMainCycle))
        << "a trigger three cycles ahead of the last tip was stored";
    EXPECT_EQ(r.m.gov_triggers_height_refused(), 1u);
    EXPECT_TRUE(r.offer(1162, kMainSb)) << "two cycles ahead of the last tip is admitted";
}

// What a trigger that is not admitted leaves behind.
TEST(DashSuperblockTriState, NotAdmittedTriggerRecords) {
    using Sig = CoinStateMaintainer::GovSigCheck;
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = 1'700'000'000;
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    arm_tristate(m, now);
    Sig answer = Sig::CannotVerify;
    m.set_object_verifier([&answer](const CoinStateMaintainer::GovObjectContext&) {
        return answer;
    });
    // Held before the first serve tip (the ahead-of-tip rule needs one) ...
    m.on_govobject(trig_obj(1131, trig_plain(static_cast<int32_t>(SBH) + 240)));
    ASSERT_EQ(m.gov_pending_objects(), 1u);
    ASSERT_EQ(m.gov_store().outstanding_count(), 1u);
    // ... and dropped, held copy and record, when delivered again once the tip
    // puts it more than two cycles ahead.
    m.on_new_tip(SBH - 10, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                 140, 19, 1'700'000'100u, 0x20000000u);
    m.on_govobject(trig_obj(1131, trig_plain(static_cast<int32_t>(SBH) + 240)));
    EXPECT_EQ(m.gov_pending_objects(), 0u);
    EXPECT_EQ(m.gov_store().outstanding_count(), 0u);
    // A not-yet-verifiable trigger at a non-superblock height is never held.
    m.on_govobject(trig_obj(1132, trig_plain(static_cast<int32_t>(SBH) + 1)));
    EXPECT_EQ(m.gov_pending_objects(), 0u);
    EXPECT_EQ(m.gov_store().outstanding_count(), 0u);
    // A masternode YES already buffered for the object keeps the unfunded
    // verdict unprovable, as for an invalid signature.
    m.set_vote_verifier([](const CoinStateMaintainer::GovVoteContext&) { return true; });
    auto v = fund_vote(hash_of(1133), VOTE_OUTCOME_YES);
    v.vote_id = hash_of(11331);
    m.on_govvote(v, "mn-1");
    answer = Sig::Valid;
    m.on_govobject(trig_obj(1133, trig_plain(static_cast<int32_t>(SBH) + 1)));
    EXPECT_FALSE(m.gov_store().has_trigger(hash_of(1133)));
    EXPECT_EQ(m.gov_store().outstanding_kind(hash_of(1133)), GovOutstandingKind::OrphanYesVote);
    EXPECT_EQ(m.superblock_resolution(SBH).reason, "trigger-orphan-votes");
    // An invalid height is final: delivered again it is a processed object,
    // not news (no R5 re-arm).
    now += 100;
    ASSERT_TRUE(m.gov_sync_complete());
    const uint64_t seen_before = m.gov_triggers_seen();
    m.on_govobject(trig_obj(1132, trig_plain(static_cast<int32_t>(SBH) + 1)));
    EXPECT_EQ(m.gov_triggers_seen(), seen_before) << "an invalid height was processed again";
    EXPECT_TRUE(m.gov_sync_complete()) << "a processed object re-armed R5";
    EXPECT_EQ(m.gov_triggers_height_refused(), 3u);
}

// ── Per-masternode trigger rate check (Dash Core v24.0.7) ───────────────────
// dashd keeps the creation times of the last 5 triggers it took from each
// masternode (CRateCheckBuffer) and takes a new one only if its time is within
// [now - 2 cycles, now + 1 h] and the rate of the buffer with it added stays
// below 2 * 1.1 / cycle seconds (MasternodeRateCheck). Since v24.0.7
// (3313adc4e) a trigger's time is added only once AddTrigger keeps it
// (MasternodeRateUpdate), and one that cannot be kept is dropped before its
// signature is checked (CheckTrigger).
namespace {

using RateKey = TriggerRateLimiter::Key;
constexpr int64_t kTnCycleSecs = int64_t{DASH_SUPERBLOCK_CYCLE_TESTNET} * 150;   // 3,600 s

RateKey rate_mn(uint64_t n) { return {hash_of(0x7100000000000000ULL + n), static_cast<uint32_t>(n)}; }

// Times held for masternode `mn`, or -1 when it has no buffer.
int held(const TriggerRateLimiter& l, const RateKey& mn) {
    const TriggerRateBuffer* b = l.find(mn);
    return b ? b->count() : -1;
}

// A trigger for `h` from masternode `mn` created at `time`, as object `id`.
CoinStateMaintainer::GovObjectContext rate_obj(uint64_t id, int32_t h, const RateKey& mn,
                                               int64_t time, bool testnet) {
    const std::string addr = testnet ? "yeRZBWYfeNE4yVUHV4ZLs83Ppn9aMRH57A" : kDashP2PkhMain;
    auto o = trig_obj(id, trigger_json(h, addr, "5.0", kPropHash));
    o.mn_outpoint_hash  = mn.first;
    o.mn_outpoint_index = mn.second;
    o.time              = time;
    return o;
}

} // namespace

// CRateCheckBuffer: count, min, max and rate, with the oldest time dropped
// once 5 are held.
TEST(DashTriggerRate, BufferMatchesCore) {
    TriggerRateBuffer b;
    EXPECT_EQ(b.count(), 0);
    EXPECT_EQ(b.rate(), 0.0);
    EXPECT_EQ(b.min_time(), std::numeric_limits<int64_t>::max());
    EXPECT_EQ(b.max_time(), 0);
    for (int64_t t : {130, 100, 140, 110}) b.add(t);
    EXPECT_EQ(b.count(), 4);
    EXPECT_EQ(b.rate(), 0.0) << "fewer than 5 times: rate 0";
    b.add(120);
    EXPECT_EQ(b.count(), 5);
    EXPECT_EQ(b.min_time(), 100);
    EXPECT_EQ(b.max_time(), 140);
    EXPECT_EQ(b.rate(), 5.0 / 40.0);
    b.add(1000);   // drops 130, the oldest added, not the smallest
    EXPECT_EQ(b.count(), 5);
    EXPECT_EQ(b.min_time(), 100);
    EXPECT_EQ(b.max_time(), 1000);
    b.add(1000);   // drops 100
    EXPECT_EQ(b.min_time(), 110);
    TriggerRateBuffer eq;
    for (int i = 0; i < 5; ++i) eq.add(7);
    EXPECT_EQ(eq.rate(), 1.0e10) << "equal times: infinite rate";
    static_assert(superblock_cycle_seconds(DASH_SUPERBLOCK_CYCLE_MAINNET) == 2'492'400);
    static_assert(superblock_cycle_seconds(DASH_SUPERBLOCK_CYCLE_TESTNET) == 3'600);
}

// MasternodeRateCheck: the time window edges, a masternode with no buffer, and
// the rate edge (5 times over 8,182 s pass, over 8,181 s do not, on testnet).
TEST(DashTriggerRate, CheckTimeWindowAndRate) {
    const int64_t now = kTrigTime;
    TriggerRateLimiter l;
    const auto a = rate_mn(1);
    EXPECT_EQ(l.check(a, now - 2 * kTnCycleSecs, now, kTnCycleSecs), TriggerRateVerdict::Ok);
    EXPECT_EQ(l.check(a, now - 2 * kTnCycleSecs - 1, now, kTnCycleSecs), TriggerRateVerdict::TooOld);
    EXPECT_EQ(l.check(a, now + 3600, now, kTnCycleSecs), TriggerRateVerdict::Ok);
    EXPECT_EQ(l.check(a, now + 3601, now, kTnCycleSecs), TriggerRateVerdict::TooNew);
    // Four at the same second: the fifth makes 5 equal times.
    for (uint64_t i = 0; i < 4; ++i) {
        ASSERT_EQ(l.check(a, now, now, kTnCycleSecs), TriggerRateVerdict::Ok) << i;
        l.note(a, now, hash_of(9000 + i));
    }
    EXPECT_EQ(l.check(a, now, now, kTnCycleSecs), TriggerRateVerdict::RateTooHigh);
    EXPECT_EQ(l.check(a, now, now, kTnCycleSecs), TriggerRateVerdict::RateTooHigh)
        << "check() must not change the buffer";
    EXPECT_EQ(held(l, a), 4);
    EXPECT_EQ(l.check(rate_mn(2), now, now, kTnCycleSecs), TriggerRateVerdict::Ok)
        << "another masternode has its own buffer";
    // Rate edge: max rate 2.2 / 3,600; 5 / 8,182 is below it, 5 / 8,181 is not.
    const int64_t t0 = now - 2 * kTnCycleSecs;
    TriggerRateLimiter e;
    const auto b = rate_mn(3);
    for (uint64_t i = 0; i < 4; ++i) e.note(b, t0 + 1000 * static_cast<int64_t>(i), hash_of(9100 + i));
    EXPECT_EQ(e.check(b, t0 + 8182, now, kTnCycleSecs), TriggerRateVerdict::Ok);
    EXPECT_EQ(e.check(b, t0 + 8181, now, kTnCycleSecs), TriggerRateVerdict::RateTooHigh);
    // An object is counted once.
    e.note(b, t0 + 8182, hash_of(9100));
    EXPECT_EQ(held(e, b), 4) << "an object already counted was counted again";
    EXPECT_TRUE(e.counted(hash_of(9103)));
    EXPECT_FALSE(e.counted(hash_of(9104)));
}

// A masternode's fifth trigger inside the rate window is not stored and leaves
// no record; another masternode's trigger still is.
TEST(DashTriggerRate, FifthTriggerFromOneMasternodeNotAdmitted) {
    AdmitRig r(/*testnet=*/false, /*tip=*/kMainSb - 2'096);
    const auto a = rate_mn(10);
    for (uint64_t i = 0; i < 4; ++i) {
        r.m.on_govobject(rate_obj(1201 + i, kMainSb, a, kTrigTime + static_cast<int64_t>(i), false));
        ASSERT_TRUE(r.m.gov_store().has_trigger(hash_of(1201 + i))) << i;
    }
    r.m.on_govobject(rate_obj(1205, kMainSb, a, kTrigTime + 4, false));
    EXPECT_FALSE(r.m.gov_store().has_trigger(hash_of(1205)))
        << "a masternode's fifth trigger inside the rate window was stored";
    EXPECT_EQ(r.m.gov_store().outstanding_count(), 0u) << "a refused trigger must not block";
    EXPECT_EQ(r.m.gov_triggers_rate_refused(), 1u);
    EXPECT_EQ(held(r.m.gov_trigger_rate(), a), 4) << "a refused trigger was counted";
    r.m.on_govobject(rate_obj(1206, kMainSb, rate_mn(11), kTrigTime + 4, false));
    EXPECT_TRUE(r.m.gov_store().has_trigger(hash_of(1206)));
    EXPECT_EQ(r.m.gov_triggers_rate_refused(), 1u);
}

// The time window at the maintainer (testnet cycle: 2 cycles = 7,200 s).
TEST(DashTriggerRate, CreationTimeOutsideTheWindowNotAdmitted) {
    AdmitRig r(/*testnet=*/true, /*tip=*/TSH - 48);
    r.m.on_govobject(rate_obj(1211, TSH, rate_mn(20), kTrigTime - 2 * kTnCycleSecs - 1, true));
    EXPECT_FALSE(r.m.gov_store().has_trigger(hash_of(1211))) << "too old";
    r.m.on_govobject(rate_obj(1212, TSH, rate_mn(21), kTrigTime + 3601, true));
    EXPECT_FALSE(r.m.gov_store().has_trigger(hash_of(1212))) << "more than 1 h ahead";
    EXPECT_EQ(r.m.gov_triggers_rate_refused(), 2u);
    EXPECT_EQ(r.m.gov_trigger_rate().size(), 0u);
    r.m.on_govobject(rate_obj(1213, TSH, rate_mn(22), kTrigTime - 2 * kTnCycleSecs, true));
    EXPECT_TRUE(r.m.gov_store().has_trigger(hash_of(1213)));
    r.m.on_govobject(rate_obj(1214, TSH, rate_mn(23), kTrigTime + 3600, true));
    EXPECT_TRUE(r.m.gov_store().has_trigger(hash_of(1214)));
}

// A trigger the event height rule refuses is not counted (Dash Core v24.0.7
// 3313adc4e), so after four of them a trigger at a valid height is admitted.
TEST(DashTriggerRate, TriggerRefusedForItsHeightNotCounted) {
    AdmitRig r(/*testnet=*/false, /*tip=*/kMainSb - 2'096);
    const auto a = rate_mn(30);
    for (uint64_t i = 0; i < 4; ++i)
        r.m.on_govobject(rate_obj(1221 + i, kMainSb + 1, a, kTrigTime, false));
    ASSERT_EQ(r.m.gov_triggers_height_refused(), 4u);
    EXPECT_EQ(held(r.m.gov_trigger_rate(), a), -1) << "a trigger refused for its height was counted";
    r.m.on_govobject(rate_obj(1225, kMainSb, a, kTrigTime, false));
    EXPECT_TRUE(r.m.gov_store().has_trigger(hash_of(1225)));
    EXPECT_EQ(r.m.gov_triggers_rate_refused(), 0u);
    EXPECT_EQ(held(r.m.gov_trigger_rate(), a), 1);
}

// A trigger delivered again is counted once and not checked again. Our store
// limit (StoreFull) is not dashd's, so a trigger it refuses still counts: with
// the store full of other masternodes' triggers, one from masternode `a` is
// counted, and delivered four more times it is still counted once.
TEST(DashTriggerRate, TriggerDeliveredAgainCountsOnce) {
    AdmitRig r(/*testnet=*/false, /*tip=*/kMainSb - 2'096);
    for (uint64_t i = 0; i < GovernanceStore::MAX_TRIGGERS; ++i) {
        r.m.on_govobject(rate_obj(12300 + i, kMainSb, rate_mn(400 + i), kTrigTime, false));
        ASSERT_TRUE(r.m.gov_store().has_trigger(hash_of(12300 + i))) << i;
    }
    const auto a = rate_mn(40);
    for (int i = 0; i < 5; ++i)
        r.m.on_govobject(rate_obj(1231, kMainSb, a, kTrigTime, false));
    EXPECT_FALSE(r.m.gov_store().has_trigger(hash_of(1231)));
    EXPECT_EQ(r.m.gov_store().outstanding_kind(hash_of(1231)), GovOutstandingKind::StoreFull);
    EXPECT_EQ(held(r.m.gov_trigger_rate(), a), 1) << "one object counted more than once";
    EXPECT_EQ(r.m.gov_triggers_rate_refused(), 0u)
        << "a counted trigger delivered again was checked again";
}

// What a refused trigger leaves: it is not remembered as processed (delivered
// again it is checked again), a held copy and its record are dropped, and a
// masternode YES already buffered for it keeps the unfunded verdict
// unprovable. A trigger whose signature cannot be checked is not counted.
TEST(DashTriggerRate, RefusedTriggerRecords) {
    using Sig = CoinStateMaintainer::GovSigCheck;
    NodeCoinState st;
    CoinStateMaintainer m(st);
    int64_t now = kTrigTime;
    m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
    arm_tristate(m, now);
    Sig answer = Sig::Valid;
    m.set_object_verifier([&answer](const CoinStateMaintainer::GovObjectContext&) {
        return answer;
    });
    const auto a = rate_mn(50);
    const int32_t h = static_cast<int32_t>(SBH);
    for (uint64_t i = 0; i < 4; ++i)
        m.on_govobject(rate_obj(1241 + i, h, a, now, true));
    ASSERT_EQ(m.gov_store().trigger_count(), 4u);
    // Not yet verifiable: held, not counted, not refused.
    answer = Sig::CannotVerify;
    m.on_govobject(rate_obj(1245, h, a, now, true));
    ASSERT_EQ(m.gov_pending_objects(), 1u);
    ASSERT_EQ(m.gov_store().outstanding_count(), 1u);
    EXPECT_EQ(m.gov_triggers_rate_refused(), 0u);
    EXPECT_EQ(held(m.gov_trigger_rate(), a), 4);
    // Verifiable on a later delivery: refused, held copy and record dropped.
    answer = Sig::Valid;
    m.on_govobject(rate_obj(1245, h, a, now, true));
    EXPECT_FALSE(m.gov_store().has_trigger(hash_of(1245)));
    EXPECT_EQ(m.gov_pending_objects(), 0u);
    EXPECT_EQ(m.gov_store().outstanding_count(), 0u);
    EXPECT_EQ(m.gov_triggers_rate_refused(), 1u);
    // Not final: delivered again, it is checked again.
    m.on_govobject(rate_obj(1245, h, a, now, true));
    EXPECT_EQ(m.gov_triggers_rate_refused(), 2u) << "a rate refusal was remembered as processed";
    // A masternode YES already buffered for a refused trigger, below the
    // funding threshold (one YES admits it at threshold 1: c5b9fda3c).
    m.gov_store().set_funding_threshold(2);
    m.set_vote_verifier([](const CoinStateMaintainer::GovVoteContext&) { return true; });
    auto v = fund_vote(hash_of(1246), VOTE_OUTCOME_YES);
    v.vote_id = hash_of(12461);
    m.on_govvote(v, "mn-1");
    m.on_govobject(rate_obj(1246, h, a, now, true));
    EXPECT_FALSE(m.gov_store().has_trigger(hash_of(1246)));
    EXPECT_EQ(m.gov_store().outstanding_kind(hash_of(1246)), GovOutstandingKind::OrphanYesVote);
    EXPECT_EQ(m.superblock_resolution(SBH).reason, "trigger-orphan-votes");
}

// The creation time reaches the maintainer from the governance feed, and the
// coin P2P client puts the message's nTime into the feed record.
TEST(DashTriggerRate, CreationTimeCarriedFromTheWire) {
    ::dash::interfaces::Node node;
    NodeCoinState st;
    CoinStateMaintainer m(st);
    m.set_now_fn([]() { return kTrigTime; });
    m.set_gov_params(/*testnet=*/false, DASH_GOV_MIN_QUORUM_MAINNET);
    m.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
        return CoinStateMaintainer::GovSigCheck::Valid;
    });
    auto sub = c2pool::dash::wire_govobject_ingest(node, m);
    ::dash::interfaces::Node::GovObjectRecord r;
    r.object_hash = hash_of(1251);
    r.object_type = GOVERNANCE_OBJECT_TRIGGER;
    r.vch_data = plain_bytes(trigger_json(kMainSb, kDashP2PkhMain, "5.0", kPropHash));
    r.mn_outpoint_hash = rate_mn(60).first;
    r.time = kTrigTime;
    node.new_govobject.happened(r);
    EXPECT_TRUE(m.gov_store().has_trigger(hash_of(1251)))
        << "the feed record's creation time did not reach the maintainer";
    EXPECT_EQ(m.gov_triggers_rate_refused(), 0u);

    std::ifstream in(DASH_P2P_CLIENT_SRC);
    ASSERT_TRUE(in.good()) << "cannot open " << DASH_P2P_CLIENT_SRC;
    std::stringstream buf;
    buf << in.rdbuf();
    std::string code;
    std::istringstream lines(buf.str());
    for (std::string line; std::getline(lines, line);) {
        const auto c = line.find("//");
        code += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
    }
    const auto at = code.find("ADD_P2P_HANDLER(govobj)");
    ASSERT_NE(at, std::string::npos);
    const auto end = code.find("ADD_P2P_HANDLER(", at + 1);
    const std::string handler = code.substr(at, end == std::string::npos ? std::string::npos : end - at);
    EXPECT_NE(handler.find("rec.time        = msg->m_time;"), std::string::npos)
        << "the govobj handler does not put nTime into the feed record";
}

// ── Dash Core 24.0.6 parity: only ACCEPTED items re-arm govsync quiescence,
//    and a sync stage ends once it has run for more than 10 x quiesce ─────────
// Dash Core bumps nTimeLastBumped only for an object it stored
// (governance.cpp:372) or a vote ProcessVote accepted (net_governance.cpp:246),
// and 24.0.6 ends the governance stage once GetTime() - GetAssetStartTime() >
// MASTERNODE_SYNC_GOVERNANCE_MAX_DURATION (10 x 30 s, node/sync_manager.cpp:
// 248-250). Our own govsync request to a peer, and that peer's first answer
// to it, re-arm as well. Every rig below: two peers asked and answered at t0,
// settle 60 s, quiesce 30 s, one stored trigger for votes to land on.
namespace {

constexpr int64_t kGsT0 = 1'700'000'000;

struct GovSyncRig {
    NodeCoinState st;
    CoinStateMaintainer m{st};
    int64_t now{kGsT0};
    uint64_t next_vote{0};

    GovSyncRig() {
        m.set_now_fn([this]() { return now; });
        m.set_gov_sync_params(/*min_peers=*/2, /*settle=*/60, /*quiesce=*/30);
        m.set_gov_params(/*testnet=*/true, DASH_GOV_MIN_QUORUM_TESTNET);
        m.note_govsync_requested("peerA");
        m.note_govsync_requested("peerB");
        m.note_govsync_answered("peerA");
        m.note_govsync_answered("peerB");
        EXPECT_TRUE(m.gov_store().add_trigger(mk_trig(500, TSH)));
    }
    // A funding vote on the stored trigger from masternode `key` with vote
    // time `vote_time`, delivered at t0 + t under a new vote hash.
    void vote_from(const std::string& key, int64_t t, int64_t vote_time,
                   int32_t outcome = VOTE_OUTCOME_YES) {
        now = kGsT0 + t;
        auto v = fund_vote(hash_of(500), outcome, vote_time);
        v.vote_id = hash_of(60000 + next_vote);
        ++next_vote;
        m.on_govvote(v, key);
    }
    // A NEW funding vote from a new masternode, delivered at t0 + t.
    void vote_at(int64_t t) { vote_from("mn-" + std::to_string(next_vote), t, kGsT0 + t); }
    bool complete_at(int64_t t) const { return m.gov_sync_status().is_complete(kGsT0 + t); }
};

} // namespace

// A peer that keeps sending new votes we cannot verify never holds the view
// open: unverifiable votes are counted, never re-arm.
TEST(DashSuperblockTriState, UnverifiableVotesDoNotReArmGovSync) {
    GovSyncRig r;
    r.m.set_vote_check([](const CoinStateMaintainer::GovVoteContext&) {
        return CoinStateMaintainer::GovSigCheck::CannotVerify;
    });
    int64_t first_open = 0;   // first settled t at which the view read open
    for (int64_t t = 10; t <= 400; t += 10) {
        r.vote_at(t);
        if (t >= 60 && first_open == 0 && !r.complete_at(t)) first_open = t;
    }
    EXPECT_TRUE(r.complete_at(400))
        << "an unverifiable vote every 10 s kept is_complete(t0+400) false";
    EXPECT_EQ(first_open, 0) << "an unverifiable vote re-armed quiescence at t0+" << first_open;
    EXPECT_TRUE(r.m.gov_sync_complete());
    EXPECT_EQ(r.m.gov_sync_status().vote_count(), 40u) << "arrivals are still counted";
    EXPECT_EQ(r.m.gov_unverifiable_votes(), 40u);
}

// Objects re-arm only when a trigger is verified and stored. New proposals
// and not-yet-verifiable triggers are counted and held, never re-arm.
TEST(DashSuperblockTriState, OnlyStoredTriggersReArmGovSync) {
    using Sig = CoinStateMaintainer::GovSigCheck;
    GovSyncRig r;
    Sig answer = Sig::CannotVerify;
    r.m.set_object_verifier([&answer](const CoinStateMaintainer::GovObjectContext&) {
        return answer;
    });
    for (uint64_t t = 10; t <= 150; t += 10) {
        r.now = kGsT0 + static_cast<int64_t>(t);
        r.m.on_govobject(trig_obj(700 + t, trig_plain(TSH + 24)));
        r.m.on_govobject(hash_of(900 + t), GOVERNANCE_OBJECT_PROPOSAL, plain_bytes("{}"));
    }
    EXPECT_EQ(r.m.gov_sync_status().object_count(), 30u);
    EXPECT_EQ(r.m.gov_pending_objects(), 15u);
    EXPECT_TRUE(r.complete_at(150)) << "unverifiable triggers / proposals re-armed quiescence";
    // A verified trigger is stored and re-arms for one quiesce window.
    answer = Sig::Valid;
    r.now = kGsT0 + 160;
    r.m.on_govobject(trig_obj(860, trig_plain(TSH + 48)));
    ASSERT_TRUE(r.m.gov_store().has_trigger(hash_of(860)));
    EXPECT_FALSE(r.complete_at(170)) << "a stored trigger must re-arm quiescence";
    EXPECT_FALSE(r.complete_at(189));
    EXPECT_TRUE(r.complete_at(190));
}

// Accepted votes re-arm before the stage cap; the stage ends once it has run
// for MORE than 10 x quiesce (300 s) from its start, even while accepted
// votes keep arriving; an accepted vote after a quiet period opens a new
// stage. The answered-peer floor still holds past the cap.
TEST(DashSuperblockTriState, AcceptedVotesReArmGovSyncUntilTheStageCap) {
    GovSyncRig r;
    r.m.set_vote_verifier([](const CoinStateMaintainer::GovVoteContext&) { return true; });
    for (int64_t t = 10; t <= 300; t += 10) {
        r.vote_at(t);
        ASSERT_FALSE(r.complete_at(t)) << "an accepted vote at t0+" << t << " did not re-arm";
    }
    EXPECT_FALSE(r.complete_at(300)) << "the cap is strict: exactly 300 s is not past it";
    EXPECT_TRUE(r.complete_at(301)) << "past 10 x quiesce since the stage began, the stage ends";
    for (int64_t t = 310; t <= 400; t += 10) {
        r.vote_at(t);
        ASSERT_TRUE(r.complete_at(t)) << "accepted votes held the stage open past the cap (t0+"
                                      << t << ")";
    }
    EXPECT_TRUE(r.m.gov_sync_complete());
    // A quiet period, then a new accepted vote: a new stage, re-armed.
    EXPECT_TRUE(r.complete_at(500));
    r.vote_at(500);
    EXPECT_FALSE(r.complete_at(500));
    EXPECT_FALSE(r.complete_at(529));
    EXPECT_TRUE(r.complete_at(530));
    // The answered-peer floor holds past the cap.
    r.m.note_govsync_unanswered("peerB");
    EXPECT_FALSE(r.complete_at(1000)) << "past the cap, one answered peer is still under-covered";
}

// A valid vote the store drops (older than the masternode's stored vote, or
// the same vote time with a lower outcome) re-arms nothing, as ProcessVote
// returns false for it; a same-time higher outcome replaces the stored vote
// and re-arms.
TEST(DashSuperblockTriState, DroppedFundingVoteDoesNotReArmGovSync) {
    GovSyncRig r;
    r.m.set_vote_verifier([](const CoinStateMaintainer::GovVoteContext&) { return true; });
    r.vote_from("mn-x", 200, /*vote_time=*/kGsT0 + 200);
    EXPECT_EQ(r.m.gov_sync_status().last_activity_time(), kGsT0 + 200);
    EXPECT_FALSE(r.complete_at(229));
    // An older vote from the same masternode, delivered 40 s later.
    r.vote_from("mn-x", 240, /*vote_time=*/kGsT0 + 100);
    EXPECT_EQ(r.m.gov_sync_status().last_activity_time(), kGsT0 + 200)
        << "an older vote the store dropped re-armed quiescence";
    EXPECT_TRUE(r.complete_at(240));
    // The same vote time with a lower outcome (NONE < YES) is dropped too.
    r.vote_from("mn-x", 260, /*vote_time=*/kGsT0 + 200, VOTE_OUTCOME_NONE);
    EXPECT_EQ(r.m.gov_sync_status().last_activity_time(), kGsT0 + 200)
        << "a same-time lower outcome the store dropped re-armed quiescence";
    EXPECT_TRUE(r.complete_at(260));
    // The same vote time with a higher outcome (NO > YES) replaces it: re-armed.
    r.vote_from("mn-x", 280, /*vote_time=*/kGsT0 + 200, VOTE_OUTCOME_NO);
    EXPECT_EQ(r.m.gov_sync_status().last_activity_time(), kGsT0 + 280);
    EXPECT_FALSE(r.complete_at(280));
}

// An answer re-arms quiescence only when it is the peer's first answer after
// our own request to it. Coverage that lapses and closes again with no new
// request (a newly announced object, then received) records coverage only.
TEST(DashSuperblockTriState, AnswerReArmsGovSyncOnlyAfterOurRequest) {
    GovSyncStatus s;
    s.set_params(/*min_peers=*/2, /*settle=*/60, /*quiesce=*/30);
    const int64_t t0 = kGsT0;
    s.note_govsync_requested("peerA", t0);
    s.note_govsync_requested("peerB", t0);
    s.note_govsync_answered("peerA", t0 + 5);
    s.note_govsync_answered("peerB", t0 + 5);
    EXPECT_EQ(s.last_activity_time(), t0 + 5) << "a first answer after a request re-arms";
    ASSERT_TRUE(s.is_complete(t0 + 65));
    // Toggles with no request in between: coverage only, never a re-arm.
    for (int64_t t = 70; t <= 400; t += 10) {
        s.note_govsync_unanswered("peerA");
        EXPECT_FALSE(s.is_complete(t0 + t)) << "one answered peer is under-covered";
        s.note_govsync_answered("peerA", t0 + t);
        ASSERT_TRUE(s.is_complete(t0 + t)) << "a repeated answer re-armed quiescence at t0+" << t;
    }
    EXPECT_EQ(s.last_activity_time(), t0 + 5);
    // A new request to the peer: its first answer re-arms again, once.
    s.note_govsync_requested("peerA", t0 + 500);
    EXPECT_FALSE(s.is_complete(t0 + 520)) << "the re-requested peer has not answered";
    s.note_govsync_answered("peerA", t0 + 520);
    EXPECT_EQ(s.last_activity_time(), t0 + 520);
    EXPECT_FALSE(s.is_complete(t0 + 549));
    EXPECT_TRUE(s.is_complete(t0 + 550));
    s.note_govsync_unanswered("peerA");
    s.note_govsync_answered("peerA", t0 + 560);
    EXPECT_EQ(s.last_activity_time(), t0 + 520) << "a second answer to one request re-armed";
    EXPECT_TRUE(s.is_complete(t0 + 560));
}

// The settle floor still holds past the stage cap: accepted items arrive
// every 10 s from t0 and the first request goes out at t0 + 290. The stage
// began at t0, so the cap is passed at t0 + 301, but the view stays
// incomplete until the settle floor (60 s from the first request) at t0 + 350.
TEST(DashSuperblockTriState, GovSyncSettleFloorHoldsPastTheStageCap) {
    GovSyncStatus s;
    s.set_params(/*min_peers=*/2, /*settle=*/60, /*quiesce=*/30);
    const int64_t t0 = kGsT0;
    for (int64_t t = 0; t <= 400; t += 10) {
        s.note_accepted(t0 + t);
        if (t == 290) {
            s.note_govsync_requested("peerA", t0 + t);
            s.note_govsync_requested("peerB", t0 + t);
            s.note_govsync_answered("peerA", t0 + t);
            s.note_govsync_answered("peerB", t0 + t);
        }
        if (t >= 290 && t < 350)
            EXPECT_FALSE(s.is_complete(t0 + t)) << "complete before the settle floor at t0+" << t;
    }
    EXPECT_EQ(s.stage_start_time(), t0);
    EXPECT_FALSE(s.is_complete(t0 + 349));
    EXPECT_TRUE(s.is_complete(t0 + 350)) << "settled and past the stage cap";
}

// ═══════════════════════════════════════════════════════════════════════════
// Re-issued work when the verdict for superblock height H changes (#2214)
// The work for H is built at tip H-1 from the verdict at that moment. A later
// vote or trigger can change it; the next clock tick re-issues work then,
// instead of the stale template staying served until the next rebuild.
// ═══════════════════════════════════════════════════════════════════════════
namespace {

struct ReissueRig {
    NodeCoinState st;
    CoinStateMaintainer m{st};
    int64_t now{1'700'000'000};
    int dirty{0};

    explicit ReissueRig(bool not_triggered_enabled = true) {
        m.on_mn_list_update(single_mn(p2pkh_script(0x30)));
        arm_tristate(m, now);
        m.set_not_triggered_enabled(not_triggered_enabled);
        m.set_object_verifier([](const CoinStateMaintainer::GovObjectContext&) {
            return CoinStateMaintainer::GovSigCheck::Valid;
        });
        m.set_vote_verifier([](const CoinStateMaintainer::GovVoteContext&) { return true; });
        m.set_on_state_dirty([this] { ++dirty; });
    }
    // The serve tip moves to h: the work for h + 1 is built from here on.
    void tip(uint32_t h) {
        m.on_new_tip(h, raw256(0xAB), 0x1e0ffff0u, 1'700'000'000u,
                     140, 19, 1'700'000'100u, 0x20000000u);
        dirty = 0;
    }
    void trigger(uint64_t id, uint32_t h, const char* amt) {
        m.on_govobject(trig_obj(id, trig_plain(static_cast<int32_t>(h), amt)));
        ASSERT_TRUE(m.gov_store().has_trigger(hash_of(id)));
    }
    void vote(uint64_t id, int mn, int32_t outcome) {
        m.on_govvote(fund_vote(hash_of(id), outcome, 100), "mn-" + std::to_string(mn));
    }
    // Let R5 quiesce again.
    void settle() {
        for (int i = 0; i < 100 && !m.gov_sync_complete(); ++i) now += 10;
        ASSERT_TRUE(m.gov_sync_complete());
    }
};

}  // namespace

// A YES that funds H lands after the serve tip reached H-1, before the first
// tick: the tick re-issues work once, and an unchanged verdict re-issues
// nothing. The vote alone does not: the check runs once per tick.
TEST(DashSuperblockReissue, LateYesFundsHAndReissuesOnce) {
    ReissueRig r;
    r.trigger(101, SBH, "4.0");
    r.tip(SBH - 1);
    ASSERT_EQ(r.m.superblock_resolution(SBH).verdict, SuperblockVerdict::Unknown);
    r.vote(101, 1, VOTE_OUTCOME_YES);
    ASSERT_EQ(r.m.superblock_resolution(SBH).verdict, SuperblockVerdict::Triggered);
    EXPECT_EQ(r.dirty, 0) << "re-issued per vote, not per tick";
    r.settle();   // the vote re-armed R5; the build serves H once it quiesces
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 1) << "the funded verdict must reach the miners now";
    EXPECT_EQ(r.m.gov_sb_verdict_reissues(), 1u);
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 1) << "an unchanged verdict re-issues nothing";
}

// NO votes take the only trigger at H below the threshold after its outputs
// went into H's work: H is Unknown now, and the work is re-issued.
TEST(DashSuperblockReissue, LateNoVotesUnfundHAndReissue) {
    ReissueRig r;
    r.trigger(102, SBH, "4.0");
    r.vote(102, 1, VOTE_OUTCOME_YES);
    r.settle();
    r.tip(SBH - 1);
    ASSERT_EQ(r.m.superblock_resolution(SBH).verdict, SuperblockVerdict::Triggered);
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 0);
    r.vote(102, 2, VOTE_OUTCOME_NO);
    r.vote(102, 3, VOTE_OUTCOME_NO);
    ASSERT_EQ(r.m.superblock_resolution(SBH).verdict, SuperblockVerdict::Unknown);
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 1) << "a template paying the unfunded trigger loses the block";
}

// The winner flips to a trigger with other payments: re-issued, and the
// verdict now carries the new winner's payment.
TEST(DashSuperblockReissue, WinnerFlipReissues) {
    ReissueRig r;
    r.trigger(103, SBH, "3.0");
    r.trigger(104, SBH, "4.0");
    r.vote(103, 1, VOTE_OUTCOME_YES);
    r.vote(103, 2, VOTE_OUTCOME_YES);
    r.vote(104, 3, VOTE_OUTCOME_YES);
    r.settle();
    r.tip(SBH - 1);
    auto res = r.m.superblock_resolution(SBH);
    ASSERT_EQ(res.verdict, SuperblockVerdict::Triggered);
    ASSERT_EQ(res.payments.size(), 1u);
    ASSERT_EQ(res.payments[0].amount, 300'000'000LL);
    r.vote(104, 4, VOTE_OUTCOME_YES);
    r.vote(104, 5, VOTE_OUTCOME_YES);
    res = r.m.superblock_resolution(SBH);
    ASSERT_EQ(res.verdict, SuperblockVerdict::Triggered);
    ASSERT_EQ(res.payments.size(), 1u);
    ASSERT_EQ(res.payments[0].amount, 400'000'000LL);
    r.settle();
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 1) << "the served coinbase pays the old winner";
}

// A flip between two triggers with the same payments leaves the coinbase as
// it is: nothing is re-issued.
TEST(DashSuperblockReissue, FlipBetweenEqualPaymentsDoesNotReissue) {
    ReissueRig r;
    r.trigger(105, SBH, "4.0");
    r.trigger(106, SBH, "4.0");
    r.vote(105, 1, VOTE_OUTCOME_YES);
    r.vote(105, 2, VOTE_OUTCOME_YES);
    r.vote(106, 3, VOTE_OUTCOME_YES);
    r.settle();
    r.tip(SBH - 1);
    auto best = r.m.gov_store().get_best_superblock(static_cast<int32_t>(SBH));
    ASSERT_TRUE(best.has_value());
    ASSERT_EQ(best->object_hash, hash_of(105));
    r.vote(106, 4, VOTE_OUTCOME_YES);
    r.vote(106, 5, VOTE_OUTCOME_YES);
    best = r.m.gov_store().get_best_superblock(static_cast<int32_t>(SBH));
    ASSERT_TRUE(best.has_value());
    ASSERT_EQ(best->object_hash, hash_of(106));
    r.settle();
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 0);
}

// The check runs only while the next height is a superblock height. At tip
// H-2 a vote that funds H re-issues nothing; when the tip reaches H-1 the
// work is built from the funded verdict, so the tick re-issues nothing either.
TEST(DashSuperblockReissue, OnlyTheTipBeforeHChecks) {
    ReissueRig r;
    r.trigger(107, SBH, "4.0");
    r.tip(SBH - 2);
    r.vote(107, 1, VOTE_OUTCOME_YES);
    r.settle();
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 0) << "H-1 is not a superblock height";
    r.tip(SBH - 1);
    ASSERT_EQ(r.m.superblock_resolution(SBH).verdict, SuperblockVerdict::Triggered);
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 0) << "the tip move already built H's work from this verdict";
    EXPECT_EQ(r.m.gov_sb_verdict_reissues(), 0u);
}

// Mainnet posture (the unfunded verdict is off): an R5 re-arm never changes
// what H serves, so a vote on another cycle's trigger re-issues nothing.
TEST(DashSuperblockReissue, MainnetR5ReArmDoesNotReissue) {
    ReissueRig r(/*not_triggered_enabled=*/false);
    r.trigger(108, SBH + DASH_SUPERBLOCK_CYCLE_TESTNET, "4.0");
    r.settle();
    r.tip(SBH - 1);
    ASSERT_EQ(r.m.superblock_resolution(SBH).reason, "not-triggered-disabled");
    r.vote(108, 1, VOTE_OUTCOME_YES);
    ASSERT_FALSE(r.m.gov_sync_complete()) << "an accepted vote re-arms R5";
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 0);
    r.settle();
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 0);
}

// Testnet posture: H is proven unfunded and served with a normal coinbase. A
// vote on another cycle's trigger re-arms R5, so H is Unknown until it
// quiesces again. Each change alters what H serves, so each re-issues work.
TEST(DashSuperblockReissue, TestnetR5ReArmAndQuiesceReissue) {
    ReissueRig r;
    r.trigger(109, SBH + DASH_SUPERBLOCK_CYCLE_TESTNET, "4.0");
    r.settle();
    r.tip(SBH - 1);
    ASSERT_EQ(r.m.superblock_resolution(SBH).verdict, SuperblockVerdict::NotTriggered);
    r.vote(109, 1, VOTE_OUTCOME_YES);
    ASSERT_FALSE(r.m.gov_sync_complete()) << "an accepted vote re-arms R5";
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 1) << "H can no longer be served unfunded";
    r.settle();
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 2) << "H is proven unfunded again";
    EXPECT_EQ(r.m.superblock_resolution(SBH).verdict, SuperblockVerdict::NotTriggered);
}

// ── Dash Core v24.0.7 trigger and orphan-vote rules ─────────────────────────
namespace {

using Sig = CoinStateMaintainer::GovSigCheck;

// A mainnet AdmitRig with a settable clock, a vote check that counts its calls
// (a vote signed with the wrong key, sig {0xBA}, is Invalid), a pinned funding
// threshold, and vote weights by key: "evo-*" 4, "none-*" 0 (not in the
// list), any other 1.
struct FundRig : AdmitRig {
    int64_t now{kTrigTime};
    int vote_checks{0};
    uint64_t next_vote{0};

    explicit FundRig(int threshold, int64_t tip = kMainSb - 2'096) : AdmitRig(/*testnet=*/false, tip) {
        m.set_now_fn([this]() { return now; });
        m.gov_store().set_funding_threshold(threshold);
        m.gov_store().set_vote_weight_fn([](const std::string& k) {
            if (k.rfind("evo-", 0) == 0) return DASH_VOTE_WEIGHT_EVO;
            if (k.rfind("none-", 0) == 0) return 0;
            return DASH_VOTE_WEIGHT_REGULAR;
        });
        m.set_vote_check([this](const CoinStateMaintainer::GovVoteContext& v) {
            ++vote_checks;
            return v.vch_sig == std::vector<uint8_t>{0xBA} ? Sig::Invalid : Sig::Valid;
        });
    }
    CoinStateMaintainer::GovVoteContext make_vote(const uint256& parent, int32_t outcome, int64_t t,
                                                  int32_t signal = VOTE_SIGNAL_FUNDING,
                                                  bool operator_key = true) {
        auto v = fund_vote(parent, outcome, t);
        v.signal = signal;
        v.vch_sig = operator_key ? std::vector<uint8_t>{0x0B} : std::vector<uint8_t>{0xBA};
        v.vote_id = hash_of(0x7200000000000000ULL + ++next_vote);
        return v;
    }
    void vote(const uint256& parent, const std::string& key, int32_t outcome, int64_t t,
              int32_t signal = VOTE_SIGNAL_FUNDING, bool operator_key = true) {
        m.on_govvote(make_vote(parent, outcome, t, signal, operator_key), key);
    }
    // Four stored triggers from `mn` (the rate window holds them), so its next
    // one created at kTrigTime + 4 is over the rate limit.
    void decoys(const RateKey& mn, uint64_t id0) {
        for (uint64_t i = 0; i < 4; ++i) {
            m.on_govobject(rate_obj(id0 + i, kMainSb, mn, kTrigTime + static_cast<int64_t>(i), false));
            ASSERT_TRUE(m.gov_store().has_trigger(hash_of(id0 + i))) << i;
        }
    }
    bool deliver(uint64_t id, const RateKey& mn, int64_t time = kTrigTime + 4, int32_t h = kMainSb) {
        m.on_govobject(rate_obj(id, h, mn, time, false));
        return m.gov_store().has_trigger(hash_of(id));
    }
};

} // namespace

// 3313adc4e (Core rejected_triggers_are_not_verified_stored_or_counted): a
// trigger that is not live at the tip (not a superblock height, more than two
// cycles ahead, past its expiry) is dropped before its signature is checked
// and is not stored or counted; a signed trigger we cannot parse is not
// counted either. Ten of each from one masternode leave its live trigger
// admitted. Tip 2,592,673: 2,592,096 is 577 blocks behind, past min(576, cycle).
TEST(DashTriggerRate, RejectedTriggersAreNotVerifiedStoredOrCounted) {
    AdmitRig r(/*testnet=*/false, /*tip=*/kMainSb + 577);
    int object_checks = 0;
    r.m.set_object_verifier([&object_checks](const CoinStateMaintainer::GovObjectContext&) {
        ++object_checks;
        return Sig::Valid;
    });
    const auto a = rate_mn(70);
    const int32_t live_h = kMainSb + kMainCycle;
    for (uint64_t i = 0; i < 2 * TriggerRateBuffer::SIZE; ++i) {
        const int64_t t = kTrigTime + static_cast<int64_t>(i);
        const uint64_t base = 13000 + 10 * i;
        r.m.on_govobject(rate_obj(base + 1, live_h + 1, a, t, false));              // not a superblock height
        r.m.on_govobject(rate_obj(base + 2, kMainSb + 3 * kMainCycle, a, t, false)); // too far ahead
        r.m.on_govobject(rate_obj(base + 3, kMainSb, a, t, false));                 // past its expiry
        for (uint64_t k = 1; k <= 3; ++k)
            EXPECT_FALSE(r.m.gov_store().has_trigger(hash_of(base + k))) << i << "/" << k;
    }
    EXPECT_EQ(object_checks, 0) << "a trigger that is not live had its signature checked";
    EXPECT_EQ(r.m.gov_triggers_height_refused(), 20u);
    EXPECT_TRUE(r.m.gov_store().is_erased(hash_of(13003))) << "past its expiry: history";
    for (uint64_t i = 0; i < 2 * TriggerRateBuffer::SIZE; ++i) {
        auto bad = rate_obj(13004 + 10 * i, live_h, a, kTrigTime + static_cast<int64_t>(i), false);
        bad.vch_data = plain_bytes("not a superblock trigger " + std::to_string(i));
        r.m.on_govobject(bad);
        EXPECT_EQ(r.m.gov_store().outstanding_kind(bad.object_hash), GovOutstandingKind::Unparsed);
    }
    EXPECT_EQ(held(r.m.gov_trigger_rate(), a), -1) << "a trigger that cannot be kept was counted";
    r.m.on_govobject(rate_obj(13999, live_h, a, kTrigTime, false));
    EXPECT_TRUE(r.m.gov_store().has_trigger(hash_of(13999)))
        << "the masternode's live trigger was refused";
    EXPECT_EQ(r.m.gov_triggers_rate_refused(), 0u);
    EXPECT_EQ(held(r.m.gov_trigger_rate(), a), 1);
}

// 3313adc4e: what counts is what dashd's AddTrigger keeps, not our own store
// window. At 576 blocks behind the tip a trigger is still live for dashd
// (expiry is strictly past min(576, cycle)): it is history here (past our
// 32-block window) and is still counted; at 577 it is not counted.
TEST(DashTriggerRate, PastExpiryEdgeDecidesTheCount) {
    AdmitRig kept(/*testnet=*/false, /*tip=*/kMainSb + 576);
    kept.m.on_govobject(rate_obj(13101, kMainSb, rate_mn(71), kTrigTime, false));
    EXPECT_TRUE(kept.m.gov_store().is_erased(hash_of(13101)));
    EXPECT_EQ(held(kept.m.gov_trigger_rate(), rate_mn(71)), 1)
        << "a trigger dashd keeps was not counted";
    AdmitRig dropped(/*testnet=*/false, /*tip=*/kMainSb + 577);
    dropped.m.on_govobject(rate_obj(13102, kMainSb, rate_mn(72), kTrigTime, false));
    EXPECT_TRUE(dropped.m.gov_store().is_erased(hash_of(13102)));
    EXPECT_EQ(held(dropped.m.gov_trigger_rate(), rate_mn(72)), -1)
        << "a trigger past its expiry was counted";
    static_assert(DASH_SUPERBLOCK_CYCLE_MAINNET > 576);
}

// c5b9fda3c (Core funding_votes_override_the_masternode_rate_limit): a
// trigger over its masternode's rate limit is admitted once its orphan
// YES-FUNDING votes signed with the operator key reach the funding threshold
// (2 here). A NO vote, a vote on another signal, a vote that fails the
// operator-key check, or a trigger dated more than 1 h ahead is not enough.
TEST(DashTriggerRate, FundingVotesOverrideTheMasternodeRateLimit) {
    struct Case {
        int32_t signal;
        int32_t outcome;
        bool operator_key;
        int64_t time_offset;
        bool accepted;
    };
    const std::vector<Case> cases{
        {VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_NO, true, 0, false},
        {VOTE_SIGNAL_VALID, VOTE_OUTCOME_YES, true, 0, false},
        {VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES, false, 0, false},
        {VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES, true, 2 * 3600, false},
        {VOTE_SIGNAL_FUNDING, VOTE_OUTCOME_YES, true, 0, true},
    };
    FundRig r(/*threshold=*/2);
    const auto a = rate_mn(80);
    r.decoys(a, 13200);
    for (size_t i = 0; i < cases.size(); ++i) {
        const auto& c = cases[i];
        const uint64_t id = 13210 + i;
        const int64_t t = kTrigTime + 4 + c.time_offset;
        ASSERT_FALSE(r.deliver(id, a, t)) << i << ": a trigger over the rate limit was stored";
        for (const char* key : {"mn-1", "mn-2"})
            r.vote(hash_of(id), key, c.outcome, 100, c.signal, c.operator_key);
        // The votes are taken up when they arrive, and a later delivery of the
        // trigger is checked against them too.
        EXPECT_EQ(r.m.gov_store().has_trigger(hash_of(id)), c.accepted) << i;
        EXPECT_EQ(r.deliver(id, a, t), c.accepted) << i;
        if (c.accepted)
            EXPECT_EQ(r.m.gov_store().absolute_yes_count(hash_of(id)), 2)
                << "the votes that admitted the trigger were not tallied";
    }
    EXPECT_EQ(r.m.gov_triggers_rate_funded(), 1u);
    EXPECT_EQ(r.m.gov_rate_refused_held(), 3u)
        << "the three refused for their rate still wait for votes; the one dated ahead does not";
    EXPECT_EQ(held(r.m.gov_trigger_rate(), a), 5) << "the admitted trigger was not counted";
}

// c5b9fda3c: votes are counted once per masternode, at its voting weight
// (EvoNode 4, not in the list 0), and the threshold is the store's funding
// threshold (0, unknown, admits nothing).
TEST(DashTriggerRate, FundingVotesCountOncePerMasternodeAtItsWeight) {
    const auto a = rate_mn(81);
    {   // two distinct YES votes from one regular masternode weigh 1
        FundRig r(/*threshold=*/2);
        r.decoys(a, 13300);
        ASSERT_FALSE(r.deliver(13310, a));
        r.vote(hash_of(13310), "mn-1", VOTE_OUTCOME_YES, 100);
        r.vote(hash_of(13310), "mn-1", VOTE_OUTCOME_YES, 200);
        EXPECT_EQ(r.m.gov_orphan_votes(), 2u);
        EXPECT_FALSE(r.m.gov_store().has_trigger(hash_of(13310)))
            << "one masternode's votes were counted more than once";
    }
    {   // one EvoNode reaches 4
        FundRig r(/*threshold=*/4);
        r.decoys(a, 13320);
        ASSERT_FALSE(r.deliver(13330, a));
        r.vote(hash_of(13330), "evo-1", VOTE_OUTCOME_YES, 100);
        EXPECT_TRUE(r.m.gov_store().has_trigger(hash_of(13330)))
            << "an EvoNode's vote was not counted at weight 4";
    }
    {   // a voter not in the list weighs nothing
        FundRig r(/*threshold=*/1);
        r.decoys(a, 13340);
        ASSERT_FALSE(r.deliver(13350, a));
        r.vote(hash_of(13350), "none-1", VOTE_OUTCOME_YES, 100);
        EXPECT_FALSE(r.m.gov_store().has_trigger(hash_of(13350)));
    }
    {   // unknown threshold
        FundRig r(/*threshold=*/0);
        r.decoys(a, 13360);
        r.vote(hash_of(13370), "evo-1", VOTE_OUTCOME_YES, 100);
        EXPECT_FALSE(r.deliver(13370, a)) << "an unknown funding threshold admitted a trigger";
    }
}

// c5b9fda3c + 5161a9649: an orphan vote counts for ten minutes from its
// arrival by the maintainer's clock (Core: expiration < now drops it), and the
// same clock decides whether it is applied when the trigger is stored. The
// clock here is far from the wall clock, so either check made by another
// clock fails.
TEST(DashTriggerRate, OrphanVotesExpireByTheClockThatSetTheirExpiry) {
    const auto a = rate_mn(82);
    for (const int64_t age : {int64_t{600}, int64_t{601}}) {
        const bool live = age == 600;
        FundRig r(/*threshold=*/1);
        r.decoys(a, 13400);
        r.vote(hash_of(13410), "mn-1", VOTE_OUTCOME_YES, 100);   // funds the rate-refused trigger
        r.vote(hash_of(13411), "mn-2", VOTE_OUTCOME_YES, 100);   // for a trigger under the limit
        r.now += age;
        EXPECT_EQ(r.deliver(13410, a), live) << age << ": the funding check";
        ASSERT_TRUE(r.deliver(13411, rate_mn(83), kTrigTime)) << age;
        EXPECT_EQ(r.m.gov_store().absolute_yes_count(hash_of(13411)), live ? 1 : 0)
            << age << ": applying the orphan vote when its trigger is stored";
    }
}

// 0c64fb310: when the trigger arrives, each masternode's newest orphan vote is
// applied first, by time and then outcome; its older votes are refused as
// obsolete before their signature is checked. mn-1 sent (100 YES), (300 YES),
// (200 NO), (300 NO): (300 NO) is kept, with one signature check.
TEST(DashTriggerRate, OnlyTheNewestOrphanVoteIsChecked) {
    FundRig r(/*threshold=*/1);
    const uint256 p = hash_of(13500);
    r.vote(p, "mn-1", VOTE_OUTCOME_YES, 100);
    r.vote(p, "mn-1", VOTE_OUTCOME_YES, 300);
    r.vote(p, "mn-1", VOTE_OUTCOME_NO, 200);
    r.vote(p, "mn-1", VOTE_OUTCOME_NO, 300);
    r.vote(p, "mn-2", VOTE_OUTCOME_YES, 50);
    ASSERT_EQ(r.m.gov_orphan_votes(), 5u);
    r.vote_checks = 0;
    ASSERT_TRUE(r.deliver(13500, rate_mn(84), kTrigTime));
    EXPECT_EQ(r.vote_checks, 2) << "an obsolete orphan vote had its signature checked";
    EXPECT_EQ(r.m.gov_store().absolute_yes_count(p), 0) << "mn-1 NO and mn-2 YES";
    EXPECT_FALSE(r.m.gov_store().would_keep_funding_vote(p, "mn-1", VOTE_OUTCOME_YES, 300));
    EXPECT_TRUE(r.m.gov_store().would_keep_funding_vote(p, "mn-1", VOTE_OUTCOME_NO, 300));
}

// 66fd1847c: every distinct orphan vote for an object is kept (votes from one
// masternode at two times are two votes), and the same vote delivered again
// is kept once, with no second signature check.
TEST(DashTriggerRate, OrphanStoreKeepsEachDistinctVoteOnce) {
    FundRig r(/*threshold=*/1);
    const uint256 p = hash_of(13600);
    const auto first = r.make_vote(p, VOTE_OUTCOME_YES, 100);
    r.m.on_govvote(first, "mn-1");
    r.vote(p, "mn-1", VOTE_OUTCOME_YES, 200);
    r.vote(p, "mn-1", VOTE_OUTCOME_NO, 100);
    EXPECT_EQ(r.m.gov_orphan_votes(), 3u) << "a distinct orphan vote was dropped";
    const int checks = r.vote_checks;
    r.m.on_govvote(first, "mn-1");
    EXPECT_EQ(r.m.gov_orphan_votes(), 3u) << "the same orphan vote was kept twice";
    EXPECT_EQ(r.vote_checks, checks) << "the same orphan vote was checked again";
}

// A vote that failed its check hides neither a later copy with another
// signature nor the same vote once the masternode list view has moved.
// (a) a copy with a bad signature arrives first, then the vote signed by the
// operator key: the vote is tallied.
TEST(DashGovVoteMemo, BadCopyFirstDoesNotHideTheSignedVote) {
    FundRig r(/*threshold=*/1);
    const uint256 p = hash_of(14100);
    ASSERT_TRUE(r.deliver(14100, rate_mn(90), kTrigTime));
    const auto good = r.make_vote(p, VOTE_OUTCOME_YES, 100);
    auto bad = good;
    bad.vch_sig = {0xBA};
    r.m.on_govvote(bad, "mn-1");
    EXPECT_EQ(r.m.gov_store().absolute_yes_count(p), 0);
    r.m.on_govvote(good, "mn-1");
    EXPECT_EQ(r.m.gov_store().absolute_yes_count(p), 1)
        << "the signed vote was skipped after a copy with its id failed the check";
}

// (b) the vote is signed by a new operator key that our list view does not
// hold yet, so it fails; the same bytes delivered again at the same view
// height are not checked again; once the view moves to the next height (the
// key change folded) the same bytes are checked and tallied.
TEST(DashGovVoteMemo, SameVoteIsCheckedAgainAfterTheListViewMoves) {
    FundRig r(/*threshold=*/1);
    const uint256 p = hash_of(14200);
    ASSERT_TRUE(r.deliver(14200, rate_mn(91), kTrigTime));
    bool key_folded = false;
    r.m.set_vote_check([&r, &key_folded](const CoinStateMaintainer::GovVoteContext&) {
        ++r.vote_checks;
        return key_folded ? Sig::Valid : Sig::Invalid;
    });
    const auto v = r.make_vote(p, VOTE_OUTCOME_YES, 100);
    r.m.on_govvote(v, "mn-1");
    r.m.on_govvote(v, "mn-1");
    EXPECT_EQ(r.vote_checks, 1) << "the same bytes were checked twice at one list view height";
    EXPECT_EQ(r.m.gov_votes_invalid_memo_hits(), 1u);
    const uint32_t h0 = std::as_const(r.st).mnstates().last_applied_height();
    r.st.mnstates().load(single_mn(p2pkh_script(0x30)), h0 + 1);
    key_folded = true;
    r.m.on_govvote(v, "mn-1");
    EXPECT_EQ(r.vote_checks, 2) << "the vote was not checked again after the list view moved";
    EXPECT_EQ(r.m.gov_store().absolute_yes_count(p), 1);
}

// Within one list view height the memo keeps at most GOV_INVALID_VOTE_MEMO_CAP
// entries (16384, a local memory bound); past it the oldest entry goes and is
// counted, and a copy seen again is checked again.
TEST(DashGovVoteMemo, InvalidMemoIsBoundedWithinOneHeight) {
    FundRig r(/*threshold=*/1);
    const uint256 p = hash_of(14300);
    ASSERT_TRUE(r.deliver(14300, rate_mn(92), kTrigTime));
    r.m.set_vote_check([&r](const CoinStateMaintainer::GovVoteContext& v) {
        ++r.vote_checks;
        return !v.vch_sig.empty() && v.vch_sig[0] == 0xBA ? Sig::Invalid : Sig::Valid;
    });
    const auto first = r.make_vote(p, VOTE_OUTCOME_YES, 100, VOTE_SIGNAL_FUNDING, /*operator_key=*/false);
    r.m.on_govvote(first, "mn-1");
    constexpr size_t kCap = 16384;
    for (size_t i = 0; i < kCap; ++i) {
        auto v = first;
        v.vch_sig = {0xBA, static_cast<uint8_t>(i & 0xff), static_cast<uint8_t>(i >> 8)};
        r.m.on_govvote(v, "mn-1");
    }
    EXPECT_EQ(r.m.gov_votes_invalid_memo_size(), kCap);
    EXPECT_EQ(r.m.gov_votes_invalid_memo_evicted(), 1u);
    const int checks = r.vote_checks;
    r.m.on_govvote(first, "mn-1");
    EXPECT_EQ(r.vote_checks, checks + 1) << "the evicted entry still suppressed its copy";
    EXPECT_EQ(r.m.gov_store().absolute_yes_count(p), 0);
}

// The held list of rate-refused triggers is a local bound of 256: the
// 257th refused trigger drops the oldest, and the drop is counted.
TEST(DashTriggerRate, RateRefusedListDropsTheOldestAndCountsIt) {
    const auto a = rate_mn(93);
    FundRig r(/*threshold=*/1);
    r.decoys(a, 14400);
    for (uint64_t i = 0; i < 257; ++i)
        ASSERT_FALSE(r.deliver(14500 + i, a)) << i;
    EXPECT_EQ(r.m.gov_rate_refused_held(), 256u);
    EXPECT_EQ(r.m.gov_rate_refused_dropped(), 1u);
    r.vote(hash_of(14500), "mn-1", VOTE_OUTCOME_YES, 100);
    EXPECT_FALSE(r.m.gov_store().has_trigger(hash_of(14500)))
        << "a dropped trigger was admitted without being delivered again";
    r.vote(hash_of(14501), "mn-2", VOTE_OUTCOME_YES, 100);
    EXPECT_TRUE(r.m.gov_store().has_trigger(hash_of(14501))) << "a held trigger was not admitted";
}

// A funded trigger at H, mainnet posture. The build refuses H while R5 is
// incomplete, Triggered included (NodeCoinState's R5 gate covers both
// verdicts). The vote that funds H re-arms R5, so the funded work can be
// served only once R5 quiesces: that tick re-issues work. A later R5 re-arm
// makes the build refuse H again, and R5 quiescing serves it again; each
// change re-issues work.
TEST(DashSuperblockReissue, FundedVerdictReissuesWhenR5Quiesces) {
    ReissueRig r(/*not_triggered_enabled=*/false);
    r.trigger(110, SBH, "4.0");
    r.trigger(111, SBH + DASH_SUPERBLOCK_CYCLE_TESTNET, "4.0");
    r.tip(SBH - 1);
    r.vote(110, 1, VOTE_OUTCOME_YES);
    ASSERT_EQ(r.m.superblock_resolution(SBH).verdict, SuperblockVerdict::Triggered);
    ASSERT_FALSE(r.m.gov_sync_complete()) << "an accepted vote re-arms R5";
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 0) << "R5 is incomplete: the build still refuses H";
    r.settle();
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 1) << "R5 quiesced: the funded verdict must reach the miners now";
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 1) << "an unchanged verdict re-issues nothing";
    r.vote(111, 2, VOTE_OUTCOME_YES);
    ASSERT_FALSE(r.m.gov_sync_complete()) << "an accepted vote re-arms R5";
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 2) << "the build refuses H again";
    r.settle();
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 3) << "the funded verdict is served again";
    EXPECT_EQ(r.m.gov_sb_verdict_reissues(), 3u);
}

// Work re-issued for another cause (here a fresher ChainLock) is built on the
// verdict for H at that moment, so that verdict becomes the recorded one. A
// YES that funded H before the ChainLock re-issued work must not re-issue it
// a second time on the next tick.
TEST(DashSuperblockReissue, OtherReissueRebasesTheRecordedVerdict) {
    ReissueRig r;
    r.m.set_chainlock_verify_fn(
        [](int32_t, const uint256&, const std::array<uint8_t, 96>&) { return true; });
    r.trigger(112, SBH, "4.0");
    r.tip(SBH - 1);
    r.vote(112, 1, VOTE_OUTCOME_YES);
    r.settle();
    ASSERT_EQ(r.m.superblock_resolution(SBH).verdict, SuperblockVerdict::Triggered);
    std::array<uint8_t, 96> sig{}; sig[0] = 0x11;
    r.m.on_new_chainlock(static_cast<int32_t>(SBH - 1), raw256(0xAB), sig);
    ASSERT_EQ(r.dirty, 1) << "a fresher ChainLock re-issues work";
    r.m.on_clock_tick();
    EXPECT_EQ(r.dirty, 1) << "the ChainLock's work already carries the funded verdict";
    EXPECT_EQ(r.m.gov_sb_verdict_reissues(), 0u);
}
