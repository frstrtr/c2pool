// SPDX-License-Identifier: AGPL-3.0-or-later
// DGB Scrypt-only coin module — Redistribute V2 conformance fixtures (Phase B).
// Mirrors src/impl/dgb/redistribute.hpp, ported byte-for-byte from
// src/impl/ltc/redistribute.hpp (namespace flip only). Pins the deterministic
// surface of the node-local redistribution policy against the documented
// p2pool-v36 work.py --redistribute spec (commit de76224a) + FUTURE.md V2:
// mode parsing, hybrid spec parse/format round-trip, stratum-password options,
// and the deterministic FEE/DONATE/empty-PPLNS pick paths.
//
// CONSENSUS-SAFE: redistribute only chooses the pubkey_hash this node stamps
// into its own shares — it never alters sharechain validation, so this is a
// bucket-2 v36-native standardization slice (cross-coin parity toward the ltc
// shape), node-local, no operator tap. The RNG-weighted boost/PPLNS selection
// paths are intentionally NOT pinned here (non-deterministic by design); the
// single-candidate and fallback branches that ARE deterministic are pinned.

#include <gtest/gtest.h>

#include <cstring>
#include <set>
#include <string>
#include <vector>

#include <impl/dgb/redistribute.hpp>
#include <impl/dgb/share_tracker.hpp>
#include <impl/dgb/config_pool.hpp>
#include <impl/dgb/address_encoding.hpp>

namespace {

// --- mode <-> string round-trip (work.py mode names) ----------------------
TEST(DgbRedistribute, ParseSingleModeAndStringRoundTrip)
{
    EXPECT_EQ(dgb::parse_single_mode("pplns"),  dgb::RedistributeMode::PPLNS);
    EXPECT_EQ(dgb::parse_single_mode("fee"),    dgb::RedistributeMode::FEE);
    EXPECT_EQ(dgb::parse_single_mode("boost"),  dgb::RedistributeMode::BOOST);
    EXPECT_EQ(dgb::parse_single_mode("donate"), dgb::RedistributeMode::DONATE);
    // Unknown / empty defaults to PPLNS (work.py default).
    EXPECT_EQ(dgb::parse_single_mode("garbage"), dgb::RedistributeMode::PPLNS);
    EXPECT_EQ(dgb::parse_single_mode(""),        dgb::RedistributeMode::PPLNS);

    EXPECT_STREQ(dgb::redistribute_mode_str(dgb::RedistributeMode::PPLNS),  "pplns");
    EXPECT_STREQ(dgb::redistribute_mode_str(dgb::RedistributeMode::FEE),    "fee");
    EXPECT_STREQ(dgb::redistribute_mode_str(dgb::RedistributeMode::BOOST),  "boost");
    EXPECT_STREQ(dgb::redistribute_mode_str(dgb::RedistributeMode::DONATE), "donate");
}

// --- single-mode spec parse -----------------------------------------------
TEST(DgbRedistribute, ParseSpecSingleMode)
{
    auto w = dgb::parse_redistribute_spec("boost");
    ASSERT_EQ(w.size(), 1u);
    EXPECT_EQ(w[0].mode, dgb::RedistributeMode::BOOST);
    EXPECT_EQ(w[0].weight, 100u);

    // Empty spec -> implicit pplns:100
    auto e = dgb::parse_redistribute_spec("");
    ASSERT_EQ(e.size(), 1u);
    EXPECT_EQ(e[0].mode, dgb::RedistributeMode::PPLNS);
    EXPECT_EQ(e[0].weight, 100u);

    EXPECT_EQ(dgb::parse_redistribute_mode("donate"), dgb::RedistributeMode::DONATE);
}

// --- hybrid spec parse + format round-trip --------------------------------
TEST(DgbRedistribute, ParseHybridSpecAndFormatRoundTrip)
{
    auto w = dgb::parse_redistribute_spec("boost:70,donate:20,fee:10");
    ASSERT_EQ(w.size(), 3u);
    EXPECT_EQ(w[0].mode, dgb::RedistributeMode::BOOST);  EXPECT_EQ(w[0].weight, 70u);
    EXPECT_EQ(w[1].mode, dgb::RedistributeMode::DONATE); EXPECT_EQ(w[1].weight, 20u);
    EXPECT_EQ(w[2].mode, dgb::RedistributeMode::FEE);    EXPECT_EQ(w[2].weight, 10u);

    // Primary mode is the first entry.
    EXPECT_EQ(dgb::parse_redistribute_mode("boost:70,donate:20,fee:10"),
              dgb::RedistributeMode::BOOST);

    // Format round-trip: hybrid renders mode:weight CSV, single renders bare.
    EXPECT_EQ(dgb::format_hybrid_weights(w), "boost:70,donate:20,fee:10");
    auto single = dgb::parse_redistribute_spec("fee");
    EXPECT_EQ(dgb::format_hybrid_weights(single), "fee");

    // Zero-weight entries are dropped (w>0 guard).
    auto z = dgb::parse_redistribute_spec("boost:0,donate:50");
    ASSERT_EQ(z.size(), 1u);
    EXPECT_EQ(z[0].mode, dgb::RedistributeMode::DONATE);
    EXPECT_EQ(z[0].weight, 50u);
}

// --- stratum password options (boost opt-in, min diff) --------------------
TEST(DgbRedistribute, ParseStratumPassword)
{
    auto a = dgb::parse_stratum_password("boost:true");
    EXPECT_TRUE(a.boost);

    auto b = dgb::parse_stratum_password("boost=1,d=1024");
    EXPECT_TRUE(b.boost);
    EXPECT_DOUBLE_EQ(b.min_diff, 1024.0);

    auto c = dgb::parse_stratum_password("boost:false");
    EXPECT_FALSE(c.boost);

    auto d = dgb::parse_stratum_password("");
    EXPECT_FALSE(d.boost);
    EXPECT_DOUBLE_EQ(d.min_diff, 0.0);
}

// --- deterministic pick paths (FEE / DONATE / empty-PPLNS fallback) -------
TEST(DgbRedistribute, DeterministicPickPaths)
{
    dgb::Redistributor r;

    uint160 op_hash;  std::memset(op_hash.data(),  0xAA, 20);
    uint160 don_hash; std::memset(don_hash.data(), 0xBB, 20);
    r.set_operator_identity(op_hash, /*P2PKH*/ 0);
    r.set_donation_identity(don_hash, /*P2SH*/ 2);

    dgb::ShareTracker tracker;     // empty
    uint256 best;                  // null -> PPLNS short-circuits to operator

    // FEE -> 100% operator identity.
    r.set_mode(dgb::RedistributeMode::FEE);
    auto fee = r.pick(tracker, best);
    EXPECT_EQ(fee.pubkey_hash, op_hash);
    EXPECT_EQ(fee.pubkey_type, 0);

    // DONATE -> 100% donation identity (P2SH type 2 for combined donation).
    r.set_mode(dgb::RedistributeMode::DONATE);
    auto don = r.pick(tracker, best);
    EXPECT_EQ(don.pubkey_hash, don_hash);
    EXPECT_EQ(don.pubkey_type, 2);

    // PPLNS over an empty tracker -> operator fallback (no shares to weight).
    r.set_mode(dgb::RedistributeMode::PPLNS);
    auto pplns = r.pick(tracker, best);
    EXPECT_EQ(pplns.pubkey_hash, op_hash);
    EXPECT_EQ(pplns.pubkey_type, 0);

    // Mode accessor reflects the last single-mode set.
    EXPECT_EQ(r.mode(), dgb::RedistributeMode::PPLNS);
}

// --- #307 follow-up: --redistribute arg-spec -> configured policy + the
//     node-local fallback payout SELECTOR wired in main_dgb. The donate
//     identity must resolve byte-for-byte to the canonical V36 combined-
//     donation P2SH; fee without an operator identity is fail-safe null;
//     the arg spec must drive the hybrid weights. --------------------------
TEST(DgbRedistribute, ArgSpecConfiguresHybridWeights)
{
    dgb::Redistributor r;
    r.set_hybrid_weights(dgb::parse_redistribute_spec("boost:70,donate:20,fee:10"));
    ASSERT_EQ(r.hybrid_weights().size(), 3u);
    EXPECT_EQ(r.hybrid_weights()[0].mode, dgb::RedistributeMode::BOOST);
    EXPECT_EQ(r.hybrid_weights()[0].weight, 70u);
    EXPECT_EQ(r.hybrid_weights()[1].mode, dgb::RedistributeMode::DONATE);
    EXPECT_EQ(r.hybrid_weights()[2].mode, dgb::RedistributeMode::FEE);
}

TEST(DgbRedistribute, DonateIdentityRoundTripsCombinedDonationP2SH)
{
    // Reproduce exactly what main_dgb does: donation hash160 == bytes [2..22]
    // of the canonical V36 combined-donation P2SH script, type P2SH (2).
    uint160 dh;
    std::memcpy(dh.data(), dgb::PoolConfig::COMBINED_DONATION_SCRIPT.data() + 2, 20);
    dgb::Redistributor r;
    r.set_donation_identity(dh, /*P2SH*/ 2);
    r.set_mode(dgb::RedistributeMode::DONATE);

    dgb::ShareTracker tracker;   // empty
    uint256 best;                // null
    auto res = r.pick(tracker, best);
    EXPECT_EQ(res.pubkey_hash, dh);
    EXPECT_EQ(res.pubkey_type, 2);

    // Rebuild the P2SH scriptPubKey the main_dgb fallback would stamp (same
    // RAW 20-byte path -- NOT GetHex, which reverses) and assert byte-identity
    // with the canonical combined-donation script.
    unsigned char hb[20];
    std::memcpy(hb, res.pubkey_hash.data(), 20);
    std::vector<unsigned char> script = {0xa9, 0x14};
    script.insert(script.end(), hb, hb + 20);
    script.push_back(0x87);
    const std::vector<unsigned char> expected(
        dgb::PoolConfig::COMBINED_DONATION_SCRIPT.begin(),
        dgb::PoolConfig::COMBINED_DONATION_SCRIPT.end());
    EXPECT_EQ(script, expected);
}

TEST(DgbRedistribute, FeeWithoutOperatorIdentityIsFailSafeNull)
{
    // A bare --redistribute fee with NO --node-owner-address leaves the operator
    // payout identity unset, so pick() must yield a NULL pubkey -> the fallback
    // returns an empty script (never a burn output to the all-zero hash). The
    // address-plumbed path is covered by
    // FeeIdentityPlumbedFromNodeOwnerAddressMintsOperatorScript below.
    dgb::Redistributor r;
    r.set_mode(dgb::RedistributeMode::FEE);   // operator identity unset
    dgb::ShareTracker tracker;
    uint256 best;
    auto res = r.pick(tracker, best);
    EXPECT_TRUE(res.pubkey_hash.IsNull());
}

// --- #307 fee-identity PLUMBING (this PR) ---------------------------------
// --redistribute fee + a configured --node-owner-address must mint under the
// operator's payout script, NOT the empty-script no-op.
//
// RED before this PR: main_dgb never called set_operator_identity for the fee
// arm, so pick(FEE) handed back a null hash and the fallback closure returned
// {} (empty script). GREEN after: dgb::set_operator_identity_from_address
// decodes the operator address to a hash160 and arms the FEE identity, so the
// fee arm mints the operator P2PKH script. This test reproduces main_dgb.cpp's
// fallback-payout script builder byte-for-byte.
TEST(DgbRedistribute, FeeIdentityPlumbedFromNodeOwnerAddressMintsOperatorScript)
{
    // Canonical DGB mainnet P2PKH address (base58 version byte 0x1e) whose
    // hash160 is 0102..14. Independently derived: base58check over
    // 0x1e || hash160 || sha256d(0x1e||hash160)[:4].
    const std::string kNodeOwnerAddr = "D5ERdEN1gsouFSs7zsq7VYJxyWP6dP28H1";
    static const uint8_t kExpectedH160[20] = {
        0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,
        0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14};

    dgb::Redistributor r;
    r.set_hybrid_weights(dgb::parse_redistribute_spec("fee")); // --redistribute fee
    dgb::ShareTracker tracker;   // empty
    uint256 best;                // null

    // main_dgb.cpp's fallback-payout closure: pick() -> script bytes
    // (redistribute_script_of: the RAW 20-byte / script-order path, NOT
    // uint160::GetHex which reverses; a null pick: the empty script).
    auto fallback_script = [&]() -> std::vector<unsigned char> {
        return dgb::redistribute_script_of(r.pick(tracker, best));
    };

    // RED baseline (no operator identity, exactly master's shipped fee arm):
    // the fallback yields an EMPTY script.
    EXPECT_TRUE(fallback_script().empty());

    // GREEN (the fix): plumb the operator identity from the node-owner address.
    const auto kMainnet = dgb::address_acceptance(/*testnet=*/false, /*regtest=*/false);
    ASSERT_TRUE(dgb::set_operator_identity_from_address(r, kNodeOwnerAddr, kMainnet));

    // The fee arm now mints under the operator's P2PKH payout identity.
    dgb::RedistributeResult armed = r.pick(tracker, best);
    ASSERT_FALSE(armed.pubkey_hash.IsNull());
    EXPECT_EQ(armed.pubkey_type, 0);   // P2PKH (0x1e is not a P2SH version byte)
    EXPECT_EQ(std::memcmp(armed.pubkey_hash.data(), kExpectedH160, 20), 0);

    // ...and the fallback closure builds the canonical 25-byte P2PKH script.
    std::vector<unsigned char> expected = {0x76, 0xa9, 0x14};
    expected.insert(expected.end(), kExpectedH160, kExpectedH160 + 20);
    expected.push_back(0x88);
    expected.push_back(0xac);
    EXPECT_EQ(fallback_script(), expected);

    // Empty / undecodable address -> false, operator identity left untouched
    // (fail-safe: the fee arm stays the empty-script no-op).
    dgb::Redistributor r2;
    EXPECT_FALSE(dgb::set_operator_identity_from_address(r2, "", kMainnet));
    EXPECT_FALSE(dgb::set_operator_identity_from_address(r2, "not-a-valid-address", kMainnet));
    r2.set_mode(dgb::RedistributeMode::FEE);
    EXPECT_TRUE(r2.pick(tracker, best).pubkey_hash.IsNull());
}

// --- #1312: DGB P2SH operator address must arm a P2SH fee identity ----------
// RED before: core::address_to_hash160's chain-agnostic P2SH whitelist has no
// DGB P2SH byte (mainnet 0x3f 'S', testnet 0x8c), so an S-address armed type 0
// and the fee arm paid 76a914<h160>88ac -- a script nobody holds the key for
// (fee burn). It also armed foreign-coin addresses. GREEN after: the address is
// classified against DGB's own network acceptance and typed by script shape.
//
// Every vector below encodes the SAME hash160 0102..14, independently derived
// (base58check over version || hash160 || sha256d(..)[:4]; bech32 per BIP173).
// The encoder reproduces the mainnet P2PKH vector pinned in the test above.
const uint8_t kH160[20] = {
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,
    0x0b,0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14};

// Arm a fresh FEE-mode redistributor from `addr`; returns the pick result
// (null pubkey_hash when the setter refused the address).
dgb::RedistributeResult arm_fee(const std::string& addr,
                                const core::CoinAddressAcceptance& acc,
                                bool& armed)
{
    dgb::Redistributor r;
    r.set_hybrid_weights(dgb::parse_redistribute_spec("fee"));
    armed = dgb::set_operator_identity_from_address(r, addr, acc);
    dgb::ShareTracker tracker;
    uint256 best;
    return r.pick(tracker, best);
}

TEST(DgbRedistribute, Issue1312MainnetSAddressArmsP2shFeeIdentity)
{
    const auto mainnet = dgb::address_acceptance(false, false);
    bool armed = false;
    auto rr = arm_fee("SMPL7pCX7q6pEkTyoipdVgHvk9tE5D6XNW", mainnet, armed);  // 0x3f
    ASSERT_TRUE(armed);
    EXPECT_EQ(rr.pubkey_type, 2);   // P2SH -> a914<h160>87, not a burn P2PKH
    EXPECT_EQ(std::memcmp(rr.pubkey_hash.data(), kH160, 20), 0);
}

TEST(DgbRedistribute, Issue1312TestnetP2shAndP2pkhFollowNetwork)
{
    const auto testnet = dgb::address_acceptance(/*testnet=*/true, false);
    const auto regtest = dgb::address_acceptance(false, /*regtest=*/true);
    const auto mainnet = dgb::address_acceptance(false, false);
    bool armed = false;

    // testnet P2SH 0x8c: also absent from the core whitelist -> was type 0.
    auto rr = arm_fee("yLQmwB9hninHD8Ceh2UAqLFWCzirppNLik", testnet, armed);
    ASSERT_TRUE(armed);
    EXPECT_EQ(rr.pubkey_type, 2);
    EXPECT_EQ(std::memcmp(rr.pubkey_hash.data(), kH160, 20), 0);

    // Regtest reuses the testnet base58 bytes.
    rr = arm_fee("yLQmwB9hninHD8Ceh2UAqLFWCzirppNLik", regtest, armed);
    ASSERT_TRUE(armed);
    EXPECT_EQ(rr.pubkey_type, 2);

    // testnet P2PKH 0x7e stays type 0.
    rr = arm_fee("shgL9eyfrCJ1m4FSM9oi3aSVPw7etdbBf3", testnet, armed);
    ASSERT_TRUE(armed);
    EXPECT_EQ(rr.pubkey_type, 0);
    EXPECT_EQ(std::memcmp(rr.pubkey_hash.data(), kH160, 20), 0);

    // Wrong network for the running node -> refused, fee arm stays null.
    rr = arm_fee("yLQmwB9hninHD8Ceh2UAqLFWCzirppNLik", mainnet, armed);
    EXPECT_FALSE(armed);
    EXPECT_TRUE(rr.pubkey_hash.IsNull());
    rr = arm_fee("SMPL7pCX7q6pEkTyoipdVgHvk9tE5D6XNW", testnet, armed);
    EXPECT_FALSE(armed);
    EXPECT_TRUE(rr.pubkey_hash.IsNull());
}

TEST(DgbRedistribute, Issue1312ForeignOrWitnessAddressNeverArms)
{
    const auto mainnet = dgb::address_acceptance(false, false);
    bool armed = true;
    for (const char* addr : {
             "LKKHMBjCU89fyFNgSRprDoD8Jb25N8uWvd",              // LTC P2PKH 0x30
             "16L5yRNPTuciSgXGHqYwn9N6NeoKqopAu",               // BTC P2PKH 0x00
             "ltc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5dyg36p"}) {  // LTC P2WPKH
        auto rr = arm_fee(addr, mainnet, armed);
        EXPECT_FALSE(armed) << addr;
        EXPECT_TRUE(rr.pubkey_hash.IsNull()) << addr;
    }
    // An own P2WSH / P2TR address: no 20-byte form.
    std::vector<unsigned char> wsh{0x00, 0x20}, tr{0x51, 0x20};
    wsh.insert(wsh.end(), 32, 0x5a);
    tr.insert(tr.end(), 32, 0x5a);
    for (const auto& spk : {wsh, tr}) {
        const std::string addr = core::script_to_address(spk, "dgb", 0x1e, 0x3f);
        ASSERT_FALSE(addr.empty());
        auto rr = arm_fee(addr, mainnet, armed);
        EXPECT_FALSE(armed) << addr;
        EXPECT_TRUE(rr.pubkey_hash.IsNull()) << addr;
    }
}

// An own P2WPKH owner (dgb1q, 20-byte) arms the fee identity as P2WPKH
// (type 1), paid back as its own 0014 script, never a P2PKH of its hash.
TEST(DgbRedistribute, AnOwnP2wpkhAddressArmsAsP2wpkh)
{
    bool armed = false;
    auto rr = arm_fee("dgb1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc57rkd6l", dgb::address_acceptance(false, false), armed);
    ASSERT_TRUE(armed);
    EXPECT_EQ(rr.pubkey_type, 1);
    EXPECT_EQ(std::memcmp(rr.pubkey_hash.data(), kH160, 20), 0);
    std::vector<unsigned char> want{0x00, 0x14};
    want.insert(want.end(), kH160, kH160 + 20);
    EXPECT_EQ(dgb::redistribute_script_of(rr), want);
}

// --redistribute split, the default on DGB as on LTC and DASH, is decided
// when the job is built (DGBWorkSource::decide_job_payout, armed by main_dgb
// with the node owner's script). A DGB spec naming it (a settings file or the
// CLI saying "split", alone or as a hybrid term) binds no Redistributor:
// never read as pplns, which parse_single_mode makes of an unknown mode.
// Every other spec binds as before; no spec binds nothing, as before.
TEST(DgbRedistribute, ASplitSpecBindsNoPolicyAndIsNeverReadAsPplns)
{
    for (const char* spec : {"split", "split:100", "boost:70,split:30", "split:50,donate:50", "boost:70, split:30",
                             " split ", "boost:70,\tsplit:30"}) {
        EXPECT_TRUE(dgb::spec_names_split(spec)) << spec;
        EXPECT_FALSE(dgb::binds_redistributor(spec)) << spec;
    }
    for (const char* spec : {"pplns", "fee", "boost", "donate", "boost:70,donate:20,fee:10", "splitx", "xsplit"}) {
        EXPECT_FALSE(dgb::spec_names_split(spec)) << spec;
        EXPECT_TRUE(dgb::binds_redistributor(spec)) << spec;
    }
    EXPECT_FALSE(dgb::spec_names_split(""));
    EXPECT_FALSE(dgb::binds_redistributor("")) << "no --redistribute: no policy, as before";
    // What binding "split" would have done (the trap): an unknown mode is pplns.
    EXPECT_EQ(dgb::parse_single_mode("split"), dgb::RedistributeMode::PPLNS);
}

// A split spec on a node with no usable owner falls back to its other
// terms, else pplns (#2347, as LTC and DASH).
TEST(DgbRedistribute, ASplitSpecWithoutAnOwnerFallsBackToItsOtherTermsElsePplns)
{
    EXPECT_EQ(dgb::spec_without_split("split"), "pplns");
    EXPECT_EQ(dgb::spec_without_split("split:100"), "pplns");
    EXPECT_EQ(dgb::spec_without_split("split:50,boost:50"), "boost:50");
    EXPECT_EQ(dgb::spec_without_split("boost:70,split:30,donate:20"), "boost:70,donate:20");
    EXPECT_EQ(dgb::spec_without_split("boost:70, split:30"), "boost:70");
    for (const char* spec : {"split", "split:50,boost:50"})
        EXPECT_TRUE(dgb::binds_redistributor(dgb::spec_without_split(spec))) << spec;
    // A fee term picks the owner's identity, which such a node lacks.
    EXPECT_EQ(dgb::spec_without_split("split:50,fee:50"), "pplns");
    EXPECT_EQ(dgb::spec_without_split("fee:30, split:40, donate:30"), "donate:30");
    EXPECT_EQ(dgb::spec_without_split(" split:50, boost:50 "), "boost:50");
}

// A spec's tokens are read without their blanks: " boost:70" is boost, not
// pplns (parse_single_mode's fallback for an unknown mode).
TEST(DgbRedistribute, SpecTokensAreTrimmed)
{
    const auto w = dgb::parse_redistribute_spec(" boost:70 , donate : 30");
    ASSERT_EQ(w.size(), 2u);
    EXPECT_EQ(w[0].mode, dgb::RedistributeMode::BOOST);
    EXPECT_EQ(w[0].weight, 70u);
    EXPECT_EQ(w[1].mode, dgb::RedistributeMode::DONATE);
    EXPECT_EQ(w[1].weight, 30u);
    EXPECT_EQ(dgb::parse_redistribute_spec(" fee ")[0].mode, dgb::RedistributeMode::FEE);
    EXPECT_TRUE(dgb::spec_names_split(" split :50"));
}

// The script a pick pays is the shape it was read from: P2PKH (0), P2WPKH
// (1), P2SH (2), each of its own 20 bytes; any other shape is no pick, any
// other type or a null hash no script.
TEST(DgbRedistribute, APickPaysTheShapeItWasReadFrom)
{
    std::vector<unsigned char> pkh{0x76, 0xa9, 0x14}, wpkh{0x00, 0x14}, sh{0xa9, 0x14};
    pkh.insert(pkh.end(), kH160, kH160 + 20);
    pkh.insert(pkh.end(), {0x88, 0xac});
    wpkh.insert(wpkh.end(), kH160, kH160 + 20);
    sh.insert(sh.end(), kH160, kH160 + 20);
    sh.push_back(0x87);
    uint8_t type = 0;
    for (const auto& spk : {pkh, wpkh, sh}) {
        const auto p = dgb::redistribute_pick_of(spk);
        ASSERT_TRUE(p.has_value());
        EXPECT_EQ(p->pubkey_type, type) << int(type);
        EXPECT_EQ(std::memcmp(p->pubkey_hash.data(), kH160, 20), 0);
        EXPECT_EQ(dgb::redistribute_script_of(*p), spk) << int(type);
        ++type;
    }
    std::vector<unsigned char> wsh{0x00, 0x20};
    wsh.insert(wsh.end(), 32, 0x5a);
    std::vector<unsigned char> mangle(sh.begin(), sh.end() - 1);   // a914<20>, no 87
    std::vector<unsigned char> zero{0x76, 0xa9, 0x14};
    zero.insert(zero.end(), 20, 0x00);
    zero.insert(zero.end(), {0x88, 0xac});   // a valid shape, the zero key: never paid
    for (const auto& spk : {wsh, mangle, zero, std::vector<unsigned char>{}})
        EXPECT_FALSE(dgb::redistribute_pick_of(spk).has_value());
    dgb::RedistributeResult odd = *dgb::redistribute_pick_of(pkh);
    odd.pubkey_type = 3;
    EXPECT_TRUE(dgb::redistribute_script_of(odd).empty());
    EXPECT_TRUE(dgb::redistribute_script_of(dgb::RedistributeResult{}).empty());
}

uint256 add_v35_share(dgb::ShareTracker& t, int n, const uint256& prev, const std::string& addr)
{
    auto* s = new dgb::PaddingBugfixShare();
    uint256 h;
    h.SetHex(std::to_string(7300000 + n));
    s->m_hash = h;
    s->m_prev_hash = prev;
    s->m_bits = 0x1e0fffff;
    s->m_max_bits = 0x1e0fffff;
    s->m_timestamp = 1790000000u + 15u * static_cast<uint32_t>(n);
    s->m_absheight = static_cast<uint32_t>(n);
    s->m_desired_version = 35;
    s->m_address.m_data.assign(addr.begin(), addr.end());
    dgb::ShareType st;
    st = s;
    t.add(st);
    return h;
}

// A V35 window of D, S and dgb1q recipients (a V35 share carries its address
// string, no pubkey type): each pplns pick pays the recipient's own script
// (a P2SH as P2SH, a P2WPKH as P2WPKH, as python's _get_pplns_entries types
// it from the address), never a P2PKH of an "a914..." or of a witness
// program. A P2WSH share in the window is never picked.
TEST(DgbRedistribute, TheV35WindowPaysEachRecipientItsOwnScript)
{
    auto spk = [](std::initializer_list<unsigned char> head, unsigned char fill, size_t n,
                  std::initializer_list<unsigned char> tail) {
        std::vector<unsigned char> s(head);
        s.insert(s.end(), n, fill);
        s.insert(s.end(), tail);
        return s;
    };
    const auto pkh = spk({0x76, 0xa9, 0x14}, 0x41, 20, {0x88, 0xac});
    const auto sh = spk({0xa9, 0x14}, 0x42, 20, {0x87});
    const auto wpkh = spk({0x00, 0x14}, 0x43, 20, {});
    const auto wsh = spk({0x00, 0x20}, 0x44, 32, {});
    dgb::ShareTracker t;
    uint256 prev;
    int n = 0;
    for (int round = 0; round < 3; ++round)
        for (const auto* s : {&pkh, &sh, &wpkh, &wsh}) {
            const std::string addr = core::script_to_address(*s, "dgb", 0x1e, 0x3f);
            ASSERT_FALSE(addr.empty());
            prev = add_v35_share(t, n++, prev, addr);
        }
    dgb::Redistributor r;
    r.set_mode(dgb::RedistributeMode::PPLNS);
    std::set<std::vector<unsigned char>> paid;
    for (int i = 0; i < 400; ++i) {
        const auto res = r.pick(t, prev);
        ASSERT_FALSE(res.pubkey_hash.IsNull());
        paid.insert(dgb::redistribute_script_of(res));
    }
    EXPECT_EQ(paid, (std::set<std::vector<unsigned char>>{pkh, sh, wpkh}));
}

// No pick pays the donation, as LTC (main_ltc.cpp pick_locked): the script
// python p2pool-dgb pays the donation weight to for the share version. V35:
// the P2PKH of the forrestv DONATION_SCRIPT key, whose weight is merged into
// that P2PK output (v35_donation_address, pplns_payout_split.hpp); V36: the
// COMBINED_DONATION_SCRIPT P2SH. Fee without an owner, pplns on an empty
// window without one, donate, and a pick of a type no share carries all pay
// it; a rolled term never passes its turn to another.
TEST(DgbRedistribute, ANoPickPaysTheDonationAsLtc)
{
    const auto& p2pk = dgb::PoolConfig::DONATION_SCRIPT;
    const std::vector<unsigned char> p2pk_v(p2pk.begin(), p2pk.end());
    const auto v35 = dgb::donation_pick_for(35);
    EXPECT_EQ(v35.pubkey_type, 0);
    const auto v35_script = dgb::redistribute_script_of(v35);
    ASSERT_EQ(v35_script.size(), 25u);
    const auto net = dgb::v35_address_net(false);
    EXPECT_EQ(dgb::v35_script_to_address(v35_script, net), dgb::v35_donation_address(p2pk_v, net))
        << "the V35 donation pick is not the address python merges into DONATION_SCRIPT";
    const std::vector<unsigned char> combined(dgb::PoolConfig::COMBINED_DONATION_SCRIPT.begin(),
                                              dgb::PoolConfig::COMBINED_DONATION_SCRIPT.end());
    EXPECT_EQ(dgb::redistribute_script_of(dgb::donation_pick_for(36)), combined);

    dgb::ShareTracker t;   // empty: the tip's version is V35's
    uint256 best;
    for (const char* spec : {"pplns", "boost", "fee", "donate", "fee:50,donate:50", "fee:50,pplns:50"}) {
        dgb::Redistributor r;
        r.set_hybrid_weights(dgb::parse_redistribute_spec(spec));
        for (int i = 0; i < 20; ++i)
            EXPECT_EQ(dgb::redistribute_payout_script(r, t, best), v35_script) << spec;
    }
    uint160 op;
    std::memset(op.data(), 0xAA, 20);
    {
        dgb::Redistributor r;
        r.set_mode(dgb::RedistributeMode::FEE);
        r.set_operator_identity(op, 3);   // a type no share carries
        EXPECT_EQ(dgb::redistribute_payout_script(r, t, best), v35_script);
        r.set_operator_identity(op, 0);
        std::vector<unsigned char> owner{0x76, 0xa9, 0x14};
        owner.insert(owner.end(), 20, 0xAA);
        owner.insert(owner.end(), {0x88, 0xac});
        EXPECT_EQ(dgb::redistribute_payout_script(r, t, best), owner) << "fee with an owner pays the owner";
    }
    dgb::Redistributor fee_only;
    fee_only.set_hybrid_weights(dgb::parse_redistribute_spec("fee:60,donate:40"));
    EXPECT_FALSE(fee_only.pays_besides_donation());
    fee_only.set_operator_identity(op, 0);
    EXPECT_TRUE(fee_only.pays_besides_donation());
    dgb::Redistributor pplns;
    pplns.set_mode(dgb::RedistributeMode::PPLNS);
    EXPECT_TRUE(pplns.pays_besides_donation());
    EXPECT_TRUE(pplns.picks_the_window());
    EXPECT_FALSE(pplns.has_operator_identity());
    EXPECT_TRUE(pplns.pick(t, best).pubkey_hash.IsNull()) << "the rolled term's own pick: none";
}

} // namespace