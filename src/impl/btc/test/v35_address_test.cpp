// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The V34/V35 share address and the V35 generation transaction's payouts, as
// the reference implementation builds them (jtoomim/p2pool@ece15b03f;
// v35_address.hpp, v35_payouts.hpp).
//
// Goldens are not computed by the code under test: the bech32 strings come
// from the reference's own util/segwit_addr.py (with convertbits from its
// util/math.py, loaded by path), the scripts and the payout lists from
// bitcoin/data.py address_to_pubkey_hash / pubkey_hash_to_script2 and data.py
// generate_transaction (:259-286, :334-337) run standalone on the same
// inputs; base58 by a standalone base58check of version || hash160. An empty
// script: the reference raises (the share is invalid).
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <core/address_utils.hpp>
#include <core/donation.hpp>
#include <core/stratum_types.hpp>
#include <core/target_utils.hpp>
#include <core/uint256.hpp>
#include <impl/btc/address_encoding.hpp>
#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/template_other_txs.hpp>
#include <impl/btc/config_pool.hpp>
#include <impl/btc/share.hpp>
#include <impl/btc/share_check.hpp>
#include <impl/btc/share_tracker.hpp>
#include <impl/btc/stratum/work_source.hpp>
#include <impl/btc/v35_address.hpp>
#include <impl/btc/v35_payouts.hpp>

#include <btclibs/util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using Script = std::vector<unsigned char>;
using Out = std::pair<Script, uint64_t>;

struct Vec {
    const char* name;
    const char* addr;
    const char* script;   // hex; "" = the reference raises
};

// padding_bugfix set (a V35 share; the V35 chain's generation transactions).
const Vec kVecs[] = {
    {"p2pkh", "16x4JVCsq3EsWvNY53hfQQ63kRSrXWSjnF", "76a9144142434445464748494a4b4c4d4e4f505152535488ac"},
    {"p2pkh_33", "112D2adLM3UKy4Z4giRbReR6gjWuvHUqB", "76a914000102030405060708090a0b0c0d0e0f1011121388ac"},
    {"p2sh", "37e5E2hKNwZFc64yC9NFq2Sytwja2DSbqY", "a9144142434445464748494a4b4c4d4e4f505152535487"},
    {"foreign_version", "mmU1bYHre4g8J2r9ncg3EKJNcR3ZPucTY3", ""},
    {"bad_checksum", "16x4JVCsq3EsWvNY53hfQQ63kRSrXWSjn2", ""},
    {"long_payload", "1TG1aBVRM2tDy4a48rvUWGuH8eu7Hf9d2Tt", ""},
    {"p2wpkh", "bc1qyy3zxfp9ycnjs2f29vkz6t30xqcnyve5y0827r", "00142122232425262728292a2b2c2d2e2f3031323334"},
    {"p2wpkh_upper", "BC1QYY3ZXFP9YCNJS2F29VKZ6T30XQCNYVE5Y0827R", "00142122232425262728292a2b2c2d2e2f3031323334"},
    {"mixed_case", "bc1qyY3ZXFP9YCNJS2F29VKZ6T30XQCNYVE5Y0827R", ""},
    {"mixed_case_hrp", "BC1qyy3zxfp9ycnjs2f29vkz6t30xqcnyve5y0827r", ""},
    {"p2wpkh_lead00", "bc1qqqq8lqyps2pcfpvxs7ygnz5t3jxcarusuxwyza", "001400007f808182838485868788898a8b8c8d8e8f90"},
    {"p2wsh", "bc1qxqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfe8sdeyzws",
     "0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"},
    {"p2wsh_lead0n", "bc1qq5qsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0suafwzx", ""},
    {"p2wsh_lead00", "bc1qqpaqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50qcqq3mh",
     "001f7a0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e"},
    {"v0_len25", "bc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqemhpk3x", ""},
    {"v1_bech32", "bc1pxqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfe8sjj58nw",
     "0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"},
    {"v1_bech32m", "bc1pxqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfe8s8wytkv", ""},
    {"v2_len2", "bc1zzg6qehder6", "00140000000000000000000000000000000000001234"},
    {"v16_len40", "bc1sszqc9quyskrg0zyf329cervw37gfry5njj2ed9ucnxdfh8yan606pgdz5wj2tf48wu7mn8",
     "0028808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7"},
    {"witver17", "bc13xqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfe8swxw9xz", ""},
    {"v1_len41", "bc1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9yu7uncn", ""},
    {"len90_prog50", "bc1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9y4zktpd9chnqvfjxnuxsc", ""},
    {"len91", "bc1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3zc460", ""},
    {"sep_pos7", "bc1gmk9yu", ""},
    {"sep_pos7_short", "bc1gmk9y", ""},
    {"sep_pos6_valid_polymod", "tb1cy0ql", ""},
    {"wrong_hrp", "tb1qyy3zxfp9ycnjs2f29vkz6t30xqcnyve5wfue9s", ""},
    {"garbage", "not-an-address", ""},
    {"leading_space", " 16x4JVCsq3EsWvNY53hfQQ63kRSrXWSjnF", ""},
    {"trailing_newline", "16x4JVCsq3EsWvNY53hfQQ63kRSrXWSjnF\n", ""},
    {"empty", "", ""},
};

// padding_bugfix clear (a V34 share's own address): '{:x}'.
const Vec kV34Vecs[] = {
    {"v34_p2wpkh", "bc1qyy3zxfp9ycnjs2f29vkz6t30xqcnyve5y0827r", "00142122232425262728292a2b2c2d2e2f3031323334"},
    {"v34_p2wpkh_lead0n", "bc1qq5qsyqcyq5rqwzqfpg9scrgwpugpzysnnt5mkm", ""},
    {"v34_p2wpkh_lead00", "bc1qqq2szqsrqszsvpcgpy9qkrqdpc83qygjqvc9cu", "0013150102030405060708090a0b0c0d0e0f101112"},
};

// Testnet (versions 111 / 196, hrp "tb" only; bitcoin_testnet.py:12-14).
const Vec kTestnetVecs[] = {
    {"tn_p2wpkh", "tb1qyy3zxfp9ycnjs2f29vkz6t30xqcnyve5wfue9s", "00142122232425262728292a2b2c2d2e2f3031323334"},
    {"tn_bcrt", "bcrt1qyy3zxfp9ycnjs2f29vkz6t30xqcnyve5vq95je", ""},
    {"tn_p2pkh", "mmU1bYHre4g8J2r9ncg3EKJNcR3ZPucTY3", "76a9144142434445464748494a4b4c4d4e4f505152535488ac"},
    {"tn_p2sh", "2MyCHHmdLzQ4boshWsGz8SySF7HwjtWnNQ9", "a9144142434445464748494a4b4c4d4e4f505152535487"},
    {"tn_main_p2pkh", "16x4JVCsq3EsWvNY53hfQQ63kRSrXWSjnF", ""},
    {"tn_main_p2wpkh", "bc1qyy3zxfp9ycnjs2f29vkz6t30xqcnyve5y0827r", ""},
};

// The script the V36 rules (p2pool-merged-v36@3c96a7935) derive for a V35
// share's address, its key in a V36 window (bitcoin/data.py:482-489,
// :533-546, :593-614, transcribed; padding set).
const Vec kV36Vecs[] = {
    {"p2pkh", "16x4JVCsq3EsWvNY53hfQQ63kRSrXWSjnF", "76a9144142434445464748494a4b4c4d4e4f505152535488ac"},
    {"p2sh", "37e5E2hKNwZFc64yC9NFq2Sytwja2DSbqY", "a9144142434445464748494a4b4c4d4e4f505152535487"},
    {"p2wpkh", "bc1qyy3zxfp9ycnjs2f29vkz6t30xqcnyve5y0827r", "00142122232425262728292a2b2c2d2e2f3031323334"},
    {"p2wpkh_upper", "BC1QYY3ZXFP9YCNJS2F29VKZ6T30XQCNYVE5Y0827R", "00142122232425262728292a2b2c2d2e2f3031323334"},
    {"p2wpkh_lead00", "bc1qqqq8lqyps2pcfpvxs7ygnz5t3jxcarusuxwyza", "001400007f808182838485868788898a8b8c8d8e8f90"},
    {"p2wpkh_tail00", "bc1qyy3zxfp9ycnjs2f29vkz6t30xqcnyqqqv2sde2", "00142122232425262728292a2b2c2d2e2f3031320000"},
    {"p2wsh", "bc1qxqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfe8sdeyzws",
     "0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"},
    {"p2wsh_lead00", "bc1qqpaqzqsrqszsvpcgpy9qkrqdpc83qygjzv2p29shrqv35xcur50qcqq3mh",
     "0020007a0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e"},
    {"p2wsh_tail00", "bc1qxqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfcqq7mpe6f",
     "001f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e"},
    {"p2wsh_tail0n", "bc1qxqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfczs4fhuek", ""},
    {"p2wsh_tail0f", "bc1qxqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfc8s0md4hg", ""},
    {"v1_bech32", "bc1pxqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfe8sjj58nw",
     "0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"},
    {"v2_len2", "bc1zzg6qehder6", "00141234000000000000000000000000000000000000"},
    {"v16_len40", "bc1sszqc9quyskrg0zyf329cervw37gfry5njj2ed9ucnxdfh8yan606pgdz5wj2tf48wu7mn8",
     "0028808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7"},
};

// Where the V36 rules have no script for a V35 share's address, the share is
// keyed in a V36 window by the script the V35 rules pay it (transcribed:
// '{:040x}' of the big-endian program).
const Vec kV35KeyedInV36[] = {
    {"p2wsh_tail0n", "bc1qxqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfczs4fhuek",
     "0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e05"},
    {"p2wsh_tail0f", "bc1qxqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfc8s0md4hg",
     "0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e0f"},
};

// Logins: a P2TR address (bech32m) and a P2WSH whose program starts with 0x05.
constexpr const char* kP2trLogin = "bc1pxqcnyve5x5mrwwpe8ganc0f78aqyzsjrg3z5v36gf99yknzdfe8s8wytkv";
constexpr const char* kP2wshLead0nLogin = "bc1qq5qsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9ccrydpk8qarc0suafwzx";

constexpr const char* kDonationAddress = "1Kz5QaUPDtKrj5SqW5tFkn7WZh8LmQaQi4";

const Vec& vec(const char* name)
{
    for (const auto& v : kVecs)
        if (std::string(v.name) == name)
            return v;
    throw std::logic_error(std::string("no vector ") + name);
}

std::string hex(const Script& v)
{
    return HexStr(std::span<const unsigned char>(v.data(), v.size()));
}

Script key(const std::string& addr) { return btc::v35_weight_key(addr); }

// The key of a V35 share with this address in a V36 window.
std::string v36_window_key(const Vec& v)
{
    if (std::string(v.script).size())
        return v.script;
    for (const auto& k : kV35KeyedInV36)
        if (std::string(k.addr) == v.addr)
            return k.script;
    throw std::logic_error(std::string("no V36 window key for ") + v.name);
}

// A hash link with a 32-byte state, as every share read from the wire has.
template <typename S>
void set_hash_state(S& share)
{
    share.m_hash_link.m_state.m_data.assign(32, 0x00);
}

btc::V35AddressNet mainnet() { return btc::v35_address_net(false); }

Script donation_v35()
{
    return Script(core::donation::DONATION_SCRIPT.begin(), core::donation::DONATION_SCRIPT.end());
}

void set_address(btc::PaddingBugfixShare& s, const std::string& a)
{
    s.m_address.m_data.assign(a.begin(), a.end());
}

} // namespace

// ---------------------------------------------------------------------------
// The codec.
// ---------------------------------------------------------------------------

TEST(BtcV35Address, DecodesAsTheReference)
{
    const auto net = mainnet();
    for (const auto& v : kVecs) {
        SCOPED_TRACE(v.name);
        const auto s = btc::v35_address_to_script(v.addr, net);
        if (std::string(v.script).empty())
            EXPECT_FALSE(s.has_value()) << v.addr << " -> " << (s ? hex(*s) : "");
        else {
            ASSERT_TRUE(s.has_value()) << v.addr;
            EXPECT_EQ(hex(*s), v.script);
        }
    }
}

TEST(BtcV35Address, V34AddressIsReadWithoutPadding)
{
    const auto net = mainnet();
    for (const auto& v : kV34Vecs) {
        SCOPED_TRACE(v.name);
        const auto s = btc::v35_address_to_script(v.addr, net, /*padding_bugfix=*/false);
        if (std::string(v.script).empty())
            EXPECT_FALSE(s.has_value()) << v.addr;
        else {
            ASSERT_TRUE(s.has_value()) << v.addr;
            EXPECT_EQ(hex(*s), v.script);
        }
    }
    // The same 20-byte program with a leading 0x05 is payable with padding.
    EXPECT_TRUE(btc::v35_address_to_script(kV34Vecs[1].addr, net, /*padding_bugfix=*/true).has_value());
}

TEST(BtcV35Address, CanonicalAddressOfAScript)
{
    const auto net = mainnet();
    for (const char* name : {"p2pkh", "p2pkh_33", "p2sh", "p2wpkh", "p2wpkh_lead00", "p2wsh"}) {
        SCOPED_TRACE(name);
        const auto& v = vec(name);
        EXPECT_EQ(btc::v35_script_to_address(ParseHex(v.script), net), v.addr);
        EXPECT_EQ(btc::v35_share_address_for_script(ParseHex(v.script), net), v.addr);
    }
    EXPECT_EQ(btc::v35_script_to_address({0x6a, 0x01, 0x00}, net), "");
}

// A payout no V35 share can carry: no canonical string, or one the
// reference pays a different script.
TEST(BtcV35Address, PayoutWithoutAV35FormIsNotMinted)
{
    const auto net = mainnet();
    Script p2tr{0x51, 0x20};
    for (int i = 0; i < 32; ++i)
        p2tr.push_back(static_cast<unsigned char>(0x30 + i));
    Script wsh_lead0n{0x00, 0x20, 0x05};
    for (int i = 1; i < 32; ++i)
        wsh_lead0n.push_back(static_cast<unsigned char>(i));
    Script wsh_lead00{0x00, 0x20, 0x00, 0x7a};
    for (int i = 1; i < 31; ++i)
        wsh_lead00.push_back(static_cast<unsigned char>(i));
    // The V36 rules key these by another script (last byte 0x00) or by none
    // (last byte 0x01-0x0f).
    Script wsh_tail00{0x00, 0x20};
    for (int i = 0; i < 31; ++i)
        wsh_tail00.push_back(static_cast<unsigned char>(0x30 + i));
    Script wsh_tail05 = wsh_tail00, wsh_tail0f = wsh_tail00;
    wsh_tail00.push_back(0x00);
    wsh_tail05.push_back(0x05);
    wsh_tail0f.push_back(0x0f);
    for (const auto& s : {p2tr, wsh_lead0n, wsh_lead00, wsh_tail00, wsh_tail05, wsh_tail0f}) {
        SCOPED_TRACE(hex(s));
        EXPECT_EQ(btc::v35_share_address_for_script(s, net), "");
    }
    // Both rule sets read these as the same script.
    for (const char* name : {"p2wpkh", "p2wpkh_lead00", "p2wsh"}) {
        SCOPED_TRACE(name);
        for (const auto& v : kV36Vecs)
            if (std::string(v.name) == name)
                EXPECT_EQ(btc::v35_share_address_for_script(ParseHex(v.script), net), v.addr);
    }
}

TEST(BtcV35Address, DonationAddress)
{
    EXPECT_EQ(btc::v35_donation_address(donation_v35(), mainnet()), kDonationAddress);
    btc::PoolConfig::is_testnet = false;
    EXPECT_EQ(btc::v35_pool_donation_address(), kDonationAddress);
}

// A share whose address the reference cannot pay is invalid; its address
// never becomes a payout script (no raw-bytes fallback).
TEST(BtcV35Address, ShareWithAnUnpayableAddressIsRejected)
{
    btc::PoolConfig::is_testnet = false;
    const std::string kRejected = "share address is not payable on this network";
    auto init_error = [](const auto& share) -> std::string {
        try {
            btc::share_init_verify(share, /*check_pow=*/false);
            return {};
        } catch (const std::exception& e) {
            return e.what();
        }
    };
    for (const auto& v : kVecs) {
        SCOPED_TRACE(v.name);
        btc::PaddingBugfixShare share;
        share.m_coinbase.m_data = {0x03, 0x01, 0x02, 0x03};
        set_hash_state(share);
        set_address(share, v.addr);
        // (get_share_script, the share's key in a V36 window, is pinned by
        // AV35ShareInAV36WindowIsKeyedByTheV36Script.)
        if (std::string(v.script).empty()) {
            EXPECT_EQ(init_error(share), kRejected) << v.addr;
            EXPECT_FALSE(btc::share_address_payable(share)) << v.addr;
        } else {
            EXPECT_TRUE(btc::share_address_payable(share)) << v.addr;
        }
    }
    // A V34 share reads its own address without padding.
    btc::SegwitMiningShare v34;
    v34.m_coinbase.m_data = {0x03, 0x01, 0x02, 0x03};
    set_hash_state(v34);
    const std::string a = kV34Vecs[1].addr;
    v34.m_address.m_data.assign(a.begin(), a.end());
    EXPECT_EQ(init_error(v34), kRejected);
    EXPECT_FALSE(btc::share_address_payable(v34));
    btc::PaddingBugfixShare v35;
    set_address(v35, a);
    EXPECT_TRUE(btc::share_address_payable(v35));
}

// ---------------------------------------------------------------------------
// The payouts (v35_payouts): the reference's amounts, order and scripts.
// ---------------------------------------------------------------------------
namespace {

const char* const kWpkhHi = "bc1q9qsjygeyy5nzw2pf9g4jctfw9ucrzv3n86gzxp";   // 0014 28 2122...33

struct Fixture {
    std::map<Script, uint288> weights;
    uint288 total;
    uint64_t subsidy = 312500000 + 9876543;
};

Fixture fixture()
{
    Fixture f;
    const uint64_t eq = 7 * 65535;
    for (const char* a : {vec("p2pkh").addr, vec("p2pkh_33").addr, vec("p2sh").addr, vec("p2wpkh").addr,
                          vec("p2wpkh_upper").addr, kWpkhHi, vec("p2wsh").addr, vec("p2wsh_lead00").addr,
                          vec("v1_bech32").addr, vec("v2_len2").addr})
        f.weights[key(a)] = uint288(eq);
    f.weights[key(kDonationAddress)] = uint288(3 * 65535);
    f.total = uint288(10 * eq + 3 * 65535 + 5 * 1234);
    return f;
}

struct Want {
    const char* script;
    uint64_t value;
};

void expect_payouts(const btc::V35Payouts& got, const std::vector<Want>& want, uint64_t donation)
{
    ASSERT_EQ(got.payouts.size(), want.size());
    for (size_t i = 0; i < want.size(); ++i) {
        EXPECT_EQ(hex(got.payouts[i].first), want[i].script) << "payout " << i << " " << got.payout_addresses[i];
        EXPECT_EQ(got.payouts[i].second, want[i].value) << "payout " << i << " " << got.payout_addresses[i];
    }
    EXPECT_EQ(got.donation_amount, donation);
}

} // namespace

// Equal amounts are ordered by the address string's bytes ("1..." < "3..." <
// "BC1..." < "bc1p..." < "bc1q9..." < "bc1qq..." < "bc1qx..." < "bc1qy..." <
// "bc1z..."), not by script; the upper and lower case strings of one program
// are two outputs; the finder's 0.5% goes to its own string.
TEST(BtcV35Payouts, MatchesTheReferenceFixtureFinderUpperCase)
{
    const auto f = fixture();
    const auto got = btc::v35_payouts(f.weights, f.total, f.subsidy, key(vec("p2wpkh_upper").addr), mainnet(),
                                      kDonationAddress);
    expect_payouts(got, {
        {"76a914000102030405060708090a0b0c0d0e0f1011121388ac", 30718637},
        {"76a9144142434445464748494a4b4c4d4e4f505152535488ac", 30718637},
        {"a9144142434445464748494a4b4c4d4e4f505152535487", 30718637},
        {"0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f", 30718637},
        {"0014282122232425262728292a2b2c2d2e2f30313233", 30718637},
        {"001f7a0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e", 30718637},
        {"0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f", 30718637},
        {"00142122232425262728292a2b2c2d2e2f3031323334", 30718637},
        {"00140000000000000000000000000000000000001234", 30718637},
        {"00142122232425262728292a2b2c2d2e2f3031323334", 32330519},
    }, 13578291);
}

TEST(BtcV35Payouts, MatchesTheReferenceFixtureFinderShortP2pkh)
{
    const auto f = fixture();
    const auto got = btc::v35_payouts(f.weights, f.total, f.subsidy, key(vec("p2pkh_33").addr), mainnet(),
                                      kDonationAddress);
    expect_payouts(got, {
        {"76a9144142434445464748494a4b4c4d4e4f505152535488ac", 30718637},
        {"a9144142434445464748494a4b4c4d4e4f505152535487", 30718637},
        {"00142122232425262728292a2b2c2d2e2f3031323334", 30718637},
        {"0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f", 30718637},
        {"0014282122232425262728292a2b2c2d2e2f30313233", 30718637},
        {"001f7a0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e", 30718637},
        {"0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f", 30718637},
        {"00142122232425262728292a2b2c2d2e2f3031323334", 30718637},
        {"00140000000000000000000000000000000000001234", 30718637},
        {"76a914000102030405060708090a0b0c0d0e0f1011121388ac", 32330519},
    }, 13578291);
}

// A payee (here the finder) whose string is the donation address is paid in
// the donation output.
TEST(BtcV35Payouts, MatchesTheReferenceFixtureFinderDonationAddress)
{
    const auto f = fixture();
    const auto got = btc::v35_payouts(f.weights, f.total, f.subsidy, key(kDonationAddress), mainnet(),
                                      kDonationAddress);
    expect_payouts(got, {
        {"76a914000102030405060708090a0b0c0d0e0f1011121388ac", 30718637},
        {"76a9144142434445464748494a4b4c4d4e4f505152535488ac", 30718637},
        {"a9144142434445464748494a4b4c4d4e4f505152535487", 30718637},
        {"00142122232425262728292a2b2c2d2e2f3031323334", 30718637},
        {"0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f", 30718637},
        {"0014282122232425262728292a2b2c2d2e2f30313233", 30718637},
        {"001f7a0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e", 30718637},
        {"0020303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f", 30718637},
        {"00142122232425262728292a2b2c2d2e2f3031323334", 30718637},
        {"00140000000000000000000000000000000000001234", 30718637},
    }, 15190173);
}

// A script key (a share without an address field) is read as its canonical
// address: the job's finder given as a script pays the same as its string.
TEST(BtcV35Payouts, ScriptKeyIsItsCanonicalAddress)
{
    const auto f = fixture();
    const auto by_key = btc::v35_payouts(f.weights, f.total, f.subsidy, key(vec("p2pkh_33").addr), mainnet(),
                                         kDonationAddress);
    const auto by_script = btc::v35_payouts(f.weights, f.total, f.subsidy, ParseHex(vec("p2pkh_33").script),
                                            mainnet(), kDonationAddress);
    EXPECT_EQ(by_key.payouts, by_script.payouts);
    EXPECT_EQ(by_key.donation_amount, by_script.donation_amount);
}

TEST(BtcV35Payouts, UnpayableAddressIsNeverPaid)
{
    auto f = fixture();
    f.weights[key(vec("mixed_case").addr)] = uint288(9 * 65535);
    f.total = f.total + uint288(9 * 65535);
    EXPECT_THROW(btc::v35_payouts(f.weights, f.total, f.subsidy, key(vec("p2pkh").addr), mainnet(),
                                  kDonationAddress),
                 std::invalid_argument);
}

TEST(BtcV35Payouts, KeepsTheLargest3999ThenTheDonation)
{
    for (const uint32_t n : {3998u, 3999u, 4000u, 4001u}) {
        SCOPED_TRACE(n);
        std::map<Script, uint288> weights;
        uint288 total;
        std::vector<Script> scripts;
        for (uint32_t i = 0; i < n; ++i) {
            Script s{0x76, 0xa9, 0x14};
            for (int b = 0; b < 4; ++b)
                s.push_back(static_cast<unsigned char>(i >> (8 * b)));
            s.insert(s.end(), 16, 0x5c);
            s.push_back(0x88);
            s.push_back(0xac);
            scripts.push_back(s);
            const std::string a = btc::v35_script_to_address(s, mainnet());
            weights[key(a)] = uint288(uint64_t{1000} + i);
            total = total + uint288(uint64_t{1000} + i);
        }
        const uint64_t subsidy = 5000000000ULL;
        // The finder is the largest payee.
        const auto got = btc::v35_payouts(weights, total, subsidy, key(btc::v35_script_to_address(scripts.back(),
                                                                                              mainnet())),
                                          mainnet(), kDonationAddress);
        const size_t kept = std::min<size_t>(n, 3999);
        ASSERT_EQ(got.payouts.size(), kept);
        for (size_t i = 0; i < kept; ++i)
            EXPECT_EQ(got.payouts[i].first, scripts[n - kept + i]) << i;
        uint64_t paid = 0;
        for (uint32_t i = 0; i < n; ++i)
            paid += (uint288(subsidy) * (uint288(uint64_t{1000} + i) * 199) / (total * 200)).GetLow64();
        paid += subsidy / 200;
        EXPECT_EQ(got.donation_amount, subsidy - paid) << "the donation is fixed before the cut";
    }
}

// ---------------------------------------------------------------------------
// The tracker and the verifier: V35 weights keyed by the address string.
// ---------------------------------------------------------------------------
namespace {

constexpr uint64_t kSubsidy  = 625000000ULL + 1234567ULL;
constexpr uint16_t kDonation = 655;
constexpr uint32_t kBlockBits = 0x1a00ffffu;

uint256 share_hash(uint32_t n)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%x", 0x7d000000u + n);
    uint256 v;
    v.SetHex(std::string(64 - std::strlen(buf), '0') + buf);
    return v;
}

void fill(btc::PaddingBugfixShare* s, uint32_t i)
{
    s->m_bits = 0x1d00ffffu;
    s->m_max_bits = 0x1d00ffffu;
    s->m_min_header.m_bits = kBlockBits;
    s->m_subsidy = kSubsidy;
    s->m_donation = kDonation;
    s->m_desired_version = 35;
    s->m_timestamp = 1700000000u + i;
    s->m_absheight = i;
}

std::vector<Out> outputs_of(const std::vector<unsigned char>& tx)
{
    size_t p = 0;
    // skip(n) advances past n bytes; le(n) reads a little-endian integer of
    // at most 8 bytes.
    auto skip = [&](uint64_t n) {
        if (n > tx.size() - p)
            throw std::runtime_error("short coinbase");
        p += static_cast<size_t>(n);
    };
    auto le = [&](size_t n) {
        assert(n <= 8);
        if (n > 8)
            throw std::logic_error("le() reads at most 8 bytes");
        const size_t at = p;
        skip(n);
        uint64_t v = 0;
        for (size_t i = 0; i < n; ++i)
            v |= static_cast<uint64_t>(tx[at + i]) << (8 * i);
        return v;
    };
    auto varint = [&]() -> uint64_t {
        const uint64_t b = le(1);
        if (b < 0xfd) return b;
        return le(b == 0xfd ? 2 : b == 0xfe ? 4 : 8);
    };
    skip(4);
    const uint64_t n_in = varint();
    for (uint64_t i = 0; i < n_in; ++i) {
        skip(36);
        skip(varint());
        skip(4);
    }
    std::vector<Out> outs;
    const uint64_t n_out = varint();
    for (uint64_t i = 0; i < n_out; ++i) {
        const uint64_t value = le(8);
        const uint64_t len = varint();
        const size_t at = p;
        skip(len);
        outs.emplace_back(Script(tx.begin() + at, tx.begin() + p), value);
    }
    skip(4);
    EXPECT_EQ(p, tx.size());
    return outs;
}

} // namespace

TEST(BtcV35Tracker, WeightsAreKeyedByTheAddressString)
{
    btc::PoolConfig::is_testnet = false;
    const std::vector<std::string> payees = {
        vec("p2wpkh").addr, vec("p2wpkh_upper").addr, vec("p2pkh").addr, vec("p2sh").addr,
        vec("p2wpkh").addr, vec("v1_bech32").addr, vec("p2wsh").addr, kDonationAddress,
    };
    btc::ShareTracker tracker;
    uint256 prev = uint256::ZERO;
    for (uint32_t i = 0; i < payees.size(); ++i) {
        auto* s = new btc::PaddingBugfixShare(share_hash(i), prev);
        fill(s, i);
        set_address(*s, payees[i]);
        tracker.add(s);
        prev = share_hash(i);
    }

    // The window below the parent of a share on `prev`: shares 0..n-2.
    uint256 grandparent;
    tracker.chain.get(prev).share.invoke([&](auto* s) { grandparent = s->m_prev_hash; });
    const auto max_weight =
        chain::target_to_average_attempts(chain::bits_to_target(kBlockBits)) * btc::PoolConfig::SPREAD * 65535;
    const auto w = tracker.get_cumulative_weights(grandparent, static_cast<int32_t>(payees.size() - 1), max_weight);
    EXPECT_EQ(w.weights.size(), 6u) << "lower and upper case are two keys, the repeated string one";
    for (const auto& [k, x] : w.weights)
        EXPECT_TRUE(btc::is_v35_weight_key(k)) << hex(k);
    ASSERT_TRUE(w.weights.count(key(vec("p2wpkh").addr)));
    ASSERT_TRUE(w.weights.count(key(vec("p2wpkh_upper").addr)));
    EXPECT_EQ(w.weights.at(key(vec("p2wpkh").addr)), w.weights.at(key(vec("p2wpkh_upper").addr)) * 2);

    // The verifier's coinbase for a V35 share on `prev`, its finder the upper
    // case string: the reference payouts, then the donation, then the ref.
    btc::PaddingBugfixShare share(share_hash(100), prev);
    fill(&share, 100);
    set_address(share, vec("p2wpkh_upper").addr);
    std::vector<unsigned char> gentx;
    btc::generate_share_transaction(share, tracker, /*dump_diag=*/false, /*v36_active=*/false, &gentx);
    const auto outs = outputs_of(gentx);

    const auto want = btc::v35_payouts(w.weights, w.total_weight, kSubsidy, key(vec("p2wpkh_upper").addr),
                                       mainnet(), kDonationAddress);
    ASSERT_EQ(outs.size(), want.payouts.size() + 2);
    for (size_t i = 0; i < want.payouts.size(); ++i)
        EXPECT_EQ(outs[i], want.payouts[i]) << i << " " << want.payout_addresses[i];
    EXPECT_EQ(outs[want.payouts.size()].first, donation_v35());
    EXPECT_EQ(outs[want.payouts.size()].second, want.donation_amount);
    EXPECT_EQ(outs.back().first[0], 0x6a);

    size_t same_script = 0;
    for (const auto& o : outs)
        same_script += hex(o.first) == vec("p2wpkh").script;
    EXPECT_EQ(same_script, 2u) << "one output per string";

    // The job and the mint build the same list from the tracker.
    const auto job = btc::compute_v35_payouts(tracker, prev, chain::bits_to_target(kBlockBits), kSubsidy,
                                              key(vec("p2wpkh_upper").addr));
    EXPECT_EQ(job.payouts, want.payouts);
    EXPECT_EQ(job.donation_amount, want.donation_amount);
}

// ---------------------------------------------------------------------------
// The login: whatever case a login is typed in, a share minted here carries
// the canonical string of its payout script, and that string is its key.
// ---------------------------------------------------------------------------
TEST(BtcV35Mint, LoginReachesTheShareAsTheCanonicalString)
{
    btc::PoolConfig::is_testnet = false;
    const std::string canonical = vec("p2wpkh").addr;
    const std::string mixed = "bc1qyy3zxfp9ycnjs2f29vkz6t30xqcnyve5Y0827R";
    int minted = 0;
    for (const std::string& login : {canonical, mixed, std::string(vec("p2wpkh_upper").addr)}) {
        SCOPED_TRACE(login);
        Script script;
        const auto m = core::classify_address_for_coin(login, btc::address_acceptance(false, false), script);
        if (m != core::AddressCoinMatch::Own) {
            EXPECT_NE(login, canonical);
            continue;   // refused at the login: no share at all
        }
        ++minted;
        EXPECT_EQ(hex(script), vec("p2wpkh").script);
        EXPECT_EQ(btc::v35_share_address_for_script(script, mainnet()), canonical);

        btc::ShareTracker tracker;
        btc::coin::SmallBlockHeaderType hdr;
        hdr.m_version = 0x20000000;
        hdr.m_timestamp = 1700000000u;
        hdr.m_bits = 0x207fffffu;
        BaseScript coinbase;
        coinbase.m_data = {0x03, 0x01, 0x02, 0x03};
        uint256 h;
        for (uint32_t nonce = 0; nonce < 64 && h.IsNull(); ++nonce) {
            hdr.m_nonce = nonce;
            h = btc::create_local_share_v35(tracker, hdr, coinbase, kSubsidy, uint256::ZERO, {}, script,
                                            kDonation, btc::StaleInfo::none, false, {}, {}, uint256(),
                                            0x207fffffu, 0x207fffffu, 0, uint128(), uint256(), 1700000000u,
                                            /*has_frozen=*/true);
        }
        ASSERT_FALSE(h.IsNull());
        tracker.chain.get(h).share.invoke([&](auto* s) {
            if constexpr (requires { s->m_address; }) {
                const std::string a(s->m_address.m_data.begin(), s->m_address.m_data.end());
                EXPECT_EQ(a, canonical);
                EXPECT_EQ(btc::get_share_weight_key(s), key(canonical));
            } else {
                ADD_FAILURE() << "not a V35 share";
            }
        });
    }
    EXPECT_GE(minted, 1);
}

TEST(BtcV35Mint, PayoutWithoutAV35FormIsNotMinted)
{
    btc::PoolConfig::is_testnet = false;
    Script p2tr{0x51, 0x20};
    for (int i = 0; i < 32; ++i)
        p2tr.push_back(static_cast<unsigned char>(0x30 + i));
    btc::ShareTracker tracker;
    btc::coin::SmallBlockHeaderType hdr;
    hdr.m_bits = 0x207fffffu;
    BaseScript coinbase;
    coinbase.m_data = {0x03, 0x01, 0x02, 0x03};
    EXPECT_THROW(btc::create_local_share_v35(tracker, hdr, coinbase, kSubsidy, uint256::ZERO, {}, p2tr),
                 std::invalid_argument);
}

// ---------------------------------------------------------------------------
// The job: a V35 author's coinbase is the V35 outputs, the donation last;
// a payout without a V35 form holds the job.
// ---------------------------------------------------------------------------
namespace {

struct JobRig {
    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain    chain{params};
    btc::coin::Mempool        pool;
    std::unique_ptr<btc::stratum::BTCWorkSource> ws;
    bool pplns_called = false;

    JobRig()
    {
        EXPECT_TRUE(chain.init());
        ws = std::make_unique<btc::stratum::BTCWorkSource>(
            chain, pool, /*is_testnet=*/false,
            [](const std::vector<unsigned char>&, uint32_t) { return true; });
        ws->set_donation_script(Script(core::donation::COMBINED_DONATION_SCRIPT.begin(),
                                       core::donation::COMBINED_DONATION_SCRIPT.end()));
        // The map of an empty window: the donation entry alone, as
        // get_expected_payouts gives it (a V36 job with an empty map is held).
        ws->set_pplns_fn([this](const uint256&, const uint256&, uint64_t subsidy,
                                const std::vector<unsigned char>& donation) {
            pplns_called = true;
            return std::map<std::vector<unsigned char>, double>{{donation, static_cast<double>(subsidy)}};
        });
        ws->set_ref_hash_fn([](const uint256&, const std::vector<unsigned char>&,
                               const std::vector<unsigned char>&, uint64_t, uint32_t, uint32_t, bool,
                               const std::vector<uint256>&, const uint256&,
                               const std::vector<unsigned char>&,
                               const btc::stratum::BTCWorkSource::MergedScripts&) {
            core::stratum::RefHashResult r;
            r.ref_hash.SetHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
            return r;
        });
    }
};

std::vector<Out> job_outputs(const core::stratum::CoinbaseResult& cb)
{
    const auto cb1 = ParseHex(cb.coinb1), cb2 = ParseHex(cb.coinb2);
    std::vector<unsigned char> coinbase = cb1;
    coinbase.insert(coinbase.end(), 8, 0x00);
    coinbase.insert(coinbase.end(), cb2.begin(), cb2.end());
    const auto tx = btc::coin::deserialize_template_tx(
        HexStr(std::span<const unsigned char>(coinbase.data(), coinbase.size())));
    std::vector<Out> outs;
    for (const auto& o : tx.vout)
        if (o.scriptPubKey.m_data.empty() || o.scriptPubKey.m_data[0] != 0x6a)
            outs.emplace_back(o.scriptPubKey.m_data, static_cast<uint64_t>(o.value));
    return outs;
}

} // namespace

TEST(BtcV35Job, TheJobPaysTheV35Outputs)
{
    JobRig r;
    const Script wpkh = ParseHex(vec("p2wpkh").script);
    const Script p2pkh = ParseHex(vec("p2pkh").script);
    r.ws->set_v35_outputs_fn([&](const uint256&, const uint256&, uint64_t subsidy, const Script& payout)
                                 -> std::optional<btc::stratum::BTCWorkSource::V35JobOutputs> {
        EXPECT_EQ(payout, wpkh);
        btc::stratum::BTCWorkSource::V35JobOutputs o;
        o.payouts = {{p2pkh, 1000}, {wpkh, 2000}, {wpkh, 2500}};
        o.donation_amount = subsidy - 5500;
        o.donation_script = donation_v35();
        return o;
    });
    uint256 prev;
    prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");
    const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", wpkh, {});
    ASSERT_FALSE(cb.held) << cb.held_reason;
    EXPECT_FALSE(r.pplns_called);
    const uint64_t cbv = r.ws->get_current_work_template().at("coinbasevalue").get<uint64_t>();
    const auto outs = job_outputs(cb);
    const std::vector<Out> want = {{p2pkh, 1000}, {wpkh, 2000}, {wpkh, 2500}, {donation_v35(), cbv - 5500}};
    EXPECT_EQ(outs, want);
}

// A V35 share whose outputs cannot be built (no V35 address form of the
// payout, the sharechain busy, a short window) gets no job, never the PPLNS
// map coinbase.
TEST(BtcV35Job, V35OutputsThatCannotBeBuiltHoldTheJob)
{
    JobRig r;
    r.ws->set_v35_outputs_fn([](const uint256&, const uint256&, uint64_t, const Script&)
                                 -> std::optional<btc::stratum::BTCWorkSource::V35JobOutputs> {
        throw std::invalid_argument("the payout address has no V35 share form");
    });
    uint256 prev;
    prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");
    const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", ParseHex(vec("p2wpkh").script), {});
    EXPECT_TRUE(cb.held);
    EXPECT_FALSE(r.pplns_called);
}

// The share version turned V35 between the V35 outputs and the PPLNS map
// (the map path set the V35 donation script): no job.
TEST(BtcV35Job, MapPathThatFindsTheShareV35HoldsTheJob)
{
    JobRig r;
    r.ws->set_v35_outputs_fn([](const uint256&, const uint256&, uint64_t, const Script&)
                                 -> std::optional<btc::stratum::BTCWorkSource::V35JobOutputs> {
        return std::nullopt;
    });
    auto* ws = r.ws.get();
    // A map with an entry (the V35 donation), so no other hold of an empty
    // map applies: the job is held for the share version alone.
    r.ws->set_pplns_fn([ws](const uint256&, const uint256&, uint64_t subsidy, const std::vector<unsigned char>&) {
        ws->set_donation_script(donation_v35());
        return std::map<std::vector<unsigned char>, double>{{donation_v35(), static_cast<double>(subsidy)}};
    });
    uint256 prev;
    prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");
    const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", ParseHex(vec("p2wpkh").script), {});
    EXPECT_TRUE(cb.held);
    EXPECT_EQ(cb.held_reason, "the share version changed while the job was built");
}

TEST(BtcV35Job, AV36AuthorTakesThePplnsMap)
{
    JobRig r;
    r.ws->set_v35_outputs_fn([](const uint256&, const uint256&, uint64_t, const Script&)
                                 -> std::optional<btc::stratum::BTCWorkSource::V35JobOutputs> {
        return std::nullopt;
    });
    uint256 prev;
    prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");
    const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", ParseHex(vec("p2wpkh").script), {});
    ASSERT_FALSE(cb.held) << cb.held_reason;
    EXPECT_TRUE(r.pplns_called);
}

// ---------------------------------------------------------------------------
// The review fixes: testnet values, the V36 rules' key of a V35 share, a V34
// share's payouts, the login refusal.
// ---------------------------------------------------------------------------

TEST(BtcV35Address, TestnetReadsItsOwnValuesOnly)
{
    const auto tn = btc::v35_address_net(true);
    for (const auto& v : kTestnetVecs) {
        SCOPED_TRACE(v.name);
        const auto s = btc::v35_address_to_script(v.addr, tn);
        if (std::string(v.script).empty())
            EXPECT_FALSE(s.has_value()) << v.addr << " -> " << (s ? hex(*s) : "");
        else {
            ASSERT_TRUE(s.has_value()) << v.addr;
            EXPECT_EQ(hex(*s), v.script);
        }
    }
    // The canonical string of a testnet script is its "tb" address.
    EXPECT_EQ(btc::v35_share_address_for_script(ParseHex(kTestnetVecs[0].script), tn), kTestnetVecs[0].addr);
}

TEST(BtcV35Address, AV35ShareInAV36WindowIsKeyedByTheV36Script)
{
    btc::PoolConfig::is_testnet = false;
    for (const auto& v : kV36Vecs) {
        SCOPED_TRACE(v.name);
        const auto s = btc::v36_script_for_v35_address(v.addr, mainnet());
        if (std::string(v.script).empty())
            EXPECT_FALSE(s.has_value()) << v.addr << " -> " << (s ? hex(*s) : "");
        else {
            ASSERT_TRUE(s.has_value()) << v.addr;
            EXPECT_EQ(hex(*s), v.script);
        }
        btc::PaddingBugfixShare share(uint256::ZERO, uint256::ZERO);
        set_address(share, v.addr);
        EXPECT_EQ(hex(btc::get_share_script(&share)), v36_window_key(v));
    }
}

TEST(BtcV35Payouts, AV34ShareIsPaidWithoutPadding)
{
    const auto& v34 = kV34Vecs[2];   // program 00 15 01..12
    std::map<Script, uint288> weights{{key(v34.addr), uint288(7 * 65535)}};
    const uint64_t subsidy = 312500000;
    const auto v34_out = btc::v35_payouts(weights, uint288(7 * 65535), subsidy, key(v34.addr), mainnet(),
                                          kDonationAddress, /*padding_bugfix=*/false);
    ASSERT_EQ(v34_out.payouts.size(), 1u);
    EXPECT_EQ(hex(v34_out.payouts[0].first), v34.script);
    const auto v35_out = btc::v35_payouts(weights, uint288(7 * 65535), subsidy, key(v34.addr), mainnet(),
                                          kDonationAddress);
    ASSERT_EQ(v35_out.payouts.size(), 1u);
    EXPECT_EQ(hex(v35_out.payouts[0].first), hex(*btc::v35_address_to_script(v34.addr, mainnet())));
    EXPECT_NE(v35_out.payouts[0].first, v34_out.payouts[0].first);
    EXPECT_EQ(v35_out.payouts[0].second, v34_out.payouts[0].second);
}

TEST(BtcV35Tracker, AV36WindowKeysV35SharesByTheV36Script)
{
    btc::PoolConfig::is_testnet = false;
    std::vector<const Vec*> rows;
    for (const auto& v : kV36Vecs)
        rows.push_back(&v);
    btc::ShareTracker tracker;
    uint256 prev = uint256::ZERO;
    for (uint32_t i = 0; i < rows.size(); ++i) {
        auto* s = new btc::PaddingBugfixShare(share_hash(500 + i), prev);
        fill(s, i);
        set_address(*s, rows[i]->addr);
        tracker.add(s);
        prev = share_hash(500 + i);
    }
    uint288 unlimited;
    unlimited.SetHex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    const auto w = tracker.get_v36_decayed_cumulative_weights(prev, static_cast<int32_t>(rows.size()), unlimited);
    std::set<std::string> want, got;
    for (const auto* r : rows)
        want.insert(v36_window_key(*r));
    for (const auto& [k, x] : w.weights)
        got.insert(hex(k));
    EXPECT_EQ(got, want);
}

TEST(BtcV35Login, AnAddressAV35ShareCannotCarryIsRefused)
{
    JobRig r;
    int64_t author = 35;
    EXPECT_EQ(r.ws->authorize_refusal(kP2trLogin), "") << "no author version: no refusal";
    r.ws->set_author_version_fn([&author] { return author; });
    EXPECT_NE(r.ws->authorize_refusal(kP2trLogin), "");
    EXPECT_NE(r.ws->authorize_refusal(kP2wshLead0nLogin), "");
    // P2WSH whose program ends with 0x00 or 0x01-0x0f.
    for (const char* name : {"p2wsh_tail00", "p2wsh_tail0n", "p2wsh_tail0f"})
        for (const auto& v : kV36Vecs)
            if (std::string(v.name) == name)
                EXPECT_NE(r.ws->authorize_refusal(v.addr), "") << name;
    for (const char* ok : {vec("p2pkh").addr, vec("p2sh").addr, vec("p2wpkh").addr, vec("p2wpkh_upper").addr,
                           vec("p2wsh").addr, "bc1qyy3zxfp9ycnjs2f29vkz6t30xqcnyqqqv2sde2",
                           "bc1qqqq8lqyps2pcfpvxs7ygnz5t3jxcarusuxwyza", ""})
        EXPECT_EQ(r.ws->authorize_refusal(ok), "") << ok;
    author = 36;
    EXPECT_EQ(r.ws->authorize_refusal(kP2trLogin), "");
    EXPECT_EQ(r.ws->authorize_refusal(kP2wshLead0nLogin), "");
}

// ---------------------------------------------------------------------------
// No empty payout script; the separator rule.
// ---------------------------------------------------------------------------

TEST(BtcV35Address, SeparatorNeedsSixCharactersAfterIt)
{
    const auto at7 = btc::v35_detail::bech32_decode("bc1gmk9yu");   // checksum only, valid
    ASSERT_TRUE(at7.has_value());
    EXPECT_EQ(at7->first, "bc");
    EXPECT_TRUE(at7->second.empty());
    // Five characters after the separator whose polymod is 1: only the length
    // rule refuses it.
    EXPECT_FALSE(btc::v35_detail::bech32_decode("tb1cy0ql").has_value());
    EXPECT_FALSE(btc::v35_detail::bech32_decode("bc1gmk9y").has_value());
}

TEST(BtcV35Payouts, NoOutputHasAnEmptyScript)
{
    const Script p2pkh = ParseHex(vec("p2pkh").script);
    const Script combined(core::donation::COMBINED_DONATION_SCRIPT.begin(),
                          core::donation::COMBINED_DONATION_SCRIPT.end());
    uint64_t donation = 0;
    std::map<Script, uint64_t> amounts{{p2pkh, 7}, {Script{}, 5}};
    EXPECT_THROW(btc::build_payout_outputs_excluding_donation(amounts, combined, donation_v35(), donation),
                 std::invalid_argument);
    amounts.erase(Script{});
    EXPECT_EQ(btc::build_payout_outputs_excluding_donation(amounts, combined, donation_v35(), donation).size(), 1u);

    JobRig r;
    r.ws->set_v35_outputs_fn([](const uint256&, const uint256&, uint64_t, const Script&)
                                 -> std::optional<btc::stratum::BTCWorkSource::V35JobOutputs> {
        return std::nullopt;
    });
    r.ws->set_pplns_fn([&p2pkh](const uint256&, const uint256&, uint64_t, const std::vector<unsigned char>&) {
        return std::map<std::vector<unsigned char>, double>{{p2pkh, 2000.0}, {Script{}, 1000.0}};
    });
    uint256 prev;
    prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");
    const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", ParseHex(vec("p2wpkh").script), {});
    EXPECT_TRUE(cb.held);
    EXPECT_EQ(cb.held_reason, "a payout output has an empty script");
}

// A V36 window holding V35 shares whose addresses the V36 rules have no
// script for: the job pays them their V35 script, and no output is empty.
TEST(BtcV35Job, AV36WindowJobPaysEveryV35ShareAScript)
{
    btc::PoolConfig::is_testnet = false;
    btc::ShareTracker tracker;
    uint256 prev = uint256::ZERO;
    uint32_t n = 0;
    for (const auto& v : kV36Vecs) {
        auto* s = new btc::PaddingBugfixShare(share_hash(700 + n), prev);
        fill(s, n);
        set_address(*s, v.addr);
        tracker.add(s);
        prev = share_hash(700 + n);
        ++n;
    }
    JobRig r;
    r.ws->set_v35_outputs_fn([](const uint256&, const uint256&, uint64_t, const Script&)
                                 -> std::optional<btc::stratum::BTCWorkSource::V35JobOutputs> {
        return std::nullopt;
    });
    r.ws->set_pplns_fn([&tracker](const uint256& tip, const uint256& target, uint64_t subsidy,
                                  const std::vector<unsigned char>& donation) {
        return tracker.get_expected_payouts(tip, target, subsidy, donation);
    });
    const auto cb = r.ws->build_connection_coinbase(prev, "0a0b0c0d", ParseHex(vec("p2wpkh").script), {});
    ASSERT_FALSE(cb.held) << cb.held_reason;
    const auto outs = job_outputs(cb);
    std::set<std::string> paid;
    for (const auto& [script, amount] : outs) {
        EXPECT_FALSE(script.empty());
        paid.insert(hex(script));
    }
    for (const auto& k : kV35KeyedInV36)
        EXPECT_TRUE(paid.count(k.script)) << k.name;
}
