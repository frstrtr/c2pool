// SPDX-License-Identifier: AGPL-3.0-or-later
//
// KAT for core/known_key_payout.hpp: a payout whose private key is public.
//
//   1. Each list entry is DERIVED here (HASH160 of key 1's public key in both
//      encodings, of key 1's P2SH-P2WPKH redeem script, and the zero hash), so a
//      typo in the table fails.
//   2. Each entry is refused in every coin's address forms, built from the
//      coins' REAL registry acceptance sets (P2PKH, P2SH, bech32 for BTC,
//      BIP110, LTC, DGB, DASH, BCH legacy, on mainnet, testnet and regtest) and
//      from BCH CashAddr through the real CashAddr codec.
//   3. A normal address passes in the same forms; so do the scripts the guard
//      does not read (P2WSH, P2TR, OP_RETURN).
// The door (mining.authorize / mining.set_merged_addresses) is covered in
// stratum_empty_login_refusal_test.cpp; share verification unchanged in
// bip110_multiminer_pplns_kat (a window that pays key 1 still verifies).

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

#include <core/address_utils.hpp>
#include <core/known_key_payout.hpp>

#include <impl/bch/address_encoding.hpp>
#include <impl/bch/coin/cashaddr.hpp>
#include <impl/bip110/params.hpp>
#include <impl/btc/address_encoding.hpp>
#include <impl/dash/address_encoding.hpp>
#include <impl/dgb/address_encoding.hpp>
#include <impl/ltc/address_encoding.hpp>

#include <btclibs/base58.h>
#include <btclibs/bech32.h>
#include <btclibs/crypto/ripemd160.h>
#include <btclibs/crypto/sha256.h>
#include <btclibs/span.h>

namespace {

using H20 = std::array<uint8_t, 20>;

std::vector<uint8_t> unhex(const std::string& hex)
{
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
    return out;
}

H20 hash160(const std::vector<uint8_t>& data)
{
    uint8_t sha[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data.data(), data.size()).Finalize(sha);
    H20 out{};
    CRIPEMD160().Write(sha, sizeof sha).Finalize(out.data());
    return out;
}

// secp256k1 generator G = the public key of private key 1.
const std::string kGx = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const std::string kGy = "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

H20 key1_compressed() { return hash160(unhex("02" + kGx)); }   // Gy is even
H20 key1_uncompressed() { return hash160(unhex("04" + kGx + kGy)); }
H20 key1_p2sh_p2wpkh()
{
    const H20 k = key1_compressed();
    std::vector<uint8_t> redeem = {0x00, 0x14};
    redeem.insert(redeem.end(), k.begin(), k.end());
    return hash160(redeem);
}

// An ordinary hash with no known key (the same one address_coin_validation_test uses).
const H20 kNormal = {0x62, 0xe9, 0x07, 0xb1, 0x5c, 0xbf, 0x27, 0xd5, 0x42, 0x53,
                     0x99, 0xeb, 0xf6, 0xf0, 0xfb, 0x50, 0xeb, 0xb8, 0x8f, 0x18};

std::string b58(uint8_t version, const H20& h)
{
    std::vector<unsigned char> p;
    p.push_back(version);
    p.insert(p.end(), h.begin(), h.end());
    return EncodeBase58Check(Span<const unsigned char>(p.data(), p.size()));
}

std::string bech32_v0(const std::string& hrp, const H20& h)
{
    return bech32::encode_segwit(hrp, 0, std::vector<uint8_t>(h.begin(), h.end()));
}

struct Coin {
    const char* name;
    core::CoinAddressAcceptance acc;
};

std::vector<Coin> coins()
{
    return {
        {"BTC main", btc::address_acceptance(false, false)},
        {"BTC test", btc::address_acceptance(true, false)},
        {"BTC regtest", btc::address_acceptance(false, true)},
        {"BIP110 main", bip110::address_acceptance(false, false)},
        {"BIP110 regtest", bip110::address_acceptance(false, true)},
        {"LTC main", ltc::address_acceptance(false)},
        {"LTC test", ltc::address_acceptance(true)},
        {"DGB main", dgb::address_acceptance(false, false)},
        {"DGB test", dgb::address_acceptance(true, false)},
        {"DASH main", dash::address_acceptance(false, false)},
        {"DASH test", dash::address_acceptance(true, false)},
        {"BCH legacy main", bch::address_acceptance(false, false)},
    };
}

// Every form a coin accepts, for hash h; each one classifies as the coin's own.
std::vector<std::string> forms(const Coin& c, const H20& h)
{
    std::vector<std::string> out;
    for (uint8_t v : c.acc.p2pkh_versions) out.push_back(b58(v, h));
    for (uint8_t v : c.acc.p2sh_versions) out.push_back(b58(v, h));
    for (const auto& hrp : c.acc.bech32_hrps) out.push_back(bech32_v0(hrp, h));
    return out;
}

std::vector<std::string> cashaddr_forms(const H20& h)
{
    using namespace bch::coin::cashaddr;
    std::vector<std::string> out;
    for (const char* prefix : {MAINNET_PREFIX, TESTNET_PREFIX, REGTEST_PREFIX})
        for (auto type : {PUBKEY_TYPE, SCRIPT_TYPE})
            out.push_back(EncodeCashAddr(prefix, CashAddrContent{type, std::vector<uint8_t>(h.begin(), h.end())}));
    return out;
}

// The real CashAddr codec, answering ONLY for the strings this test made, so
// the process-global decoder registry changes nothing for other tests.
void register_cashaddr_for(const std::set<std::string>& mine)
{
    core::register_address_decoder([mine](const std::string& a) -> std::vector<unsigned char> {
        if (!mine.count(a)) return {};
        using namespace bch::coin::cashaddr;
        for (const char* prefix : {MAINNET_PREFIX, TESTNET_PREFIX, REGTEST_PREFIX}) {
            auto s = cashaddr_to_script(a, prefix);
            if (!s.empty()) return s;
        }
        return {};
    });
}

std::vector<unsigned char> p2pkh(const H20& h)
{
    std::vector<unsigned char> s = {0x76, 0xa9, 0x14};
    s.insert(s.end(), h.begin(), h.end());
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}
std::vector<unsigned char> p2sh(const H20& h)
{
    std::vector<unsigned char> s = {0xa9, 0x14};
    s.insert(s.end(), h.begin(), h.end());
    s.push_back(0x87);
    return s;
}
std::vector<unsigned char> p2wpkh(const H20& h)
{
    std::vector<unsigned char> s = {0x00, 0x14};
    s.insert(s.end(), h.begin(), h.end());
    return s;
}

} // namespace

TEST(KnownKeyPayout, ListIsKeyOneAndTheZeroHash)
{
    const std::vector<H20> want = {key1_compressed(), key1_uncompressed(), key1_p2sh_p2wpkh(), H20{}};
    ASSERT_EQ(core::kKnownKeyPayoutHashes.size(), want.size());
    for (size_t i = 0; i < want.size(); ++i)
        EXPECT_EQ(core::kKnownKeyPayoutHashes[i], want[i]) << "entry " << i;

    // The published forms the list is meant to stop.
    for (const char* a : {"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",   // BIP-173 P2WPKH example
                          "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",   // same, upper case
                          "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",   // BIP-173 testnet example
                          "ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgmn4n9",
                          "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",            // key 1, compressed
                          "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm",            // key 1, uncompressed
                          "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN",            // key 1, P2SH-P2WPKH
                          "1111111111111111111114oLvT2"})                  // the zero hash
        EXPECT_TRUE(core::is_known_key_payout_address(a)) << a;
}

TEST(KnownKeyPayout, EveryEntryRefusedInEveryCoinsForms)
{
    for (const auto& h : core::kKnownKeyPayoutHashes) {
        for (const auto& c : coins()) {
            SCOPED_TRACE(c.name);
            const auto fs = forms(c, h);
            ASSERT_FALSE(fs.empty());
            for (const auto& a : fs) {
                std::vector<unsigned char> own;
                ASSERT_EQ(core::classify_address_for_coin(a, c.acc, own), core::AddressCoinMatch::Own)
                    << a << " is not a " << c.name << " address (test setup)";
                EXPECT_TRUE(core::is_known_key_payout_address(a)) << a;
                EXPECT_TRUE(core::is_known_key_payout_script(own)) << a;
            }
        }
    }
}

TEST(KnownKeyPayout, BchCashAddrFormsRefused)
{
    std::set<std::string> all;
    for (const auto& h : core::kKnownKeyPayoutHashes)
        for (const auto& a : cashaddr_forms(h)) all.insert(a);
    for (const auto& a : cashaddr_forms(kNormal)) all.insert(a);
    register_cashaddr_for(all);

    for (const auto& h : core::kKnownKeyPayoutHashes)
        for (const auto& a : cashaddr_forms(h)) {
            ASSERT_FALSE(a.empty());
            EXPECT_FALSE(core::address_to_script(a).empty()) << a << " (test setup: codec)";
            EXPECT_TRUE(core::is_known_key_payout_address(a)) << a;
        }
    for (const auto& a : cashaddr_forms(kNormal))
        EXPECT_FALSE(core::is_known_key_payout_address(a)) << a;
}

TEST(KnownKeyPayout, NormalAddressPasses)
{
    for (const auto& c : coins()) {
        SCOPED_TRACE(c.name);
        for (const auto& a : forms(c, kNormal))
            EXPECT_FALSE(core::is_known_key_payout_address(a)) << a;
    }
    // Real-world addresses with no known key.
    for (const char* a : {"bc1qyr94cg43un2egljuzyk8d944rtv670rpk50jkz",   // the BIP110 node owner
                          "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
                          "1BoatSLRHtKNngkdXEeobR76b53LETtpyT"})
        EXPECT_FALSE(core::is_known_key_payout_address(a)) << a;
    // Not an address at all.
    for (const char* a : {"", "x", "invalid_address", "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMx"})
        EXPECT_FALSE(core::is_known_key_payout_address(a)) << a;
}

TEST(KnownKeyPayout, ScriptsTheGuardReads)
{
    for (const auto& h : core::kKnownKeyPayoutHashes) {
        EXPECT_TRUE(core::is_known_key_payout_script(p2pkh(h)));
        EXPECT_TRUE(core::is_known_key_payout_script(p2sh(h)));
        EXPECT_TRUE(core::is_known_key_payout_script(p2wpkh(h)));
    }
    EXPECT_FALSE(core::is_known_key_payout_script(p2pkh(kNormal)));
    EXPECT_FALSE(core::is_known_key_payout_script(p2sh(kNormal)));
    EXPECT_FALSE(core::is_known_key_payout_script(p2wpkh(kNormal)));

    // Scripts that carry no 20-byte payout hash are not read, even with key 1 inside.
    const H20 k = key1_compressed();
    std::vector<unsigned char> p2wsh = {0x00, 0x20};
    p2wsh.insert(p2wsh.end(), k.begin(), k.end());
    p2wsh.insert(p2wsh.end(), 12, 0x00);
    std::vector<unsigned char> p2tr = {0x51, 0x20};
    p2tr.insert(p2tr.end(), 32, 0x00);
    std::vector<unsigned char> op_return = {0x6a, 0x14};
    op_return.insert(op_return.end(), k.begin(), k.end());
    for (const auto& s : {p2wsh, p2tr, op_return, std::vector<unsigned char>{}})
        EXPECT_FALSE(core::is_known_key_payout_script(s));
}
