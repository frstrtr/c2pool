// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Segwit address checksum constant per witness version (BIP350)
// (rides core_test).
//
// Rules pinned:
//   - bech32::encode_segwit writes the witness version's constant: bech32 for
//     version 0, bech32m for versions 1 to 16 (the BIP350 valid vectors).
//   - bech32::decode_segwit_bip350 reads only the witness version's constant
//     and refuses every BIP350 invalid vector but one: the mixed-case vector,
//     which reads as its lower-case form (a lower-case hrp with mixed-case
//     data, kept as bech32_all_upper_login_test pins it).
//   - bech32::decode_segwit (either constant, any version) and
//     core::address_to_script built on it read as before: the bytes of the
//     wrong-constant vectors are pinned. The readers of share, stored and
//     configured address strings use them unchanged.
//   - A P2TR address stored in its earlier spelling (the bech32 constant) and
//     its BIP350 spelling read to the same script.
//   - core::segwit_login_refusal (the stratum door): refuses a wrong constant,
//     and witness version 1 with a program other than 32 bytes or versions
//     2 to 16; anything else is left to the rest of the door.
// Vectors: BIP350 (bitcoin/bips bip-0350.mediawiki); the generator x-only key
// in its two spellings and the LTC strings were computed apart from c2pool.
// ---------------------------------------------------------------------------

#include <btclibs/bech32.h>
#include <core/address_utils.hpp>
#include <core/segwit_login.hpp>

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

std::string hex(const Bytes& b)
{
    static const char* H = "0123456789abcdef";
    std::string s;
    for (auto c : b) { s += H[c >> 4]; s += H[c & 0xf]; }
    return s;
}

std::string lower(std::string s)
{
    for (auto& c : s)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return s;
}

std::string hrp_of(const std::string& a) { return lower(a.substr(0, a.rfind('1'))); }

Bytes witness_script(int witver, const std::vector<uint8_t>& prog)
{
    Bytes s{static_cast<unsigned char>(witver == 0 ? 0x00 : 0x50 + witver), static_cast<unsigned char>(prog.size())};
    s.insert(s.end(), prog.begin(), prog.end());
    return s;
}

struct Valid { const char* addr; const char* script; };

// BIP350 "valid segwit addresses" with their scriptPubKeys.
const Valid kValid[] = {
    {"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4", "0014751e76e8199196d454941c45d1b3a323f1433bd6"},
    {"tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
     "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"},
    {"bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
     "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6"},
    {"BC1SW50QGDZ25J", "6002751e"},
    {"bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs", "5210751e76e8199196d454941c45d1b3a323"},
    {"tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
     "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"},
    {"tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
     "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"},
    {"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
     "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
};

// BIP350 "invalid segwit addresses" with a wrong constant, and the bytes the
// either-constant reader gives them (pinned: it reads them as before).
const Valid kWrongConstant[] = {
    {"bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
     "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
    {"tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf",
     "522079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
    {"BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",
     "602079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
    {"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", "0014751e76e8199196d454941c45d1b3a323f1433bd6"},
    {"tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47",
     "002079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"},
};

// The other BIP350 invalid segwit addresses: no segwit address under "bc"
// or "tb" for either reader.
const char* kNotSegwit[] = {
    "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",       // hrp
    "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",       // character in checksum
    "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",       // witness version
    "bc1pw5dgrnzv",                                                          // program length 1
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",  // 41
    "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",                                 // v0 length 16
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",     // zero padding > 4 bits
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",       // non-zero padding
    "bc1gmk9yu",                                                             // empty data
};

// BIP350's mixed-case vector: the one invalid vector this node reads, as its
// lower-case form (#2511: a lower-case hrp with mixed-case data).
const char* kMixedCase = "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq";
const char* kMixedCaseScript = "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

// The generator x-only key as P2TR, in its earlier spelling (bech32 constant,
// what the encoder wrote before) and its BIP350 spelling.
const char* kP2trEarlier = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd";
const char* kP2trBip350  = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";

} // namespace

TEST(SegwitChecksum, EncoderWritesTheVersionsConstant)
{
    for (const auto& v : kValid) {
        SCOPED_TRACE(v.addr);
        int witver = -1;
        std::vector<uint8_t> prog;
        ASSERT_TRUE(bech32::decode_segwit_bip350(hrp_of(v.addr), v.addr, witver, prog));
        EXPECT_EQ(hex(witness_script(witver, prog)), v.script);
        EXPECT_EQ(bech32::encode_segwit(hrp_of(v.addr), witver, prog), lower(v.addr));
    }
    EXPECT_EQ(bech32::detail::segwit_checksum_const(0), 1u);
    for (int v = 1; v <= 16; ++v)
        EXPECT_EQ(bech32::detail::segwit_checksum_const(v), 0x2bc830a3u) << v;
}

TEST(SegwitChecksum, Bip350ReaderRefusesTheInvalidVectors)
{
    for (const auto& v : kWrongConstant) {
        int witver = -1;
        std::vector<uint8_t> prog;
        EXPECT_FALSE(bech32::decode_segwit_bip350(hrp_of(v.addr), v.addr, witver, prog)) << v.addr;
    }
    for (const char* a : kNotSegwit)
        for (const char* hrp : {"bc", "tb"}) {
            int witver = -1;
            std::vector<uint8_t> prog;
            EXPECT_FALSE(bech32::decode_segwit_bip350(hrp, a, witver, prog)) << a;
            EXPECT_FALSE(bech32::decode_segwit(hrp, a, witver, prog)) << a;
        }
    // The named exception: mixed-case data under a lower-case hrp.
    int witver = -1;
    std::vector<uint8_t> prog;
    ASSERT_TRUE(bech32::decode_segwit_bip350("tb", kMixedCase, witver, prog));
    EXPECT_EQ(hex(witness_script(witver, prog)), kMixedCaseScript);
}

// The reader of share, stored and configured strings: either constant, any
// version, the same bytes as before.
TEST(SegwitChecksum, EitherConstantReaderIsUnchanged)
{
    for (const auto& v : kWrongConstant) {
        SCOPED_TRACE(v.addr);
        int witver = -1;
        std::vector<uint8_t> prog;
        ASSERT_TRUE(bech32::decode_segwit(hrp_of(v.addr), v.addr, witver, prog));
        EXPECT_EQ(hex(witness_script(witver, prog)), v.script);
        EXPECT_EQ(hex(core::address_to_script(v.addr)), v.script);
    }
    for (const auto& v : kValid) {
        if (hrp_of(v.addr) != "bc" && hrp_of(v.addr) != "tb")
            continue;
        EXPECT_EQ(hex(core::address_to_script(v.addr)), v.script) << v.addr;
    }
}

// A P2TR payout stored in its earlier spelling reads, after the encoder
// change, to the script its BIP350 spelling reads to: through every reader a
// stored or configured address goes through.
TEST(SegwitChecksum, AStoredEarlierSpellingStillReads)
{
    const std::string script = "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    EXPECT_EQ(hex(core::address_to_script(kP2trEarlier)), script);
    EXPECT_EQ(hex(core::address_to_script(kP2trBip350)), script);

    core::CoinAddressAcceptance btc;
    btc.p2pkh_versions = {0x00};
    btc.p2sh_versions = {0x05};
    btc.bech32_hrps = {"bc"};
    for (const char* a : {kP2trEarlier, kP2trBip350}) {
        SCOPED_TRACE(a);
        Bytes own;
        EXPECT_EQ(core::classify_address_for_coin(a, btc, own), core::AddressCoinMatch::Own);
        EXPECT_EQ(hex(own), script);
        EXPECT_EQ(hex(core::address_to_script_for_coin(a, btc.p2pkh_versions, btc.p2sh_versions, btc.bech32_hrps)),
                  script);
        EXPECT_TRUE(core::is_address_for_chain(a, {"bc"}, {}));
    }

    // The encoder writes the BIP350 spelling now.
    std::vector<uint8_t> key(32);
    const Bytes s = core::address_to_script(kP2trBip350);
    std::copy(s.begin() + 2, s.end(), key.begin());
    EXPECT_EQ(bech32::encode_segwit("bc", 1, key), kP2trBip350);
    EXPECT_EQ(core::script_to_address(s, "bc", 0x00, 0x05), kP2trBip350);
}

TEST(SegwitLogin, TheDoorsRule)
{
    // Not refused: version 0, and version 1 with 32 bytes, each with its constant.
    for (const char* a : {"BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
                          "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
                          "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c", kP2trBip350,
                          "ltc1p242424242424242424242424242424242424242424242424242slpjjxz"})
        EXPECT_EQ(core::segwit_login_refusal(a), "") << a;

    // Refused: the wrong constant.
    for (const auto& v : kWrongConstant)
        EXPECT_NE(core::segwit_login_refusal(v.addr).find("wrong checksum"), std::string::npos) << v.addr;
    EXPECT_NE(core::segwit_login_refusal("ltc1p242424242424242424242424242424242424242424242424242s2az7rq")
                  .find("wrong checksum"), std::string::npos);
    EXPECT_NE(core::segwit_login_refusal("bc1qxvenxvenxvenxvenxvenxvenxvenxvenlct7w9").find("wrong checksum"),
              std::string::npos);

    // Refused: version 1 with 40 bytes, versions 2 and 16 (valid BIP350 strings).
    for (const char* a : {"bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
                          "BC1SW50QGDZ25J", "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs"})
        EXPECT_NE(core::segwit_login_refusal(a).find("-byte program"), std::string::npos) << a;

    // Left to the rest of the door: no segwit address under its own hrp.
    for (const char* a : kNotSegwit)
        EXPECT_EQ(core::segwit_login_refusal(a), "") << a;
    for (const char* a : {"", "not-an-address", "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
                          "34oVnh4gNviJGMnNvgquMeLAxvXJuaRVMZ"})
        EXPECT_EQ(core::segwit_login_refusal(a), "") << a;

    // The named exception reads as its lower-case form: version 1, 32 bytes.
    EXPECT_EQ(core::segwit_login_refusal(kMixedCase), "");
}

// accepted_payout_script_test's LTC P2TR strings are the BIP350 spellings.
TEST(SegwitChecksum, LtcP2trSpellings)
{
    const std::vector<uint8_t> k55(32, 0x55);
    EXPECT_EQ(bech32::encode_segwit("ltc", 1, k55), "ltc1p242424242424242424242424242424242424242424242424242slpjjxz");
    EXPECT_EQ(bech32::encode_segwit("tltc", 1, k55),
              "tltc1p242424242424242424242424242424242424242424242424242s5wkveh");
}
