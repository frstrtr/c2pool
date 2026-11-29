// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The five algos' PoW hashes (crypto/dgb_pow.hpp) on real DigiByte blocks.
// Vectors: raw 80-byte headers of DigiByte testnet blocks (the LAN testnet
// node's blocks/blk00000.dat, network magic fec6b9e7), three per algo, the
// hardest target in each third of the file (2^201..2^235). Each header's PoW
// digest meets its own nBits: a wrong hash passes with probability at most
// 2^-21 per header (self-authenticating). The Odo key uses testnet's 1-day
// shapechange interval; mainnet's 10-day key fails those headers.
// ---------------------------------------------------------------------------

#include <impl/dgb/crypto/dgb_pow.hpp>
#include <impl/dgb/coin/dgb_arith256.hpp>
#include <impl/dgb/coin/scrypt_pow.hpp>

#include "testnet_headers.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

using dgb::coin::DgbAlgo;
using dgb::coin::u256;

struct PowVector {
    DgbAlgo     algo;
    uint32_t    height;
    std::string hash;     // block id, display hex
    std::string header;   // 80 bytes
};

const std::vector<PowVector> kVectors = {
    {DgbAlgo::SHA256D, 128539, "00000000000002aff94876c01485f1e389a6623b76735fdb86c4f8921240c463",
     "0222f3267b8e13e3ee79df980f8a5f1b39c410f203aac66354456c11a756a3e7d5408e4b0152b404d3af4de2fe75e296b9cd4cbe4754c61f3454a041995a4da47006d98366a4556a5604031a8261a8cc"},
    {DgbAlgo::SHA256D, 176182, "000000000000000e607c0b0c60faa48b220490fee8744b6fd195fc92880a21af",
     "0262712062b5f6184fbae93ccac98f83d2c7b92f3c50577af1191c2e2c01000000000000024fed6e7935d2c989b0951b87359c8aa1886233e8c1e3c94df044698ae58a8780de616a76e5011a66945e52"},
    {DgbAlgo::SHA256D, 301488, "0000000000004e67658a930531dc163ac1031f76b271ce51bf22651b1222fb04",
     "02020020620491135ac0826c05dbe8f54b582cbd8f728946613aa6c9cef957b4268c19900657b66222bac184be0bc5ebb7b4980da37e79615d953ba6616f7d1c6f52541986118b6a59fa071b021905d7"},
    {DgbAlgo::SCRYPT, 64748, "d9205a36fb770b6306fee5c46c8f3949456479e3db6012dfd12494ca98890e29",
     "02000020a7667a9f2087ae46e486730fd60c4526c6931e31339c769b3dcf80f830b01d006ab18a6148f5a06050f17719f87d043d770b08505d42c3213629f15e4bc675bcfc32456a2dde0a1d00002189"},
    {DgbAlgo::SCRYPT, 245002, "c75480bb9f91f1af9a382df1d922142c6daa50b2f46edbb3eec6b266a124e6cc",
     "02000020a8a429333b778e7217aaaf245cd6190e7c8888030c1ca4a698d462fcfabedc4de92c1388f41c303a32dbde0ef4231c7864a832795bc47ce2a8d3131fc133278caaa0736ab73d081d01ba627e"},
    {DgbAlgo::SCRYPT, 301421, "0ec940bf490a37da2003324b07359924590f88ef5709b74b39579c3eb23bcbb2",
     "02000020e0d0881de90045a82a65ee7ae1b4e9f75a976f7891415b0162372438033264b00798f0773b10c9c906ddbf3f13404325aab3b83a6f3027343b78f0fb0d58a89cafd7886a69a8071d00029aaf"},
    {DgbAlgo::SKEIN, 127832, "0e8470d3be82b33863bcca13d74d44990196ecf20f76bdc9edb0b0ce9e14d2c2",
     "020600209350b442fdab9c868eed374307f7c722ac767aebfa53143b00b970965fb4ac1d2d94dde25181f00792f27c7cf73a0d926ef8f08f17dfb35052241cde3bf033a3097a556a00820d1d5e681400"},
    {DgbAlgo::SKEIN, 244424, "f7555efe3f9d76a4b7b232e6c58952241e8cb7673a76a6f52b65421c0c70c9d3",
     "020600209e6673816bfe2d9c94115b326304b691322272c161cf219b53afc5ff1a53ea3d414cecb6d2067e4d2e4f51a56b22fba5aabb8c921be0e41bacf1de96d64582a8377b736ac410101d2c641300"},
    {DgbAlgo::SKEIN, 344485, "32086348237c1db36406a1e8fc06dd17efdc571d5027ccf1c5c1ea4e6c11cba7",
     "020600207e42da9da616a1951778d284d57123f5c08343f66a1af4ce3518127c01000000db74c880f37f559a456911493dd9470a0d1455c53809a1d7ec5ab11e6bf782e74fba986a83c2131d02d53600"},
    {DgbAlgo::QUBIT, 64731, "ef17d734469ac5e5f5741dcf8eff496bff6b9c0710e0523abd7643245c27b0ff",
     "02080020123aabfc154309f212f177618f2a74ae53c3c010722a272bcc453cf86a883c722042a38593f23ccf95c57bd1254c61eb51bf09ab6bbd4a1ccbc43c7bf288967f66e6426a2661011d000117c3"},
    {DgbAlgo::QUBIT, 157538, "269a5c9484edfb6dc0e6d25f4703dd9fe1a7903a1369f1b3b131807548a331ef",
     "020800207bbda46a5ffe789b74c0a32458a806c6c083fdb39ecefbc18f175ce4f2465aeea5a64d050722b8b4bb74284d1d82d9b6aaf72103c7e45d39a262162068cfd323dc285d6a566d7b1d000963bd"},
    {DgbAlgo::QUBIT, 312014, "7cd704a716c50c4e3b05a6b1d04fcd08dd1c4c64fd3a5479e6ebc6ca4ddb0d03",
     "020800207595f60393de820a8d45c59288dc2afccbb6f22779a6e939b8d214307df31aaa7caa645796ed0494f4923e62d4812be756c4196f03799525a24b102bd08b9d96b976906a4abf6c1d000915be"},
    {DgbAlgo::ODO, 55662, "1a35b20cf99e6aa94a34823b9eef46a176e2f92e88f02c9d63cdf9a49147f763",
     "020e002001211473cfff98661c09a7c875cf305ce86b9948b55dd3ae0648927352cec28387f3ad0a48a371b2b4a2757bfd0e99e9584ab7ea3e7987fd48ac63cb3841d02ef9203b6a007d041e000014cd"},
    {DgbAlgo::ODO, 170685, "9be2c40caa9323dadea53c291d986da0aedd3a9a7d4d50a02fd8753e7269e4cc",
     "020e002089cd9b22c220207098eef3efdb3311c4c69429f6bd36a65c5233a34445f3dea2c78ef86ce5ad34fe85ea8c7f834b6ca9e79334b42cc3ba68236625beeb996661a287606a5fa7061e37e60400"},
    {DgbAlgo::ODO, 358811, "fe37c30818aa278dd219f33e841b67a1197c098b860bf7507a1346def6200e1a",
     "020e00205e70d4b64aa054d10ca45a32f65d96a8bc99cc7825b6fbdd4be5e0a3971d19f9d5b6c987861efd49c422794c9e5f3f8a5f0a60111939273fe3c68e272dfa661a0d3f9c6ad12a0c1c261a6ac4"},
};

std::vector<unsigned char> unhex(const std::string& h)
{
    std::vector<unsigned char> b(h.size() / 2);
    for (std::size_t i = 0; i < b.size(); ++i)
        b[i] = static_cast<unsigned char>(std::stoul(h.substr(2 * i, 2), nullptr, 16));
    return b;
}

std::string display_hex(const dgb::coin::PowDigest& d)
{
    std::string s;
    char b[3];
    for (std::size_t i = d.size(); i-- > 0;) {
        std::snprintf(b, sizeof b, "%02x", d[i]);
        s += b;
    }
    return s;
}

uint32_t le32(const std::vector<unsigned char>& h, std::size_t at)
{
    return static_cast<uint32_t>(h[at]) | (static_cast<uint32_t>(h[at + 1]) << 8)
        | (static_cast<uint32_t>(h[at + 2]) << 16) | (static_cast<uint32_t>(h[at + 3]) << 24);
}

bool meets(const dgb::coin::PowDigest& d, uint32_t bits)
{
    const u256 pow = u256::from_le_bytes(d.data());
    const u256 target = dgb::coin::compact_to_target(bits);
    return !(target < pow);
}

} // namespace

// Every vector's PoW digest, for its algo, meets the header's nBits; the
// header is the block the id names; the algo is the version's.
TEST(DgbAlgoPow, RealHeadersOfEveryAlgoMeetTheirOwnBits)
{
    int per_algo[8] = {};
    for (const auto& v : kVectors) {
        const auto h = unhex(v.header);
        ASSERT_EQ(h.size(), 80u);
        EXPECT_EQ(display_hex(dgb::coin::sha256d_pow(h.data(), h.size())), v.hash) << v.height;
        EXPECT_EQ(dgb::coin::dgb_block_algo(static_cast<int32_t>(le32(h, 0))), v.algo) << v.height;
        const auto d = dgb::coin::algo_pow_hash(h.data(), v.algo, dgb::coin::kOdoShapechangeTestnet);
        ASSERT_TRUE(d.has_value()) << v.height;
        EXPECT_TRUE(meets(*d, le32(h, 72))) << "algo " << static_cast<int>(v.algo) << " height " << v.height
                                            << " pow " << display_hex(*d);
        ++per_algo[static_cast<int>(v.algo)];
    }
    for (DgbAlgo a : {DgbAlgo::SHA256D, DgbAlgo::SCRYPT, DgbAlgo::SKEIN, DgbAlgo::QUBIT, DgbAlgo::ODO})
        EXPECT_EQ(per_algo[static_cast<int>(a)], 3) << static_cast<int>(a);
}

// SHA256D's PoW digest is the block id; SCRYPT's is scrypt_pow_hash's (the
// header chain's existing Scrypt gate).
TEST(DgbAlgoPow, Sha256dIsTheBlockIdAndScryptIsTheExistingGate)
{
    for (const auto& v : kVectors) {
        const auto h = unhex(v.header);
        const auto d = *dgb::coin::algo_pow_hash(h.data(), v.algo, dgb::coin::kOdoShapechangeTestnet);
        if (v.algo == DgbAlgo::SHA256D)
            EXPECT_EQ(display_hex(d), v.hash);
        if (v.algo == DgbAlgo::SCRYPT)
            EXPECT_TRUE(u256::from_le_bytes(d.data()) == dgb::coin::scrypt_pow_hash(h.data()));
    }
}

// The algos are not interchangeable: each header fails under the other
// algos' hashes, and an Odo header fails under another interval's key.
TEST(DgbAlgoPow, AnotherAlgoOrOdoKeyFails)
{
    for (const auto& v : kVectors) {
        const auto h = unhex(v.header);
        const uint32_t bits = le32(h, 72);
        for (DgbAlgo other : {DgbAlgo::SHA256D, DgbAlgo::SCRYPT, DgbAlgo::SKEIN, DgbAlgo::QUBIT, DgbAlgo::ODO}) {
            if (other == v.algo)
                continue;
            EXPECT_FALSE(meets(*dgb::coin::algo_pow_hash(h.data(), other, dgb::coin::kOdoShapechangeTestnet), bits))
                << "height " << v.height << " under algo " << static_cast<int>(other);
        }
        if (v.algo == DgbAlgo::ODO) {
            EXPECT_FALSE(meets(*dgb::coin::algo_pow_hash(h.data(), DgbAlgo::ODO, dgb::coin::kOdoShapechangeMainnet), bits))
                << "an Odo header met its bits under mainnet's 10-day key";
            const uint32_t key = dgb::coin::odo_key(le32(h, 68), dgb::coin::kOdoShapechangeTestnet);
            EXPECT_FALSE(meets(dgb::coin::odo_pow(h.data(), h.size(), key + dgb::coin::kOdoShapechangeTestnet), bits))
                << "an Odo header met its bits under the next day's key";
        }
    }
}

// OdoKey is the start of nTime's interval; an unknown algo has no digest;
// OdoCrypt is a permutation (DigiByte's Decrypt).
TEST(DgbAlgoPow, OdoKeyInactiveAlgosAndOdoPermutation)
{
    static_assert(dgb::coin::odo_key(1782259961u, 86400u) == 1782259961u - 1782259961u % 86400u);
    EXPECT_EQ(dgb::coin::odo_key(1782259961u, dgb::coin::kOdoShapechangeTestnet), 1782259200u);
    EXPECT_EQ(dgb::coin::odo_key(1782259961u, dgb::coin::kOdoShapechangeMainnet), 1781568000u);
    EXPECT_EQ(dgb::coin::odo_key(1781568000u, dgb::coin::kOdoShapechangeMainnet), 1781568000u);
    const auto h = unhex(kVectors.front().header);
    EXPECT_TRUE(dgb::coin::algo_pow_hash(h.data(), DgbAlgo::GROESTL, dgb::coin::kOdoShapechangeTestnet).has_value())
        << "GROESTL has a digest (consensus still takes a valid GROESTL block)";
    EXPECT_FALSE(dgb::coin::algo_pow_hash(h.data(), DgbAlgo::UNKNOWN, dgb::coin::kOdoShapechangeTestnet).has_value());
    EXPECT_FALSE(dgb::coin::algo_pow_hash(h.data(), DgbAlgo::ODO, 0).has_value());
    for (uint32_t key : {1782259200u, 1781568000u, 0u})
        EXPECT_TRUE(dgb::coin::odo_round_trips(key, h.data())) << key;
}

// GROESTL (SHA256(Groestl-512)): a real testnet GROESTL header (before the
// testnet Odo fork) meets its own nBits; with its nonce changed it does not.
TEST(DgbAlgoPow, ARealGroestlHeaderMeetsItsBits)
{
    auto h = unhex(dgb_test::kTestnetGroestl);
    ASSERT_EQ(h.size(), 80u);
    ASSERT_EQ(dgb::coin::dgb_block_algo(static_cast<int32_t>(le32(h, 0))), DgbAlgo::GROESTL);
    const auto d = dgb::coin::algo_pow_hash(h.data(), DgbAlgo::GROESTL, dgb::coin::kOdoShapechangeTestnet);
    ASSERT_TRUE(d.has_value());
    EXPECT_TRUE(meets(*d, le32(h, 72))) << display_hex(*d);
    h[76] ^= 1;
    EXPECT_FALSE(meets(*dgb::coin::algo_pow_hash(h.data(), DgbAlgo::GROESTL, dgb::coin::kOdoShapechangeTestnet),
                       le32(h, 72)));
}

// The Odo key at the interval's edge: nTime == -1 (mod interval) is keyed by
// the interval it ends, nTime == 0 (mod interval) by the next; the header's
// digest uses its own nTime's key.
TEST(DgbAlgoPow, TheOdoKeyAtTheIntervalBoundary)
{
    constexpr uint32_t I = dgb::coin::kOdoShapechangeMainnet;
    constexpr uint32_t edge = 1781568000u;   // a multiple of 864000
    static_assert(edge % I == 0);
    EXPECT_EQ(dgb::coin::odo_key(edge - 1, I), edge - I);
    EXPECT_EQ(dgb::coin::odo_key(edge, I), edge);
    EXPECT_EQ(dgb::coin::odo_key(edge + I - 1, I), edge);
    EXPECT_EQ(dgb::coin::odo_key(86400u * 7 - 1, dgb::coin::kOdoShapechangeTestnet), 86400u * 6);

    auto h = unhex(dgb_test::kTestnetGroestl);
    ASSERT_EQ(h.size(), 80u);
    h[1] = 0x0e;   // nVersion's algo bits: ODO
    for (const uint32_t t : {edge - 1, edge}) {
        for (int b = 0; b < 4; ++b)
            h[68 + b] = static_cast<unsigned char>((t >> (8 * b)) & 0xffu);
        ASSERT_EQ(le32(h, 68), t);
        ASSERT_EQ(dgb::coin::dgb_block_algo(static_cast<int32_t>(le32(h, 0))), DgbAlgo::ODO);
        const auto d = dgb::coin::algo_pow_hash(h.data(), DgbAlgo::ODO, I);
        ASSERT_TRUE(d.has_value());
        EXPECT_EQ(*d, dgb::coin::odo_pow(h.data(), 80, dgb::coin::odo_key(t, I))) << t;
        EXPECT_NE(*d, dgb::coin::odo_pow(h.data(), 80, t == edge ? edge - I : edge)) << t;
    }
}
