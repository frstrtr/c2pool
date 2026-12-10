// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// c2pool::dgb::make_header_sample / compact_to_target test (embedded-ingest
// HeaderSample builder).
//
// Pins the boundary where a parsed BlockHeaderType becomes the HeaderSample
// HeaderChain::validate_and_append consumes -- in particular the two pieces
// that were stubbed out as "filled at the embedded-daemon port":
//   * block_hash = sha256d(80-byte header), stored so u256_be_display_hex()
//     renders the canonical big-endian explorer hash. Lights up tip_hash() ->
//     previousblockhash in the work template.
//   * target = compact_to_target(nBits), arith_uint256::SetCompact expansion.
//
// External KAT: the Bitcoin genesis header (identical 80-byte layout to DGB's
// BlockHeaderType) hashes to the universally-known genesis block id, and its
// 0x1d00ffff nBits expands to the canonical difficulty-1 target -- so a byte-
// order or SetCompact regression fails loudly against values anyone can verify.
//
// MUST appear in BOTH test/CMakeLists.txt AND the build.yml --target allowlist
// or it becomes a #143-style NOT_BUILT sentinel that reds master.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <cctype>
#include <iostream>
#include <map>
#include <string>

#include <core/uint256.hpp>
#include <span>

#include <core/pack.hpp>
#include <core/pow.hpp>

#include "../coin/block.hpp"
#include "../coin/dgb_block_algo.hpp"
#include "../coin/hash_format.hpp"
#include "../coin/header_sample_build.hpp"

namespace {

using ::dgb::coin::BlockHeaderType;
using ::dgb::coin::u256_be_display_hex;
using c2pool::dgb::compact_to_target;
using c2pool::dgb::make_header_sample;
using c2pool::dgb::HeaderSample;

// Canonical Bitcoin genesis header -- same 80-byte serialization DGB uses.
BlockHeaderType genesis_header()
{
    BlockHeaderType h;
    h.m_version = 1;
    h.m_previous_block.SetNull();
    h.m_merkle_root.SetHex(
        "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b");
    h.m_timestamp = 1231006505u;
    h.m_bits      = 0x1d00ffffu;
    h.m_nonce     = 2083236893u;
    return h;
}

// nBits 0x1d00ffff expands to the canonical difficulty-1 target.
TEST(CompactToTarget, Difficulty1)
{
    EXPECT_EQ(u256_be_display_hex(compact_to_target(0x1d00ffffu)),
        "00000000ffff0000000000000000000000000000000000000000000000000000");
}

// A small in-range mantissa with a low exponent (no truncation): 0x05009234
// -> 0x9234 * 256^(5-3) = 0x9234 * 65536 = 0x92340000.
TEST(CompactToTarget, LowExponent)
{
    EXPECT_EQ(u256_be_display_hex(compact_to_target(0x05009234u)),
        "0000000000000000000000000000000000000000000000000000000092340000");
}

// exponent <= 3 right-shifts the mantissa: 0x03001234 -> 0x1234 * 256^0.
TEST(CompactToTarget, ExponentThreeIsMantissa)
{
    EXPECT_EQ(u256_be_display_hex(compact_to_target(0x03001234u)),
        "0000000000000000000000000000000000000000000000000000000000001234");
}

// block_hash = sha256d(header) rendered big-endian == the well-known genesis id.
TEST(MakeHeaderSample, GenesisBlockHash)
{
    HeaderSample s = make_header_sample(genesis_header());
    EXPECT_EQ(u256_be_display_hex(s.block_hash),
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
}

// Scalar fields pass through verbatim; target decodes the header's nBits.
TEST(MakeHeaderSample, ScalarFieldsAndTarget)
{
    HeaderSample s = make_header_sample(genesis_header());
    EXPECT_EQ(s.n_version, 1);
    EXPECT_EQ(s.n_time, 1231006505);
    EXPECT_EQ(u256_be_display_hex(s.target),
        "00000000ffff0000000000000000000000000000000000000000000000000000");
}

// A Scrypt-disposition header (algo bits == 0; the Bitcoin-genesis v1 used here
// qualifies under DGB's GetAlgo mask) gets pow_hash = scrypt(80-byte header),
// stored little-endian like target. Self-consistency KAT: the field must equal
// an INDEPENDENT scrypt over the same canonical serialization routed through the
// SAME from_le_bytes convention -- proving make_header_sample wires header bytes
// -> core::pow::scrypt -> pow_hash with no byte-order drift, and that the
// previously-stubbed (== 0) field is now live for the satisfaction gate.
TEST(MakeHeaderSample, ScryptHeaderPowHashFilled)
{
    BlockHeaderType h = genesis_header();
    ASSERT_TRUE(::dgb::coin::is_scrypt_header(static_cast<int32_t>(h.m_version)));

    HeaderSample s = make_header_sample(h);

    auto packed = pack(h);
    auto tspan = packed.get_span();
    uint256 ph = core::pow::scrypt(std::span<const unsigned char>(
        reinterpret_cast<const unsigned char*>(tspan.data()), tspan.size()));
    dgb::coin::u256 expected = dgb::coin::u256::from_le_bytes(
        reinterpret_cast<const unsigned char*>(ph.begin()));

    EXPECT_EQ(u256_be_display_hex(s.pow_hash), u256_be_display_hex(expected));
    EXPECT_FALSE(s.pow_hash.is_zero());
}

// A non-Scrypt header's pow_hash is its own algo's digest (dgb_pow): for
// SHA256D the block id, for GROESTL SHA256(Groestl-512); an unknown algo
// gets the maximum, which meets no target.
TEST(MakeHeaderSample, NonScryptHeaderPowHashIsItsAlgosDigest)
{
    BlockHeaderType h = genesis_header();
    h.m_version = ::dgb::coin::DGB_BLOCK_VERSION_SHA256D;  // 0x0200 algo bits
    ASSERT_FALSE(::dgb::coin::is_scrypt_header(static_cast<int32_t>(h.m_version)));

    HeaderSample s = make_header_sample(h);
    EXPECT_TRUE(s.pow_hash == s.block_hash) << "SHA256D's PoW digest is the block id";
    h.m_version = ::dgb::coin::DGB_BLOCK_VERSION_GROESTL;
    HeaderSample g = make_header_sample(h);
    auto packed = pack(h);
    const auto d = ::dgb::coin::groestl_pow(reinterpret_cast<const unsigned char*>(packed.get_span().data()), 80);
    EXPECT_TRUE(g.pow_hash == ::dgb::coin::u256::from_le_bytes(d.data()));
    h.m_version = 10 << 8;   // no algo codepoint
    HeaderSample u = make_header_sample(h);
    for (auto l : u.pow_hash.limb)
        EXPECT_EQ(l, ~uint64_t(0));
    // The digest skipped (the ingest, below the all-algos rules): the maximum
    // for a non-Scrypt header; a Scrypt header's is computed regardless.
    h.m_version = ::dgb::coin::DGB_BLOCK_VERSION_GROESTL;
    HeaderSample skipped = make_header_sample(h, ::dgb::coin::kOdoShapechangeMainnet, false);
    for (auto l : skipped.pow_hash.limb)
        EXPECT_EQ(l, ~uint64_t(0));
    EXPECT_TRUE(skipped.block_hash == g.block_hash);
    h.m_version = 2;   // Scrypt
    HeaderSample sc = make_header_sample(h, ::dgb::coin::kOdoShapechangeMainnet, false);
    EXPECT_TRUE(sc.pow_hash == make_header_sample(h).pow_hash);
    EXPECT_FALSE(sc.pow_hash.limb[3] == ~uint64_t(0));
}

// u256_from_be_display_hex is u256_be_display_hex's inverse (either case);
// any other text is none.
TEST(HashFormat, BeDisplayHexParsesBack)
{
    const ::dgb::coin::u256 t = compact_to_target(0x1a47e953u);
    const std::string hex = u256_be_display_hex(t);
    const auto back = ::dgb::coin::u256_from_be_display_hex(hex);
    ASSERT_TRUE(back.has_value());
    EXPECT_EQ(*back, t);
    std::string upper = hex;
    for (auto& c : upper)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    const auto back_upper = ::dgb::coin::u256_from_be_display_hex(upper);
    ASSERT_TRUE(back_upper.has_value());
    EXPECT_EQ(*back_upper, t);
    const auto id = ::dgb::coin::u256_from_be_display_hex(std::string(48, '0') + "feedface00c0ffee");
    ASSERT_TRUE(id.has_value());
    EXPECT_EQ(*id, ::dgb::coin::u256::from_u64(0xfeedface00c0ffeeULL));
    EXPECT_FALSE(::dgb::coin::u256_from_be_display_hex(hex.substr(1)).has_value());
    EXPECT_FALSE(::dgb::coin::u256_from_be_display_hex(std::string(63, '0') + "g").has_value());
}

} // namespace
// ── Every algo's PoW and the multi-algo work, on real DigiByte headers ──────
// 240 consecutive testnet headers (testnet_headers.hpp) through the live
// sample builder (dgb_pow digests, testnet's 1-day Odo key) and the default
// all-algos HeaderPolicy; testnet's min-difficulty rules are not ported, so
// the V4 nBits check is off as main_dgb runs testnet.
#include "testnet_headers.hpp"

#include <btclibs/util/strencodings.h>

namespace {

BlockHeaderType testnet_header(std::size_t i)
{
    const std::string& hex = i < dgb_test::kTestnetChain.size() ? dgb_test::kTestnetChain[i] : dgb_test::kTestnetGroestl;
    PackStream ps(ParseHex(hex));
    BlockHeaderType h;
    ps >> h;
    return h;
}

c2pool::dgb::HeaderChain testnet_chain(bool multi_algo_credit = false)
{
    c2pool::dgb::HeaderChain chain;
    c2pool::dgb::HeaderPolicy p;
    p.v4_bits = false;
    p.all_algos_from_height = c2pool::dgb::kDgbTestnetOdoHeight;   // as main_dgb runs testnet
    p.multi_algo_credit = multi_algo_credit;
    chain.set_policy(p);
    chain.set_base_height(dgb_test::kTestnetChainBase);
    return chain;
}

HeaderSample testnet_sample(const BlockHeaderType& h, uint32_t interval = ::dgb::coin::kOdoShapechangeTestnet)
{
    return make_header_sample(h, interval);
}

} // namespace

// main_dgb's testnet policy credits a header its own target's work (the
// testnet multi-algo credit is not Core-exact); with the multi-algo credit
// on, each header is credited its parent's multi-algo proof.
TEST(DgbAllAlgoHeaders, RealHeadersOfEveryAlgoAreValidatedAndCredited)
{
  for (bool multi : {false, true}) {
    SCOPED_TRACE(multi ? "multi-algo credit" : "own-target credit (testnet)");
    auto chain = testnet_chain(multi);
    int per_algo[8] = {};
    std::vector<HeaderSample> appended;
    for (std::size_t i = 0; i < dgb_test::kTestnetChain.size(); ++i) {
        const HeaderSample s = testnet_sample(testnet_header(i));
        const auto algo = ::dgb::coin::dgb_block_algo(s.n_version);
        const auto r = chain.validate_and_append(s);
        ASSERT_EQ(r, algo == ::dgb::coin::DgbAlgo::SCRYPT ? c2pool::dgb::IngestResult::VALIDATED_SCRYPT
                                                           : c2pool::dgb::IngestResult::VALIDATED)
            << "header " << i << " algo " << static_cast<int>(algo);
        ++per_algo[static_cast<int>(algo)];
        if (i == 0) {
            appended.push_back(s);
            continue;
        }
        // Its credit: the multi-algo proof for its parent once that window is
        // full, else its own target's work; never zero.
        const ::dgb::coin::u256 credit = chain.work_after(chain.size() - 2);
        EXPECT_FALSE(credit.is_zero()) << "header " << i << " credits no work";
        if (!multi) {
            EXPECT_TRUE(credit == c2pool::dgb::header_work(s.target)) << "header " << i;
        } else if (appended.size() >= 61) {
            const std::size_t depth = appended.size();
            const auto at = [&appended, depth](std::size_t k) -> ::dgb::coin::MsHeader {
                const HeaderSample& p = appended[depth - 1 - k];
                return ::dgb::coin::MsHeader{p.n_version, p.n_bits, p.n_time};
            };
            const auto proof = c2pool::dgb::multialgo_block_proof(at, depth, ::dgb::coin::MultiShieldV4Params{});
            ASSERT_TRUE(proof.has_value()) << i;
            EXPECT_TRUE(credit == *proof) << "header " << i << " is not credited its parent's multi-algo proof";
        } else {
            EXPECT_TRUE(credit == c2pool::dgb::header_work(s.target)) << "header " << i << " in the window fill";
        }
        appended.push_back(s);
    }
    EXPECT_EQ(chain.size(), dgb_test::kTestnetChain.size());
    for (auto a : {::dgb::coin::DgbAlgo::SHA256D, ::dgb::coin::DgbAlgo::SCRYPT, ::dgb::coin::DgbAlgo::SKEIN,
                   ::dgb::coin::DgbAlgo::QUBIT, ::dgb::coin::DgbAlgo::ODO})
        EXPECT_GT(per_algo[static_cast<int>(a)], 10) << static_cast<int>(a);
    EXPECT_TRUE(*chain.tip_hash() == appended.back().block_hash);
  }
}

TEST(DgbAllAlgoHeaders, AHeaderFailingItsPowIsRefusedAloneAndGroestlIsChecked)
{
    auto chain = testnet_chain();
    for (std::size_t i = 0; i < 100; ++i)
        ASSERT_NE(chain.validate_and_append(testnet_sample(testnet_header(i))), c2pool::dgb::IngestResult::REJECTED) << i;
    const auto tip = *chain.tip_hash();
    const std::size_t size = chain.size();
    // The next header with its nonce changed, for each non-Scrypt algo: its
    // digest no longer meets its nBits.
    BlockHeaderType next = testnet_header(100);
    BlockHeaderType tampered = next;
    tampered.m_nonce ^= 1;
    EXPECT_EQ(chain.validate_and_append(testnet_sample(tampered)), c2pool::dgb::IngestResult::REJECTED)
        << "a header whose PoW does not meet its nBits was taken";
    EXPECT_EQ(chain.size(), size);
    EXPECT_TRUE(*chain.tip_hash() == tip);
    // An Odo header under another network's key (mainnet's 10 days) fails too.
    // (one whose 1-day and 10-day keys differ)
    const auto keys_differ = [](const BlockHeaderType& h) {
        return ::dgb::coin::odo_key(h.m_timestamp, ::dgb::coin::kOdoShapechangeTestnet)
            != ::dgb::coin::odo_key(h.m_timestamp, ::dgb::coin::kOdoShapechangeMainnet);
    };
    std::size_t odo = 100;
    while (odo < dgb_test::kTestnetChain.size()
           && (::dgb::coin::dgb_block_algo(static_cast<int32_t>(testnet_header(odo).m_version)) != ::dgb::coin::DgbAlgo::ODO
               || !keys_differ(testnet_header(odo))))
        ++odo;
    ASSERT_LT(odo, dgb_test::kTestnetChain.size());
    EXPECT_FALSE(chain.pow_ok(testnet_sample(testnet_header(odo), ::dgb::coin::kOdoShapechangeMainnet)))
        << "an Odo header met its nBits under another key";
    EXPECT_TRUE(chain.pow_ok(testnet_sample(testnet_header(odo))));
    // GROESTL: validated like any algo (consensus takes a valid one after
    // the Odo fork): its own PoW checked, met by the real header, not by a
    // changed nonce.
    const HeaderSample g = testnet_sample(testnet_header(dgb_test::kTestnetChain.size()));
    ASSERT_EQ(::dgb::coin::dgb_block_algo(g.n_version), ::dgb::coin::DgbAlgo::GROESTL);
    EXPECT_EQ(chain.disposition(g.n_version), ::dgb::coin::HeaderDisposition::VALIDATE_ALGO);
    EXPECT_TRUE(chain.pow_ok(g));
    BlockHeaderType gt = testnet_header(dgb_test::kTestnetChain.size());
    gt.m_nonce ^= 1;
    EXPECT_FALSE(chain.pow_ok(testnet_sample(gt)));
    // The untampered header still appends: one refusal leaves the rest.
    EXPECT_NE(chain.validate_and_append(testnet_sample(next)), c2pool::dgb::IngestResult::REJECTED);
    EXPECT_EQ(chain.size(), size + 1);
}

// HeaderPolicy{all_algos=false}: the earlier Scrypt-only chain, other algos
// appended work-neutral (synthetic test chains).
TEST(DgbAllAlgoHeaders, TheScryptOnlyPolicyKeepsTheEarlierChain)
{
    c2pool::dgb::HeaderChain chain;
    c2pool::dgb::HeaderPolicy p;
    p.all_algos = false;
    p.v4_bits = false;
    chain.set_policy(p);
    chain.set_base_height(dgb_test::kTestnetChainBase);
    for (std::size_t i = 0; i < 20; ++i) {
        const HeaderSample s = testnet_sample(testnet_header(i));
        const bool scrypt = ::dgb::coin::is_scrypt_header(s.n_version);
        const auto r = chain.validate_and_append(s);
        EXPECT_EQ(r, scrypt ? c2pool::dgb::IngestResult::VALIDATED_SCRYPT : c2pool::dgb::IngestResult::ACCEPTED_CONTINUITY);
        if (i > 0 && !scrypt)
            EXPECT_TRUE(chain.work_after(chain.size() - 2).is_zero()) << "a non-Scrypt header credited work";
    }
}

// Not a KAT: the per-header cost of the ingest (the sample's id and PoW
// digest per algo; the chain's append with the multi-algo credit, and with
// the Scrypt-only rules), for the header-sync time projection. Run on
// demand: --gtest_also_run_disabled_tests --gtest_filter='*DISABLED_Cost*'.
TEST(DgbAllAlgoHeaders, DISABLED_CostPerHeader)
{
    using clk = std::chrono::steady_clock;
    const auto us_since = [](clk::time_point t0, double n) {
        return std::chrono::duration<double, std::micro>(clk::now() - t0).count() / n;
    };
    std::map<int, std::vector<BlockHeaderType>> by_algo;
    for (std::size_t i = 0; i < dgb_test::kTestnetChain.size(); ++i) {
        const auto h = testnet_header(i);
        by_algo[static_cast<int>(::dgb::coin::dgb_block_algo(static_cast<int32_t>(h.m_version)))].push_back(h);
    }
    constexpr int kReps = 400;
    for (const auto& [algo, hs] : by_algo) {
        const auto t0 = clk::now();
        ::dgb::coin::u256 sink{};
        for (int r = 0; r < kReps; ++r)
            for (const auto& h : hs)
                sink += testnet_sample(h).pow_hash;
        std::cout << "[cost] sample algo=" << algo << " us_per_header=" << us_since(t0, double(kReps) * hs.size())
                  << " (" << hs.size() << " headers x " << kReps << ")" << (sink.is_zero() ? " " : "") << std::endl;
    }
    {   // the block id alone (master's sample for a non-Scrypt header)
        const auto h = testnet_header(0);
        auto packed = pack(h);
        const auto t0 = clk::now();
        ::dgb::coin::u256 sink{};
        for (int r = 0; r < 20000; ++r) {
            const auto d = ::dgb::coin::sha256d_pow(reinterpret_cast<const unsigned char*>(packed.get_span().data()), 80);
            sink.limb[0] ^= d[r % 32];
        }
        std::cout << "[cost] sha256d_id us_per_header=" << us_since(t0, 20000) << (sink.is_zero() ? " " : "") << std::endl;
    }
    {   // an Odo key change (OdoCrypt construction), once per 10-day epoch
        const auto h = testnet_header(0);
        auto packed = pack(h);
        const auto t0 = clk::now();
        ::dgb::coin::u256 sink{};
        for (uint32_t k = 0; k < 200; ++k) {
            const auto d = ::dgb::coin::odo_pow(reinterpret_cast<const unsigned char*>(packed.get_span().data()), 80,
                                                1'700'000'000u + 864000u * k);
            sink.limb[0] ^= d[k % 32];
        }
        std::cout << "[cost] odo_key_change us_each=" << us_since(t0, 200) << (sink.is_zero() ? " " : "") << std::endl;
    }
    // The chain's append (checks, V4 walk, credit), samples precomputed.
    std::vector<HeaderSample> samples;
    for (std::size_t i = 0; i < dgb_test::kTestnetChain.size(); ++i)
        samples.push_back(testnet_sample(testnet_header(i)));
    for (int mode = 0; mode < 2; ++mode) {
        const auto t0 = clk::now();
        constexpr int kChainReps = 40;
        for (int r = 0; r < kChainReps; ++r) {
            c2pool::dgb::HeaderChain chain;
            c2pool::dgb::HeaderPolicy p;
            p.all_algos = mode == 0;
            p.v4_bits = mode == 0;   // the gate's V4 walk too (testnet bits may be refused: cost only)
            p.all_algos_from_height = 0;
            p.multi_algo_credit = mode == 0;
            chain.set_policy(p);
            chain.set_base_height(dgb_test::kTestnetChainBase);
            for (const auto& s : samples)
                (void)chain.validate_and_append(s);
        }
        std::cout << "[cost] append mode=" << (mode == 0 ? "all_algos+multi_credit+v4" : "scrypt_only")
                  << " us_per_header=" << us_since(t0, double(kChainReps) * samples.size()) << std::endl;
    }
}
