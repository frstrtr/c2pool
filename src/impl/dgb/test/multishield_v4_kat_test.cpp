// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// DGB MultiShield V4 next-target KAT (#179).
//
// Golden oracle: 150 CONSECUTIVE real DigiByte mainnet block headers
// (heights 24155880..24156029, all 5 algos), captured from digiexplorer.info and
// re-derivable with /home/ubuntu/dgb179-vectors/{fetch_de,verify_v4}.py. The
// nBits each block carries is the value the NETWORK accepted, so "our next-target
// == the fixture's bits" is the strongest possible oracle -- byte-parity with
// DigiByte-Core's live consensus.
//
// Two axes:
//   1. AllAlgosGolden -- the pure port (dgb::coin::multishield_v4_next_bits) run
//      for EVERY algo (dgb_block_algo of the target block) over the fixture
//      window, asserted == the block's nBits. 89 vectors (every block with a
//      full 61-header window below it), covering nAdjustments >0/=0/<0. This is
//      exactly what verify_v4.py checks (89/89 there).
//   2. ScryptServedGolden -- the SERVED path the daemonless work source uses:
//      feed the fixture through HeaderChain::validate_and_append (the live ingest
//      SSOT) and assert HeaderChain::next_scrypt_bits() == the next block's nBits
//      at every Scrypt boundary (22 vectors), AND that it is never the fabricated
//      diff-1 0x1d00ffff. Proves the fix end-to-end: real bits on the wire,
//      replacing the invalid-block fabrication.
//
// Plus the compact round-trip (target_to_compact . compact_to_target == id over
// all 150 canonical nBits) and the powLimit compact pin (0x1e0fffff).
//
// Header-only math: includes only header_chain.hpp (std-only; pulls
// dgb_multishield.hpp + dgb_arith256.hpp), so this links GTest-only like the
// digishield_walk_test / arith256 guards -- NO btclibs. HeaderSample is built
// directly from the fixture (no make_header_sample / scrypt call), pow_hash left
// 0 so the ingest PoW gate is inert while the MTP + continuity dispositions run
// exactly as in production.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <cstddef>
#include <map>
#include <cstdint>
#include <optional>
#include <vector>

#include <impl/dgb/coin/header_chain.hpp>     // c2pool::dgb::HeaderChain / HeaderSample
#include <impl/dgb/coin/dgb_multishield.hpp>  // multishield_v4_next_bits, pow_limit
#include <impl/dgb/coin/dgb_arith256.hpp>     // compact_to_target / target_to_compact
#include <impl/dgb/coin/dgb_block_algo.hpp>   // dgb_block_algo
#include <impl/dgb/coin/dgb_checkpoint.hpp>   // the mainnet checkpoint (the same 150 headers)
#include "testnet_headers.hpp"                 // 240 real testnet26 headers + digibyted's chainwork

using dgb::coin::compact_to_target;
using dgb::coin::target_to_compact;
using dgb::coin::dgb_block_algo;
using dgb::coin::multishield_v4_next_bits;
using dgb::coin::multishield_pow_limit;
using dgb::coin::MultiShieldV4Params;
using dgb::coin::MsHeader;
using dgb::coin::MULTISHIELD_POW_LIMIT_COMPACT;

namespace {

struct FixtureHeader {
    uint32_t height;
    uint32_t version;
    int64_t  time;
    uint32_t bits;
};

// 150 consecutive DigiByte mainnet headers (24155880..24156029). See file header.
const FixtureHeader kFixture[] = {
    {24155880, 536874498u, 1788581092, 0x1b061689u},
    {24155881, 536872450u, 1788581160, 0x1a020fbfu},
    {24155882, 536872450u, 1788581391, 0x1a01d9f9u},
    {24155883, 536872962u, 1788581158, 0x1a1db51cu},
    {24155884, 536874498u, 1788581164, 0x1b062685u},
    {24155885, 536870914u, 1788581167, 0x1a5f80dau},
    {24155886, 536870914u, 1788581173, 0x1a558e21u},
    {24155887, 536874498u, 1788581183, 0x1b05ebe6u},
    {24155888, 714605058u, 1788581187, 0x190a11d9u},
    {24155889, 536874498u, 1788581203, 0x1b05708cu},
    {24155890, 536870914u, 1788581209, 0x1a5501bbu},
    {24155891, 536872450u, 1788581213, 0x1a023db3u},
    {24155892, 536870914u, 1788581227, 0x1a4e7e25u},
    {24155893, 536870914u, 1788581228, 0x1a4582eau},
    {24155894, 536874498u, 1788581230, 0x1b059965u},
    {24155895, 536872962u, 1788581246, 0x1a284ab6u},
    {24155896, 537338370u, 1788581253, 0x190b89dbu},
    {24155897, 536874498u, 1788581277, 0x1b0545fdu},
    {24155898, 594264578u, 1788581284, 0x190a64fau},
    {24155899, 584040962u, 1788581296, 0x1908f4cfu},
    {24155900, 536874498u, 1788581304, 0x1b04cf7fu},
    {24155901, 536874498u, 1788581307, 0x1b04036cu},
    {24155902, 536872450u, 1788581315, 0x1a02c47du},
    {24155903, 536872450u, 1788581599, 0x1a025181u},
    {24155904, 536872450u, 1788581674, 0x1a01f289u},
    {24155905, 536870914u, 1788581360, 0x1a59661cu},
    {24155906, 536872962u, 1788581365, 0x1a31485au},
    {24155907, 740106754u, 1788581368, 0x1909af5fu},
    {24155908, 536870914u, 1788581372, 0x1a4f918au},
    {24155909, 537428482u, 1788581378, 0x19086450u},
    {24155910, 536872450u, 1788581584, 0x1a01f480u},
    {24155911, 536870914u, 1788581434, 0x1a46d1b1u},
    {24155912, 536874498u, 1788581453, 0x1b04de48u},
    {24155913, 536870914u, 1788581455, 0x1a3c458fu},
    {24155914, 536872450u, 1788581488, 0x1a01d27du},
    {24155915, 537108994u, 1788581467, 0x190872bfu},
    {24155916, 536872962u, 1788581468, 0x1a3a0a87u},
    {24155917, 536870914u, 1788581470, 0x1a38687bu},
    {24155918, 536872962u, 1788581506, 0x1a322751u},
    {24155919, 536870914u, 1788581513, 0x1a30acf7u},
    {24155920, 536870914u, 1788581520, 0x1a279c67u},
    {24155921, 536872962u, 1788581524, 0x1a2bc5e9u},
    {24155922, 536872962u, 1788581533, 0x1a22c5f3u},
    {24155923, 536872962u, 1788581541, 0x1a1b8140u},
    {24155924, 536872450u, 1788581871, 0x1a020f72u},
    {24155925, 545260034u, 1788581558, 0x190990dfu},
    {24155926, 536874498u, 1788581584, 0x1b0672dcu},
    {24155927, 536872962u, 1788581595, 0x1a18a60bu},
    {24155928, 536872450u, 1788581619, 0x1a01d54au},
    {24155929, 536872962u, 1788581599, 0x1a1428d6u},
    {24155930, 536874498u, 1788581610, 0x1b05b89bu},
    {24155931, 551477762u, 1788581616, 0x19092714u},
    {24155932, 536874498u, 1788581620, 0x1b04adddu},
    {24155933, 572326402u, 1788581674, 0x19077c59u},
    {24155934, 536874498u, 1788581689, 0x1b03d3b4u},
    {24155935, 536872450u, 1788582059, 0x1a01d2f9u},
    {24155936, 536872450u, 1788581727, 0x1a016f3cu},
    {24155937, 536874498u, 1788581727, 0x1b034153u},
    {24155938, 536874498u, 1788581746, 0x1b028f57u},
    {24155939, 600031746u, 1788581796, 0x1907298fu},
    {24155940, 758211074u, 1788581784, 0x1905a837u},
    {24155941, 579609090u, 1788581808, 0x1904850fu},
    {24155942, 536870914u, 1788581845, 0x1a47e953u},
    {24155943, 536872450u, 1788581993, 0x1a01744fu},
    {24155944, 536870914u, 1788581874, 0x1a3cb09eu},
    {24155945, 536870914u, 1788581879, 0x1a312e2au},
    {24155946, 536870914u, 1788581908, 0x1a27f731u},
    {24155947, 536872962u, 1788581931, 0x1a1fddc8u},
    {24155948, 536872450u, 1788582306, 0x1a0163edu},
    {24155949, 536872450u, 1788582080, 0x1a0125b3u},
    {24155950, 536874498u, 1788581974, 0x1b0341a2u},
    {24155951, 536872962u, 1788581992, 0x1a1dbdedu},
    {24155952, 536872962u, 1788582000, 0x1a18d036u},
    {24155953, 536904194u, 1788582030, 0x1905d837u},
    {24155954, 536872450u, 1788582251, 0x1a0121c8u},
    {24155955, 536874498u, 1788582039, 0x1b03332eu},
    {24155956, 536872962u, 1788582055, 0x1a177206u},
    {24155957, 597164546u, 1788582069, 0x19059328u},
    {24155958, 536874498u, 1788582089, 0x1b02ef51u},
    {24155959, 536872450u, 1788582349, 0x1a011cc2u},
    {24155960, 536872450u, 1788582258, 0x1a00ee8bu},
    {24155961, 721273346u, 1788582184, 0x190540d1u},
    {24155962, 536872962u, 1788582191, 0x1a17f5e8u},
    {24155963, 536872962u, 1788582239, 0x1a143c5eu},
    {24155964, 589005314u, 1788582252, 0x1904db5bu},
    {24155965, 536872450u, 1788582414, 0x1a00eedcu},
    {24155966, 536874498u, 1788582281, 0x1b034e41u},
    {24155967, 536870914u, 1788582302, 0x1a4bc0c8u},
    {24155968, 536870914u, 1788582315, 0x1a41b429u},
    {24155969, 536872450u, 1788582424, 0x1a00e8bcu},
    {24155970, 536872962u, 1788582337, 0x1a165325u},
    {24155971, 536874498u, 1788582345, 0x1b035f2du},
    {24155972, 536872450u, 1788582602, 0x1a00dce9u},
    {24155973, 536874498u, 1788582399, 0x1b0312ccu},
    {24155974, 536874498u, 1788582402, 0x1b02b27du},
    {24155975, 537002498u, 1788582430, 0x19064f31u},
    {24155976, 536872962u, 1788582440, 0x1a183559u},
    {24155977, 536872962u, 1788582455, 0x1a158c7bu},
    {24155978, 536874498u, 1788582463, 0x1b02b19au},
    {24155979, 536870914u, 1788582471, 0x1a56cb50u},
    {24155980, 536872450u, 1788582754, 0x1a01026fu},
    {24155981, 536872962u, 1788582505, 0x1a157030u},
    {24155982, 536870914u, 1788582509, 0x1a53228du},
    {24155983, 536870914u, 1788582525, 0x1a49b798u},
    {24155984, 536870914u, 1788582541, 0x1a411d3cu},
    {24155985, 536872962u, 1788582557, 0x1a15540au},
    {24155986, 636805634u, 1788582575, 0x19085861u},
    {24155987, 614851074u, 1788582578, 0x19077768u},
    {24155988, 536870914u, 1788582655, 0x1a41c833u},
    {24155989, 537354754u, 1788582683, 0x1906e4efu},
    {24155990, 536874498u, 1788582712, 0x1b03ae8eu},
    {24155991, 536872962u, 1788582722, 0x1a16e426u},
    {24155992, 536874498u, 1788582729, 0x1b0360bdu},
    {24155993, 536870914u, 1788582743, 0x1a438945u},
    {24155994, 536870914u, 1788582753, 0x1a3c0a19u},
    {24155995, 536874498u, 1788582757, 0x1b0343beu},
    {24155996, 536874498u, 1788582801, 0x1b02ee97u},
    {24155997, 536870914u, 1788582823, 0x1a3a8b5cu},
    {24155998, 536872450u, 1788582997, 0x1a01c13eu},
    {24155999, 536870914u, 1788582835, 0x1a360ee4u},
    {24156000, 673145346u, 1788582870, 0x19091582u},
    {24156001, 536872450u, 1788583052, 0x1a01aca4u},
    {24156002, 536870914u, 1788582964, 0x1a33faa0u},
    {24156003, 536872450u, 1788583005, 0x1a018940u},
    {24156004, 643981826u, 1788582970, 0x190900a3u},
    {24156005, 536874498u, 1788582974, 0x1b03938cu},
    {24156006, 537281026u, 1788582978, 0x19089198u},
    {24156007, 536872962u, 1788582980, 0x1a2572c5u},
    {24156008, 536872450u, 1788583276, 0x1a01a15eu},
    {24156009, 536870914u, 1788583021, 0x1a3b719cu},
    {24156010, 620233218u, 1788583022, 0x1908b627u},
    {24156011, 536870914u, 1788583024, 0x1a37e007u},
    {24156012, 536874498u, 1788583052, 0x1b041afdu},
    {24156013, 777273858u, 1788583054, 0x19087e9eu},
    {24156014, 536870914u, 1788583062, 0x1a351b2cu},
    {24156015, 536872450u, 1788583388, 0x1a01cf76u},
    {24156016, 536872450u, 1788583083, 0x1a0196bbu},
    {24156017, 536872450u, 1788583194, 0x1a0162a0u},
    {24156018, 536872962u, 1788583093, 0x1a303494u},
    {24156019, 537223682u, 1788583096, 0x1908fccdu},
    {24156020, 728236546u, 1788583110, 0x1907c117u},
    {24156021, 536874498u, 1788583118, 0x1b04e2d1u},
    {24156022, 549454338u, 1788583138, 0x1906fc44u},
    {24156023, 536872962u, 1788583170, 0x1a30a7c1u},
    {24156024, 536872962u, 1788583179, 0x1a29de36u},
    {24156025, 536870914u, 1788583186, 0x1a43a4e9u},
    {24156026, 536870914u, 1788583188, 0x1a39ab18u},
    {24156027, 536870914u, 1788583193, 0x1a3129e6u},
    {24156028, 536874498u, 1788583200, 0x1b055019u},
    {24156029, 536872962u, 1788583215, 0x1a29cfebu},
};
constexpr std::size_t kN = sizeof(kFixture) / sizeof(kFixture[0]);

// Number of ancestors below the target block the V4 walk needs (50-back
// pindexFirst + its 10-ancestor MedianTimePast). Deriving bits for fixture index
// i needs indices 0..i-1 present, i.e. depth i >= 61.
constexpr std::size_t kMinWindow = 61;

} // namespace

// 1. Compact round-trip: target_to_compact(compact_to_target(x)) == x for every
//    canonical mainnet nBits in the fixture. This is what makes storing `target`
//    and recovering `bits` at the end of the V4 walk byte-exact.
TEST(MultiShieldV4Kat, CompactRoundTripAll150) {
    for (std::size_t i = 0; i < kN; ++i) {
        const uint32_t bits = kFixture[i].bits;
        EXPECT_EQ(target_to_compact(compact_to_target(bits)), bits)
            << "round-trip failed at height " << kFixture[i].height
            << " bits=0x" << std::hex << bits;
    }
}

// 2. powLimit compact pin: 0x1e0fffff, the DigiByte mainnet minimum difficulty.
TEST(MultiShieldV4Kat, PowLimitCompact) {
    EXPECT_EQ(target_to_compact(multishield_pow_limit()), 0x1e0fffffu);
    EXPECT_EQ(MULTISHIELD_POW_LIMIT_COMPACT, 0x1e0fffffu);
}

// 3. All-algos golden: the pure MultiShield V4 port, run for the target block's
//    OWN algo over the fixture window, equals the block's accepted nBits.
//    89 derivable vectors, byte-exact -- DigiByte-Core parity.
TEST(MultiShieldV4Kat, AllAlgosGolden) {
    int checked = 0;
    for (std::size_t i = kMinWindow; i < kN; ++i) {
        // Nearest-first accessor over the ancestors [0, i): at(0) == tip == i-1.
        const std::size_t depth = i;
        const auto at = [depth](std::size_t k) -> MsHeader {
            const FixtureHeader& f = kFixture[depth - 1 - k];
            return MsHeader{ static_cast<int32_t>(f.version), f.bits, f.time };
        };
        const dgb::coin::DgbAlgo algo =
            dgb_block_algo(static_cast<int32_t>(kFixture[i].version));
        const std::optional<uint32_t> got =
            multishield_v4_next_bits(at, depth, MultiShieldV4Params{}, algo);
        ASSERT_TRUE(got.has_value())
            << "no bits at height " << kFixture[i].height << " (window " << depth << ")";
        EXPECT_EQ(*got, kFixture[i].bits)
            << "V4 mismatch at height " << kFixture[i].height
            << " algo=" << static_cast<int>(algo)
            << " got=0x" << std::hex << *got
            << " want=0x" << kFixture[i].bits;
        ++checked;
    }
    EXPECT_EQ(checked, 89) << "expected 89 derivable golden vectors";
}

// 4. Scrypt served path: feed the fixture through the live ingest SSOT
//    (HeaderChain::validate_and_append) and assert next_scrypt_bits() at every
//    Scrypt boundary equals the next block's nBits AND is never the fabricated
//    diff-1. Proves the daemonless work source now stamps a REAL, network-valid
//    target instead of 0x1d00ffff (#179).
TEST(MultiShieldV4Kat, ScryptServedGoldenNotFabricated) {
    c2pool::dgb::HeaderChain chain;   // default-ctor: retarget gate unconfigured
    // The fixture is the chain from a checkpoint at its first height (every
    // algo validated; the V4 nBits check runs once its window is full).
    chain.set_base_height(kFixture[0].height);
    int scrypt_checked = 0;
    int rejected = 0;

    for (std::size_t i = 0; i < kN; ++i) {
        const FixtureHeader& f = kFixture[i];

        // Before appending f, the chain holds [0, i): tip == i-1, so
        // next_scrypt_bits() derives the target for block i. Check it whenever
        // block i is Scrypt and the window is deep enough.
        if (i >= kMinWindow &&
            dgb_block_algo(static_cast<int32_t>(f.version)) == dgb::coin::DgbAlgo::SCRYPT) {
            const std::optional<uint32_t> served = chain.next_scrypt_bits();
            ASSERT_TRUE(served.has_value())
                << "served bits absent at Scrypt height " << f.height;
            EXPECT_EQ(*served, f.bits)
                << "served Scrypt bits mismatch at height " << f.height
                << " got=0x" << std::hex << *served << " want=0x" << f.bits;
            EXPECT_NE(*served, 0x1d00ffffu)
                << "served the FABRICATED diff-1 at height " << f.height
                << " -- the #179 regression is back";
            ++scrypt_checked;
        }

        c2pool::dgb::HeaderSample s;
        s.n_version  = static_cast<int32_t>(f.version);
        s.n_time     = f.time;
        s.target     = compact_to_target(f.bits);
        s.pow_hash   = 0;   // inert PoW gate (0 <= any target)
        s.n_bits     = f.bits;
        if (chain.validate_and_append(s) == c2pool::dgb::IngestResult::REJECTED)
            ++rejected;
    }

    EXPECT_EQ(rejected, 0) << "no fixture header should be rejected by ingest";
    EXPECT_EQ(scrypt_checked, 22) << "expected 22 Scrypt served-path vectors";
}

// 5. Short window -> truthful absence (never fabrication). Before 61 headers are
//    ingested next_scrypt_bits() must return nullopt so the caller holds work.
TEST(MultiShieldV4Kat, ShortWindowReturnsNulloptNotFabrication) {
    c2pool::dgb::HeaderChain chain;
    for (std::size_t i = 0; i < kMinWindow - 1 && i < kN; ++i) {
        // Under the min window the derive must abstain regardless of tip algo.
        EXPECT_FALSE(chain.next_scrypt_bits().has_value())
            << "derived bits with only " << i << " headers (< 61)";
        c2pool::dgb::HeaderSample s;
        const FixtureHeader& f = kFixture[i];
        s.n_version = static_cast<int32_t>(f.version);
        s.n_time    = f.time;
        s.target    = compact_to_target(f.bits);
        s.pow_hash  = 0;
        s.n_bits    = f.bits;
        chain.validate_and_append(s);
    }
}

// 5. The work of a header (DigiByte Core GetBlockProof, height >=
//    workComputationChangeTarget): the geometric mean of the five active
//    algos' V4 next targets after its parent, ApproxNthRoot(5) each, as
//    ((~t / (t + 1)) + 1) << 7. Expected values from the earlier python V4
//    port (dgb179-vectors verify_v4.py) with a python ApproxNthRoot, over the
//    89 fixture blocks with a full window below their parent.
namespace {
dgb::coin::u256 hex256(const char* h)
{
    dgb::coin::u256 v;
    for (int li = 3; li >= 0; --li) {
        uint64_t w = 0;
        for (int k = 0; k < 16; ++k) {
            const char c = h[(3 - li) * 16 + k];
            w = (w << 4) | static_cast<uint64_t>(c <= '9' ? c - '0' : c - 'a' + 10);
        }
        v.limb[li] = w;
    }
    return v;
}
} // namespace

TEST(MultiShieldV4Kat, ApproxNthRootIsDigiBytes)
{
    using c2pool::dgb::approx_nth_root;
    struct R { const char* x; const char* root5; };
    const R rows[] = {
        {"0000000000000000000000000000000000000000000000000000000000000000",
         "0000000000000000000000000000000000000000000000000000000000000000"},
        {"0000000000000000000000000000000000000000000000000000000000000001",
         "0000000000000000000000000000000000000000000000000000000000000001"},
        {"000000000000000000000000000000000000000000000000000000000000001f",
         "0000000000000000000000000000000000000000000000000000000000000001"},
        {"0000000000000000000000000000000000000000000000000000000000000020",
         "0000000000000000000000000000000000000000000000000000000000000002"},
        {"000000000000000000000000000000000000000000000000ffffffffffffffff",
         "0000000000000000000000000000000000000000000000000000000000001bda"},
        {"0000000000000100000000000000000000000000000000000000000000003039",
         "0000000000000000000000000000000000000000000000000000010000000000"},
        {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "0000000000000000000000000000000000000000000000000009300000000000"},
    };
    for (const auto& r : rows)
        EXPECT_TRUE(approx_nth_root(hex256(r.x), 5) == hex256(r.root5)) << r.x;
}

TEST(MultiShieldV4Kat, BlockProofIsTheGeometricMeanOfTheFiveAlgos)
{
    using c2pool::dgb::multialgo_block_proof;
    std::map<uint32_t, dgb::coin::u256> pinned = {
        {24155941, hex256("000000000000000000000000000000000000000000000000112f074a5ffbf380")},
        {24155942, hex256("0000000000000000000000000000000000000000000000001176fbbb1ebb0380")},
        {24155943, hex256("000000000000000000000000000000000000000000000000119acaf559909380")},
        {24156028, hex256("0000000000000000000000000000000000000000000000000c6aae8a115def80")},
        {24156029, hex256("0000000000000000000000000000000000000000000000000c7c31a495d9ee00")},
    };
    dgb::coin::u256 sum;
    int derived = 0, matched = 0;
    for (std::size_t i = 1; i < kN; ++i) {
        // Nearest-first from the parent (block i - 1).
        const std::size_t depth = i;
        const auto at = [depth](std::size_t k) -> MsHeader {
            const FixtureHeader& f = kFixture[depth - 1 - k];
            return MsHeader{static_cast<int32_t>(f.version), f.bits, f.time};
        };
        const auto p = multialgo_block_proof(at, depth, MultiShieldV4Params{});
        if (!p) {
            EXPECT_LT(i, kMinWindow) << "no proof with a full window at " << kFixture[i].height;
            continue;
        }
        ++derived;
        sum += *p;
        // A header of any algo: the same proof for its parent.
        if (auto it = pinned.find(kFixture[i].height); it != pinned.end()) {
            EXPECT_TRUE(*p == it->second) << "proof at " << kFixture[i].height;
            ++matched;
        }
    }
    EXPECT_EQ(derived, 89);
    EXPECT_EQ(matched, 5);
    EXPECT_TRUE(sum == hex256("0000000000000000000000000000000000000000000000057ceb8c87b05a5780"))
        << "the 89 proofs' sum";
}

// 6. Against digibyted: the proof of each header equals digibyted's
//    chainwork(h) - chainwork(h - 1) (GetBlockProof), over 240 consecutive
//    real testnet26 headers (testnet_headers.hpp; the chainwork read from
//    the LAN testnet26 node). testnet26's V4 params, explicit here (the live
//    --testnet is another chain and runs own-target credit): the max
//    timespan 750 * (100 + nMaxAdjustUpV4) / 100 = 810 (v9.26.7
//    chainparams.cpp testnet), no ODO initialTarget (powLimit), no
//    min-difficulty blocks; the five active algos from 501. Every header
//    with a full window below it: its nBits are the V4 next bits too.
namespace {
uint32_t tn_le32(const std::string& hex, std::size_t at)
{
    uint32_t v = 0;
    for (int b = 3; b >= 0; --b)
        v = (v << 8) | static_cast<uint32_t>(std::stoul(hex.substr((at + b) * 2, 2), nullptr, 16));
    return v;
}
} // namespace

TEST(MultiShieldV4Kat, BlockProofMatchesDigibytedChainwork)
{
    using c2pool::dgb::multialgo_block_proof;
    const auto& chain = dgb_test::kTestnetChain;
    const auto& cw = dgb_test::kTestnetChainwork;
    ASSERT_EQ(chain.size(), 240u);
    ASSERT_EQ(cw.size(), 241u);
    ASSERT_EQ(dgb_test::kTestnetChainworkBase + 1, dgb_test::kTestnetChainBase);
    std::vector<MsHeader> hdr;
    for (const auto& h : chain)
        hdr.push_back(MsHeader{static_cast<int32_t>(tn_le32(h, 0)), tn_le32(h, 72), int64_t(tn_le32(h, 68))});
    MultiShieldV4Params tn26;
    tn26.max_actual_timespan = 810;
    tn26.odo_initial_bits = 0x1e0fffffu;
    int proofs = 0, bits = 0;
    for (std::size_t i = kMinWindow; i < chain.size(); ++i) {
        const std::size_t depth = i;   // the parent is chain[i - 1]
        const auto at = [&hdr, depth](std::size_t k) -> MsHeader { return hdr[depth - 1 - k]; };
        const auto p = multialgo_block_proof(at, depth, tn26);
        ASSERT_TRUE(p.has_value()) << i;
        const auto delta = c2pool::dgb::work_detail::sub(hex256(cw[i + 1].c_str()), hex256(cw[i].c_str()));
        EXPECT_TRUE(*p == delta) << "GetBlockProof at " << dgb_test::kTestnetChainBase + i;
        ++proofs;
        const auto next = multishield_v4_next_bits(at, depth, tn26, dgb_block_algo(hdr[i].n_version));
        EXPECT_EQ(next, std::optional<uint32_t>(hdr[i].n_bits)) << "V4 at " << dgb_test::kTestnetChainBase + i;
        ++bits;
    }
    EXPECT_EQ(proofs, 179);
    EXPECT_EQ(bits, 179);
}

// ── The mainnet checkpoint (dgb_checkpoint.hpp): this fixture's 150 headers ──
// The table is the fixture's window: heights, nVersion, nTime, nBits; the ids
// chain through the parent links, to the literal last id.
TEST(DgbCheckpoint, TheTableIsTheMainnetWindow)
{
    using c2pool::dgb::kMainnetCheckpoint;
    using c2pool::dgb::kMainnetCheckpointSize;
    ASSERT_EQ(kMainnetCheckpointSize, kN);
    ASSERT_EQ(kMainnetCheckpointSize, 150u);
    EXPECT_EQ(kMainnetCheckpoint[0].height, 24'155'880u);
    EXPECT_EQ(kMainnetCheckpoint[kN - 1].height, 24'156'029u);
    for (std::size_t i = 0; i < kN; ++i) {
        EXPECT_EQ(kMainnetCheckpoint[i].height, kFixture[i].height) << i;
        EXPECT_EQ(kMainnetCheckpoint[i].version, kFixture[i].version) << i;
        EXPECT_EQ(int64_t(kMainnetCheckpoint[i].time), kFixture[i].time) << i;
        EXPECT_EQ(kMainnetCheckpoint[i].bits, kFixture[i].bits) << i;
    }
    const auto samples = c2pool::dgb::mainnet_checkpoint_samples();
    ASSERT_EQ(samples.size(), kN);
    EXPECT_TRUE(samples[0].prev_hash ==
                c2pool::dgb::checkpoint_hash("4278950e90d1a8b6c91718680c3180457c1b759273633e60818e2a083e71f2d6"));
    for (std::size_t i = 0; i < kN; ++i) {
        EXPECT_FALSE(samples[i].block_hash.is_zero()) << i;
        if (i > 0)
            EXPECT_TRUE(samples[i].prev_hash == samples[i - 1].block_hash) << i;
    }
    EXPECT_TRUE(samples.back().block_hash ==
                c2pool::dgb::checkpoint_hash("14c9d52bab160d1ff2c51bb9841634fb0182f6ce8084325ea356285e70605965"));
    // The id's byte order: the display hex's last byte is the id's first.
    EXPECT_EQ(samples.back().block_hash.limb[0] & 0xffu, 0x65u);
    EXPECT_EQ(samples.back().block_hash.limb[3] >> 56, 0x14u);
    EXPECT_TRUE(c2pool::dgb::checkpoint_hash("zz").is_zero());
}

// The V4 golden through the seeded chain: for every fixture block with a
// full window below it, a chain seeded with the headers before it gives the
// block's own nBits for its algo (89/89).
TEST(DgbCheckpoint, TheV4GoldenThroughTheSeededChain)
{
    const auto samples = c2pool::dgb::mainnet_checkpoint_samples();
    int checked = 0;
    for (std::size_t i = kMinWindow; i < kN; ++i) {
        c2pool::dgb::HeaderChain hc;
        ASSERT_TRUE(hc.seed_trusted(std::vector<c2pool::dgb::HeaderSample>(samples.begin(), samples.begin() + i),
                                    24'155'880u));
        EXPECT_EQ(hc.next_bits(dgb_block_algo(samples[i].n_version)), std::optional<uint32_t>(samples[i].n_bits))
            << kFixture[i].height;
        ++checked;
    }
    EXPECT_EQ(checked, 89);
}

// The chain on the checkpoint: its tip the checkpoint, every rule on the
// first synced header (a full V4 window and median): its nBits must be the
// V4 next bits (others refused), its time above the median, a GROESTL or
// unknown header refused (bad-algo); credited the multi-algo proof.
TEST(DgbCheckpoint, TheFirstSyncedHeaderIsFullyChecked)
{
    using c2pool::dgb::HeaderChain;
    using c2pool::dgb::HeaderSample;
    using c2pool::dgb::IngestResult;
    HeaderChain hc;
    ASSERT_TRUE(c2pool::dgb::seed_mainnet_checkpoint(hc));
    EXPECT_EQ(hc.tip_height(), std::optional<uint32_t>(24'156'029u));
    EXPECT_EQ(hc.trusted_height(), std::optional<uint32_t>(24'156'029u));
    EXPECT_EQ(hc.next_block_height(), 24'156'030u);
    ASSERT_TRUE(hc.tip_hash().has_value());
    EXPECT_TRUE(*hc.tip_hash() ==
                c2pool::dgb::checkpoint_hash("14c9d52bab160d1ff2c51bb9841634fb0182f6ce8084325ea356285e70605965"));
    EXPECT_FALSE(hc.seed_trusted(c2pool::dgb::mainnet_checkpoint_samples(), 1u)) << "only an empty chain";
    for (const dgb::coin::DgbAlgo a : c2pool::dgb::kActiveAlgos)
        EXPECT_TRUE(hc.next_bits(a).has_value()) << static_cast<int>(a);

    const auto bits = hc.next_bits(dgb::coin::DgbAlgo::SCRYPT);
    ASSERT_TRUE(bits.has_value());
    const auto next = [&](int32_t version, uint32_t nbits, int64_t t) {
        HeaderSample s;
        s.n_version = version;
        s.n_time = t;
        s.n_bits = nbits;
        s.target = compact_to_target(nbits);
        s.prev_hash = *hc.tip_hash();
        s.block_hash = compact_to_target(0x1d00ffffu);   // any id
        return s;
    };
    const int64_t mtp = hc.median_time_past();
    const int32_t scrypt = 0x20000002;   // BIP9 top bits | ALGO_SCRYPT
    EXPECT_EQ(hc.validate_and_append(next(scrypt, *bits + 1, mtp + 30)), IngestResult::REJECTED) << "bad-diffbits";
    EXPECT_EQ(hc.validate_and_append(next(scrypt, *bits, mtp)), IngestResult::REJECTED) << "time-too-old";
    EXPECT_EQ(hc.validate_and_append(next(0x20000402, 0x1b0404cbu, mtp + 30)), IngestResult::REJECTED)
        << "GROESTL after 23,808,000: bad-algo";
    EXPECT_EQ(hc.validate_and_append(next(0x20000a02, *bits, mtp + 30)), IngestResult::REJECTED) << "unknown algo";
    EXPECT_EQ(hc.size(), kN);
    const HeaderSample ok = next(scrypt, *bits, mtp + 30);
    const auto proof = hc.credit_on(kN - 1, {}, ok);
    EXPECT_EQ(hc.validate_and_append(ok), IngestResult::VALIDATED_SCRYPT);
    EXPECT_EQ(hc.bits_unchecked(), 0u);
    EXPECT_TRUE(hc.work_after(kN - 1) == proof);
    EXPECT_FALSE(proof == c2pool::dgb::header_work(ok.target)) << "the multi-algo proof, not its own target's work";
}
