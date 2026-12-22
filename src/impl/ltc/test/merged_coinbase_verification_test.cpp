// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Merged-mining coinbase verification (rides share_test).
//
// A share's merged block header commits, through its coinbase merkle link, to
// a merged coinbase; share_check rebuilds that coinbase from the merged PPLNS
// weights at the share's previous share and checks it (share_check.hpp,
// "Merged-mining coinbase verification").
//
//   [1]  the split equals p2pool-merged-v36@b91879d data.py :270-366 on
//        vectors from a port of it (narrow and wide weights, the 1-satoshi
//        floor, a dust payee, a value a double split rounds up);
//   [2]  the 1-satoshi floor takes the satoshi from the largest amount, of
//        two equal ones the larger script;
//   [3]  the on-chain DOGE coinbases of 6454700, 6463962 and 6482529 (a
//        COMBINED-donation builder) re-serialize to their txids;
//   [4]  mint == verify: the coinbase MergedMiningManager::build_pplns_coinbase_hex
//        mints from the provider's payouts is byte for byte the SINGLE form
//        the check rebuilds, and passes (narrow, wide, floor, folded entries);
//   [5]  the COMBINED form passes, a SINGLE entry then paid as a miner;
//   [6]  a coinbase that moves a satoshi between payees, pays an outside
//        script, or pays its donation to a third script does not pass;
//   [7]  the scriptSig is the share's (Step 3b), else the canonical one;
//   [8]  the header chain id (nVersion >> 16): DOGE 0x62, always rebuilt; a
//        chain counted unverifiable when it has a witness commitment or is
//        not in the aux chain table, whatever the node merge-mines;
//   [9]  the unmarked commitment shape: none in the scriptSigs c2pool builds
//        (heights at the 1-4 byte BIP34 boundaries, 2000 state roots), found
//        at p = 0 and p = 20, not at p = 21;
//   [10] merged_payout_hash_problem: a null claim where one is expected is
//        "missing";
//   [11] verify_merged_coinbase_commitment on a share over a share chain:
//        the minted coinbase passes; moved satoshi and chain id are refused;
//        a merged marker without info and the unmarked shape are refused for
//        a 3601 share and not checked for a V36 one (p2pool data.py
//        :428-430); in log-only mode each is counted by peer IP and accepted;
//        below REAL_CHAIN_LENGTH nothing is rebuilt; a merged block of an
//        unverifiable chain is counted and not rebuilt;
//   [12] share_check binds merged_payout_hash through the helper and the
//        mode, and the node logs a log-only mode at startup;
//   [13] C2POOL_MERGED_COINBASE_CHECK: exactly "log" is log-only, any other
//        value or none enforces;
//   [14] the summary line: due at the first merged block rebuilt and every
//        1000th, the same in both modes, with the process-wide counters; a
//        merged block rebuilt and matched is counted, once per share; a
//        mismatch or a throw accepted in log-only mode is not;
//   [15] a window holding a V36 share with no DOGE address of its own is not
//        rebuilt (counted unverifiable_tier15), whether or not this node's
//        Tier 1.5 table holds its miner; the count reads the share alone (a
//        V36 share with a weight key, not a 3601 one) and covers exactly the
//        window's REAL_CHAIN_LENGTH shares;
//   [16] a throw from the V36-weight query, the count or the weights is
//        counted and judged like a mismatch: accepted in log-only mode,
//        refused enforced;
//   [17] a window without V36 weight carries no merged payouts and checks
//        no merged block (the header, the aux root);
//   [18] the by-peer and by-tag counts hold at most 256 keys, then "|other|";
//   [19] the share check reads the weights without the [DOGE-PPLNS]
//        breakdown.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <boost/log/core.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>

#include <btclibs/util/strencodings.h>
#include <c2pool/merged/merged_donation.hpp>
#include <c2pool/merged/merged_mining.hpp>
#include <core/donation.hpp>
#include <core/hash.hpp>
#include <core/uint256.hpp>
#include <impl/ltc/config_pool.hpp>
#include <impl/ltc/params.hpp>
#include <impl/ltc/share.hpp>
#include <impl/ltc/share_check.hpp>
#include <impl/ltc/share_tracker.hpp>

#ifndef C2POOL_IMPL_DIR
#error "C2POOL_IMPL_DIR must point at src/impl (share_test target_compile_definitions)"
#endif

namespace {

using Bytes = std::vector<unsigned char>;
using Payees = std::vector<std::pair<Bytes, uint64_t>>;
using Tracker = ltc::ShareTracker;

const Bytes& single() { return ltc::merged_single_donation_script(); }
const Bytes& combined() { return ltc::merged_combined_donation_script(); }

std::string hex(const Bytes& b) { return HexStr(std::span<const unsigned char>(b.data(), b.size())); }

Bytes p2pkh(unsigned char fill)
{
    Bytes s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

Bytes p2sh(unsigned char fill)
{
    Bytes s{0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x87);
    return s;
}

uint288 u288(const char* hexv)
{
    uint288 v;
    v.SetHex(hexv);
    return v;
}

// Weights as ShareTracker::get_merged_payout_weights gives them: the
// resolved scripts by script, `unconvertible` counted in the total only.
ltc::MergedPayoutWeights weights(const std::vector<std::pair<Bytes, uint288>>& miners, const uint288& donation,
                                 const uint288& unconvertible = uint288())
{
    ltc::MergedPayoutWeights w;
    std::map<Bytes, uint288> by;
    for (const auto& [s, x] : miners) {
        by[s] = by[s] + x;
        w.accepted_total = w.accepted_total + x;
    }
    for (const auto& [s, x] : by)
        w.resolved.emplace_back(s, x);
    w.donation_weight = donation;
    w.total_weight = w.accepted_total + donation + unconvertible;
    return w;
}

uint256 txid(const Bytes& tx) { return Hash(std::span<const unsigned char>(tx.data(), tx.size())); }

// sha256d(left || right): one merkle step, computed here, not by the check.
uint256 merkle_step(const uint256& left, const uint256& right)
{
    Bytes cat(left.data(), left.data() + left.size());
    cat.insert(cat.end(), right.data(), right.data() + right.size());
    return Hash(std::span<const unsigned char>(cat.data(), cat.size()));
}

// An 80-byte merged block header for chain `chain_id` whose merkle root is
// `root`.
Bytes header(uint32_t chain_id, const uint256& root, uint32_t nonce = 7)
{
    Bytes h;
    auto u32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) h.push_back(static_cast<unsigned char>(v >> (8 * i))); };
    u32((chain_id << 16) | 0x104);
    h.insert(h.end(), 32, 0xab);
    h.insert(h.end(), root.data(), root.data() + root.size());
    u32(1700000000);
    u32(0x1a01e7c8);
    u32(nonce);
    return h;
}

// The merged coinbase info of a share whose merged block has `coinbase` as
// its coinbase (one more transaction in the block: the merkle link has one
// branch).
ltc::MergedCoinbaseEntry entry_for(const Bytes& coinbase, uint64_t value, uint32_t height, const Bytes& script_sig,
                                   uint32_t chain_id = 98, uint32_t header_chain_id = 98)
{
    uint256 other;
    other.SetHex("5555555555555555555555555555555555555555555555555555555555555555");
    ltc::MergedCoinbaseEntry e;
    e.m_chain_id = chain_id;
    e.m_coinbase_value = value;
    e.m_block_height = height;
    e.m_block_header.m_data = header(header_chain_id, merkle_step(txid(coinbase), other));
    e.m_coinbase_merkle_link.m_branch = {other};
    e.m_coinbase_merkle_link.m_index = 0;
    e.m_coinbase_script.m_data = script_sig;
    return e;
}

// The minted coinbase of `w`: the provider's payouts (main_ltc.cpp
// merged_weights: merged_payout_outputs with merged_donation_script()) built
// by build_pplns_coinbase_hex.
Bytes mint(const ltc::MergedPayoutWeights& w, uint64_t value, int height)
{
    const auto payouts = Tracker::merged_payout_outputs(w, value, c2pool::merged::merged_donation_script());
    return ParseHex(c2pool::merged::MergedMiningManager::build_pplns_coinbase_hex(height, payouts, uint256()));
}

// The scriptSig of a serialized coinbase (one input, at offset 41).
Bytes script_sig_of(const Bytes& tx)
{
    const std::size_t len = tx.at(41);
    return Bytes(tx.begin() + 42, tx.begin() + 42 + len);
}

struct ParsedCoinbase {
    Bytes sig;
    std::vector<std::pair<Bytes, uint64_t>> outs;   // (script, amount), in order
};

uint64_t read_varint(const Bytes& b, std::size_t& p)
{
    const unsigned char c = b.at(p++);
    if (c < 0xfd) return c;
    uint64_t v = 0;
    const int n = c == 0xfd ? 2 : c == 0xfe ? 4 : 8;
    for (int i = 0; i < n; ++i) v |= static_cast<uint64_t>(b.at(p++)) << (8 * i);
    return v;
}

ParsedCoinbase parse_coinbase(const Bytes& tx)
{
    ParsedCoinbase out;
    std::size_t p = 4;
    EXPECT_EQ(read_varint(tx, p), 1u);
    p += 36;
    const uint64_t sl = read_varint(tx, p);
    out.sig.assign(tx.begin() + p, tx.begin() + p + sl);
    p += sl + 4;
    const uint64_t n = read_varint(tx, p);
    for (uint64_t i = 0; i < n; ++i) {
        uint64_t v = 0;
        for (int k = 0; k < 8; ++k) v |= static_cast<uint64_t>(tx.at(p++)) << (8 * k);
        const uint64_t l = read_varint(tx, p);
        out.outs.emplace_back(Bytes(tx.begin() + p, tx.begin() + p + l), v);
        p += l;
    }
    EXPECT_EQ(p + 4, tx.size());
    return out;
}

std::string read_text(const std::string& path)
{
    std::ifstream in(path);
    EXPECT_TRUE(in.good()) << "cannot open " << path;
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Narrow weights with every key form, and a donation weight.
ltc::MergedPayoutWeights narrow()
{
    return weights({{p2pkh(0x11), uint288(1234567)}, {p2pkh(0x22), uint288(7654321)}, {p2sh(0x33), uint288(1000003)}},
                   uint288(99991), uint288(500009));
}

// Weights above 2^64 (the uint288 path; a double split differs here).
ltc::MergedPayoutWeights wide()
{
    return weights({{p2pkh(0x44), u288("100000000000000003039")},
                    {p2pkh(0x55), u288("180000000000000000309")},
                    {p2sh(0x66), u288("400000000000000001")}},
                   u288("8000000000000000003"));
}

// Weights where a double split pays the whole value to the largest payee
// and the integer one leaves a satoshi to the donation.
ltc::MergedPayoutWeights rounding()
{
    return weights({{p2pkh(0x88), u288("3add65a4946d15b17dd256")}, {p2pkh(0x99), u288("3fd117c")}}, u288("2212"));
}

} // namespace

// [1]
TEST(MergedCoinbaseVerification, TheSplitIsTheOraclesOnPortedVectors)
{
    struct V {
        const char* name;
        ltc::MergedPayoutWeights w;
        uint64_t value;
        Payees payees;
        uint64_t donation;
    };
    const std::vector<V> vectors = {
        {"narrow", narrow(), 1000000000000ull,
         {{p2pkh(0x11), 123653686289ull}, {p2pkh(0x22), 766653415886ull}, {p2sh(0x33), 100159859489ull}},
         9533038336ull},
        {"wide", wide(), 1000761269095ull,
         {{p2pkh(0x44), 395210003684ull}, {p2pkh(0x55), 592815005526ull}, {p2sh(0x66), 385947269ull}},
         12350312616ull},
        {"floor", weights({{p2pkh(0x77), uint288(5)}}, uint288()), 1000000000000ull,
         {{p2pkh(0x77), 999999999999ull}}, 1},
        {"dust", weights({{p2pkh(0x01), uint288(1)}, {p2pkh(0x02), uint288(1000000000000ull)}}, uint288(7), uint288(3)),
         999999999ull, {{p2pkh(0x02), 999999998ull}}, 1},
        {"rounding", rounding(), 6446403105245ull, {{p2pkh(0x88), 6446403105244ull}}, 1},
    };
    for (const auto& v : vectors) {
        const auto got = ltc::canonical_merged_payees<Tracker>(v.w, v.value, combined(), {});
        EXPECT_EQ(got.payees, v.payees) << v.name;
        EXPECT_EQ(got.donation, v.donation) << v.name;
        uint64_t sum = got.donation;
        for (const auto& [s, a] : got.payees) sum += a;
        EXPECT_EQ(sum, v.value) << v.name << ": the outputs pay the whole value";
    }
}

// [2]
TEST(MergedCoinbaseVerification, TheFloorSatoshiComesFromTheLargerScriptOfTwoEqualAmounts)
{
    const auto w = weights({{p2pkh(0x21), uint288(1000)}, {p2pkh(0x12), uint288(1000)}}, uint288());
    const auto got = ltc::canonical_merged_payees<Tracker>(w, 2000000000ull, combined(), {});
    ASSERT_EQ(got.payees.size(), 2u);
    EXPECT_EQ(got.payees[0], std::make_pair(p2pkh(0x12), uint64_t{1000000000}));
    EXPECT_EQ(got.payees[1], std::make_pair(p2pkh(0x21), uint64_t{999999999}));
    EXPECT_EQ(got.donation, 1u);
}

// [3]
TEST(MergedCoinbaseVerification, OnChainCombinedDonationCoinbasesReserializeToTheirTxids)
{
    struct Block { uint32_t height; const char* txid; const char* hex; };
    const Block blocks[] = {
        {6454700, "3d37c612ef717a2a5935c23c883ce1b18a16fd3675feb921e682838091027827",
         "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0c03ac7d622f63"
         "32706f6f6c2fffffffff06677b3900000000001976a9144204c0e586513101cb7f36b14f2c88e9a48b41ef88acdbf3ac"
         "cbe60000001976a91475fd4116ec87e39623e837e1d952d770f0df5c0888ac9716ec5b000000001976a914a4cff053f1"
         "3b16b99afa3cc7a4c3de18e386f22d88acfcf05aa6010000001976a914b608e183e6ffa82635c74d8050294ad67dba01"
         "3988ac0000000000000000166a145032506f6f6c206d6572676564206d696e696e677f02740d0000000017a9148c6272"
         "621d89e8fa526dd86acff60c7136be8e858700000000"
        },
        {6463962, "4e0a5c6de7cb8e8f8aebd97cce9a4776e81118d7b219234a984362a037d6c6a2",
         "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0c03daa1622f63"
         "32706f6f6c2fffffffff075d9e032a000000001976a91423279bb62e8807b064d92e1d5d6c2fc647b1e76088ac61590a"
         "07000000001976a9143be76b7d924cbe197b97f91e7ae9a1316cd8370988ac4922d070e60000001976a91475fd4116ec"
         "87e39623e837e1d952d770f0df5c0888ac0f383c14000000001976a914a4cff053f13b16b99afa3cc7a4c3de18e386f2"
         "2d88ac20dae1e3010000001976a914b608e183e6ffa82635c74d8050294ad67dba013988ac0000000000000000166a14"
         "5032506f6f6c206d6572676564206d696e696e67f568073c0000000017a9148c6272621d89e8fa526dd86acff60c7136"
         "be8e858700000000"
        },
        {6482529, "8db1d0d3346ed89893fd502ab265517e4f470eb79e6b6301b963f5ae4eb3710e",
         "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0c0361ea622f63"
         "32706f6f6c2fffffffff05a9d64e3a000000001976a91423279bb62e8807b064d92e1d5d6c2fc647b1e76088ac803940"
         "e7e60000001976a91475fd4116ec87e39623e837e1d952d770f0df5c0888accf02a13d020000001976a914b608e183e6"
         "ffa82635c74d8050294ad67dba013988ac0000000000000000166a145032506f6f6c206d6572676564206d696e696e67"
         "a84d3a3c0000000017a9148c6272621d89e8fa526dd86acff60c7136be8e858700000000"
        },
    };
    for (const auto& b : blocks) {
        const Bytes tx = ParseHex(b.hex);
        ASSERT_EQ(txid(tx).GetHex(), b.txid) << b.height;
        const auto parsed = parse_coinbase(tx);
        ASSERT_GE(parsed.outs.size(), 3u) << b.height;
        const auto& op_return = parsed.outs[parsed.outs.size() - 2];
        const auto& donation = parsed.outs.back();
        EXPECT_EQ(hex(op_return.first), "6a145032506f6f6c206d6572676564206d696e696e67") << b.height;
        EXPECT_EQ(op_return.second, 0u);
        EXPECT_EQ(donation.first, combined()) << b.height;
        Payees payees(parsed.outs.begin(), parsed.outs.end() - 2);
        Payees sorted = payees;
        std::sort(sorted.begin(), sorted.end());
        EXPECT_EQ(payees, sorted) << b.height << ": payees ascending by script";
        EXPECT_EQ(ltc::canonical_merged_coinbase_tx(parsed.sig, payees, donation.second, combined()), tx) << b.height;
    }
}

// [4]
TEST(MergedCoinbaseVerification, TheMintedCoinbaseIsTheSingleFormTheCheckRebuilds)
{
    struct C { const char* name; ltc::MergedPayoutWeights w; uint64_t value; };
    const std::vector<C> cases = {
        {"narrow", narrow(), 1000000000000ull},
        {"wide", wide(), 1000761269095ull},
        {"floor", weights({{p2pkh(0x77), uint288(5)}}, uint288()), 1000000000000ull},
        {"rounding", rounding(), 6446403105245ull},
        {"folded entries",
         weights({{p2pkh(0x11), uint288(4000)}, {combined(), uint288(3000)}, {single(), uint288(2000)}}, uint288(500)),
         1000013082187ull},
    };
    for (const auto& c : cases) {
        const Bytes minted = mint(c.w, c.value, 6482600);
        ASSERT_FALSE(minted.empty()) << c.name;
        const Bytes sig = script_sig_of(minted);
        const auto split = ltc::canonical_merged_payees<Tracker>(c.w, c.value, single(), {combined()});
        EXPECT_EQ(ltc::canonical_merged_coinbase_tx(sig, split.payees, split.donation, single()), minted) << c.name;
        EXPECT_EQ(ltc::merged_coinbase_problem<Tracker>(c.w, entry_for(minted, c.value, 6482600, sig)), "") << c.name;
    }
}

// [5]
TEST(MergedCoinbaseVerification, TheCombinedFormPassesWithASingleEntryPaidAsAMiner)
{
    const auto w = weights({{p2pkh(0x11), uint288(4000)}, {combined(), uint288(3000)}, {single(), uint288(2000)}},
                           uint288(500));
    const uint64_t value = 1000013082187ull;
    // The .10/.16 builder: the split with COMBINED as the donation, COMBINED
    // entries folded into it, the SINGLE entry an ordinary output.
    Payees payees;
    uint64_t donation = 0;
    for (const auto& [s, a] : Tracker::merged_payout_outputs(w, value, combined())) {
        if (s == combined()) donation += a;
        else payees.emplace_back(s, a);
    }
    ASSERT_EQ(payees.size(), 2u);
    const Bytes sig = ParseHex("03ac7d622f6332706f6f6c2f");
    const Bytes tx = ltc::canonical_merged_coinbase_tx(sig, payees, donation, combined());
    EXPECT_EQ(ltc::merged_coinbase_problem<Tracker>(w, entry_for(tx, value, 6454700, sig)), "");
}

// [6]
TEST(MergedCoinbaseVerification, ACoinbaseOtherThanThePplnsOneDoesNotPass)
{
    const auto w = narrow();
    const uint64_t value = 1000000000000ull;
    const Bytes minted = mint(w, value, 6482600);
    const Bytes sig = script_sig_of(minted);
    const auto split = ltc::canonical_merged_payees<Tracker>(w, value, single(), {combined()});
    ASSERT_EQ(split.payees.size(), 3u);

    auto moved = split.payees;
    moved[0].second -= 1;
    moved[1].second += 1;
    EXPECT_NE(ltc::merged_coinbase_problem<Tracker>(
                  w, entry_for(ltc::canonical_merged_coinbase_tx(sig, moved, split.donation, single()), value, 6482600, sig)),
              "")
        << "one satoshi moved between payees";

    auto outside = split.payees;
    outside[2].first = p2pkh(0xee);
    std::sort(outside.begin(), outside.end());
    EXPECT_NE(ltc::merged_coinbase_problem<Tracker>(
                  w, entry_for(ltc::canonical_merged_coinbase_tx(sig, outside, split.donation, single()), value, 6482600, sig)),
              "")
        << "a payee's amount paid to an outside script";

    EXPECT_NE(ltc::merged_coinbase_problem<Tracker>(
                  w, entry_for(ltc::canonical_merged_coinbase_tx(sig, split.payees, split.donation, p2pkh(0xee)), value,
                               6482600, sig)),
              "")
        << "the donation paid to a third script";

    EXPECT_NE(ltc::merged_coinbase_problem<Tracker>(w, entry_for(minted, value + 1, 6482600, sig)), "")
        << "a coinbase value other than the one split";
}

// [7]
TEST(MergedCoinbaseVerification, TheScriptSigIsTheSharesElseTheCanonicalOne)
{
    const auto w = narrow();
    const uint64_t value = 1000000000000ull;
    const Bytes minted = mint(w, value, 6482600);
    const Bytes sig = script_sig_of(minted);
    EXPECT_EQ(hex(sig), "03a8ea622f6332706f6f6c2f");
    Bytes other = sig;
    other.back() = '!';
    EXPECT_NE(ltc::merged_coinbase_problem<Tracker>(w, entry_for(minted, value, 6482600, other)), "");

    // No scriptSig in the share: the canonical height push + "/P2Pool v36/".
    const Bytes canonical = ltc::canonical_merged_script_sig(6482600);
    EXPECT_EQ(hex(canonical), "03a8ea622f5032506f6f6c207633362f");
    const auto split = ltc::canonical_merged_payees<Tracker>(w, value, single(), {combined()});
    const Bytes tx = ltc::canonical_merged_coinbase_tx(canonical, split.payees, split.donation, single());
    EXPECT_EQ(ltc::merged_coinbase_problem<Tracker>(w, entry_for(tx, value, 6482600, Bytes{})), "");
    EXPECT_EQ(hex(ltc::merged_height_push(16)), "60");
    EXPECT_EQ(hex(ltc::merged_height_push(17)), "0111");
    EXPECT_EQ(hex(ltc::merged_height_push(128)), "028000");
}

// [8]
TEST(MergedCoinbaseVerification, ChainIdsAndTheUnverifiableCount)
{
    uint256 root;
    EXPECT_EQ(ltc::merged_header_chain_id(header(98, root)), 0x62u);
    EXPECT_EQ(ltc::merged_header_chain_id(header(8224, root)), 8224u);
    EXPECT_EQ(ltc::DOGE_AUX_CHAIN_ID, 98u);
    EXPECT_FALSE(ltc::merged_chain_has_witness_commitment(98));
    EXPECT_TRUE(ltc::merged_chain_has_witness_commitment(16)) << "BELLS";
    EXPECT_TRUE(ltc::merged_chain_is_known(98));
    EXPECT_TRUE(ltc::merged_chain_is_known(63)) << "PEP";
    EXPECT_TRUE(ltc::merged_chain_is_known(8225)) << "JKC testnet";
    EXPECT_FALSE(ltc::merged_chain_is_known(0x7777));
    // (chain, witness commitment, in the aux chain table)
    EXPECT_FALSE(ltc::merged_coinbase_unverifiable(98, true, false)) << "DOGE is always rebuilt";
    EXPECT_FALSE(ltc::merged_coinbase_unverifiable(98, false, true));
    EXPECT_TRUE(ltc::merged_coinbase_unverifiable(16, true, true)) << "the rebuild writes no witness commitment";
    EXPECT_FALSE(ltc::merged_coinbase_unverifiable(63, false, true)) << "a table chain without one";
    EXPECT_TRUE(ltc::merged_coinbase_unverifiable(0x7777, false, false)) << "not in the table";
}

// [9]
TEST(MergedCoinbaseVerification, TheUnmarkedCommitmentShape)
{
    // The scriptSig c2pool builds without merged mining (web_server.cpp
    // build_job_coinbase, the same at .10/.16/.17+/master): BIP34 height,
    // push "/c2pool/", THE state root (32 bytes).
    const uint32_t heights[] = {1, 16, 17, 127, 128, 32767, 32768, 8388607, 8388608, 2950000, 0x7fffffff};
    const std::string tag = "/c2pool/";
    uint64_t hits = 0, built = 0;
    for (uint32_t h : heights) {
        for (uint32_t i = 0; i < 2000; ++i) {
            Bytes sig = ltc::merged_height_push(h);
            sig.push_back(static_cast<unsigned char>(tag.size()));
            sig.insert(sig.end(), tag.begin(), tag.end());
            const uint32_t seed[2] = {h, i};
            const uint256 root = Hash(std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(seed), sizeof(seed)));
            sig.insert(sig.end(), root.data(), root.data() + root.size());
            ++built;
            hits += ltc::coinbase_may_hold_unmarked_merged_commitment(sig) ? 1 : 0;
        }
    }
    EXPECT_EQ(built, 22000u);
    EXPECT_EQ(hits, 0u);

    // A root, size 1, nonce: at p = 0 and p = 20 a merged chain takes it.
    Bytes at0(32, 0xcd);
    for (unsigned char b : {0x01, 0x00, 0x00, 0x00, 0x09, 0x09, 0x09, 0x09}) at0.push_back(b);
    EXPECT_TRUE(ltc::coinbase_may_hold_unmarked_merged_commitment(at0));
    Bytes at20 = ParseHex("03a8ea622f6332706f6f6c2f0102030405060708");
    ASSERT_EQ(at20.size(), 20u);
    at20.insert(at20.end(), at0.begin(), at0.end());
    EXPECT_TRUE(ltc::coinbase_may_hold_unmarked_merged_commitment(at20));
    Bytes size8 = at20;
    size8[20 + 32] = 0x08;
    EXPECT_TRUE(ltc::coinbase_may_hold_unmarked_merged_commitment(size8)) << "size 8, a tree of three levels";
    Bytes at21 = at20;
    at21.insert(at21.begin() + 20, 0x00);
    // The size field sits at 53..56 now; at p <= 20 no power of two.
    EXPECT_FALSE(ltc::coinbase_may_hold_unmarked_merged_commitment(at21)) << "past the first 20 bytes";
    Bytes three = at20;
    three[20 + 32] = 0x03;
    EXPECT_FALSE(ltc::coinbase_may_hold_unmarked_merged_commitment(three)) << "size 3 is no tree size";
}

// [10]
TEST(MergedCoinbaseVerification, ANullPayoutHashClaimIsMissing)
{
    uint256 a, b;
    a.SetHex("01");
    b.SetHex("02");
    EXPECT_EQ(ltc::merged_payout_hash_problem(uint256(), a), "missing");
    EXPECT_EQ(ltc::merged_payout_hash_problem(a, a), "");
    EXPECT_EQ(ltc::merged_payout_hash_problem(b, a), "mismatch");
    EXPECT_EQ(ltc::merged_payout_hash_problem(uint256(), uint256()), "");
    EXPECT_EQ(ltc::merged_payout_hash_problem(a, uint256()), "") << "nothing expected";
}

// [11]
namespace {

uint256 hx(uint64_t n)
{
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%llx", static_cast<unsigned long long>(n));
    std::string t(buf);
    uint256 v;
    v.SetHex(std::string(64 - t.size(), '0') + t);
    return v;
}

using S = ltc::MergedMiningShare;
using S3601 = ltc::MergedMiningShareV3601;

// A share on `prev`; by default it names its own DOGE address (Tier 1).
template <typename T = S>
T* make_share(uint64_t id, const uint256& prev, bool doge_address = true)
{
    auto* sh = new T();
    sh->m_hash = hx(id);
    sh->m_prev_hash = prev;
    sh->m_desired_version = 36;
    sh->m_bits = 0x1e0fffff;
    sh->m_max_bits = 0x1e0fffff;
    sh->m_timestamp = 1700000000 + static_cast<uint32_t>(id);
    sh->m_donation = 50;
    sh->m_pubkey_hash.SetHex(std::string(38, '0') + std::to_string(id % 5 + 1) + "1");
    sh->m_hash_link.m_state.m_data.assign(32, 0x4c);
    sh->m_hash_link.m_length = 64;
    if (doge_address) {
        ltc::MergedAddressEntry a;
        a.m_chain_id = 98;
        a.m_script.m_data = p2pkh(static_cast<unsigned char>(0xd0 + id % 5));
        sh->m_merged_addresses.push_back(a);
    }
    return sh;
}

// Boost.Log sink capture (as in auto_ratchet_blocked_by_test.cpp).
class LogCapture
{
public:
    LogCapture() : stream_(boost::make_shared<std::ostringstream>())
    {
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(stream_);
        backend->auto_flush(true);
        sink_ = boost::make_shared<sink_t>(backend);
        boost::log::core::get()->add_sink(sink_);
    }
    ~LogCapture() { boost::log::core::get()->remove_sink(sink_); }
    std::string str() const { return stream_->str(); }
    void clear() { stream_->str(std::string()); }

private:
    using sink_t = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    boost::shared_ptr<std::ostringstream> stream_;
    boost::shared_ptr<sink_t> sink_;
};

// [16] The tracker, throwing at one of the reads the check makes.
struct ThrowingWeights
{
    enum class At { V36_WEIGHT, COUNT, WEIGHTS };
    Tracker& t;
    decltype(std::declval<Tracker&>().chain)& chain;
    At at;
    ThrowingWeights(Tracker& x, At a) : t(x), chain(x.chain), at(a) {}
    auto get_v36_merged_weights(const uint256& start, int32_t n, const uint288& desired)
    {
        if (at == At::V36_WEIGHT)
            throw std::runtime_error("weights unavailable");
        return t.get_v36_merged_weights(start, n, desired);
    }
    uint64_t count_merged_node_local_keys(const uint256& best, uint32_t chain_id)
    {
        if (at == At::COUNT)
            throw std::runtime_error("weights unavailable");
        return t.count_merged_node_local_keys(best, chain_id);
    }
    ltc::MergedPayoutWeights get_merged_payout_weights(const uint256& best, uint32_t chain_id, bool log_breakdown)
    {
        if (at == At::WEIGHTS)
            throw std::runtime_error("weights unavailable");
        return t.get_merged_payout_weights(best, chain_id, log_breakdown);
    }
    template <typename... A>
    static auto merged_payouts_from_weights(A&&... a)
    {
        return Tracker::merged_payouts_from_weights(std::forward<A>(a)...);
    }
};

class MergedShareCheck : public ::testing::Test {
protected:
    void SetUp() override
    {
        was_testnet_ = ltc::PoolConfig::is_testnet;
        ltc::PoolConfig::is_testnet = true;   // REAL_CHAIN_LENGTH 400
        ltc::set_merged_coinbase_check_mode(ltc::MergedCoinbaseCheckMode::ENFORCE);
        uint256 prev;
        for (uint64_t i = 1; i <= 405; ++i) {
            ltc::ShareType st;
            st = make_share(0x1000 + i, prev);
            prev = hx(0x1000 + i);
            tracker_.add(st);
            if (i == 300) shallow_ = prev;
        }
        tip_ = prev;
    }
    void TearDown() override
    {
        ltc::set_merged_coinbase_check_mode(ltc::MergedCoinbaseCheckMode::ENFORCE);
        ltc::PoolConfig::is_testnet = was_testnet_;
    }

    // A share on `prev` carrying `e` (when given), its coinbase committing to
    // e's block with the merged mining marker.
    template <typename T = S>
    std::unique_ptr<T> share_on(const uint256& prev, uint64_t id, const ltc::MergedCoinbaseEntry* e,
                                Bytes coinbase = {})
    {
        std::unique_ptr<T> x(make_share<T>(id, prev));
        x->peer_addr = NetService("203.0.113.7", 9326);
        if (e) {
            x->m_merged_coinbase_info.push_back(*e);
            const auto& h = e->m_block_header.m_data;
            const uint256 bh = Hash(std::span<const unsigned char>(h.data(), 80));
            coinbase = ParseHex("03a8ea62");   // height push, then the 44-byte mm_data push
            coinbase.push_back(0x2c);
            for (unsigned char b : {0xfa, 0xbe, 0x6d, 0x6d}) coinbase.push_back(b);
            for (int i = 31; i >= 0; --i) coinbase.push_back(bh.data()[i]);
            for (unsigned char b : {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}) coinbase.push_back(b);
            const std::string tag = "/c2pool/";
            coinbase.push_back(static_cast<unsigned char>(tag.size()));
            coinbase.insert(coinbase.end(), tag.begin(), tag.end());
        }
        x->m_coinbase.m_data = coinbase;
        return x;
    }

    template <typename T>
    std::string verify(const T& x) { return ltc::verify_merged_coinbase_commitment(x, tracker_, params_); }

    // A new multiple of 5 << 32 for each call: added to a share id it gives a
    // new share hash (each share is counted once per process) and keeps id % 5
    // and the 32-bit timestamp.
    static uint64_t salt()
    {
        static uint64_t n = 0;
        return ++n * (5ull << 32);
    }

    // A share on `prev` added to the tracker; its hash.
    uint256 add_on(const uint256& prev, uint64_t id, bool doge_address = true)
    {
        ltc::ShareType st;
        st = make_share(id, prev, doge_address);
        tracker_.add(st);
        return hx(id);
    }

    // The coinbase minted on `prev` with a satoshi moved between two payees.
    ltc::MergedCoinbaseEntry moved_on(const uint256& prev, uint64_t value, uint32_t chain_id = 98,
                                      uint32_t header_chain = 98)
    {
        Bytes minted;
        minted_entry(prev, value, &minted);
        const Bytes sig = script_sig_of(minted);
        auto split = ltc::canonical_merged_payees<Tracker>(tracker_.get_merged_payout_weights(prev, 98), value,
                                                           single(), {combined()});
        split.payees[0].second -= 1;
        split.payees[1].second += 1;
        return entry_for(ltc::canonical_merged_coinbase_tx(sig, split.payees, split.donation, single()), value,
                         6482600, sig, chain_id, header_chain);
    }

    // The coinbase this node would mint on `prev`, and its info.
    ltc::MergedCoinbaseEntry minted_entry(const uint256& prev, uint64_t value, Bytes* tx_out = nullptr)
    {
        const auto w = tracker_.get_merged_payout_weights(prev, 98);
        const Bytes tx = mint(w, value, 6482600);
        if (tx_out) *tx_out = tx;
        return entry_for(tx, value, 6482600, script_sig_of(tx));
    }

    Tracker tracker_;
    core::CoinParams params_ = ltc::make_coin_params(true);
    uint256 tip_, shallow_;
    bool was_testnet_{false};
};

} // namespace

TEST_F(MergedShareCheck, TheMintedCoinbasePassesAndOthersAreRefused)
{
    ASSERT_GE(tracker_.chain.get_height(tip_), 400);
    const uint64_t value = 1000013082187ull;
    Bytes minted;
    const auto e = minted_entry(tip_, value, &minted);
    EXPECT_EQ(verify(*share_on(tip_, 0xa001, &e)), "");
    EXPECT_FALSE(tracker_.get_merged_payout_weights(tip_, 98).resolved.empty());

    // One satoshi moved between the first two payees.
    const auto w = tracker_.get_merged_payout_weights(tip_, 98);
    auto split = ltc::canonical_merged_payees<Tracker>(w, value, single(), {combined()});
    ASSERT_GE(split.payees.size(), 2u);
    split.payees[0].second -= 1;
    split.payees[1].second += 1;
    const Bytes sig = script_sig_of(minted);
    const auto moved = entry_for(ltc::canonical_merged_coinbase_tx(sig, split.payees, split.donation, single()), value,
                                 6482600, sig);
    EXPECT_NE(verify(*share_on(tip_, 0xa002, &moved)), "");

    // The DOGE block claimed for another chain.
    auto other_chain = entry_for(minted, value, 6482600, sig, /*chain_id=*/16, /*header=*/98);
    EXPECT_NE(verify(*share_on(tip_, 0xa003, &other_chain)), "");

    // No merged info: for a 3601 share the marker, or the unmarked shape, is
    // refused; a V36 share is not checked (p2pool data.py :428-430).
    Bytes marked = ParseHex("03a8ea622cfabe6d6d");
    marked.insert(marked.end(), 40, 0x00);
    EXPECT_NE(verify(*share_on<S3601>(tip_, 0xa004, nullptr, marked)), "");
    Bytes unmarked = ParseHex("03a8ea62");
    unmarked.insert(unmarked.end(), 32, 0xcd);
    for (unsigned char b : {0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}) unmarked.push_back(b);
    EXPECT_NE(verify(*share_on<S3601>(tip_, 0xa005, nullptr, unmarked)), "");
    EXPECT_EQ(verify(*share_on<S3601>(tip_, 0xa006, nullptr, ParseHex("03a8ea62082f6332706f6f6c2f"))), "");
    EXPECT_EQ(verify(*share_on(tip_, 0xa007, nullptr, marked)), "") << "V36";
    EXPECT_EQ(verify(*share_on(tip_, 0xa008, nullptr, unmarked)), "") << "V36";
}

TEST_F(MergedShareCheck, LogOnlyCountsByPeerAndAccepts)
{
    const uint64_t value = 1000013082187ull;
    Bytes minted;
    minted_entry(tip_, value, &minted);
    const Bytes sig = script_sig_of(minted);
    const auto w = tracker_.get_merged_payout_weights(tip_, 98);
    auto split = ltc::canonical_merged_payees<Tracker>(w, value, single(), {combined()});
    ASSERT_GE(split.payees.size(), 2u);
    split.payees[0].second -= 1;
    split.payees[1].second += 1;
    const auto moved = entry_for(ltc::canonical_merged_coinbase_tx(sig, split.payees, split.donation, single()), value,
                                 6482600, sig);

    // Each share is counted once per process: new hashes on every run
    // (--gtest_repeat). The salt keeps id % 5 and the 32-bit timestamp.
    static uint64_t run = 0;
    const uint64_t salt = ++run * (5ull << 32);
    auto& st = ltc::merged_coinbase_check_stats();
    const uint64_t before = st.would_refuse.load();
    uint64_t peer_before = 0;
    {
        std::lock_guard<std::mutex> lk(st.mu);
        peer_before = st.would_refuse_by_peer["203.0.113.7"];
    }
    const uint64_t verified = st.verified.load();
    ltc::set_merged_coinbase_check_mode(ltc::MergedCoinbaseCheckMode::LOG_ONLY);
    EXPECT_EQ(verify(*share_on(tip_, 0xb001 + salt, &moved)), "") << "accepted in log-only mode";
    EXPECT_EQ(st.verified.load(), verified) << "a mismatch is not verified";
    Bytes marked = ParseHex("03a8ea622cfabe6d6d");
    marked.insert(marked.end(), 40, 0x00);
    EXPECT_EQ(verify(*share_on<S3601>(tip_, 0xb002 + salt, nullptr, marked)), "");
    EXPECT_EQ(st.would_refuse.load(), before + 2);
    {
        std::lock_guard<std::mutex> lk(st.mu);
        EXPECT_EQ(st.would_refuse_by_peer["203.0.113.7"], peer_before + 2);
    }
    ltc::set_merged_coinbase_check_mode(ltc::MergedCoinbaseCheckMode::ENFORCE);
    EXPECT_NE(verify(*share_on(tip_, 0xb003 + salt, &moved)), "") << "refused again once enforced";
}

// [14] A merged block rebuilt and matched is counted (the summary line's
// verified=).
TEST_F(MergedShareCheck, ARebuiltMergedBlockIsCounted)
{
    const uint64_t value = 1000013082187ull;
    Bytes minted;
    const auto e = minted_entry(tip_, value, &minted);
    auto& st = ltc::merged_coinbase_check_stats();
    const uint64_t before = st.verified.load();
    const auto x = share_on(tip_, 0xd001 + salt(), &e);
    EXPECT_EQ(verify(*x), "");
    EXPECT_EQ(verify(*x), "") << "checked again";
    EXPECT_EQ(st.verified.load(), before + 1) << "counted once per share";
}

TEST_F(MergedShareCheck, BelowRealChainLengthNothingIsRebuilt)
{
    ASSERT_LT(tracker_.chain.get_height(shallow_), 400);
    const uint64_t value = 1000013082187ull;
    Bytes minted;
    minted_entry(shallow_, value, &minted);
    const Bytes sig = script_sig_of(minted);
    Payees wrong{{p2pkh(0xee), value - 1}};
    const auto e = entry_for(ltc::canonical_merged_coinbase_tx(sig, wrong, 1, single()), value, 6482600, sig);
    EXPECT_EQ(verify(*share_on(shallow_, 0xc001, &e)), "") << "the depth gate (p2pool data.py :465)";
    EXPECT_NE(verify(*share_on(tip_, 0xc002, &e)), "") << "the same coinbase at depth";
}

// [12]
TEST(MergedCoinbaseVerification, ShareCheckBindsThePayoutHashAndTheNodeLogsTheMode)
{
    const std::string sc = read_text(std::string(C2POOL_IMPL_DIR) + "/ltc/share_check.hpp");
    EXPECT_NE(sc.find("merged_payout_hash_problem(share.m_merged_payout_hash, expected_hash)"), std::string::npos);
    EXPECT_NE(sc.find("merged_coinbase_verdict(\"merged_payout_hash missing\", share)"), std::string::npos);
    EXPECT_NE(sc.find("merged_coinbase_problem<TrackerType>(w, info)"), std::string::npos);
    const std::string main_ltc = read_text(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp");
    EXPECT_NE(main_ltc.find("merged coinbase rules: LOG-ONLY"), std::string::npos);
}

// [13] The mode the environment names (read once, at the first check).
TEST(MergedCoinbaseVerification, TheEnvironmentNamesTheMode)
{
    using ltc::MergedCoinbaseCheckMode;
    EXPECT_EQ(ltc::merged_coinbase_check_mode_of("log"), MergedCoinbaseCheckMode::LOG_ONLY);
    for (const char* v : {static_cast<const char*>(nullptr), "", "LOG", "Log", "log ", " log", "logonly", "enforce",
                          "0", "1"}) {
        SCOPED_TRACE(v ? v : "(unset)");
        EXPECT_EQ(ltc::merged_coinbase_check_mode_of(v), MergedCoinbaseCheckMode::ENFORCE);
    }
}

// [14] The summary line is due at the first merged block rebuilt, then at
// every MERGED_COINBASE_SUMMARY_EVERY-th (1000).
TEST(MergedCoinbaseVerification, TheSummaryLineIsDueAtTheFirstAndEveryThousandth)
{
    EXPECT_EQ(ltc::MERGED_COINBASE_SUMMARY_EVERY, 1000u);
    for (uint64_t n : {1ull, 1000ull, 2000ull, 1000000ull})
        EXPECT_TRUE(ltc::merged_coinbase_summary_due(n)) << n;
    for (uint64_t n : {2ull, 3ull, 999ull, 1001ull, 1999ull, 2001ull})
        EXPECT_FALSE(ltc::merged_coinbase_summary_due(n)) << n;
}

// [14] The same line in both modes: the mode, then the process-wide counters.
TEST(MergedCoinbaseVerification, TheSummaryLineNamesTheModeAndTheCounters)
{
    const auto& st = ltc::merged_coinbase_check_stats();
    const auto counters = [&] {
        return " verified=" + std::to_string(st.verified.load()) + " unverifiable="
             + std::to_string(st.unverifiable.load()) + " unverifiable_tier15="
             + std::to_string(st.unverifiable_tier15.load()) + " errors=" + std::to_string(st.rebuild_errors.load())
             + " would_refuse=" + std::to_string(st.would_refuse.load()) + " refused=" + std::to_string(st.refused.load());
    };
    const auto was = ltc::merged_coinbase_check_mode();
    ltc::set_merged_coinbase_check_mode(ltc::MergedCoinbaseCheckMode::LOG_ONLY);
    EXPECT_EQ(ltc::merged_coinbase_summary_line(), "[MERGED-CB] mode=log-only" + counters());
    ltc::set_merged_coinbase_check_mode(ltc::MergedCoinbaseCheckMode::ENFORCE);
    EXPECT_EQ(ltc::merged_coinbase_summary_line(), "[MERGED-CB] mode=enforce" + counters());
    ltc::set_merged_coinbase_check_mode(was);
}

// [11] A merged block of an unverifiable chain is counted and not rebuilt.
TEST_F(MergedShareCheck, AMergedBlockOfAnUnverifiableChainIsNotRebuilt)
{
    const uint64_t value = 1000013082187ull;
    auto& st = ltc::merged_coinbase_check_stats();
    const uint64_t before = st.unverifiable.load();
    const auto unknown = moved_on(tip_, value, 0x7777, 0x7777);
    const auto bells = moved_on(tip_, value, 16, 16);
    EXPECT_EQ(verify(*share_on(tip_, 0xe401 + salt(), &unknown)), "") << "not in the aux chain table";
    EXPECT_EQ(verify(*share_on(tip_, 0xe402 + salt(), &bells)), "") << "a witness commitment";
    EXPECT_EQ(st.unverifiable.load(), before + 2);
    const auto doge = moved_on(tip_, value);
    EXPECT_NE(verify(*share_on(tip_, 0xe403, &doge)), "") << "DOGE is rebuilt";
}

// [15] Whether a share's key may come from the Tier 1.5 table: from the share
// alone.
TEST(MergedCoinbaseVerification, AKeyMayBeNodeLocalOnlyForAV36ShareWithoutItsOwnAddress)
{
    std::unique_ptr<S> own(make_share(0xe001, uint256()));
    std::unique_ptr<S> none(make_share(0xe002, uint256(), false));
    std::unique_ptr<S> other(make_share(0xe003, uint256(), false));
    ltc::MergedAddressEntry a;
    a.m_chain_id = 16;
    a.m_script.m_data = p2pkh(0x11);
    other->m_merged_addresses.push_back(a);
    std::unique_ptr<S> v35(make_share(0xe004, uint256(), false));
    v35->m_desired_version = 35;
    std::unique_ptr<S3601> f(make_share<S3601>(0xe005, uint256(), false));
    std::unique_ptr<S> empty_script(make_share(0xe006, uint256(), false));
    ltc::MergedAddressEntry b;
    b.m_chain_id = 98;   // an entry for the chain with no script: keyed by Tier 1
    empty_script->m_merged_addresses.push_back(b);
    EXPECT_FALSE(Tracker::merged_key_may_be_node_local(own.get(), 98));
    EXPECT_TRUE(Tracker::merged_key_may_be_node_local(none.get(), 98));
    EXPECT_TRUE(Tracker::merged_key_may_be_node_local(other.get(), 98)) << "an address for another chain only";
    EXPECT_FALSE(Tracker::merged_key_may_be_node_local(other.get(), 16));
    EXPECT_FALSE(Tracker::merged_key_may_be_node_local(v35.get(), 98)) << "no weight below 36";
    EXPECT_FALSE(Tracker::merged_key_may_be_node_local(f.get(), 98)) << "3601: its own parent script";
    EXPECT_FALSE(Tracker::merged_key_may_be_node_local(empty_script.get(), 98)) << "an entry with no script";
}

// [15] A window holding a V36 share with no DOGE address of its own is not
// rebuilt, whether or not this node's table holds the share's miner.
TEST_F(MergedShareCheck, AWindowWithANodeLocalKeyIsNotRebuilt)
{
    const uint64_t value = 1000013082187ull;
    // The miner of 0xe101 names its address in the fixture's shares (the
    // table holds it); the miner of 0xe102 never does.
    const uint256 known = add_on(tip_, 0xe101, false);
    {
        auto* fresh = make_share(0xe102, tip_, false);
        fresh->m_pubkey_hash.SetHex(std::string(38, '0') + "77");
        ltc::ShareType st;
        st = fresh;
        tracker_.add(st);
    }
    const uint256 fresh = hx(0xe102);
    EXPECT_EQ(tracker_.count_merged_node_local_keys(tip_, 98), 0u);
    EXPECT_EQ(tracker_.count_merged_node_local_keys(known, 98), 1u);
    EXPECT_EQ(tracker_.count_merged_node_local_keys(fresh, 98), 1u);

    auto& st = ltc::merged_coinbase_check_stats();
    const uint64_t tier15 = st.unverifiable_tier15.load(), verified = st.verified.load();
    const auto on_known = moved_on(known, value);
    const auto on_fresh = moved_on(fresh, value);
    EXPECT_EQ(verify(*share_on(known, 0xe111 + salt(), &on_known)), "") << "the table holds the miner";
    EXPECT_EQ(verify(*share_on(fresh, 0xe112 + salt(), &on_fresh)), "") << "the table lacks the miner";
    EXPECT_EQ(st.unverifiable_tier15.load(), tier15 + 2);
    EXPECT_EQ(st.verified.load(), verified);
    const auto on_tip = moved_on(tip_, value);
    EXPECT_NE(verify(*share_on(tip_, 0xe113, &on_tip)), "") << "a window without one is rebuilt";
}

// [15] The count covers exactly the window's REAL_CHAIN_LENGTH (400) shares,
// per chain.
TEST_F(MergedShareCheck, TheNodeLocalCountCoversExactlyTheWindow)
{
    uint256 prev = add_on(tip_, 0xf000, false);
    for (uint64_t i = 1; i <= 399; ++i)
        prev = add_on(prev, 0xf000 + i);
    EXPECT_EQ(tracker_.count_merged_node_local_keys(prev, 98), 1u) << "its last share";
    EXPECT_EQ(tracker_.count_merged_node_local_keys(prev, 16), 400u) << "no share names a chain-16 address";
    const uint256 next = add_on(prev, 0xf000 + 400);
    EXPECT_EQ(tracker_.count_merged_node_local_keys(next, 98), 0u) << "out of the window";
}

// [16] A throw from the weights is counted, accepted in log-only mode and
// refused enforced.
TEST_F(MergedShareCheck, AThrowIsCountedAndAcceptedInLogOnlyMode)
{
    const auto e = minted_entry(tip_, 1000013082187ull);
    auto& st = ltc::merged_coinbase_check_stats();
    using At = ThrowingWeights::At;
    for (At at : {At::V36_WEIGHT, At::COUNT, At::WEIGHTS}) {
        SCOPED_TRACE(static_cast<int>(at));
        ThrowingWeights tw(tracker_, at);
        const uint64_t errors = st.rebuild_errors.load(), would = st.would_refuse.load(),
                       verified = st.verified.load();
        ltc::set_merged_coinbase_check_mode(ltc::MergedCoinbaseCheckMode::LOG_ONLY);
        EXPECT_EQ(ltc::verify_merged_coinbase_commitment(*share_on(tip_, 0xe201 + salt(), &e), tw, params_), "");
        EXPECT_EQ(st.rebuild_errors.load(), errors + 1);
        EXPECT_EQ(st.would_refuse.load(), would + 1);
        EXPECT_EQ(st.verified.load(), verified) << "a throw is not verified";
        ltc::set_merged_coinbase_check_mode(ltc::MergedCoinbaseCheckMode::ENFORCE);
        EXPECT_EQ(ltc::verify_merged_coinbase_commitment(*share_on(tip_, 0xe202 + salt(), &e), tw, params_),
                  "merged coinbase rebuild: weights unavailable");
        EXPECT_EQ(st.rebuild_errors.load(), errors + 2);
    }
}

// [17] A window without V36 weight checks no merged block: a merged block
// hash other than the aux root passes there and is refused at a V36 window.
TEST_F(MergedShareCheck, AWindowWithoutV36WeightChecksNoMergedBlock)
{
    uint256 prev;
    for (uint64_t i = 1; i <= 405; ++i) {
        auto* sh = make_share(0x9000 + i, prev, false);
        sh->m_desired_version = 35;
        ltc::ShareType st;
        st = sh;
        tracker_.add(st);
        prev = hx(0x9000 + i);
    }
    const auto e = minted_entry(tip_, 1000013082187ull);
    auto off_root = [&](const uint256& on, uint64_t id) {
        auto x = share_on(on, id, &e);
        x->m_coinbase.m_data[9] ^= 0x01;   // a byte of the aux merkle root
        return x;
    };
    EXPECT_EQ(verify(*off_root(prev, 0x9a01)), "");
    EXPECT_NE(verify(*off_root(tip_, 0x9a02)).find("aux_merkle_root"), std::string::npos);
}

// [18] The by-peer and by-tag counts are bounded.
TEST(MergedCoinbaseVerification, ThePeerAndTagCountsAreBounded)
{
    EXPECT_EQ(ltc::MERGED_COINBASE_STATS_MAX_KEYS, 256u);
    std::map<std::string, uint64_t> m;
    for (int i = 0; i < 300; ++i)
        ltc::merged_coinbase_count_bounded(m, "k" + std::to_string(i));
    EXPECT_EQ(m.size(), 257u);
    EXPECT_EQ(m["|other|"], 44u);
    EXPECT_EQ(ltc::merged_coinbase_count_bounded(m, "k0"), 2u) << "a key it holds still counts";
}

// [19] The share check reads the weights without the [DOGE-PPLNS] breakdown
// (logged otherwise once per new height).
TEST_F(MergedShareCheck, TheShareCheckReadsTheWeightsQuietly)
{
    const auto e = minted_entry(tip_, 1000013082187ull);
    struct Loud {
        bool was = boost::log::core::get()->get_logging_enabled();
        Loud() { boost::log::core::get()->set_logging_enabled(true); }
        ~Loud() { boost::log::core::get()->set_logging_enabled(was); }
    } loud;
    LogCapture cap;
    tracker_.get_merged_payout_weights(hx(0x1000 + 301), 98);
    cap.clear();
    tracker_.get_merged_payout_weights(hx(0x1000 + 302), 98);
    ASSERT_NE(cap.str().find("[DOGE-PPLNS]"), std::string::npos) << "logged at a new height otherwise";
    cap.clear();
    EXPECT_EQ(verify(*share_on(tip_, 0xe301, &e)), "");
    EXPECT_EQ(cap.str().find("[DOGE-PPLNS]"), std::string::npos);
}
