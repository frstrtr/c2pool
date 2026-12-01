// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The share's payout is the job's.
//
// A stratum job carries the payout its coinbase (its ref_hash) committed,
// fixed when the session built the job (JobSnapshot::has_payout /
// payout_script). BTCWorkSource::mining_submit mints the share with exactly
// that payout, through the same node-fee substitution build_connection_coinbase
// applied (effective_payout_script over the job's payout, prev share and
// extranonce1), on both arms (a share, a won block's share). A job without a
// payout (no per-connection coinbase) keeps the username's. A job whose
// coinbase committed no payout mints no share; its block still goes out.
//
// The tests capture what the mint seam (create_share_fn) is handed.
// Outcome classes are pinned by the targets (won_block_mints_share_test's
// idiom): block_nbits 0x2100ffff is met by every digest, 0x03000001 by none.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/stratum/work_source.hpp>
#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <core/stratum_types.hpp>
#include <core/uint256.hpp>

#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace {

std::vector<unsigned char> p2pkh(unsigned char fill)
{
    std::vector<unsigned char> s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, fill);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

// Base58Check P2PKH addresses of the hash160s 0x11.., 0x22.. (BTC) and
// 0x33.. (Namecoin, version 52).
const char* kAddrA   = "12ZEw5Hcv1hTb6YUQJ69y1V7uhcoDz92PH";
const char* kAddrB   = "147Us9aEq2PvBC5wobBJw1yEpQEbPKzssA";
const char* kNmcAddr = "N1F5zsMqfRBwHpsvUhb37YcGTLFSYzcDJL";

const char* kEN2 = "00000000";
const char* kNT  = "60000000";
const char* kNON = "00000000";

struct Rig {
    btc::coin::BTCChainParams params = btc::coin::BTCChainParams::mainnet();
    btc::coin::HeaderChain    chain{params};
    btc::coin::Mempool        mempool;
    bool                      block_submitted = false;
    int                       mints = 0;
    std::optional<std::vector<unsigned char>> minted;   // the last payout the mint was handed
    std::unique_ptr<btc::stratum::BTCWorkSource> ws;

    Rig()
    {
        EXPECT_TRUE(chain.init());
        ws = std::make_unique<btc::stratum::BTCWorkSource>(
            chain, mempool, /*is_testnet=*/false,
            [this](const std::vector<unsigned char>&, uint32_t) {
                block_submitted = true;
                return true;
            });
        ws->set_create_share_fn(
            [this](const std::vector<unsigned char>&, const std::vector<uint8_t>&,
                   const core::stratum::JobSnapshot&, const std::vector<unsigned char>& payout,
                   const btc::stratum::BTCWorkSource::MergedScripts&) -> uint256 {
                ++mints;
                minted = payout;
                return uint256(uint64_t(0x5157));
            });
    }

    nlohmann::json submit(const std::string& username, const core::stratum::JobSnapshot& job,
                          const std::string& en1 = "00000000")
    {
        return ws->mining_submit(username, "job", en1, kEN2, kNT, kNON, "rid", {}, &job);
    }
};

core::stratum::JobSnapshot job_paying(std::optional<std::vector<unsigned char>> payout, bool won_block,
                                      const uint256& prev_share = uint256())
{
    core::stratum::JobSnapshot j;
    j.coinb1        = "01000000";
    j.coinb2        = "00000000";
    j.gbt_prevhash  = std::string(64, '0');
    j.nbits         = "1e0fffff";
    j.version       = 0x20000000u;
    j.share_bits    = 0x2100ffffu;                          // every digest is a share
    j.block_nbits   = won_block ? "2100ffff" : "03000001";  // every digest / none is a block
    j.subsidy       = 625000000ULL;
    j.segwit_active = false;
    j.prev_share_hash = prev_share;
    if (payout) {
        j.has_payout    = true;
        j.payout_script = *payout;
    }
    return j;
}

}  // namespace

// (a) Logged in as B, submitting on a job built for A: the share pays A.
TEST(BtcMintJobPayout, ShareArmPaysTheJobsPayout)
{
    Rig r;
    auto res = r.submit(kAddrB, job_paying(p2pkh(0x11), /*won_block=*/false));
    ASSERT_TRUE(res.is_boolean() && res.get<bool>());
    ASSERT_TRUE(r.minted.has_value());
    EXPECT_EQ(*r.minted, p2pkh(0x11));
    EXPECT_FALSE(r.block_submitted);
}

// (b) The same on the won-block arm; the block goes out first.
TEST(BtcMintJobPayout, WonBlockArmPaysTheJobsPayout)
{
    Rig r;
    auto res = r.submit(kAddrB, job_paying(p2pkh(0x11), /*won_block=*/true));
    ASSERT_TRUE(res.is_boolean() && res.get<bool>());
    EXPECT_TRUE(r.block_submitted);
    ASSERT_TRUE(r.minted.has_value());
    EXPECT_EQ(*r.minted, p2pkh(0x11));
}

// (c) A login with a merged chain's (Namecoin) address: the job pays the same
// hash160 as P2PKH on BTC, and so does the share.
TEST(BtcMintJobPayout, MergedChainLoginPaysTheJobsPayout)
{
    Rig r;
    auto res = r.submit(kNmcAddr, job_paying(p2pkh(0x33), /*won_block=*/false));
    ASSERT_TRUE(res.is_boolean() && res.get<bool>());
    ASSERT_TRUE(r.minted.has_value());
    EXPECT_EQ(*r.minted, p2pkh(0x33));
}

// (d) A job whose coinbase committed no payout: no share.
TEST(BtcMintJobPayout, EmptyJobPayoutMintsNoShare)
{
    Rig r;
    auto res = r.submit(kAddrB, job_paying(std::vector<unsigned char>{}, /*won_block=*/false));
    ASSERT_TRUE(res.is_boolean() && res.get<bool>());
    EXPECT_EQ(r.mints, 0);
}

// (e) A job without a payout (no per-connection coinbase): the username's.
TEST(BtcMintJobPayout, NoJobPayoutTakesTheUsername)
{
    Rig r;
    auto res = r.submit(kAddrB, job_paying(std::nullopt, /*won_block=*/false));
    ASSERT_TRUE(res.is_boolean() && res.get<bool>());
    ASSERT_TRUE(r.minted.has_value());
    EXPECT_EQ(*r.minted, p2pkh(0x22));
}

// (f) The node fee: the mint's payout is, byte for byte, the effective payout
// build_connection_coinbase committed (its ref_hash_fn's payout argument) for
// the same job payout, prev share and extranonce1, both where the fee roll
// gives the job to the node owner and where it does not.
TEST(BtcMintJobPayout, NodeFeeSubstitutionMatchesTheBuild)
{
    Rig r;
    const auto miner = p2pkh(0x11);
    const auto owner = p2pkh(0x44);
    r.ws->set_node_owner_fee(50.0, owner);
    std::optional<std::vector<unsigned char>> built;
    r.ws->set_ref_hash_fn([&built](const uint256&, const std::vector<unsigned char>&,
                                   const std::vector<unsigned char>& eff_script, uint64_t, uint32_t, uint32_t,
                                   bool, const std::vector<uint256>&, const uint256&,
                                   const std::vector<unsigned char>&,
                                   const btc::stratum::BTCWorkSource::MergedScripts&) {
        built = eff_script;
        core::stratum::RefHashResult rh;
        rh.ref_hash.SetHex("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff");
        return rh;
    });
    uint256 prev;
    prev.SetHex("00000000000000000000000000000000000000000000000000000000000abcde");

    int to_owner = 0, to_miner = 0, compared = 0;
    for (unsigned i = 0; i < 64 && (to_owner < 2 || to_miner < 2); ++i) {
        char en1[9];
        std::snprintf(en1, sizeof en1, "%08x", i * 0x01010101u);
        built.reset();
        const auto cb = r.ws->build_connection_coinbase(prev, en1, miner, {});
        ASSERT_FALSE(cb.coinb1.empty());
        ASSERT_TRUE(built.has_value());
        r.minted.reset();
        r.submit(kAddrB, job_paying(miner, /*won_block=*/false, prev), en1);
        ASSERT_TRUE(r.minted.has_value());
        EXPECT_EQ(*r.minted, *built) << "en1=" << en1;
        ++compared;
        if (*built == owner) ++to_owner;
        else if (*built == miner) ++to_miner;
    }
    EXPECT_GE(to_owner, 1) << "no input where the fee roll gives the job to the node owner";
    EXPECT_GE(to_miner, 1) << "no input where the fee roll keeps the miner";
    EXPECT_EQ(to_owner + to_miner, compared);
}

// (g) A won block on a job whose coinbase committed no payout: the block goes
// to the network; only the share is skipped.
TEST(BtcMintJobPayout, WonBlockWithNoJobPayoutStillGoesOut)
{
    Rig r;
    auto res = r.submit(kAddrB, job_paying(std::vector<unsigned char>{}, /*won_block=*/true));
    ASSERT_TRUE(res.is_boolean() && res.get<bool>());
    EXPECT_TRUE(r.block_submitted);
    EXPECT_EQ(r.mints, 0);
}
