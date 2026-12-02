// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Transaction finality in the BTC block template (Core BlockAssembler:
// IsFinalTx at the block's height and its parent's median time past, BIP113;
// ConnectBlock's BIP68 SequenceLocks, CSV being active on every BTC network),
// through core/coin/tx_finality.hpp:
//   [1] nLockTime: a height below the block's, a time below the median time
//       past, or every input SEQUENCE_FINAL; else left out.
//   [2] BIP68 on a coin of the UTXO view, at the edges: a height lock of n
//       blocks from the coin's height, a time lock of n x 512 s from the
//       median time past of the block before the coin's; an unknown coin time
//       is not satisfied; the disable flag and version 1 lock nothing.
//   [3] A parent in the template counts at the template's height: a relative
//       lock of 0 on it is satisfied in the same block, one of 1 never (height
//       and time form); the child of a tx left out is left out.
//   [4] With no UTXO view a locking input's height is unknown: left out.
//   [5] TemplateBuilder builds for the next block (the tip's height + 1, the
//       tip's median time past).
//   [6] A version -1 tx is a version >= 2 one (the version is read as
//       unsigned): its BIP68 locks hold.
//   [7] A time lock's coin time through TemplateBuilder: the median time
//       past of the block before the coin's on the tip's branch, over a full
//       window of known headers (BranchMedianTimes; one that reaches the
//       seeded root, or is deeper than its walk, is unknown: not met).
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/header_chain.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/template_builder.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <core/coin/tx_finality.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace {

using btc::coin::Mempool;
using btc::coin::MutableTransaction;
using btc::coin::TxIn;
using btc::coin::TxOut;
using btc::coin::compute_txid;
using core::coin::LockTimeCutoff;
using core::coin::SEQUENCE_FINAL;
using core::coin::SEQUENCE_LOCKTIME_DISABLE_FLAG;
using core::coin::SEQUENCE_LOCKTIME_TYPE_FLAG;

constexpr uint32_t H   = 1000;            // the block being built
constexpr int64_t  MTP = 1'700'000'000;   // its parent's median time past
constexpr uint32_t NON_FINAL = 0xfffffffe;

MutableTransaction spend(const uint256& prev, uint32_t index, int32_t version, uint32_t sequence,
                         uint32_t locktime = 0, size_t outputs = 1)
{
    MutableTransaction tx;
    tx.version  = version;
    tx.locktime = locktime;
    TxIn in;
    in.prevout.hash  = prev;
    in.prevout.index = index;
    in.sequence      = sequence;
    tx.vin.push_back(in);
    for (size_t i = 0; i < outputs; ++i) {
        TxOut out;
        out.value = 1000;
        out.scriptPubKey.m_data.assign(22, 0x51);
        tx.vout.push_back(out);
    }
    return tx;
}

uint256 outpoint(unsigned tag)
{
    uint256 h;
    h.SetHex(std::to_string(880000 + tag));
    return h;
}

LockTimeCutoff cutoff(std::map<uint32_t, int64_t> mtps = {})
{
    return LockTimeCutoff{H, MTP, [mtps](uint32_t h) -> std::optional<int64_t> {
                              auto it = mtps.find(h);
                              if (it == mtps.end())
                                  return std::nullopt;
                              return it->second;
                          }};
}

// `n` regtest headers on `chain`'s tip, the block at height k (from the
// seeded root at 0) at time t0 + k x 600.
void mine(btc::coin::HeaderChain& chain, uint32_t n, int64_t t0)
{
    for (uint32_t i = 0; i < n; ++i) {
        const auto tip = chain.tip();
        ASSERT_TRUE(tip.has_value());
        btc::coin::BlockHeaderType h;
        h.m_version = 0x20000000;
        h.m_previous_block = tip->block_hash;
        h.m_timestamp = static_cast<uint32_t>(t0 + static_cast<int64_t>(tip->height + 1) * 600);
        h.m_bits = 0x207fffff;   // regtest powLimit
        h.m_nonce = 0;
        const uint256 limit = btc::coin::target_from_bits(h.m_bits);
        while (!(btc::coin::block_hash(h) <= limit))
            ++h.m_nonce;
        ASSERT_TRUE(chain.add_header(h));
    }
}

struct Rig {
    core::coin::UTXOViewCache view{nullptr};
    Mempool                   pool;

    explicit Rig(bool with_view = true)
    {
        if (with_view)
            pool.set_utxo(&view);
    }

    // A confirmed coin at `height`.
    uint256 coin_at(unsigned tag, uint32_t height)
    {
        const uint256 h = outpoint(tag);
        core::coin::Coin c;
        c.value = 100'000;
        c.scriptPubKey.m_data.assign(22, 0x51);
        c.height = height;
        view.add_coin(core::coin::Outpoint(h, 0), c);
        return h;
    }

    uint256 add(const MutableTransaction& tx)
    {
        EXPECT_TRUE(pool.add_tx(tx));
        pool.set_tx_fee(compute_txid(tx), 10'000);
        return compute_txid(tx);
    }

    std::set<uint256> selected(std::optional<LockTimeCutoff> cut)
    {
        std::set<uint256> out;
        for (const auto& s : pool.get_sorted_txs_with_fees(4'000'000, 80'000 - 400, cut).first)
            out.insert(compute_txid(s.tx));
        return out;
    }
};

}  // namespace

// [1]
TEST(BtcTemplateFinality, LockTimeAtTheBlocksHeightAndMedianTimePast)
{
    Rig r;
    const auto below_h = r.add(spend(r.coin_at(1, 10), 0, 1, NON_FINAL, H - 1));
    const auto at_h    = r.add(spend(r.coin_at(2, 10), 0, 1, NON_FINAL, H));
    const auto at_h_f  = r.add(spend(r.coin_at(3, 10), 0, 1, SEQUENCE_FINAL, H));
    const auto below_t = r.add(spend(r.coin_at(4, 10), 0, 1, NON_FINAL, static_cast<uint32_t>(MTP - 1)));
    const auto at_t    = r.add(spend(r.coin_at(5, 10), 0, 1, NON_FINAL, static_cast<uint32_t>(MTP)));
    const auto zero    = r.add(spend(r.coin_at(6, 10), 0, 1, NON_FINAL, 0));
    const auto sel = r.selected(cutoff());
    EXPECT_EQ(sel.count(below_h), 1u);
    EXPECT_EQ(sel.count(at_h), 0u) << "nLockTime at the block's height";
    EXPECT_EQ(sel.count(at_h_f), 1u) << "every input SEQUENCE_FINAL";
    EXPECT_EQ(sel.count(below_t), 1u);
    EXPECT_EQ(sel.count(at_t), 0u) << "nLockTime at the median time past";
    EXPECT_EQ(sel.count(zero), 1u);
    // No block given (a caller with no template): nothing is checked.
    EXPECT_EQ(r.selected(std::nullopt).size(), 6u);
}

// [2]
TEST(BtcTemplateFinality, Bip68HeightAndTimeLocksAtTheirEdges)
{
    Rig r;
    // Height: 10 blocks from the coin's height; the lock is the coin's
    // height + 10 - 1, satisfied below the block's height.
    const auto h_ok  = r.add(spend(r.coin_at(11, H - 10), 0, 2, 10));
    const auto h_out = r.add(spend(r.coin_at(12, H - 9), 0, 2, 10));
    // Time: 2 x 512 s from the median time past of the block before the
    // coin's; the lock is that + 1024 - 1, satisfied below the block's MTP.
    const auto t_ok  = r.add(spend(r.coin_at(13, 900), 0, 2, SEQUENCE_LOCKTIME_TYPE_FLAG | 2));
    const auto t_out = r.add(spend(r.coin_at(14, 901), 0, 2, SEQUENCE_LOCKTIME_TYPE_FLAG | 2));
    const auto t_unk = r.add(spend(r.coin_at(15, 950), 0, 2, SEQUENCE_LOCKTIME_TYPE_FLAG | 2));
    // The disable flag, and version 1: no lock.
    const auto off = r.add(spend(r.coin_at(16, H - 1), 0, 2, SEQUENCE_LOCKTIME_DISABLE_FLAG | 10));
    const auto v1  = r.add(spend(r.coin_at(17, H - 1), 0, 1, 10));
    const auto sel = r.selected(cutoff({{899, MTP - 1024}, {900, MTP - 1023}}));
    EXPECT_EQ(sel.count(h_ok), 1u);
    EXPECT_EQ(sel.count(h_out), 0u) << "the height lock reaches the block's height";
    EXPECT_EQ(sel.count(t_ok), 1u);
    EXPECT_EQ(sel.count(t_out), 0u) << "the time lock reaches the median time past";
    EXPECT_EQ(sel.count(t_unk), 0u) << "the coin time is unknown";
    EXPECT_EQ(sel.count(off), 1u);
    EXPECT_EQ(sel.count(v1), 1u);
}

// [3]
TEST(BtcTemplateFinality, RelativeLocksOnAParentInTheTemplate)
{
    Rig r;
    const auto parent = spend(r.coin_at(21, 500), 0, 1, SEQUENCE_FINAL, 0, /*outputs=*/4);
    const auto p = r.add(parent);
    const auto h0 = r.add(spend(p, 0, 2, 0));
    const auto h1 = r.add(spend(p, 1, 2, 1));
    const auto t0 = r.add(spend(p, 2, 2, SEQUENCE_LOCKTIME_TYPE_FLAG | 0));
    const auto t1 = r.add(spend(p, 3, 2, SEQUENCE_LOCKTIME_TYPE_FLAG | 1));
    const auto grandchild = r.add(spend(h1, 0, 1, SEQUENCE_FINAL));
    const auto sel = r.selected(cutoff());
    EXPECT_EQ(sel.count(p), 1u);
    EXPECT_EQ(sel.count(h0), 1u) << "a height lock of 0 on a parent in the block is met";
    EXPECT_EQ(sel.count(h1), 0u) << "a height lock of 1 on a parent in the block never is";
    EXPECT_EQ(sel.count(t0), 1u) << "a time lock of 0 on a parent in the block is met";
    EXPECT_EQ(sel.count(t1), 0u) << "a time lock of 1 on a parent in the block never is";
    EXPECT_EQ(sel.count(grandchild), 0u) << "the child of a tx left out";
}

// [4]
TEST(BtcTemplateFinality, NoViewLeavesALockingTxOut)
{
    Rig r(/*with_view=*/false);
    const auto locking = r.add(spend(outpoint(31), 0, 2, 1));
    const auto plain   = r.add(spend(outpoint(32), 0, 2, NON_FINAL));
    const auto sel = r.selected(cutoff());
    EXPECT_EQ(sel.count(locking), 0u) << "its coin's height is unknown";
    EXPECT_EQ(sel.count(plain), 1u);
}

// [5]
TEST(BtcTemplateFinality, TheTemplateIsBuiltForTheNextBlock)
{
    // Three regtest headers with fixed times on the seeded root, so the tip's
    // median time past is a time (not a height).
    btc::coin::HeaderChain chain{btc::coin::BTCChainParams::regtest()};
    ASSERT_TRUE(chain.init());
    for (uint32_t i = 0; i < 3; ++i) {
        btc::coin::BlockHeaderType h;
        h.m_version = 0x20000000;
        h.m_previous_block = chain.tip()->block_hash;
        h.m_timestamp = static_cast<uint32_t>(MTP) + i * 600;
        h.m_bits = 0x207fffff;   // regtest powLimit
        h.m_nonce = 0;
        const uint256 limit = btc::coin::target_from_bits(h.m_bits);
        while (!(btc::coin::block_hash(h) <= limit))
            ++h.m_nonce;
        ASSERT_TRUE(chain.add_header(h)) << "header " << i + 1;
    }
    const auto tip = chain.tip();
    ASSERT_TRUE(tip.has_value());
    ASSERT_EQ(tip->height, 3u);
    const uint32_t next = tip->height + 1;
    const int64_t mtp = btc::coin::median_time_past(chain, *tip);
    ASSERT_EQ(mtp, MTP + 600) << "the median of the root's 0 and the three times";
    ASSERT_GT(mtp, core::coin::LOCKTIME_THRESHOLD);

    Rig r(/*with_view=*/false);
    const auto h_in  = r.add(spend(outpoint(41), 0, 1, NON_FINAL, next - 1));
    const auto h_out = r.add(spend(outpoint(42), 0, 1, NON_FINAL, next));
    const auto t_in  = r.add(spend(outpoint(43), 0, 1, NON_FINAL, static_cast<uint32_t>(mtp - 1)));
    const auto t_out = r.add(spend(outpoint(44), 0, 1, NON_FINAL, static_cast<uint32_t>(mtp)));
    auto wd = btc::coin::TemplateBuilder::build_template(chain, r.pool);
    ASSERT_TRUE(wd.has_value());
    std::set<std::string> txids;
    for (const auto& t : wd->m_data.at("transactions"))
        txids.insert(t.at("txid").get<std::string>());
    EXPECT_EQ(txids.count(h_in.GetHex()), 1u);
    EXPECT_EQ(txids.count(h_out.GetHex()), 0u) << "nLockTime at the next block's height";
    EXPECT_EQ(txids.count(t_in.GetHex()), 1u);
    EXPECT_EQ(txids.count(t_out.GetHex()), 0u) << "nLockTime at the tip's median time past";
}

// [6]
TEST(BtcTemplateFinality, AVersionMinusOneTxKeepsItsBip68Locks)
{
    Rig r;
    const auto out = r.add(spend(r.coin_at(18, H - 9), 0, -1, 10));
    const auto in  = r.add(spend(r.coin_at(19, H - 10), 0, -1, 10));
    const auto sel = r.selected(cutoff());
    EXPECT_EQ(sel.count(out), 0u) << "its height lock reaches the block's height";
    EXPECT_EQ(sel.count(in), 1u);
}

// [7]
TEST(BtcTemplateFinality, BranchMedianTimesWalkTheTipsBranch)
{
    btc::coin::HeaderChain chain{btc::coin::BTCChainParams::regtest()};
    ASSERT_TRUE(chain.init());
    mine(chain, 30, MTP);
    const auto tip = chain.tip();
    ASSERT_TRUE(tip.has_value());
    btc::coin::BranchMedianTimes b(chain, *tip);
    EXPECT_EQ(b.at(30), MTP + 25 * 600);   // heights 20..30
    EXPECT_EQ(b.at(20), MTP + 15 * 600);
    EXPECT_EQ(b.at(11), MTP + 6 * 600);    // heights 1..11
    EXPECT_FALSE(b.at(10).has_value()) << "its window reaches the seeded root";
    EXPECT_FALSE(b.at(31).has_value()) << "above the tip";
    btc::coin::BranchMedianTimes capped(chain, *tip, /*max_depth=*/25);
    EXPECT_EQ(capped.at(16), MTP + 11 * 600);   // 25 blocks: heights 6..30
    EXPECT_FALSE(capped.at(15).has_value()) << "deeper than its walk";
}

TEST(BtcTemplateFinality, ATimeLockThroughTheTemplateBuilder)
{
    btc::coin::HeaderChain chain{btc::coin::BTCChainParams::regtest()};
    ASSERT_TRUE(chain.init());
    mine(chain, 30, MTP);   // the tip's median time past: MTP + 25 x 600
    Rig r;
    // A coin at 21: its time is the median time past of block 20,
    // MTP + 15 x 600, 6000 s before the tip's; 11 x 512 = 5632 is met,
    // 12 x 512 = 6144 is not.
    const auto met   = r.add(spend(r.coin_at(51, 21), 0, 2, SEQUENCE_LOCKTIME_TYPE_FLAG | 11));
    const auto unmet = r.add(spend(r.coin_at(52, 21), 0, 2, SEQUENCE_LOCKTIME_TYPE_FLAG | 12));
    // A coin at 5: block 4's window reaches the seeded root, so its time is
    // unknown and even a lock of 512 s is not met.
    const auto rooted = r.add(spend(r.coin_at(53, 5), 0, 2, SEQUENCE_LOCKTIME_TYPE_FLAG | 1));
    auto wd = btc::coin::TemplateBuilder::build_template(chain, r.pool);
    ASSERT_TRUE(wd.has_value());
    std::set<std::string> txids;
    for (const auto& t : wd->m_data.at("transactions"))
        txids.insert(t.at("txid").get<std::string>());
    EXPECT_EQ(txids.count(met.GetHex()), 1u);
    EXPECT_EQ(txids.count(unmet.GetHex()), 0u);
    EXPECT_EQ(txids.count(rooted.GetHex()), 0u);
}
