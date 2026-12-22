// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// btc::coin::check_transaction (Core CheckTransaction + the mempool coinbase
// rejection) and its place in Mempool::add_tx: a structurally invalid tx is
// rejected by its Core error name before it is priced or stored.
//
// Each rule is pinned by its exact reason, in Core's order. The BTC bounds:
// MAX_MONEY 21,000,000 BTC (BTC_LIMITS) and MAX_BLOCK_WEIGHT 4,000,000 WU
// (base size * 4). Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/check_transaction.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <array>
#include <cstdint>
#include <ctime>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace btc::coin {
// A tx admission never stores: past check_transaction, as a later insert
// path could.
struct MempoolTestAccess {
    static void force(Mempool& m, const MutableTransaction& tx, uint64_t fee)
    {
        std::lock_guard<std::mutex> lock(m.m_mutex);
        MempoolEntry e;
        e.tx   = tx;
        e.txid = compute_txid(tx);
        compute_tx_weight(tx, e.base_size, e.witness_size, e.weight);
        e.fee        = fee;
        e.fee_known  = true;
        e.time_added = std::time(nullptr);
        m.m_pool[e.txid] = e;
        m.m_time_index.emplace(e.time_added, e.txid);
        m.m_total_bytes += size_t(e.base_size) + e.witness_size;
        m.m_base_bytes  += e.base_size;
        m.m_feerate_index.emplace(m.m_pool[e.txid].feerate(), e.txid);
    }
};
}  // namespace btc::coin

namespace {

using btc::coin::MutableTransaction;
using btc::coin::TxIn;
using btc::coin::TxOut;

constexpr int64_t COIN = 100'000'000LL;
constexpr int64_t MAX_MONEY = 21'000'000LL * COIN;

uint256 h(unsigned v)
{
    uint256 r;
    r.SetHex(std::to_string(v));
    return r;
}

TxIn input(const uint256& hash, uint32_t index)
{
    TxIn in;
    in.prevout.hash  = hash;
    in.prevout.index = index;
    in.sequence      = 0xffffffff;
    return in;
}

TxOut output(int64_t value, size_t script_len = 25)
{
    TxOut out;
    out.value = value;
    out.scriptPubKey.m_data.assign(script_len, 0x51);
    return out;
}

// One input (a confirmed-looking outpoint), one output.
MutableTransaction valid_tx(int64_t value = 50'000)
{
    MutableTransaction tx;
    tx.version  = 2;
    tx.locktime = 0;
    tx.vin.push_back(input(h(0xa1), 0));
    tx.vout.push_back(output(value));
    return tx;
}

MutableTransaction coinbase_tx(size_t scriptsig_len)
{
    MutableTransaction tx;
    tx.version  = 2;
    tx.locktime = 0;
    TxIn in = input(uint256(), 0xffffffffu);
    in.scriptSig.m_data.assign(scriptsig_len, 0x01);
    tx.vin.push_back(in);
    tx.vout.push_back(output(50 * COIN));
    return tx;
}

std::string reason_of(const MutableTransaction& tx)
{
    std::string reason;
    const bool ok = btc::coin::check_transaction(tx, btc::coin::BTC_LIMITS, reason);
    return ok ? std::string("ok") : reason;
}

size_t base_size(const MutableTransaction& tx)
{
    return pack(btc::coin::TX_NO_WITNESS(tx)).size();
}

}  // namespace

TEST(BtcCheckTransaction, BtcLimits)
{
    EXPECT_EQ(btc::coin::BTC_LIMITS.max_money, MAX_MONEY);
    EXPECT_EQ(btc::coin::BTC_LIMITS.coinbase_maturity, 100u);
    EXPECT_EQ(btc::coin::BTC_LIMITS.pegout_maturity, 0u);
    EXPECT_EQ(btc::coin::BTC_MAX_BLOCK_WEIGHT, 4'000'000u);
}

TEST(BtcCheckTransaction, AValidTxPasses)
{
    EXPECT_EQ(reason_of(valid_tx()), "ok");
}

TEST(BtcCheckTransaction, EachRuleNamesItsFault)
{
    {
        auto tx = valid_tx();
        tx.vin.clear();
        EXPECT_EQ(reason_of(tx), "bad-txns-vin-empty");
    }
    {
        auto tx = valid_tx();
        tx.vout.clear();
        EXPECT_EQ(reason_of(tx), "bad-txns-vout-empty");
    }
    {
        auto tx = valid_tx(-1);
        EXPECT_EQ(reason_of(tx), "bad-txns-vout-negative");
    }
    {
        auto tx = valid_tx(MAX_MONEY + 1);
        EXPECT_EQ(reason_of(tx), "bad-txns-vout-toolarge");
        EXPECT_EQ(reason_of(valid_tx(MAX_MONEY)), "ok");
    }
    {
        auto tx = valid_tx(MAX_MONEY / 2 + 1);
        tx.vout.push_back(output(MAX_MONEY / 2 + 1));
        EXPECT_EQ(reason_of(tx), "bad-txns-txouttotal-toolarge");
    }
    {
        auto tx = valid_tx();
        tx.vin.push_back(input(h(0xa1), 0));   // the same outpoint twice
        EXPECT_EQ(reason_of(tx), "bad-txns-inputs-duplicate");
        tx.vin.back().prevout.index = 1;
        EXPECT_EQ(reason_of(tx), "ok");
    }
    {
        EXPECT_EQ(reason_of(coinbase_tx(1)), "bad-cb-length");
        EXPECT_EQ(reason_of(coinbase_tx(101)), "bad-cb-length");
        EXPECT_EQ(reason_of(coinbase_tx(2)), "coinbase");
        EXPECT_EQ(reason_of(coinbase_tx(100)), "coinbase");
    }
    {
        auto tx = valid_tx();
        tx.vin.push_back(input(uint256(), 0xffffffffu));   // a null prevout in a normal tx
        EXPECT_EQ(reason_of(tx), "bad-txns-prevout-null");
    }
}

// The first fault in Core's order is the one named.
TEST(BtcCheckTransaction, CoreOrder)
{
    auto tx = valid_tx(-1);
    tx.vin.push_back(input(h(0xa1), 0));   // also a duplicate input
    EXPECT_EQ(reason_of(tx), "bad-txns-vout-negative");
    tx.vout.clear();
    EXPECT_EQ(reason_of(tx), "bad-txns-vout-empty");
}

// More pairs in Core's order.
TEST(BtcCheckTransaction, CoreOrderPairs)
{
    {   // no input before no output
        auto tx = valid_tx();
        tx.vin.clear();
        tx.vout.clear();
        EXPECT_EQ(reason_of(tx), "bad-txns-vin-empty");
    }
    {   // oversize before a negative output
        auto tx = valid_tx(-1);
        tx.vout[0].scriptPubKey.m_data.assign(1'000'001, 0x51);
        EXPECT_EQ(reason_of(tx), "bad-txns-oversize");
    }
    {   // the outputs in their order: a too-large one, then a negative one
        auto tx = valid_tx(MAX_MONEY + 1);
        tx.vout.push_back(output(-1));
        EXPECT_EQ(reason_of(tx), "bad-txns-vout-toolarge");
        std::swap(tx.vout[0], tx.vout[1]);
        EXPECT_EQ(reason_of(tx), "bad-txns-vout-negative");
    }
    {   // a total too large before a duplicate input
        auto tx = valid_tx(MAX_MONEY / 2 + 1);
        tx.vout.push_back(output(MAX_MONEY / 2 + 1));
        tx.vin.push_back(input(h(0xa1), 0));
        EXPECT_EQ(reason_of(tx), "bad-txns-txouttotal-toolarge");
    }
    {   // a duplicate input before a null prevout: the null prevout twice
        auto tx = valid_tx();
        tx.vin[0] = input(uint256(), 0xffffffffu);
        tx.vin.push_back(input(uint256(), 0xffffffffu));
        EXPECT_EQ(reason_of(tx), "bad-txns-inputs-duplicate");
    }
}

// Valid at each rule's edge: a zero-value output; outputs summing to exactly
// MAX_MONEY; an input spending (0...0, 0), alone or with another input,
// which is neither a coinbase nor a null prevout (its index is not
// 0xffffffff).
TEST(BtcCheckTransaction, TheValidEdgesPass)
{
    const auto zero = valid_tx(0);
    EXPECT_EQ(reason_of(zero), "ok");

    auto sum = valid_tx(MAX_MONEY / 2);
    sum.vin[0] = input(h(0xa2), 0);
    sum.vout.push_back(output(MAX_MONEY / 2));
    EXPECT_EQ(reason_of(sum), "ok");

    auto alone = valid_tx();
    alone.vin[0] = input(uint256(), 0);
    EXPECT_FALSE(btc::coin::is_coinbase(alone));
    EXPECT_EQ(reason_of(alone), "ok");

    auto with_another = valid_tx();
    with_another.vin[0] = input(h(0xa3), 0);
    with_another.vin.push_back(input(uint256(), 1));
    EXPECT_EQ(reason_of(with_another), "ok");

    btc::coin::Mempool pool;
    const std::array<const MutableTransaction*, 4> all{&zero, &sum, &alone, &with_another};
    for (const auto* tx : all)
        EXPECT_TRUE(pool.add_tx(*tx));
    EXPECT_EQ(pool.size(), 4u);
    EXPECT_EQ(pool.refused_structural(), 0u);
}

// Oversize: base size * 4 > 4,000,000, i.e. a base size above 1,000,000 bytes.
TEST(BtcCheckTransaction, OversizeBoundary)
{
    auto tx = valid_tx();
    tx.vout[0].scriptPubKey.m_data.assign(100'000, 0x51);   // past the 3-byte varint range
    const size_t at = base_size(tx);
    tx.vout[0].scriptPubKey.m_data.assign(100'000 + (1'000'000 - at), 0x51);
    ASSERT_EQ(base_size(tx), 1'000'000u);
    EXPECT_EQ(reason_of(tx), "ok");
    tx.vout[0].scriptPubKey.m_data.push_back(0x51);
    ASSERT_EQ(base_size(tx), 1'000'001u);
    EXPECT_EQ(reason_of(tx), "bad-txns-oversize");
}

// add_tx: a structurally invalid tx is neither stored nor selected; a valid
// one is.
TEST(BtcCheckTransaction, MempoolRejectsBeforeStoring)
{
    btc::coin::Mempool pool;
    auto dup = valid_tx(150'000);
    dup.vin.push_back(input(h(0xa1), 0));   // the same outpoint twice
    auto empty_out = valid_tx();
    empty_out.vout.clear();
    auto too_large = valid_tx(MAX_MONEY + 1);

    for (const auto* tx : {&dup, &empty_out, &too_large}) {
        EXPECT_FALSE(pool.add_tx(*tx));
        pool.set_tx_fee(btc::coin::compute_txid(*tx), 10'000);   // a no-op for a tx not stored
        EXPECT_FALSE(pool.contains(btc::coin::compute_txid(*tx)));
    }
    EXPECT_EQ(pool.size(), 0u);
    EXPECT_EQ(pool.refused_structural(), 3u);
    EXPECT_TRUE(pool.get_sorted_txs_with_fees(4'000'000).first.empty());

    const auto ok = valid_tx();
    EXPECT_TRUE(pool.add_tx(ok));
    pool.set_tx_fee(btc::coin::compute_txid(ok), 10'000);
    EXPECT_TRUE(pool.contains(btc::coin::compute_txid(ok)));
    EXPECT_EQ(pool.size(), 1u);
    EXPECT_EQ(pool.get_sorted_txs_with_fees(4'000'000).first.size(), 1u);
}

// The BTC mempool's default bounds are BTC's: an output above 21M BTC is
// rejected (under the LTC bounds, 84M, it was not).
TEST(BtcCheckTransaction, MempoolDefaultsToBtcLimits)
{
    btc::coin::Mempool pool;
    EXPECT_FALSE(pool.add_tx(valid_tx(MAX_MONEY + 1)));
    EXPECT_EQ(pool.size(), 0u);
    EXPECT_EQ(pool.refused_structural(), 1u);
}

// A tx spending one outpoint twice: refused at admission, and kept out of
// every template by the selection itself should it reach the pool another
// way.
TEST(BtcCheckTransaction, ADuplicateInputNeverReachesATemplate)
{
    auto dup = valid_tx(150'000);
    dup.vin.push_back(input(h(0xa1), 0));
    EXPECT_EQ(reason_of(dup), "bad-txns-inputs-duplicate");

    btc::coin::Mempool pool;
    EXPECT_FALSE(pool.add_tx(dup));
    EXPECT_EQ(pool.size(), 0u);

    const auto ok = valid_tx();
    ASSERT_TRUE(pool.add_tx(ok));
    pool.set_tx_fee(btc::coin::compute_txid(ok), 1'000);
    btc::coin::MempoolTestAccess::force(pool, dup, 1'000'000);   // the best feerate
    ASSERT_EQ(pool.size(), 2u);
    const auto sel = pool.get_sorted_txs_with_fees(4'000'000).first;
    ASSERT_EQ(sel.size(), 1u);
    EXPECT_EQ(btc::coin::compute_txid(sel[0].tx), btc::coin::compute_txid(ok));
}
