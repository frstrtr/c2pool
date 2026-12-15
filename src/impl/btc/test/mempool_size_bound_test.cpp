// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// btc::coin::Mempool bounds:
//   - the size cap counts each tx's whole serialization, witness included;
//   - a relayed tx above Core's standard weight (400,000 WU) is refused
//     (tx-size), a block's txs are not judged by it;
//   - unpriced entries (an input in neither the UTXO view nor the pool) are
//     at most kMaxUnpricedTxs, a random one evicted past it, each dropped
//     kUnpricedExpirySecs after it became unpriced with its in-pool
//     descendants, and the first to go at the size and count caps;
//   - a template never selects an unpriced entry or a child of one.
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/block.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/uint256.hpp>

#include <cstdint>
#include <ctime>
#include <set>
#include <string>
#include <vector>

namespace {

using btc::coin::BlockType;
using btc::coin::Mempool;
using btc::coin::MutableTransaction;
using btc::coin::TxIn;
using btc::coin::TxOut;
using btc::coin::compute_txid;
using btc::coin::kMaxStandardTxWeight;
using btc::coin::kMaxUnpricedTxs;
using btc::coin::kUnpricedExpirySecs;

constexpr time_t T0 = 1'800'000'000;

uint256 outpoint(unsigned tag)
{
    uint256 h;
    h.SetHex(std::to_string(700000 + tag));
    return h;
}

struct Size {
    uint32_t base{0}, witness{0}, weight{0};
};

Size size_of(const MutableTransaction& tx)
{
    Size s;
    btc::coin::compute_tx_weight(tx, s.base, s.witness, s.weight);
    return s;
}

/// Spends prev:index into one output of 90,000 sat; `witness` bytes in one
/// witness element (0: none).
MutableTransaction spend(const uint256& prev, uint32_t index, size_t witness = 0)
{
    MutableTransaction tx;
    tx.version  = 2;
    tx.locktime = 0;
    TxIn in;
    in.prevout.hash  = prev;
    in.prevout.index = index;
    in.sequence      = 0xffffffff;
    if (witness > 0)
        in.scriptWitness.stack.push_back(std::vector<unsigned char>(witness, 0x01));
    tx.vin.push_back(in);
    TxOut out;
    out.value = 90'000;
    out.scriptPubKey.m_data.assign(22, 0x51);
    tx.vout.push_back(out);
    return tx;
}

/// Another tx spending prev:index (its txid differs from spend()'s).
MutableTransaction rival(const uint256& prev, uint32_t index, size_t witness = 0)
{
    MutableTransaction tx = spend(prev, index, witness);
    tx.locktime = 1;
    return tx;
}

/// A spend of prev:0 of exactly `weight` WU (its witness element sized).
MutableTransaction of_weight(const uint256& prev, uint32_t weight)
{
    MutableTransaction tx = spend(prev, 0, weight / 2);
    for (int round = 0; round < 6 && size_of(tx).weight != weight; ++round) {
        auto& w = tx.vin[0].scriptWitness.stack[0];
        const int64_t delta = int64_t(weight) - int64_t(size_of(tx).weight);
        w.resize(size_t(int64_t(w.size()) + delta), 0x01);
    }
    EXPECT_EQ(size_of(tx).weight, weight);
    return tx;
}

struct Rig {
    core::coin::UTXOViewCache view{nullptr};
    Mempool                   pool;
    time_t                    clock{T0};

    explicit Rig(size_t max_bytes = Mempool::DEFAULT_MAX_BYTES)
        : pool(btc::coin::BTC_LIMITS, max_bytes)
    {
        pool.set_clock([this] { return clock; });
    }

    /// A confirmed coin of 100,000 sat at prev(tag):0.
    uint256 coin(unsigned tag)
    {
        const uint256 h = outpoint(tag);
        core::coin::Coin c;
        c.value = 100'000;
        c.scriptPubKey.m_data.assign(22, 0x51);
        c.height = 1;
        view.add_coin(core::coin::Outpoint(h, 0), c);
        return h;
    }

    /// Admitted and priced (its input is in the view or the pool).
    uint256 priced(const MutableTransaction& tx)
    {
        EXPECT_TRUE(pool.add_tx(tx, &view));
        const auto e = pool.get_entry(compute_txid(tx));
        EXPECT_TRUE(e && e->fee_known);
        return compute_txid(tx);
    }

    /// Admitted unpriced: spends an outpoint no one knows.
    uint256 unpriced(unsigned tag)
    {
        const MutableTransaction tx = spend(outpoint(100000 + tag), 0);
        EXPECT_TRUE(pool.add_tx(tx, &view));
        const auto e = pool.get_entry(compute_txid(tx));
        EXPECT_TRUE(e && !e->fee_known);
        return compute_txid(tx);
    }

    bool has(const uint256& id) const { return pool.contains(id); }

    std::set<uint256> selected() const
    {
        std::set<uint256> out;
        for (const auto& s : pool.get_sorted_txs_with_fees(4'000'000).first)
            out.insert(compute_txid(s.tx));
        return out;
    }

    /// The size counters equal the sums over the entries.
    void expect_sums() const
    {
        size_t total = 0, base = 0;
        for (const auto& [id, tx] : pool.all_txs_map()) {
            const Size s = size_of(tx);
            total += size_t(s.base) + s.witness;
            base += s.base;
        }
        EXPECT_EQ(pool.total_size(), total);
        EXPECT_EQ(pool.byte_size(), base);
        EXPECT_EQ(pool.get_summary().total_size, total);
        EXPECT_EQ(pool.get_summary().total_bytes, base);
    }
};

}  // namespace

// A-K1: txs of 100 B base and 100 KB witness fill a 16 MiB cap by their whole
// size; the oldest go first.
TEST(BtcMempoolSizeBound, WitnessCountsTowardTheSizeCap)
{
    constexpr size_t kCap = 16u << 20;
    Rig r(kCap);
    std::vector<uint256> ids;
    for (unsigned i = 0; i < 300; ++i) {
        ++r.clock;
        ids.push_back(r.priced(spend(r.coin(i), 0, 100'000)));
    }
    const Size one = size_of(spend(outpoint(0), 0, 100'000));
    ASSERT_LT(one.base, 100u);
    ASSERT_GT(one.witness, 100'000u);
    const size_t per = size_t(one.base) + one.witness;
    EXPECT_EQ(r.pool.size(), kCap / per);
    EXPECT_LE(r.pool.total_size(), kCap);
    EXPECT_EQ(r.pool.byte_size(), r.pool.size() * one.base);
    EXPECT_FALSE(r.has(ids.front()));
    EXPECT_TRUE(r.has(ids.back()));
    r.expect_sums();
}

// A-K2: the counters are the sums over the entries after every kind of
// removal, and 0 when empty.
TEST(BtcMempoolSizeBound, SizeCountersAreTheSumsOverTheEntries)
{
    Rig r;
    std::vector<uint256> ids;
    for (unsigned i = 0; i < 6; ++i)
        ids.push_back(r.priced(spend(r.coin(i), 0, 1'000 * (i + 1))));
    const uint256 parent = r.priced(spend(r.coin(50), 0, 300));
    r.priced(spend(parent, 0, 700));                      // child priced through its parent
    const uint256 lone = r.unpriced(1);
    r.expect_sums();

    r.pool.remove_tx(ids[0]);                              // removed
    r.expect_sums();
    BlockType block;                                       // confirmed in a block
    block.m_txs.push_back(r.pool.get_entry(ids[1])->tx);
    r.pool.remove_for_block(block);
    r.expect_sums();
    BlockType conflict;                                    // a block spends the parent's coin
    conflict.m_txs.push_back(rival(outpoint(50), 0));
    r.pool.remove_for_block(conflict);                     // the parent goes, its child is unpriced
    EXPECT_FALSE(r.has(parent));
    r.expect_sums();
    r.clock += kUnpricedExpirySecs;                        // the unpriced ones expire
    EXPECT_EQ(r.pool.expire_unpriced(), 2u);
    EXPECT_FALSE(r.has(lone));
    r.expect_sums();
    r.clock += Mempool::DEFAULT_EXPIRY_SECS + 1;           // and the rest at the expiry
    EXPECT_EQ(r.pool.evict_expired(), 4u);
    EXPECT_EQ(r.pool.size(), 0u);
    EXPECT_EQ(r.pool.total_size(), 0u);
    EXPECT_EQ(r.pool.byte_size(), 0u);

    r.priced(spend(r.coin(60), 0, 5'000));
    r.unpriced(2);
    r.pool.clear();
    EXPECT_EQ(r.pool.total_size(), 0u);
    EXPECT_EQ(r.pool.byte_size(), 0u);
    EXPECT_EQ(r.pool.unpriced_count(), 0u);
}

// A-K3: 400,000 WU is admitted, 400,001 refused before it is priced or
// stored; a block holding such a tx is read as any block.
TEST(BtcMempoolSizeBound, RelayedTxAboveTheStandardWeightIsRefused)
{
    Rig r;
    const MutableTransaction at = of_weight(r.coin(1), kMaxStandardTxWeight);
    const MutableTransaction over = of_weight(r.coin(2), kMaxStandardTxWeight + 1);
    EXPECT_TRUE(r.pool.add_tx(at, &r.view));
    EXPECT_FALSE(r.pool.add_tx(over, &r.view));
    EXPECT_FALSE(r.has(compute_txid(over)));
    EXPECT_EQ(r.pool.refused_tx_size(), 1u);
    EXPECT_EQ(r.pool.get_summary().refused_tx_size, 1u);
    EXPECT_EQ(r.pool.size(), 1u);

    // A block's tx above it spends the pooled tx's coin: the pooled tx goes
    // as a conflict; the counter does not move.
    BlockType block;
    MutableTransaction big = of_weight(outpoint(1), kMaxStandardTxWeight + 1);
    big.locktime = 1;   // not the pooled tx: a conflict
    block.m_txs.push_back(big);
    r.pool.remove_for_block(block);
    EXPECT_EQ(r.pool.size(), 0u);
    EXPECT_EQ(r.pool.refused_tx_size(), 1u);
}

// A-K4 (a): the 101st unpriced tx evicts the unpriced entry the pick names,
// never a priced one.
TEST(BtcMempoolSizeBound, UnpricedPastTheBoundEvictsARandomUnpricedEntry)
{
    Rig r;
    std::vector<size_t> asked;
    r.pool.set_unpriced_pick([&](size_t n) { asked.push_back(n); return size_t(37); });
    std::vector<uint256> priced, unpriced;
    for (unsigned i = 0; i < 10; ++i)
        priced.push_back(r.priced(spend(r.coin(i), 0)));
    for (unsigned i = 0; i < kMaxUnpricedTxs; ++i) {
        ++r.clock;
        unpriced.push_back(r.unpriced(i));
    }
    EXPECT_TRUE(asked.empty());
    EXPECT_EQ(r.pool.unpriced_count(), kMaxUnpricedTxs);

    ++r.clock;
    const uint256 last = r.unpriced(500);
    ASSERT_EQ(asked.size(), 1u);
    EXPECT_EQ(asked[0], kMaxUnpricedTxs);
    EXPECT_EQ(r.pool.unpriced_count(), kMaxUnpricedTxs);
    EXPECT_EQ(r.pool.unpriced_evicted(), 1u);
    EXPECT_TRUE(r.has(last));
    for (size_t i = 0; i < unpriced.size(); ++i)
        EXPECT_EQ(r.has(unpriced[i]), i != 37) << i;
    for (const auto& id : priced)
        EXPECT_TRUE(r.has(id));

    // The default pick: one of the unpriced entries, never a priced one.
    Rig d;
    std::vector<uint256> dp;
    for (unsigned i = 0; i < 10; ++i)
        dp.push_back(d.priced(spend(d.coin(i), 0)));
    for (unsigned i = 0; i <= kMaxUnpricedTxs; ++i)
        d.unpriced(i);
    EXPECT_EQ(d.pool.unpriced_count(), kMaxUnpricedTxs);
    EXPECT_EQ(d.pool.size(), 10 + kMaxUnpricedTxs);
    for (const auto& id : dp)
        EXPECT_TRUE(d.has(id));
}

// A-K4 (b): an unpriced entry is dropped kUnpricedExpirySecs after it became
// unpriced, with its in-pool descendants; one second before, it stays.
TEST(BtcMempoolSizeBound, UnpricedEntryExpiresWithItsDescendants)
{
    Rig r;
    const uint256 parent = r.unpriced(1);
    r.clock += 5;
    const uint256 child = r.priced(spend(parent, 0));     // priced through its unpriced parent
    const uint256 other = r.priced(spend(r.coin(9), 0));

    r.clock = T0 + kUnpricedExpirySecs - 1;
    EXPECT_EQ(r.pool.expire_unpriced(), 0u);
    EXPECT_TRUE(r.has(parent));
    EXPECT_TRUE(r.has(child));

    r.clock = T0 + kUnpricedExpirySecs + 1;
    EXPECT_EQ(r.pool.expire_unpriced(), 2u);
    EXPECT_FALSE(r.has(parent));
    EXPECT_FALSE(r.has(child));
    EXPECT_TRUE(r.has(other));
    EXPECT_EQ(r.pool.unpriced_expired(), 1u);
    EXPECT_EQ(r.pool.unpriced_count(), 0u);

    // add_tx runs the expiry too.
    const uint256 late = r.unpriced(2);
    r.clock += kUnpricedExpirySecs;
    r.priced(spend(r.coin(10), 0));
    EXPECT_FALSE(r.has(late));
}

// A-K4 (c): one priced before its expiry stays.
TEST(BtcMempoolSizeBound, UnpricedEntryPricedBeforeItsExpiryStays)
{
    Rig r;
    const uint256 id = r.unpriced(3);
    EXPECT_EQ(r.pool.unpriced_count(), 1u);
    core::coin::Coin c;
    c.value = 100'000;
    c.scriptPubKey.m_data.assign(22, 0x51);
    c.height = 1;
    r.view.add_coin(core::coin::Outpoint(outpoint(100000 + 3), 0), c);
    r.clock += 60;
    EXPECT_EQ(r.pool.recompute_unknown_fees(&r.view), 1);
    EXPECT_EQ(r.pool.unpriced_count(), 0u);
    r.clock = T0 + kUnpricedExpirySecs + 1;
    EXPECT_EQ(r.pool.expire_unpriced(), 0u);
    EXPECT_TRUE(r.has(id));
    EXPECT_EQ(r.selected().count(id), 1u);
}

// A-K4 (d): unpriced entries go first at the count cap and at the size cap,
// then the oldest.
TEST(BtcMempoolSizeBound, UnpricedEntriesGoFirstAtTheCaps)
{
    Rig r;
    r.pool.set_max_txs(10);
    std::vector<uint256> priced, unpriced;
    for (unsigned i = 0; i < 5; ++i) {
        ++r.clock;
        priced.push_back(r.priced(spend(r.coin(i), 0)));
    }
    for (unsigned i = 0; i < 4; ++i) {
        ++r.clock;
        unpriced.push_back(r.unpriced(i));
    }
    ++r.clock;
    priced.push_back(r.priced(spend(r.coin(20), 0)));
    ASSERT_EQ(r.pool.size(), 10u);
    ++r.clock;
    priced.push_back(r.priced(spend(r.coin(21), 0)));
    EXPECT_EQ(r.pool.size(), 10u);
    EXPECT_TRUE(r.has(priced.front()));       // the oldest priced stays
    EXPECT_FALSE(r.has(unpriced.front()));    // the oldest unpriced went
    EXPECT_EQ(r.pool.unpriced_count(), 3u);

    // The size cap: room for three of these, two of them unpriced.
    const size_t per = [] {
        const Size s = size_of(spend(outpoint(0), 0, 2'000));
        return size_t(s.base) + s.witness;
    }();
    Rig z(3 * per);
    const uint256 old_priced = z.priced(spend(z.coin(1), 0, 2'000));
    ++z.clock;
    const MutableTransaction u1 = spend(outpoint(200001), 0, 2'000);
    const MutableTransaction u2 = spend(outpoint(200002), 0, 2'000);
    ASSERT_TRUE(z.pool.add_tx(u1, &z.view));
    ++z.clock;
    ASSERT_TRUE(z.pool.add_tx(u2, &z.view));
    ++z.clock;
    const uint256 fresh = z.priced(spend(z.coin(2), 0, 2'000));
    EXPECT_TRUE(z.has(old_priced));
    EXPECT_FALSE(z.has(compute_txid(u1)));
    EXPECT_TRUE(z.has(compute_txid(u2)));
    EXPECT_TRUE(z.has(fresh));
    z.expect_sums();
}

// After blocks that remove a pooled tx as a conflict, run as the post-block
// hook runs them, the feerate index holds one node per priced entry: no
// node is added again for an entry that kept its fee.
TEST(BtcMempoolSizeBound, FeerateIndexHoldsOneNodePerPricedEntryAcrossConflictBlocks)
{
    Rig r;
    for (unsigned i = 0; i < 50; ++i)
        r.priced(spend(r.coin(i), 0));
    for (unsigned round = 1; round <= 10; ++round) {
        const uint256 x = r.coin(1000 + round);
        r.priced(spend(x, 0));                                 // spent by the block's rival
        BlockType block;
        block.m_txs.push_back(rival(x, 0));
        r.view.spend_coin(core::coin::Outpoint(x, 0));
        r.pool.remove_for_block(block);
        r.pool.revalidate_inputs(&r.view);
        r.pool.recompute_unknown_fees(&r.view);
        size_t priced = 0;
        for (const auto& [id, tx] : r.pool.all_txs_map())
            priced += r.pool.get_entry(id)->fee_known ? 1 : 0;
        EXPECT_EQ(priced, 50u) << "round " << round;
        EXPECT_EQ(r.pool.feerate_index_size(), priced) << "round " << round << ": extra nodes "
                                                       << r.pool.feerate_index_size() - priced;
    }
    EXPECT_EQ(r.pool.get_summary().feerate_index_nodes, 50u);
}

// A-K4b: a template never selects an unpriced entry or a child of one, nor an
// entry a block left unpriced.
TEST(BtcMempoolSizeBound, UnpricedEntriesAndTheirChildrenAreNotSelected)
{
    Rig r;
    const uint256 parent = r.unpriced(1);
    const uint256 child = r.priced(spend(parent, 0));
    const uint256 lone = r.priced(spend(r.coin(2), 0));
    auto sel = r.selected();
    EXPECT_EQ(sel.count(parent), 0u);
    EXPECT_EQ(sel.count(child), 0u);
    EXPECT_EQ(sel.count(lone), 1u);

    // A block takes the coin a pooled parent spends: the parent goes as a
    // conflict, its child is unpriced, out of the selection and of the
    // feerate index, and it expires. A tx spending a confirmed coin keeps
    // its fee.
    Rig b;
    const uint256 p = b.priced(spend(b.coin(5), 0));
    const uint256 c = b.priced(spend(p, 0));
    const uint256 other = b.priced(spend(b.coin(6), 0));
    ASSERT_EQ(b.selected().count(c), 1u);
    BlockType block;
    block.m_txs.push_back(rival(outpoint(5), 0));
    b.clock += 30;
    b.pool.remove_for_block(block);
    EXPECT_FALSE(b.has(p));
    ASSERT_TRUE(b.has(c));
    EXPECT_FALSE(b.pool.get_entry(c)->fee_known);
    EXPECT_EQ(b.pool.unpriced_count(), 1u);
    EXPECT_EQ(b.selected().count(c), 0u);
    EXPECT_TRUE(b.pool.get_entry(other)->fee_known);
    EXPECT_EQ(b.pool.get_sorted_txs_with_fees(4'000'000).first.size(), 1u);
    EXPECT_EQ(b.selected().count(other), 1u);
    b.clock = T0 + 30 + kUnpricedExpirySecs;
    EXPECT_EQ(b.pool.expire_unpriced(), 1u);
    EXPECT_EQ(b.pool.size(), 1u);
    EXPECT_TRUE(b.has(other));
}
