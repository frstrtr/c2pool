// SPDX-License-Identifier: AGPL-3.0-or-later
//
// dgb::coin::Mempool bounds (DigiByte Core v9.26.7 numbers):
//   - the relay entry refuses each CheckTransaction fault by Core's name, and
//     the standard size rules (tx-size above 400,000 WU, tx-size-small below
//     65 non-witness bytes);
//   - the byte cap counts the full serialized size, witness included;
//   - the entry count cap evicts unpriced entries first, then the oldest;
//   - the byte sums match the entries after every change;
//   - the unpriced set: at most 100 entries, a random one evicted past that,
//     each dropped 20 minutes after it became unpriced with its in-pool
//     descendants, re-priced when its inputs appear;
//   - the post-block step runs the 14-day expiry;
//   - a block conflict goes with its in-pool descendants at any depth, a tx
//     spending a confirmed coin keeps its fee, and the feerate index holds
//     one node per priced entry after it;
//   - no unpriced entry, and no child of one, is selected into a template.

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <ctime>
#include <iostream>
#include <map>
#include <random>
#include <set>
#include <string>
#include <vector>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include <core/coin/tx_announce_quorum.hpp>
#include <core/coin/utxo.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/opscript.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <impl/dgb/coin/block.hpp>
#include <impl/dgb/coin/job_tx_set.hpp>
#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/coin/mempool_body.hpp>
#include <impl/dgb/coin/transaction.hpp>

namespace {

using core::coin::Coin;
using core::coin::Outpoint;
using dgb::coin::BlockType;
using dgb::coin::Mempool;
using dgb::coin::MutableTransaction;
using dgb::coin::TxIn;
using dgb::coin::TxOut;
using dgb::coin::compute_txid;
using Bytes = std::vector<unsigned char>;

constexpr time_t kT0 = 1'700'000'000;

OPScript script_of(Bytes b)
{
    OPScript s;
    s.m_data = std::move(b);
    return s;
}

// A tx spending `ins`, paying `values` (each to a 25-byte script), with an
// optional scriptSig and a witness item of `witness_bytes` on input 0.
MutableTransaction make_tx(const std::vector<Outpoint>& ins, const std::vector<int64_t>& values,
                           size_t script_sig_bytes = 0, size_t witness_bytes = 0,
                           size_t spk_bytes = 25)
{
    MutableTransaction tx;
    tx.version = 1;
    tx.locktime = 0;
    for (const auto& op : ins) {
        TxIn in;
        in.prevout.hash = op.txid;
        in.prevout.index = op.index;
        in.sequence = 0xffffffff;
        tx.vin.push_back(in);
    }
    if (!tx.vin.empty()) {
        tx.vin[0].scriptSig = script_of(Bytes(script_sig_bytes, 0x51));
        if (witness_bytes > 0)
            tx.vin[0].scriptWitness.stack = {Bytes(witness_bytes, 0x07)};
    }
    for (int64_t v : values) {
        TxOut out;
        out.value = v;
        out.scriptPubKey = script_of(Bytes(spk_bytes, 0x76));
        tx.vout.push_back(out);
    }
    return tx;
}

uint32_t weight_of(const MutableTransaction& tx)
{
    uint32_t b = 0, w = 0, wt = 0;
    dgb::coin::compute_tx_weight(tx, b, w, wt);
    return wt;
}

uint32_t base_of(const MutableTransaction& tx)
{
    uint32_t b = 0, w = 0, wt = 0;
    dgb::coin::compute_tx_weight(tx, b, w, wt);
    return b;
}

size_t total_of(const MutableTransaction& tx)
{
    uint32_t b = 0, w = 0, wt = 0;
    dgb::coin::compute_tx_weight(tx, b, w, wt);
    return size_t(b) + w;
}

// A pool on DGB limits with a fixed clock and an in-memory view.
struct Rig {
    Mempool pool{core::coin::DGB_LIMITS};
    core::coin::UTXOViewCache view{nullptr};
    time_t now = kT0;
    uint64_t next = 1;

    Rig() { pool.set_clock([this] { return now; }); }
    explicit Rig(size_t max_bytes) : pool(core::coin::DGB_LIMITS, max_bytes)
    {
        pool.set_clock([this] { return now; });
    }

    // A fresh outpoint holding `value` in the view.
    Outpoint seed(int64_t value = 1'000'000)
    {
        Outpoint op(uint256(next++), 0);
        view.add_coin(op, Coin(value, script_of(Bytes(25, 0x76)), 1, false));
        return op;
    }
    // A fresh outpoint the view does not hold.
    Outpoint unseeded() { return Outpoint(uint256(1'000'000 + next++), 0); }

    // A priced entry: spends a fresh seeded coin, pays `fee`.
    uint256 add_priced(int64_t fee = 50'000, size_t witness_bytes = 0, size_t script_sig_bytes = 0)
    {
        const MutableTransaction tx = make_tx({seed(1'000'000)}, {1'000'000 - fee}, script_sig_bytes, witness_bytes);
        EXPECT_TRUE(pool.add_tx(tx, &view));
        return compute_txid(tx);
    }
    // An unpriced entry: spends an outpoint nobody holds.
    uint256 add_unpriced()
    {
        const MutableTransaction tx = make_tx({unseeded()}, {40'000});
        pool.add_tx(tx, &view);
        return compute_txid(tx);
    }

    void block(const std::vector<MutableTransaction>& txs = {}, uint32_t height = 100)
    {
        BlockType b;
        b.m_txs = txs;
        pool.on_block_connected(b, height, &view);
    }
};

// ── A-K0: the relay entry refuses each structural fault by Core's name ─────

TEST(DgbMempoolBounds, TheRelayEntryRefusesEachStructuralFaultByName)
{
    Rig r;
    const int64_t max_money = core::coin::DGB_LIMITS.max_money;
    const Outpoint a(uint256(0xa1), 0), b(uint256(0xb2), 1);
    uint256 null_hash;
    null_hash.SetNull();
    const Outpoint null_op(null_hash, 0xffffffffu);

    struct Case {
        const char* reason;
        MutableTransaction tx;
    };
    std::vector<Case> cases;
    {
        MutableTransaction t = make_tx({a}, {1000});
        t.vin.clear();
        cases.push_back({"bad-txns-vin-empty", t});
    }
    cases.push_back({"bad-txns-vout-empty", make_tx({a}, {})});
    cases.push_back({"bad-txns-oversize", make_tx({a}, {1000}, 1'000'001)});
    cases.push_back({"bad-txns-vout-negative", make_tx({a}, {-1})});
    cases.push_back({"bad-txns-vout-toolarge", make_tx({a}, {max_money + 1})});
    cases.push_back({"bad-txns-txouttotal-toolarge", make_tx({a}, {max_money, max_money})});
    cases.push_back({"bad-txns-inputs-duplicate", make_tx({a, a}, {1000})});
    cases.push_back({"bad-txns-prevout-null", make_tx({a, null_op}, {1000})});
    cases.push_back({"coinbase", make_tx({null_op}, {1000}, 4)});

    for (const auto& c : cases) {
        EXPECT_FALSE(r.pool.accept_relayed_tx(c.tx, &r.view)) << c.reason;
        EXPECT_FALSE(r.pool.contains(compute_txid(c.tx))) << c.reason;
    }
    const auto refused = r.pool.refusals();
    for (const auto& c : cases) {
        auto it = refused.find(c.reason);
        ASSERT_NE(it, refused.end()) << "no refusal counted as " << c.reason;
        EXPECT_EQ(it->second, 1u) << c.reason;
    }
    EXPECT_EQ(refused.size(), cases.size());
    EXPECT_EQ(r.pool.size(), 0u);

    // A valid 1-in/2-out tx is taken.
    const MutableTransaction ok = make_tx({b}, {1000, 2000});
    EXPECT_TRUE(r.pool.accept_relayed_tx(ok, &r.view));
    EXPECT_TRUE(r.pool.contains(compute_txid(ok)));
    EXPECT_EQ(r.pool.refusals().size(), cases.size());
}

// ── A-K1: the byte cap counts witness bytes ────────────────────────────────

TEST(DgbMempoolBounds, TheByteCapCountsWitnessBytes)
{
    constexpr size_t kCap = 16u * 1024 * 1024;
    Rig r(kCap);
    std::vector<uint256> ids;
    size_t one = 0;
    for (int i = 0; i < 300; ++i) {
        const MutableTransaction tx = make_tx({r.seed()}, {950'000}, 15, 100'000);
        if (i == 0) {
            ASSERT_EQ(base_of(tx), 100u) << "the fixture's base size moved";
            one = total_of(tx);
        }
        ASSERT_TRUE(r.pool.add_tx(tx, &r.view));
        ids.push_back(compute_txid(tx));
    }
    const size_t fit = kCap / one;
    ASSERT_LT(fit, 300u);
    EXPECT_EQ(r.pool.size(), fit) << "the cap did not count the witness bytes";
    EXPECT_LE(r.pool.total_bytes(), kCap);
    EXPECT_EQ(r.pool.total_bytes(), fit * one);
    EXPECT_EQ(r.pool.base_bytes(), fit * 100u);
    EXPECT_EQ(r.pool.byte_size(), fit * 100u) << "byte_size() keeps the base-size meaning";
    EXPECT_EQ(r.pool.cap_evicted(), 300u - fit);
    // Priced entries leave oldest first.
    for (size_t i = 0; i < ids.size(); ++i)
        EXPECT_EQ(r.pool.contains(ids[i]), i >= 300u - fit) << "entry " << i;
}

// ── A-K1b: the count cap evicts unpriced entries first, then the oldest ────

TEST(DgbMempoolBounds, TheCountCapDefaultsToTheAnnounceQuorumBound)
{
    Mempool pool{core::coin::DGB_LIMITS};
    EXPECT_EQ(pool.max_txs(), core::coin::TxAnnounceQuorum::Config{}.max_entries);
    EXPECT_EQ(pool.max_txs(), 200'000u);
}

TEST(DgbMempoolBounds, TheCountCapEvictsUnpricedFirstThenTheOldest)
{
    Rig r;
    r.pool.set_max_txs(5);
    r.pool.set_random_pick([](size_t) { return size_t(0); });
    const uint256 p1 = r.add_priced();
    r.now += 1;
    const uint256 p2 = r.add_priced();
    r.now += 1;
    const uint256 p3 = r.add_priced();
    r.now += 1;
    const uint256 u1 = r.add_unpriced();
    const uint256 u2 = r.add_unpriced();
    ASSERT_EQ(r.pool.size(), 5u);
    const uint256 first_u = std::min(u1, u2), second_u = std::max(u1, u2);

    r.now += 1;
    const uint256 p4 = r.add_priced();
    EXPECT_EQ(r.pool.size(), 5u);
    EXPECT_FALSE(r.pool.contains(first_u)) << "an unpriced entry goes first, by the pick";
    EXPECT_TRUE(r.pool.contains(second_u));
    EXPECT_TRUE(r.pool.contains(p1));

    r.now += 1;
    const uint256 p5 = r.add_priced();
    EXPECT_FALSE(r.pool.contains(second_u));
    EXPECT_TRUE(r.pool.contains(p1));

    r.now += 1;
    const uint256 p6 = r.add_priced();
    EXPECT_FALSE(r.pool.contains(p1)) << "with no unpriced entry left, the oldest goes";
    for (const auto& id : {p2, p3, p4, p5, p6})
        EXPECT_TRUE(r.pool.contains(id));
    EXPECT_EQ(r.pool.size(), 5u);
    EXPECT_EQ(r.pool.cap_evicted(), 3u);
}

// ── A-K2: the byte sums match the entries after every change ───────────────

void expect_sums(const Mempool& pool, const char* step)
{
    size_t total = 0, base = 0, unpriced = 0, unpriced_bytes = 0;
    for (const auto& id : pool.all_txids()) {
        const auto e = pool.get_entry(id);
        ASSERT_TRUE(e);
        total += size_t(e->base_size) + e->witness_size;
        base += e->base_size;
        EXPECT_EQ(pool.is_unpriced(id), !e->fee_known) << step;
        if (!e->fee_known) {
            ++unpriced;
            unpriced_bytes += size_t(e->base_size) + e->witness_size;
        }
    }
    EXPECT_EQ(pool.total_bytes(), total) << step;
    EXPECT_EQ(pool.base_bytes(), base) << step;
    EXPECT_EQ(pool.unpriced_count(), unpriced) << step;
    EXPECT_EQ(pool.unpriced_bytes(), unpriced_bytes) << step;
}

TEST(DgbMempoolBounds, TheByteSumsMatchTheEntriesAfterEveryChange)
{
    Rig r(2u * 1024 * 1024);
    r.pool.set_max_txs(60);
    std::mt19937 rng(7);
    std::vector<MutableTransaction> added;
    for (int step = 0; step < 600; ++step) {
        const int op = static_cast<int>(rng() % 10);
        if (op < 4) {
            const MutableTransaction tx =
                make_tx({r.seed()}, {900'000}, rng() % 40, (rng() % 3 == 0) ? 20'000 + rng() % 60'000 : 0);
            r.pool.add_tx(tx, &r.view);
            added.push_back(tx);
        } else if (op < 6) {
            const MutableTransaction tx = make_tx({r.unseeded()}, {900'000}, rng() % 40, rng() % 2 ? 5'000 : 0);
            r.pool.add_tx(tx, &r.view);
            added.push_back(tx);
        } else if (op == 6 && !added.empty()) {
            r.pool.remove_tx(compute_txid(added[rng() % added.size()]));
        } else if (op == 7 && !added.empty()) {
            r.pool.set_tx_fee(compute_txid(added[rng() % added.size()]), 1000 + rng() % 5000);
        } else if (op == 8 && !added.empty()) {
            r.now += 300;
            r.block({added[rng() % added.size()]});
        } else {
            r.now += 60;
            r.block();
        }
        expect_sums(r.pool, "after a random step");
        if (::testing::Test::HasFailure())
            return;
    }
    r.pool.clear();
    expect_sums(r.pool, "after clear");
    EXPECT_EQ(r.pool.total_bytes(), 0u);
    EXPECT_EQ(r.pool.base_bytes(), 0u);
    EXPECT_EQ(r.pool.unpriced_bytes(), 0u);
}

// ── A-K3: the standard size rules on the relay entry ───────────────────────

// A tx of exactly `target` WU: one witness item sized to land on it.
MutableTransaction tx_of_weight(const Outpoint& op, uint32_t target)
{
    size_t item = target - 400;
    for (int i = 0; i < 8; ++i) {
        const MutableTransaction t = make_tx({op}, {1000}, 0, item);
        const int64_t diff = int64_t(target) - int64_t(weight_of(t));
        if (diff == 0)
            return t;
        item = size_t(int64_t(item) + diff);
    }
    ADD_FAILURE() << "no witness size lands on " << target << " WU";
    return MutableTransaction();
}

TEST(DgbMempoolBounds, TheRelayEntryAppliesTheStandardSizeRules)
{
    Rig r;
    const MutableTransaction at = tx_of_weight(Outpoint(uint256(0xc1), 0), 400'000);
    const MutableTransaction over = tx_of_weight(Outpoint(uint256(0xc2), 0), 400'001);
    ASSERT_EQ(weight_of(at), 400'000u);
    ASSERT_EQ(weight_of(over), 400'001u);
    EXPECT_TRUE(r.pool.accept_relayed_tx(at, &r.view));
    EXPECT_FALSE(r.pool.accept_relayed_tx(over, &r.view));
    EXPECT_FALSE(r.pool.contains(compute_txid(over)));

    // 60 + scriptSig + script bytes of non-witness size.
    const MutableTransaction small = make_tx({Outpoint(uint256(0xd1), 0)}, {1000}, 0, 0, 4);
    const MutableTransaction least = make_tx({Outpoint(uint256(0xd2), 0)}, {1000}, 0, 0, 5);
    ASSERT_EQ(base_of(small), 64u);
    ASSERT_EQ(base_of(least), 65u);
    EXPECT_FALSE(r.pool.accept_relayed_tx(small, &r.view));
    EXPECT_TRUE(r.pool.accept_relayed_tx(least, &r.view));

    const auto refused = r.pool.refusals();
    EXPECT_EQ(refused.count("tx-size") ? refused.at("tx-size") : 0u, 1u);
    EXPECT_EQ(refused.count("tx-size-small") ? refused.at("tx-size-small") : 0u, 1u);
    EXPECT_EQ(refused.size(), 2u);

    // The rules are the relay entry's: add_tx itself stores either.
    EXPECT_TRUE(r.pool.add_tx(over, &r.view));
    EXPECT_TRUE(r.pool.add_tx(small, &r.view));
}

// ── A-K4: the unpriced set ─────────────────────────────────────────────────

TEST(DgbMempoolBounds, TheUnpricedBoundEvictsOneEntryByThePick)
{
    Rig r;
    std::vector<size_t> asked;
    r.pool.set_random_pick([&asked](size_t n) {
        asked.push_back(n);
        return size_t(37);
    });
    const uint256 priced = r.add_priced();
    std::set<uint256> unpriced;
    for (size_t i = 0; i < Mempool::MAX_UNPRICED_TXS; ++i)
        unpriced.insert(r.add_unpriced());
    ASSERT_EQ(r.pool.unpriced_count(), 100u);
    ASSERT_TRUE(asked.empty()) << "nothing is evicted at 100";

    unpriced.insert(r.add_unpriced());
    ASSERT_EQ(unpriced.size(), 101u);
    const uint256 expected = *std::next(unpriced.begin(), 37);
    ASSERT_EQ(asked.size(), 1u);
    EXPECT_EQ(asked[0], 101u);
    EXPECT_EQ(r.pool.unpriced_count(), 100u);
    EXPECT_EQ(r.pool.unpriced_evicted(), 1u);
    EXPECT_FALSE(r.pool.contains(expected)) << "the evicted entry is not the picked one";
    for (const auto& id : unpriced) {
        if (id != expected) {
            EXPECT_TRUE(r.pool.contains(id));
        }
    }
    EXPECT_TRUE(r.pool.contains(priced)) << "a priced entry was evicted";
    EXPECT_EQ(r.pool.size(), 101u);
}

TEST(DgbMempoolBounds, AnUnpricedEntryExpiresAtTwentyMinutesWithItsDescendants)
{
    Rig r;
    // U spends an outpoint nobody holds; C spends U:0 and G spends C:0, both
    // priced off their in-pool parent.
    const MutableTransaction u = make_tx({r.unseeded()}, {500'000});
    const uint256 uid = compute_txid(u);
    ASSERT_TRUE(r.pool.add_tx(u, &r.view));
    const MutableTransaction c = make_tx({Outpoint(uid, 0)}, {450'000});
    const uint256 cid = compute_txid(c);
    ASSERT_TRUE(r.pool.add_tx(c, &r.view));
    const MutableTransaction g = make_tx({Outpoint(cid, 0)}, {400'000});
    const uint256 gid = compute_txid(g);
    ASSERT_TRUE(r.pool.add_tx(g, &r.view));
    ASSERT_TRUE(r.pool.is_unpriced(uid));
    ASSERT_FALSE(r.pool.is_unpriced(cid)) << "the child is priced off its in-pool parent";
    r.now = kT0 + 600;
    const uint256 later = r.add_unpriced();

    r.now = kT0 + Mempool::UNPRICED_EXPIRY_SECS - 1;
    r.block();
    EXPECT_TRUE(r.pool.contains(uid)) << "dropped before 20 minutes";
    EXPECT_TRUE(r.pool.contains(cid));
    EXPECT_TRUE(r.pool.contains(gid));

    r.now = kT0 + Mempool::UNPRICED_EXPIRY_SECS + 1;
    r.block();
    EXPECT_FALSE(r.pool.contains(uid)) << "kept past 20 minutes";
    EXPECT_FALSE(r.pool.contains(cid)) << "a child outlived its expired parent";
    EXPECT_FALSE(r.pool.contains(gid)) << "a grandchild outlived its expired ancestor";
    EXPECT_TRUE(r.pool.contains(later)) << "an entry 10 minutes old was dropped";
    EXPECT_EQ(r.pool.unpriced_expired(), 3u);
    EXPECT_EQ(r.pool.size(), 1u);
}

TEST(DgbMempoolBounds, AnUnpricedEntryIsRepricedWhenItsInputAppears)
{
    Rig r;
    const Outpoint missing = r.unseeded();
    const MutableTransaction u = make_tx({missing}, {500'000});
    const uint256 uid = compute_txid(u);
    ASSERT_TRUE(r.pool.add_tx(u, &r.view));
    ASSERT_TRUE(r.pool.is_unpriced(uid));

    r.now = kT0 + 300;
    r.view.add_coin(missing, Coin(600'000, script_of(Bytes(25, 0x76)), 1, false));
    r.block();
    EXPECT_FALSE(r.pool.is_unpriced(uid)) << "the post-block step did not re-price it";
    const auto e = r.pool.get_entry(uid);
    ASSERT_TRUE(e);
    EXPECT_TRUE(e->fee_known);
    EXPECT_EQ(e->fee, 100'000u);

    r.now = kT0 + Mempool::UNPRICED_EXPIRY_SECS + 1;
    r.block();
    EXPECT_TRUE(r.pool.contains(uid)) << "a re-priced entry expired as unpriced";
}

TEST(DgbMempoolBounds, ThePostBlockStepExpiresEntriesAfterFourteenDays)
{
    Rig r;
    const uint256 p = r.add_priced();
    r.now = kT0 + Mempool::DEFAULT_EXPIRY_SECS;
    r.block();
    EXPECT_TRUE(r.pool.contains(p)) << "dropped at 14 days";
    r.now = kT0 + Mempool::DEFAULT_EXPIRY_SECS + 1;
    r.block();
    EXPECT_FALSE(r.pool.contains(p)) << "kept past 14 days";
}

// ── The post-block step runs each maintenance step ─────────────────────────

TEST(DgbMempoolBounds, ThePostBlockStepDropsMinedAndConflictingTxs)
{
    Rig r;
    const Outpoint x = r.seed(), y = r.seed();
    const MutableTransaction mined = make_tx({x}, {950'000});
    const MutableTransaction spent = make_tx({y}, {950'000});
    const MutableTransaction rival = make_tx({y}, {900'000});   // spends y as well
    ASSERT_TRUE(r.pool.add_tx(mined, &r.view));
    ASSERT_TRUE(r.pool.add_tx(spent, &r.view));
    const uint256 other = r.add_priced();

    r.block({mined, rival});
    EXPECT_FALSE(r.pool.contains(compute_txid(mined))) << "a mined tx stayed";
    EXPECT_FALSE(r.pool.contains(compute_txid(spent))) << "a tx the block double-spent stayed";
    EXPECT_TRUE(r.pool.contains(other));
}

TEST(DgbMempoolBounds, ThePostBlockStepSetsTheTipHeightForTheMaturityCheck)
{
    Rig r;
    const uint32_t mined_at = 1000;
    const Outpoint cb(uint256(7'000'000), 0);
    r.view.add_coin(cb, Coin(1'000'000, script_of(Bytes(25, 0x76)), mined_at, /*coinbase=*/true));

    r.block({}, mined_at + 10);   // the coinbase output is 10 blocks deep
    const MutableTransaction spend = make_tx({cb}, {900'000});
    const uint256 sid = compute_txid(spend);
    ASSERT_TRUE(r.pool.add_tx(spend, &r.view));
    EXPECT_TRUE(r.pool.is_unpriced(sid)) << "an immature coinbase spend was priced: the step did not set the tip";

    r.block({}, mined_at + 2 * core::coin::DGB_LIMITS.coinbase_maturity);
    EXPECT_FALSE(r.pool.is_unpriced(sid)) << "the spend was not priced once the coinbase matured";
    const auto e = r.pool.get_entry(sid);
    ASSERT_TRUE(e);
    EXPECT_EQ(e->fee, 100'000u);
}

TEST(DgbMempoolBounds, ThePostBlockStepEvictsAnEntryWhoseInputLeftTheView)
{
    Rig r;
    const Outpoint x = r.seed();
    const MutableTransaction gone = make_tx({x}, {950'000});
    ASSERT_TRUE(r.pool.add_tx(gone, &r.view));
    const uint256 other = r.add_priced();

    ASSERT_TRUE(r.view.spend_coin(x));   // spent by a tx this pool never saw
    r.block();
    EXPECT_FALSE(r.pool.contains(compute_txid(gone))) << "an entry whose input left the view stayed";
    EXPECT_TRUE(r.pool.contains(other));
}

// ── A block conflict goes with its descendants; the index stays exact ─────

TEST(DgbMempoolBounds, ABlockConflictGoesWithItsDescendantsOnly)
{
    Rig r;
    const Outpoint x = r.seed(), z = r.seed();
    // c spends x, d spends c, e spends d: the block's rival dooms all three.
    const MutableTransaction c = make_tx({x}, {950'000});
    const MutableTransaction d = make_tx({Outpoint(compute_txid(c), 0)}, {900'000});
    const MutableTransaction e = make_tx({Outpoint(compute_txid(d), 0)}, {850'000});
    // m is mined; k spends m's output, a confirmed coin once the block is in.
    const MutableTransaction m = make_tx({z}, {950'000});
    const MutableTransaction k = make_tx({Outpoint(compute_txid(m), 0)}, {900'000});
    for (const MutableTransaction* t : {&c, &d, &e, &m, &k}) {
        ASSERT_TRUE(r.pool.add_tx(*t, &r.view));
        ASSERT_FALSE(r.pool.is_unpriced(compute_txid(*t)));
    }
    const uint256 u = r.add_priced();   // spends a confirmed coin, unrelated
    const MutableTransaction rival = make_tx({x}, {940'000});

    BlockType b;
    b.m_txs = {m, rival};
    r.pool.remove_for_block(b);   // the public entry: nothing re-prices after it

    EXPECT_FALSE(r.pool.contains(compute_txid(c))) << "the conflict stayed";
    EXPECT_FALSE(r.pool.contains(compute_txid(d))) << "the conflict's child stayed";
    EXPECT_FALSE(r.pool.contains(compute_txid(e))) << "the conflict's grandchild stayed";
    EXPECT_FALSE(r.pool.contains(compute_txid(m))) << "the mined tx stayed";
    const uint256 kid = compute_txid(k);
    EXPECT_TRUE(r.pool.contains(kid));
    EXPECT_FALSE(r.pool.is_unpriced(kid)) << "a child of a mined tx lost its fee";
    EXPECT_TRUE(r.pool.contains(u));
    EXPECT_FALSE(r.pool.is_unpriced(u)) << "a tx spending a confirmed coin lost its fee";
    EXPECT_EQ(r.pool.size(), 2u);
    EXPECT_EQ(r.pool.unpriced_count(), 0u);
    EXPECT_EQ(r.pool.feerate_index_size(), 2u) << "an index node outlived its entry";
}

TEST(DgbMempoolBounds, AfterAConflictBlockTheIndexHoldsOneNodePerPricedEntry)
{
    Rig r;
    const Outpoint x = r.seed();
    const MutableTransaction c = make_tx({x}, {950'000});
    const MutableTransaction d = make_tx({Outpoint(compute_txid(c), 0)}, {900'000});
    ASSERT_TRUE(r.pool.add_tx(c, &r.view));
    ASSERT_TRUE(r.pool.add_tx(d, &r.view));
    const uint256 p = r.add_priced(60'000);
    // w waits on an output the block creates: the same step re-prices it.
    const Outpoint later(uint256(4'000'000), 0);
    const MutableTransaction w = make_tx({later}, {930'000});
    const uint256 wid = compute_txid(w);
    ASSERT_TRUE(r.pool.add_tx(w, &r.view));
    ASSERT_TRUE(r.pool.is_unpriced(wid));
    EXPECT_EQ(r.pool.feerate_index_size(), r.pool.size() - r.pool.unpriced_count());

    // The block spends x (its rival to c) and creates `later`.
    const MutableTransaction rival = make_tx({x}, {940'000});
    ASSERT_TRUE(r.view.spend_coin(x));
    r.view.add_coin(later, Coin(1'000'000, script_of(Bytes(25, 0x76)), 100, false));
    r.block({rival});

    EXPECT_FALSE(r.pool.contains(compute_txid(c)));
    EXPECT_FALSE(r.pool.contains(compute_txid(d)));
    EXPECT_FALSE(r.pool.is_unpriced(wid)) << "not re-priced";
    EXPECT_EQ(r.pool.size(), 2u);
    EXPECT_EQ(r.pool.unpriced_count(), 0u);
    EXPECT_EQ(r.pool.feerate_index_size(), 2u) << "not one index node per priced entry";

    const auto [sel, fees] = r.pool.get_sorted_txs_with_fees(4'000'000);
    std::multiset<uint256> picked;
    for (const auto& s : sel)
        picked.insert(compute_txid(s.tx));
    EXPECT_EQ(picked.count(wid), 1u) << "the re-priced entry is not selected once";
    EXPECT_EQ(picked.count(p), 1u);
    EXPECT_EQ(picked.size(), 2u);
    EXPECT_EQ(fees, 60'000u + 70'000u);
}

// ── A-K4b: no unpriced entry, and no child of one, is selected ─────────────

TEST(DgbMempoolBounds, NoUnpricedEntryOrChildOfOneIsSelected)
{
    Rig r;
    const MutableTransaction u = make_tx({r.unseeded()}, {500'000});
    const uint256 uid = compute_txid(u);
    ASSERT_TRUE(r.pool.add_tx(u, &r.view));
    const MutableTransaction c = make_tx({Outpoint(uid, 0)}, {450'000});
    const uint256 cid = compute_txid(c);
    ASSERT_TRUE(r.pool.add_tx(c, &r.view));
    const uint256 p = r.add_priced(50'000);
    ASSERT_TRUE(r.pool.is_unpriced(uid));
    ASSERT_FALSE(r.pool.is_unpriced(cid));

    const auto [sel, fees] = r.pool.get_sorted_txs_with_fees(4'000'000);
    std::set<uint256> picked;
    for (const auto& s : sel)
        picked.insert(compute_txid(s.tx));
    EXPECT_EQ(picked, std::set<uint256>{p});
    EXPECT_EQ(fees, 50'000u);

    dgb::coin::MempoolBodyParams params;
    params.height = 101;
    params.tip_mtp = kT0;
    params.room = dgb::coin::BlockRoom{dgb::coin::kDgbMaxBlockWeight, dgb::coin::kDgbMaxBlockSigopsCost};
    params.allow_witness = true;
    params.tx_eligible = [](const uint256&) { return true; };
    const auto body = dgb::coin::select_mempool_body(
        r.pool.snapshot_entries(params.min_feerate_sat_per_kvb), dgb::coin::view_coin_lookup(r.view), params);
    std::set<uint256> in_body;
    for (const auto& t : body.body.txs)
        in_body.insert(t.txid);
    EXPECT_EQ(in_body, std::set<uint256>{p});
    std::map<uint256, std::string> why;
    for (const auto& x : body.excluded)
        why[x.txid] = x.reason;
    EXPECT_EQ(why[uid], "fee-unknown");
    EXPECT_EQ(why[cid], "unpriced-parent");
}

// ── A-K7 (informative): heap bytes per minimal priced entry ────────────────

TEST(DgbMempoolBounds, HeapBytesPerMinimalEntry)
{
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    GTEST_SKIP() << "heap counts are not meaningful under sanitizers";
#elif !defined(__GLIBC__)
    GTEST_SKIP() << "mallinfo2 is glibc only";
#else
#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
    GTEST_SKIP() << "heap counts are not meaningful under sanitizers";
#endif
#endif
    constexpr size_t kN = 40'000;
    Rig r;
    std::vector<MutableTransaction> txs;
    txs.reserve(kN);
    for (size_t i = 0; i < kN; ++i)
        txs.push_back(make_tx({r.seed()}, {950'000}));
    ASSERT_EQ(total_of(txs[0]), 85u);
    const size_t before = mallinfo2().uordblks;
    for (const auto& tx : txs)
        ASSERT_TRUE(r.pool.add_tx(tx, &r.view));
    const size_t after = mallinfo2().uordblks;
    ASSERT_EQ(r.pool.size(), kN);
    const double per_entry = double(after - before) / kN;
    std::cout << "[A-K7] heap bytes per minimal priced entry (85 B tx, 1 in, 1 out): " << per_entry << std::endl;
    RecordProperty("heap_bytes_per_entry", std::to_string(per_entry));
    EXPECT_GT(per_entry, 85.0);
#endif
}

} // namespace
