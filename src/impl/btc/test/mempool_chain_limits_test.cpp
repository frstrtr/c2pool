// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Bitcoin Core's mempool package limits in the BTC mempool (policy/policy.h):
// at most 25 txs / 101,000 vbytes in a tx's in-pool ancestry and in any of its
// ancestors' descendants, the tx itself included. Refusals are counted
// (too-long-mempool-chain / too-long-mempool-descendants); the package counters
// stay exact as txs leave and as a tx is priced again; and the template
// selection's fixed-point passes stay bounded by the chain depth.
// Rides btc_share_test.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <impl/btc/coin/block.hpp>
#include <impl/btc/coin/mempool.hpp>
#include <impl/btc/coin/transaction.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace {

using btc::coin::Mempool;
using btc::coin::MutableTransaction;
using btc::coin::TxIn;
using btc::coin::TxOut;
using btc::coin::compute_txid;

// Spends (prev, index); `outputs` outputs; an output script of `script_len`.
MutableTransaction spend(const uint256& prev, uint32_t index, size_t outputs = 1, size_t script_len = 22)
{
    MutableTransaction tx;
    tx.version  = 2;
    tx.locktime = 0;
    TxIn in;
    in.prevout.hash  = prev;
    in.prevout.index = index;
    in.sequence      = 0xffffffff;
    tx.vin.push_back(in);
    for (size_t i = 0; i < outputs; ++i) {
        TxOut out;
        out.value = 1000;
        out.scriptPubKey.m_data.assign(script_len, 0x51);
        tx.vout.push_back(out);
    }
    return tx;
}

uint256 coin(unsigned n)
{
    uint256 h;
    h.SetHex(std::to_string(900000 + n));
    return h;
}

uint32_t vsize_of(const MutableTransaction& tx)
{
    uint32_t base = 0, wit = 0, weight = 0;
    btc::coin::compute_tx_weight(tx, base, wit, weight);
    return (weight + 3) / 4;
}

// A tx spending `ins` with `outputs` outputs, its first output script padded
// so that it is exactly `target` vbytes (no witness, no sigop).
MutableTransaction sized(const std::vector<std::pair<uint256, uint32_t>>& ins, uint32_t target, size_t outputs = 1)
{
    MutableTransaction tx = spend(ins.front().first, ins.front().second, outputs);
    for (size_t i = 1; i < ins.size(); ++i) {
        TxIn in;
        in.prevout.hash  = ins[i].first;
        in.prevout.index = ins[i].second;
        in.sequence      = 0xffffffff;
        tx.vin.push_back(in);
    }
    for (int round = 0; round < 4 && vsize_of(tx) != target; ++round) {
        auto& s = tx.vout[0].scriptPubKey.m_data;
        const int64_t delta = static_cast<int64_t>(target) - static_cast<int64_t>(vsize_of(tx));
        s.resize(static_cast<size_t>(static_cast<int64_t>(s.size()) + delta), 0x51);
    }
    EXPECT_EQ(vsize_of(tx), target);
    return tx;
}

MutableTransaction sized(const uint256& prev, uint32_t index, uint32_t target, size_t outputs = 1)
{
    return sized({{prev, index}}, target, outputs);
}

// The deepest in-pool ancestry, walked over the pool's own txs (not its
// counters).
size_t deepest_chain(const Mempool& pool)
{
    const auto txs = pool.all_txs_map();
    size_t deepest = 0;
    for (const auto& [id, tx] : txs) {
        std::set<uint256> seen;
        std::vector<uint256> stack{id};
        while (!stack.empty()) {
            const uint256 h = stack.back();
            stack.pop_back();
            for (const auto& vin : txs.at(h).vin)
                if (txs.count(vin.prevout.hash) && seen.insert(vin.prevout.hash).second)
                    stack.push_back(vin.prevout.hash);
        }
        deepest = std::max(deepest, seen.size() + 1);
    }
    return deepest;
}

// The package counters recounted over the pool's own txs and entry sizes.
std::array<uint64_t, 4> recount(const Mempool& pool, const uint256& id)
{
    const auto txs = pool.all_txs_map();
    auto walk = [&](bool up) {
        std::set<uint256> seen;
        std::vector<uint256> stack{id};
        while (!stack.empty()) {
            const uint256 h = stack.back();
            stack.pop_back();
            if (up) {
                for (const auto& vin : txs.at(h).vin)
                    if (txs.count(vin.prevout.hash) && seen.insert(vin.prevout.hash).second)
                        stack.push_back(vin.prevout.hash);
                continue;
            }
            for (const auto& [cid, ctx] : txs)
                for (const auto& vin : ctx.vin)
                    if (vin.prevout.hash == h && seen.insert(cid).second)
                        stack.push_back(cid);
        }
        return seen;
    };
    auto vsize = [&](const uint256& h) { return static_cast<uint64_t>(pool.get_entry(h)->vsize()); };
    std::array<uint64_t, 4> r{1, vsize(id), 1, vsize(id)};
    for (const auto& a : walk(true)) {
        ++r[0];
        r[1] += vsize(a);
    }
    for (const auto& d : walk(false)) {
        ++r[2];
        r[3] += vsize(d);
    }
    return r;
}

// OP_HASH160 <20 bytes> OP_EQUAL.
std::vector<unsigned char> p2sh_script()
{
    std::vector<unsigned char> s{0xa9, 0x14};
    s.insert(s.end(), 20, 0x33);
    s.push_back(0x87);
    return s;
}

// A push-only scriptSig whose one push is a redeem script of n OP_CHECKSIG:
// against a P2SH prevout, n sigops at cost 4n (20 x 4n / 4 = 20n vbytes).
std::vector<unsigned char> checksig_redeem_push(size_t n)
{
    std::vector<unsigned char> s{0x4c, static_cast<unsigned char>(n)};   // OP_PUSHDATA1
    s.insert(s.end(), n, 0xac);
    return s;
}

core::coin::Coin view_coin(int64_t value, std::vector<unsigned char> script)
{
    core::coin::Coin c;
    c.value               = value;
    c.scriptPubKey.m_data = std::move(script);
    c.height              = 1;
    return c;
}

}  // namespace

TEST(BtcMempoolChainLimits, CoreValues)
{
    EXPECT_EQ(btc::coin::kMaxAncestorCount, 25u);
    EXPECT_EQ(btc::coin::kMaxAncestorVsize, 101'000u);
    EXPECT_EQ(btc::coin::kMaxDescendantCount, 25u);
    EXPECT_EQ(btc::coin::kMaxDescendantVsize, 101'000u);
}

// A 5,000-link chain with rising feerates: no tx past 25 deep is admitted,
// and the selection's passes stay within the depth.
TEST(BtcMempoolChainLimits, LongChainIsCutAndSelectionStaysBounded)
{
    Mempool pool;
    uint256 prev = coin(1);
    size_t admitted = 0;
    std::vector<bool> in_pool;
    for (unsigned i = 0; i < 5000; ++i) {
        const auto tx = spend(prev, 0);
        const bool ok = pool.add_tx(tx);
        in_pool.push_back(ok);
        if (ok) {
            ++admitted;
            pool.set_tx_fee(compute_txid(tx), 1000 + i);   // each child out-pays its parent
        }
        prev = compute_txid(tx);
    }
    // The first 25 links are admitted, the 26th is refused.
    for (unsigned i = 0; i < 25; ++i)
        EXPECT_TRUE(in_pool[i]) << i;
    EXPECT_FALSE(in_pool[25]);
    EXPECT_GE(pool.refused_too_long_chain(), 1u);
    EXPECT_LT(admitted, 5000u);
    // A refused link leaves its child parentless in the pool: a new chain
    // starts there, and no entry is ever deeper than 25.
    prev = coin(1);
    for (unsigned i = 0; i < 5000; ++i) {
        const auto tx = spend(prev, 0);
        prev = compute_txid(tx);
        if (auto p = pool.package_of(prev))
            EXPECT_LE((*p)[0], 25u) << "link " << i;
    }
    auto [sel, fees] = pool.get_sorted_txs_with_fees(4'000'000);
    EXPECT_GT(sel.size(), 0u);
    EXPECT_LE(pool.last_selection_passes(), 26u);   // the depth, plus the pass that adds nothing
}

// A parent's descendants: 24 children fill its package (25). Core's CPFP
// carve-out lets one more small child with that single ancestor in (26); a
// large one, or a 26th child, is refused.
TEST(BtcMempoolChainLimits, DescendantLimitAndCarveOut)
{
    EXPECT_EQ(btc::coin::kExtraDescendantTxVsize, 10'000u);
    Mempool pool;
    const auto parent = spend(coin(2), 0, /*outputs=*/30);
    ASSERT_TRUE(pool.add_tx(parent));
    const uint256 pid = compute_txid(parent);
    for (uint32_t i = 0; i < 24; ++i)
        ASSERT_TRUE(pool.add_tx(spend(pid, i))) << i;
    EXPECT_EQ((*pool.package_of(pid))[2], 25u);
    EXPECT_FALSE(pool.add_tx(spend(pid, 24, 1, /*script_len=*/12'000)));   // over 10,000 vbytes
    EXPECT_EQ(pool.refused_too_long_descendants(), 1u);
    EXPECT_TRUE(pool.add_tx(spend(pid, 25)));                               // the carve-out
    EXPECT_EQ((*pool.package_of(pid))[2], 26u);
    EXPECT_FALSE(pool.add_tx(spend(pid, 26)));
    EXPECT_EQ(pool.refused_too_long_descendants(), 2u);
}

// Children before parents: a 5,000-link chain offered child first never
// links into a chain deeper than 25, and a gap filled between two 24-link
// pieces is refused.
TEST(BtcMempoolChainLimits, ChildFirstOrderAndGapFillAreHeldToTheLimit)
{
    std::vector<MutableTransaction> chain;
    uint256 prev = coin(6);
    for (unsigned i = 0; i < 5000; ++i) {
        chain.push_back(spend(prev, 0));
        prev = compute_txid(chain.back());
    }
    Mempool pool;
    for (size_t i = chain.size(); i-- > 0;) {
        if (pool.add_tx(chain[i]))
            pool.set_tx_fee(compute_txid(chain[i]), 1000 + i);
    }
    for (const auto& tx : chain)
        if (auto p = pool.package_of(compute_txid(tx))) {
            EXPECT_LE((*p)[0], 25u);
            EXPECT_LE((*p)[2], 25u);
        }
    // A late parent of 25 already in the pool fails on its own descendants.
    EXPECT_GE(pool.refused_too_long_chain() + pool.refused_too_long_descendants(), 1u);
    auto [sel, fees] = pool.get_sorted_txs_with_fees(4'000'000);
    EXPECT_LE(pool.last_selection_passes(), 26u);

    // Gap fill: links 0..23 and 25..48 in the pool, link 24 offered last.
    Mempool gap;
    for (size_t i = 0; i < 49; ++i)
        if (i != 24)
            ASSERT_TRUE(gap.add_tx(chain[i])) << i;
    EXPECT_FALSE(gap.add_tx(chain[24]));   // the first piece's root would get 48 descendants
    EXPECT_EQ(gap.refused_too_long_chain() + gap.refused_too_long_descendants(), 1u);
}

// A parent that arrives after its children counts them as its own
// descendants: with 24 children in the pool it is admitted (25 with itself);
// with 25 it is refused (too-long-mempool-descendants); and so is one whose
// children's vbytes take its package past 101,000.
TEST(BtcMempoolChainLimits, ALateParentCountsItsChildren)
{
    const auto parent = spend(coin(7), 0, /*outputs=*/30);
    const uint256 pid = compute_txid(parent);

    Mempool ok;
    for (uint32_t i = 0; i < 24; ++i)
        ASSERT_TRUE(ok.add_tx(spend(pid, i))) << i;
    ASSERT_TRUE(ok.add_tx(parent));
    EXPECT_EQ((*ok.package_of(pid))[2], 25u);

    Mempool over;
    for (uint32_t i = 0; i < 25; ++i)
        ASSERT_TRUE(over.add_tx(spend(pid, i))) << i;
    EXPECT_FALSE(over.add_tx(parent));
    EXPECT_EQ(over.refused_too_long_descendants(), 1u);
    EXPECT_FALSE(over.package_of(pid).has_value());

    // Two children of ~50,160 vbytes and the ~980-vbyte parent: ~101,300.
    Mempool big;
    ASSERT_TRUE(big.add_tx(spend(pid, 0, 1, /*script_len=*/50'100)));
    ASSERT_TRUE(big.add_tx(spend(pid, 1, 1, /*script_len=*/50'100)));
    EXPECT_FALSE(big.add_tx(parent));
    EXPECT_EQ(big.refused_too_long_descendants(), 1u);
}

// Sizes are Core's sigop-adjusted vsize (GetVirtualTransactionSize with
// DEFAULT_BYTES_PER_SIGOP 20): an output of n OP_CHECKSIG costs 4n, so
// 20n vbytes. Two links of 2,525 make exactly 101,000 and are admitted; a
// second link of 2,526 makes 101,020 and is refused, though its plain
// size is a few hundred vbytes.
TEST(BtcMempoolChainLimits, SizesAreSigopAdjusted)
{
    auto checksigs = [](const uint256& prev, size_t n) {
        auto tx = spend(prev, 0);
        tx.vout[0].scriptPubKey.m_data.assign(n, 0xac);   // OP_CHECKSIG
        return tx;
    };
    Mempool pool;
    const auto a = checksigs(coin(30), 2525);
    ASSERT_TRUE(pool.add_tx(a));
    EXPECT_EQ((*pool.package_of(compute_txid(a)))[1], 50'500u);
    const auto over = checksigs(compute_txid(a), 2526);
    EXPECT_FALSE(pool.add_tx(over));
    EXPECT_EQ(pool.refused_too_long_chain(), 1u);
    const auto b = checksigs(compute_txid(a), 2525);
    EXPECT_TRUE(pool.add_tx(b));
    EXPECT_EQ((*pool.package_of(compute_txid(b)))[1], 101'000u);
    EXPECT_EQ((*pool.package_of(compute_txid(a)))[3], 101'000u);
}

// First seen wins: a second spender of a claimed outpoint is refused before
// the limits are judged. A 50-link chain offered out of order, with another
// spender of one of its outpoints in between, never has an ancestry deeper
// than 25 (walked over the pool's own txs), and the selection's passes stay
// bounded.
TEST(BtcMempoolChainLimits, ASecondSpenderIsRefused)
{
    std::vector<MutableTransaction> t;
    uint256 prev = coin(40);
    for (unsigned i = 0; i < 50; ++i) {
        t.push_back(spend(prev, 0));
        prev = compute_txid(t.back());
    }
    Mempool pool;
    for (size_t i = 25; i < 50; ++i)
        ASSERT_TRUE(pool.add_tx(t[i])) << i;
    const auto second = spend(compute_txid(t[24]), 0, 1, /*script_len=*/23);
    EXPECT_FALSE(pool.add_tx(second));
    EXPECT_EQ(pool.refused_conflict(), 1u);
    for (size_t i = 24; i >= 1; --i)
        pool.add_tx(t[i]);
    for (const auto& [id, tx] : pool.all_txs_map())
        pool.set_tx_fee(id, 1000 + (*pool.package_of(id))[0]);
    EXPECT_LE(deepest_chain(pool), 25u);
    auto [sel, fees] = pool.get_sorted_txs_with_fees(4'000'000);
    EXPECT_LE(pool.last_selection_passes(), 26u);
}

// The four vsize checks at 101,000 (admitted) and 101,001 (refused).
TEST(BtcMempoolChainLimits, EachVsizeLimitAtItsEdge)
{
    auto run = [](uint32_t extra, auto&& build) {
        Mempool pool;
        return build(pool, extra);
    };
    // Its own ancestry: a 50,000-vbyte parent and a 51,000(+1) child.
    auto own_ancestry = [](Mempool& pool, uint32_t extra) {
        const auto p = sized(coin(50), 0, 50'000);
        EXPECT_TRUE(pool.add_tx(p));
        return pool.add_tx(sized(compute_txid(p), 0, 51'000 + extra));
    };
    EXPECT_TRUE(run(0, own_ancestry));
    EXPECT_FALSE(run(1, own_ancestry));
    // Its own descendants: a late parent of a 51,000-vbyte child.
    auto own_descendants = [](Mempool& pool, uint32_t extra) {
        const auto x = sized(coin(51), 0, 50'000 + extra);
        EXPECT_TRUE(pool.add_tx(sized(compute_txid(x), 0, 51'000)));
        return pool.add_tx(x);
    };
    EXPECT_TRUE(run(0, own_descendants));
    EXPECT_FALSE(run(1, own_descendants));
    // An ancestor's descendants: A (30,000) has a child of 40,000; x is
    // 31,000(+1), past the carve-out's size.
    auto ancestor_descendants = [](Mempool& pool, uint32_t extra) {
        const auto a = sized(coin(52), 0, 30'000, /*outputs=*/2);
        EXPECT_TRUE(pool.add_tx(a));
        EXPECT_TRUE(pool.add_tx(sized(compute_txid(a), 0, 40'000)));
        return pool.add_tx(sized(compute_txid(a), 1, 31'000 + extra));
    };
    EXPECT_TRUE(run(0, ancestor_descendants));
    EXPECT_FALSE(run(1, ancestor_descendants));
    // A descendant's ancestry: d (40,000) spends q (30,000) and the late x
    // (31,000(+1)).
    auto descendant_ancestry = [](Mempool& pool, uint32_t extra) {
        const auto q = sized(coin(53), 0, 30'000);
        const auto x = sized(coin(54), 0, 31'000 + extra);
        EXPECT_TRUE(pool.add_tx(q));
        EXPECT_TRUE(pool.add_tx(sized({{compute_txid(q), 0}, {compute_txid(x), 0}}, 40'000)));
        return pool.add_tx(x);
    };
    EXPECT_TRUE(run(0, descendant_ancestry));
    EXPECT_FALSE(run(1, descendant_ancestry));
}

// The carve-out: its 10,000-vbyte bonus; not for a tx with two in-pool
// ancestors; not for one with an in-pool descendant.
TEST(BtcMempoolChainLimits, TheCarveOutsConditions)
{
    {   // the vsize bonus: A (50,000) and a child (50,000), then a small one
        Mempool pool;
        const auto a = sized(coin(55), 0, 50'000, 2);
        ASSERT_TRUE(pool.add_tx(a));
        ASSERT_TRUE(pool.add_tx(sized(compute_txid(a), 0, 50'000)));
        EXPECT_TRUE(pool.add_tx(sized(compute_txid(a), 1, 1'100)));   // 101,100: within the bonus
    }
    {   // two in-pool ancestors: A's 24 descendants are B and 23 more; a child of B
        Mempool pool;
        const auto a = spend(coin(56), 0, /*outputs=*/24);
        ASSERT_TRUE(pool.add_tx(a));
        const auto b = spend(compute_txid(a), 0, /*outputs=*/2);
        ASSERT_TRUE(pool.add_tx(b));
        for (uint32_t i = 1; i < 24; ++i)
            ASSERT_TRUE(pool.add_tx(spend(compute_txid(a), i))) << i;
        EXPECT_FALSE(pool.add_tx(spend(compute_txid(b), 1)));
    }
    {   // an in-pool descendant: A has 23 children; x arrives after its own child
        Mempool pool;
        const auto a = spend(coin(57), 0, /*outputs=*/24);
        ASSERT_TRUE(pool.add_tx(a));
        for (uint32_t i = 0; i < 23; ++i)
            ASSERT_TRUE(pool.add_tx(spend(compute_txid(a), i))) << i;
        const auto x = spend(compute_txid(a), 23);
        ASSERT_TRUE(pool.add_tx(spend(compute_txid(x), 0)));
        EXPECT_FALSE(pool.add_tx(x));   // A would hold 26
    }
}

// An ancestor that overflows only through x's own descendants: A has 20
// children; x, A's 21st, arrives after a chain of 5 below it (27).
TEST(BtcMempoolChainLimits, AnAncestorCountsTheNewcomersDescendants)
{
    Mempool pool;
    const auto a = spend(coin(58), 0, /*outputs=*/21);
    ASSERT_TRUE(pool.add_tx(a));
    for (uint32_t i = 0; i < 20; ++i)
        ASSERT_TRUE(pool.add_tx(spend(compute_txid(a), i))) << i;
    const auto x = spend(compute_txid(a), 20);
    uint256 p = compute_txid(x);
    for (int i = 0; i < 5; ++i) {
        const auto d = spend(p, 0);
        ASSERT_TRUE(pool.add_tx(d)) << i;
        p = compute_txid(d);
    }
    EXPECT_FALSE(pool.add_tx(x));
    EXPECT_EQ(pool.refused_too_long_descendants(), 1u);
}

// The carve-out's size at its edge: A with 24 children takes a 25th of
// 10,000 vbytes (26 in A's package), not one of 10,001.
TEST(BtcMempoolChainLimits, TheCarveOutsSizeAtItsEdge)
{
    auto run = [](uint32_t vx) {
        Mempool pool;
        const auto a = spend(coin(74), 0, /*outputs=*/25);
        EXPECT_TRUE(pool.add_tx(a));
        for (uint32_t i = 0; i < 24; ++i)
            EXPECT_TRUE(pool.add_tx(spend(compute_txid(a), i))) << i;
        return pool.add_tx(sized(compute_txid(a), 24, vx));
    };
    EXPECT_TRUE(run(10'000));
    EXPECT_FALSE(run(10'001));
}

// The carve-out's vbytes at their edge: A (30,000) has children of 40,000
// and 31,000 (101,000) and takes x1 (5,000) on the bonus; x2 of 5,000 makes
// 111,000 and is admitted, one of 5,001 is not.
TEST(BtcMempoolChainLimits, TheCarveOutsBonusAtItsEdge)
{
    auto run = [](uint32_t x2) {
        Mempool pool;
        const auto a = sized(coin(75), 0, 30'000, /*outputs=*/4);
        EXPECT_TRUE(pool.add_tx(a));
        EXPECT_TRUE(pool.add_tx(sized(compute_txid(a), 0, 40'000)));
        EXPECT_TRUE(pool.add_tx(sized(compute_txid(a), 1, 31'000)));
        EXPECT_TRUE(pool.add_tx(sized(compute_txid(a), 2, 5'000)));
        return pool.add_tx(sized(compute_txid(a), 3, x2));
    };
    EXPECT_TRUE(run(5'000));
    EXPECT_FALSE(run(5'001));
}

// A descendant's ancestry at 25 and 26: c spends the late x (12 ancestors)
// and the tip of its own chain of 11 (admitted) or 12 (refused).
TEST(BtcMempoolChainLimits, ADescendantsAncestryAtItsEdge)
{
    auto run = [](unsigned q_links) {
        Mempool pool;
        uint256 p = coin(60);
        for (int i = 0; i < 12; ++i) {
            const auto tx = spend(p, 0);
            EXPECT_TRUE(pool.add_tx(tx));
            p = compute_txid(tx);
        }
        const auto x = spend(p, 0);
        uint256 q = coin(61);
        for (unsigned i = 0; i < q_links; ++i) {
            const auto tx = spend(q, 0);
            EXPECT_TRUE(pool.add_tx(tx));
            q = compute_txid(tx);
        }
        MutableTransaction c = spend(compute_txid(x), 0);
        TxIn in;
        in.prevout.hash  = q;
        in.prevout.index = 0;
        in.sequence      = 0xffffffff;
        c.vin.push_back(in);
        EXPECT_TRUE(pool.add_tx(c));
        return pool.add_tx(x);
    };
    EXPECT_TRUE(run(11));    // c's ancestry: 11 + 12 + x + c = 25
    EXPECT_FALSE(run(12));   // 26
}

// Sizes are rounded up (Core: (weight + 3) / 4): a witness tx's weight is
// not a multiple of 4. And the package sums: a chain a <- b <- c.
TEST(BtcMempoolChainLimits, SizesRoundUpAndPackagesSum)
{
    Mempool pool;
    auto w = spend(coin(62), 0);
    w.vin[0].scriptWitness.stack.push_back({0x01});
    uint32_t base = 0, wit = 0, weight = 0;
    btc::coin::compute_tx_weight(w, base, wit, weight);
    ASSERT_NE(weight % 4, 0u);
    ASSERT_TRUE(pool.add_tx(w));
    EXPECT_EQ((*pool.package_of(compute_txid(w)))[1], (weight + 3) / 4);

    const auto a = sized(coin(63), 0, 1'000);
    const auto b = sized(compute_txid(a), 0, 2'000);
    const auto c = sized(compute_txid(b), 0, 4'000);
    for (const auto* tx : {&a, &b, &c})
        ASSERT_TRUE(pool.add_tx(*tx));
    EXPECT_EQ((*pool.package_of(compute_txid(a)))[3], 7'000u);
    EXPECT_EQ((*pool.package_of(compute_txid(b)))[1], 3'000u);
    EXPECT_EQ((*pool.package_of(compute_txid(b)))[3], 6'000u);
    EXPECT_EQ((*pool.package_of(compute_txid(c)))[1], 7'000u);
}

// The size limits: 101,000 vbytes of ancestry. Two txs of ~50,000 vbytes
// make it (one tx is at most 400,000 WU, Core's standard size).
TEST(BtcMempoolChainLimits, AncestorSizeLimit)
{
    Mempool pool;
    const auto half = spend(coin(3), 0, 1, /*script_len=*/49'950);            // ~50,000 vbytes
    const auto big = spend(compute_txid(half), 0, 1, /*script_len=*/49'950);  // and its child
    ASSERT_TRUE(pool.add_tx(half));
    ASSERT_TRUE(pool.add_tx(big));
    const auto bp = *pool.package_of(compute_txid(big));
    ASSERT_GT(bp[1], 99'900u);
    ASSERT_LE(bp[1], 101'000u);
    const auto child = spend(compute_txid(big), 0, 1, /*script_len=*/2'000);
    EXPECT_FALSE(pool.add_tx(child));
    EXPECT_EQ(pool.refused_too_long_chain(), 1u);
}

// Counters stay exact when a tx leaves from the middle of a chain, or its
// root confirms.
TEST(BtcMempoolChainLimits, CountersFollowRemovals)
{
    Mempool pool;
    const auto a = spend(coin(4), 0);
    const auto b = spend(compute_txid(a), 0);
    const auto c = spend(compute_txid(b), 0);
    ASSERT_TRUE(pool.add_tx(a));
    ASSERT_TRUE(pool.add_tx(b));
    ASSERT_TRUE(pool.add_tx(c));
    EXPECT_EQ((*pool.package_of(compute_txid(a)))[2], 3u);
    EXPECT_EQ((*pool.package_of(compute_txid(c)))[0], 3u);

    pool.remove_tx(compute_txid(b));   // the middle leaves
    EXPECT_EQ((*pool.package_of(compute_txid(a)))[2], 1u);
    EXPECT_EQ((*pool.package_of(compute_txid(c)))[0], 1u);

    Mempool p2;
    ASSERT_TRUE(p2.add_tx(a));
    ASSERT_TRUE(p2.add_tx(b));
    btc::coin::BlockType block;
    block.m_txs.push_back(a);   // the root confirms
    p2.remove_for_block(block);
    const auto pb = *p2.package_of(compute_txid(b));
    EXPECT_EQ(pb[0], 1u);
    EXPECT_EQ(pb[2], 1u);
}

// A child with several inputs arrives first (its parents missing), then
// chains of 23 end in each of its parents: its ancestry stays within 25 --
// the parent that would take it past the limit is refused.
TEST(BtcMempoolChainLimits, ManyChainsIntoOneChildAreHeldToTheLimit)
{
    constexpr unsigned kChains = 3, kLinks = 23;
    std::vector<std::vector<MutableTransaction>> chains(kChains);
    for (unsigned c = 0; c < kChains; ++c) {
        uint256 prev = coin(100 + c);
        for (unsigned i = 0; i < kLinks; ++i) {
            chains[c].push_back(spend(prev, 0));
            prev = compute_txid(chains[c].back());
        }
    }
    MutableTransaction d;
    d.version  = 2;
    d.locktime = 0;
    for (unsigned c = 0; c < kChains; ++c) {
        TxIn in;
        in.prevout.hash  = compute_txid(chains[c].back());
        in.prevout.index = 0;
        in.sequence      = 0xffffffff;
        d.vin.push_back(in);
    }
    TxOut out;
    out.value = 1000;
    out.scriptPubKey.m_data.assign(22, 0x51);
    d.vout.push_back(out);

    Mempool pool;
    ASSERT_TRUE(pool.add_tx(d));   // its parents are missing
    for (const auto& tx : chains[0])
        ASSERT_TRUE(pool.add_tx(tx));
    EXPECT_EQ((*pool.package_of(compute_txid(d)))[0], kLinks + 1u);
    for (size_t i = 0; i + 1 < kLinks; ++i)
        ASSERT_TRUE(pool.add_tx(chains[1][i]));
    EXPECT_FALSE(pool.add_tx(chains[1].back()));   // would give d 2 x 23 ancestors
    EXPECT_EQ(pool.refused_too_long_chain(), 1u);
    EXPECT_LE((*pool.package_of(compute_txid(d)))[0], 25u);
}

// A tx whose prevout is missing at admission is sized on its legacy sigops,
// a lower bound. Once recompute_unknown_fees prices it, its size, the
// packages it is in and its place in the selection follow. C spends P's
// P2SH output with a redeem script of 200 OP_CHECKSIG (cost 800, 4,000
// vbytes) and arrives before P.
TEST(BtcMempoolChainLimits, ARepricedTxIsCountedAgain)
{
    core::coin::UTXOViewCache view(nullptr);
    view.add_coin(core::coin::Outpoint(coin(70), 0), view_coin(100'000, {0x51}));
    auto p = spend(coin(70), 0);
    p.vout[0].value               = 10'000;
    p.vout[0].scriptPubKey.m_data = p2sh_script();
    auto c = spend(compute_txid(p), 0);
    c.vin[0].scriptSig.m_data = checksig_redeem_push(200);
    c.vout[0].value           = 6'000;   // a fee of 4,000: 1 sat/vbyte at 4,000 vbytes
    const uint256 pid = compute_txid(p), cid = compute_txid(c);
    ASSERT_LT(vsize_of(c), 400u);

    Mempool pool;
    ASSERT_TRUE(pool.add_tx(c));   // P is missing
    EXPECT_FALSE(pool.get_entry(cid)->sigops_known);
    EXPECT_EQ(pool.get_entry(cid)->vsize(), vsize_of(c));
    ASSERT_TRUE(pool.add_tx(p, &view));
    EXPECT_FALSE(pool.get_entry(cid)->fee_known);
    const uint64_t pv = pool.get_entry(pid)->vsize();
    EXPECT_EQ((*pool.package_of(pid))[3], pv + vsize_of(c));

    // D, on its own at 5 sat/vbyte: below C's feerate at its legacy size
    // (about 14), above its priced one (1).
    const auto d = spend(coin(71), 0);
    ASSERT_TRUE(pool.add_tx(d));
    pool.set_tx_fee(compute_txid(d), 5 * vsize_of(d));

    EXPECT_EQ(pool.recompute_unknown_fees(&view), 1);
    const auto ce = *pool.get_entry(cid);
    EXPECT_TRUE(ce.sigops_known);
    EXPECT_EQ(ce.sigop_cost, 800);
    EXPECT_EQ(ce.vsize(), 4'000u);
    EXPECT_EQ(ce.fee, 4'000u);
    EXPECT_DOUBLE_EQ(ce.feerate(), 1.0);
    EXPECT_EQ((*pool.package_of(pid))[3], pv + 4'000);
    EXPECT_EQ((*pool.package_of(cid))[1], pv + 4'000);
    EXPECT_EQ(*pool.package_of(pid), recount(pool, pid));
    EXPECT_EQ(*pool.package_of(cid), recount(pool, cid));

    auto [sel, fees] = pool.get_sorted_txs_with_fees(4'000'000);
    std::vector<uint256> order;
    for (const auto& s : sel)
        order.push_back(compute_txid(s.tx));
    EXPECT_EQ(order, (std::vector<uint256>{pid, compute_txid(d), cid}));
}

// Two txs priced in one recompute_unknown_fees, one an ancestor of the
// other's parent: every entry's counters equal a recount. X (a P2SH prevout
// missing at admission; 4,000 vbytes once priced) <- M <- G, and Y spends M
// and a coin missing at admission. Y comes first in the pool's (txid) order.
TEST(BtcMempoolChainLimits, CountersAfterARepricingEqualARecount)
{
    const uint256 k = coin(72), q = coin(73);
    auto x = spend(k, 0);
    x.vin[0].scriptSig.m_data = checksig_redeem_push(200);
    x.vout[0].value           = 50'000;
    const auto m = spend(compute_txid(x), 0, /*outputs=*/2);
    const auto g = spend(compute_txid(m), 0);
    MutableTransaction y;
    for (size_t len = 22; len < 86; ++len) {
        y = spend(compute_txid(m), 1, 1, len);
        TxIn in;
        in.prevout.hash  = q;
        in.prevout.index = 0;
        in.sequence      = 0xffffffff;
        y.vin.push_back(in);
        if (compute_txid(y) < compute_txid(x))
            break;
    }
    ASSERT_TRUE(compute_txid(y) < compute_txid(x));

    const std::array<const MutableTransaction*, 4> all{&x, &m, &g, &y};
    Mempool pool;
    for (const auto* tx : all)
        ASSERT_TRUE(pool.add_tx(*tx));
    core::coin::UTXOViewCache view(nullptr);
    view.add_coin(core::coin::Outpoint(k, 0), view_coin(100'000, p2sh_script()));
    view.add_coin(core::coin::Outpoint(q, 0), view_coin(100'000, {0x51}));
    EXPECT_EQ(pool.recompute_unknown_fees(&view), 4);
    EXPECT_EQ(pool.get_entry(compute_txid(x))->vsize(), 4'000u);
    for (const auto* tx : all)
        EXPECT_EQ(*pool.package_of(compute_txid(*tx)), recount(pool, compute_txid(*tx))) << compute_txid(*tx);
}
