// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The pool's memory bounds (ltc::coin::Mempool, LTC and DOGE pools; rides
// share_test):
//   - the entry cap: past it a class entry goes first, else the priced entry
//     with the lowest feerate, each with its in-pool descendants; an entry
//     whose parent made room for it is refused (mempool_full);
//   - the size cap counts base + witness bytes;
//   - total_bytes == sum(base + witness), base_bytes == sum(base), the class
//     gauges and the feerate index equal a recount after any mix of
//     operations, and all are 0 once cleared;
//   - the unanchored class (fee unknown with a view, or an in-pool parent in
//     it): 100 entries, the 101st evicts one picked by the RNG, never an
//     entry outside it; expiry at 20 minutes; out of it once priced;
//   - a child priced from a class parent's outputs is in the class and goes
//     with its parent;
//   - DOGE on a full view parks unknown inputs as orphans (the class stays
//     empty); on a partial view the class bounds hold;
//   - a block's conflict leaves with its in-pool descendants;
//   - class entries dropped lately still complete a compact block (the
//     extra-txn ring).
// The weight bound at its edge (LTC 400,000 / 400,001, DOGE 399,999 /
// 400,000) is pinned by mempool_script_verify_test.
// ---------------------------------------------------------------------------
#include "doge_utxo_lane_harness.hpp"

#include <impl/ltc/coin/compact_blocks.hpp>

#include <random>
#include <set>

namespace {

constexpr uint32_t TIP = 3'000'001;
constexpr time_t   T0 = 1'800'000'000;

uint256 id_of(uint32_t n, uint8_t salt)
{
    uint256 h;
    h.data()[0] = static_cast<uint8_t>(n);
    h.data()[1] = static_cast<uint8_t>(n >> 8);
    h.data()[2] = static_cast<uint8_t>(n >> 16);
    h.data()[30] = salt;
    h.data()[31] = 0x5a;
    return h;
}

std::string code_of(const std::optional<Mempool::Reject>& r)
{
    return r ? Mempool::reject_code_name(r->code) : std::string("admitted");
}

/// A pool on a partial view (no sync state: an input it lacks is admitted
/// fee-unknown), with the test's clock and RNG.
struct Pool {
    Mempool pool;
    core::coin::UTXOViewCache view{nullptr};
    time_t now{T0};
    std::vector<uint64_t> picks;   // the RNG's values in turn (0 once used up)
    size_t next_pick{0};

    explicit Pool(core::coin::ChainLimits limits = core::coin::LTC_LIMITS,
                  size_t max_bytes = Mempool::DEFAULT_MAX_BYTES,
                  time_t expiry = Mempool::DEFAULT_EXPIRY_SECS)
        : pool(limits, max_bytes, expiry)
    {
        pool.set_tip_height(TIP);
        pool.set_utxo(&view);
        pool.set_clock([this] { return now; });
        pool.set_rng([this] { return next_pick < picks.size() ? picks[next_pick++] : uint64_t{0}; });
    }

    /// A tx on a coin the view holds: priced at admission (`fee` sat).
    MutableTransaction priced(uint32_t n, size_t witness = 0, int64_t fee = 100'000)
    {
        const uint256 prev = id_of(n, 0xc0);
        view.add_coin(Outpoint(prev, 0), coin_of(1'000'000, 1, false));
        auto tx = spend(prev, 0, 1'000'000 - fee, static_cast<uint8_t>(n));
        if (witness)
            tx.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(witness, 0x30));
        return tx;
    }

    /// A tx on an input neither the view nor the pool holds: fee-unknown.
    static MutableTransaction unknown(uint32_t n)
    {
        return spend(id_of(n, 0x0d), 0, 1000, static_cast<uint8_t>(n));
    }

    /// The coin unknown(n) spends, put in the view.
    void reveal(uint32_t n) { view.add_coin(Outpoint(id_of(n, 0x0d), 0), coin_of(5000, 1, false)); }

    std::optional<Mempool::Reject> admit(const MutableTransaction& tx, const std::string& peer = std::string())
    {
        return pool.admit(tx, &view, peer);
    }
};

/// A child spending output 0 of `parent`, at a fee its sender picks.
MutableTransaction child_of(const MutableTransaction& parent, int64_t fee, uint8_t tag)
{
    MutableTransaction child = spend(txid_of(parent), 0, parent.vout[0].value - fee, tag);
    return child;
}

/// Every byte and class gauge against a recount of the pool's entries.
void expect_recount(const Mempool& pool, const std::string& step)
{
    const auto s = pool.get_summary();
    size_t base = 0, total = 0, cls = 0, cls_bytes = 0, priced = 0;
    for (const auto& e : s.entries) {
        const size_t t = size_t{e.weight} - 3 * size_t{e.base_size};   // base + witness
        base += e.base_size;
        total += t;
        if (pool.is_unanchored(e.txid)) {
            ++cls;
            cls_bytes += t;
        }
        priced += e.fee_known ? 1 : 0;
    }
    EXPECT_EQ(pool.base_bytes(), base) << step;
    EXPECT_EQ(pool.byte_size(), base) << step;
    EXPECT_EQ(pool.total_bytes(), total) << step;
    EXPECT_EQ(s.total_bytes, total) << step;
    EXPECT_EQ(pool.unanchored_entries(), cls) << step;
    EXPECT_EQ(pool.unanchored_bytes(), cls_bytes) << step;
    EXPECT_EQ(pool.feerate_index_size(), priced) << step;
    EXPECT_EQ(pool.priced_count(), priced) << step;
    EXPECT_LE(cls, Mempool::UNANCHORED_MAX_ENTRIES) << step;
    const auto m = pool.memory_stats_json();
    EXPECT_EQ(m["entries"].get<size_t>(), s.entries.size()) << step;
    EXPECT_EQ(m["total_bytes"].get<size_t>(), total) << step;
    EXPECT_EQ(m["base_bytes"].get<size_t>(), base) << step;
    EXPECT_EQ(m["unanchored"]["entries"].get<size_t>(), cls) << step;
    EXPECT_EQ(m["unanchored"]["bytes"].get<size_t>(), cls_bytes) << step;
    // At most 3 senders here: the top 3 are all of them.
    size_t peer_txs = 0, peer_bytes = 0, peer_cls = 0;
    for (const auto& p : m["peers_top3"]) {
        peer_txs += p["txs"].get<size_t>();
        peer_bytes += p["bytes"].get<size_t>();
        peer_cls += p["unanchored"].get<size_t>();
    }
    EXPECT_EQ(peer_txs, s.entries.size()) << step;
    EXPECT_EQ(peer_bytes, total) << step;
    EXPECT_EQ(peer_cls, cls) << step;
}

} // namespace

// A-K0
TEST(MempoolMemoryBounds, EntryCapTakesAClassEntryFirstThenTheLowestFeerateWithDescendants)
{
    Pool f;
    f.pool.set_max_txs(4);
    const auto p2 = f.priced(2);                       // the oldest, 100,000 sat
    const auto p1 = f.priced(1, 0, 50'000);            // the lowest feerate
    const auto c1 = child_of(p1, 200'000, 0x71);       // its child pays more
    const auto u1 = Pool::unknown(1);
    for (const auto* tx : {&p2, &p1, &c1, &u1}) {
        ASSERT_EQ(code_of(f.admit(*tx)), "admitted");
        ++f.now;
    }
    ASSERT_EQ(f.pool.size(), 4u);
    ASSERT_TRUE(f.pool.is_unanchored(txid_of(u1)));
    ASSERT_FALSE(f.pool.is_unanchored(txid_of(c1)));

    const auto p3 = f.priced(3);
    ASSERT_EQ(code_of(f.admit(p3)), "admitted");
    ++f.now;
    EXPECT_EQ(f.pool.size(), 4u);
    EXPECT_FALSE(f.pool.contains(txid_of(u1))) << "a class entry goes first";
    EXPECT_TRUE(f.pool.contains(txid_of(p1)));

    const auto p4 = f.priced(4);
    ASSERT_EQ(code_of(f.admit(p4)), "admitted");
    EXPECT_FALSE(f.pool.contains(txid_of(p1))) << "then the lowest feerate";
    EXPECT_FALSE(f.pool.contains(txid_of(c1))) << "with its in-pool descendants";
    EXPECT_TRUE(f.pool.contains(txid_of(p2))) << "the oldest stays: its feerate is higher";
    EXPECT_TRUE(f.pool.contains(txid_of(p3)));
    EXPECT_TRUE(f.pool.contains(txid_of(p4)));
    EXPECT_EQ(f.pool.size(), 3u);
    EXPECT_EQ(f.pool.memory_stats_json()["count_cap_evicted"].get<uint64_t>(), 3u);
    expect_recount(f.pool, "entry cap");
}

// A-K0: room made by taking the new entry's parent refuses the entry.
TEST(MempoolMemoryBounds, EntryWhoseParentMadeRoomIsRefused)
{
    Pool f;
    f.pool.set_max_txs(2);
    const auto p1 = f.priced(1, 0, 50'000);   // the lowest feerate: the victim
    const auto p2 = f.priced(2);
    ASSERT_EQ(code_of(f.admit(p1)), "admitted");
    ++f.now;
    ASSERT_EQ(code_of(f.admit(p2)), "admitted");
    ++f.now;
    const auto c1 = child_of(p1, 1000, 0x71);
    EXPECT_EQ(code_of(f.admit(c1)), "mempool_full");
    EXPECT_EQ(f.pool.reject_stats().by_code[Mempool::Reject::mempool_full].load(), 1u)
        << "the refusal is counted under its code";
    EXPECT_EQ(f.pool.reject_stats_json()["rejected"]["mempool_full"], 1);
    EXPECT_FALSE(f.pool.contains(txid_of(c1)));
    EXPECT_FALSE(f.pool.contains(txid_of(p1)));
    EXPECT_TRUE(f.pool.contains(txid_of(p2)));
    expect_recount(f.pool, "mempool_full");
}

// A-K1
TEST(MempoolMemoryBounds, SizeCapCountsWitnessBytes)
{
    constexpr size_t CAP = 1'000'000;
    Pool f(core::coin::LTC_LIMITS, CAP);
    std::vector<uint256> ids;
    size_t each = 0;
    for (uint32_t n = 0; n < 20; ++n) {
        const auto tx = f.priced(n, 100'000, 10'000 + 1'000 * n);   // feerate rises with n
        ASSERT_EQ(code_of(f.admit(tx)), "admitted") << n;
        if (n == 0)
            each = f.pool.total_bytes();
        ids.push_back(txid_of(tx));
        ++f.now;
    }
    ASSERT_GT(each, 100'000u);
    EXPECT_LE(f.pool.total_bytes(), CAP);
    EXPECT_EQ(f.pool.size(), CAP / each) << "base bytes alone (about 85 each) would hold all 20";
    EXPECT_LT(f.pool.base_bytes(), size_t{20 * 100});
    EXPECT_GT(f.pool.memory_stats_json()["total_cap_evicted"].get<uint64_t>(), 0u);
    EXPECT_FALSE(f.pool.contains(ids.front())) << "the lowest feerate went first";
    EXPECT_TRUE(f.pool.contains(ids.back()));
    expect_recount(f.pool, "size cap");
}

// A-K2 + A-K6
TEST(MempoolMemoryBounds, TotalsAndGaugesEqualARecountAfterEveryOperation)
{
    Pool f(core::coin::LTC_LIMITS, 60'000, /*expiry=*/7200);
    f.pool.set_max_txs(60);
    std::mt19937 rng(20261213);
    const std::string peers[3] = {"10.0.0.1:9333", "10.0.0.2:9333", ""};
    std::vector<MutableTransaction> open;   // txs whose output 0 no child spends yet
    std::set<uint32_t> unknown_ns;
    uint32_t n = 0;
    for (int step = 0; step < 600; ++step) {
        const int op = static_cast<int>(rng() % 9);
        const auto pool_txs = f.pool.all_txs_map();
        auto pick = [&]() -> const MutableTransaction* {
            if (pool_txs.empty())
                return nullptr;
            auto it = pool_txs.begin();
            std::advance(it, static_cast<long>(rng() % pool_txs.size()));
            return &it->second;
        };
        switch (op) {
        case 0:
        case 1: {
            const auto tx = f.priced(++n, rng() % 4 == 0 ? 3000 : 0);
            f.admit(tx, peers[rng() % 3]);
            open.push_back(tx);
            break;
        }
        case 2: {
            const auto tx = Pool::unknown(++n);
            unknown_ns.insert(n);
            f.admit(tx, peers[rng() % 3]);
            open.push_back(tx);
            break;
        }
        case 3:
            if (!open.empty()) {
                const size_t i = rng() % open.size();
                const auto parent = open[i];
                open.erase(open.begin() + static_cast<long>(i));
                const auto c = child_of(parent, 100, static_cast<uint8_t>(++n));
                f.admit(c, peers[rng() % 3]);
                open.push_back(c);
            }
            break;
        case 4:
            if (const auto* tx = pick())
                f.pool.remove_tx(txid_of(*tx));
            break;
        case 5:
            f.now += 300;
            f.pool.evict_expired();
            break;
        case 6:
            if (const auto* tx = pick())
                f.pool.remove_for_block(make_block(uint256(), TIP + 1, static_cast<uint8_t>(step), {*tx}));
            break;
        case 7:
            if (const auto* tx = pick()) {
                const auto rival = spend(tx->vin[0].prevout.hash, tx->vin[0].prevout.index, 1, 0xee);
                f.pool.remove_for_block(make_block(uint256(), TIP + 1, static_cast<uint8_t>(step), {rival}));
            }
            break;
        case 8:
            if (!unknown_ns.empty()) {
                auto it = unknown_ns.begin();
                std::advance(it, static_cast<long>(rng() % unknown_ns.size()));
                f.reveal(*it);
                unknown_ns.erase(it);
                f.pool.recompute_unknown_fees(&f.view);
            }
            break;
        }
        expect_recount(f.pool, "step " + std::to_string(step) + " op " + std::to_string(op));
        if (::testing::Test::HasFailure())
            return;
    }
    f.pool.clear();
    EXPECT_EQ(f.pool.total_bytes(), 0u);
    EXPECT_EQ(f.pool.base_bytes(), 0u);
    EXPECT_EQ(f.pool.unanchored_entries(), 0u);
    EXPECT_EQ(f.pool.unanchored_bytes(), 0u);
    EXPECT_EQ(f.pool.extra_txn_size(), 0u);
    expect_recount(f.pool, "cleared");
}

// A-K4: the entry cap, by the RNG, inside the class only.
TEST(MempoolMemoryBounds, ClassEntryCapEvictsOnePickedByTheRngNeverAPricedOne)
{
    Pool f;
    const auto p0 = f.priced(1000);
    ASSERT_EQ(code_of(f.admit(p0)), "admitted");
    std::vector<MutableTransaction> us;
    for (uint32_t n = 0; n < Mempool::UNANCHORED_MAX_ENTRIES - 1; ++n) {
        us.push_back(Pool::unknown(n));
        ASSERT_EQ(code_of(f.admit(us.back())), "admitted") << n;
    }
    const auto c5 = child_of(us[5], 100, 0x75);
    ASSERT_EQ(code_of(f.admit(c5)), "admitted");
    ASSERT_EQ(f.pool.unanchored_entries(), Mempool::UNANCHORED_MAX_ENTRIES);

    std::set<uint256> cls;
    for (const auto& u : us)
        cls.insert(txid_of(u));
    cls.insert(txid_of(c5));
    f.picks = {static_cast<uint64_t>(std::distance(cls.begin(), cls.find(txid_of(us[5]))))
               + 7 * Mempool::UNANCHORED_MAX_ENTRIES};   // taken modulo the class size

    const auto u_new = Pool::unknown(500);
    ASSERT_EQ(code_of(f.admit(u_new)), "admitted");
    EXPECT_FALSE(f.pool.contains(txid_of(us[5]))) << "the entry the RNG picked";
    EXPECT_FALSE(f.pool.contains(txid_of(c5))) << "with its in-pool descendants";
    EXPECT_TRUE(f.pool.contains(txid_of(u_new)));
    EXPECT_TRUE(f.pool.contains(txid_of(p0))) << "never an entry outside the class";
    EXPECT_EQ(f.pool.unanchored_entries(), Mempool::UNANCHORED_MAX_ENTRIES - 1);
    EXPECT_EQ(f.pool.memory_stats_json()["unanchored_evicted"].get<uint64_t>(), 2u);
    EXPECT_EQ(f.pool.extra_txn_size(), 2u);
    EXPECT_EQ(f.next_pick, 1u) << "one pick";
    expect_recount(f.pool, "class cap");
}

// A-K4: expiry at 20 minutes, with descendants, on the timer and on admission.
TEST(MempoolMemoryBounds, ClassEntriesExpireAtTwentyMinutesWithDescendants)
{
    Pool f;
    const auto u = Pool::unknown(1);
    const auto p = f.priced(2);
    ASSERT_EQ(code_of(f.admit(u)), "admitted");
    ASSERT_EQ(code_of(f.admit(p)), "admitted");
    f.now = T0 + 600;
    const auto c = child_of(u, 100, 0x77);
    ASSERT_EQ(code_of(f.admit(c)), "admitted");
    ASSERT_TRUE(f.pool.is_unanchored(txid_of(c)));

    f.now = T0 + Mempool::UNANCHORED_EXPIRE_SECS - 1;
    f.pool.evict_expired();
    EXPECT_TRUE(f.pool.contains(txid_of(u))) << "kept 1 s before";
    EXPECT_TRUE(f.pool.contains(txid_of(c)));

    f.now = T0 + Mempool::UNANCHORED_EXPIRE_SECS + 1;
    f.pool.evict_expired();
    EXPECT_FALSE(f.pool.contains(txid_of(u))) << "dropped 1 s after";
    EXPECT_FALSE(f.pool.contains(txid_of(c))) << "its child (aged 10 minutes) with it";
    EXPECT_TRUE(f.pool.contains(txid_of(p))) << "priced: the 14-day expiry";
    EXPECT_EQ(f.pool.memory_stats_json()["unanchored_expired"].get<uint64_t>(), 2u);
    expect_recount(f.pool, "timer");

    // On admission, without the timer.
    const auto u2 = Pool::unknown(3);
    ASSERT_EQ(code_of(f.admit(u2)), "admitted");
    f.now += Mempool::UNANCHORED_EXPIRE_SECS + 1;
    ASSERT_EQ(code_of(f.admit(f.priced(4))), "admitted");
    EXPECT_FALSE(f.pool.contains(txid_of(u2)));
    expect_recount(f.pool, "admission");
}

// A-K4: out of the class once priced, children after their parent.
TEST(MempoolMemoryBounds, PricedEntriesLeaveTheClass)
{
    Pool f;
    const auto u = Pool::unknown(1);
    ASSERT_EQ(code_of(f.admit(u)), "admitted");
    const auto c = child_of(u, 100, 0x77);
    ASSERT_EQ(code_of(f.admit(c)), "admitted");
    ASSERT_EQ(f.pool.unanchored_entries(), 2u);
    f.reveal(1);
    f.pool.recompute_unknown_fees(&f.view);
    EXPECT_FALSE(f.pool.is_unanchored(txid_of(u)));
    EXPECT_FALSE(f.pool.is_unanchored(txid_of(c)));
    EXPECT_EQ(f.pool.unanchored_entries(), 0u);
    EXPECT_EQ(f.pool.size(), 2u);
    expect_recount(f.pool, "recompute");

    // A child admitted before its parent leaves once the parent comes priced.
    const auto p = f.priced(9);
    const auto early = child_of(p, 100, 0x78);
    ASSERT_EQ(code_of(f.admit(early)), "admitted");
    ASSERT_TRUE(f.pool.is_unanchored(txid_of(early)));
    ASSERT_EQ(code_of(f.admit(p)), "admitted");
    EXPECT_FALSE(f.pool.is_unanchored(txid_of(early)));
    expect_recount(f.pool, "parent after child");
}

// A-K5
TEST(MempoolMemoryBounds, ChildPricedFromAClassParentIsInTheClass)
{
    Pool f;
    const auto u = Pool::unknown(1);
    ASSERT_EQ(code_of(f.admit(u)), "admitted");
    const auto c = child_of(u, 500, 0x77);
    ASSERT_EQ(code_of(f.admit(c)), "admitted");
    bool c_priced = false;
    for (const auto& e : f.pool.get_summary().entries)
        if (e.txid == txid_of(c))
            c_priced = e.fee_known;
    ASSERT_TRUE(c_priced) << "its parent's outputs price it (a fee the sender picks)";
    EXPECT_TRUE(f.pool.is_unanchored(txid_of(c))) << "keyed on ancestry, not on fee_known";
    EXPECT_EQ(f.pool.unanchored_entries(), 2u);

    std::set<uint256> cls{txid_of(u), txid_of(c)};
    for (uint32_t n = 10; f.pool.unanchored_entries() < Mempool::UNANCHORED_MAX_ENTRIES; ++n) {
        const auto x = Pool::unknown(n);
        ASSERT_EQ(code_of(f.admit(x)), "admitted");
        cls.insert(txid_of(x));
    }
    f.picks = {static_cast<uint64_t>(std::distance(cls.begin(), cls.find(txid_of(u))))};
    ASSERT_EQ(code_of(f.admit(Pool::unknown(999))), "admitted");
    EXPECT_FALSE(f.pool.contains(txid_of(u))) << "the entry the RNG picked";
    EXPECT_FALSE(f.pool.contains(txid_of(c))) << "evicted with its parent";
    expect_recount(f.pool, "child");
}

// A-K7
TEST(MempoolMemoryBounds, DogeFullViewParksOrphansPartialViewKeepsTheClassBounds)
{
    TempDb t;
    core::coin::SyncState st;
    st.anchor_height = 0;
    st.strict = 1;
    st.synced = 1;
    ASSERT_TRUE(t.cache->set_sync_state(st));
    Mempool full(core::coin::DOGE_LIMITS);
    full.set_tip_height(TIP);
    EXPECT_EQ(code_of(full.admit(Pool::unknown(1), t.cache.get())), "missing_inputs");
    EXPECT_EQ(full.orphan_count(), 1u);
    EXPECT_EQ(full.unanchored_entries(), 0u);

    Pool f(core::coin::DOGE_LIMITS);
    for (uint32_t n = 0; n <= Mempool::UNANCHORED_MAX_ENTRIES; ++n)
        ASSERT_EQ(code_of(f.admit(Pool::unknown(n))), "admitted") << n;
    EXPECT_EQ(f.pool.unanchored_entries(), Mempool::UNANCHORED_MAX_ENTRIES);
    EXPECT_EQ(f.pool.memory_stats_json()["unanchored_evicted"].get<uint64_t>(), 1u);
    f.now += Mempool::UNANCHORED_EXPIRE_SECS + 1;
    f.pool.evict_expired();
    EXPECT_EQ(f.pool.size(), 0u);
    expect_recount(f.pool, "doge");
}

// Q-a: a block's conflict leaves with its in-pool descendants.
TEST(MempoolMemoryBounds, BlockConflictLeavesWithItsDescendants)
{
    Pool f;
    const auto p = f.priced(1);
    const auto c = child_of(p, 100, 0x71);
    const auto g = child_of(c, 100, 0x72);
    const auto other = f.priced(2);
    for (const auto* tx : {&p, &c, &g, &other})
        ASSERT_EQ(code_of(f.admit(*tx)), "admitted");
    const auto rival = spend(p.vin[0].prevout.hash, p.vin[0].prevout.index, 1, 0xee);
    f.pool.remove_for_block(make_block(uint256(), TIP + 1, 0x64, {rival}));
    EXPECT_FALSE(f.pool.contains(txid_of(p)));
    EXPECT_FALSE(f.pool.contains(txid_of(c))) << "its child";
    EXPECT_FALSE(f.pool.contains(txid_of(g))) << "and the child's child";
    EXPECT_TRUE(f.pool.contains(txid_of(other)));
    expect_recount(f.pool, "conflict");
}

// LT-6: the extra-txn ring completes a compact block from an expired class entry.
TEST(MempoolMemoryBounds, ExpiredClassEntryStillCompletesACompactBlock)
{
    Pool f;
    const auto u = Pool::unknown(1);
    ASSERT_EQ(code_of(f.admit(u)), "admitted");
    f.now += Mempool::UNANCHORED_EXPIRE_SECS + 1;
    f.pool.expire_unanchored();
    ASSERT_FALSE(f.pool.contains(txid_of(u)));
    ASSERT_EQ(f.pool.extra_txn_size(), 1u);

    const std::vector<MutableTransaction> txs{coinbase(TIP + 1, 0x01), u};
    BlockHeaderType header;
    header.SetNull();
    header.m_merkle_root = ComputeTxMerkleRoot(txs);
    const auto cb = BuildCompactBlock(header, txs, 7);
    const auto r = ReconstructBlock(cb, f.pool.all_txs_map_wtxid());
    EXPECT_TRUE(r.complete) << "no getblocktxn";
    EXPECT_TRUE(r.missing_indexes.empty());

    // EXTRA_TXN_KEPT later drops push it out: the same block then asks for it.
    for (uint32_t n = 2; n < 2 + Mempool::EXTRA_TXN_KEPT; ++n)
        ASSERT_EQ(code_of(f.admit(Pool::unknown(n))), "admitted");
    f.now += Mempool::UNANCHORED_EXPIRE_SECS + 1;
    f.pool.expire_unanchored();
    EXPECT_EQ(f.pool.extra_txn_size(), Mempool::EXTRA_TXN_KEPT);
    const auto r2 = ReconstructBlock(cb, f.pool.all_txs_map_wtxid());
    EXPECT_FALSE(r2.complete);
    EXPECT_EQ(r2.missing_indexes, std::vector<uint32_t>{1});
}
