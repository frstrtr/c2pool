// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Txs with an MWEB part in the LTC pool (Mempool::add_mweb_tx; rides
// share_test). The facts are made up here: the pool stores what Litecoin
// Core's code computed and computes none of it. What is pinned:
//   - the entry, its fee rate, the bytes counted for its MWEB part, and the
//     pool's views of it: no template, no compact block copy with MWEB data;
//   - each refusal, their order, and that a refusal changes nothing;
//   - the rules an ordinary tx meets: a coin of an MWEB tx, an output of a
//     tx with a peg-out; a parked orphan sent again and refused leaves;
//   - the key a peer's copy is noted under is the entry's;
//   - Core's chain limits, over ordinary and MWEB outputs;
//   - the caps and expiry, with descendants over MWEB outputs;
//   - a block: what remove_for_block() leaves, and what
//     remove_for_mweb_block() takes, rule by rule, then in a random mix;
//   - the passes after a block leave these entries alone.
// Mempool::self_check() recounts every index after each step.
// ---------------------------------------------------------------------------
#include "doge_utxo_lane_harness.hpp"

#include <impl/ltc/coin/relay_note.hpp>

#include <map>
#include <optional>
#include <random>
#include <set>

namespace {

constexpr uint32_t TIP = 3'000'001;
constexpr time_t   T0 = 1'800'000'000;
using Code = Mempool::Reject;
using Op = std::pair<uint256, uint32_t>;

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

/// An MWEB part with one kernel that pays `fee`; its excess is `tag`.
std::vector<unsigned char> part_of(uint32_t tag, uint64_t fee)
{
    std::vector<unsigned char> mw(64, 0);   // kernel_offset, stealth_offset
    mw.insert(mw.end(), {0x00, 0x00, 0x01, 0x01});   // no inputs, no outputs, one kernel, with a fee
    std::vector<unsigned char> v;
    while (true) {
        v.push_back(static_cast<unsigned char>((fee & 0x7F) | (v.empty() ? 0x00 : 0x80)));
        if (fee <= 0x7F)
            break;
        fee = (fee >> 7) - 1;
    }
    mw.insert(mw.end(), v.rbegin(), v.rend());
    std::vector<unsigned char> excess(33, 0x08);
    for (int i = 0; i < 4; ++i)
        excess[static_cast<size_t>(i) + 1] = static_cast<unsigned char>(tag >> (8 * i));
    mw.insert(mw.end(), excess.begin(), excess.end());
    mw.insert(mw.end(), 64, 0x11);          // signature
    return mw;
}

/// A tx with an MWEB part: `n` makes its ids; what it spends and creates.
struct Spec {
    std::vector<Op>      spends;             // ordinary coins
    std::vector<int64_t> pays;               // ordinary outputs
    std::vector<uint256> mweb_spends;
    uint32_t             mweb_outputs{1};
    int64_t              fee{100'000};
    int64_t              vsize{1'000};
    bool                 pegout{false};
};
struct Mw {
    MutableTransaction tx;
    MwebFacts          f;
    uint256            id;
    uint256 out(size_t i) const { return f.outputs.at(i).id; }
};
Mw mweb(uint32_t n, const Spec& s)
{
    Mw m;
    m.tx.version = 2;
    m.tx.locktime = 0;
    for (const auto& [hash, index] : s.spends)
        m.tx.vin.push_back(spend(hash, index, 0, 0).vin[0]);
    for (int64_t value : s.pays)
        m.tx.vout.push_back(spend(uint256(), 0, value, static_cast<uint8_t>(n)).vout[0]);
    m.tx.mweb_tx_raw = part_of(n, static_cast<uint64_t>(s.fee));
    m.f.kernel_ids = {mweb_wire::summarize_mw_transaction(m.tx.mweb_tx_raw)->kernels.front().kernel_id};
    m.f.spent_ids = s.mweb_spends;
    for (uint32_t i = 0; i < s.mweb_outputs; ++i)
        m.f.outputs.push_back({id_of(n * 100 + i, 0x6f), 70 + 900 * i, 900});
    m.f.mweb_weight = 18 * s.mweb_outputs + 2;
    m.f.mweb_fee = m.f.fee = s.fee;
    m.f.vsize = s.vsize;
    m.f.fee_per_kb = s.fee * 1000 / s.vsize;
    m.f.sigop_cost = 4;
    m.f.has_pegout = s.pegout;
    m.id = compute_txid(m.tx);
    return m;
}

/// A pool on a partial view, with the test's clock.
struct Pool {
    Mempool pool;
    core::coin::UTXOViewCache view{nullptr};
    time_t now{T0};
    uint32_t height{TIP};

    explicit Pool(size_t max_bytes = Mempool::DEFAULT_MAX_BYTES) : pool(core::coin::LTC_LIMITS, max_bytes)
    {
        pool.set_tip_height(TIP);
        pool.set_utxo(&view);
        pool.set_clock([this] { return now; });
        pool.set_rng([] { return uint64_t{0}; });
    }
    /// A coin of 1,000,000 the view holds.
    Op coin(uint32_t n)
    {
        view.add_coin(Outpoint(id_of(n, 0xc0), 0), coin_of(1'000'000, 1, false));
        return {id_of(n, 0xc0), 0};
    }
    std::string add(const Mw& m, const std::string& peer = std::string())
    {
        const auto r = code_of(pool.add_mweb_tx(m.tx, m.f, &view, peer));
        ok("add " + r);
        return r;
    }
    std::string admit(const MutableTransaction& tx, const std::string& peer = std::string())
    {
        const auto r = code_of(pool.admit(tx, &view, peer));
        ok("admit " + r);
        return r;
    }
    void ok(const std::string& step) { EXPECT_EQ(pool.self_check(), "") << step; }
    bool has(const uint256& id) const { return pool.contains(id); }

    /// The two halves of a block, as they come: CONNECT, then the answer.
    /// Every block has a header of its own.
    BlockType block(std::vector<MutableTransaction> txs) { return make_block(uint256(), ++height, 0x11, std::move(txs)); }
    void connect(const BlockType& b)
    {
        pool.remove_for_block(b);
        ok("connect");
    }
    size_t answer(const BlockType& b, std::vector<uint256> kernels, std::vector<uint256> spent = {},
                  std::vector<uint256> created = {})
    {
        const size_t n = pool.remove_for_mweb_block({hash_of(b), std::move(kernels), std::move(spent), std::move(created)});
        ok("answer");
        return n;
    }
};

/// A tx as a block holds it: without its MWEB part.
MutableTransaction mined(const Mw& m)
{
    auto tx = m.tx;
    tx.mweb_tx_raw.clear();
    return tx;
}

std::vector<uint256> ids_of(const std::vector<Mempool::SelectedTx>& txs)
{
    std::vector<uint256> out;
    for (const auto& t : txs)
        out.push_back(compute_txid(t.tx));
    return out;
}

constexpr uint32_t BLOCK_WEIGHT = 3'900'000;

} // namespace

TEST(MempoolMwebEntries, AnEntryHoldsItsFactsAndThePartsBytesCount)
{
    Pool f;
    const auto a = spend(f.coin(1).first, 0, 900'000, 1);                       // fee 100,000
    ASSERT_EQ(f.admit(a), "admitted");
    const size_t ordinary = f.pool.total_bytes();
    const auto m = mweb(1, {.spends = {{txid_of(a), 0}}, .pays = {500'000}, .mweb_outputs = 2, .fee = 70'000, .vsize = 700});
    const auto o = mweb(2, {.mweb_spends = {m.out(1)}, .fee = 3'000, .vsize = 200});
    ASSERT_TRUE(o.tx.IsMWEBOnly());
    ASSERT_EQ(f.add(m, "10.0.0.1:9333"), "admitted");
    ASSERT_EQ(f.add(o, "10.0.0.2:9333"), "admitted");
    EXPECT_TRUE(f.has(m.id));
    EXPECT_TRUE(f.has(o.f.kernel_ids[0])) << "an MWEB-only tx goes by its first kernel";
    EXPECT_EQ(f.pool.size(), 3u);
    EXPECT_EQ(f.pool.mweb_entries(), 2u);

    const size_t held_m = m.tx.mweb_tx_raw.size() + 32 + 2 * 48, held_o = o.tx.mweb_tx_raw.size() + 32 + 32 + 48;
    EXPECT_EQ(f.pool.mweb_bytes(), held_m + held_o);
    uint32_t base = 0, witness = 0, weight = 0;
    size_t plain = 0;
    for (const auto* tx : {&m.tx, &o.tx}) {
        compute_tx_weight(*tx, base, witness, weight);
        plain += size_t{base} + witness;
    }
    EXPECT_EQ(f.pool.total_bytes(), ordinary + plain + held_m + held_o);
    const auto j = f.pool.memory_stats_json();
    EXPECT_EQ(j["mweb"]["entries"], 2);
    EXPECT_EQ(j["mweb"]["bytes"].get<size_t>(), held_m + held_o);
    EXPECT_EQ(j["mweb"]["block_records"], 0);

    EXPECT_EQ(f.pool.priced_count(), 3u);
    EXPECT_EQ(f.pool.total_fees(), 173'000u);
    EXPECT_EQ(f.pool.priced_bytes(), ordinary) << "what a template can take";
    EXPECT_EQ(f.pool.reject_stats().admitted.load(), 3u);
    for (const auto& e : f.pool.get_summary().entries) {
        EXPECT_TRUE(e.fee_known);
        if (e.txid == m.id)
            EXPECT_DOUBLE_EQ(e.feerate(), 100.0);
        else if (e.txid == o.id)
            EXPECT_DOUBLE_EQ(e.feerate(), 15.0);
        else
            EXPECT_NEAR(e.feerate(), 100'000.0 / 85, 1);
    }

    // Views of the pool: without MWEB data, and without the MWEB-only tx.
    const auto by_txid = f.pool.all_txs_map();
    ASSERT_EQ(by_txid.size(), 2u);
    EXPECT_FALSE(by_txid.at(m.id).HasMWEBTx());
    EXPECT_EQ(by_txid.at(m.id).vin.size(), 1u);
    const auto by_wtxid = f.pool.all_txs_map_wtxid();
    ASSERT_EQ(by_wtxid.size(), 2u);
    EXPECT_FALSE(by_wtxid.at(compute_wtxid(mined(m))).HasMWEBTx());

    f.pool.clear();
    f.ok("cleared");
    EXPECT_EQ(f.pool.mweb_entries() + f.pool.mweb_bytes() + f.pool.total_bytes(), 0u);
    EXPECT_EQ(f.add(m), "admitted") << "nothing of it is left in an index";
}

TEST(MempoolMwebEntries, ATemplateHoldsNoneOfThemNorTheirChildren)
{
    Pool with, without;
    std::vector<MutableTransaction> plain;
    for (uint32_t n = 1; n <= 4; ++n)
        plain.push_back(spend(with.coin(n).first, 0, 1'000'000 - 10'000 * n, static_cast<uint8_t>(n)));
    plain.push_back(spend(txid_of(plain[3]), 0, 100'000, 9));
    for (uint32_t n = 1; n <= 4; ++n)
        without.coin(n);
    for (const auto& tx : plain) {
        ASSERT_EQ(with.admit(tx), "admitted");
        ASSERT_EQ(without.admit(tx), "admitted");
    }
    const auto m = mweb(1, {.spends = {with.coin(50)}, .pays = {850'000, 50'000}, .fee = 5'000'000});
    ASSERT_EQ(with.add(m), "admitted");
    ASSERT_EQ(with.add(mweb(2, {.mweb_spends = {m.out(0)}, .fee = 5'000'000})), "admitted");
    // Its parent m is in the pool and not selected: still in no count.
    ASSERT_EQ(with.add(mweb(3, {.spends = {{m.id, 1}}, .pays = {40'000}, .fee = 5'000'000})), "admitted");

    Mempool::SelectionLeftOut lo;
    const auto a = with.pool.get_sorted_txs_with_fees(BLOCK_WEIGHT, std::nullopt, nullptr, &lo);
    const auto b = without.pool.get_sorted_txs_with_fees(BLOCK_WEIGHT);
    EXPECT_EQ(ids_of(a.first), ids_of(b.first));
    EXPECT_EQ(a.first.size(), 5u);
    EXPECT_EQ(a.second, b.second) << "the fees too";
    for (const auto* bucket : {&lo.parent_unselected, &lo.coin_absent, &lo.relay_waiting, &lo.scripts_pending})
        EXPECT_EQ(bucket->txs, 0u);
    EXPECT_EQ(with.pool.get_sorted_txs(BLOCK_WEIGHT).size(), 5u);
    EXPECT_EQ(with.pool.priced_bytes(), without.pool.priced_bytes());

    // An ordinary child of one of them waits too, and is counted as such.
    const auto child = spend(m.id, 0, 50'000, 0x44);   // the highest feerate of all
    ASSERT_EQ(with.admit(child), "admitted");
    const auto c = with.pool.get_sorted_txs_with_fees(BLOCK_WEIGHT, std::nullopt, nullptr, &lo);
    EXPECT_EQ(ids_of(c.first), ids_of(b.first));
    EXPECT_EQ(lo.parent_unselected.txs, 1u);

    // Script checks required and not set: no tx, and none of these counted.
    with.pool.require_script_flags();
    EXPECT_TRUE(with.pool.get_sorted_txs_with_fees(BLOCK_WEIGHT, std::nullopt, nullptr, &lo).first.empty());
    EXPECT_EQ(lo.scripts_pending.txs, 6u);
}

TEST(MempoolMwebEntries, EachRefusalAndTheirOrder)
{
    Pool f;
    const auto m = mweb(1, {.spends = {f.coin(1)}, .pays = {1'000}, .mweb_spends = {id_of(1, 0xaa)}, .mweb_outputs = 2});
    const auto p = mweb(2, {.spends = {f.coin(2)}, .pays = {1'000}, .pegout = true});
    const auto plain = spend(f.coin(3).first, 0, 1'000, 3);
    ASSERT_EQ(f.add(m), "admitted");
    ASSERT_EQ(f.add(p), "admitted");
    ASSERT_EQ(f.admit(plain), "admitted");
    const size_t bytes = f.pool.total_bytes();

    auto refused = [&](const Mw& tx, const std::string& want) {
        const auto before = f.pool.reject_stats_json()["rejected"][want].get<int>();
        EXPECT_EQ(f.add(tx), want);
        EXPECT_EQ(f.pool.reject_stats_json()["rejected"][want].get<int>(), before + 1);
        EXPECT_EQ(f.pool.total_bytes(), bytes) << want << " changes nothing";
        EXPECT_EQ(f.pool.size(), 3u);
        EXPECT_EQ(f.pool.reject_stats().admitted.load(), 3u);
    };
    const auto r = f.pool.add_mweb_tx(m.tx, m.f, &f.view);
    ASSERT_TRUE(r);
    EXPECT_EQ(r->txid, m.id);
    EXPECT_EQ(r->kernel_id, m.f.kernel_ids[0]);
    EXPECT_EQ(r->mweb_fee, 100'000);
    refused(m, "duplicate");
    auto same_txid = m;                     // another MWEB part on the same ordinary half
    same_txid.tx.mweb_tx_raw = part_of(77, 1);
    refused(same_txid, "duplicate");

    const Op fresh = f.coin(9);
    refused(mweb(10, {.spends = {f.coin(1)}, .pays = {5}}), "mempool_conflict");
    refused(mweb(11, {.spends = {f.coin(3)}, .pays = {5}}), "mempool_conflict");
    refused(mweb(12, {.mweb_spends = {id_of(1, 0xaa)}}), "mempool_conflict");
    refused(mweb(13, {.spends = {{p.id, 0}}, .pays = {5}}), "inputs_invalid");
    auto kernel = mweb(14, {.spends = {fresh}, .pays = {5}});
    kernel.f.kernel_ids.push_back(m.f.kernel_ids[0]);
    refused(kernel, "mweb_kernel_in_mempool");
    auto output = mweb(15, {.spends = {fresh}, .pays = {5}, .mweb_outputs = 2});
    output.f.outputs[1].id = m.out(1);
    refused(output, "mweb_output_in_mempool");

    // The first that applies is the one it gets.
    auto all = mweb(16, {.spends = {f.coin(3), {p.id, 0}}, .pays = {5}, .vsize = 101'001});
    all.f.kernel_ids.push_back(m.f.kernel_ids[0]);
    all.f.outputs[0].id = m.out(0);
    all.f.spent_ids = {p.out(0)};
    refused(all, "mempool_conflict");
    all.tx.vin[0] = spend(fresh.first, 0, 0, 0).vin[0];
    refused(all, "inputs_invalid");
    all.tx.vin.pop_back();
    refused(all, "mweb_kernel_in_mempool");
    all.f.kernel_ids.pop_back();
    refused(all, "mweb_output_in_mempool");
    all.f.outputs[0].id = id_of(999, 1);
    refused(all, "too_long_mempool_chain");

    // Facts no pool index can hold, and a tx that has no MWEB part.
    refused({mined(mweb(20, {.spends = {fresh}, .pays = {5}})), mweb(20, {}).f, {}}, "malformed");
    const auto good = mweb(21, {.spends = {fresh}, .pays = {5}, .mweb_spends = {id_of(5, 2), id_of(6, 2)}, .mweb_outputs = 2});
    for (int i = 0; i < 7; ++i) {
        auto bad = good;
        if (i == 0) bad.f.kernel_ids.clear();
        if (i == 1) bad.f.kernel_ids.push_back(bad.f.kernel_ids[0]);
        if (i == 2) bad.f.spent_ids[1] = bad.f.spent_ids[0];
        if (i == 3) bad.f.outputs[1].id = bad.f.outputs[0].id;
        if (i == 4) bad.f.fee = -1;
        if (i == 5) bad.f.vsize = -1;
        if (i == 6) bad.f.fee_per_kb = -1;
        refused(bad, "malformed");
    }
    EXPECT_EQ(f.add(good), "admitted");
}

TEST(MempoolMwebEntries, ARefusedCopyLeavesNoRelayRecordADuplicateKeepsIt)
{
    Pool f;
    const auto m = mweb(1, {.spends = {f.coin(1)}, .pays = {1'000}});
    const uint256 key = compute_tx_key(m.tx);
    EXPECT_NE(key, compute_wtxid(m.tx)) << "the key commits to the MWEB part";
    EXPECT_EQ(compute_tx_key(mined(m)), compute_wtxid(m.tx));
    f.pool.note_relay(key, "10.1.0.1:9333");
    ASSERT_EQ(f.add(m), "admitted");
    f.pool.note_relay(key, "10.2.0.1:9333");
    const size_t records = f.pool.relay_quorum().size();
    EXPECT_EQ(records, 1u);
    EXPECT_EQ(f.add(m), "duplicate");
    EXPECT_EQ(f.pool.relay_quorum().size(), 1u) << "the notes are the stored copy's";
    const auto rival = mweb(2, {.spends = {f.coin(1)}, .pays = {2'000}});
    f.pool.note_relay(compute_tx_key(rival.tx), "10.3.0.1:9333");
    EXPECT_EQ(f.pool.relay_quorum().size(), 2u);
    EXPECT_EQ(f.add(rival), "mempool_conflict");
    EXPECT_EQ(f.pool.relay_quorum().size(), 1u);
    f.pool.remove_tx(m.id);
    EXPECT_EQ(f.pool.relay_quorum().size(), 0u) << "and goes with the entry";
}

// What a peer's copy is noted under (note_relayed_tx) is the key the entry
// is stored under: one record, and it goes with the entry.
TEST(MempoolMwebEntries, ACopyAPeerSentIsNotedUnderTheEntrysKey)
{
    struct NoDaemon {
        std::string live_local_daemon_key() const { return std::string(); }
    };
    Pool f;
    const auto m = mweb(1, {.spends = {f.coin(1)}, .pays = {1'000}});
    ltc::coin::note_relayed_tx(f.pool, NoDaemon{}, "10.4.0.1:9333", m.tx);
    ASSERT_EQ(f.add(m), "admitted");
    EXPECT_EQ(f.pool.relay_quorum().size(), 1u) << "one record for the copy and the entry";
    f.pool.remove_tx(m.id);
    EXPECT_EQ(f.pool.relay_quorum().size(), 0u);
}

TEST(MempoolMwebEntries, AnOrdinaryTxNeverSharesACoinWithOne)
{
    Pool f;
    const auto m = mweb(1, {.spends = {f.coin(1)}, .pays = {900'000}});
    ASSERT_EQ(f.add(m), "admitted");
    const auto rival = spend(f.coin(1).first, 0, 500'000, 2);
    EXPECT_EQ(f.admit(rival), "mempool_conflict");
    EXPECT_FALSE(f.pool.add_tx(rival, &f.view)) << "by any way in";
    EXPECT_FALSE(f.pool.add_tx_unchecked(rival));
    f.ok("rival");
    // Two ordinary txs on one coin: the pool holds both, of a coin of its own or of an MWEB tx's output.
    const auto c1 = spend(m.id, 0, 800'000, 3), c2 = spend(m.id, 0, 700'000, 4);
    EXPECT_EQ(f.admit(c1), "admitted");
    EXPECT_EQ(f.admit(c2), "admitted");
    EXPECT_EQ(f.pool.size(), 3u);
    // One with an MWEB part meets both of them.
    f.pool.remove_tx(txid_of(c2));
    f.ok("the second gone");
    EXPECT_EQ(f.add(mweb(2, {.spends = {{m.id, 0}}, .pays = {1}})), "mempool_conflict") << "the first spends it still";
    f.pool.remove_tx(txid_of(c1));
    f.ok("both gone");
    EXPECT_EQ(f.admit(c2), "admitted") << "the refusal of an earlier copy is not kept";
    // With the MWEB tx its children leave, every spender of its output.
    EXPECT_EQ(f.admit(c1), "admitted");
    f.pool.remove_tx(m.id);
    f.ok("m gone");
    EXPECT_EQ(f.pool.size(), 0u);
    EXPECT_EQ(f.admit(rival), "admitted");
}

// An orphan parked before an MWEB entry took one of its coins: a copy sent
// again is refused, and the orphan is no longer parked (as for every
// refusal of admit that knows the inputs).
TEST(MempoolMwebEntries, ARefusedCopyOfAParkedOrphanTakesItOut)
{
    TempDb t;
    const Outpoint a(id_of(1, 0xc1), 0), c(id_of(2, 0xc1), 0);
    const uint256 tip = id_of(3, 0x7b);
    ASSERT_TRUE(t.db->write_batch({{a, coin_of(1'000'000, TIP - 50, false)}, {c, coin_of(1'000'000, TIP - 50, false)}},
                                  tip, TIP));
    core::coin::SyncState s;
    s.anchor_height = 0;
    s.strict = 1;
    s.synced = 1;
    ASSERT_TRUE(t.cache->set_sync_state(s));
    ASSERT_TRUE(t.cache->complete(TIP, tip));
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    pool.set_utxo(t.cache.get());
    pool.set_clock([] { return T0; });
    pool.set_rng([] { return uint64_t{0}; });

    const auto parent = spend(a.txid, a.index, 900'000, 0x31);
    auto orphan = spend(txid_of(parent), 0, 1'800'000, 0x32);
    orphan.vin.push_back(spend(c.txid, c.index, 0, 0).vin[0]);
    const uint256 oid = txid_of(orphan);
    EXPECT_EQ(code_of(pool.admit(orphan, t.cache.get(), "p1")), "missing_inputs");
    ASSERT_TRUE(pool.is_orphan(oid));

    const auto m = mweb(5, {.spends = {{c.txid, c.index}}, .pays = {900'000}});
    ASSERT_EQ(code_of(pool.add_mweb_tx(m.tx, m.f, t.cache.get(), "p2")), "admitted");
    EXPECT_TRUE(pool.is_orphan(oid)) << "an entry takes no orphan out";

    EXPECT_EQ(code_of(pool.admit(orphan, t.cache.get(), "p3")), "mempool_conflict");
    EXPECT_FALSE(pool.is_orphan(oid)) << "the refusal takes the parked copy out";
    EXPECT_EQ(pool.orphan_count(), 0u);
    EXPECT_EQ(pool.self_check(), "");

    EXPECT_EQ(code_of(pool.admit(parent, t.cache.get(), "p1")), "admitted");
    EXPECT_FALSE(pool.contains(oid)) << "nothing waits for the parent";
    EXPECT_TRUE(pool.contains(m.id));
    EXPECT_EQ(pool.size(), 2u);
    EXPECT_EQ(pool.self_check(), "");
}

TEST(MempoolMwebEntries, AnOrphanOfOneComesInWithIt)
{
    TempDb t;
    const Outpoint c(id_of(2, 0xc1), 0);
    const uint256 tip = id_of(3, 0x7b);
    ASSERT_TRUE(t.db->write_batch({{c, coin_of(1'000'000, TIP - 50, false)}}, tip, TIP));
    core::coin::SyncState s;
    s.anchor_height = 0;
    s.strict = 1;
    s.synced = 1;
    ASSERT_TRUE(t.cache->set_sync_state(s));
    ASSERT_TRUE(t.cache->complete(TIP, tip));
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    pool.set_utxo(t.cache.get());
    pool.set_clock([] { return T0; });
    pool.set_rng([] { return uint64_t{0}; });

    const auto m = mweb(5, {.spends = {{c.txid, c.index}}, .pays = {900'000}});
    const auto orphan = spend(m.id, 0, 800'000, 0x33);
    const uint256 oid = txid_of(orphan);
    EXPECT_EQ(code_of(pool.admit(orphan, t.cache.get(), "p1")), "missing_inputs");
    ASSERT_TRUE(pool.is_orphan(oid));

    ASSERT_EQ(code_of(pool.add_mweb_tx(m.tx, m.f, t.cache.get(), "p2")), "admitted");
    EXPECT_FALSE(pool.is_orphan(oid));
    EXPECT_TRUE(pool.contains(oid)) << "what waited for it comes in";
    EXPECT_EQ(pool.size(), 2u);
    EXPECT_EQ(pool.priced_count(), 2u);
    EXPECT_EQ(pool.self_check(), "");
}

TEST(MempoolMwebEntries, NoPoolTxSpendsAnOrdinaryOutputOfATxWithAPegout)
{
    Pool f;
    const auto m = mweb(1, {.spends = {f.coin(1)}, .pays = {900'000, 1}, .pegout = true});
    ASSERT_EQ(f.add(m), "admitted");
    const auto child = spend(m.id, 1, 1, 2);
    EXPECT_EQ(f.admit(child), "inputs_invalid");
    EXPECT_FALSE(f.pool.add_tx_unchecked(child));
    EXPECT_EQ(f.add(mweb(2, {.spends = {{m.id, 0}}, .pays = {1}})), "inputs_invalid");
    EXPECT_EQ(f.add(mweb(3, {.mweb_spends = {m.out(0)}})), "admitted") << "its MWEB outputs are spendable";

    // The child first: priced once its parent comes, gone if that has a peg-out.
    for (const bool pegout : {false, true}) {
        const auto parent = mweb(pegout ? 11 : 10, {.spends = {f.coin(pegout ? 11 : 10)}, .pays = {900'000}, .pegout = pegout});
        const auto early = spend(parent.id, 0, 800'000, 5), next = spend(txid_of(early), 0, 700'000, 6);
        ASSERT_EQ(f.admit(early), "admitted");
        ASSERT_EQ(f.admit(next), "admitted");
        ASSERT_TRUE(f.pool.is_unanchored(txid_of(early)));
        ASSERT_EQ(f.add(parent), "admitted");
        EXPECT_EQ(f.has(txid_of(early)), !pegout);
        EXPECT_EQ(f.has(txid_of(next)), !pegout) << "with what spends it";
        if (!pegout) {
            EXPECT_FALSE(f.pool.is_unanchored(txid_of(early))) << "priced from the parent's outputs";
            EXPECT_FALSE(f.pool.is_unanchored(txid_of(next)));
        }
    }
}

TEST(MempoolMwebEntries, AnUnpricedParentPutsItInTheClassUntilThatIsPriced)
{
    Pool f;
    const auto u = spend(id_of(7, 0xc0), 0, 900'000, 7);   // its coin is not in the view yet
    ASSERT_EQ(f.admit(u), "admitted");
    const auto m = mweb(1, {.spends = {{txid_of(u), 0}}, .pays = {800'000}});
    const auto o = mweb(2, {.mweb_spends = {m.out(0)}});
    ASSERT_EQ(f.add(m), "admitted");
    ASSERT_EQ(f.add(o), "admitted");
    EXPECT_EQ(f.pool.unanchored_entries(), 3u);
    f.coin(7);
    f.pool.recompute_unknown_fees(&f.view);
    f.ok("priced");
    EXPECT_EQ(f.pool.unanchored_entries(), 0u) << "over an MWEB output too";
}

namespace {

/// `n` txs, each spending an MWEB output of the one before; `first` first.
std::vector<Mw> chain(Pool& f, uint32_t tag, size_t n, int64_t vsize = 1'000)
{
    std::vector<Mw> out;
    for (uint32_t i = 0; i < n; ++i) {
        Spec s;
        s.vsize = vsize;
        if (i == 0)
            s.spends = {f.coin(tag)}, s.pays = {1'000};
        else
            s.mweb_spends = {out.back().out(0)};
        out.push_back(mweb(tag + i, s));
        EXPECT_EQ(f.add(out.back()), "admitted") << i;
    }
    return out;
}

} // namespace

TEST(MempoolMwebEntries, CoresLimitsForAChainOfUnminedTxs)
{
    {   // 25 with itself, whatever the size
        Pool f;
        const auto c = chain(f, 1000, 25);
        EXPECT_EQ(f.add(mweb(1, {.mweb_spends = {c.back().out(0)}, .vsize = 10})), "too_long_mempool_chain");
        EXPECT_EQ(f.add(mweb(2, {.spends = {{c[0].id, 0}}, .pays = {1}, .vsize = 10'000})), "admitted")
            << "a 26th of the first: one ancestor, at most 10,000 vbytes";
        EXPECT_EQ(f.add(mweb(3, {.spends = {f.coin(3)}, .pays = {1}})), "admitted") << "a chain of its own";
    }
    {   // a parent's descendants: 25 with it, and one more of 10,000 vbytes
        Pool f;
        const auto p = mweb(1, {.spends = {f.coin(1)}, .pays = {1}, .mweb_outputs = 30});
        ASSERT_EQ(f.add(p), "admitted");
        for (uint32_t i = 0; i < 24; ++i)
            ASSERT_EQ(f.add(mweb(100 + i, {.mweb_spends = {p.out(i)}})), "admitted") << i;
        EXPECT_EQ(f.add(mweb(200, {.mweb_spends = {p.out(24)}, .vsize = 10'001})), "too_long_mempool_chain");
        EXPECT_EQ(f.add(mweb(201, {.mweb_spends = {p.out(24)}, .vsize = 10'000})), "admitted");
        EXPECT_EQ(f.add(mweb(202, {.mweb_spends = {p.out(25)}, .vsize = 10})), "too_long_mempool_chain");
    }
    {   // one more descendant, but two ancestors
        Pool f;
        const auto g = mweb(1, {.spends = {f.coin(1)}, .pays = {1}, .mweb_outputs = 30});
        const auto p = mweb(2, {.mweb_spends = {g.out(29)}, .mweb_outputs = 30});
        ASSERT_EQ(f.add(g), "admitted");
        ASSERT_EQ(f.add(p), "admitted");
        for (uint32_t i = 0; i < 23; ++i)
            ASSERT_EQ(f.add(mweb(100 + i, {.mweb_spends = {g.out(i)}})), "admitted") << i;
        EXPECT_EQ(f.add(mweb(200, {.mweb_spends = {p.out(0)}, .vsize = 10})), "too_long_mempool_chain");
    }
    {   // the ancestors' size, with itself: 101,000
        Pool f;
        const auto c = chain(f, 1000, 2, 50'000);
        EXPECT_EQ(f.add(mweb(1, {.mweb_spends = {c[1].out(0)}, .vsize = 1'001})), "too_long_mempool_chain");
        EXPECT_EQ(f.add(mweb(2, {.mweb_spends = {c[1].out(0)}, .vsize = 1'000})), "admitted");
    }
    {   // a tx alone has no limit here; as a parent it has
        Pool f;
        const auto big = mweb(1, {.spends = {f.coin(1)}, .pays = {1}, .vsize = 101'000});
        ASSERT_EQ(f.add(big), "admitted");
        EXPECT_EQ(f.add(mweb(2, {.mweb_spends = {big.out(0)}, .vsize = 10})), "too_long_mempool_chain");
    }
    {   // the descendants' size: 101,000, and 10,000 more for one tx
        Pool f;
        const auto p = mweb(1, {.spends = {f.coin(1)}, .pays = {1}, .mweb_outputs = 5, .vsize = 60'000});
        ASSERT_EQ(f.add(p), "admitted");
        EXPECT_EQ(f.add(mweb(2, {.mweb_spends = {p.out(0)}, .vsize = 41'001})), "too_long_mempool_chain");
        EXPECT_EQ(f.add(mweb(3, {.mweb_spends = {p.out(0)}, .vsize = 41'000})), "admitted");
        EXPECT_EQ(f.add(mweb(4, {.mweb_spends = {p.out(1)}, .vsize = 10'000})), "admitted");
        EXPECT_EQ(f.add(mweb(5, {.mweb_spends = {p.out(2)}, .vsize = 1})), "too_long_mempool_chain");
    }
    {   // ordinary txs count with their own size: sigops x 20 / 4, or weight / 4
        Pool f;
        auto p = spend(f.coin(1).first, 0, 900'000, 1);
        p.vout.push_back(p.vout[0]);
        p.vout[1].value = 1;
        p.vout[0].scriptPubKey.m_data = {0x51};
        p.vout[1].scriptPubKey.m_data.assign(200, 0xae);   // 200 x 20 sigops x 4 = 16,000: 80,000 vbytes
        ASSERT_EQ(f.admit(p), "admitted");
        EXPECT_EQ(f.add(mweb(2, {.spends = {{txid_of(p), 0}}, .pays = {1}, .vsize = 21'001})), "too_long_mempool_chain");
        EXPECT_EQ(f.add(mweb(3, {.spends = {{txid_of(p), 0}}, .pays = {1}, .vsize = 21'000})), "admitted");
        auto w = spend(f.coin(2).first, 0, 900'000, 2);
        uint32_t base = 0, witness = 0, weight = 0;
        w.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(239'999, 0x30));
        compute_tx_weight(w, base, witness, weight);
        ASSERT_EQ(f.admit(w), "admitted");
        const int64_t vsize = (int64_t{weight} + 3) / 4;
        EXPECT_EQ(f.add(mweb(4, {.spends = {{txid_of(w), 0}}, .pays = {1}, .vsize = 101'001 - vsize})), "too_long_mempool_chain");
        EXPECT_EQ(f.add(mweb(5, {.spends = {{txid_of(w), 0}}, .pays = {1}, .vsize = 101'000 - vsize})), "admitted");
    }
}

TEST(MempoolMwebEntries, AtACapItMustOutbidWhatLeavesForIt)
{
    Pool f;
    f.pool.set_max_txs(4);
    const auto low = mweb(1, {.spends = {f.coin(1)}, .pays = {1}, .fee = 10'000});      // 10 sat/vB
    const auto child = mweb(2, {.mweb_spends = {low.out(0)}, .fee = 90'000});
    const auto mid = mweb(3, {.spends = {f.coin(3)}, .pays = {1}, .fee = 30'000});
    const auto plain = spend(f.coin(4).first, 0, 900'000, 4);                           // about 1,176 sat/vB
    ASSERT_EQ(f.add(low), "admitted");
    ASSERT_EQ(f.add(child), "admitted");
    ASSERT_EQ(f.add(mid), "admitted");
    ASSERT_EQ(f.admit(plain), "admitted");

    EXPECT_EQ(f.add(mweb(10, {.spends = {f.coin(10)}, .pays = {1}, .fee = 9'000})), "mempool_full");
    EXPECT_EQ(f.add(mweb(11, {.spends = {f.coin(11)}, .pays = {1}, .fee = 10'000})), "mempool_full") << "a tie keeps the pool";
    EXPECT_EQ(f.pool.size(), 4u) << "nothing left for them";
    EXPECT_EQ(f.add(mweb(12, {.mweb_spends = {child.out(0)}, .fee = 50'000})), "mempool_full") << "its ancestor made the room";
    EXPECT_FALSE(f.has(low.id));
    EXPECT_FALSE(f.has(child.id)) << "with what spends its MWEB output";
    EXPECT_EQ(f.pool.size(), 2u);

    const auto next = mweb(13, {.spends = {f.coin(13)}, .pays = {1}, .fee = 40'000});
    ASSERT_EQ(f.add(next), "admitted");
    // A class entry leaves first, even for one that pays less than all.
    const auto u = spend(id_of(77, 0xc0), 0, 1'000, 7);
    ASSERT_EQ(f.admit(u), "admitted");
    ASSERT_EQ(f.pool.size(), 4u);
    EXPECT_EQ(f.add(mweb(14, {.spends = {f.coin(14)}, .pays = {1}, .fee = 2'000})), "admitted");
    EXPECT_FALSE(f.has(txid_of(u)));
    EXPECT_EQ(f.admit(spend(f.coin(15).first, 0, 999'900, 8)), "admitted") << "an ordinary tx makes its room as ever";
    EXPECT_EQ(f.pool.size(), 4u);

    // The size cap counts the MWEB part's bytes.
    Pool g(10'000);
    auto wide = mweb(1, {.spends = {g.coin(1)}, .pays = {1}, .fee = 10'000});
    wide.tx.mweb_tx_raw.resize(6'000);
    auto rival = mweb(2, {.spends = {g.coin(2)}, .pays = {1}, .fee = 10'000});
    rival.tx.mweb_tx_raw.resize(6'000);
    ASSERT_EQ(g.add(wide), "admitted");
    EXPECT_EQ(g.add(rival), "mempool_full");
    rival.f.fee_per_kb = 10'001;
    EXPECT_EQ(g.add(rival), "admitted");
    EXPECT_FALSE(g.has(wide.id));
    EXPECT_LE(g.pool.total_bytes(), 10'000u);
}

TEST(MempoolMwebEntries, AnOldOneExpiresWithWhatSpendsItsMwebOutputs)
{
    Pool f;
    const auto c = chain(f, 1000, 1);
    f.now += 3'600;
    const auto o = mweb(1, {.mweb_spends = {c[0].out(0)}});
    const auto other = mweb(2, {.spends = {f.coin(2)}, .pays = {1}});
    ASSERT_EQ(f.add(o), "admitted");
    ASSERT_EQ(f.add(other), "admitted");
    f.now = T0 + Mempool::DEFAULT_EXPIRY_SECS + 1;
    f.pool.evict_expired();
    f.ok("expired");
    EXPECT_FALSE(f.has(c[0].id));
    EXPECT_FALSE(f.has(o.id));
    EXPECT_TRUE(f.has(other.id));
}

TEST(MempoolMwebEntries, RemovingOneEntry)
{
    Pool f;
    const auto a = spend(f.coin(1).first, 0, 900'000, 1);
    const auto plain = spend(txid_of(a), 0, 800'000, 2);
    ASSERT_EQ(f.admit(a), "admitted");
    ASSERT_EQ(f.admit(plain), "admitted");
    f.pool.remove_tx(txid_of(a));
    f.ok("ordinary");
    EXPECT_TRUE(f.has(txid_of(plain))) << "an ordinary child stays";
    f.pool.remove_tx(txid_of(plain));

    ASSERT_EQ(f.admit(a), "admitted");
    const auto m = mweb(1, {.spends = {{txid_of(a), 0}}, .pays = {700'000}});
    const auto o = mweb(2, {.mweb_spends = {m.out(0)}});
    const auto c = spend(m.id, 0, 600'000, 3);
    ASSERT_EQ(f.add(m), "admitted");
    ASSERT_EQ(f.add(o), "admitted");
    ASSERT_EQ(f.admit(c), "admitted");
    f.pool.set_tx_fee(m.id, 5);
    f.ok("set_tx_fee");
    EXPECT_EQ(f.pool.total_fees(), 100'000u + 100'000 + 100'000 + 100'000) << "an MWEB tx's fee is set once";
    f.pool.remove_tx(txid_of(a));
    f.ok("parent");
    EXPECT_EQ(f.pool.size(), 0u) << "a child with an MWEB part leaves, with its descendants";
}

// ── A block ────────────────────────────────────────────────────────────────

TEST(MempoolMwebBlock, ConnectLeavesThemAndTheAnswerDecides)
{
    Pool f;
    const auto a = spend(f.coin(1).first, 0, 900'000, 1);
    const auto m = mweb(1, {.spends = {{txid_of(a), 0}}, .pays = {700'000}, .mweb_outputs = 2});
    const auto o = mweb(2, {.mweb_spends = {m.out(0)}});         // mined too
    const auto keeps = mweb(3, {.mweb_spends = {m.out(1)}});     // its coin: on the chain from this block
    const auto c = spend(m.id, 0, 600'000, 3);
    const auto c2 = spend(txid_of(c), 0, 500'000, 4);
    const auto apart = mweb(4, {.spends = {f.coin(4)}, .pays = {1}});
    ASSERT_EQ(f.admit(a), "admitted");
    for (const auto* t : {&m, &o, &keeps, &apart})
        ASSERT_EQ(f.add(*t), "admitted");
    ASSERT_EQ(f.admit(c), "admitted");
    ASSERT_EQ(f.admit(c2), "admitted");

    const auto b = f.block({a, mined(m)});
    f.connect(b);
    EXPECT_FALSE(f.has(txid_of(a))) << "an ordinary mined tx leaves at once";
    EXPECT_EQ(f.pool.size(), 6u);
    EXPECT_EQ(f.pool.mweb_block_records(), 1u);

    std::vector<uint256> kernels = m.f.kernel_ids;
    kernels.push_back(o.f.kernel_ids[0]);
    EXPECT_EQ(f.answer(b, kernels, {m.out(0)}, {m.out(0), m.out(1), o.out(0)}), 2u);
    EXPECT_FALSE(f.has(m.id));
    EXPECT_FALSE(f.has(o.id));
    EXPECT_TRUE(f.has(keeps.id));
    EXPECT_TRUE(f.has(txid_of(c)));
    EXPECT_TRUE(f.has(txid_of(c2)));
    EXPECT_TRUE(f.has(apart.id));
    EXPECT_EQ(f.pool.mweb_block_records(), 0u);
}

TEST(MempoolMwebBlock, MinedIsEveryKernelAndTheTxid)
{
    Pool f;
    auto two = mweb(1, {.spends = {f.coin(1)}, .pays = {1}});
    two.f.kernel_ids.push_back(id_of(1, 0x4b));
    auto only = mweb(2, {.mweb_spends = {id_of(2, 2)}});
    only.f.kernel_ids.push_back(id_of(2, 0x4b));
    const auto halves = mweb(3, {.spends = {f.coin(3)}, .pays = {1}});
    const auto bare = mweb(4, {.spends = {f.coin(4)}, .pays = {1}});
    for (const auto& t : {two, only, halves, bare})
        ASSERT_EQ(f.add(t), "admitted");

    // One kernel of two, both ways; the kernel without the txid; the txid
    // without the kernel. The last one's coin is spent by the block.
    const auto b = f.block({mined(two), mined(bare)});
    f.connect(b);
    EXPECT_EQ(f.pool.size(), 4u);
    EXPECT_EQ(f.answer(b, {two.f.kernel_ids[0], only.f.kernel_ids[0], halves.f.kernel_ids[0]}), 4u)
        << "none of them is mined: in conflict, or a coin of it is spent";
    EXPECT_EQ(f.pool.size(), 0u);

    // All of them, over both halves.
    for (const auto* t : {&two, &only})
        ASSERT_EQ(f.add(*t), "admitted");
    const auto keeps_two = mweb(5, {.mweb_spends = {two.out(0)}}), keeps_only = mweb(6, {.mweb_spends = {only.out(0)}});
    ASSERT_EQ(f.add(keeps_two), "admitted");
    ASSERT_EQ(f.add(keeps_only), "admitted");
    const auto b2 = f.block({mined(two)});
    f.connect(b2);
    auto kernels = two.f.kernel_ids;
    kernels.insert(kernels.end(), only.f.kernel_ids.begin(), only.f.kernel_ids.end());
    EXPECT_EQ(f.answer(b2, kernels, {id_of(2, 2)}, {two.out(0), only.out(0)}), 2u);
    EXPECT_TRUE(f.has(keeps_two.id));
    EXPECT_TRUE(f.has(keeps_only.id));
}

TEST(MempoolMwebBlock, AConflictTakesWhatLostItsCoin)
{
    Pool f;
    // Over a kernel, over a spent MWEB output, and over neither.
    const auto kern = mweb(1, {.spends = {f.coin(1)}, .pays = {500'000}, .mweb_outputs = 2});
    const auto coin = mweb(2, {.mweb_spends = {id_of(2, 2)}});
    const auto free = mweb(3, {.mweb_spends = {id_of(3, 2)}});
    for (const auto* t : {&kern, &coin, &free})
        ASSERT_EQ(f.add(*t), "admitted");
    // Their children: over an output the block has made itself, and not.
    const auto made = mweb(11, {.mweb_spends = {kern.out(0)}}), lost = mweb(12, {.mweb_spends = {kern.out(1)}});
    const auto lost2 = mweb(13, {.mweb_spends = {lost.out(0)}}), lost3 = mweb(14, {.mweb_spends = {coin.out(0)}});
    for (const auto* t : {&made, &lost, &lost2, &lost3})
        ASSERT_EQ(f.add(*t), "admitted");
    const auto plain = spend(kern.id, 0, 400'000, 3);
    ASSERT_EQ(f.admit(plain), "admitted");
    const auto b = f.block({});
    f.connect(b);
    EXPECT_EQ(f.pool.size(), 8u);
    EXPECT_EQ(f.answer(b, {kern.f.kernel_ids[0]}, {id_of(2, 2)}, {kern.out(0)}), 6u);
    EXPECT_TRUE(f.has(free.id));
    EXPECT_TRUE(f.has(made.id)) << "the block has that output, unspent";
    EXPECT_EQ(f.pool.size(), 2u);
}

TEST(MempoolMwebBlock, AChildOfAMinedTxLeavesWhenItsCoinDidNotSurvive)
{
    Pool f;
    const auto m = mweb(1, {.spends = {f.coin(1)}, .pays = {900'000, 5'000}, .mweb_outputs = 3});
    ASSERT_EQ(f.add(m), "admitted");
    const auto spent = mweb(11, {.mweb_spends = {m.out(0)}}), absent = mweb(12, {.mweb_spends = {m.out(1)}});
    const auto there = mweb(13, {.mweb_spends = {m.out(2)}});
    for (const auto* t : {&spent, &absent, &there})
        ASSERT_EQ(f.add(*t), "admitted");
    const auto c0 = spend(m.id, 0, 800'000, 3), c1 = spend(m.id, 1, 4'000, 4);
    const auto cm = mweb(14, {.spends = {{txid_of(c0), 0}}, .pays = {1}});
    ASSERT_EQ(f.admit(c0), "admitted");
    ASSERT_EQ(f.admit(c1), "admitted");
    ASSERT_EQ(f.add(cm), "admitted");
    // The block spends m's ordinary output 0 and its MWEB output 0 itself;
    // the state did not see output 1.
    const auto b = f.block({mined(m), spend(m.id, 0, 700'000, 9)});
    f.connect(b);
    EXPECT_EQ(f.pool.size(), 7u);
    EXPECT_EQ(f.answer(b, m.f.kernel_ids, {m.out(0)}, {m.out(0), m.out(2)}), 5u);
    EXPECT_TRUE(f.has(there.id));
    EXPECT_TRUE(f.has(txid_of(c1)));
    EXPECT_FALSE(f.has(cm.id)) << "below a child that lost its coin";
}

TEST(MempoolMwebBlock, AnOrdinaryTxMinedAtConnectCountsForItsChildren)
{
    Pool f;
    const auto a = spend(f.coin(1).first, 0, 900'000, 1);
    auto a2 = spend(f.coin(2).first, 0, 900'000, 2);
    ASSERT_EQ(f.admit(a), "admitted");
    ASSERT_EQ(f.admit(a2), "admitted");
    const auto stays = mweb(1, {.spends = {{txid_of(a), 0}}, .pays = {1}});
    const auto goes = mweb(2, {.spends = {{txid_of(a2), 0}}, .pays = {1}});
    ASSERT_EQ(f.add(stays), "admitted");
    ASSERT_EQ(f.add(goes), "admitted");
    const auto below = mweb(3, {.mweb_spends = {goes.out(0)}});
    ASSERT_EQ(f.add(below), "admitted");
    const auto b = f.block({a, a2, spend(txid_of(a2), 0, 5, 7)});   // the block spends a2's output too
    f.connect(b);
    EXPECT_EQ(f.pool.size(), 3u);
    EXPECT_EQ(f.answer(b, {}), 2u);
    EXPECT_TRUE(f.has(stays.id));
}

TEST(MempoolMwebBlock, ASpentOrdinaryCoinTakesTheSpenderAndAllBelowIt)
{
    Pool f;
    const auto m = mweb(1, {.spends = {f.coin(1)}, .pays = {900'000}});
    const auto o = mweb(2, {.mweb_spends = {m.out(0)}});
    const auto c = spend(m.id, 0, 800'000, 3);
    ASSERT_EQ(f.add(m), "admitted");
    ASSERT_EQ(f.add(o), "admitted");
    ASSERT_EQ(f.admit(c), "admitted");
    // An ordinary conflict with a held entry below it: cut at CONNECT.
    const auto p = spend(f.coin(5).first, 0, 900'000, 5), q = spend(txid_of(p), 0, 800'000, 6);
    ASSERT_EQ(f.admit(p), "admitted");
    ASSERT_EQ(f.admit(q), "admitted");
    const auto cut = mweb(3, {.spends = {{txid_of(q), 0}}, .pays = {1}});
    const auto below = mweb(4, {.mweb_spends = {cut.out(0)}});
    ASSERT_EQ(f.add(cut), "admitted");
    ASSERT_EQ(f.add(below), "admitted");
    const auto b = f.block({spend(f.coin(1).first, 0, 1, 0x21), spend(f.coin(5).first, 0, 1, 0x22)});
    f.connect(b);
    EXPECT_FALSE(f.has(txid_of(p)));
    EXPECT_FALSE(f.has(txid_of(q)));
    EXPECT_EQ(f.pool.size(), 5u) << "entries with an MWEB part, and what is below them, wait";
    EXPECT_EQ(f.answer(b, {}), 5u);
    EXPECT_EQ(f.pool.size(), 0u);
}

TEST(MempoolMwebBlock, EverySpenderOfACoinLeaves)
{
    // Two ordinary txs on one output of an MWEB tx; the block spends it.
    Pool f;
    const auto m = mweb(1, {.spends = {f.coin(1)}, .pays = {900'000}});
    ASSERT_EQ(f.add(m), "admitted");
    const auto c1 = spend(m.id, 0, 800'000, 3), c2 = spend(m.id, 0, 700'000, 4);
    ASSERT_EQ(f.admit(c1), "admitted");
    ASSERT_EQ(f.admit(c2), "admitted");
    const auto b = f.block({mined(m), spend(m.id, 0, 600'000, 5)});
    f.connect(b);
    EXPECT_EQ(f.pool.size(), 3u);
    EXPECT_EQ(f.answer(b, m.f.kernel_ids, {}, {m.out(0)}), 3u);
    EXPECT_EQ(f.pool.size(), 0u);
}

TEST(MempoolMwebBlock, WithoutARecordAllOfThemLeave)
{
    auto fill = [](Pool& f) {
        const auto m = mweb(1, {.spends = {f.coin(1)}, .pays = {900'000}});
        EXPECT_EQ(f.add(m), "admitted");
        EXPECT_EQ(f.add(mweb(2, {.mweb_spends = {m.out(0)}})), "admitted");
        EXPECT_EQ(f.admit(spend(m.id, 0, 800'000, 3)), "admitted");
    };
    {
        Pool f;
        EXPECT_EQ(f.admit(spend(f.coin(9).first, 0, 800'000, 9)), "admitted");
        fill(f);
        EXPECT_EQ(f.answer(f.block({}), {}), 3u) << "no CONNECT for it";
        EXPECT_EQ(f.pool.size(), 1u);
        fill(f);
        EXPECT_EQ(f.pool.remove_all_mweb(), 3u) << "and when there is no MWEB state";
        f.ok("all");
    }
    for (const time_t age : {Mempool::MWEB_BLOCK_RECORD_SECS - 1, Mempool::MWEB_BLOCK_RECORD_SECS}) {
        Pool f;
        fill(f);
        const auto b = f.block({});
        f.connect(b);
        f.now += age;
        EXPECT_EQ(f.answer(b, {}), age < Mempool::MWEB_BLOCK_RECORD_SECS ? 0u : 3u);
        EXPECT_EQ(f.pool.mweb_block_records(), 0u);
    }
    {   // a record is one block's, and is made once
        Pool f;
        f.connect(f.block({}));
        EXPECT_EQ(f.pool.mweb_block_records(), 0u) << "no entry with an MWEB part, no record";
        fill(f);
        const auto b = f.block({}), b2 = f.block({});
        f.connect(b);
        f.connect(b2);
        EXPECT_EQ(f.answer(b, {}), 0u);
        f.connect(b);
        EXPECT_EQ(f.pool.mweb_block_records(), 1u) << "b was cleaned before";
        EXPECT_EQ(f.answer(b2, {}), 0u);
        EXPECT_EQ(f.pool.mweb_entries(), 2u);
        std::vector<BlockType> many;
        for (size_t i = 0; i <= Mempool::MWEB_BLOCK_RECORDS_KEPT; ++i) {
            many.push_back(f.block({}));
            f.connect(many.back());
        }
        EXPECT_EQ(f.pool.mweb_block_records(), Mempool::MWEB_BLOCK_RECORDS_KEPT);
        EXPECT_EQ(f.pool.size(), 0u) << "the oldest one is gone";
        f.ok("a record too many");
        fill(f);
        EXPECT_EQ(f.answer(many[1], {}), 0u) << "this one is still here";
        EXPECT_EQ(f.answer(many[0], {}), 3u);
    }
}

// A block's ordinary txs that came from an entry with an MWEB part wait for
// the answer. They leave with the record too, when nobody answers.
TEST(MempoolMwebBlock, ALostRecordLeavesNothingTheBlockMined)
{
    enum class Lost { Answered, Expired, OneTooMany, NoState };
    for (const Lost how : {Lost::Answered, Lost::Expired, Lost::OneTooMany, Lost::NoState}) {
        SCOPED_TRACE(static_cast<int>(how));
        Pool f;
        const auto stays = spend(f.coin(9).first, 0, 800'000, 9);
        const auto p = mweb(1, {.spends = {f.coin(1)}, .pays = {300'000, 300'000}});
        const auto c = spend(p.id, 0, 200'000, 3), d = spend(p.id, 1, 200'000, 4), e = spend(txid_of(d), 0, 100'000, 5);
        ASSERT_EQ(f.admit(stays), "admitted");
        ASSERT_EQ(f.add(p), "admitted");
        for (const auto& tx : {c, d, e})
            ASSERT_EQ(f.admit(tx), "admitted");

        // p is mined, then c, and a tx that spends what d spends.
        const auto b1 = f.block({mined(p)}), b2 = f.block({c, spend(p.id, 1, 150'000, 6)});
        f.connect(b1);
        f.connect(b2);
        EXPECT_EQ(f.pool.size(), 5u) << "they wait";
        EXPECT_EQ(f.answer(b1, p.f.kernel_ids), 1u);
        EXPECT_EQ(f.pool.size(), 4u);
        switch (how) {
        case Lost::Answered: EXPECT_EQ(f.answer(b2, {}), 3u); break;
        case Lost::Expired:
            f.now += Mempool::MWEB_BLOCK_RECORD_SECS;
            f.connect(f.block({}));
            break;
        case Lost::OneTooMany:
            for (size_t i = 0; i < Mempool::MWEB_BLOCK_RECORDS_KEPT; ++i) {
                EXPECT_EQ(f.pool.size(), 4 + i);
                ASSERT_EQ(f.add(mweb(20 + static_cast<uint32_t>(i), {.spends = {f.coin(20 + static_cast<uint32_t>(i))}, .pays = {900'000}})), "admitted");
                f.connect(f.block({}));
            }
            break;
        case Lost::NoState: EXPECT_EQ(f.pool.remove_all_mweb(), 3u); break;
        }
        f.ok("after it");
        EXPECT_EQ(f.pool.size(), 1u);
        EXPECT_TRUE(f.has(txid_of(stays)));
        EXPECT_EQ(f.pool.mweb_block_records(), how == Lost::OneTooMany ? Mempool::MWEB_BLOCK_RECORDS_KEPT : 0u);
    }
}

// ── The passes after a block ───────────────────────────────────────────────

TEST(MempoolMwebBlock, ThePassesAfterABlockLeaveThemAlone)
{
    Pool f;
    const auto a = spend(f.coin(1).first, 0, 900'000, 1);
    ASSERT_EQ(f.admit(a), "admitted");
    const auto m = mweb(1, {.spends = {{txid_of(a), 0}}, .pays = {700'000}});
    ASSERT_EQ(f.add(m), "admitted");
    const auto c = spend(m.id, 0, 600'000, 3);
    const auto lone = spend(f.coin(2).first, 0, 600'000, 4);
    ASSERT_EQ(f.admit(c), "admitted");
    ASSERT_EQ(f.admit(lone), "admitted");

    // a is mined: its output is not in the view yet, and m's answer is late.
    const auto b = f.block({a});
    f.connect(b);
    f.view.spend_coin(Outpoint(id_of(1, 0xc0), 0));
    f.view.spend_coin(Outpoint(id_of(2, 0xc0), 0));
    f.pool.revalidate_inputs(&f.view);
    f.ok("revalidate");
    EXPECT_TRUE(f.has(m.id));
    EXPECT_TRUE(f.has(txid_of(c))) << "below an entry that waits for its answer";
    EXPECT_FALSE(f.has(txid_of(lone)));

    // A reorg: every fee but theirs is computed again.
    EXPECT_EQ(f.pool.requarantine_all(), 1);
    f.ok("requarantine");
    EXPECT_EQ(f.pool.priced_count(), 1u);
    EXPECT_EQ(f.pool.total_fees(), 100'000u);
    f.pool.recompute_unknown_fees(&f.view);
    f.ok("recompute, held");
    EXPECT_EQ(f.pool.priced_count(), 1u) << "c waits for the answer too";
    EXPECT_EQ(f.answer(b, {}), 0u);
    f.pool.recompute_unknown_fees(&f.view);
    f.ok("recompute");
    EXPECT_EQ(f.pool.priced_count(), 2u);
    EXPECT_FALSE(f.pool.is_unanchored(txid_of(c)));

    // After it a child is judged as ever, its parent here.
    f.pool.revalidate_inputs(&f.view);
    f.ok("revalidate, answered");
    EXPECT_TRUE(f.has(txid_of(c)));
    EXPECT_TRUE(f.has(m.id)) << "its own coins are the answer's and the state's to judge";
}

TEST(MempoolMwebBlock, AConflictInTheBlockUnpricesNoneOfThem)
{
    Pool f;
    const auto m = mweb(1, {.spends = {f.coin(1)}, .pays = {700'000}});
    ASSERT_EQ(f.add(m), "admitted");
    auto c = spend(m.id, 0, 1'600'000, 3);   // and a confirmed coin
    c.vin.push_back(spend(f.coin(2).first, 0, 0, 0).vin[0]);
    const auto x = spend(f.coin(3).first, 0, 900'000, 4);
    const auto lone = spend(f.coin(4).first, 0, 900'000, 5);
    for (const auto& tx : {c, x, lone})
        ASSERT_EQ(f.admit(tx), "admitted");
    ASSERT_EQ(f.pool.priced_count(), 4u);

    // Another spend of x's coin: x leaves, and the pass after a conflict
    // prices again what spends a coin outside the pool: lone, not c.
    f.connect(f.block({spend(f.coin(3).first, 0, 800'000, 6)}));
    EXPECT_FALSE(f.has(txid_of(x)));
    EXPECT_EQ(f.pool.priced_count(), 2u);
    for (const auto& e : f.pool.get_summary().entries)
        EXPECT_EQ(e.fee_known, e.txid != txid_of(lone)) << e.txid.GetHex();
}

TEST(MempoolMwebBlock, ARecordPastItsTimeHoldsNothing)
{
    Pool f;
    const auto m = mweb(1, {.spends = {f.coin(1)}, .pays = {700'000}});
    ASSERT_EQ(f.add(m), "admitted");
    auto c = spend(m.id, 0, 1'600'000, 3);   // and a confirmed coin
    c.vin.push_back(spend(f.coin(2).first, 0, 0, 0).vin[0]);
    ASSERT_EQ(f.admit(c), "admitted");

    f.connect(f.block({}));
    f.view.spend_coin(Outpoint(id_of(2, 0xc0), 0));
    f.pool.revalidate_inputs(&f.view);
    f.ok("revalidate, held");
    EXPECT_TRUE(f.has(txid_of(c))) << "held while the answer may come";

    f.now += Mempool::MWEB_BLOCK_RECORD_SECS;
    f.pool.revalidate_inputs(&f.view);
    f.ok("revalidate, past its time");
    EXPECT_FALSE(f.has(txid_of(c))) << "its coin is gone";
    EXPECT_TRUE(f.has(m.id)) << "its own coins are the answer's and the state's to judge";
    EXPECT_EQ(f.pool.mweb_block_records(), 1u) << "dropped by the next block";
}

TEST(MempoolMwebBlock, APassThatDropsAParentTakesItsMwebChildren)
{
    Pool f;
    const auto a = spend(f.coin(1).first, 0, 900'000, 1);
    ASSERT_EQ(f.admit(a), "admitted");
    const auto m = mweb(1, {.spends = {{txid_of(a), 0}}, .pays = {700'000}});
    const auto o = mweb(2, {.mweb_spends = {m.out(0)}});
    ASSERT_EQ(f.add(m), "admitted");
    ASSERT_EQ(f.add(o), "admitted");
    f.view.spend_coin(Outpoint(id_of(1, 0xc0), 0));
    f.pool.revalidate_inputs(&f.view);
    f.ok("revalidate");
    EXPECT_EQ(f.pool.size(), 0u);
}

// ── All of it, in a random mix ─────────────────────────────────────────────

namespace {

/// A chain beside the pool: the coins and MWEB outputs on it, the txs made so
/// far, and the blocks whose MWEB answer is still to come.
struct Mix {
    struct Made {
        MutableTransaction tx;
        std::optional<Mw> mw;
        uint256 id;
        std::vector<Op> in;
        std::vector<std::pair<Op, int64_t>> out;
        std::vector<uint256> mweb_in, mweb_out;
        bool is_mined{false};
        std::string story;   // for a failure's message
    };
    using Waiting = std::pair<BlockType, std::vector<std::vector<uint256>>>;

    std::mt19937 rng;
    Pool f;
    std::map<Op, int64_t> coins;
    std::set<uint256> mweb_coins;
    std::vector<Made> made;
    std::vector<Waiting> waiting;
    uint32_t next{1};
    size_t mweb_admitted{0}, taken_by_answers{0}, late_answers{0}, blocks{0};

    Mix(uint32_t seed, size_t max_bytes) : rng(seed), f(max_bytes) {}
    size_t pick(size_t n) { return static_cast<size_t>(rng() % n); }

    void coin()
    {
        coins[f.coin(0x10000 + next)] = 1'000'000;
        ++next;
    }
    /// A new tx on coins of the chain and of the pool's own txs.
    void tx()
    {
        std::vector<std::pair<Op, int64_t>> from(coins.begin(), coins.end());
        std::vector<uint256> mweb_from(mweb_coins.begin(), mweb_coins.end());
        for (const Made& m : made)
            if (!m.is_mined && f.has(m.id)) {
                from.insert(from.end(), m.out.begin(), m.out.end());
                mweb_from.insert(mweb_from.end(), m.mweb_out.begin(), m.mweb_out.end());
            }
        const bool mweb_part = pick(2) == 0;
        Made m;
        int64_t value = 0;
        for (size_t i = pick(3) + (mweb_part ? 0 : 1); i > 0 && !from.empty(); --i) {
            const auto& [op, v] = from[pick(from.size())];
            if (std::find(m.in.begin(), m.in.end(), op) != m.in.end())
                continue;
            m.in.push_back(op);
            value += v;
        }
        for (size_t i = mweb_part ? pick(3) : 0; i > 0 && !mweb_from.empty(); --i) {
            const uint256 id = mweb_from[pick(mweb_from.size())];
            if (std::find(m.mweb_in.begin(), m.mweb_in.end(), id) == m.mweb_in.end())
                m.mweb_in.push_back(id);
        }
        if (m.in.empty() && m.mweb_in.empty())
            return;
        const int64_t fee = 500 + static_cast<int64_t>(pick(20'000));
        std::vector<int64_t> pays(value > 2 * fee ? pick(3) + (mweb_part ? 0 : 1) : mweb_part ? 0 : 1);
        for (int64_t& v : pays)
            v = std::max<int64_t>((value - fee) / static_cast<int64_t>(pays.size()), 1);
        if (mweb_part) {
            Spec s{.spends = m.in, .pays = pays, .mweb_spends = m.mweb_in};
            s.mweb_outputs = static_cast<uint32_t>(1 + pick(3));
            s.fee = fee;
            s.vsize = 100 + static_cast<int64_t>(pick(900));
            s.pegout = pick(5) == 0;
            m.mw = mweb(next++, s);
            m.tx = m.mw->tx;
            for (size_t i = 0; i < s.mweb_outputs; ++i)
                m.mweb_out.push_back(m.mw->out(i));
        } else {
            m.tx = spend(m.in[0].first, m.in[0].second, pays[0], static_cast<uint8_t>(next++));
            for (size_t i = 1; i < m.in.size(); ++i)
                m.tx.vin.push_back(spend(m.in[i].first, m.in[i].second, 0, 0).vin[0]);
            for (size_t i = 1; i < pays.size(); ++i)
                m.tx.vout.push_back(spend(uint256(), 0, pays[i], static_cast<uint8_t>(i)).vout[0]);
        }
        m.id = compute_txid(m.tx);
        for (size_t i = 0; i < pays.size(); ++i)
            m.out.push_back({{m.id, static_cast<uint32_t>(i)}, pays[i]});
        const auto r = m.mw ? f.add(*m.mw) : f.admit(m.tx);
        mweb_admitted += m.mw && r == "admitted";
        m.story = (m.mw ? "an MWEB tx, " : "an ordinary tx, ") + std::string(r);
        made.push_back(std::move(m));   // a refused one can still be in a block
    }
    /// A block of some of them, parents first. An MWEB output that the same
    /// block makes and spends is in neither list, as in an aggregated block.
    void block()
    {
        std::vector<MutableTransaction> txs;
        std::vector<uint256> kernels, spent;
        std::set<uint256> created;
        std::vector<Op> gone;
        for (Made& m : made) {
            if (m.is_mined || pick(2) == 0)
                continue;
            const bool fits = std::all_of(m.in.begin(), m.in.end(), [&](const Op& o) { return coins.count(o) > 0; })
                && std::all_of(m.mweb_in.begin(), m.mweb_in.end(),
                               [&](const uint256& id) { return mweb_coins.count(id) + created.count(id) > 0; });
            if (!fits)
                continue;
            m.is_mined = true;
            m.story += f.has(m.id) ? ", mined here" : ", mined elsewhere";
            for (const Op& o : m.in) {
                coins.erase(o);
                gone.push_back(o);
            }
            coins.insert(m.out.begin(), m.out.end());
            if (!m.tx.IsMWEBOnly())
                txs.push_back(m.mw ? mined(*m.mw) : m.tx);
            if (!m.mw)
                continue;
            kernels.insert(kernels.end(), m.mw->f.kernel_ids.begin(), m.mw->f.kernel_ids.end());
            for (const uint256& id : m.mweb_in)
                if (created.erase(id) == 0) {
                    mweb_coins.erase(id);
                    spent.push_back(id);
                }
            created.insert(m.mweb_out.begin(), m.mweb_out.end());
        }
        mweb_coins.insert(created.begin(), created.end());
        const BlockType b = f.block(std::move(txs));
        f.connect(b);
        for (const Op& o : gone)
            f.view.spend_coin(Outpoint(o.first, o.second));
        for (const auto& [o, v] : coins)
            f.view.add_coin(Outpoint(o.first, o.second), coin_of(v, 1, false));
        waiting.push_back({b, {kernels, spent, {created.begin(), created.end()}}});
        ++blocks;
    }
    void answer()
    {
        if (waiting.empty())
            return;
        late_answers += waiting.size() > 1;
        const auto [b, ids] = waiting.front();
        waiting.erase(waiting.begin());
        taken_by_answers += f.answer(b, ids[0], ids[1], ids[2]);
    }
    /// What holds at any time, and what holds when every answer is in.
    void check()
    {
        std::set<Op> made_by_selected;
        for (const auto& t : f.pool.get_sorted_txs_with_fees(BLOCK_WEIGHT).first) {
            ASSERT_FALSE(t.tx.HasMWEBTx());
            for (const auto& in : t.tx.vin) {
                const Op o{in.prevout.hash, in.prevout.index};
                ASSERT_TRUE(coins.count(o) || made_by_selected.count(o)) << "a template's tx without its coin";
            }
            for (uint32_t i = 0; i < t.tx.vout.size(); ++i)
                made_by_selected.insert({compute_txid(t.tx), i});
        }
        if (!waiting.empty())
            return;
        std::set<Op> here(made_by_selected);
        std::set<uint256> mweb_here(mweb_coins);
        for (const auto& [o, v] : coins)
            here.insert(o);
        for (const Made& m : made)
            if (!m.is_mined && f.has(m.id)) {
                for (const auto& [o, v] : m.out)
                    here.insert(o);
                mweb_here.insert(m.mweb_out.begin(), m.mweb_out.end());
            }
        for (const Made& m : made) {
            if (!f.has(m.id))
                continue;
            ASSERT_FALSE(m.is_mined) << m.story;
            if (!m.mw)
                continue;
            for (const Op& o : m.in)
                ASSERT_TRUE(here.count(o)) << "an entry with an MWEB part without its ordinary coin";
            for (const uint256& id : m.mweb_in)
                ASSERT_TRUE(mweb_here.count(id)) << "without its MWEB coin";
        }
    }
    void step()
    {
        switch (pick(24)) {
        case 0: case 1: case 2: coin(); break;
        case 3: case 4: block(); break;
        case 5: case 6: case 7: answer(); break;
        case 8:
            f.now += static_cast<time_t>(pick(5 * 86'400));
            f.pool.evict_expired();
            f.ok("expired");
            break;
        case 9:
            f.pool.revalidate_inputs(&f.view);
            f.ok("revalidate");
            break;
        case 10:
            f.pool.requarantine_all();
            f.pool.recompute_unknown_fees(&f.view);
            f.ok("priced again");
            break;
        case 11:   // a copy again
            if (!made.empty()) {
                const Made& m = made[pick(made.size())];
                if (!m.is_mined && m.mw && f.has(m.id))
                    EXPECT_EQ(f.add(*m.mw), "duplicate");
            }
            break;
        default: tx(); break;
        }
    }
};

} // namespace

TEST(MempoolMwebBlock, ARandomMixKeepsThePoolSound)
{
    size_t admitted = 0, taken = 0, late = 0, blocks = 0;
    for (uint32_t seed = 1; seed <= 60; ++seed) {
        SCOPED_TRACE(seed);
        Mix mix(seed, seed % 3 == 0 ? 12'000 : Mempool::DEFAULT_MAX_BYTES);
        for (int i = 0; i < 5; ++i)
            mix.coin();
        for (int i = 0; i < 250; ++i) {
            mix.step();
            mix.check();
            ASSERT_FALSE(HasFailure()) << "step " << i;
        }
        while (!mix.waiting.empty())
            mix.answer();
        mix.check();
        mix.f.pool.remove_all_mweb();
        mix.f.ok("no state");
        EXPECT_EQ(mix.f.pool.mweb_entries() + mix.f.pool.mweb_bytes(), 0u);
        admitted += mix.mweb_admitted;
        taken += mix.taken_by_answers;
        late += mix.late_answers;
        blocks += mix.blocks;
    }
    EXPECT_GT(admitted, 1'000u);
    EXPECT_GT(taken, 100u);
    EXPECT_GT(late, 100u);
    EXPECT_GT(blocks, 500u);
}
