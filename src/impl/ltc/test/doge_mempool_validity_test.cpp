// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// DOGE mempool validity (rides share_test): a tx reaches a DOGE template
// only when every input is shown unspent and spendable (DESIGN doge-underfill
// §3.4, §3.6 invariant clauses (b) and (c)).
//   - ImmatureCoinbaseSpendIsNeverSelected: an input the view holds that is a
//     coinbase 10 blocks deep (DOGE maturity 240) is refused at admission
//     (inputs_invalid, Core bad-txns-premature-spend-of-coinbase) and, forced
//     into the pool anyway, never selected. Before, its fee stayed unknown and
//     the DOGE Pass 2 packed it with fee=null: a whole DOGE block lost.
//   - NoViewSelectsNothing: with no UTXO view nothing is selected and the
//     template says why (utxo-incomplete). Before, every tx was packed on
//     trust.
//   - OrphanIsParkedAndPromotedWhenParentArrives: with a set built from
//     genesis a child relayed before its parent waits in the orphan set and
//     enters the pool, priced, the moment the parent does (or the block
//     confirming it connects). Before, the child was admitted fee-unknown and
//     priced only at the next block.
// ---------------------------------------------------------------------------
#include "doge_utxo_lane_harness.hpp"

#include <impl/doge/coin/body_gate.hpp>
#include <impl/ltc/coin/compact_blocks.hpp>

#include <cctype>
#include <fstream>
#include <set>
#include <sstream>

namespace {

constexpr uint32_t TIP = 5'000'001;
constexpr uint32_t WEIGHT = doge::coin::TemplateBuilder::MAX_BLOCK_WEIGHT
                          - doge::coin::TemplateBuilder::COINBASE_RESERVE;

uint256 hash_tag(uint8_t a, uint8_t b)
{
    uint256 h;
    h.data()[0] = a;
    h.data()[1] = b;
    h.data()[31] = 0x6e;
    return h;
}

/// A set built from genesis, complete at the tip, holding `coins`.
void complete_set(TempDb& t, const DogeTip& tip, const core::coin::UTXOViewDB::ChangeMap& coins)
{
    ASSERT_TRUE(t.db->write_batch(coins, tip.hash(), tip.height()));
    core::coin::SyncState s;
    s.anchor_height = 0;
    s.strict = 1;
    s.synced = 1;
    ASSERT_TRUE(t.cache->set_sync_state(s));
    ASSERT_TRUE(t.cache->complete(tip.height(), tip.hash()));
}

} // namespace

// KAT 5 (§3.6 (c)): a coinbase 10 blocks below the tip is not spendable.
TEST(DogeMempool, ImmatureCoinbaseSpendIsNeverSelected)
{
    DogeTip tip(DogeTip::header_at(TIP), TIP);
    core::coin::UTXOViewCache view(nullptr);
    const Outpoint cb(hash_tag(0x51, 1), 0);
    view.add_coin(cb, coin_of(DOGE_SUBSIDY, TIP - 10, /*coinbase=*/true));
    Mempool pool(core::coin::DOGE_LIMITS);
    pool.set_utxo(&view);
    pool.set_tip_height(TIP);

    const auto tx = spend(cb.txid, cb.index, DOGE_SUBSIDY - 100000000, 0x52);
    const uint256 txid = txid_of(tx);
    const auto r = pool.admit(tx, &view);
    EXPECT_TRUE(r.has_value()) << "a premature coinbase spend was admitted";
    if (r)
        EXPECT_STREQ(Mempool::reject_code_name(r->code), "inputs_invalid");
    EXPECT_FALSE(pool.contains(txid));

    // Past admission anyway: the template side never selects it.
    pool.add_tx_unchecked(tx, &view);
    ASSERT_TRUE(pool.contains(txid));
    tip.clean(pool);
    const auto t = tip.build(pool);
    EXPECT_TRUE(t["transactions"].empty()) << "a premature coinbase spend reached the template (fee=null)";
    EXPECT_EQ(t["coinbasevalue"].get<int64_t>(), tip.subsidy());
}

// KAT 6 (§2.2): no view, no selection.
TEST(DogeMempool, NoViewSelectsNothing)
{
    DogeTip tip(DogeTip::header_at(TIP), TIP);
    Mempool pool(core::coin::DOGE_LIMITS);
    pool.set_utxo(nullptr);
    const auto a = spend(hash_tag(0x61, 1), 0, 500000000, 0x61);
    const auto b = spend(hash_tag(0x61, 2), 0, 500000000, 0x62);
    const auto c = spend(hash_tag(0x61, 3), 0, 500000000, 0x63);
    for (const auto* tx : {&a, &b, &c})
        ASSERT_TRUE(pool.add_tx(*tx));
    pool.set_tx_fee(txid_of(a), 1000000);  // priced without a view (a test hook)
    tip.clean(pool);

    const auto sel = pool.get_sorted_txs_with_fees(WEIGHT);
    EXPECT_TRUE(sel.first.empty()) << sel.first.size() << " tx(s) selected with no UTXO view";
    EXPECT_EQ(sel.second, 0u);

    const auto t = tip.build(pool);
    EXPECT_TRUE(t["transactions"].empty()) << t["transactions"].size() << " tx(s) in a template with no UTXO view";
    EXPECT_EQ(t.value("degraded", std::string()), doge::coin::kUtxoIncomplete);
    EXPECT_EQ(t["coinbasevalue"].get<int64_t>(), tip.subsidy());
}

// KAT 7 (§3.4): orphans as in Core.
TEST(DogeMempool, OrphanIsParkedAndPromotedWhenParentArrives)
{
    TempDb t;
    DogeTip tip(DogeTip::header_at(TIP), TIP);
    const Outpoint x(hash_tag(0x71, 1), 0);   // P's input
    const Outpoint y(hash_tag(0x71, 2), 0);   // Q's input
    complete_set(t, tip, {{x, coin_of(10'000'000'000LL, TIP - 50, false)},
                          {y, coin_of(10'000'000'000LL, TIP - 50, false)}});
    Mempool pool(core::coin::DOGE_LIMITS);
    pool.set_utxo(t.cache.get());
    pool.set_tip_height(TIP);

    const auto p = spend(x.txid, 0, 9'900'000'000LL, 0x72);           // fee 1 DOGE
    const auto c = spend(txid_of(p), 0, 9'850'000'000LL, 0x73);       // fee 0.5 DOGE
    const uint256 pid = txid_of(p), cid = txid_of(c);

    // The child first: an orphan, not a pool entry.
    const auto rc = pool.admit(c, t.cache.get());
    ASSERT_TRUE(rc.has_value());
    EXPECT_STREQ(Mempool::reject_code_name(rc->code), "missing_inputs");
    EXPECT_FALSE(pool.contains(cid));
    EXPECT_TRUE(pool.is_orphan(cid));
    EXPECT_EQ(pool.orphan_count(), 1u);
    tip.clean(pool);
    EXPECT_TRUE(pool.get_sorted_txs_with_fees(WEIGHT).first.empty());

    // The parent: both in the pool, both priced, selectable together, parent first.
    EXPECT_FALSE(pool.admit(p, t.cache.get()).has_value());
    EXPECT_TRUE(pool.contains(cid));
    EXPECT_FALSE(pool.is_orphan(cid));
    EXPECT_EQ(pool.orphan_count(), 0u);
    const auto ce = pool.get_entry(cid);
    ASSERT_TRUE(ce.has_value());
    EXPECT_TRUE(ce->fee_known);
    EXPECT_EQ(ce->fee, 50'000'000u);
    const auto [sel, fees] = pool.get_sorted_txs_with_fees(WEIGHT);
    ASSERT_EQ(sel.size(), 2u);
    EXPECT_EQ(txid_of(sel[0].tx), pid) << "parent first";
    EXPECT_EQ(txid_of(sel[1].tx), cid);
    EXPECT_EQ(fees, 150'000'000u);

    // A child whose parent is confirmed instead: it waits until the block
    // connects, then the block's pass admits it.
    const auto q = spend(y.txid, 0, 9'900'000'000LL, 0x74);
    const auto d = spend(txid_of(q), 0, 9'800'000'000LL, 0x75);
    ASSERT_TRUE(pool.admit(d, t.cache.get()).has_value());
    EXPECT_TRUE(pool.is_orphan(txid_of(d)));
    core::coin::UTXOViewDB::ChangeMap block_effects;
    block_effects[y] = std::nullopt;                                          // Q spent y
    block_effects[Outpoint(txid_of(q), 0)] = coin_of(9'900'000'000LL, TIP + 1, false);
    ASSERT_TRUE(t.db->write_batch(block_effects, hash_tag(0x7f, 1), TIP + 1));
    pool.set_tip_height(TIP + 1);
    pool.recompute_unknown_fees(t.cache.get());
    EXPECT_FALSE(pool.is_orphan(txid_of(d)));
    const auto de = pool.get_entry(txid_of(d));
    ASSERT_TRUE(de.has_value());
    EXPECT_TRUE(de->fee_known);
    EXPECT_EQ(de->fee, 100'000'000u);
}

// The orphan set is bounded (Core DEFAULT_MAX_ORPHAN_TRANSACTIONS = 100):
// the oldest goes first.
TEST(DogeMempool, OrphanSetIsBounded)
{
    TempDb t;
    DogeTip tip(DogeTip::header_at(TIP), TIP);
    complete_set(t, tip, {});
    Mempool pool(core::coin::DOGE_LIMITS);
    pool.set_utxo(t.cache.get());
    for (int i = 0; i < 130; ++i)
        EXPECT_TRUE(pool.admit(spend(hash_tag(0x81, static_cast<uint8_t>(i)), 0, 100000000, 0x81),
                               t.cache.get()).has_value());
    EXPECT_EQ(pool.orphan_count(), Mempool::MAX_ORPHANS);
    EXPECT_EQ(pool.size(), 0u);
}

// A partial (accrual) view cannot tell a coin it never saw from a spent one:
// there a tx with a missing input is admitted unpriced, as before the full
// set (the dual-DB transition keeps today's admission).
TEST(DogeMempool, PartialViewAdmitsUnpricedAsBefore)
{
    core::coin::UTXOViewCache view(nullptr);
    Mempool pool(core::coin::DOGE_LIMITS);
    pool.set_utxo(&view);
    const auto tx = spend(hash_tag(0x91, 1), 0, 100000000, 0x91);
    EXPECT_FALSE(pool.admit(tx, &view).has_value());
    EXPECT_TRUE(pool.contains(txid_of(tx)));
    EXPECT_FALSE(pool.get_entry(txid_of(tx))->fee_known);
    EXPECT_EQ(pool.orphan_count(), 0u);
}

// Dogecoin has no segwit (dogecoind ContextualCheckBlock: unexpected-witness).
// The DOGE pool refuses a tx with witness data from any peer
// (unexpected_witness), and a selection never carries one: the other txs
// still go in. Litecoin's pool takes witness data.
TEST(DogeMempool, AWitnessTxNeverReachesADogeTemplate)
{
    DogeTip tip(DogeTip::header_at(TIP), TIP);
    core::coin::UTXOViewCache view(nullptr);
    const Outpoint a(hash_tag(0x91, 1), 0), b(hash_tag(0x91, 2), 0);
    view.add_coin(a, coin_of(DOGE_SUBSIDY, TIP - 300, false));
    view.add_coin(b, coin_of(DOGE_SUBSIDY, TIP - 300, false));
    Mempool pool(core::coin::DOGE_LIMITS);
    pool.set_utxo(&view);
    pool.set_tip_height(TIP);

    auto plain = spend(a.txid, a.index, DOGE_SUBSIDY - 100000000, 0x92);
    auto witnessed = spend(b.txid, b.index, DOGE_SUBSIDY - 200000000, 0x93);
    witnessed.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(72, 0x30));
    ASSERT_TRUE(witnessed.HasWitness());

    EXPECT_FALSE(pool.admit(plain, &view).has_value());
    const auto r = pool.admit(witnessed, &view);
    ASSERT_TRUE(r.has_value()) << "a DOGE tx with witness data was admitted";
    EXPECT_STREQ(Mempool::reject_code_name(r->code), "unexpected_witness");

    // Past admission anyway: the selection bars it, the plain tx still goes in.
    pool.add_tx_unchecked(witnessed, &view);
    tip.clean(pool);
    const auto t = tip.build(pool);
    ASSERT_EQ(t["transactions"].size(), 1u);
    EXPECT_EQ(t["transactions"][0]["txid"].get<std::string>(), txid_of(plain).GetHex());

    // Litecoin's pool: witness data is fine.
    core::coin::UTXOViewCache lview(nullptr);
    lview.add_coin(b, coin_of(DOGE_SUBSIDY, TIP - 300, false));
    Mempool ltc_pool(core::coin::LTC_LIMITS);
    ltc_pool.set_utxo(&lview);
    ltc_pool.set_tip_height(TIP);
    EXPECT_FALSE(ltc_pool.admit(witnessed, &lview).has_value());
}

// The DOGE TemplateBuilder never packs a selection holding a tx with witness
// data (here from a pool on Litecoin's rules, which takes it): the template
// is coinbase only, its value the subsidy.
TEST(DogeMempool, TheTemplateBuilderPacksNoSelectionHoldingWitnessData)
{
    DogeTip tip(DogeTip::header_at(TIP), TIP);
    core::coin::UTXOViewCache view(nullptr);
    const Outpoint a(hash_tag(0x99, 1), 0), b(hash_tag(0x99, 2), 0);
    view.add_coin(a, coin_of(DOGE_SUBSIDY, TIP - 300, false));
    view.add_coin(b, coin_of(DOGE_SUBSIDY, TIP - 300, false));
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_utxo(&view);
    pool.set_tip_height(TIP);
    const auto plain = spend(a.txid, a.index, DOGE_SUBSIDY - 100000000, 0x9a);
    auto witnessed = spend(b.txid, b.index, DOGE_SUBSIDY - 200000000, 0x9b);
    witnessed.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(72, 0x30));
    ASSERT_FALSE(pool.admit(plain, &view).has_value());
    ASSERT_FALSE(pool.admit(witnessed, &view).has_value());
    ASSERT_EQ(pool.get_sorted_txs_with_fees(WEIGHT).first.size(), 2u) << "the selection holds both";

    tip.clean(pool);
    const auto t = tip.build(pool);
    EXPECT_EQ(t["transactions"].size(), 0u) << "a selection holding witness data was packed";
    EXPECT_EQ(t["coinbasevalue"].get<int64_t>(), tip.subsidy());
}

// A received DOGE body passes doge::coin::body_matches_header before the
// lanes or the pool's cleanup use it: the coinbase first and only, the
// Merkle root over its txids the header's and not mutated, no witness data.
TEST(DogeMempool, TheBodyGateTakesOnlyWhatTheHeaderCommitsTo)
{
    const Outpoint a(hash_tag(0x95, 1), 0), b(hash_tag(0x95, 2), 0);
    const auto x = spend(a.txid, a.index, DOGE_SUBSIDY - 100000000, 0x96);
    const auto y = spend(b.txid, b.index, DOGE_SUBSIDY - 100000000, 0x97);
    auto with_root = [](std::vector<MutableTransaction> txs) {
        BlockType blk;
        blk.m_txs = std::move(txs);
        blk.m_merkle_root = ltc::coin::ComputeTxMerkleRoot(blk.m_txs);
        return blk;
    };

    const BlockType real = with_root({coinbase(TIP + 1, 0x98), x, y});
    EXPECT_TRUE(doge::coin::body_matches_header(real));

    BlockType other = real;                      // the same header, another tx list
    other.m_txs = {coinbase(TIP + 1, 0x98), y, x};
    EXPECT_FALSE(doge::coin::body_matches_header(other));

    BlockType witnessed = real;                  // the same txids, witness data added
    witnessed.m_txs[1].vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(72, 0x30));
    ASSERT_EQ(ltc::coin::ComputeTxMerkleRoot(witnessed.m_txs), real.m_merkle_root);
    EXPECT_FALSE(doge::coin::body_matches_header(witnessed));

    BlockType duplicated = real;                 // [cb, x, y] as [cb, x, y, y]: the same root
    duplicated.m_txs.push_back(y);
    ASSERT_EQ(ltc::coin::ComputeTxMerkleRoot(duplicated.m_txs), real.m_merkle_root);
    EXPECT_FALSE(doge::coin::body_matches_header(duplicated));

    EXPECT_FALSE(doge::coin::body_matches_header(with_root({x, y}))) << "no coinbase";
    EXPECT_FALSE(doge::coin::body_matches_header(with_root({coinbase(TIP + 1, 0x98), coinbase(TIP + 1, 0x99)})))
        << "a second coinbase";
    EXPECT_FALSE(doge::coin::body_matches_header(BlockType{})) << "no txs";
}

// The DOGE full-block handler's first statement after the block hash is the
// gate, at the lambda's top level, returning when the body fails it.
TEST(DogeMempool, TheDogeHandlerGatesTheBodyFirst)
{
    std::ifstream f(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp");
    ASSERT_TRUE(f.good());
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    const auto h = src.find("broadcaster->set_on_full_block(");
    ASSERT_NE(h, std::string::npos);
    const std::string hash_line = "auto block_hash = Hash(packed_hdr.get_span());";
    const auto bh = src.find(hash_line, h);
    ASSERT_NE(bh, std::string::npos);
    // The code after it, comment lines and blank space skipped.
    size_t at = bh + hash_line.size();
    for (;;) {
        while (at < src.size() && std::isspace(static_cast<unsigned char>(src[at])))
            ++at;
        if (src.compare(at, 2, "//") != 0)
            break;
        at = src.find('\n', at);
        ASSERT_NE(at, std::string::npos);
    }
    const std::string gate = "if (!doge::coin::body_matches_header(block)) {";
    ASSERT_EQ(src.compare(at, gate.size(), gate), 0)
        << "the statement after the block hash is not the gate: " << src.substr(at, 80);
    // Its block ends with return.
    size_t i = at + gate.size(), depth = 1;
    const size_t open = i;
    for (; i < src.size() && depth > 0; ++i) {
        if (src[i] == '{') ++depth;
        if (src[i] == '}') --depth;
    }
    ASSERT_EQ(depth, 0u);
    std::string body = src.substr(open, i - 1 - open);
    while (!body.empty() && std::isspace(static_cast<unsigned char>(body.back())))
        body.pop_back();
    EXPECT_TRUE(body.size() >= 7 && body.compare(body.size() - 7, 7, "return;") == 0)
        << "the gate does not return: " << body;
}

// What a received body does to the pool outside the ordered pipeline
// (doge::coin::pool_pass_for_body): only a body on the active chain cleans
// it, and only the tip's moves its tip height. The handler's two such paths
// use it.
TEST(DogeMempool, OnlyABodyOnTheActiveChainCleansThePool)
{
    using doge::coin::pool_pass_for_body;
    const uint256 b = hash_tag(0x9c, 1), other = hash_tag(0x9c, 2);
    auto pass = [&](const uint256& active, uint32_t height, uint32_t chain_height, bool connected) {
        const auto p = pool_pass_for_body(b, height, active, chain_height, connected);
        return std::make_pair(p.clean, p.set_tip);
    };
    using P = std::pair<bool, bool>;
    EXPECT_EQ(pass(b, 100, 100, true), P(true, true)) << "the tip, connected";
    EXPECT_EQ(pass(b, 100, 100, false), P(true, true)) << "the tip";
    EXPECT_EQ(pass(b, 99, 100, false), P(true, false)) << "one below the tip";
    EXPECT_EQ(pass(b, 98, 100, false), P(false, false)) << "two below the tip, connected nothing";
    EXPECT_EQ(pass(b, 90, 100, true), P(true, false)) << "deep, connected";
    EXPECT_EQ(pass(other, 100, 100, true), P(false, false)) << "a sibling of the tip";
    EXPECT_EQ(pass(uint256(), 101, 100, false), P(false, false)) << "a header the chain does not hold";
    EXPECT_EQ(pass(b, 0, 100, true), P(false, false)) << "no height";

    std::ifstream f(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp");
    ASSERT_TRUE(f.good());
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    size_t uses = 0;
    for (size_t at = src.find("doge::coin::pool_pass_for_body("); at != std::string::npos;
         at = src.find("doge::coin::pool_pass_for_body(", at + 1))
        ++uses;
    EXPECT_EQ(uses, 2u) << "the full lane's and the accrual lane's non-pipeline passes";
    // Their arguments: the active chain's hash at the body's height (never
    // the body's own hash), and whether the body connected (never a literal).
    auto flat = [](std::string t) {
        std::string out;
        for (char c : t)
            if (!std::isspace(static_cast<unsigned char>(c)))
                out += c;
        return out;
    };
    const std::string all = flat(src);
    EXPECT_NE(all.find(flat("doge::coin::pool_pass_for_body(block_hash, height, doge::coin::active_hash_at(chain, height),"
                            " chain ? chain->height() : 0, fed.fed == doge::coin::UtxoLane::Fed::Connected);")),
              std::string::npos) << "the full lane's call";
    EXPECT_NE(all.find(flat("doge::coin::pool_pass_for_body(block_hash, height, doge::coin::active_hash_at(chain, height),"
                            " chain ? chain->height() : 0, !doge_lane || connected_now);")),
              std::string::npos) << "the accrual lane's call";
    EXPECT_EQ(src.find("clean_before_header"), std::string::npos);
}

// A DOGE template takes only txs final in its block (IsFinalTx at its height
// and its parent's median time past), whatever the pool holds; admission
// refuses a tx not final in the block after the tip once the cutoff is set
// (doge::coin::set_lock_time_cutoff, at start and on every tip change).
TEST(DogeMempool, ATemplateTakesOnlyTxsFinalInItsBlock)
{
    DogeTip tip(DogeTip::header_at(TIP), TIP);
    const int64_t mtp = doge::coin::TemplateBuilder::median_time_past(tip.chain, *tip.chain.tip());
    ASSERT_GE(mtp, 500'000'000) << "a time-based lock below";
    const uint32_t next = TIP + 1;
    core::coin::UTXOViewCache view(nullptr);
    Mempool pool(core::coin::DOGE_LIMITS);
    pool.set_utxo(&view);
    pool.set_tip_height(TIP);
    auto locked = [&](uint8_t tag, uint32_t locktime) {
        const Outpoint op(hash_tag(0x9d, tag), 0);
        view.add_coin(op, coin_of(DOGE_SUBSIDY, TIP - 300, false));
        auto tx = spend(op.txid, op.index, DOGE_SUBSIDY - 100000000, tag);
        tx.locktime = locktime;
        tx.vin[0].sequence = 0xfffffffe;
        EXPECT_FALSE(pool.admit(tx, &view).has_value()) << "no cutoff yet: admitted";
        return tx;
    };
    const auto h_late = locked(1, next);                         // final from next + 1
    const auto h_ok = locked(2, next - 1);
    const auto t_late = locked(3, static_cast<uint32_t>(mtp));   // final once the MTP passes it
    const auto t_ok = locked(4, static_cast<uint32_t>(mtp - 1));

    tip.clean(pool);
    const auto t = tip.build(pool);
    std::set<std::string> got;
    for (const auto& e : t["transactions"])
        got.insert(e["txid"].get<std::string>());
    EXPECT_EQ(got, (std::set<std::string>{txid_of(h_ok).GetHex(), txid_of(t_ok).GetHex()}))
        << "a tx not final in the template's block was taken, or a final one left out";
    (void)h_late;
    (void)t_late;

    doge::coin::set_lock_time_cutoff(pool, tip.chain, tip.hash());
    EXPECT_EQ(pool.lock_time_cutoff().height, next);
    EXPECT_EQ(pool.lock_time_cutoff().mtp, mtp);
    auto admit = [&](uint8_t tag, uint32_t locktime) {
        const Outpoint op(hash_tag(0x9e, tag), 0);
        view.add_coin(op, coin_of(DOGE_SUBSIDY, TIP - 300, false));
        auto tx = spend(op.txid, op.index, DOGE_SUBSIDY - 100000000, tag);
        tx.locktime = locktime;
        tx.vin[0].sequence = 0xfffffffe;
        const auto r = pool.admit(tx, &view);
        return r ? std::string(Mempool::reject_code_name(r->code)) : std::string("admitted");
    };
    EXPECT_EQ(admit(5, next), "non_final");
    EXPECT_EQ(admit(6, next - 1), "admitted");
    EXPECT_EQ(admit(7, static_cast<uint32_t>(mtp)), "non_final");
    EXPECT_EQ(admit(8, static_cast<uint32_t>(mtp - 1)), "admitted");

    // main_ltc sets it at start and on every DOGE tip change.
    std::ifstream f(std::string(C2POOL_IMPL_DIR) + "/../c2pool/main_ltc.cpp");
    ASSERT_TRUE(f.good());
    std::stringstream ss;
    ss << f.rdbuf();
    const std::string src = ss.str();
    size_t uses = 0;
    for (size_t at = src.find("doge::coin::set_lock_time_cutoff("); at != std::string::npos;
         at = src.find("doge::coin::set_lock_time_cutoff(", at + 1))
        ++uses;
    EXPECT_EQ(uses, 2u);
    const auto tip_handler = src.find("doge_chain->set_on_tip_changed(");
    const auto in_handler = src.find("doge::coin::set_lock_time_cutoff(*pool, *chain, new_tip);", tip_handler);
    EXPECT_NE(in_handler, std::string::npos) << "not on the DOGE tip change";
}

// /local_stats doge_mempool: every template built on the pool is counted,
// the degraded ones by their code.
TEST(DogeMempool, TemplatesAndTheirDegradedCodesAreCounted)
{
    DogeTip tip(DogeTip::header_at(TIP), TIP);
    core::coin::UTXOViewCache view(nullptr);
    const Outpoint a(hash_tag(0x9f, 1), 0);
    view.add_coin(a, coin_of(DOGE_SUBSIDY, TIP - 300, false));
    Mempool pool(core::coin::DOGE_LIMITS);
    pool.set_utxo(&view);
    pool.set_tip_height(TIP);
    ASSERT_FALSE(pool.admit(spend(a.txid, a.index, DOGE_SUBSIDY - 100000000, 0x9f), &view).has_value());

    auto t = tip.build(pool);                          // the tip's body has not cleaned the pool
    EXPECT_EQ(t.value("degraded", std::string()), "mempool-not-cleaned-for-tip");
    tip.clean(pool);
    t = tip.build(pool);
    EXPECT_FALSE(t.contains("degraded"));
    const auto st = pool.reject_stats_json();
    EXPECT_EQ(st["templates_built"].get<uint64_t>(), 2u);
    EXPECT_EQ(st["template_degraded"], (nlohmann::json{{"mempool-not-cleaned-for-tip", 1}}));
}
