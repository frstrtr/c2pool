// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// bch::coin BlockConnector test (M5 full-block body, slice 1: block-connect).
//
// BlockConnector closes the path AblaBlockFeed left open: Mempool::remove_for_block
// existed with ZERO call sites and nothing tied a received best-chain block to a
// mempool reconciliation. This test pins the connector's three load-bearing
// decisions directly, against a real in-memory HeaderChain + Mempool:
//
//   1. BEST-CHAIN RECONCILE -- a block that IS the tip reconciles the mempool:
//      Phase 1 removes a tx confirmed-by-txid in the block; Phase 2 removes a
//      mempool tx that double-spends a block tx's outpoint; an unrelated tx
//      survives; mempool tip_height is advanced to the block's height.
//   2. BIP130 OFF-TIP GATE -- a block whose hash is NOT the best-chain tip
//      leaves the mempool completely untouched, even when it contains a tx that
//      WOULD be removed if it were the tip (its txs aren't confirmed for us).
//   3. IDEMPOTENT RE-CONNECT -- replaying the tip block is a clean no-op
//      (nothing left to remove; survivor still present).
//   4. CONFLICT BLOCKS, run in the post-block hook's order (UTXO connect,
//      remove_for_block, revalidate_inputs, recompute_unknown_fees): a
//      conflict-removed tx takes its in-pool descendants with it, priced or
//      not; spenders of confirmed coins keep their fees and stay selected,
//      also in a template built between the steps; the feerate index holds
//      one node per priced entry after every step; the byte counter equals the
//      sum over the entries; draining the pool leaves no index node.
//   5. RE-CONNECT PRICES: a pooled child admitted fee-unknown is priced by
//      the block that confirms its parent (connector wires recompute).
//   6. RE-PRICING a priced entry keeps one index node.
//   7. UNPRICED BOUND: at most kMaxUnpricedTxs unpriced entries; past it the
//      picked one (default random) goes; priced entries do not count.
//   8. UNPRICED EXPIRY: an entry unpriced for kUnpricedExpirySecs goes with
//      its in-pool descendants; one priced in time stays.
//   9. AT THE SIZE CAP (checked after the add) the oldest unpriced entry goes
//      first; with none left, the priced entry with the lowest feerate, with
//      its in-pool descendants. The new tx may be the one that goes: then
//      add_tx returns false.
//  10. THE POST-BLOCK HOOK runs the 14-day expiry, with descendants.
//  11. THE CONFLICT REMOVAL SET is every pool spender of an outpoint the
//      block spends, and every in-pool descendant of those, at any depth,
//      through every spender of an output (two pool entries may spend the
//      same one): random pools checked against a fixed-point reference, one
//      2,000-deep chain, and two pool spenders of one confirmed coin.
//  12. REMOVING ONE OF MANY SPENDERS of an outpoint erases its own record
//      only: a later block's spend of that outpoint still finds every other
//      spender.
//
// Build posture matches the ABLA seam tests: header-only over coin/*.hpp +
// <core/*>, plus coin/transaction.cpp for the MutableTransaction ctors. impl_bch
// is NOT linked -> per-coin isolation stays clean. p2pool-merged-v36 surface:
// NONE (local block-connect + mempool hygiene; no PoW/share/coinbase/PPLNS).
// ---------------------------------------------------------------------------

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <random>
#include <set>
#include <vector>

#include <core/coin/utxo_view_cache.hpp>

#include "../coin/block.hpp"
#include "../coin/block_connector.hpp"
#include "../coin/header_chain.hpp"
#include "../coin/mempool.hpp"
#include "../coin/transaction.hpp"

namespace {

int failures = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::cerr << "FAIL: " #cond " @ line " << __LINE__ << "\n"; ++failures; } } while (0)

// A minimal spend of outpoint (prev_hash, prev_index) producing `out_value`.
// Distinct (prevout, value) tuples => distinct txids (compute_txid = SHA256d of
// the legacy serialization), which is all the test needs.
bch::coin::MutableTransaction make_tx(const char* prev_hex, uint32_t prev_index,
                                      int64_t out_value) {
    bch::coin::MutableTransaction tx;
    bch::coin::TxIn in;
    in.prevout.hash.SetHex(prev_hex);
    in.prevout.index = prev_index;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    bch::coin::TxOut out;
    out.value = out_value;
    tx.vout.push_back(out);
    return tx;
}

// A header-only block whose hash is fixed by the 80-byte header (the tx vector
// does NOT feed block_hash), so m_txs can be set freely without moving the hash
// the fast-start checkpoint pins.
bch::coin::BlockType make_block(uint32_t nonce) {
    bch::coin::BlockType b;
    b.m_version = 0x20000000;
    b.m_previous_block.SetHex(
        "00000000000000000001a2b3c4d5e6f700000000000000000000000000000000");
    b.m_merkle_root.SetHex(
        "1111111111111111111111111111111111111111111111111111111111111111");
    b.m_timestamp = 1700000000;
    b.m_bits = 0x1d00ffff;
    b.m_nonce = nonce;
    return b;
}

const char* OUTPOINT_A = "aa00000000000000000000000000000000000000000000000000000000000000";
const char* OUTPOINT_C = "cc00000000000000000000000000000000000000000000000000000000000000";

// A distinct hash per (tag, i): the confirmed coins the cases below spend.
uint256 coin_hash(unsigned tag, unsigned i) {
    char buf[65];
    std::snprintf(buf, sizeof buf, "%02x%08x%054d", tag & 0xffu, i, 0);
    uint256 h;
    h.SetHex(buf);
    return h;
}

bch::coin::MutableTransaction spend(const uint256& prev, uint32_t prev_index,
                                    int64_t out_value) {
    bch::coin::MutableTransaction tx;
    bch::coin::TxIn in;
    in.prevout.hash = prev;
    in.prevout.index = prev_index;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    bch::coin::TxOut out;
    out.value = out_value;
    tx.vout.push_back(out);
    return tx;
}

// A coinbase: null prevout. `value` keeps each one's txid distinct.
bch::coin::MutableTransaction coinbase(int64_t value) {
    bch::coin::MutableTransaction tx;
    bch::coin::TxIn in;
    in.prevout.hash.SetNull();
    in.prevout.index = 0xffffffff;
    in.sequence = 0xffffffff;
    tx.vin.push_back(in);
    bch::coin::TxOut out;
    out.value = value;
    tx.vout.push_back(out);
    return tx;
}

uint256 txid_fn(const bch::coin::MutableTransaction& tx) {
    return bch::coin::compute_txid(tx);
}

struct PoolCounts {
    size_t   entries{0};
    size_t   priced{0};
    size_t   index_nodes{0};
    uint64_t entry_bytes{0};   // sum of byte_size over the entries
    size_t   counter_bytes{0}; // the pool's own running byte counter
};

PoolCounts counts(const bch::coin::Mempool& pool) {
    PoolCounts c;
    const auto snap = pool.get_summary();
    c.entries = snap.tx_count;
    c.priced = snap.fee_known_count;
    c.index_nodes = pool.feerate_index_size();
    for (const auto& e : snap.entries)
        c.entry_bytes += e.byte_size;
    c.counter_bytes = pool.byte_size();
    return c;
}

std::set<uint256> selected(const bch::coin::Mempool& pool, uint64_t& fees) {
    auto [txs, total] = pool.get_sorted_txs_with_fees(100'000'000u);
    std::set<uint256> ids;
    for (const auto& s : txs)
        ids.insert(bch::coin::compute_txid(s.tx));
    fees = total;
    return ids;
}

bch::coin::HeaderChain chain_at(const bch::coin::BlockType& tip_block, uint32_t h) {
    using namespace bch::coin;
    BCHChainParams params = BCHChainParams::mainnet();
    params.fast_start_checkpoint = BCHChainParams::Checkpoint{
        h, block_hash(static_cast<const BlockHeaderType&>(tip_block))};
    return HeaderChain(params);
}

} // namespace

int main() {
    using namespace bch::coin;

    const uint32_t H = 800001;

    // The tip block; seed a HeaderChain whose fast-start checkpoint IS its hash
    // at height H, so the connector's best-chain gate sees it as the tip without
    // fighting PoW/difficulty validation (same technique as abla_block_feed_test).
    BlockType tip_block = make_block(/*nonce=*/1);
    const uint256 tip_hash =
        block_hash(static_cast<const BlockHeaderType&>(tip_block));

    BCHChainParams params = BCHChainParams::mainnet();
    params.fast_start_checkpoint = BCHChainParams::Checkpoint{H, tip_hash};
    HeaderChain chain(params);
    CHECK(chain.init());
    CHECK(chain.height() == H);
    CHECK(chain.tip().has_value());
    CHECK(chain.tip() && chain.tip()->block_hash == tip_hash);

    // tx_A: spends OUTPOINT_A, INCLUDED in the block (confirmed) -> Phase 1.
    MutableTransaction tx_A = make_tx(OUTPOINT_A, 0, 100);
    // tx_B: double-spends OUTPOINT_A, mempool-only -> Phase 2 conflict removal.
    MutableTransaction tx_B = make_tx(OUTPOINT_A, 0, 200);
    // tx_C: spends OUTPOINT_C, mempool-only, unrelated -> survives.
    MutableTransaction tx_C = make_tx(OUTPOINT_C, 0, 300);
    const uint256 id_A = compute_txid(tx_A);
    const uint256 id_B = compute_txid(tx_B);
    const uint256 id_C = compute_txid(tx_C);
    CHECK(id_A != id_B && id_B != id_C && id_A != id_C);

    tip_block.m_txs.push_back(tx_A);   // tx_A confirmed in the block

    // ---- 1) Best-chain reconcile ----------------------------------------
    {
        Mempool pool;
        CHECK(pool.add_tx(tx_A));
        CHECK(pool.add_tx(tx_B));
        CHECK(pool.add_tx(tx_C));
        CHECK(pool.size() == 3);

        BlockConnector conn(chain, pool);
        conn.on_full_block(tip_block);

        CHECK(!pool.contains(id_A));   // Phase 1: confirmed-by-txid removed
        CHECK(!pool.contains(id_B));   // Phase 2: same-outpoint conflict removed
        CHECK(pool.contains(id_C));    // unrelated tx survives
        CHECK(pool.size() == 1);
    }

    // ---- 2) BIP130 off-tip gate -----------------------------------------
    {
        Mempool pool;
        CHECK(pool.add_tx(tx_A));
        CHECK(pool.add_tx(tx_B));
        CHECK(pool.add_tx(tx_C));
        CHECK(pool.size() == 3);

        // A different block (distinct nonce -> distinct hash): NOT the tip. Even
        // though it carries tx_A (which WOULD be removed if it connected), the
        // gate must leave the mempool fully intact.
        BlockType off_block = make_block(/*nonce=*/99);
        off_block.m_txs.push_back(tx_A);
        CHECK(block_hash(static_cast<const BlockHeaderType&>(off_block)) != tip_hash);

        BlockConnector conn(chain, pool);
        conn.on_full_block(off_block);

        CHECK(pool.size() == 3);       // zero reconciliation off the best chain
        CHECK(pool.contains(id_A));
        CHECK(pool.contains(id_B));
        CHECK(pool.contains(id_C));
    }

    // ---- 3) Idempotent re-connect ---------------------------------------
    {
        Mempool pool;
        CHECK(pool.add_tx(tx_C));      // only the survivor left after a reconcile
        CHECK(pool.size() == 1);

        BlockConnector conn(chain, pool);
        conn.on_full_block(tip_block); // replay the tip block
        conn.on_full_block(tip_block); // again
        CHECK(pool.size() == 1);       // nothing left to remove
        CHECK(pool.contains(id_C));
    }

    // ---- 4) Conflict blocks in the post-block hook's order --------------
    {
        const int at_start = failures;
        constexpr unsigned SPENDERS = 50;
        constexpr unsigned ROUNDS = 10;

        core::coin::UTXOViewCache utxo(nullptr);
        Mempool pool;
        pool.set_utxo(&utxo);

        // 50 priced spenders of confirmed coins: none is related to a conflict.
        std::set<uint256> spender_ids;
        uint64_t spender_fees = 0;
        for (unsigned i = 0; i < SPENDERS; ++i) {
            const uint256 c = coin_hash(0x51, i);
            utxo.add_coin(core::coin::Outpoint(c, 0),
                          core::coin::Coin(10'000, {}, 1, false));
            const int64_t fee = 100 + i;
            MutableTransaction t = spend(c, 0, 10'000 - fee);
            CHECK(pool.add_tx(t, &utxo));
            spender_ids.insert(compute_txid(t));
            spender_fees += static_cast<uint64_t>(fee);
        }

        for (unsigned r = 0; r < ROUNDS; ++r) {
            const uint32_t height = H + 1 + r;
            // A chain P -> C -> G on a confirmed coin Q. G arrives before C, so
            // it is admitted fee-unknown (revalidate_inputs skips it); C is
            // priced through its pooled parent.
            const uint256 q = coin_hash(0x0e, r);
            utxo.add_coin(core::coin::Outpoint(q, 0),
                          core::coin::Coin(10'000, {}, 1, false));
            MutableTransaction P = spend(q, 0, 9'000);
            MutableTransaction C = spend(compute_txid(P), 0, 8'500);
            MutableTransaction G = spend(compute_txid(C), 0, 8'000);
            CHECK(pool.add_tx(P, &utxo));
            CHECK(pool.add_tx(G, &utxo));
            CHECK(pool.add_tx(C, &utxo));
            const uint256 p_id = compute_txid(P);
            const uint256 c_id = compute_txid(C);
            const uint256 g_id = compute_txid(G);
            CHECK(pool.get_entry(c_id) && pool.get_entry(c_id)->fee_known);
            CHECK(pool.get_entry(g_id) && !pool.get_entry(g_id)->fee_known);

            // A block whose X spends Q too: P goes as a conflict, and with it
            // its descendants C and G.
            BlockType blk = make_block(/*nonce=*/1000 + r);
            blk.m_txs.push_back(coinbase(5'000'000'000LL + r));
            blk.m_txs.push_back(spend(q, 0, 9'500));

            // The hook's order: the UTXO view first, then the mempool steps.
            utxo.connect_block(blk, height, &txid_fn);
            pool.set_tip_height(height);

            pool.remove_for_block(blk);
            PoolCounts c1 = counts(pool);
            CHECK(c1.index_nodes == c1.priced);
            CHECK(c1.counter_bytes == c1.entry_bytes);
            CHECK(!pool.contains(p_id));
            CHECK(!pool.contains(c_id));
            CHECK(!pool.contains(g_id));
            // A template built here, before revalidate and recompute, still
            // takes every spender of a confirmed coin.
            uint64_t gap_fees = 0;
            CHECK(selected(pool, gap_fees) == spender_ids);
            CHECK(gap_fees == spender_fees);

            pool.revalidate_inputs(&utxo);
            PoolCounts c2 = counts(pool);
            CHECK(c2.index_nodes == c2.priced);
            CHECK(c2.counter_bytes == c2.entry_bytes);

            pool.recompute_unknown_fees(&utxo);
            PoolCounts c3 = counts(pool);
            CHECK(c3.index_nodes == c3.priced);
            CHECK(c3.counter_bytes == c3.entry_bytes);
            if (c3.index_nodes != c3.priced || c3.entries != SPENDERS)
                std::cerr << "  round " << r << ": " << c3.entries << " entries, "
                          << c3.priced << " priced, " << c3.index_nodes
                          << " index nodes\n";

            CHECK(!pool.contains(c_id));
            CHECK(!pool.contains(g_id));
            CHECK(c3.entries == SPENDERS);
            CHECK(c3.priced == SPENDERS);
            uint64_t fees = 0;
            CHECK(selected(pool, fees) == spender_ids);
            CHECK(fees == spender_fees);
        }

        // Drain: every removal takes its node.
        for (const auto& id : pool.all_txids())
            pool.remove_tx(id);
        PoolCounts d = counts(pool);
        CHECK(d.entries == 0);
        CHECK(d.index_nodes == 0);
        CHECK(d.counter_bytes == 0);

        if (failures == at_start)
            std::cout << "[case 4] conflict blocks take the descendants and keep one index node per priced entry: ok\n";
    }

    // ---- 5) The block that confirms a parent prices its pooled child ------
    {
        const int at_start = failures;
        const uint32_t h5 = 800101;
        BlockType blk = make_block(/*nonce=*/5);
        const uint256 k = coin_hash(0x0c, 5);
        MutableTransaction P = spend(k, 0, 9'000);
        blk.m_txs.push_back(coinbase(5'000'000'000LL));
        blk.m_txs.push_back(P);

        HeaderChain chain5 = chain_at(blk, h5);
        CHECK(chain5.init());

        core::coin::UTXOViewCache utxo(nullptr);
        utxo.add_coin(core::coin::Outpoint(k, 0),
                      core::coin::Coin(10'000, {}, 1, false));
        Mempool pool;
        pool.set_utxo(&utxo);

        // The child arrives first: its parent is in neither the pool nor the
        // view, so it is admitted fee-unknown.
        MutableTransaction C = spend(compute_txid(P), 0, 8'800);
        const uint256 c_id = compute_txid(C);
        CHECK(pool.add_tx(C, &utxo));
        CHECK(pool.get_entry(c_id) && !pool.get_entry(c_id)->fee_known);
        CHECK(pool.feerate_index_size() == 0);

        BlockConnector conn(chain5, pool);
        conn.set_utxo(&utxo);
        conn.on_full_block(blk);

        auto e = pool.get_entry(c_id);
        CHECK(e && e->fee_known);
        CHECK(e && e->fee == 200);
        CHECK(pool.feerate_index_size() == 1);
        uint64_t fees = 0;
        CHECK(selected(pool, fees) == std::set<uint256>{c_id});
        CHECK(fees == 200);

        if (failures == at_start)
            std::cout << "[case 5] the parent's block prices the pooled child: ok\n";
    }

    // ---- 6) Re-pricing a priced entry keeps one node ----------------------
    {
        const int at_start = failures;
        Mempool pool;
        MutableTransaction t = spend(coin_hash(0x06, 1), 0, 1'000);
        const uint256 id = compute_txid(t);
        CHECK(pool.add_tx_with_known_fee(t, 300));
        CHECK(pool.feerate_index_size() == 1);
        pool.set_tx_fee(id, 400);
        pool.set_tx_fee(id, 500);
        CHECK(pool.feerate_index_size() == 1);
        pool.remove_tx(id);
        CHECK(pool.feerate_index_size() == 0);

        if (failures == at_start)
            std::cout << "[case 6] re-pricing keeps one index node: ok\n";
    }

    // ---- 7) At most kMaxUnpricedTxs unpriced entries ----------------------
    {
        const int at_start = failures;
        Mempool pool;
        time_t now = 1'000'000;
        pool.set_clock([&now] { return now; });
        size_t pick_arg = 0;
        pool.set_unpriced_pick([&pick_arg](size_t n) { pick_arg = n; return size_t{7}; });

        std::vector<uint256> ids;
        for (unsigned i = 0; i < kMaxUnpricedTxs; ++i) {
            MutableTransaction t = spend(coin_hash(0x70, i), 0, 1'000);
            CHECK(pool.add_tx(t));            // no view: unpriced
            ids.push_back(compute_txid(t));
            ++now;
        }
        CHECK(pool.unpriced_count() == kMaxUnpricedTxs);
        CHECK(pool.unpriced_evicted() == 0);

        // A priced entry does not count against the bound.
        CHECK(pool.add_tx_with_known_fee(spend(coin_hash(0x72, 0), 0, 1'000), 100));
        CHECK(pool.unpriced_count() == kMaxUnpricedTxs);

        // One more unpriced: the picked one (the 8th oldest) goes. The pick
        // runs after the add, over all of them, the new one included.
        MutableTransaction extra = spend(coin_hash(0x71, 0), 0, 1'000);
        CHECK(pool.add_tx(extra));
        CHECK(pick_arg == kMaxUnpricedTxs + 1);
        CHECK(!pool.contains(ids[7]));
        CHECK(pool.contains(ids[0]));
        CHECK(pool.contains(compute_txid(extra)));
        CHECK(pool.unpriced_count() == kMaxUnpricedTxs);
        CHECK(pool.unpriced_evicted() == 1);
        CHECK(pool.size() == kMaxUnpricedTxs + 1);
        PoolCounts c = counts(pool);
        CHECK(c.index_nodes == c.priced && c.priced == 1);

        if (failures == at_start)
            std::cout << "[case 7] unpriced entries are bounded: ok\n";
    }

    // ---- 8) The unpriced expiry, with descendants -------------------------
    {
        const int at_start = failures;
        Mempool pool;
        time_t now = 2'000'000;
        pool.set_clock([&now] { return now; });
        core::coin::UTXOViewCache utxo(nullptr);

        // U: unpriced (its input is unknown); UC spends U, priced through it.
        MutableTransaction U = spend(coin_hash(0x80, 0), 0, 5'000);
        MutableTransaction UC = spend(compute_txid(U), 0, 4'900);
        // V: unpriced at the same time, priced before its expiry.
        MutableTransaction V = spend(coin_hash(0x81, 0), 0, 5'000);
        // W: priced, unrelated.
        const uint256 w_coin = coin_hash(0x82, 0);
        utxo.add_coin(core::coin::Outpoint(w_coin, 0), core::coin::Coin(6'000, {}, 1, false));
        MutableTransaction W = spend(w_coin, 0, 5'500);
        CHECK(pool.add_tx(U, &utxo));
        CHECK(pool.add_tx(UC, &utxo));
        CHECK(pool.add_tx(V, &utxo));
        CHECK(pool.add_tx(W, &utxo));
        const uint256 u_id = compute_txid(U), uc_id = compute_txid(UC);
        const uint256 v_id = compute_txid(V), w_id = compute_txid(W);
        CHECK(pool.get_entry(uc_id) && pool.get_entry(uc_id)->fee_known);
        CHECK(pool.unpriced_count() == 2);

        now += 10 * 60;
        const uint256 v_coin = coin_hash(0x81, 0);
        utxo.add_coin(core::coin::Outpoint(v_coin, 0), core::coin::Coin(5'200, {}, 1, false));
        CHECK(pool.recompute_unknown_fees(&utxo) == 1);   // V; U's input is still unknown
        CHECK(pool.unpriced_count() == 1);

        now += 10 * 60;                                    // U is unpriced 20 min
        CHECK(pool.expire_unpriced() == 2);                // U and UC
        CHECK(!pool.contains(u_id));
        CHECK(!pool.contains(uc_id));
        CHECK(pool.contains(v_id) && pool.get_entry(v_id)->fee_known);
        CHECK(pool.contains(w_id));
        CHECK(pool.unpriced_count() == 0);
        CHECK(pool.unpriced_expired() == 1);
        PoolCounts c = counts(pool);
        CHECK(c.index_nodes == c.priced && c.priced == 2);
        CHECK(c.counter_bytes == c.entry_bytes);

        if (failures == at_start)
            std::cout << "[case 8] unpriced entries expire with their descendants: ok\n";
    }

    // ---- 9) At the size cap the oldest unpriced entry goes first ----------
    {
        const int at_start = failures;
        MutableTransaction A = spend(coin_hash(0x90, 0), 0, 1'000);
        MutableTransaction Un = spend(coin_hash(0x91, 0), 0, 1'000);
        MutableTransaction B = spend(coin_hash(0x92, 0), 0, 1'000);
        MutableTransaction Cn = spend(coin_hash(0x93, 0), 0, 1'000);
        const size_t sz = compute_tx_byte_size(A);
        CHECK(sz == compute_tx_byte_size(Un) && sz == compute_tx_byte_size(Cn));

        Mempool pool(BCH_LIMITS, /*max_bytes=*/3 * sz);
        time_t now = 3'000'000;
        pool.set_clock([&now] { return now; });
        CHECK(pool.add_tx_with_known_fee(A, 100));  // oldest, priced
        ++now;
        CHECK(pool.add_tx(Un));                     // unpriced
        ++now;
        CHECK(pool.add_tx_with_known_fee(B, 100));
        ++now;
        CHECK(pool.size() == 3);
        CHECK(pool.add_tx_with_known_fee(Cn, 100)); // needs room
        CHECK(pool.contains(compute_txid(A)));
        CHECK(!pool.contains(compute_txid(Un)));
        CHECK(pool.contains(compute_txid(B)));
        CHECK(pool.contains(compute_txid(Cn)));
        CHECK(pool.unpriced_evicted() == 1);
        PoolCounts c = counts(pool);
        CHECK(c.index_nodes == c.priced && c.priced == 3);
        CHECK(c.counter_bytes == c.entry_bytes);

        // With no unpriced entry left, the lowest feerate goes, with its
        // in-pool descendants; not the oldest.
        {
            MutableTransaction L  = spend(coin_hash(0x94, 0), 0, 1'000);
            MutableTransaction D  = spend(coin_hash(0x95, 0), 0, 1'000);
            MutableTransaction E  = spend(coin_hash(0x96, 0), 0, 1'000);
            Mempool p2(BCH_LIMITS, /*max_bytes=*/4 * sz);
            core::coin::UTXOViewCache u2(nullptr);
            CHECK(p2.add_tx_with_known_fee(A, 300));    // oldest
            CHECK(p2.add_tx_with_known_fee(L, 50));     // lowest feerate
            // (an empty view: LC is priced through its pooled parent L)
            MutableTransaction LC = spend(compute_txid(L), 0, 940);   // L's child, fee 60
            CHECK(p2.add_tx(LC, &u2));
            CHECK(p2.get_entry(compute_txid(LC)) && p2.get_entry(compute_txid(LC))->fee_known);
            CHECK(p2.add_tx_with_known_fee(D, 200));
            CHECK(p2.size() == 4);
            CHECK(p2.add_tx_with_known_fee(E, 150));
            CHECK(p2.contains(compute_txid(A)));
            CHECK(!p2.contains(compute_txid(L)));
            CHECK(!p2.contains(compute_txid(LC)));
            CHECK(p2.contains(compute_txid(D)));
            CHECK(p2.contains(compute_txid(E)));
            PoolCounts c2 = counts(p2);
            CHECK(c2.index_nodes == c2.priced && c2.priced == 3);
            CHECK(c2.counter_bytes == c2.entry_bytes);

            // A new tx below every feerate in a full pool is the one that goes.
            MutableTransaction F = spend(coin_hash(0x98, 0), 0, 1'000);
            CHECK(p2.add_tx_with_known_fee(F, 400));    // 4 entries: full
            MutableTransaction Lo = spend(coin_hash(0x99, 0), 0, 1'000);
            CHECK(!p2.add_tx_with_known_fee(Lo, 10));
            CHECK(!p2.contains(compute_txid(Lo)));
            CHECK(p2.size() == 4);

            // So is a new unpriced tx when no unpriced entry is left to go.
            MutableTransaction Un2 = spend(coin_hash(0x9a, 0), 0, 1'000);
            CHECK(!p2.add_tx(Un2));
            CHECK(!p2.contains(compute_txid(Un2)));
            CHECK(p2.size() == 4);
            CHECK(p2.unpriced_count() == 0);
            PoolCounts c3 = counts(p2);
            CHECK(c3.index_nodes == c3.priced && c3.priced == 4);
        }

        if (failures == at_start)
            std::cout << "[case 9] the size cap takes unpriced entries first, then the lowest feerate: ok\n";
    }

    // ---- 10) The post-block hook runs the 14-day expiry -------------------
    {
        const int at_start = failures;
        const uint32_t h10 = 800201;
        BlockType blk = make_block(/*nonce=*/10);
        blk.m_txs.push_back(coinbase(5'000'000'000LL + 10));
        HeaderChain chain10 = chain_at(blk, h10);
        CHECK(chain10.init());

        core::coin::UTXOViewCache utxo(nullptr);
        const uint256 e_coin = coin_hash(0xa0, 0), f_coin = coin_hash(0xa1, 0);
        utxo.add_coin(core::coin::Outpoint(e_coin, 0), core::coin::Coin(10'000, {}, 1, false));
        utxo.add_coin(core::coin::Outpoint(f_coin, 0), core::coin::Coin(10'000, {}, 1, false));

        Mempool pool;
        const time_t t0 = 4'000'000;
        time_t now = t0;
        pool.set_clock([&now] { return now; });
        pool.set_utxo(&utxo);

        MutableTransaction Ax = spend(e_coin, 0, 9'000);                // old
        MutableTransaction Bx = spend(compute_txid(Ax), 0, 8'500);      // its child, newer
        MutableTransaction Cx = spend(f_coin, 0, 9'000);                // unrelated, newer
        CHECK(pool.add_tx(Ax, &utxo));
        now = t0 + 13 * 24 * 3600;
        CHECK(pool.add_tx(Bx, &utxo));
        CHECK(pool.add_tx(Cx, &utxo));
        CHECK(pool.size() == 3);

        now = t0 + Mempool::DEFAULT_EXPIRY_SECS + 1;
        BlockConnector conn(chain10, pool);
        conn.set_utxo(&utxo);
        conn.on_full_block(blk);

        CHECK(!pool.contains(compute_txid(Ax)));
        CHECK(!pool.contains(compute_txid(Bx)));   // went with its parent
        CHECK(pool.contains(compute_txid(Cx)));
        PoolCounts c = counts(pool);
        CHECK(c.index_nodes == c.priced && c.priced == 1);
        CHECK(c.counter_bytes == c.entry_bytes);

        if (failures == at_start)
            std::cout << "[case 10] the post-block hook runs the 14-day expiry: ok\n";
    }

    // ---- 11) The conflict removal set ------------------------------------
    {
        const int at_start = failures;
        // A tx with these inputs and three outputs; `tag` keeps txids apart.
        auto make = [](const std::vector<std::pair<uint256, uint32_t>>& ins, unsigned tag) {
            MutableTransaction tx;
            for (const auto& [h, i] : ins) {
                TxIn in;
                in.prevout.hash = h;
                in.prevout.index = i;
                in.sequence = 0xffffffff;
                tx.vin.push_back(in);
            }
            for (unsigned o = 0; o < 3; ++o) {
                TxOut out;
                out.value = 1'000 + tag * 4 + o;
                tx.vout.push_back(out);
            }
            return tx;
        };
        // The reference: grow the removed set until no remaining tx spends
        // an output of a removed one.
        auto reference = [](const std::vector<MutableTransaction>& txs,
                            std::set<uint256> gone) {
            std::set<uint256> all = gone;
            for (bool grew = true; grew;) {
                grew = false;
                for (const auto& tx : txs) {
                    const uint256 id = compute_txid(tx);
                    if (all.count(id))
                        continue;
                    for (const auto& vin : tx.vin)
                        if (all.count(vin.prevout.hash)) {
                            all.insert(id);
                            grew = true;
                            break;
                        }
                }
            }
            return all;
        };

        int seeds_ok = 0;
        for (unsigned seed = 1; seed <= 20; ++seed) {
            std::mt19937 rng(seed);
            Mempool pool;
            std::vector<MutableTransaction> txs;
            std::vector<uint256> roots_coin;
            unsigned coin = 0;
            // Six roots on their own confirmed coins.
            for (unsigned r = 0; r < 6; ++r) {
                const uint256 c = coin_hash(0xb0, seed * 1000 + coin++);
                txs.push_back(make({{c, 0}}, static_cast<unsigned>(txs.size())));
                roots_coin.push_back(c);
            }
            // 300 more: 1-3 inputs each, an output of an earlier tx (an
            // outpoint may be spent twice) or a fresh confirmed coin.
            for (unsigned n = 0; n < 300; ++n) {
                std::vector<std::pair<uint256, uint32_t>> ins;
                const unsigned k = 1 + rng() % 3;
                for (unsigned j = 0; j < k; ++j) {
                    if (rng() % 4 == 0) {
                        ins.push_back({coin_hash(0xb1, seed * 1000 + coin++), 0});
                    } else {
                        const auto& parent = txs[rng() % txs.size()];
                        ins.push_back({compute_txid(parent), static_cast<uint32_t>(rng() % 3)});
                    }
                }
                txs.push_back(make(ins, static_cast<unsigned>(txs.size())));
            }
            for (const auto& tx : txs)
                CHECK(pool.add_tx_with_known_fee(tx, 100));
            CHECK(pool.size() == txs.size());

            // The block spends two roots' coins in other txs.
            const unsigned a = rng() % 6, b = (a + 1 + rng() % 5) % 6;
            BlockType blk = make_block(/*nonce=*/5000 + seed);
            blk.m_txs.push_back(spend(coin_hash(0xbf, seed), 0, 50));  // coinbase position
            blk.m_txs.push_back(spend(roots_coin[a], 0, 7));
            blk.m_txs.push_back(spend(roots_coin[b], 0, 8));
            const std::set<uint256> expect =
                reference(txs, {compute_txid(txs[a]), compute_txid(txs[b])});

            pool.remove_for_block(blk);
            const int before = failures;
            for (const auto& tx : txs) {
                const uint256 id = compute_txid(tx);
                CHECK(pool.contains(id) == !expect.count(id));
            }
            CHECK(pool.size() == txs.size() - expect.size());
            PoolCounts c = counts(pool);
            CHECK(c.index_nodes == c.priced && c.priced == c.entries);
            CHECK(c.counter_bytes == c.entry_bytes);
            if (failures == before)
                ++seeds_ok;
        }
        CHECK(seeds_ok == 20);

        // One chain 2,000 deep, a second spender of one of its outputs, and
        // a tx on an unrelated coin.
        {
            Mempool pool;
            const uint256 c = coin_hash(0xc0, 0);
            std::vector<uint256> ids;
            MutableTransaction prev = make({{c, 0}}, 0);
            CHECK(pool.add_tx_with_known_fee(prev, 100));
            ids.push_back(compute_txid(prev));
            for (unsigned d = 1; d < 2'000; ++d) {
                MutableTransaction t = make({{ids.back(), 0}}, d);
                CHECK(pool.add_tx_with_known_fee(t, 100));
                ids.push_back(compute_txid(t));
            }
            MutableTransaction twin = make({{ids[1'000], 0}}, 9'000);   // spends what ids[1001] spends
            MutableTransaction twin_child = make({{compute_txid(twin), 2}}, 9'001);
            MutableTransaction other = make({{coin_hash(0xc1, 0), 0}}, 9'002);
            CHECK(pool.add_tx_with_known_fee(twin, 100));
            CHECK(pool.add_tx_with_known_fee(twin_child, 100));
            CHECK(pool.add_tx_with_known_fee(other, 100));
            BlockType blk = make_block(/*nonce=*/6000);
            blk.m_txs.push_back(spend(coin_hash(0xbf, 0), 0, 50));
            blk.m_txs.push_back(spend(c, 0, 9));
            pool.remove_for_block(blk);
            CHECK(pool.size() == 1);
            CHECK(pool.contains(compute_txid(other)));
            CHECK(!pool.contains(compute_txid(twin)));
            CHECK(!pool.contains(compute_txid(twin_child)));
            CHECK(!pool.contains(ids.back()));
            PoolCounts c2 = counts(pool);
            CHECK(c2.index_nodes == 1 && c2.priced == 1);
            CHECK(c2.counter_bytes == c2.entry_bytes);
        }

        // Two pool spenders of one confirmed coin: the block's spend of that
        // coin takes both, and the second one's child.
        {
            Mempool pool;
            const uint256 c = coin_hash(0xc2, 0);
            MutableTransaction s1 = make({{c, 0}}, 1);
            MutableTransaction s2 = make({{c, 0}}, 2);
            MutableTransaction k  = make({{compute_txid(s2), 1}}, 3);
            MutableTransaction other = make({{coin_hash(0xc3, 0), 0}}, 4);
            CHECK(pool.add_tx_with_known_fee(s1, 100));
            CHECK(pool.add_tx_with_known_fee(s2, 100));
            CHECK(pool.add_tx_with_known_fee(k, 100));
            CHECK(pool.add_tx_with_known_fee(other, 100));
            BlockType blk = make_block(/*nonce=*/6001);
            blk.m_txs.push_back(spend(coin_hash(0xbf, 1), 0, 50));
            blk.m_txs.push_back(spend(c, 0, 9));
            pool.remove_for_block(blk);
            CHECK(!pool.contains(compute_txid(s1)));
            CHECK(!pool.contains(compute_txid(s2)));
            CHECK(!pool.contains(compute_txid(k)));
            CHECK(pool.contains(compute_txid(other)));
            CHECK(pool.size() == 1);
            PoolCounts c3 = counts(pool);
            CHECK(c3.index_nodes == 1 && c3.priced == 1);
            CHECK(c3.counter_bytes == c3.entry_bytes);
        }

        if (failures == at_start)
            std::cout << "[case 11] the conflict removal set is every pool spender and every in-pool descendant: ok\n";
    }

    // ---- 12) Removing one of many spenders of an outpoint -----------------
    {
        const int at_start = failures;
        for (unsigned drop = 0; drop < 5; ++drop) {
            Mempool pool;
            const uint256 c = coin_hash(0xd0, drop);
            std::vector<MutableTransaction> sp, kids;
            for (unsigned i = 0; i < 5; ++i) {
                sp.push_back(spend(c, 0, 9'000 + i));             // five spenders of c:0
                CHECK(pool.add_tx_with_known_fee(sp.back(), 100));
            }
            for (unsigned i = 0; i < 5; ++i) {
                if (i == drop)
                    continue;
                kids.push_back(spend(compute_txid(sp[i]), 0, 8'000 + i));
                CHECK(pool.add_tx_with_known_fee(kids.back(), 100));
            }
            MutableTransaction other = spend(coin_hash(0xd1, drop), 0, 5'000);
            CHECK(pool.add_tx_with_known_fee(other, 100));
            CHECK(pool.size() == 10);

            pool.remove_tx(compute_txid(sp[drop]));
            CHECK(pool.size() == 9);

            BlockType blk = make_block(/*nonce=*/7000 + drop);
            blk.m_txs.push_back(spend(coin_hash(0xbf, 10 + drop), 0, 50));
            blk.m_txs.push_back(spend(c, 0, 9));
            pool.remove_for_block(blk);
            for (const auto& t : sp)
                CHECK(!pool.contains(compute_txid(t)));
            for (const auto& t : kids)
                CHECK(!pool.contains(compute_txid(t)));
            CHECK(pool.contains(compute_txid(other)));
            CHECK(pool.size() == 1);
            PoolCounts pc = counts(pool);
            CHECK(pc.index_nodes == 1 && pc.priced == 1);
            CHECK(pc.counter_bytes == pc.entry_bytes);
        }
        if (failures == at_start)
            std::cout << "[case 12] removing one of many spenders keeps the others' records: ok\n";
    }

    if (failures == 0) {
        std::cout << "block_connector_test: ALL PASS\n";
        return 0;
    }
    std::cerr << "block_connector_test: " << failures << " FAILURE(S)\n";
    return 1;
}