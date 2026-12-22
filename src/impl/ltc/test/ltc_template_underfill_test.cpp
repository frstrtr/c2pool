// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// ltc_template_underfill_test.cpp -- the [EMB-LTC] TemplateBuilder UNDERFILL
// guard counts the priced backlog only, and the selection names the priced
// txs no block on this view can carry yet (rides share_test).
//
// Field (2026-11-29, v0.2.12.18): sg-ltc and ltc.voidbind run a partial
// (accrual) LTC view. 3426 and 1688 UNDERFILL warnings in 40 MB of log, e.g.
// 134 of 980 txs (46 of 346 kB) selected. The guard compared the selected
// bytes with every byte of the pool. An unpriced tx (an input older than the
// view) enters no template, so those bytes were never a backlog: the
// full-view canary at the same height selected no more (161 txs, 432,616 sat
// against 176 / 454,326 and 200 / 632,953). The template took a median 0.89
// and 0.62 of the pool's known fees: priced txs were left out too, most
// likely the children of an unpriced parent (parents before children).
//
// Pinned:
//   - TemplateBuilder::underfill is DOGE's predicate over the priced bytes;
//   - a template on a pool whose backlog is unpriced does not warn (the old
//     rule, every byte of the pool, would have);
//   - priced children of an unpriced parent are left out and counted
//     (template_left_out.parent_unselected: txs, bytes, fees), and a priced
//     backlog the selection leaves out still warns, naming that split;
//   - a priced tx whose input left the view is counted as coin_absent;
//   - a full selection leaves nothing out and the counters return to 0;
//   - both sides of the predicate are wire bytes (base + witness): a
//     witness-heavy selection is not near-empty, a witness-heavy backlog left
//     out warns, with its wire bytes on the line;
//   - the left-out scan runs only for a selection the guard can warn on: a
//     full block makes no view lookups for its unselected backlog, and a
//     near-empty one makes at most LEFT_OUT_MAX_COIN_LOOKUPS;
//   - priced txs the pool's own gates hold stay in the backlog and are named:
//     senders that do not qualify yet (relay_waiting), scripts not yet passed
//     under the flags of the block being built (scripts_pending), and every
//     priced tx while script checks are required and not set.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <atomic>
#include <cstdint>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

#include <boost/log/core.hpp>
#include <boost/log/sinks/sync_frontend.hpp>
#include <boost/log/sinks/text_ostream_backend.hpp>
#include <boost/make_shared.hpp>
#include <boost/shared_ptr.hpp>

#include <nlohmann/json.hpp>

#include <core/coin/utxo.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/uint256.hpp>

#include <impl/ltc/coin/header_chain.hpp>
#include <impl/ltc/coin/mempool.hpp>
#include <impl/ltc/coin/template_builder.hpp>

namespace {

using namespace ltc::coin;
using Script = std::vector<unsigned char>;

/// What the node logs while it lives (a Boost.Log sink on the core).
class LogCapture {
public:
    LogCapture()
        : stream_(boost::make_shared<std::ostringstream>())
    {
        auto backend = boost::make_shared<boost::log::sinks::text_ostream_backend>();
        backend->add_stream(stream_);
        backend->auto_flush(true);
        sink_ = boost::make_shared<sink_t>(backend);
        boost::log::core::get()->add_sink(sink_);
    }
    ~LogCapture() { boost::log::core::get()->remove_sink(sink_); }
    bool has(const std::string& s) const { return stream_->str().find(s) != std::string::npos; }
    std::string text() const { return stream_->str(); }

private:
    using sink_t = boost::log::sinks::synchronous_sink<boost::log::sinks::text_ostream_backend>;
    boost::shared_ptr<std::ostringstream> stream_;
    boost::shared_ptr<sink_t> sink_;
};

constexpr const char* kUnderfill = "TemplateBuilder UNDERFILL";

uint256 fund(uint32_t n)
{
    uint256 v;
    v.SetNull();
    v.data()[0] = 0xf2;
    v.data()[1] = static_cast<unsigned char>(n & 0xff);
    v.data()[2] = static_cast<unsigned char>((n >> 8) & 0xff);
    v.data()[3] = static_cast<unsigned char>((n >> 16) & 0xff);
    return v;
}

// One OP_TRUE input per prevout, `outs` outputs of `pad`-byte OP_TRUE scripts.
MutableTransaction make_tx(const std::vector<std::pair<uint256, uint32_t>>& prevouts, int64_t value_each,
                           size_t outs = 1, size_t pad = 1)
{
    MutableTransaction tx;
    tx.version = 2;
    tx.locktime = 0;
    for (const auto& [h, i] : prevouts) {
        TxIn in;
        in.prevout.hash = h;
        in.prevout.index = i;
        in.sequence = 0xffffffff;
        in.scriptSig.m_data = {0x51};
        tx.vin.push_back(in);
    }
    for (size_t o = 0; o < outs; ++o) {
        TxOut out;
        out.value = value_each;
        out.scriptPubKey.m_data = Script(pad, 0x51);
        tx.vout.push_back(out);
    }
    return tx;
}

// The testnet genesis as the tip, a pool over an in-memory (partial) view.
struct Rig {
    HeaderChain chain{make_ltc_chain_params_testnet()};
    BlockHeaderType genesis;
    core::coin::UTXOViewCache view{nullptr};
    Mempool pool{core::coin::LTC_LIMITS};
    uint32_t next_coin = 0;
    Rig()
    {
        genesis.m_version = 1;
        genesis.m_previous_block.SetNull();
        genesis.m_merkle_root.SetHex("97ddfbbae6be97fd6cdf3e7ca13232a3afff2353e29badfab7f73011edd4ced9");
        genesis.m_timestamp = 1486949366;
        genesis.m_bits = 0x1e0ffff0;
        genesis.m_nonce = 293345;
        EXPECT_TRUE(chain.init());
        EXPECT_TRUE(chain.add_header(genesis));
        pool.set_utxo(&view);
    }
    // A coin of the view (value 1,000,000, OP_TRUE).
    std::pair<uint256, uint32_t> coin()
    {
        const uint256 f = fund(next_coin++);
        core::coin::Coin c;
        c.value = 1'000'000;
        c.scriptPubKey.m_data = {0x51};
        c.height = 1;
        view.add_coin(core::coin::Outpoint(f, 0), c);
        return {f, 0};
    }
    // An outpoint the view does not hold (older than a partial view).
    std::pair<uint256, uint32_t> absent() { return {fund(0x800000 + next_coin++), 0}; }
    void clean() // the pool is cleaned for the tip (TemplateBuilder's gate)
    {
        BlockType blk;
        static_cast<BlockHeaderType&>(blk) = genesis;
        pool.remove_for_block(blk);
    }
    std::optional<rpc::WorkData> build()
    {
        std::optional<rpc::WorkData> refused;
        return TemplateBuilder::build_template(chain, pool, true, nullptr,
                                               TemplateBuilder::MAX_BLOCK_WEIGHT - TemplateBuilder::COINBASE_RESERVE,
                                               &refused, true, 0);
    }
    nlohmann::json left_out() const { return pool.reject_stats_json()["template_left_out"]; }
};

} // namespace

TEST(LtcTemplateUnderfill, PredicateCountsThePricedBacklog)
{
    using TB = TemplateBuilder;
    const uint64_t full = TB::UNDERFILL_MIN_FILL_BYTES, slack = TB::UNDERFILL_BACKLOG_SLACK;
    EXPECT_TRUE(TB::underfill(1'000, 1'000 + slack + 1, 1)) << "near-empty, a priced backlog over the slack";
    EXPECT_FALSE(TB::underfill(1'000, 1'000 + slack, 1)) << "a backlog within the slack";
    EXPECT_FALSE(TB::underfill(full, full + slack + 1, 1)) << "not near-empty";
    EXPECT_FALSE(TB::underfill(1'000, 1'000 + slack + 1, 0)) << "no known fee in the pool";
    EXPECT_FALSE(TB::underfill(0, 0, 0)) << "an empty pool";
}

// 5 small priced txs and 100 unpriced ones (~66 kB, an input older than the
// partial view; the unanchored class holds 100): every priced tx is selected
// and nothing warns; a rule on every byte of the pool would have.
TEST(LtcTemplateUnderfill, AnUnpricedBacklogDoesNotWarn)
{
    Rig r;
    for (int i = 0; i < 5; ++i)
        ASSERT_FALSE(r.pool.admit(make_tx({r.coin()}, 1'000'000 - 1'000 - i), &r.view)) << i;
    constexpr size_t kUnpriced = Mempool::UNANCHORED_MAX_ENTRIES;
    for (size_t i = 0; i < kUnpriced; ++i)
        ASSERT_FALSE(r.pool.admit(make_tx({r.absent()}, 500'000, 1, 600), &r.view)) << "unpriced " << i;
    r.clean();
    ASSERT_EQ(r.pool.reject_stats_json()["still_unknown"], kUnpriced);
    ASSERT_GT(r.pool.byte_size(), r.pool.priced_bytes() + TemplateBuilder::UNDERFILL_BACKLOG_SLACK)
        << "the pool's bytes are the unpriced backlog";

    LogCapture log;
    const auto wd = r.build();
    ASSERT_TRUE(wd);
    EXPECT_EQ(wd->m_data["transactions"].size(), 5u) << "the priced txs, and only them";
    EXPECT_FALSE(log.has(kUnderfill)) << log.text();
    // The old rule: the template's bytes against every byte of the pool
    // (these txs carry no witness, so base and wire bytes are the same).
    uint64_t selected = 0;
    for (const auto& e : wd->m_data["transactions"])
        selected += e["data"].get<std::string>().size() / 2;
    const auto old_rule = [](uint64_t sel, uint64_t pool_bytes, uint64_t fees) {
        return sel < TemplateBuilder::UNDERFILL_MIN_FILL_BYTES && fees > 0
            && pool_bytes > sel + TemplateBuilder::UNDERFILL_BACKLOG_SLACK;
    };
    EXPECT_TRUE(old_rule(selected, r.pool.byte_size(), r.pool.total_fees())) << "the old rule warns here";
    EXPECT_FALSE(TemplateBuilder::underfill(selected, r.pool.priced_bytes(), r.pool.total_fees()));
    const auto lo = r.left_out();
    EXPECT_EQ(lo["parent_unselected"]["txs"], 0);
    EXPECT_EQ(lo["coin_absent"]["txs"], 0) << "an unpriced tx is no priced tx left out";
}

// An unpriced parent with 99 outputs and a priced child on each (an input
// from a pool parent has a known value; the parent and its children fill the
// unanchored class, 100 entries): no child can be selected before its
// parent. They are counted, and their priced bytes are a backlog the
// template left out: the guard warns and names the split.
TEST(LtcTemplateUnderfill, PricedChildrenOfAnUnpricedParentAreLeftOutAndCounted)
{
    Rig r;
    constexpr auto kChildren = static_cast<uint32_t>(Mempool::UNANCHORED_MAX_ENTRIES - 1);
    const auto parent = make_tx({r.absent()}, 3'000, kChildren);
    ASSERT_FALSE(r.pool.admit(parent, &r.view));
    const uint256 ptxid = compute_txid(parent);
    uint64_t child_fees = 0;
    for (uint32_t i = 0; i < kChildren; ++i) {
        ASSERT_FALSE(r.pool.admit(make_tx({{ptxid, i}}, 3'000 - 1'000, 1, 600), &r.view)) << "child " << i;
        child_fees += 1'000;
    }
    ASSERT_FALSE(r.pool.admit(make_tx({r.coin()}, 1'000'000 - 2'000), &r.view));   // one selectable tx
    r.clean();
    ASSERT_EQ(r.pool.reject_stats_json()["still_unknown"], 1) << "the parent only: its children are priced";
    ASSERT_EQ(r.pool.total_fees(), child_fees + 2'000);

    LogCapture log;
    const auto wd = r.build();
    ASSERT_TRUE(wd);
    EXPECT_EQ(wd->m_data["transactions"].size(), 1u) << "the one tx with a coin of the view";
    const auto lo = r.left_out();
    EXPECT_EQ(lo["parent_unselected"]["txs"], kChildren);
    EXPECT_EQ(lo["parent_unselected"]["fee_sat"], child_fees);
    EXPECT_GT(lo["parent_unselected"]["bytes"].get<uint64_t>(), TemplateBuilder::UNDERFILL_BACKLOG_SLACK);
    EXPECT_EQ(lo["coin_absent"]["txs"], 0);
    EXPECT_TRUE(log.has(kUnderfill)) << "a priced backlog the selection left out still warns";
    EXPECT_TRUE(log.has("left out: " + std::to_string(kChildren) + " tx / " + std::to_string(lo["parent_unselected"]["bytes"].get<uint64_t>())
                        + "B with an unselected parent"))
        << log.text();
}

// A priced tx whose input left the view after admission (a coin a block
// spent; the pool still holds the tx): left out, counted as coin_absent. A
// selection that leaves nothing out puts both counters back to 0.
TEST(LtcTemplateUnderfill, AnInputAbsentFromTheViewIsCountedAndTheCountersFollowTheLastSelection)
{
    Rig r;
    const auto op = r.coin();
    const auto tx = make_tx({op}, 1'000'000 - 5'000, 1, 100);
    ASSERT_FALSE(r.pool.admit(tx, &r.view));
    ASSERT_FALSE(r.pool.admit(make_tx({r.coin()}, 1'000'000 - 1'000), &r.view));
    r.clean();
    ASSERT_TRUE(r.view.spend_coin(core::coin::Outpoint(op.first, op.second)).has_value());

    Mempool::SelectionLeftOut lo;
    auto [sel, fees] = r.pool.get_sorted_txs_with_fees(4'000'000, std::nullopt, nullptr, &lo);
    EXPECT_EQ(sel.size(), 1u);
    EXPECT_EQ(lo.coin_absent.txs, 1u);
    EXPECT_EQ(lo.coin_absent.fee, 5'000u);
    EXPECT_EQ(lo.parent_unselected.txs, 0u);
    EXPECT_EQ(r.left_out()["coin_absent"]["txs"], 1) << "the stats keep the last selection's";

    // The coin is back (a reorg): nothing is left out any more.
    {
        core::coin::Coin c;
        c.value = 1'000'000;
        c.scriptPubKey.m_data = {0x51};
        c.height = 1;
        r.view.add_coin(core::coin::Outpoint(op.first, op.second), c);
    }
    auto [sel2, fees2] = r.pool.get_sorted_txs_with_fees(4'000'000);
    EXPECT_EQ(sel2.size(), 2u);
    EXPECT_EQ(r.left_out()["coin_absent"]["txs"], 0);
    EXPECT_EQ(r.left_out()["parent_unselected"]["txs"], 0);
}

namespace {
using Witness = std::vector<std::vector<unsigned char>>;
MutableTransaction with_witness(MutableTransaction tx, size_t witness_bytes)
{
    for (auto& in : tx.vin)
        in.scriptWitness.stack = Witness{std::vector<unsigned char>(witness_bytes, 0x5a)};
    return tx;
}
} // namespace

// Wire bytes on both sides. One priced tx of ~100 base bytes and 60 kB of
// witness, selected: 60 kB went into the block, so it is not near-empty and
// does not warn (counting it by its base bytes would call it near-empty
// against a 60 kB priced backlog).
TEST(LtcTemplateUnderfill, AWitnessHeavySelectionIsNotNearEmpty)
{
    Rig r;
    const auto tx = with_witness(make_tx({r.coin()}, 1'000'000 - 10'000), 60'000);
    ASSERT_FALSE(r.pool.admit(tx, &r.view));
    r.clean();
    ASSERT_GT(r.pool.priced_bytes(), uint64_t{60'000}) << "priced_bytes counts the witness";
    ASSERT_LT(r.pool.byte_size(), size_t{1'000}) << "byte_size is base bytes only";

    LogCapture log;
    const auto wd = r.build();
    ASSERT_TRUE(wd);
    ASSERT_EQ(wd->m_data["transactions"].size(), 1u);
    const uint64_t selected = wd->m_data["transactions"][0]["data"].get<std::string>().size() / 2;
    EXPECT_EQ(selected, r.pool.priced_bytes()) << "the template counts a tx in priced_bytes' unit";
    EXPECT_FALSE(log.has(kUnderfill)) << log.text();
}

// A witness-heavy priced backlog left out (60 children of an unpriced
// parent, ~100 base and 1.5 kB witness bytes each): 90 kB of wire bytes, 6 kB
// of base bytes. It warns, and the line gives the wire bytes.
TEST(LtcTemplateUnderfill, AWitnessHeavyBacklogLeftOutWarnsInWireBytes)
{
    Rig r;
    const auto parent = make_tx({r.absent()}, 3'000, 60);
    ASSERT_FALSE(r.pool.admit(parent, &r.view));
    const uint256 ptxid = compute_txid(parent);
    uint64_t base = 0;
    for (uint32_t i = 0; i < 60; ++i) {
        const auto child = with_witness(make_tx({{ptxid, i}}, 2'000), 1'500);
        ASSERT_FALSE(r.pool.admit(child, &r.view)) << "child " << i;
        base += pack(TX_NO_WITNESS(child)).get_span().size();
    }
    ASSERT_FALSE(r.pool.admit(make_tx({r.coin()}, 1'000'000 - 2'000), &r.view));
    r.clean();

    LogCapture log;
    const auto wd = r.build();
    ASSERT_TRUE(wd);
    const auto lo = r.left_out();
    const uint64_t wire = lo["parent_unselected"]["bytes"].get<uint64_t>();
    EXPECT_EQ(lo["parent_unselected"]["txs"], 60);
    EXPECT_GT(wire, base + TemplateBuilder::UNDERFILL_BACKLOG_SLACK) << "wire bytes, not base bytes";
    EXPECT_LT(base, TemplateBuilder::UNDERFILL_BACKLOG_SLACK) << "by base bytes it would be no backlog";
    EXPECT_TRUE(log.has(kUnderfill)) << log.text();
    EXPECT_TRUE(log.has("left out: 60 tx / " + std::to_string(wire) + "B with an unselected parent")) << log.text();
}

// The left-out scan's cost. 2,300 priced txs of 100 bytes, each on its own
// coin of the view. A full block (600 selected, 60 kB) is not near-empty: no
// view lookup for the 1,700 left out (one per input before). A near-empty one
// (100 selected, 10 kB) scans, with at most LEFT_OUT_MAX_COIN_LOOKUPS lookups.
TEST(LtcTemplateUnderfill, OnlyANearEmptySelectionScansItsLeftOutAndTheLookupsAreCapped)
{
    Rig r;
    constexpr int N = 2'300;
    for (int i = 0; i < N; ++i)
        ASSERT_FALSE(r.pool.admit(make_tx({r.coin()}, 1'000'000 - 1'000, 1, 39), &r.view)) << i;
    r.clean();
    ASSERT_EQ(r.pool.priced_bytes(), uint64_t{N} * 100) << "100-byte txs";

    Mempool::SelectionLeftOut full;
    auto [sel, fees] = r.pool.get_sorted_txs_with_fees(600 * 400, std::nullopt, nullptr, &full);
    ASSERT_EQ(sel.size(), 600u);
    EXPECT_FALSE(full.scanned);
    EXPECT_EQ(full.coin_lookups, 0u) << "a full block makes no lookups for its unselected backlog";
    EXPECT_EQ(r.left_out()["coin_lookups"], 0);
    EXPECT_EQ(r.left_out()["scanned"], false);

    Mempool::SelectionLeftOut thin;
    auto [sel2, fees2] = r.pool.get_sorted_txs_with_fees(100 * 400, std::nullopt, nullptr, &thin);
    ASSERT_EQ(sel2.size(), 100u);
    EXPECT_TRUE(thin.scanned);
    EXPECT_EQ(thin.coin_lookups, Mempool::LEFT_OUT_MAX_COIN_LOOKUPS) << "2,200 left out, capped";
    EXPECT_TRUE(thin.capped);
    EXPECT_EQ(thin.coin_absent.txs, 0u) << "every coin is in the view";
    EXPECT_EQ(r.left_out()["capped"], true);
}

// A tx whose first input is from an unselected pool parent is decided there:
// no view lookup for its other inputs.
TEST(LtcTemplateUnderfill, AnUnselectedParentDecidesWithoutALookup)
{
    Rig r;
    const auto parent = make_tx({r.absent()}, 10'000);
    ASSERT_FALSE(r.pool.admit(parent, &r.view));
    ASSERT_FALSE(r.pool.admit(make_tx({{compute_txid(parent), 0}, r.coin()}, 1'000'000), &r.view));
    r.clean();

    Mempool::SelectionLeftOut lo;
    auto [sel, fees] = r.pool.get_sorted_txs_with_fees(4'000'000, std::nullopt, nullptr, &lo);
    EXPECT_TRUE(sel.empty());
    EXPECT_TRUE(lo.scanned);
    EXPECT_EQ(lo.parent_unselected.txs, 1u);
    EXPECT_EQ(lo.coin_lookups, 0u) << "the child's coin input is not looked up";
}

namespace {
// `n` priced txs, each spending its own coin of the view: about 260 wire
// bytes and a 2,000 sat fee each.
uint64_t admit_priced(Rig& r, uint32_t n)
{
    uint64_t fees = 0;
    for (uint32_t i = 0; i < n; ++i) {
        EXPECT_FALSE(r.pool.admit(make_tx({r.coin()}, 1'000'000 - 2'000, 1, 200), &r.view)) << "tx " << i;
        fees += 2'000;
    }
    return fees;
}

core::coin::ScriptVerdict pass(std::span<const uint8_t>, const std::vector<core::coin::SpentOutput>&, uint32_t)
{
    core::coin::ScriptVerdict v;
    v.ok = true;
    return v;
}
} // namespace

// Relay quorum on, no sender qualifies: the selection takes nothing, the
// priced backlog warns, and the line names the txs awaiting the quorum.
TEST(LtcTemplateUnderfill, ARelayQuorumHoldIsInTheBacklogAndNamed)
{
    Rig r;
    r.pool.enable_relay_quorum(true);
    const uint64_t fees = admit_priced(r, 300);
    r.clean();
    LogCapture log;
    const auto wd = r.build();
    ASSERT_TRUE(wd);
    EXPECT_EQ(wd->m_data["transactions"].size(), 0u);
    const auto lo = r.left_out();
    EXPECT_EQ(lo["relay_waiting"]["txs"], 300);
    EXPECT_EQ(lo["relay_waiting"]["fee_sat"], fees);
    const uint64_t bytes = lo["relay_waiting"]["bytes"].get<uint64_t>();
    EXPECT_GT(bytes, TemplateBuilder::UNDERFILL_BACKLOG_SLACK);
    EXPECT_EQ(lo["scripts_pending"]["txs"], 0);
    EXPECT_EQ(lo["parent_unselected"]["txs"], 0);
    EXPECT_EQ(lo["coin_absent"]["txs"], 0);
    EXPECT_TRUE(log.has(kUnderfill)) << "the held txs are priced backlog";
    EXPECT_TRUE(log.has(", 300 tx / " + std::to_string(bytes) + "B awaiting relay quorum")) << log.text();
}

// Script checks on: every tx passed under the flags it was checked with;
// the block being built needs one flag more. The selection holds them all
// (scripts_pending) and the line says so; with the flags back, the
// selection takes them all and every bucket returns to 0.
TEST(LtcTemplateUnderfill, ScriptsNotYetPassedUnderTheBlocksFlagsAreInTheBacklogAndNamed)
{
    std::atomic<uint32_t> extra{0};
    Rig r;
    r.pool.set_tip_height(1);   // checks run for the next block
    r.pool.set_script_flags([&extra](uint32_t) { return 1u | extra.load(); }, pass);
    const uint64_t fees = admit_priced(r, 300);
    r.pool.wait_scripts_idle();
    ASSERT_EQ(r.pool.reject_stats_json()["scripts_verified"], 300);
    r.clean();

    extra.store(2u);
    {
        LogCapture log;
        const auto wd = r.build();
        ASSERT_TRUE(wd);
        EXPECT_EQ(wd->m_data["transactions"].size(), 0u);
        const auto lo = r.left_out();
        EXPECT_EQ(lo["scripts_pending"]["txs"], 300);
        EXPECT_EQ(lo["scripts_pending"]["fee_sat"], fees);
        const uint64_t bytes = lo["scripts_pending"]["bytes"].get<uint64_t>();
        EXPECT_EQ(lo["relay_waiting"]["txs"], 0);
        EXPECT_TRUE(log.has(kUnderfill));
        EXPECT_TRUE(log.has(", 300 tx / " + std::to_string(bytes) + "B with scripts not yet passed")) << log.text();
    }
    extra.store(0u);
    {
        LogCapture log;
        const auto wd = r.build();
        ASSERT_TRUE(wd);
        EXPECT_EQ(wd->m_data["transactions"].size(), 300u);
        const auto lo = r.left_out();
        EXPECT_EQ(lo["scripts_pending"]["txs"], 0);
        EXPECT_FALSE(log.has(kUnderfill)) << log.text();
    }
}

// Script checks required and not set: templates take no tx (the pool logs
// it). The split counts every priced tx as scripts_pending, so the UNDERFILL
// line names them.
TEST(LtcTemplateUnderfill, ScriptChecksRequiredAndUnsetCountEveryPricedTx)
{
    Rig r;
    r.pool.require_script_flags();
    const uint64_t fees = admit_priced(r, 300);
    r.clean();
    LogCapture log;
    const auto wd = r.build();
    ASSERT_TRUE(wd);
    EXPECT_EQ(wd->m_data["transactions"].size(), 0u);
    const auto lo = r.left_out();
    EXPECT_EQ(lo["scripts_pending"]["txs"], 300);
    EXPECT_EQ(lo["scripts_pending"]["fee_sat"], fees);
    EXPECT_EQ(lo["scanned"], true);
    EXPECT_TRUE(log.has(kUnderfill));
    EXPECT_TRUE(log.has(", 300 tx / " + std::to_string(lo["scripts_pending"]["bytes"].get<uint64_t>())
                        + "B with scripts not yet passed")) << log.text();
}
