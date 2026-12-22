// SPDX-License-Identifier: AGPL-3.0-or-later
//
// bip110_utxo_resync_kat -- the UTXO view and the work while the header chain
// resyncs below the view (after the header store is cleared, e.g. on the
// first start under a new header-rules version):
//   [A] the view at height V, the headers syncing from below V without its
//       best: no rollback and no re-anchor (the coins are kept), on a tip
//       change and on a catch-up step; headers_reached_view() is false;
//   [B] once the headers reach the view's best on the active chain, the view
//       follows again (the next blocks are fetched); headers_reached_view();
//   [C] a chain that reaches the view's height with another block there: the
//       view's best is off the active chain, rolled back as before;
//   [D] the work gate: next_work holds work while the gate is closed, and
//       main_bip110 gates on header sync and headers_reached_view() (source
//       checks of work_source.cpp and main_bip110.cpp);
//   [E] the same over a real UTXO view (UTXOViewDB + UTXOViewCache) holding
//       20 blocks' coins, undo records and retained explorer blocks, with
//       main_bip110's rollback (reorg_disconnect_or_discard) and re-anchor
//       (UTXOViewCache::reanchor): while the headers resync from below the
//       view, the records stay as they were; once the headers pass the view
//       it follows again;
//   [F] header sync: only a full batch that extended the chain to its last
//       header keeps it catching up (main_bip110 reads the chain after the
//       batch); a full batch that added nothing leaves the work gate open;
//   [G] caught up and still below the view: the wait ends after
//       kBelowViewWaitSec (2 h) of consecutive caught-up rounds in which the
//       peers report heights below the view too (the reorg path), not
//       before; a peer at the view's height or above, or none reporting a
//       height, means no deadline; a round while header sync catches up, or
//       the view following again, restarts the clock;
//   [H] a best the chain holds off its active branch, with the tip below the
//       view: a reorg, rolled back (not a wait);
//   [I] the boundary: a tip exactly at the view's height with another block
//       there is a reorg; with the view's best there, the view is on the chain.
// Rides bip110_explorer_getblock_kat.

#include <impl/bip110/coin/block.hpp>
#include <impl/bip110/coin/header_chain.hpp>
#include <impl/bip110/coin/template_builder.hpp>
#include <impl/bip110/coin/transaction.hpp>
#include <impl/bip110/coin/utxo_follow.hpp>
#include <impl/bip110/coin/utxo_reorg.hpp>

#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/utxo_view_db.hpp>
#include <core/hash.hpp>
#include <core/pack.hpp>

#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <string>

using namespace bip110::coin;

namespace {

int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { std::printf("FAIL: %s\n", msg); ++g_fail; } \
    else         { std::printf("ok:   %s\n", msg); } \
} while (0)

uint256 id(uint32_t n, uint8_t branch = 0)
{
    uint256 h;
    h.SetNull();
    unsigned char* b = reinterpret_cast<unsigned char*>(h.data());
    b[0] = static_cast<unsigned char>(n & 0xff);
    b[1] = static_cast<unsigned char>((n >> 8) & 0xff);
    b[2] = branch;
    b[31] = 0x5a;
    return h;
}

// A stand-in view and header chain; counts the rollbacks, re-anchors and fetches.
struct Rig {
    uint256 view_best;
    uint32_t view_height{0};
    uint64_t coins{1000};            // what a re-anchor would wipe
    uint32_t tip{0};
    std::map<uint32_t, uint256> active;   // the header chain's active blocks by height
    std::map<uint256, uint32_t> held;     // blocks the chain holds off its active branch
    uint32_t peer_height{0};              // the best height the peers report (0 = none)
    int rollbacks{0}, reanchors{0};
    size_t fetched{0};
    UtxoFollowHost::Clock::time_point clock{UtxoFollowHost::Clock::time_point{} + std::chrono::hours(1)};

    UtxoFollowHost host()
    {
        UtxoFollowHost h;
        h.view = [this]() { return std::make_pair(view_best, view_height); };
        h.tip_height = [this]() { return tip; };
        h.active_at = [this](uint32_t height) -> std::optional<uint256> {
            auto it = active.find(height);
            if (it == active.end()) return std::nullopt;
            return it->second;
        };
        h.height_of = [this](const uint256& hash) -> std::optional<uint32_t> {
            for (const auto& [height, hh] : active)
                if (hh == hash) return height;
            auto it = held.find(hash);
            if (it != held.end()) return it->second;
            return std::nullopt;
        };
        h.now = [this]() { return clock; };
        h.peer_best_height = [this]() { return peer_height; };
        h.connect = [](const BlockType&, uint32_t) { return false; };
        h.rollback = [this]() { ++rollbacks; return false; };
        h.reanchor = [this]() { ++reanchors; coins = 0; view_best.SetNull(); view_height = 0; return true; };
        h.fetch = [this](const std::vector<uint256>& ids) { fetched += ids.size(); };
        return h;
    }
    void headers_to(uint32_t height, uint8_t branch = 0)
    {
        for (uint32_t h = 0; h <= height; ++h)
            if (!active.count(h)) active[h] = id(h, branch);
        tip = height;
    }
};

std::string read_file(const char* path)
{
    std::ifstream f(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

uint256 txid_of(const MutableTransaction& tx)
{
    auto packed = pack(TX_NO_WITNESS(tx));
    return Hash(packed.get_span());
}

MutableTransaction coinbase(uint32_t tag)
{
    MutableTransaction cb;
    TxIn in;
    in.prevout.hash.SetNull();
    in.prevout.index = 0xffffffff;
    in.scriptSig.m_data = {0x04, static_cast<unsigned char>(tag & 0xff),
                           static_cast<unsigned char>((tag >> 8) & 0xff), 0x01, 0x02};
    in.sequence = 0xffffffff;
    cb.vin.push_back(in);
    TxOut o;
    o.value = 312500000;
    o.scriptPubKey.m_data = {0x51};
    cb.vout.push_back(o);
    return cb;
}

MutableTransaction spend(const uint256& txid, uint32_t n, int64_t value)
{
    MutableTransaction tx;
    TxIn in;
    in.prevout.hash = txid;
    in.prevout.index = n;
    in.scriptSig.m_data = {0x51};
    in.sequence = 0xfffffffe;
    tx.vin.push_back(in);
    TxOut o;
    o.value = value;
    o.scriptPubKey.m_data = {0x51, 0x51};
    tx.vout.push_back(o);
    return tx;
}

BlockType make_block(const uint256& prev, uint32_t height, std::vector<MutableTransaction> txs)
{
    BlockType b;
    b.m_version = 0x80000000u | 0x20000000u;
    b.m_previous_block = prev;
    b.m_timestamp = 1790000000u + height;
    b.m_bits = 0x1d00ffff;
    b.m_nonce = height;
    b.m_extranonce.fill(0x44);
    b.m_height = static_cast<int32_t>(height);
    b.m_txs.push_back(coinbase(height));
    for (auto& tx : txs)
        b.m_txs.push_back(std::move(tx));
    std::vector<uint256> ids;
    for (const auto& tx : b.m_txs)
        ids.push_back(txid_of(tx));
    b.m_merkle_root = compute_merkle_root(ids);
    b.m_txcount = static_cast<uint16_t>(b.m_txs.size());
    return b;
}

// The header chain as the rollback and the follower read it, filled height by
// height as a resync from below would.
struct GrowingChain {
    std::vector<BlockType> blocks;   // blocks[i] at height base + i
    uint32_t base{0};
    uint32_t tip{0};                 // the highest height held (resync position)

    std::optional<IndexEntry> get_header(const uint256& h) const
    {
        for (size_t i = 0; i < blocks.size() && base + i <= tip; ++i)
            if (block_hash(blocks[i]) == h) {
                IndexEntry e;
                e.header = blocks[i];
                e.block_hash = h;
                e.height = base + static_cast<uint32_t>(i);
                return e;
            }
        return std::nullopt;
    }
    std::optional<IndexEntry> get_header_by_height(uint32_t h) const
    {
        if (h < base || h > tip || h - base >= blocks.size()) return std::nullopt;
        IndexEntry e;
        e.header = blocks[h - base];
        e.block_hash = block_hash(blocks[h - base]);
        e.height = h;
        return e;
    }
};

struct Counts {
    uint64_t coins{0}, undo{0}, blocks{0};
    bool operator==(const Counts& o) const { return coins == o.coins && undo == o.undo && blocks == o.blocks; }
};

Counts count(core::coin::UTXOViewDB& db)
{
    Counts c;
    db.for_each_record("C", [&c](const std::string&, const std::vector<uint8_t>&) { ++c.coins; return true; });
    db.for_each_record("R", [&c](const std::string&, const std::vector<uint8_t>&) { ++c.undo; return true; });
    db.for_each_record("F", [&c](const std::string&, const std::vector<uint8_t>&) { ++c.blocks; return true; });
    return c;
}

void real_view_kept_while_the_headers_resync()
{
    const std::string path = "/tmp/bip110_utxo_resync_kat_" + std::to_string(::getpid());
    std::filesystem::remove_all(path);
    core::coin::UTXOViewDB db(path);
    if (!db.open()) { CHECK(false, "[E] the view store opens"); return; }
    core::coin::UTXOViewCache cache(&db);
    GrowingChain chain;
    chain.base = 100;
    uint256 prev;
    prev.SetHex("00000000000000000000000000000000000000000000000000000000000f0000");
    uint256 last_out;
    for (uint32_t h = 100; h < 125; ++h) {   // 100..119 in the view, 120..124 beyond it
        std::vector<MutableTransaction> txs;
        if (h > 100) txs.push_back(spend(last_out, 0, 100000 - h));
        chain.blocks.push_back(make_block(prev, h, std::move(txs)));
        const auto& b = chain.blocks.back();
        last_out = b.m_txs.size() > 1 ? txid_of(b.m_txs[1]) : txid_of(b.m_txs[0]);
        prev = block_hash(b);
    }
    bool built = true;
    for (uint32_t h = 100; h < 120; ++h) {
        const auto& b = chain.blocks[h - 100];
        built &= utxo_connect_and_flush(cache, db, b, h, txid_of, block_hash(b), 288);
        PackStream ps;
        ps << b;
        auto sp = ps.get_span();
        built &= db.put_raw_block(h, std::vector<uint8_t>(reinterpret_cast<const uint8_t*>(sp.data()),
                                                          reinterpret_cast<const uint8_t*>(sp.data()) + sp.size()));
    }
    const Counts before = count(db);
    CHECK(built && cache.get_best_height() == 119 && before.coins > 0 && before.undo == 20 && before.blocks == 20,
          "[E] a real view at 119: coins, undo records, explorer blocks");
    std::printf("[E] before: coins=%llu undo=%llu explorer_blocks=%llu\n", (unsigned long long)before.coins,
                (unsigned long long)before.undo, (unsigned long long)before.blocks);

    int reanchors = 0, rollbacks = 0;
    UtxoFollowHost h;
    h.view = [&cache]() { return std::make_pair(cache.get_best_block(), cache.get_best_height()); };
    h.tip_height = [&chain]() { return chain.tip; };
    h.active_at = [&chain](uint32_t height) -> std::optional<uint256> {
        auto e = chain.get_header_by_height(height);
        if (!e) return std::nullopt;
        return e->block_hash;
    };
    h.height_of = [&chain](const uint256& id) -> std::optional<uint32_t> {
        auto e = chain.get_header(id);
        if (!e) return std::nullopt;
        return e->height;
    };
    h.connect = [](const BlockType&, uint32_t) { return false; };
    h.rollback = [&]() {
        ++rollbacks;
        const auto tip = chain.get_header_by_height(chain.tip);
        return reorg_disconnect_or_discard(cache, db, chain, tip ? tip->block_hash : uint256(), 288)
            == ReorgResult::OK;
    };
    h.reanchor = [&]() { ++reanchors; return cache.reanchor(); };
    size_t fetched = 0;
    h.fetch = [&fetched](const std::vector<uint256>& ids) { fetched += ids.size(); };
    UtxoFollower f(h);

    // The header store was cleared: the headers resync from the root at 100.
    bool waited = true;
    for (uint32_t t : {100u, 104u, 110u, 117u, 118u}) {
        chain.tip = t;
        waited &= f.on_tip_changed() == UtxoFollower::TipChange::None;
        waited &= f.on_tick(/*header_sync_caught_up=*/false).step == UtxoFollower::Step::None;
        waited &= !f.headers_reached_view();
    }
    CHECK(waited && rollbacks == 0 && reanchors == 0 && !f.suspended(),
          "[E] headers 100..118 below the view: no rollback, no re-anchor");
    const Counts behind = count(db);
    CHECK(behind == before && cache.get_best_height() == 119, "[E] ... the records are as they were");

    chain.tip = 122;   // the headers pass the view, holding its best
    CHECK(f.on_tip_changed() == UtxoFollower::TipChange::None && f.headers_reached_view(),
          "[E] the headers pass the view: it is on the active chain");
    const auto step = f.on_tick(/*header_sync_caught_up=*/true);
    CHECK(step.step == UtxoFollower::Step::Fetch && fetched > 0, "[E] ... and it follows again (next blocks fetched)");
    const Counts after = count(db);
    CHECK(after == before && rollbacks == 0 && reanchors == 0, "[E] after the resync: the same records, no wipe");
    std::printf("[E] after: coins=%llu undo=%llu explorer_blocks=%llu rollbacks=%d reanchors=%d\n",
                (unsigned long long)after.coins, (unsigned long long)after.undo,
                (unsigned long long)after.blocks, rollbacks, reanchors);
    std::filesystem::remove_all(path);
}

} // namespace

int run_utxo_resync_kat()
{
    g_fail = 0;
    std::printf("\n== bip110 UTXO view while the headers resync ==\n");
    {
        Rig r;
        r.view_best = id(1000);
        r.view_height = 1000;
        UtxoFollower f(r.host());
        r.headers_to(10);   // the header store was cleared: resyncing from below
        CHECK(f.on_tip_changed() == UtxoFollower::TipChange::None, "[A] a tip change below the view: nothing");
        r.headers_to(990);
        f.on_tip_changed();
        const auto step = f.on_tick(/*header_sync_caught_up=*/true);
        CHECK(step.step == UtxoFollower::Step::None, "[A] a catch-up step below the view: nothing");
        CHECK(r.rollbacks == 0 && r.reanchors == 0 && r.coins == 1000 && !f.suspended(),
              "[A] no rollback, no re-anchor: the coins are kept");
        CHECK(!f.headers_reached_view(), "[A] headers_reached_view() is false below the view");

        r.headers_to(1005);   // the resynced chain holds the view's best (same block)
        CHECK(f.on_tip_changed() == UtxoFollower::TipChange::None, "[B] the headers reach the view: no rollback");
        CHECK(f.headers_reached_view(), "[B] headers_reached_view()");
        const auto follow = f.on_tick(true);
        CHECK(follow.step == UtxoFollower::Step::Fetch && r.fetched > 0 && r.coins == 1000,
              "[B] the view follows again: the next blocks are fetched");
        CHECK(r.rollbacks == 0 && r.reanchors == 0, "[B] still no rollback, no re-anchor");
    }
    {
        Rig r;
        r.view_best = id(1000);
        r.view_height = 1000;
        UtxoFollower f(r.host());
        r.headers_to(1002, /*branch=*/7);   // another block at the view's height
        f.on_tip_changed();
        CHECK(r.rollbacks == 1, "[C] the view's best is off a chain that reached its height: rolled back");
    }
    real_view_kept_while_the_headers_resync();
    {
        CHECK(!header_batch_more_follow(2000, /*chain_holds_last=*/false),
              "[F] a full batch that added nothing: not catching up again");
        CHECK(header_batch_more_follow(2000, true), "[F] a full batch that extended the chain: more follow");
        CHECK(!header_batch_more_follow(1999, true), "[F] a short batch: caught up");
    }
    {
        CHECK(below_view_deadline_counts(995, 1000), "[G] peers below the view: the deadline counts");
        CHECK(!below_view_deadline_counts(1000, 1000) && !below_view_deadline_counts(1200, 1000),
              "[G] a peer at the view's height or above: no deadline");
        CHECK(!below_view_deadline_counts(0, 1000), "[G] no peer height reported: no deadline");
    }
    using std::chrono::seconds;
    constexpr int64_t W = UtxoFollower::kBelowViewWaitSec;
    CHECK(W == 2 * 60 * 60, "[G] the deadline is 2 h");
    {
        // Caught up below the view, the peers below it too.
        Rig r;
        r.view_best = id(1000);
        r.view_height = 1000;
        r.peer_height = 995;
        UtxoFollower f(r.host());
        r.headers_to(990);
        const auto t0 = r.clock;
        bool waited = true;
        for (int64_t at : {int64_t{0}, W / 2, W - 60}) {
            r.clock = t0 + seconds(at);
            waited &= f.on_tick(/*header_sync_caught_up=*/true).step == UtxoFollower::Step::None;
        }
        CHECK(waited && r.rollbacks == 0 && r.reanchors == 0, "[G] caught up below the view, peers below it: waits");
        r.clock = t0 + seconds(W + 1);
        f.on_tick(true);
        CHECK(r.rollbacks == 1 && r.reanchors == 1, "[G] ... then the reorg path after 2 h (rollback, re-anchor)");
    }
    {
        // A peer reports the view's height or more: the headers are still to
        // come, no deadline; it starts once the peers report below the view.
        Rig r;
        r.view_best = id(1000);
        r.view_height = 1000;
        r.peer_height = 1200;
        UtxoFollower f(r.host());
        r.headers_to(990);
        const auto t0 = r.clock;
        bool waited = true;
        for (int64_t at : {int64_t{0}, W / 2, W + 1, 2 * W + 1}) {
            r.clock = t0 + seconds(at);
            waited &= f.on_tick(true).step == UtxoFollower::Step::None;
        }
        CHECK(waited && r.rollbacks == 0 && r.reanchors == 0,
              "[G] caught up below the view, a peer at or above it: no rollback after over 2 h");
        r.peer_height = 995;
        bool waited2 = true;
        for (int64_t at : {2 * W + 2, 3 * W - 60}) {
            r.clock = t0 + seconds(at);
            waited2 &= f.on_tick(true).step == UtxoFollower::Step::None;
        }
        CHECK(waited2 && r.rollbacks == 0, "[G] ... the peers then below the view: the 2 h start then");
        r.clock = t0 + seconds(3 * W + 3);
        f.on_tick(true);
        CHECK(r.rollbacks == 1, "[G] ... and end 2 h later: the reorg path");
    }
    {
        // No peer reports a height: no deadline.
        Rig r;
        r.view_best = id(1000);
        r.view_height = 1000;
        UtxoFollower f(r.host());
        r.headers_to(990);
        const auto t0 = r.clock;
        bool waited = true;
        for (int64_t at : {int64_t{0}, W + 1, 2 * W + 1}) {
            r.clock = t0 + seconds(at);
            waited &= f.on_tick(true).step == UtxoFollower::Step::None;
        }
        CHECK(waited && r.rollbacks == 0 && r.reanchors == 0, "[G] no peer height reported: no rollback after over 2 h");
    }
    {
        // Caught up for almost 2 h, then catching up again, then caught up
        // again: the deadline counts from the last caught-up start.
        Rig r;
        r.view_best = id(1000);
        r.view_height = 1000;
        r.peer_height = 995;
        UtxoFollower f(r.host());
        r.headers_to(990);
        const auto t0 = r.clock;
        f.on_tick(true);
        r.clock = t0 + seconds(W - 60);
        f.on_tick(true);
        r.clock = t0 + seconds(W);
        f.on_tick(/*header_sync_caught_up=*/false);
        bool waited = true;
        for (int64_t at : {W + 60, W + W / 2, W + 60 + W - 60}) {
            r.clock = t0 + seconds(at);
            waited &= f.on_tick(true).step == UtxoFollower::Step::None;
        }
        CHECK(waited && r.rollbacks == 0 && r.reanchors == 0,
              "[G] a round while header sync catches up restarts the deadline");
        r.clock = t0 + seconds(W + 60 + W + 1);
        f.on_tick(true);
        CHECK(r.rollbacks == 1, "[G] ... which then ends 2 h after the caught-up rounds resumed");
    }
    {
        // Caught up below the view for almost 2 h, then the headers reach the
        // view and it follows; a later wait below the view starts afresh.
        Rig r;
        r.view_best = id(1000);
        r.view_height = 1000;
        r.peer_height = 995;
        UtxoFollower f(r.host());
        r.headers_to(990);
        const auto t0 = r.clock;
        f.on_tick(true);
        r.clock = t0 + seconds(W - 600);
        f.on_tick(true);
        r.headers_to(1005);
        r.clock = t0 + seconds(W - 540);
        const bool followed = f.on_tick(true).step == UtxoFollower::Step::Fetch;
        r.active.clear();   // a new resync from below the view
        r.headers_to(990);
        bool waited = true;
        for (int64_t at : {W - 480, W + 600, W - 480 + W - 60}) {
            r.clock = t0 + seconds(at);
            waited &= f.on_tick(true).step == UtxoFollower::Step::None;
        }
        CHECK(followed && waited && r.rollbacks == 0 && r.reanchors == 0,
              "[G] the view following again restarts the deadline");
    }
    {
        Rig r;
        r.view_best = id(1000);
        r.view_height = 1000;
        UtxoFollower f(r.host());
        r.headers_to(990, /*branch=*/7);
        r.held[id(1000)] = 1000;   // the chain holds the view's best, off its active branch
        f.on_tip_changed();
        CHECK(r.rollbacks == 1, "[H] a best held off the active branch, tip below the view: rolled back");
    }
    {
        Rig r;
        r.view_best = id(1000);
        r.view_height = 1000;
        UtxoFollower f(r.host());
        r.headers_to(1000, /*branch=*/7);   // the tip exactly at the view's height, another block there
        f.on_tip_changed();
        CHECK(r.rollbacks == 1, "[I] a tip at the view's height with another block there: a reorg");
        Rig q;
        q.view_best = id(1000);
        q.view_height = 1000;
        UtxoFollower g(q.host());
        q.headers_to(1000);
        CHECK(g.on_tip_changed() == UtxoFollower::TipChange::None && q.rollbacks == 0 && g.headers_reached_view(),
              "[I] a tip at the view's height holding the view's best: on the chain");
    }
#ifdef BIP110_MAIN_SRC
    {
        const std::string main_src = read_file(BIP110_MAIN_SRC);
        CHECK(main_src.find("work_source->set_header_sync_gate([hdr_caught_up, &utxo_follower]() {") != std::string::npos
                  && main_src.find("return hdr_caught_up->load() && (!utxo_follower || utxo_follower->headers_reached_view());")
                         != std::string::npos,
              "[D] main_bip110 gates work on header sync and headers_reached_view()");
        CHECK(main_src.find("if (bip110::coin::header_batch_more_follow(headers.size(), header_chain.has_header(last_hash)))")
                  != std::string::npos,
              "[F] main_bip110 keeps catching up only after a full batch that extended the chain");
        const auto ph = main_src.find("fh.peer_best_height = [&coin_pool]() -> uint32_t {");
        CHECK(ph != std::string::npos
                  && main_src.find("best = std::max(best, r.start_height);", ph) != std::string::npos
                  && main_src.find("best = std::max(best, r.start_height);", ph) < ph + 300,
              "[G] main_bip110 feeds the follower the pooled peers' best version height");
    }
#endif
#ifdef BIP110_WORK_SOURCE_SRC
    {
        const std::string ws = read_file(BIP110_WORK_SOURCE_SRC);
        const auto nw = ws.find("Bip110WorkSource::NextWork Bip110WorkSource::next_work() const");
        const auto gate = ws.find("if (header_sync_gate_) {", nw);
        const auto tip = ws.find("auto tip = chain_.tip();", nw);
        CHECK(nw != std::string::npos && gate != std::string::npos && gate < tip
                  && ws.find("if (gated) return w;", gate) < tip,
              "[D] next_work holds work (not ok) while the gate is closed, before reading the tip");
    }
#endif
    return g_fail;
}
