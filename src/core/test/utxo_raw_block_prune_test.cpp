// SPDX-License-Identifier: AGPL-3.0-or-later
// UTXOViewDB raw-block retention ('F' + height): the first prune after open
// removes every body an earlier run left below the window, and only those
// (the count is exact); later prunes follow the tip. UTXOViewDB::reset: the rows
// go in parts, and a wipe that was cut short is finished before anything else.
#include "utxo_kat_fixture.hpp"

#include <core/coin/utxo_view_cache.hpp>
#include <core/coin/utxo_view_db.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#ifndef _WIN32
#include <unistd.h>
#endif

using core::coin::UTXOViewDB;

namespace {

std::vector<uint8_t> body(uint32_t h)
{
    return {uint8_t(h >> 24), uint8_t(h >> 16), uint8_t(h >> 8), uint8_t(h), 0xbd};
}

void store_range(UTXOViewDB& db, uint32_t lo, uint32_t hi)   // [lo, hi]
{
    for (uint32_t h = lo; h <= hi; ++h)
        ASSERT_TRUE(db.put_raw_block(h, body(h))) << h;
}

bool stored(UTXOViewDB& db, uint32_t h)
{
    const auto raw = db.get_raw_block(h);
    return raw && *raw == body(h);
}

}  // namespace

TEST(UtxoRawBlockPrune, FirstPruneAfterOpenRemovesEveryBodyBelowTheWindow)
{
    utxo_kat::TempDir tmp("rawprune");
    const std::string path = tmp.sub("db");
    constexpr uint32_t DEPTH = 10;
    {   // An earlier run: three windows' worth of bodies, far apart.
        UTXOViewDB db(path);
        ASSERT_TRUE(db.open());
        store_range(db, 0, 3);
        store_range(db, 100, 110);
        store_range(db, 500, 510);
        store_range(db, 1985, 1995);
        db.close();
    }
    UTXOViewDB db(path);
    ASSERT_TRUE(db.open());
    ASSERT_TRUE(db.put_raw_block(2000, body(2000)));
    // Tip 2000, depth 10: the window starts at 1990. 4 + 11 + 11 + 5 bodies below it.
    EXPECT_EQ(db.prune_raw_blocks(2000, DEPTH), 31u);
    for (uint32_t h : {0u, 3u, 100u, 105u, 110u, 500u, 510u, 1985u, 1989u})
        EXPECT_FALSE(stored(db, h)) << "height " << h << " is below the window";
    for (uint32_t h : {1990u, 1995u, 2000u})
        EXPECT_TRUE(stored(db, h)) << "height " << h << " is in the window";

    // Later prunes follow the tip.
    ASSERT_TRUE(db.put_raw_block(2001, body(2001)));
    db.prune_raw_blocks(2001, DEPTH);
    EXPECT_FALSE(stored(db, 1990));
    EXPECT_TRUE(stored(db, 1991));
    EXPECT_TRUE(stored(db, 2001));
    db.close();
}

TEST(UtxoRawBlockPrune, FirstPruneRemovesManySeparateClustersAndOnlyThem)
{
    utxo_kat::TempDir tmp("rawclusters");
    const std::string path = tmp.sub("db");
    constexpr uint32_t DEPTH = 10;
    constexpr uint32_t CLUSTERS = 200;
    constexpr uint32_t SPACING = 1000;   // far more than DEPTH + 1 apart
    uint32_t below = 0;
    {   // Earlier runs: clusters of 1, 2 or 3 bodies, then the live window.
        UTXOViewDB db(path);
        ASSERT_TRUE(db.open());
        for (uint32_t c = 0; c < CLUSTERS; ++c) {
            const uint32_t lo = 5 + c * SPACING;
            const uint32_t n = 1 + c % 3;
            store_range(db, lo, lo + n - 1);
            below += n;
        }
        db.close();
    }
    const uint32_t tip = CLUSTERS * SPACING + 500;
    UTXOViewDB db(path);
    ASSERT_TRUE(db.open());
    store_range(db, tip - DEPTH, tip);
    // Exactly the stored bodies below the window are removed.
    EXPECT_EQ(db.prune_raw_blocks(tip, DEPTH), below);
    for (uint32_t c = 0; c < CLUSTERS; ++c) {
        const uint32_t lo = 5 + c * SPACING;
        for (uint32_t h = lo; h < lo + 3; ++h)
            EXPECT_FALSE(stored(db, h)) << "cluster " << c << " height " << h;
    }
    for (uint32_t h = tip - DEPTH; h <= tip; ++h)
        EXPECT_TRUE(stored(db, h)) << h;
    db.close();
}

TEST(UtxoRawBlockPrune, FirstPruneKeepsAWindowThatIsAllInRange)
{
    utxo_kat::TempDir tmp("rawkeep");
    UTXOViewDB db(tmp.sub("db"));
    ASSERT_TRUE(db.open());
    store_range(db, 1990, 2000);
    EXPECT_EQ(db.prune_raw_blocks(2000, 10), 0u);
    for (uint32_t h = 1990; h <= 2000; ++h)
        EXPECT_TRUE(stored(db, h)) << h;
    db.close();
}

namespace {

using core::coin::BlockUndo;
using core::coin::Coin;
using core::coin::Outpoint;
using core::coin::SyncState;
using core::coin::UTXOViewCache;

constexpr uint32_t COINS = 45'000;   // more than four parts

Outpoint coin_no(uint32_t i)
{
    uint256 h;
    for (int b = 0; b < 4; ++b) h.data()[b] = uint8_t(i >> (8 * b));
    h.data()[31] = 0x77;
    return Outpoint(h, i % 3);
}

Coin a_coin(uint32_t height)
{
    OPScript spk;
    spk.m_data.assign(25, 0x51);
    return Coin(7, spk, height, false);
}

/// A view with rows of every kind.
void fill(UTXOViewDB& db)
{
    UTXOViewDB::ChangeMap rows;
    for (uint32_t i = 0; i < COINS; ++i) rows[coin_no(i)] = a_coin(100);
    ASSERT_TRUE(db.write_batch(rows, coin_no(1).txid, 100));
    BlockUndo undo;
    undo.block_hash = coin_no(1).txid;
    ASSERT_TRUE(db.put_block_undo(100, undo));
    ASSERT_TRUE(db.put_block_undo_legacy(99, undo));
    ASSERT_TRUE(db.put_raw_block(100, body(100)));
    SyncState st;
    st.anchor_height = 90;
    ASSERT_TRUE(db.put_sync_state(st));
}

size_t rows_left(UTXOViewDB& db)
{
    size_t n = 0;
    for (const char* prefix : {"C", "U", "R", "F", "S", "W"})
        EXPECT_TRUE(db.for_each_record_at(db.snapshot(), prefix, [&](std::string_view, std::string_view) {
            ++n;
            return true;
        }));
    return n;
}

}  // namespace

TEST(UtxoViewWipe, EveryRowGoes)
{
    utxo_kat::TempDir tmp("wipe");
    const std::string path = tmp.sub("db");
    UTXOViewDB db(path);
    ASSERT_TRUE(db.open());
    fill(db);
    ASSERT_EQ(rows_left(db), COINS + 4u);
    EXPECT_TRUE(db.reset());
    EXPECT_FALSE(db.wiping());
    EXPECT_EQ(rows_left(db), 0u);
    EXPECT_EQ(db.get_best_height(), 0u);
    EXPECT_TRUE(db.get_best_block().IsNull());
    EXPECT_FALSE(db.get_sync_state().tracked());
    fill(db);                                  // the next view goes as well
    EXPECT_TRUE(db.reset());
    EXPECT_EQ(rows_left(db), 0u);
    fill(db);
    EXPECT_EQ(rows_left(db), COINS + 4u);
    db.close();
    ASSERT_TRUE(db.open());
    EXPECT_EQ(db.get_best_height(), 100u);
    EXPECT_EQ(rows_left(db), COINS + 4u);
}

TEST(UtxoViewWipe, EachPartGoesOnWhereTheLastStopped)
{
    utxo_kat::TempDir tmp("wipeparts");
    UTXOViewDB db(tmp.sub("db"));
    ASSERT_TRUE(db.open());
    fill(db);
    UTXOViewCache view(&db);
    ASSERT_TRUE(view.begin_reanchor());
    EXPECT_EQ(rows_left(db), COINS + 4u) << "the coins, two undo records, a block and the mark";
    size_t parts = 0;
    for (size_t before = COINS + 4; view.wiping() && parts < 100; ++parts) {
        ASSERT_TRUE(view.wipe([] { return true; }));
        const size_t left = rows_left(db);
        EXPECT_LT(left, before);
        EXPECT_GE(left + 10'000, before);
        before = left;
    }
    EXPECT_EQ(parts, 5u + 3u + 1u) << "45,000 coins, the three other kinds, and the mark";
    EXPECT_EQ(rows_left(db), 0u);
    EXPECT_TRUE(view.wipe()) << "nothing to do";
}

// The disk takes no new file from the second part on.
TEST(UtxoViewWipe, AWipeThatStopsHalfwayIsFinishedBeforeAnythingElse)
{
#ifdef _WIN32
    GTEST_SKIP() << "a directory cannot be closed for new files here";
#else
    if (::geteuid() == 0) GTEST_SKIP() << "root may write everywhere";
    namespace fs = std::filesystem;
    enum How { COINS_WRITTEN, UNDO_WRITTEN, STATE_WRITTEN, OPENED };
    for (const How how : {COINS_WRITTEN, UNDO_WRITTEN, STATE_WRITTEN, OPENED}) {
        SCOPED_TRACE(int(how));
        utxo_kat::TempDir tmp("halfwipe");
        const std::string path = tmp.sub("db");
        core::LevelDBOptions small;
        small.write_buffer_size = 64 * 1024;
        {
            UTXOViewDB db(path);
            ASSERT_TRUE(db.open());
            fill(db);
            db.close();
            ASSERT_TRUE(db.open());               // the log becomes a table
            db.close();
        }
        UTXOViewDB db(path, small);
        ASSERT_TRUE(db.open());
        UTXOViewCache view(&db);
        view.add_coin(coin_no(COINS), a_coin(101));   // not written yet
        fs::permissions(path, fs::perms::owner_read | fs::perms::owner_exec);
        EXPECT_FALSE(view.reanchor());
        EXPECT_TRUE(db.wiping());
        const size_t left = rows_left(db);
        EXPECT_GT(left, 10'000u) << "it stopped halfway";
        EXPECT_LT(left, COINS);
        EXPECT_EQ(db.get_best_height(), 0u);
        EXPECT_EQ(view.cache_size(), 0u) << "what was to be written belongs to the old view";
        Coin c;
        EXPECT_FALSE(db.get_coin(coin_no(COINS - 1), c));
        EXPECT_FALSE(db.have_coin(coin_no(COINS - 1)));
        BlockUndo undo;
        undo.block_hash = coin_no(1).txid;
        EXPECT_FALSE(db.put_block_undo(5, undo)) << "nothing is written into the remains";
        EXPECT_FALSE(db.put_raw_block(5, body(5)));
        EXPECT_FALSE(db.put_sync_state({}));
        EXPECT_FALSE(db.write_batch({{coin_no(1), a_coin(5)}}, coin_no(1).txid, 5));
        fs::permissions(path, fs::perms::owner_all);
        EXPECT_FALSE(db.put_raw_block(5, body(5)));
        EXPECT_TRUE(db.wiping()) << "a raw block does not finish the wipe";
        EXPECT_EQ(rows_left(db), left);
        switch (how) {
        case COINS_WRITTEN: EXPECT_TRUE(db.write_batch({{coin_no(1), a_coin(5)}}, coin_no(1).txid, 5)); break;
        case UNDO_WRITTEN:  EXPECT_TRUE(db.put_block_undo(5, undo)); break;
        case STATE_WRITTEN: EXPECT_TRUE(db.put_sync_state({})); break;
        case OPENED:        db.close(); ASSERT_TRUE(db.open()); break;
        }
        EXPECT_FALSE(db.wiping());
        EXPECT_EQ(rows_left(db), how == OPENED ? 0u : 1u) << "the new row only";
        EXPECT_EQ(db.get_best_height(), how == COINS_WRITTEN ? 5u : 0u);
    }
#endif
}

TEST(UtxoViewWipe, AStoreThatCannotBeWrittenKeepsItsView)
{
    utxo_kat::TempDir tmp("nowipe");
    UTXOViewDB db(tmp.sub("db"));
    ASSERT_TRUE(db.open());
    fill(db);
    UTXOViewCache view(&db);
    view.add_coin(coin_no(COINS), a_coin(101));
    db.close();
    EXPECT_FALSE(view.reanchor());
    EXPECT_FALSE(db.wiping());
    EXPECT_EQ(db.get_best_height(), 100u);
    EXPECT_EQ(view.cache_size(), 1u);
    ASSERT_TRUE(db.open());
    EXPECT_EQ(rows_left(db), COINS + 4u);
}
