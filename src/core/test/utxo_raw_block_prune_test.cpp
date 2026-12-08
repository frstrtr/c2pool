// SPDX-License-Identifier: AGPL-3.0-or-later
// UTXOViewDB raw-block retention ('F' + height): the first prune after open
// removes every body an earlier run left below the window; later prunes
// follow the tip.
#include "utxo_kat_fixture.hpp"

#include <core/coin/utxo_view_db.hpp>

#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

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
    // Tip 2000, depth 10: the window starts at 1990.
    EXPECT_GT(db.prune_raw_blocks(2000, DEPTH), 0u);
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
