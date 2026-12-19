// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// The feerate index holds one node per priced entry (ltc::coin::Mempool,
// LTC and DOGE pools; rides share_test). A block with a conflict unprices
// every entry whose parent is not in the pool (remove_for_block, phase 3):
// each leaves the index with its price, and pricing it again puts exactly
// one node back, so removing it later leaves none behind.
// ---------------------------------------------------------------------------
#include "doge_utxo_lane_harness.hpp"
#include "mempool_test_view.hpp"

namespace {

constexpr uint32_t TIP = 3'000'001;

uint256 coin_txid(uint8_t n)
{
    uint256 h;
    h.data()[0] = n;
    h.data()[31] = 0x6f;
    return h;
}

} // namespace

TEST(MempoolFeerateIndex, ABlockConflictKeepsOneIndexNodePerPricedEntry)
{
    Mempool pool(core::coin::LTC_LIMITS);
    pool.set_tip_height(TIP);
    const auto a = spend(coin_txid(1), 0, 1'000'000, 0x61);
    const auto b = spend(coin_txid(2), 0, 1'000'000, 0x62);
    ASSERT_TRUE(pool.add_tx_unchecked(a));
    ASSERT_TRUE(pool.add_tx_unchecked(b));
    ltc_test::CoveringView cv;
    cv.cover(pool);
    pool.recompute_unknown_fees(&cv.view);
    ASSERT_EQ(pool.priced_count(), 2u);
    ASSERT_EQ(pool.feerate_index_size(), 2u);

    // A block spends a's coin in another tx: a conflicts and leaves; b's
    // parent is not in the pool, so phase 3 unprices b.
    const auto rival = spend(coin_txid(1), 0, 900'000, 0x63);
    pool.remove_for_block(make_block(uint256(), TIP + 1, 0x64, {rival}));
    EXPECT_FALSE(pool.contains(txid_of(a)));
    ASSERT_TRUE(pool.contains(txid_of(b)));
    EXPECT_EQ(pool.priced_count(), 0u);
    EXPECT_EQ(pool.feerate_index_size(), 0u) << "an unpriced entry keeps no index node";

    pool.recompute_unknown_fees(&cv.view);
    EXPECT_EQ(pool.priced_count(), 1u);
    EXPECT_EQ(pool.feerate_index_size(), 1u) << "one node per priced entry after the reprice";

    pool.remove_tx(txid_of(b));
    EXPECT_EQ(pool.feerate_index_size(), 0u) << "no node left behind by the removal";
}
