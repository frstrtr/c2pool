// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// Core CheckTransaction at admission (ltc::coin::Mempool, LTC and DOGE pools;
// rides share_test), on every path, and the selection's belt:
//   - a tx spending one outpoint twice is refused (inputs_duplicate,
//     counted), and never parked as an orphan (the structure is checked
//     before the inputs);
//   - placed in the pool past admission it is never selected, and the pool's
//     other tx still is;
//   - each chain's MAX_MONEY at its boundary (Litecoin 84,000,000 COIN,
//     Dogecoin 10,000,000,000 COIN);
//   - a zero-value output (an OP_RETURN 0) is admitted;
//   - the size bound is the size without witness: 1,000,000 bytes passes
//     it, 1,000,001 is refused (oversize), and a Litecoin segwit tx of
//     1,000,000 bytes without its witness and more with it passes it (each
//     then meets Core's weight bound, tx_size: mempool_script_verify_test).
// ---------------------------------------------------------------------------
#include "doge_utxo_lane_harness.hpp"

#include <impl/ltc/coin/template_builder.hpp>

namespace {

constexpr uint32_t TIP = 6'000'001;

uint256 tag_hash(uint8_t a, uint8_t b)
{
    uint256 h;
    h.data()[0] = a;
    h.data()[1] = b;
    h.data()[31] = 0x3c;
    return h;
}

MutableTransaction spend2(const Outpoint& a, const Outpoint& b, int64_t value, uint8_t tag)
{
    auto tx = spend(a.txid, a.index, value, tag);
    TxIn in = tx.vin[0];
    in.prevout.hash = b.txid;
    in.prevout.index = b.index;
    tx.vin.push_back(in);
    return tx;
}

bool selected(const Mempool& pool, const MutableTransaction& tx)
{
    for (const auto& s : pool.get_sorted_txs_with_fees(ltc::coin::TemplateBuilder::MAX_BLOCK_WEIGHT).first)
        if (txid_of(s.tx) == txid_of(tx))
            return true;
    return false;
}

} // namespace

TEST(MempoolCheckTransaction, ADuplicateInputTxIsRefusedAndNeverSelected)
{
    for (const auto limits : {core::coin::LTC_LIMITS, core::coin::DOGE_LIMITS}) {
        core::coin::UTXOViewCache view(nullptr);
        Mempool pool(limits);
        pool.set_utxo(&view);
        pool.set_tip_height(TIP);
        const Outpoint a(tag_hash(0x30, 1), 0), b(tag_hash(0x30, 2), 0);
        view.add_coin(a, coin_of(DOGE_SUBSIDY, TIP - 300, false));
        view.add_coin(b, coin_of(DOGE_SUBSIDY, TIP - 300, false));

        const auto dup = spend2(a, a, DOGE_SUBSIDY + DOGE_SUBSIDY / 2, 0x31);   // spends outpoint a twice
        const auto r = pool.admit(dup, &view);
        ASSERT_TRUE(r.has_value()) << "a tx spending one outpoint twice was admitted";
        EXPECT_STREQ(Mempool::reject_code_name(r->code), "inputs_duplicate");
        EXPECT_EQ(pool.reject_stats_json()["rejected"]["inputs_duplicate"].get<uint64_t>(), 1u);
        EXPECT_FALSE(pool.contains(txid_of(dup)));

        // Past admission anyway: the selection bars it; the other tx goes in.
        const auto plain = spend(b.txid, b.index, DOGE_SUBSIDY - 100000000, 0x32);
        ASSERT_FALSE(pool.admit(plain, &view).has_value());
        ASSERT_TRUE(pool.add_tx_unchecked(dup, &view));
        if (!pool.get_entry(txid_of(dup))->fee_known)
            pool.set_tx_fee(txid_of(dup), 900000000);
        EXPECT_FALSE(selected(pool, dup)) << "a tx spending one outpoint twice was selected";
        EXPECT_TRUE(selected(pool, plain));
    }
}

// A tx spending its missing parent's output twice is refused before its
// inputs are looked at: it is never parked as an orphan, so no promotion
// brings it in (every admission path, promotion included, runs the check).
TEST(MempoolCheckTransaction, ADuplicateInputTxIsNeverParkedAsAnOrphan)
{
    TempDb t;
    core::coin::SyncState st;
    st.anchor_height = 0;                          // a set built from genesis: an unknown input parks
    st.strict = 1;
    st.synced = 1;
    ASSERT_TRUE(t.cache->set_sync_state(st));
    Mempool pool(core::coin::DOGE_LIMITS);
    pool.set_utxo(t.cache.get());
    pool.set_tip_height(TIP);
    const Outpoint a(tag_hash(0x33, 1), 0);
    t.cache->add_coin(a, coin_of(DOGE_SUBSIDY, TIP - 300, false));
    const auto parent = spend(a.txid, a.index, DOGE_SUBSIDY - 100000000, 0x34);
    const Outpoint p0(txid_of(parent), 0);
    const auto child = spend2(p0, p0, DOGE_SUBSIDY, 0x35);
    const auto r = pool.admit(child, t.cache.get());
    ASSERT_TRUE(r.has_value());
    EXPECT_STREQ(Mempool::reject_code_name(r->code), "inputs_duplicate")
        << "the structure is checked before the inputs: never parked";
    EXPECT_FALSE(pool.is_orphan(txid_of(child)));
    ASSERT_FALSE(pool.admit(parent, t.cache.get()).has_value());
    EXPECT_FALSE(pool.contains(txid_of(child)));
}

// Each chain's MAX_MONEY: an output at it is admitted (no view: inputs
// unchecked), one above is refused; Litecoin's bound is within Dogecoin's.
TEST(MempoolCheckTransaction, EachChainsMaxMoneyAtAdmission)
{
    auto code = [](const core::coin::ChainLimits& lim, std::vector<int64_t> outs, uint8_t tag) {
        Mempool pool(lim);
        auto tx = spend(tag_hash(0x36, tag), 0, outs[0], tag);
        for (size_t i = 1; i < outs.size(); ++i) {
            tx.vout.push_back(tx.vout[0]);
            tx.vout.back().value = outs[i];
        }
        const auto r = pool.admit(tx, nullptr);
        return r ? std::string(Mempool::reject_code_name(r->code)) : std::string("admitted");
    };
    const int64_t ltc = 84'000'000LL * 100'000'000LL, doge = 10'000'000'000LL * 100'000'000LL;
    EXPECT_EQ(code(core::coin::LTC_LIMITS, {ltc}, 1), "admitted");
    EXPECT_EQ(code(core::coin::LTC_LIMITS, {ltc + 1}, 2), "vout_toolarge");
    EXPECT_EQ(code(core::coin::LTC_LIMITS, {ltc, 1}, 3), "txouttotal_toolarge");
    EXPECT_EQ(code(core::coin::DOGE_LIMITS, {ltc + 1}, 4), "admitted");
    EXPECT_EQ(code(core::coin::DOGE_LIMITS, {doge}, 5), "admitted");
    EXPECT_EQ(code(core::coin::DOGE_LIMITS, {doge + 1}, 6), "vout_toolarge");
    EXPECT_EQ(code(core::coin::DOGE_LIMITS, {doge, 1}, 7), "txouttotal_toolarge");
}

// A zero-value output: an OP_RETURN 0 beside a payment, and as the only
// output; both chains.
TEST(MempoolCheckTransaction, AZeroValueOutputIsAdmitted)
{
    for (const auto limits : {core::coin::LTC_LIMITS, core::coin::DOGE_LIMITS}) {
        Mempool pool(limits);
        auto tx = spend(tag_hash(0x37, 1), 0, 100000000, 0x37);
        TxOut ret;
        ret.value = 0;
        ret.scriptPubKey.m_data = {0x6a, 0x04, 0x01, 0x02, 0x03, 0x04};   // OP_RETURN <4 bytes>
        tx.vout.push_back(ret);
        EXPECT_FALSE(pool.admit(tx, nullptr).has_value()) << "an OP_RETURN 0 beside a payment";
        auto only = spend(tag_hash(0x37, 2), 0, 0, 0x38);
        only.vout[0] = ret;
        EXPECT_FALSE(pool.admit(only, nullptr).has_value()) << "an OP_RETURN 0 as the only output";
        EXPECT_TRUE(pool.contains(txid_of(tx)) && pool.contains(txid_of(only)));
    }
}

// The size bound is MAX_TX_BASE_SIZE (1,000,000 bytes) of the tx without its
// witness: at it a tx passes CheckTransaction, one byte above it is refused,
// and a Litecoin segwit tx at it passes whatever its witness adds. A tx that
// passes then meets Core's weight bound (MAX_STANDARD_TX_WEIGHT): tx_size.
TEST(MempoolCheckTransaction, TheSizeBoundIsWithoutTheWitness)
{
    auto sized = [](size_t base, uint8_t tag) {
        auto tx = spend(tag_hash(0x38, tag), 0, 100000000, tag);
        tx.vout[0].scriptPubKey.m_data.assign(100000, 0x61);
        const size_t over = pack(TX_NO_WITNESS(tx)).size() - 100000;   // everything but the script
        tx.vout[0].scriptPubKey.m_data.assign(base - over, 0x61);
        return tx;
    };
    auto code = [](const MutableTransaction& tx) {
        Mempool pool(core::coin::LTC_LIMITS);
        const auto r = pool.admit(tx, nullptr);
        return r ? std::string(Mempool::reject_code_name(r->code)) : std::string("admitted");
    };
    const auto at = sized(1'000'000, 1);
    ASSERT_EQ(pack(TX_NO_WITNESS(at)).size(), 1'000'000u);
    EXPECT_EQ(code(at), "tx_size") << "past CheckTransaction";
    const auto above = sized(1'000'001, 2);
    ASSERT_EQ(pack(TX_NO_WITNESS(above)).size(), 1'000'001u);
    EXPECT_EQ(code(above), "oversize");

    auto segwit = sized(1'000'000, 3);
    segwit.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(72, 0x30));
    segwit.vin[0].scriptWitness.stack.push_back(std::vector<unsigned char>(33, 0x02));
    ASSERT_TRUE(segwit.HasWitness());
    ASSERT_EQ(pack(TX_NO_WITNESS(segwit)).size(), 1'000'000u);
    ASSERT_GT(pack(TX_WTXID(segwit)).size(), 1'000'000u);
    EXPECT_EQ(code(segwit), "tx_size") << "sized without its witness: past CheckTransaction";
}
