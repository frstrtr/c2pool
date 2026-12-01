// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// dgb::coin::select_mempool_body (coin/mempool_body.hpp), riding
// dgb_mempool_ingest_test. Every tx enters the real dgb::coin::Mempool through
// add_tx against an in-memory UTXOViewCache, so a priced tx's fee is
// Σin − Σout as the pool computes it; the selector runs over
// Mempool::snapshot_entries(floor) and the same view. Each case pins one rule
// of the body: the known fee, the fee belt (Σin − Σout equals the pool's fee),
// a negative output, finality, BIP68 (coins of the view and coins created in
// the body, the version compared unsigned), coinbase maturity (DigiByte's
// 145000 split), the in-tx duplicate input, double spends, unpriced and
// unselected parents, parent order, one check per candidate, the feerate floor
// and the snapshot's stubs, the exact sigop cost, the weight and sigop room
// (and an exact fit), the txid tie-break, and the witness switch.
// ---------------------------------------------------------------------------

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include <btclibs/span.h>
#include <btclibs/util/strencodings.h>   // HexStr

#include <core/coin/utxo.hpp>
#include <core/coin/utxo_view_cache.hpp>
#include <core/opscript.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <impl/dgb/coin/job_tx_set.hpp>
#include <impl/dgb/coin/mempool.hpp>
#include <impl/dgb/coin/mempool_body.hpp>
#include <impl/dgb/coin/transaction.hpp>

namespace {

using dgb::coin::BlockRoom;
using dgb::coin::JobTx;
using dgb::coin::Mempool;
using dgb::coin::MempoolBody;
using dgb::coin::MempoolBodyParams;
using dgb::coin::MutableTransaction;
using dgb::coin::TxIn;
using dgb::coin::TxOut;
using dgb::coin::compute_txid;
using dgb::coin::select_mempool_body;
using core::coin::Outpoint;
using Bytes = std::vector<unsigned char>;

constexpr uint32_t kHeight = 1000;            // the block's height h
constexpr int64_t  kTipMtp = 1'700'000'000;   // the tip's median time past

OPScript script(Bytes b)
{
    OPScript s;
    s.m_data = std::move(b);
    return s;
}

// OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG: one legacy sigop.
Bytes p2pkh(unsigned char tag = 0x11)
{
    Bytes s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, tag);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

// OP_HASH160 <20> OP_EQUAL.
Bytes p2sh(unsigned char tag)
{
    Bytes s{0xa9, 0x14};
    s.insert(s.end(), 20, tag);
    s.push_back(0x87);
    return s;
}

// OP_0 <20>.
Bytes p2wpkh(unsigned char tag)
{
    Bytes s{0x00, 0x14};
    s.insert(s.end(), 20, tag);
    return s;
}

// OP_0 <32>.
Bytes p2wsh(unsigned char tag)
{
    Bytes s{0x00, 0x20};
    s.insert(s.end(), 32, tag);
    return s;
}

// OP_2 <pk1> <pk2> <pk3> OP_3 OP_CHECKMULTISIG (105 bytes): 3 accurate sigops.
Bytes multisig_2_of_3()
{
    Bytes s{0x52};
    for (unsigned char k = 1; k <= 3; ++k) {
        s.push_back(0x21);
        s.push_back(0x02);
        s.insert(s.end(), 32, k);
    }
    s.push_back(0x53);
    s.push_back(0xae);
    return s;
}

// A DER-sized signature placeholder (no script is executed here).
Bytes sig() { return Bytes(71, 0x30); }

// One input per outpoint (all with `sequence`), one P2PKH output per value.
MutableTransaction make_tx(const std::vector<Outpoint>& ins, const std::vector<int64_t>& outs,
                           int32_t version = 1, uint32_t locktime = 0,
                           uint32_t sequence = 0xffffffff)
{
    MutableTransaction tx;
    tx.version = version;
    tx.locktime = locktime;
    for (const auto& op : ins) {
        TxIn in;
        in.prevout.hash = op.txid;
        in.prevout.index = op.index;
        in.sequence = sequence;
        tx.vin.push_back(in);
    }
    for (int64_t v : outs) {
        TxOut o;
        o.value = v;
        o.scriptPubKey = script(p2pkh());
        tx.vout.push_back(o);
    }
    return tx;
}

Bytes bytes_of(const MutableTransaction& tx)
{
    auto packed = pack(dgb::coin::TX_WITH_WITNESS(tx));
    const auto sp = packed.get_span();
    const auto* p = reinterpret_cast<const unsigned char*>(sp.data());
    return Bytes(p, p + sp.size());
}

uint64_t vsize_of(const MutableTransaction& tx)
{
    uint32_t base = 0, wit = 0, weight = 0;
    dgb::coin::compute_tx_weight(tx, base, wit, weight);
    return (static_cast<uint64_t>(weight) + 3) / 4;
}

MempoolBodyParams params(uint32_t height = kHeight)
{
    MempoolBodyParams p;
    p.height = height;
    p.tip_mtp = kTipMtp;
    p.room = BlockRoom{dgb::coin::kDgbMaxBlockWeight, dgb::coin::kDgbMaxBlockSigopsCost};
    p.allow_witness = true;
    // Every tx eligible: the announce quorum has its own tests.
    p.tx_eligible = [](const uint256&) { return true; };
    return p;
}

// The real pool and its in-memory view.
struct Rig {
    Mempool pool{core::coin::DGB_LIMITS};
    core::coin::UTXOViewCache view{nullptr};
    uint64_t next = 1;

    // A fresh outpoint holding `value` in the view.
    Outpoint seed(int64_t value, uint32_t height = 1, bool coinbase = false, Bytes spk = p2pkh())
    {
        Outpoint op(uint256(next++), 0);
        view.add_coin(op, core::coin::Coin(value, script(std::move(spk)), height, coinbase));
        return op;
    }

    // A fresh outpoint the view does not hold.
    Outpoint unseeded() { return Outpoint(uint256(next++), 0); }

    uint256 add(const MutableTransaction& tx)
    {
        EXPECT_TRUE(pool.add_tx(tx, &view)) << "Mempool::add_tx refused the tx";
        return compute_txid(tx);
    }

    bool priced(const uint256& txid) const
    {
        const auto e = pool.get_entry(txid);
        return e && e->fee_known;
    }

    MempoolBody select(const MempoolBodyParams& p)
    {
        return select_mempool_body(pool.snapshot_entries(p.min_feerate_sat_per_kvb),
                                   dgb::coin::view_coin_lookup(view), p);
    }
};

// Body position of `txid`, or -1.
int pos_in(const MempoolBody& b, const uint256& txid)
{
    for (size_t i = 0; i < b.body.txs.size(); ++i)
        if (b.body.txs[i].txid == txid)
            return static_cast<int>(i);
    return -1;
}

bool in_body(const MempoolBody& b, const uint256& txid) { return pos_in(b, txid) >= 0; }

// The exclusion reason of `txid`, or "" when it is not excluded.
std::string reason_of(const MempoolBody& b, const uint256& txid)
{
    for (const auto& x : b.excluded)
        if (x.txid == txid)
            return x.reason;
    return "";
}

uint64_t fee_of(const MempoolBody& b, const uint256& txid)
{
    const int p = pos_in(b, txid);
    if (p < 0 || !b.body.txs[p].fee)
        return 0;
    return *b.body.txs[p].fee;
}

} // namespace

// A priced tx (its input a coin of the view) is in the body with
// JobTx.fee == Σin − Σout and every JobTx field as the GBT path builds it.
TEST(DgbMempoolBody, PricedTxIsSelectedWithItsFee)
{
    Rig r;
    const auto tx = make_tx({r.seed(1'000'000)}, {950'000});
    const uint256 a = r.add(tx);
    ASSERT_TRUE(r.priced(a)) << "add_tx did not price A against the view";

    const MempoolBody b = r.select(params());
    ASSERT_EQ(b.body.txs.size(), 1u) << "A, priced against the view, is not in the body";
    const JobTx& t = b.body.txs[0];
    ASSERT_TRUE(t.fee.has_value()) << "A's JobTx carries no fee";
    EXPECT_EQ(*t.fee, 50'000u) << "JobTx.fee != Σin − Σout (1,000,000 − 950,000)";
    EXPECT_EQ(b.total_fees, 50'000u) << "total_fees != A's fee";

    const Bytes data = bytes_of(tx);
    const JobTx g = dgb::coin::make_job_tx(data, 50'000, 4);
    EXPECT_EQ(t.data, g.data) << "JobTx.data is not the with-witness serialization";
    EXPECT_EQ(t.txid, a);
    EXPECT_EQ(t.txid, g.txid);
    EXPECT_EQ(t.data_hash, g.data_hash);
    EXPECT_EQ(t.wtxid, g.wtxid);
    EXPECT_EQ(t.stripped_size, g.stripped_size);
    EXPECT_EQ(t.sigops, 4u) << "one P2PKH output: 1 legacy sigop x 4";
    EXPECT_FALSE(t.has_witness);

    ASSERT_TRUE(b.body.hex) << "TemplateBody.hex not filled";
    ASSERT_EQ(b.body.hex->size(), 1u);
    EXPECT_EQ((*b.body.hex)[0], HexStr(Span<const unsigned char>(data.data(), data.size())));
    EXPECT_TRUE(b.body.error.empty());
    EXPECT_TRUE(dgb::coin::body_fees_all_known(b.body));
    EXPECT_TRUE(b.excluded.empty()) << "a lone priced tx was excluded: " << b.excluded[0].reason;
}

// total_fees == Σ JobTx.fee over the body, and each JobTx.fee is that tx's
// Σin − Σout (a view coin or an in-body parent's output).
TEST(DgbMempoolBody, TotalFeesIsTheSumOfEachTxsInputsLessOutputs)
{
    Rig r;
    std::map<uint256, uint64_t> expected;   // txid -> Σin − Σout

    const uint256 a = r.add(make_tx({r.seed(1'000'000)}, {900'000}));
    expected[a] = 1'000'000 - 900'000;
    const uint256 b2 = r.add(make_tx({r.seed(300'000), r.seed(200'000)}, {250'000, 200'000}));
    expected[b2] = 300'000 + 200'000 - 250'000 - 200'000;
    const auto ptx = make_tx({r.seed(2'000'000)}, {1'960'000});
    const uint256 p = r.add(ptx);
    expected[p] = 2'000'000 - 1'960'000;
    const uint256 c = r.add(make_tx({Outpoint(p, 0)}, {1'900'000}));
    expected[c] = 1'960'000 - 1'900'000;
    const uint256 u = r.add(make_tx({r.unseeded()}, {10'000}));   // unpriced: not in the body

    const MempoolBody b = r.select(params());
    ASSERT_EQ(b.body.txs.size(), expected.size()) << "every priced tx should be in the body";
    uint64_t sum = 0;
    for (const JobTx& t : b.body.txs) {
        ASSERT_TRUE(t.fee.has_value()) << "a body tx has no fee";
        ASSERT_TRUE(expected.count(t.txid)) << "an unexpected tx is in the body";
        EXPECT_EQ(*t.fee, expected[t.txid]) << "JobTx.fee != Σin − Σout for " << t.txid.GetHex();
        sum += *t.fee;
    }
    EXPECT_EQ(b.total_fees, sum) << "total_fees != Σ JobTx.fee";
    EXPECT_EQ(b.total_fees, 250'000u) << "total_fees != 100,000 + 50,000 + 40,000 + 60,000";
    EXPECT_FALSE(in_body(b, u)) << "the unpriced tx is in the body";
}

// A tx whose fee is unknown is never in the body; "fee-unknown" is its
// reason. B spends an outpoint absent from the view and the pool. B2 spends
// an outpoint the view gains only after add_tx: its pool entry stays
// unpriced although its input now resolves.
TEST(DgbMempoolBody, UnknownFeeTxIsExcludedAsFeeUnknown)
{
    Rig r;
    const uint256 a = r.add(make_tx({r.seed(1'000'000)}, {950'000}));
    const uint256 b = r.add(make_tx({r.unseeded()}, {50'000}));
    ASSERT_FALSE(r.priced(b)) << "B's input is in neither the view nor the pool, yet it is priced";

    const Outpoint late = r.unseeded();
    const uint256 b2 = r.add(make_tx({late}, {50'000}));
    ASSERT_FALSE(r.priced(b2));
    r.view.add_coin(late, core::coin::Coin(1'000'000, script(p2pkh()), 1, false));

    const MempoolBody body = r.select(params());
    EXPECT_TRUE(in_body(body, a)) << "the priced tx A is missing";
    EXPECT_FALSE(in_body(body, b)) << "B (fee unknown) is in the body";
    EXPECT_FALSE(in_body(body, b2)) << "B2 (fee unknown in the pool) is in the body";
    EXPECT_EQ(reason_of(body, b), "fee-unknown");
    EXPECT_EQ(reason_of(body, b2), "fee-unknown");
    EXPECT_EQ(body.total_fees, 50'000u) << "total_fees counts an unpriced tx";
    EXPECT_TRUE(dgb::coin::body_fees_all_known(body.body));
}

// The fee belt: Σin − Σout from the resolved coins equals the pool's fee. A
// pool fee 1 above or 1 below Σin − Σout is "fee-mismatch", and total_fees
// leaves that tx out.
TEST(DgbMempoolBody, PoolFeeOtherThanInputsLessOutputsIsFeeMismatch)
{
    Rig r;
    const uint256 hi = r.add(make_tx({r.seed(1'000'000)}, {900'000}));   // Σin − Σout 100,000
    const uint256 lo = r.add(make_tx({r.seed(1'000'000)}, {910'000}));   // Σin − Σout  90,000
    const uint256 ok = r.add(make_tx({r.seed(1'000'000)}, {950'000}));   // Σin − Σout  50,000
    ASSERT_TRUE(r.priced(hi));
    ASSERT_TRUE(r.priced(lo));
    r.pool.set_tx_fee(hi, 100'000 + 1);
    r.pool.set_tx_fee(lo, 90'000 - 1);
    ASSERT_EQ(r.pool.get_entry(hi)->fee, 100'001u);
    ASSERT_EQ(r.pool.get_entry(lo)->fee, 89'999u);

    const MempoolBody b = r.select(params());
    EXPECT_FALSE(in_body(b, hi)) << "a pool fee 1 above Σin − Σout is in the body";
    EXPECT_EQ(reason_of(b, hi), "fee-mismatch");
    EXPECT_FALSE(in_body(b, lo)) << "a pool fee 1 below Σin − Σout is in the body";
    EXPECT_EQ(reason_of(b, lo), "fee-mismatch");
    EXPECT_TRUE(in_body(b, ok)) << "the tx whose pool fee is Σin − Σout is missing";
    EXPECT_EQ(b.total_fees, 50'000u) << "total_fees counts a tx whose pool fee is not Σin − Σout";
}

// An output value below 0 (CheckTransaction, MoneyRange per output) is
// "vout-out-of-range", although the pool prices the tx: outputs
// {900,000, -1} keep the running output sum in range (fee 100,001).
TEST(DgbMempoolBody, NegativeOutputIsExcluded)
{
    Rig r;
    const uint256 neg = r.add(make_tx({r.seed(1'000'000)}, {900'000, -1}));
    ASSERT_TRUE(r.priced(neg)) << "the pool should price outputs {900,000, -1}";
    ASSERT_EQ(r.pool.get_entry(neg)->fee, 100'001u);

    const MempoolBody b = r.select(params());
    EXPECT_FALSE(in_body(b, neg)) << "a tx with a negative output is in the body";
    EXPECT_EQ(reason_of(b, neg), "vout-out-of-range");
    EXPECT_EQ(b.total_fees, 0u);
}

// IsFinalTx at h with the tip's median time past: nLockTime must be below h
// (a height) or below tip_mtp (a time) unless every nSequence is final.
TEST(DgbMempoolBody, NonFinalTxIsExcluded)
{
    Rig r;
    constexpr uint32_t kNonFinal = 0xfffffffe;
    const uint256 h_above = r.add(make_tx({r.seed(1'000'000)}, {900'000}, 1, kHeight + 1, kNonFinal));
    const uint256 h_at    = r.add(make_tx({r.seed(1'000'000)}, {900'000}, 1, kHeight, kNonFinal));
    const uint256 h_below = r.add(make_tx({r.seed(1'000'000)}, {900'000}, 1, kHeight - 1, kNonFinal));
    const uint32_t mtp = static_cast<uint32_t>(kTipMtp);
    const uint256 t_above = r.add(make_tx({r.seed(1'000'000)}, {900'000}, 1, mtp + 1, kNonFinal));
    const uint256 t_at    = r.add(make_tx({r.seed(1'000'000)}, {900'000}, 1, mtp, kNonFinal));
    const uint256 t_below = r.add(make_tx({r.seed(1'000'000)}, {900'000}, 1, mtp - 1, kNonFinal));
    const uint256 seq_final = r.add(make_tx({r.seed(1'000'000)}, {900'000}, 1, kHeight + 1, 0xffffffff));

    const MempoolBody b = r.select(params());
    EXPECT_FALSE(in_body(b, h_above)) << "nLockTime h+1 (height) is not final in block h";
    EXPECT_FALSE(in_body(b, h_at)) << "nLockTime h (height) is not final in block h";
    EXPECT_TRUE(in_body(b, h_below)) << "nLockTime h-1 (height) is final in block h";
    EXPECT_FALSE(in_body(b, t_above)) << "nLockTime tip_mtp+1 (time) is not final";
    EXPECT_FALSE(in_body(b, t_at)) << "nLockTime tip_mtp (time) is not final";
    EXPECT_TRUE(in_body(b, t_below)) << "nLockTime tip_mtp-1 (time) is final";
    EXPECT_TRUE(in_body(b, seq_final)) << "every nSequence final: final whatever nLockTime";
    EXPECT_EQ(reason_of(b, h_above), "non-final");
    EXPECT_EQ(reason_of(b, t_above), "non-final");
}

// BIP68 (version >= 2): a height lock of v blocks on a coin at height c is
// met in block h iff c + v - 1 < h; a time lock on a coin of the view is
// excluded (its block's median time past is not known).
TEST(DgbMempoolBody, Bip68RelativeLocks)
{
    Rig r;
    using dgb::coin::SEQUENCE_LOCKTIME_DISABLE_FLAG;
    using dgb::coin::SEQUENCE_LOCKTIME_TYPE_FLAG;
    const uint256 met   = r.add(make_tx({r.seed(1'000'000, kHeight - 10)}, {900'000}, 2, 0, 10));
    const uint256 unmet = r.add(make_tx({r.seed(1'000'000, kHeight - 9)}, {900'000}, 2, 0, 10));
    const uint256 timed = r.add(make_tx({r.seed(1'000'000, 1)}, {900'000}, 2, 0,
                                        SEQUENCE_LOCKTIME_TYPE_FLAG | 1));
    const uint256 disabled = r.add(make_tx({r.seed(1'000'000, kHeight - 9)}, {900'000}, 2, 0,
                                           SEQUENCE_LOCKTIME_DISABLE_FLAG | 10));
    const uint256 v1 = r.add(make_tx({r.seed(1'000'000, kHeight - 9)}, {900'000}, 1, 0, 10));

    const MempoolBody b = r.select(params());
    EXPECT_TRUE(in_body(b, met)) << "coin at h-10, lock 10 blocks: met in block h";
    EXPECT_FALSE(in_body(b, unmet)) << "coin at h-9, lock 10 blocks: not met in block h";
    EXPECT_EQ(reason_of(b, unmet), "bip68-locked");
    EXPECT_FALSE(in_body(b, timed)) << "a time-based lock on a coin of the view is in the body";
    EXPECT_EQ(reason_of(b, timed), "bip68-time-unknown");
    EXPECT_TRUE(in_body(b, disabled)) << "the disable flag turns the lock off";
    EXPECT_TRUE(in_body(b, v1)) << "BIP68 does not apply below version 2";
}

// BIP68 on an output of a tx earlier in the body (ConnectBlock): the coin's
// height is h, so a height lock v gives nMinHeight = h + v - 1, met in block
// h (nMinHeight < h) for v = 0 only.
TEST(DgbMempoolBody, Bip68HeightLockOnAnInBodyCoin)
{
    Rig r;
    auto child_of = [&r](uint32_t sequence) {
        const uint256 p = r.add(make_tx({r.seed(1'000'000)}, {900'000}));                // fee 100,000
        const uint256 c = r.add(make_tx({Outpoint(p, 0)}, {800'000}, 2, 0, sequence));   // fee 100,000
        return std::make_pair(p, c);
    };
    const auto v0 = child_of(0);
    const auto v1 = child_of(1);
    ASSERT_TRUE(r.priced(v0.second));
    ASSERT_TRUE(r.priced(v1.second));

    const MempoolBody b = r.select(params());
    ASSERT_TRUE(in_body(b, v0.first)) << "the parent of the lock-0 child is missing";
    ASSERT_TRUE(in_body(b, v1.first)) << "the parent of the lock-1 child is missing";
    EXPECT_TRUE(in_body(b, v0.second)) << "height lock 0 on a coin at height h: met in block h";
    EXPECT_LT(pos_in(b, v0.first), pos_in(b, v0.second));
    EXPECT_FALSE(in_body(b, v1.second)) << "height lock 1 on a coin at height h: not met in block h";
    EXPECT_EQ(reason_of(b, v1.second), "bip68-locked");
}

// The time form: an in-body coin's time is the tip's MTP (GetAncestor(h - 1)),
// so a time lock v gives nMinTime = tip_mtp + v * 512 - 1, met (nMinTime <
// tip_mtp) for v = 0 only.
TEST(DgbMempoolBody, Bip68TimeLockOnAnInBodyCoin)
{
    Rig r;
    using dgb::coin::SEQUENCE_LOCKTIME_TYPE_FLAG;
    auto child_of = [&r](uint32_t sequence) {
        const uint256 p = r.add(make_tx({r.seed(1'000'000)}, {900'000}));                // fee 100,000
        const uint256 c = r.add(make_tx({Outpoint(p, 0)}, {800'000}, 2, 0, sequence));   // fee 100,000
        return std::make_pair(p, c);
    };
    const auto t0 = child_of(SEQUENCE_LOCKTIME_TYPE_FLAG | 0);
    const auto t1 = child_of(SEQUENCE_LOCKTIME_TYPE_FLAG | 1);   // one 512 s unit
    ASSERT_TRUE(r.priced(t0.second));
    ASSERT_TRUE(r.priced(t1.second));

    const MempoolBody b = r.select(params());
    ASSERT_TRUE(in_body(b, t0.first)) << "the parent of the lock-0 child is missing";
    ASSERT_TRUE(in_body(b, t1.first)) << "the parent of the lock-512s child is missing";
    EXPECT_TRUE(in_body(b, t0.second)) << "time lock 0 on an in-body coin: met";
    EXPECT_LT(pos_in(b, t0.first), pos_in(b, t0.second));
    EXPECT_FALSE(in_body(b, t1.second)) << "time lock 512 s on an in-body coin: not met";
    EXPECT_EQ(reason_of(b, t1.second), "bip68-locked");
}

// BIP68 applies when static_cast<uint32_t>(nVersion) >= 2: nVersion
// 0xffffffff and 0x80000002 (below 0 as int32) lock as version 2 does.
TEST(DgbMempoolBody, Bip68ComparesTheVersionUnsigned)
{
    Rig r;
    const int32_t v_ff = static_cast<int32_t>(0xffffffffu);
    const int32_t v_80 = static_cast<int32_t>(0x80000002u);
    const uint256 ff_unmet = r.add(make_tx({r.seed(1'000'000, kHeight - 9)}, {900'000}, v_ff, 0, 10));
    const uint256 x80_unmet = r.add(make_tx({r.seed(1'000'000, kHeight - 9)}, {900'000}, v_80, 0, 10));
    const uint256 ff_met = r.add(make_tx({r.seed(1'000'000, kHeight - 10)}, {900'000}, v_ff, 0, 10));

    const MempoolBody b = r.select(params());
    EXPECT_FALSE(in_body(b, ff_unmet)) << "nVersion 0xffffffff, coin at h-9, lock 10 blocks: not met";
    EXPECT_EQ(reason_of(b, ff_unmet), "bip68-locked");
    EXPECT_FALSE(in_body(b, x80_unmet)) << "nVersion 0x80000002, coin at h-9, lock 10 blocks: not met";
    EXPECT_EQ(reason_of(b, x80_unmet), "bip68-locked");
    EXPECT_TRUE(in_body(b, ff_met)) << "nVersion 0xffffffff, coin at h-10, lock 10 blocks: met";
}

// DigiByte coinbase maturity (CheckTxInputs): 8 for a coin created below
// height 145000, 100 from 145000 on.
TEST(DgbMempoolBody, CoinbaseMaturityFollowsTheCoinHeight)
{
    Rig r;
    const uint256 old_cb = r.add(make_tx({r.seed(1'000'000, 144'999, true)}, {900'000}));
    const uint256 new_cb = r.add(make_tx({r.seed(1'000'000, 145'000, true)}, {900'000}));
    const uint256 plain  = r.add(make_tx({r.seed(1'000'000, 145'099, false)}, {900'000}));

    const MempoolBody d7 = r.select(params(144'999 + 7));
    EXPECT_FALSE(in_body(d7, old_cb)) << "coin at 144999, depth 7: below maturity 8";
    EXPECT_EQ(reason_of(d7, old_cb), "immature-coinbase");

    const MempoolBody d8 = r.select(params(144'999 + 8));
    EXPECT_TRUE(in_body(d8, old_cb)) << "coin at 144999, depth 8: mature (maturity 8)";

    const MempoolBody d99 = r.select(params(145'000 + 99));
    EXPECT_FALSE(in_body(d99, new_cb)) << "coin at 145000, depth 99: below maturity 100";
    EXPECT_EQ(reason_of(d99, new_cb), "immature-coinbase");

    const MempoolBody d100 = r.select(params(145'000 + 100));
    EXPECT_TRUE(in_body(d100, new_cb)) << "coin at 145000, depth 100: mature (maturity 100)";
    EXPECT_TRUE(in_body(d100, plain)) << "a non-coinbase coin needs no maturity (depth 1)";
}

// A tx listing one outpoint twice (bad-txns-inputs-duplicate) is excluded,
// although the pool prices it (it counts the coin twice).
TEST(DgbMempoolBody, DuplicateInputWithinOneTxIsExcluded)
{
    Rig r;
    const Outpoint coin = r.seed(100'000);
    const uint256 d = r.add(make_tx({coin, coin}, {150'000}));
    ASSERT_TRUE(r.priced(d)) << "the pool should price the duplicate-input tx (100,000 counted twice)";

    const MempoolBody b = r.select(params());
    EXPECT_FALSE(in_body(b, d)) << "a tx spending one outpoint twice is in the body";
    EXPECT_EQ(reason_of(b, d), "duplicate-input");
    EXPECT_EQ(b.total_fees, 0u);
}

// Two txs spending one outpoint: only the higher-feerate one.
TEST(DgbMempoolBody, DoubleSpendKeepsTheHigherFeerateTx)
{
    Rig r;
    const Outpoint coin = r.seed(1'000'000);
    const uint256 x = r.add(make_tx({coin}, {900'000}));   // fee 100,000
    const uint256 y = r.add(make_tx({coin}, {950'000}));   // fee  50,000, same size

    const MempoolBody b = r.select(params());
    EXPECT_TRUE(in_body(b, x)) << "the higher-feerate spender is missing";
    EXPECT_FALSE(in_body(b, y)) << "both spenders of one outpoint are in the body";
    EXPECT_EQ(reason_of(b, y), "double-spend");
    EXPECT_EQ(b.total_fees, 100'000u);
}

// The child of an in-pool unpriced parent is excluded, though the pool
// prices the child from the parent's output.
TEST(DgbMempoolBody, ChildOfAnUnpricedParentIsExcluded)
{
    Rig r;
    const uint256 p = r.add(make_tx({r.unseeded()}, {500'000}));
    const uint256 c = r.add(make_tx({Outpoint(p, 0)}, {400'000}));
    ASSERT_FALSE(r.priced(p));
    ASSERT_TRUE(r.priced(c)) << "the pool prices the child from its in-pool parent's output";

    const MempoolBody b = r.select(params());
    EXPECT_FALSE(in_body(b, p));
    EXPECT_FALSE(in_body(b, c)) << "the child of an unpriced parent is in the body";
    EXPECT_EQ(reason_of(b, p), "fee-unknown");
    EXPECT_EQ(reason_of(b, c), "unpriced-parent");
    EXPECT_TRUE(b.body.txs.empty());
}

// The child of a priced parent that is left out (here: not final in block h)
// is excluded with it.
TEST(DgbMempoolBody, ChildOfAnUnselectedParentIsExcluded)
{
    Rig r;
    const uint256 p = r.add(make_tx({r.seed(1'000'000)}, {900'000}, 1, kHeight + 1, 0xfffffffe));
    const uint256 c = r.add(make_tx({Outpoint(p, 0)}, {800'000}));
    ASSERT_TRUE(r.priced(p));
    ASSERT_TRUE(r.priced(c));

    const MempoolBody b = r.select(params());
    EXPECT_FALSE(in_body(b, p));
    EXPECT_FALSE(in_body(b, c)) << "the child of a parent left out of the body is in the body";
    EXPECT_EQ(reason_of(b, p), "non-final");
    EXPECT_EQ(reason_of(b, c), "parent-not-selected");
}

// A priced child with a higher feerate than its priced parent: both in the
// body, the parent first.
TEST(DgbMempoolBody, ParentPrecedesItsHigherFeerateChild)
{
    Rig r;
    const uint256 p = r.add(make_tx({r.seed(1'000'000)}, {980'000}));   // fee  20,000
    const uint256 c = r.add(make_tx({Outpoint(p, 0)}, {880'000}));      // fee 100,000, same size
    ASSERT_TRUE(r.priced(p));
    ASSERT_TRUE(r.priced(c));

    const MempoolBody b = r.select(params());
    ASSERT_TRUE(in_body(b, p)) << "the parent is missing";
    ASSERT_TRUE(in_body(b, c)) << "the child is missing";
    EXPECT_LT(pos_in(b, p), pos_in(b, c)) << "the child is before its parent";
    EXPECT_EQ(fee_of(b, c), 100'000u);
    EXPECT_EQ(b.total_fees, 120'000u);
}

// One check per candidate: a 5000-tx chain whose every child pays a higher
// feerate than its parent is taken whole, in chain order, with at most 5000
// evaluations.
TEST(DgbMempoolBody, RisingFeerateChainIsCheckedOncePerTx)
{
    Rig r;
    constexpr size_t kChain = 5000;
    int64_t value = 1'000'000'000;
    Outpoint prev = r.seed(value);
    std::vector<uint256> chain;
    chain.reserve(kChain);
    uint64_t fees = 0;
    for (size_t k = 0; k < kChain; ++k) {
        const int64_t fee = 100'000 + static_cast<int64_t>(k);   // one size for every tx: the feerate rises with k
        value -= fee;
        chain.push_back(r.add(make_tx({prev}, {value})));
        fees += static_cast<uint64_t>(fee);
        prev = Outpoint(chain.back(), 0);
    }
    ASSERT_TRUE(r.priced(chain.front()));
    ASSERT_TRUE(r.priced(chain.back())) << "the pool prices each link from its parent's output";

    const MempoolBody b = r.select(params());
    ASSERT_EQ(b.body.txs.size(), kChain)
        << "the chain is not taken whole; first exclusion: "
        << (b.excluded.empty() ? std::string() : b.excluded[0].reason);
    size_t out_of_order = 0;
    for (size_t k = 0; k < kChain; ++k)
        if (b.body.txs[k].txid != chain[k])
            ++out_of_order;
    EXPECT_EQ(out_of_order, 0u) << "the body is not in chain order (parents first)";
    EXPECT_EQ(b.total_fees, fees);
    EXPECT_LE(b.evaluations, kChain) << "a candidate was checked against the body more than once";
}

// DEFAULT_BLOCK_MIN_TX_FEE 100000 sat/kvB: 99999 sat/kvB is left out,
// 100000 is taken.
TEST(DgbMempoolBody, MinFeerateFloor)
{
    Rig r;
    // A 1000-byte push in the scriptSig: vsize >= 1000, so one satoshi
    // below 100 sat/vB is exactly 99999 sat/kvB.
    Bytes pad{0x4d, 0xe8, 0x03};
    pad.insert(pad.end(), 1000, 0x01);
    auto padded = [&](const Outpoint& op) {
        auto tx = make_tx({op}, {0});
        tx.vin[0].scriptSig = script(pad);
        return tx;
    };

    auto lo = padded(r.seed(10'000'000));
    const uint64_t v_lo = vsize_of(lo);
    ASSERT_GE(v_lo, 1000u);
    const uint64_t fee_lo = 100 * v_lo - 1;
    ASSERT_EQ(fee_lo * 1000 / v_lo, 99'999u);
    lo.vout[0].value = 10'000'000 - static_cast<int64_t>(fee_lo);

    auto hi = padded(r.seed(10'000'000));
    const uint64_t v_hi = vsize_of(hi);
    const uint64_t fee_hi = 100 * v_hi;
    ASSERT_EQ(fee_hi * 1000 / v_hi, 100'000u);
    hi.vout[0].value = 10'000'000 - static_cast<int64_t>(fee_hi);

    const uint256 l = r.add(lo);
    const uint256 h = r.add(hi);
    const MempoolBody b = r.select(params());
    EXPECT_FALSE(in_body(b, l)) << "99999 sat/kvB is below DEFAULT_BLOCK_MIN_TX_FEE";
    EXPECT_EQ(reason_of(b, l), "below-min-feerate");
    EXPECT_TRUE(in_body(b, h)) << "100000 sat/kvB meets DEFAULT_BLOCK_MIN_TX_FEE";
    EXPECT_EQ(fee_of(b, h), fee_hi);
}

// Mempool::snapshot_entries(floor) copies a tx in full only for a priced
// entry at or above the floor; an unpriced or below-floor entry is a stub
// (txid, fee status, output count), left out as "fee-unknown" or
// "below-min-feerate". The child of a below-floor parent is
// "parent-not-selected".
TEST(DgbMempoolBody, SnapshotStubsUnpricedAndBelowFloorEntries)
{
    Rig r;
    const uint256 a = r.add(make_tx({r.seed(1'000'000)}, {900'000}));     // fee 100,000
    const uint256 u = r.add(make_tx({r.unseeded()}, {50'000, 40'000}));   // fee unknown
    const uint256 lo = r.add(make_tx({r.seed(1'000'000)}, {999'999}));    // fee 1
    const uint256 c = r.add(make_tx({Outpoint(lo, 0)}, {899'999}));       // fee 100,000
    ASSERT_FALSE(r.priced(u));
    ASSERT_TRUE(r.priced(lo));
    ASSERT_TRUE(r.priced(c));

    const dgb::coin::MempoolSnapshot s = r.pool.snapshot_entries(params().min_feerate_sat_per_kvb);
    std::map<uint256, dgb::coin::MempoolEntryStub> stubs;
    for (const auto& st : s.stubs)
        stubs[st.txid] = st;
    EXPECT_EQ(s.entries.size(), 2u) << "full copies: A and C";
    ASSERT_EQ(s.stubs.size(), 2u) << "stubs: U and LO";
    ASSERT_TRUE(stubs.count(u));
    ASSERT_TRUE(stubs.count(lo));
    EXPECT_FALSE(stubs[u].fee_known);
    EXPECT_EQ(stubs[u].n_vout, 2u);
    EXPECT_TRUE(stubs[lo].fee_known);
    EXPECT_EQ(stubs[lo].fee, 1u);
    EXPECT_EQ(stubs[lo].n_vout, 1u);

    const dgb::coin::MempoolSnapshot all = r.pool.snapshot_entries(0);
    EXPECT_EQ(all.entries.size(), 3u) << "floor 0: every priced entry in full";
    EXPECT_EQ(all.stubs.size(), 1u) << "floor 0: only the unpriced entry is a stub";

    const MempoolBody b = r.select(params());
    EXPECT_TRUE(in_body(b, a));
    EXPECT_EQ(reason_of(b, u), "fee-unknown");
    EXPECT_EQ(reason_of(b, lo), "below-min-feerate");
    EXPECT_FALSE(in_body(b, c)) << "the child of a below-floor parent is in the body";
    EXPECT_EQ(reason_of(b, c), "parent-not-selected");
    EXPECT_EQ(b.excluded.size(), 3u);
}

// The selector refuses an unpriced and a below-floor entry itself, not only
// through the pool's snapshot: a snapshot built by hand that holds them in
// full gets "fee-unknown" and "below-min-feerate" from the selector.
TEST(DgbMempoolBody, TheSelectorRefusesUnpricedAndBelowFloorEntriesItself)
{
    Rig r;
    const uint256 a = r.add(make_tx({r.seed(1'000'000)}, {900'000}));     // fee 100,000
    const uint256 u = r.add(make_tx({r.seed(1'000'000)}, {800'000}));     // fee 200,000, then unpriced
    const uint256 lo = r.add(make_tx({r.seed(1'000'000)}, {999'999}));    // fee 1
    ASSERT_TRUE(r.priced(a));
    ASSERT_TRUE(r.priced(u));
    ASSERT_TRUE(r.priced(lo));

    dgb::coin::MempoolSnapshot s = r.pool.snapshot_entries(0);   // every priced entry in full
    ASSERT_EQ(s.entries.size(), 3u);
    ASSERT_TRUE(s.stubs.empty());
    for (auto& e : s.entries)
        if (e.txid == u)
            e.fee_known = false;

    const MempoolBody b = dgb::coin::select_mempool_body(s, dgb::coin::view_coin_lookup(r.view), params());
    EXPECT_TRUE(in_body(b, a));
    EXPECT_EQ(reason_of(b, u), "fee-unknown") << "the selector took an unpriced entry";
    EXPECT_EQ(reason_of(b, lo), "below-min-feerate") << "the selector took a below-floor entry";
    EXPECT_EQ(b.total_fees, 100'000u);
}

// The exact sigop cost: a P2SH 2-of-3 spend counts its redeem script
// (legacy 1 + P2SH 3) x 4 = 16; a P2WSH 2-of-3 spend counts 1 x 4 + 3 = 7.
TEST(DgbMempoolBody, ScriptHashMultisigSpendsCountTheirScriptSigops)
{
    Rig r;
    const Bytes redeem = multisig_2_of_3();

    auto sh = make_tx({r.seed(1'000'000, 1, false, p2sh(0x22))}, {900'000});
    Bytes ss{0x00, 0x47};
    const Bytes s1 = sig();
    ss.insert(ss.end(), s1.begin(), s1.end());
    ss.push_back(0x47);
    ss.insert(ss.end(), s1.begin(), s1.end());
    ss.push_back(0x4c);
    ss.push_back(static_cast<unsigned char>(redeem.size()));
    ss.insert(ss.end(), redeem.begin(), redeem.end());
    sh.vin[0].scriptSig = script(ss);
    const uint256 a = r.add(sh);

    auto wsh = make_tx({r.seed(1'000'000, 1, false, p2wsh(0x33))}, {900'000});
    wsh.vin[0].scriptWitness.stack = {Bytes{}, sig(), sig(), redeem};
    const uint256 w = r.add(wsh);

    const MempoolBody b = r.select(params());
    const int pa = pos_in(b, a);
    const int pw = pos_in(b, w);
    ASSERT_GE(pa, 0) << "the P2SH multisig spend is missing";
    ASSERT_GE(pw, 0) << "the P2WSH multisig spend is missing";
    EXPECT_EQ(dgb::coin::tx_legacy_sigop_cost(sh), 4u) << "legacy-only count: the P2PKH output";
    EXPECT_EQ(b.body.txs[pa].sigops, 16u) << "P2SH 2-of-3: (1 legacy + 3 redeem) x 4";
    EXPECT_EQ(b.body.txs[pw].sigops, 7u) << "P2WSH 2-of-3: 1 legacy x 4 + 3 witness";
    EXPECT_TRUE(b.body.txs[pw].has_witness);
}

// A spend of a P2SH coin whose redeem script is a bare OP_CHECKMULTISIG
// (no key count before it: 20 sigops), paying to P2SH: the legacy count is
// 0, the cost (GetTransactionSigOpCost) is 20 x 4 = 80.
MutableTransaction bare_cms_spend(const Outpoint& op, int64_t value, int64_t fee)
{
    auto tx = make_tx({op}, {value - fee});
    tx.vin[0].scriptSig = script(Bytes{0x01, 0xae});   // push <OP_CHECKMULTISIG>
    tx.vout[0].scriptPubKey = script(p2sh(0x44));
    return tx;
}

TEST(DgbMempoolBody, AScriptHashBareCheckMultisigSpendCosts80)
{
    Rig r;
    const auto tx = bare_cms_spend(r.seed(1'000'000, 1, false, p2sh(0x22)), 1'000'000, 20'000);
    const uint256 id = r.add(tx);
    const MempoolBody b = r.select(params());
    const int at = pos_in(b, id);
    ASSERT_GE(at, 0) << "the P2SH spend is missing";
    EXPECT_EQ(dgb::coin::tx_legacy_sigop_cost(tx), 0u) << "the legacy count is not 0";
    EXPECT_EQ(b.body.txs[at].sigops, 80u) << "P2SH bare CHECKMULTISIG: 20 x 4";
}

// 1001 such spends against the block's 80,000 sigop cost: each has legacy
// count 0 and cost 80; 1000 fit (80,000), and the lowest-feerate one is
// left out as "sigop-room".
TEST(DgbMempoolBody, AFullSigopCountTrimsWhatALegacyCountWouldTake)
{
    Rig r;
    std::vector<uint256> ids;
    uint64_t legacy = 0;
    for (int i = 0; i < 1001; ++i) {
        const auto tx = bare_cms_spend(r.seed(1'000'000, 1, false, p2sh(0x22)), 1'000'000, 20'000 + 10 * i);
        legacy += dgb::coin::tx_legacy_sigop_cost(tx);
        ids.push_back(r.add(tx));
    }
    ASSERT_EQ(legacy, 0u);
    const MempoolBody b = r.select(params());
    ASSERT_EQ(b.body.txs.size(), 1000u) << "the body is not the 1000 spends that fit 80,000";
    uint64_t cost = 0;
    for (const JobTx& t : b.body.txs)
        cost += t.sigops;
    EXPECT_EQ(cost, 80'000u);
    EXPECT_FALSE(in_body(b, ids[0])) << "the lowest-feerate spend is in the body";
    EXPECT_EQ(reason_of(b, ids[0]), "sigop-room");
}

// A priced tx whose coin left the view (a block spent it) has no prevout
// script to count: it is left out as "input-missing".
TEST(DgbMempoolBody, ATxWhoseCoinLeftTheViewIsExcluded)
{
    Rig r;
    const Outpoint op = r.seed(1'000'000);
    const uint256 gone = r.add(make_tx({op}, {900'000}));
    const uint256 kept = r.add(make_tx({r.seed(1'000'000)}, {900'000}));
    ASSERT_TRUE(r.priced(gone));
    ASSERT_TRUE(r.view.spend_coin(op).has_value());
    const MempoolBody b = r.select(params());
    EXPECT_FALSE(in_body(b, gone)) << "a tx whose input the view no longer holds is in the body";
    EXPECT_EQ(reason_of(b, gone), "input-missing");
    EXPECT_TRUE(in_body(b, kept));
}

// A coin of the view at the block's height h or above (a block being
// connected) is not spent: "coin-not-below-height"; at h - 1 it is.
TEST(DgbMempoolBody, ACoinNotBelowTheBlocksHeightIsNotSpent)
{
    Rig r;
    const uint256 at_h = r.add(make_tx({r.seed(1'000'000, kHeight)}, {900'000}));
    const uint256 above = r.add(make_tx({r.seed(1'000'000, kHeight + 1)}, {900'000}));
    const uint256 below = r.add(make_tx({r.seed(1'000'000, kHeight - 1)}, {900'000}));
    ASSERT_TRUE(r.priced(at_h));
    ASSERT_TRUE(r.priced(above));
    const MempoolBody b = r.select(params());
    EXPECT_FALSE(in_body(b, at_h)) << "a coin at the block's height was spent";
    EXPECT_EQ(reason_of(b, at_h), "coin-not-below-height");
    EXPECT_EQ(reason_of(b, above), "coin-not-below-height");
    EXPECT_TRUE(in_body(b, below));
}

// Weight room for one of two txs: only the higher-feerate one.
TEST(DgbMempoolBody, WeightRoomKeepsTheHigherFeerateTx)
{
    Rig r;
    const auto ta = make_tx({r.seed(1'000'000)}, {900'000});   // fee 100,000
    const auto tb = make_tx({r.seed(1'000'000)}, {950'000});   // fee  50,000, same size
    const uint256 a = r.add(ta);
    const uint256 b2 = r.add(tb);

    auto p = params();
    const uint64_t wa = 4 * vsize_of(ta), wb = 4 * vsize_of(tb);
    p.room.weight = wa + wb - 1;
    const MempoolBody b = r.select(p);
    ASSERT_TRUE(in_body(b, a)) << "the higher-feerate tx is missing";
    EXPECT_EQ(dgb::coin::tx_weight(b.body.txs[pos_in(b, a)]), wa);
    EXPECT_FALSE(in_body(b, b2)) << "the body exceeds its weight room";
    EXPECT_EQ(reason_of(b, b2), "weight-room");
}

// Sigop room for one of two txs: only the higher-feerate one.
TEST(DgbMempoolBody, SigopRoomKeepsTheHigherFeerateTx)
{
    Rig r;
    const uint256 a = r.add(make_tx({r.seed(1'000'000)}, {900'000}));    // fee 100,000, 4 sigops
    const uint256 b2 = r.add(make_tx({r.seed(1'000'000)}, {950'000}));   // fee  50,000, 4 sigops

    auto p = params();
    p.room.sigops = 4 + 4 - 1;
    const MempoolBody b = r.select(p);
    EXPECT_TRUE(in_body(b, a)) << "the higher-feerate tx is missing";
    EXPECT_FALSE(in_body(b, b2)) << "the body exceeds its sigop room";
    EXPECT_EQ(reason_of(b, b2), "sigop-room");
}

// Room exactly the two txs' weight and sigop cost: both are in the body.
TEST(DgbMempoolBody, RoomExactFitKeepsBothTxs)
{
    Rig r;
    const auto ta = make_tx({r.seed(1'000'000)}, {900'000});   // fee 100,000, 4 sigops
    const auto tb = make_tx({r.seed(1'000'000)}, {950'000});   // fee  50,000, 4 sigops
    const uint256 a = r.add(ta);
    const uint256 b2 = r.add(tb);

    auto p = params();
    p.room.weight = 4 * vsize_of(ta) + 4 * vsize_of(tb);
    p.room.sigops = 4 + 4;
    const MempoolBody b = r.select(p);
    EXPECT_TRUE(in_body(b, a)) << "the higher-feerate tx is missing";
    EXPECT_TRUE(in_body(b, b2)) << "the tx that fills the room exactly is missing: " << reason_of(b, b2);
    EXPECT_TRUE(b.excluded.empty());
}

// Equal feerates (eight txs of one size and one fee): the lower txid first.
TEST(DgbMempoolBody, EqualFeerateTakesTheLowerTxidFirst)
{
    Rig r;
    std::vector<uint256> ids;
    for (int k = 0; k < 8; ++k)
        ids.push_back(r.add(make_tx({r.seed(1'000'000)}, {900'000})));   // fee 100,000
    std::sort(ids.begin(), ids.end());

    const MempoolBody b = r.select(params());
    ASSERT_EQ(b.body.txs.size(), ids.size());
    for (size_t k = 0; k < ids.size(); ++k)
        EXPECT_EQ(b.body.txs[k].txid, ids[k]) << "body position " << k << " is not the next-lowest txid";
}

// No witness tx when the coinbase carries no witness commitment.
TEST(DgbMempoolBody, WitnessTxExcludedWithoutWitnessCommitment)
{
    Rig r;
    auto wtx = make_tx({r.seed(1'000'000, 1, false, p2wpkh(0x44))}, {900'000});
    Bytes pk{0x02};
    pk.insert(pk.end(), 32, 0x55);
    wtx.vin[0].scriptWitness.stack = {sig(), pk};
    const uint256 w = r.add(wtx);
    const uint256 l = r.add(make_tx({r.seed(1'000'000)}, {900'000}));

    auto off = params();
    off.allow_witness = false;
    const MempoolBody b = r.select(off);
    EXPECT_FALSE(in_body(b, w)) << "a witness tx is in a body without the witness commitment";
    EXPECT_EQ(reason_of(b, w), "witness-not-allowed");
    EXPECT_TRUE(in_body(b, l)) << "the non-witness tx is missing";

    const MempoolBody on = r.select(params());
    EXPECT_TRUE(in_body(on, w)) << "the witness tx is missing with the commitment";
}

// body_fees_all_known: false as soon as one JobTx has no fee.
TEST(DgbMempoolBody, BodyFeesAllKnownFlagsAnUnknownFee)
{
    dgb::coin::TemplateBody body;
    EXPECT_TRUE(dgb::coin::body_fees_all_known(body)) << "an empty body has no unknown fee";
    JobTx priced;
    priced.fee = 1000;
    body.txs.push_back(priced);
    EXPECT_TRUE(dgb::coin::body_fees_all_known(body));
    JobTx unknown;
    body.txs.push_back(unknown);
    EXPECT_FALSE(dgb::coin::body_fees_all_known(body)) << "a JobTx without a fee was not flagged";
}

// Check (e2), the announce quorum: a tx the hook refuses is left out as
// "not-quorum" and counted, its child with it ("parent-not-selected"); the
// hook is asked only about candidates that passed (a)-(e); no hook: every tx
// passes; coin::announce_quorum_unwired refuses every tx.
TEST(DgbMempoolBody, TxEligibleRefusalIsNotQuorum)
{
    Rig r;
    const uint256 a = r.add(make_tx({r.seed(1'000'000)}, {950'000}));
    const uint256 b = r.add(make_tx({r.seed(1'000'000)}, {940'000}));
    const uint256 c = r.add(make_tx({Outpoint(b, 0)}, {900'000}));
    const uint256 u = r.add(make_tx({r.unseeded()}, {500'000}));
    ASSERT_TRUE(r.priced(a));
    ASSERT_TRUE(r.priced(b));
    ASSERT_TRUE(r.priced(c));
    ASSERT_FALSE(r.priced(u));

    MempoolBodyParams p = params();
    std::vector<uint256> asked;
    p.tx_eligible = [&](const uint256& txid) {
        asked.push_back(txid);
        return txid != b;
    };
    const MempoolBody body = r.select(p);
    EXPECT_TRUE(in_body(body, a));
    EXPECT_FALSE(in_body(body, b)) << "a tx the quorum refused is in the body";
    EXPECT_FALSE(in_body(body, c)) << "the child of a refused tx is in the body";
    EXPECT_EQ(reason_of(body, b), "not-quorum");
    EXPECT_EQ(reason_of(body, c), "parent-not-selected");
    EXPECT_EQ(reason_of(body, u), "fee-unknown");
    EXPECT_EQ(body.quorum_refused, 1u);
    EXPECT_EQ(std::count(asked.begin(), asked.end(), u), 0) << "the hook was asked about an unpriced tx";
    EXPECT_EQ(body.total_fees, 50'000u);

    const MempoolBody all = r.select(params());
    EXPECT_EQ(all.body.txs.size(), 3u) << "every tx eligible: a priced tx was left out";
    EXPECT_EQ(all.quorum_refused, 0u);

    p.tx_eligible = dgb::coin::announce_quorum_unwired();
    const MempoolBody none = r.select(p);
    EXPECT_TRUE(none.body.txs.empty()) << "announce_quorum_unwired accepted a tx";
    EXPECT_EQ(none.quorum_refused, 3u);
    EXPECT_EQ(none.total_fees, 0u);

    // No hook refuses, as announce_quorum_unwired does.
    p.tx_eligible = dgb::coin::MempoolTxEligibleFn{};
    const MempoolBody unset = r.select(p);
    EXPECT_TRUE(unset.body.txs.empty()) << "no hook: a tx was taken";
    EXPECT_EQ(unset.quorum_refused, 3u);
    EXPECT_EQ(reason_of(unset, a), "not-quorum");
}

// The quorum hook is asked the wtxid of the copy the pool holds. A copy of
// the same txid with another witness is another key: the pool keeps the
// first copy, and a hook that accepts only the other copy's wtxid refuses
// the tx.
TEST(DgbMempoolBody, TheQuorumKeysByTheStoredCopysWtxid)
{
    Rig r;
    const Bytes redeem = multisig_2_of_3();
    auto held = make_tx({r.seed(1'000'000, 1, false, p2wsh(0x33))}, {900'000});
    held.vin[0].scriptWitness.stack = {Bytes{}, sig(), sig(), redeem};
    auto other = held;
    other.vin[0].scriptWitness.stack = {Bytes{}, Bytes(71, 0x31), sig(), redeem};
    const uint256 txid = r.add(held);
    ASSERT_EQ(compute_txid(other), txid);
    EXPECT_FALSE(r.pool.add_tx(other, &r.view)) << "the pool took a second copy of the txid";
    const auto wtxid_of = [](const MutableTransaction& tx) {
        auto packed = pack(dgb::coin::TX_WITH_WITNESS(tx));
        return Hash(packed.get_span());
    };
    const uint256 held_key = wtxid_of(held);
    const uint256 other_key = wtxid_of(other);
    ASSERT_NE(held_key, txid);
    ASSERT_NE(held_key, other_key);

    MempoolBodyParams p = params();
    std::vector<uint256> asked;
    p.tx_eligible = [&](const uint256& key) {
        asked.push_back(key);
        return true;
    };
    const MempoolBody b = r.select(p);
    ASSERT_EQ(asked.size(), 1u);
    EXPECT_EQ(asked[0], held_key) << "the hook was not asked the stored copy's wtxid";
    ASSERT_TRUE(in_body(b, txid));
    EXPECT_EQ(b.body.txs[pos_in(b, txid)].wtxid, held_key);

    p.tx_eligible = [&](const uint256& key) { return key == other_key; };
    const MempoolBody refused = r.select(p);
    EXPECT_FALSE(in_body(refused, txid)) << "the other copy's announcements admitted the stored copy";
    EXPECT_EQ(reason_of(refused, txid), "not-quorum");
}
