// SPDX-License-Identifier: AGPL-3.0-or-later
/// The min relay fee at embedded DASH mempool admission, against Dash Core
/// v24.0.5.
///
/// Core refuses a tx whose modified fee (base fee plus the priority deltas
/// recorded before admission) is below -minrelaytxfee (1000 duffs per 1000
/// bytes by default) for its relay size: the larger of its serialized size
/// and its legacy + P2SH sigop count times 20 (validation.cpp:1036-1072,
/// policy/policy.h:37,49, policy/policy.cpp:214-217, policy/feerate.cpp:23-37).
/// An MNHF signal is exempt (:1066-1068). An InstantSend lock is not: Core
/// waives only the rolling mempool minimum for a locked tx (:1073-1083),
/// which is not part of this change.
///
/// KATs ported from Core where Core has them:
///   K1  amount_tests.cpp:23-59 (the fee for a size, rounded up);
///   K4  mining_prioritisetransaction.py:207-222 (a free tx is refused, a
///       priority delta lets it in);
///   K5  txpackage_tests.cpp:571-575 (a child paying nothing is refused).
/// The rest pin the boundaries (exactly at the minimum, 1 duff below), the
/// sigop part of the relay size, a locked tx below the minimum, the special
/// tx types, every admission path of this pool, and that a refused locked
/// tx is not asked for again.

#include <gtest/gtest.h>

#include <impl/dash/coin/utxo_adapter.hpp>
#include <impl/dash/coin/mempool.hpp>
#include <impl/dash/coin/locked_tx_request.hpp>

#include <core/uint256.hpp>
#include <core/coin/utxo_view_cache.hpp>

#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

using dash::coin::Mempool;
using dash::coin::MutableTransaction;
using dash::coin::dash_txid;
using ::core::coin::UTXOViewCache;
using ::core::coin::Outpoint;
using ::core::coin::Coin;
using ::bitcoin_family::coin::TxIn;
using ::bitcoin_family::coin::TxOut;

namespace {

using Bytes = std::vector<unsigned char>;

uint256 seed_hash(uint32_t seed)
{
    MutableTransaction t;
    t.version = 1;
    t.type = 0;
    t.locktime = 0x6d000000u ^ seed;
    auto ps = ::pack(t);
    return ::Hash(ps.get_span());
}

OPScript script_of(const Bytes& b) { return OPScript(b.data(), b.data() + b.size()); }

// P2PKH: one sigop.
Bytes p2pkh_spk()
{
    Bytes s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, 0x11);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

// Bare 1-of-3 multisig: OP_CHECKMULTISIG counts 20 in the legacy count.
Bytes bare_multisig_spk()
{
    Bytes s{0x51};
    for (int i = 0; i < 3; ++i) {
        s.push_back(0x21);
        s.push_back(0x02);
        s.insert(s.end(), 32, static_cast<unsigned char>(0x30 + i));
    }
    s.push_back(0x53);
    s.push_back(0xae);
    return s;
}

Bytes p2sh_spk()
{
    Bytes s{0xa9, 0x14};
    s.insert(s.end(), 20, 0x22);
    s.push_back(0x87);
    return s;
}

// A push-only scriptSig whose last push is a redeem script of 16 OP_CHECKSIG
// (16 sigops counted exactly).
Bytes p2sh_script_sig_16()
{
    Bytes s{0x10};
    s.insert(s.end(), 16, 0xac);
    return s;
}

TxOut out_to(int64_t value, const Bytes& spk)
{
    TxOut o;
    o.value = value;
    o.scriptPubKey = script_of(spk);
    return o;
}

MutableTransaction spend(const uint256& prev, uint32_t index, int64_t out_value, uint32_t salt,
                         const Bytes& out_spk = p2pkh_spk())
{
    MutableTransaction tx;
    tx.version = 1;
    tx.type = 0;
    tx.locktime = salt;
    TxIn in;
    in.prevout.hash = prev;
    in.prevout.index = index;
    in.sequence = 0xffffffffu;
    tx.vin.push_back(in);
    tx.vout.push_back(out_to(out_value, out_spk));
    return tx;
}

uint32_t ser_size(const MutableTransaction& tx)
{
    return static_cast<uint32_t>(::pack(tx).get_span().size());
}

// A pool with a UTXO view and the min relay fee armed (c2pool-dash's posture).
struct Armed {
    UTXOViewCache utxo{nullptr};
    Mempool mp;
    explicit Armed(int64_t rate = Mempool::DEFAULT_MIN_RELAY_TX_FEE)
    {
        mp.set_utxo(&utxo);
        mp.set_min_relay_tx_fee(rate);
    }
    uint256 fund(uint32_t seed, int64_t value, const Bytes& spk = {})
    {
        const uint256 h = seed_hash(seed);
        utxo.add_coin(Outpoint(h, 0), Coin(value, script_of(spk), 1, false));
        return h;
    }
};

Bytes pack_unlock_payload(const dash::coin::vendor::CAssetUnlockPayload& pl)
{
    auto ps = ::pack(pl);
    auto span = ps.get_span();
    const auto* d = reinterpret_cast<const unsigned char*>(span.data());
    return Bytes(d, d + span.size());
}

// Type 9: no inputs, the miner fee is in the payload.
MutableTransaction asset_unlock(uint32_t fee, uint32_t salt)
{
    dash::coin::vendor::CAssetUnlockPayload pl;
    pl.index = salt;
    pl.fee = fee;
    pl.requestedHeight = 1000 + salt;
    MutableTransaction tx;
    tx.version = 3;
    tx.type = dash::coin::vendor::CAssetUnlockPayload::SPECIALTX_TYPE;
    tx.vout.push_back(out_to(50'000, p2pkh_spk()));
    tx.extra_payload = pack_unlock_payload(pl);
    return tx;
}

} // namespace

// K1: the fee asked of a size (Dash Core amount_tests.cpp:23-59@v24.0.5),
// the relay size, and the defaults (policy/policy.h:37,49).
TEST(DashMinRelayFee, K1_CoreFeeForSizeVectorsAndDefaults)
{
    EXPECT_EQ(Mempool::min_relay_fee_for_vsize(0, 0), 0);
    EXPECT_EQ(Mempool::min_relay_fee_for_vsize(0, 100'000), 0);
    const std::pair<uint64_t, int64_t> at1000[] = {
        {0, 0}, {1, 1}, {121, 121}, {999, 999}, {1000, 1000}, {9000, 9000}};
    for (const auto& [n, fee] : at1000)
        EXPECT_EQ(Mempool::min_relay_fee_for_vsize(1000, n), fee) << "1000 duff/kB, " << n << " bytes";
    const std::pair<uint64_t, int64_t> at123[] = {
        {0, 0}, {8, 1}, {9, 2}, {121, 15}, {122, 16}, {999, 123}, {1000, 123}, {9000, 1107}};
    for (const auto& [n, fee] : at123)
        EXPECT_EQ(Mempool::min_relay_fee_for_vsize(123, n), fee) << "123 duff/kB, " << n << " bytes";

    EXPECT_EQ(Mempool::DEFAULT_MIN_RELAY_TX_FEE, 1000);
    EXPECT_EQ(Mempool::DEFAULT_BYTES_PER_SIGOP, 20u);
    EXPECT_EQ(Mempool::policy_vsize(250, 12), 250u) << "240 sigop bytes < 250 serialized";
    EXPECT_EQ(Mempool::policy_vsize(250, 13), 260u) << "260 sigop bytes > 250 serialized";

    Mempool unarmed;
    EXPECT_EQ(unarmed.min_relay_tx_fee(), 0) << "off until the node arms it";
}

// K2: exactly at the minimum is admitted, 1 duff below is refused.
TEST(DashMinRelayFee, K2_ExactlyAtTheMinimumAdmittedOneDuffBelowRefused)
{
    Armed a;
    const uint256 c1 = a.fund(1, 100'000);
    const uint256 c2 = a.fund(2, 100'000);
    const uint32_t n = ser_size(spend(c1, 0, 1, 1));
    ASSERT_GT(n, 20u) << "one sigop counts 20 bytes, less than the tx";

    auto below = spend(c2, 0, 100'000 - (n - 1), 2);
    auto at = spend(c1, 0, 100'000 - n, 1);
    ASSERT_EQ(ser_size(below), n);
    ASSERT_EQ(ser_size(at), n);

    EXPECT_FALSE(a.mp.add_tx(below)) << "min relay fee not met: " << n - 1 << " < " << n;
    EXPECT_FALSE(a.mp.contains(dash_txid(below)));
    EXPECT_EQ(a.mp.min_relay_fee_refusals(), 1u);

    EXPECT_TRUE(a.mp.add_tx(at));
    const auto e = a.mp.get_entry(dash_txid(at));
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->fee, n);
    EXPECT_EQ(e->sigops, 1u);
    EXPECT_EQ(a.mp.min_relay_fee_refusals(), 1u);
}

// K3: the fee asked is rounded up (policy/feerate.cpp:29).
TEST(DashMinRelayFee, K3_FeeForSizeRoundsUp)
{
    Armed a(123);
    const uint256 c1 = a.fund(3, 100'000);
    const uint256 c2 = a.fund(4, 100'000);
    const uint32_t n = ser_size(spend(c1, 0, 1, 3));
    const int64_t need = Mempool::min_relay_fee_for_vsize(123, n);
    ASSERT_NE((123 * static_cast<int64_t>(n)) % 1000, 0) << "the size must leave a fraction";
    ASSERT_EQ(need, (123 * static_cast<int64_t>(n)) / 1000 + 1);

    EXPECT_FALSE(a.mp.add_tx(spend(c2, 0, 100'000 - (need - 1), 4)));
    EXPECT_TRUE(a.mp.add_tx(spend(c1, 0, 100'000 - need, 3)));
}

// K4: Dash Core mining_prioritisetransaction.py:207-222@v24.0.5. A free tx is
// refused; with a priority delta of the relay fee of 1000 bytes it is
// admitted. The delta here is recorded through the DSTX path (add_dstx), the
// one delta store; Core records the DSTX delta before admission too
// (net_processing.cpp:3716 before :4959).
TEST(DashMinRelayFee, K4_PriorityDeltaRecordedBeforeAdmissionCounts)
{
    Armed a;
    const uint256 c1 = a.fund(5, 100'000);
    auto free_tx = spend(c1, 0, 100'000, 5);
    ASSERT_LT(ser_size(free_tx), 1000u);
    EXPECT_FALSE(a.mp.add_tx(free_tx)) << "a free tx: min relay fee not met";
    EXPECT_TRUE(a.mp.add_dstx(free_tx, /*fee_delta=*/1000));
    const auto e = a.mp.get_entry(dash_txid(free_tx));
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->fee, 0u);
    EXPECT_EQ(e->modified_fee(), 1000u);

    // A delta one duff short of the relay size is not enough.
    const uint256 c2 = a.fund(6, 100'000);
    auto free2 = spend(c2, 0, 100'000, 6);
    EXPECT_FALSE(a.mp.add_dstx(free2, ser_size(free2) - 1));
    EXPECT_FALSE(a.mp.contains(dash_txid(free2)));

    // A verified CoinJoin broadcast tx pays nothing and carries +0.1 DASH.
    const uint256 c3 = a.fund(7, 100'000);
    auto mix = spend(c3, 0, 100'000, 7);
    EXPECT_TRUE(a.mp.add_dstx(mix));
}

// K5: Dash Core txpackage_tests.cpp:571-575@v24.0.5. The parent pays, the
// child pays nothing: the child is refused, the parent stays.
TEST(DashMinRelayFee, K5_ChildPayingNothingRefusedParentKept)
{
    Armed a;
    const uint256 c = a.fund(8, 1'000'000);
    auto parent = spend(c, 0, 900'000, 8);
    ASSERT_TRUE(a.mp.add_tx(parent));
    auto child = spend(dash_txid(parent), 0, 900'000, 9);
    EXPECT_FALSE(a.mp.add_tx(child)) << "priced from the in-pool parent at 0";
    EXPECT_TRUE(a.mp.contains(dash_txid(parent)));
    EXPECT_FALSE(a.mp.contains(dash_txid(child)));
}

// K6: the relay size counts each legacy sigop as 20 bytes
// (kernel/mempool_entry.h:142-145, policy/policy.cpp:214-217): a bare
// multisig output is 20 sigops, 400 bytes.
TEST(DashMinRelayFee, K6_RelaySizeCountsLegacySigopsAt20BytesEach)
{
    Armed a;
    const uint256 c1 = a.fund(10, 100'000);
    const uint256 c2 = a.fund(11, 100'000);
    const uint32_t n = ser_size(spend(c1, 0, 1, 10, bare_multisig_spk()));
    ASSERT_LT(n, 400u);

    EXPECT_FALSE(a.mp.add_tx(spend(c1, 0, 100'000 - n, 10, bare_multisig_spk())))
        << "pays its serialized size, not its 400 relay bytes";
    EXPECT_FALSE(a.mp.add_tx(spend(c2, 0, 100'000 - 399, 11, bare_multisig_spk())));
    auto ok = spend(c2, 0, 100'000 - 400, 11, bare_multisig_spk());
    EXPECT_TRUE(a.mp.add_tx(ok));
    const auto e = a.mp.get_entry(dash_txid(ok));
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->sigops, 20u);
    EXPECT_EQ(Mempool::policy_vsize(e->base_size, e->sigops), 400u);
}

// K7: a P2SH input adds its redeem script's exact sigop count
// (consensus/tx_verify.cpp:132-161), read from the coin it spends: a UTXO
// coin and an in-pool parent's output alike. 16 + 1 sigops = 340 bytes.
TEST(DashMinRelayFee, K7_P2shRedeemScriptSigopsCount)
{
    Armed a;
    const uint256 c1 = a.fund(12, 100'000, p2sh_spk());
    const uint256 c2 = a.fund(13, 100'000, p2sh_spk());
    const auto via_p2sh = [](const uint256& prev, uint32_t index, int64_t in_value, int64_t fee,
                             uint32_t salt) {
        auto t = spend(prev, index, in_value - fee, salt);
        t.vin[0].scriptSig = script_of(p2sh_script_sig_16());
        return t;
    };
    ASSERT_LT(ser_size(via_p2sh(c1, 0, 100'000, 0, 12)), 340u);

    EXPECT_FALSE(a.mp.add_tx(via_p2sh(c1, 0, 100'000, 339, 12)));
    auto ok = via_p2sh(c2, 0, 100'000, 340, 13);
    EXPECT_TRUE(a.mp.add_tx(ok));
    const auto e = a.mp.get_entry(dash_txid(ok));
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->sigops, 17u);

    // The same through an in-pool parent with two P2SH outputs.
    const uint256 c3 = a.fund(14, 1'000'000);
    MutableTransaction parent = spend(c3, 0, 400'000, 14, p2sh_spk());
    parent.vout.push_back(out_to(400'000, p2sh_spk()));
    ASSERT_TRUE(a.mp.add_tx(parent));
    const uint256 pid = dash_txid(parent);
    EXPECT_FALSE(a.mp.add_tx(via_p2sh(pid, 0, 400'000, 339, 15)));
    EXPECT_TRUE(a.mp.add_tx(via_p2sh(pid, 1, 400'000, 340, 16)));
}

// K8: a locked tx below the minimum is refused like any other
// (validation.cpp:1068-1072 has no InstantSend exemption; Core waives only
// the rolling mempool minimum for a locked tx, :1079-1080). The lock stays.
TEST(DashMinRelayFee, K8_LockedTxBelowTheMinimumRefused)
{
    Armed a;
    const uint256 c1 = a.fund(17, 100'000);
    const uint256 c2 = a.fund(18, 100'000);
    const uint256 c3 = a.fund(19, 100'000);

    auto verified = spend(c1, 0, 100'000 - 10, 17);
    const uint256 vid = dash_txid(verified);
    const auto add = a.mp.add_verified_islock(vid, {{c1, 0u}});
    ASSERT_FALSE(add.refused);
    EXPECT_TRUE(add.tx_missing);
    EXPECT_FALSE(a.mp.add_tx(verified)) << "a verified lock does not waive the min relay fee";
    EXPECT_FALSE(a.mp.contains(vid));
    EXPECT_TRUE(a.mp.verified_islock_held(vid)) << "the lock is kept";
    EXPECT_TRUE(a.mp.locked_tx_missing(vid));

    auto relayed = spend(c2, 0, 100'000 - 10, 18);
    a.mp.add_islock(dash_txid(relayed), {{c2, 0u}});
    EXPECT_FALSE(a.mp.add_tx(relayed)) << "nor does a relay-lane lock";

    const uint32_t n = ser_size(verified);
    auto paying = spend(c3, 0, 100'000 - n, 19);
    ASSERT_FALSE(a.mp.add_verified_islock(dash_txid(paying), {{c3, 0u}}).refused);
    EXPECT_TRUE(a.mp.add_tx(paying)) << "a locked tx paying the minimum is admitted";
    EXPECT_EQ(a.mp.min_relay_fee_refusals(), 2u);
}

// K9: special txs. An MNHF signal is exempt by type (validation.cpp:
// 1066-1068), with or without inputs; its +0.1 DASH priority is applied after
// the fee floors (txmempool.cpp:690-691), so it is not what lets it in. Every
// other type pays like any tx: a type 6 quorum commitment, which Core refuses
// earlier (validation.cpp:866-869), pays nothing and is refused here; a type
// 9 asset unlock pays its payload fee (consensus/tx_verify.cpp:165-166).
TEST(DashMinRelayFee, K9_SpecialTxTypes)
{
    Armed a;

    // MNHF signal in the shape Dash Core's signer builds: no inputs or outputs.
    MutableTransaction sig;
    sig.version = 3;
    sig.type = 7;
    {
        dash::coin::vendor::MNHFTxPayload pl;
        pl.signal.versionBit = 13;
        ::PackStream ps;
        ps << pl;
        const auto sp = ps.get_span();
        const auto* d = reinterpret_cast<const unsigned char*>(sp.data());
        sig.extra_payload.assign(d, d + sp.size());
    }
    EXPECT_TRUE(a.mp.add_tx(sig)) << "MNHF signal: no fee, exempt";
    {
        const auto e = a.mp.get_entry(dash_txid(sig));
        ASSERT_TRUE(e.has_value());
        EXPECT_EQ(e->modified_fee(), Mempool::DSTX_FEE_DELTA) << "priority applied on entry";
    }

    // A type 7 with an input, priced at 0: still exempt by type.
    const uint256 c7 = a.fund(20, 100'000);
    MutableTransaction sig_in = spend(c7, 0, 100'000, 20);
    sig_in.version = 3;
    sig_in.type = 7;
    EXPECT_TRUE(a.mp.add_tx(sig_in));
    {
        const auto e = a.mp.get_entry(dash_txid(sig_in));
        ASSERT_TRUE(e.has_value());
        EXPECT_TRUE(e->fee_fold_proven);
        EXPECT_EQ(e->fee, 0u);
    }

    // Type 6 quorum commitment: no inputs or outputs, priced at 0.
    MutableTransaction qc;
    qc.version = 3;
    qc.type = 6;
    qc.extra_payload.assign(40, 0x01);
    EXPECT_FALSE(a.mp.add_tx(qc));
    EXPECT_FALSE(a.mp.contains(dash_txid(qc)));

    // Type 9 asset unlock: the payload fee against its relay size.
    const uint32_t n9 = ser_size(asset_unlock(1, 21));
    EXPECT_FALSE(a.mp.add_tx(asset_unlock(n9 - 1, 21)));
    auto unlock_ok = asset_unlock(n9, 21);
    EXPECT_TRUE(a.mp.add_tx(unlock_ok));
    {
        const auto e = a.mp.get_entry(dash_txid(unlock_ok));
        ASSERT_TRUE(e.has_value());
        EXPECT_EQ(e->fee, n9);
        EXPECT_EQ(e->sigops, 1u) << "its P2PKH output";
    }

    // Provider types 1-4 and 10-12 and the type 8 asset lock: priced from
    // their inputs and refused below the minimum like a plain tx.
    a.mp.set_v24_admission(true);
    uint32_t seed = 30;
    for (uint16_t type : {1, 2, 3, 4, 8, 10, 11, 12}) {
        const uint256 lo = a.fund(seed, 100'000);
        const uint256 hi = a.fund(seed + 1, 100'000);
        const auto typed = [type](MutableTransaction t) {
            t.version = 3;
            t.type = type;
            t.extra_payload.assign(4, 0x5a);
            return t;
        };
        const uint32_t n = ser_size(typed(spend(lo, 0, 1, seed)));
        EXPECT_FALSE(a.mp.add_tx(typed(spend(lo, 0, 100'000 - (n - 1), seed)))) << "type " << type;
        EXPECT_TRUE(a.mp.add_tx(typed(spend(hi, 0, 100'000 - n, seed + 1)))) << "type " << type;
        seed += 2;
    }
}

// K10: an entry whose fee is not proven makes no claim at admission: an
// input no source resolves, or the zero fee forced on an unpriceable DSTX.
TEST(DashMinRelayFee, K10_UnpricedEntryIsNotRefused)
{
    Armed a;
    auto unpriced = spend(seed_hash(50), 0, 1'000, 50);
    EXPECT_TRUE(a.mp.add_tx(unpriced));
    const auto e = a.mp.get_entry(dash_txid(unpriced));
    ASSERT_TRUE(e.has_value());
    EXPECT_FALSE(e->fee_fold_proven);

    auto dstx = spend(seed_hash(51), 0, 1'000, 51);
    EXPECT_TRUE(a.mp.add_dstx(dstx, /*fee_delta=*/0)) << "forced zero, no delta, no claim";
    EXPECT_EQ(a.mp.min_relay_fee_refusals(), 0u);
}

// K11: an entry admitted unpriced meets the floor once it is priced
// (recompute_unknown_fees) and leaves the pool when it fails it.
TEST(DashMinRelayFee, K11_PricedLaterMeetsTheMinimumThen)
{
    Armed a;
    const uint256 p1 = seed_hash(60);
    const uint256 p2 = seed_hash(61);
    auto low = spend(p1, 0, 100'000 - 10, 60);
    auto good = spend(p2, 0, 100'000 - 1'000, 61);
    ASSERT_TRUE(a.mp.add_tx(low));
    ASSERT_TRUE(a.mp.add_tx(good));

    a.utxo.add_coin(Outpoint(p1, 0), Coin(100'000, {}, 2, false));
    a.utxo.add_coin(Outpoint(p2, 0), Coin(100'000, {}, 2, false));
    EXPECT_EQ(a.mp.recompute_unknown_fees(&a.utxo), 1);
    EXPECT_FALSE(a.mp.contains(dash_txid(low)));
    EXPECT_TRUE(a.mp.contains(dash_txid(good)));
    EXPECT_EQ(a.mp.min_relay_fee_refusals(), 1u);

    auto [sel, fees] = a.mp.get_sorted_txs_with_fees(1u << 20);
    ASSERT_EQ(sel.size(), 1u);
    EXPECT_EQ(dash_txid(sel[0].tx), dash_txid(good));
    EXPECT_EQ(fees, 1'000u);
}

// K12: disarmed (rate 0, the library default) the rule is off.
TEST(DashMinRelayFee, K12_RateZeroAdmitsAFreeTx)
{
    Armed a(0);
    const uint256 c = a.fund(70, 100'000);
    EXPECT_TRUE(a.mp.add_tx(spend(c, 0, 100'000, 70)));
    EXPECT_EQ(a.mp.min_relay_fee_refusals(), 0u);
}

// K13: an operator inject pays nothing and is admitted on its priority delta
// (a delta recorded before admission counts, validation.cpp:1038-1040); the
// confirmed-inject re-add takes the same path (add_inject).
TEST(DashMinRelayFee, K13_ZeroFeeInjectAdmittedOnItsPriorityDelta)
{
    Armed a;
    a.mp.set_script_check([](const std::vector<uint8_t>&, uint32_t, const std::vector<uint8_t>&,
                             uint32_t) { return true; });
    const uint256 c1 = a.fund(80, 100'000);
    const uint256 c2 = a.fund(81, 100'000);
    EXPECT_FALSE(a.mp.add_tx(spend(c1, 0, 100'000, 80))) << "relayed, the same free tx is refused";
    auto inj = spend(c2, 0, 100'000, 81);
    EXPECT_EQ(a.mp.add_inject(inj), Mempool::InjectGate::Ok);
    const auto e = a.mp.get_entry(dash_txid(inj));
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->fee, 0u);
}

// K14: a refused tx is refused before anything is evicted to make room.
TEST(DashMinRelayFee, K14_RefusedTxEvictsNothing)
{
    UTXOViewCache utxo(nullptr);
    Mempool mp(/*max_bytes=*/100);
    mp.set_utxo(&utxo);
    mp.set_min_relay_tx_fee(Mempool::DEFAULT_MIN_RELAY_TX_FEE);
    const uint256 c1 = seed_hash(90);
    const uint256 c2 = seed_hash(91);
    utxo.add_coin(Outpoint(c1, 0), Coin(100'000, {}, 1, false));
    utxo.add_coin(Outpoint(c2, 0), Coin(100'000, {}, 1, false));
    auto first = spend(c1, 0, 100'000 - 500, 90);
    ASSERT_TRUE(mp.add_tx(first));
    EXPECT_FALSE(mp.add_tx(spend(c2, 0, 100'000 - 10, 91)));
    EXPECT_TRUE(mp.contains(dash_txid(first)));
}

// K15: a locked tx refused at admission is not asked for again in a loop.
// The client releases the ask when the body arrives (before admission), and
// only a new lock or a chain switch asks again.
TEST(DashMinRelayFee, K15_RefusedLockedTxIsNotAskedForAgain)
{
    Armed a;
    const uint256 c = a.fund(95, 100'000);
    auto below = spend(c, 0, 100'000 - 10, 95);
    const uint256 id = dash_txid(below);
    ASSERT_TRUE(a.mp.add_verified_islock(id, {{c, 0u}}).tx_missing);

    dash::coin::LockedTxRequester req;
    ASSERT_TRUE(req.want(id, "peerA", 1000));
    const std::vector<std::string> peers{"peerA", "peerB"};
    const auto wanted = [&a](const uint256& t) { return a.mp.locked_tx_missing(t); };
    ASSERT_EQ(req.tick(1000, peers, wanted).size(), 1u);

    EXPECT_TRUE(req.on_tx(id));
    EXPECT_FALSE(a.mp.add_tx(below));
    ASSERT_TRUE(a.mp.locked_tx_missing(id)) << "still locked, still not in the pool";

    size_t asks = 0;
    for (int64_t t = 1000; t <= 1000 + 24 * 3600; t += 30) asks += req.tick(t, peers, wanted).size();
    EXPECT_EQ(asks, 0u);
    EXPECT_EQ(req.tracked(), 0u);
    EXPECT_EQ(req.counters().asked, 1u);
}

// K16: the P2SH count reads the coin from whichever source prices the input:
// the live fold (set_fold_coin_lookup) and the fee fold (set_fee_coin_lookup)
// too, not only the UTXO view and in-pool parents (K7).
TEST(DashMinRelayFee, K16_P2shCountFromTheFoldSources)
{
    const uint256 prev = seed_hash(99);
    const auto fold_coin = [prev](const Outpoint& op, Coin& out) -> bool {
        if (op.txid != prev || op.index > 1) return false;
        out = Coin(100'000, script_of(p2sh_spk()), 1, false);
        return true;
    };
    const auto via_p2sh = [prev](uint32_t index, int64_t fee, uint32_t salt) {
        auto t = spend(prev, index, 100'000 - fee, salt);
        t.vin[0].scriptSig = script_of(p2sh_script_sig_16());
        return t;
    };
    for (int source = 0; source < 2; ++source) {
        Armed a;
        if (source == 0) a.mp.set_fold_coin_lookup(fold_coin);
        else a.mp.set_fee_coin_lookup(fold_coin);
        EXPECT_FALSE(a.mp.add_tx(via_p2sh(0, 339, 100))) << "source " << source;
        auto ok = via_p2sh(1, 340, 101);
        EXPECT_TRUE(a.mp.add_tx(ok)) << "source " << source;
        const auto e = a.mp.get_entry(dash_txid(ok));
        ASSERT_TRUE(e.has_value());
        EXPECT_TRUE(e->fee_fold_proven);
        EXPECT_EQ(e->sigops, 17u) << "source " << source;
    }
}

// ── Startup wiring: c2pool-dash arms both admission floors ─────────────────
//
// The library defaults are 0 (off), so the two startup lines in run_node are
// the only place that arms the min relay fee and the dust relay fee on a
// running node. Without them every KAT above still passes; this pin does not.
// Revert-red arms:
//   the set_min_relay_tx_fee line is dropped  -> red
//   the set_dust_relay_fee line is dropped    -> red
TEST(DashAdmissionFloorsWiring, MainDashArmsTheMinRelayFeeAndTheDustFee) {
    std::ifstream in(DASH_MAIN_SRC);
    ASSERT_TRUE(in.good()) << "cannot open " << DASH_MAIN_SRC;
    std::stringstream buf;
    buf << in.rdbuf();
    std::string code;   // the source with // comments removed
    std::istringstream lines(buf.str());
    for (std::string line; std::getline(lines, line);) {
        const auto c = line.find("//");
        code += (c == std::string::npos ? line : line.substr(0, c)) + "\n";
    }
    const auto run = code.find("int run_node(");
    ASSERT_NE(run, std::string::npos) << "run_node is gone";

    const std::string fee_arm =
        "node_coin_state.mempool().set_min_relay_tx_fee("
        "dash::coin::Mempool::DEFAULT_MIN_RELAY_TX_FEE);";
    const std::string dust_arm =
        "node_coin_state.mempool().set_dust_relay_fee("
        "dash::coin::Mempool::DUST_RELAY_TX_FEE);";
    EXPECT_NE(code.find(fee_arm, run), std::string::npos)
        << "run_node must arm the min relay fee at startup";
    EXPECT_NE(code.find(dust_arm, run), std::string::npos)
        << "run_node must arm the dust relay fee at startup";

    // Off by default in the library; Dash Core's values when armed.
    Mempool mp;
    EXPECT_EQ(mp.min_relay_tx_fee(), 0);
    EXPECT_EQ(mp.dust_relay_fee(), 0);
    EXPECT_EQ(Mempool::DEFAULT_MIN_RELAY_TX_FEE, 1000);
    EXPECT_EQ(Mempool::DUST_RELAY_TX_FEE, 3000);
}
