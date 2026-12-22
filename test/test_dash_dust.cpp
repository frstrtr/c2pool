// SPDX-License-Identifier: AGPL-3.0-or-later
/// The dust rule at embedded DASH mempool admission, against Dash Core
/// v24.0.5.
///
/// Core refuses a tx with an output whose value is below its dust threshold
/// (policy/policy.cpp:47-50, :139-141; called at validation.cpp:877-879). The
/// threshold is the fee at -dustrelayfee (3000 duffs per 1000 bytes by
/// default, policy/policy.h:47) for the serialized output plus the 148 bytes
/// of the input that would spend it, rounded up (policy/policy.cpp:29-45,
/// policy/feerate.cpp:23-37): 546 duffs for P2PKH, 540 for P2SH. An
/// unspendable output (OP_RETURN first, or a script longer than 10000 bytes,
/// script/script.h:33,534-537) has threshold 0. The one output skipped is the
/// shared-collateral template at the declared collateral index of a shared
/// ProRegTx (policy/policy.cpp:118-129). No tx type and no InstantSend lock is
/// exempt. The check reads no input, and Core applies it to the txs it puts
/// back from disconnected blocks too (validation.cpp:450-452 does not skip it).
///
/// KATs ported from Core: D1 and D2 from transaction_tests.cpp:413-421 (546,
/// 545 is dust) and :442-450 (rate 3702: 674, 673 is dust). The rest pin the
/// per-type sizes, the boundaries, OP_RETURN, a locked tx, the special tx
/// types, the shared-collateral skip, an unpriced tx, the inject path and the
/// readmission after a rewind.

#include <gtest/gtest.h>

#include <impl/dash/coin/utxo_adapter.hpp>
#include <impl/dash/coin/mempool.hpp>

#include <core/uint256.hpp>
#include <core/coin/utxo_view_cache.hpp>

#include <cstdint>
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
    t.locktime = 0x64000000u ^ seed;
    auto ps = ::pack(t);
    return ::Hash(ps.get_span());
}

OPScript script_of(const Bytes& b) { return OPScript(b.data(), b.data() + b.size()); }

Bytes p2pkh_spk()   // 25 bytes
{
    Bytes s{0x76, 0xa9, 0x14};
    s.insert(s.end(), 20, 0x11);
    s.push_back(0x88);
    s.push_back(0xac);
    return s;
}

Bytes p2sh_spk()    // 23 bytes
{
    Bytes s{0xa9, 0x14};
    s.insert(s.end(), 20, 0x22);
    s.push_back(0x87);
    return s;
}

Bytes p2pk_spk()    // 35 bytes: a compressed key
{
    Bytes s{0x21, 0x02};
    s.insert(s.end(), 32, 0x33);
    s.push_back(0xac);
    return s;
}

Bytes bare_multisig_spk()   // 1-of-3, 105 bytes
{
    Bytes s{0x51};
    for (int i = 0; i < 3; ++i) {
        s.push_back(0x21);
        s.push_back(0x02);
        s.insert(s.end(), 32, static_cast<unsigned char>(0x40 + i));
    }
    s.push_back(0x53);
    s.push_back(0xae);
    return s;
}

Bytes op_return_spk(size_t data_len)
{
    Bytes s{0x6a};
    if (data_len > 0) {
        s.push_back(static_cast<unsigned char>(data_len));   // a direct push, data_len <= 75
        s.insert(s.end(), data_len, 0x5d);
    }
    return s;
}

const Bytes kTemplate{0x04, 'D', 'S', 'H', 'C', 0x75, 0x51};

TxOut out_to(int64_t value, const Bytes& spk)
{
    TxOut o;
    o.value = value;
    o.scriptPubKey = script_of(spk);
    return o;
}

MutableTransaction spend(const uint256& prev, int64_t out_value, uint32_t salt,
                         const Bytes& out_spk = p2pkh_spk())
{
    MutableTransaction tx;
    tx.version = 1;
    tx.type = 0;
    tx.locktime = salt;
    TxIn in;
    in.prevout.hash = prev;
    in.prevout.index = 0;
    in.sequence = 0xffffffffu;
    tx.vin.push_back(in);
    tx.vout.push_back(out_to(out_value, out_spk));
    return tx;
}

// A pool in c2pool-dash's posture: a UTXO view, the min relay fee and the
// dust rule armed. Every tx below pays far above the min relay fee.
struct Armed {
    UTXOViewCache utxo{nullptr};
    Mempool mp;
    explicit Armed(int64_t dust_rate = Mempool::DUST_RELAY_TX_FEE)
    {
        mp.set_utxo(&utxo);
        mp.set_min_relay_tx_fee(Mempool::DEFAULT_MIN_RELAY_TX_FEE);
        mp.set_dust_relay_fee(dust_rate);
    }
    uint256 fund(uint32_t seed, int64_t value = 100'000)
    {
        const uint256 h = seed_hash(seed);
        utxo.add_coin(Outpoint(h, 0), Coin(value, script_of(p2pkh_spk()), 1, false));
        return h;
    }
    void arm_script_check()
    {
        mp.set_script_check([](const std::vector<uint8_t>&, uint32_t, const std::vector<uint8_t>&,
                               uint32_t) { return true; });
    }
};

Bytes unhex(const std::string& h)
{
    Bytes out;
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(static_cast<unsigned char>(std::stoi(h.substr(i, 2), nullptr, 16)));
    return out;
}

// A shared ProRegTx payload (internal collateral at index 0, three shares):
// the synthetic Dash Core v24.0.0 vector kSyn_proreg_shared of
// test/dash_v24_s2_vectors.inc.
const char* kSharedRegPayload =
    "030000000000000000000000000000000000000000000000000000000000000000000000000000000000010100010101"
    "0401020304270f0000000000000000000000000000000000000000a1fc56c400756e2f053ea015d7a61606f668a10f5e"
    "e0808f86df9443778021b802174b1d9cdb0cde3c3a4fe5803d02b5bac1c8cfd6dde4ebf2f900070e151c232a31383ff4"
    "01000300902f50090000001976a9140f161d242b323940474e555c636a71787f868d9488ac00ff060d141b222930373e"
    "454c535a61686f767d84009e2926080000001976a9142e353c434a51585f666d747b828990979ea5acb388ac17a9140e"
    "151c232a31383f464d545b626970777e858c93871e252c333a41484f565d646b727980878e959ca300ba1dd205000000"
    "17a9144d545b626970777e858c939aa1a8afb6bdc4cbd2871976a9142d343b424950575e656c737a81888f969da4abb2"
    "88ac3d444b525960676e757c838a91989fa6adb4bbc2dfe6edf4fb020910171e252c333a41484f565d646b727980878e"
    "959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989ffe050c131a21282f36"
    "3d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f86"
    "8d949ba2a9b0b7be1d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e"
    "353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dd4035030000ca9a3b00000000d9e0e7eef5fc030a11181f"
    "262d343b424950575e656c737a81888f969da4abb200";

MutableTransaction typed(MutableTransaction t, uint16_t type, const Bytes& payload)
{
    t.version = 3;
    t.type = type;
    t.extra_payload = payload;
    return t;
}

} // namespace

// D1: the threshold of each output type (policy/policy.cpp:29-45@v24.0.5),
// Core's vectors first (transaction_tests.cpp:413-415, :442-444).
TEST(DashDust, D1_ThresholdPerOutputType)
{
    constexpr int64_t R = Mempool::DUST_RELAY_TX_FEE;
    EXPECT_EQ(R, 3000);
    EXPECT_EQ(Mempool::dust_threshold(p2pkh_spk(), R), 546) << "Core: 182 bytes at 3000";
    EXPECT_EQ(Mempool::dust_threshold(p2pkh_spk(), 3702), 674) << "Core: 182 * 3.702, rounded up";
    EXPECT_EQ(Mempool::dust_threshold(p2sh_spk(), R), 540) << "(8+1+23+148) * 3";
    EXPECT_EQ(Mempool::dust_threshold(p2pk_spk(), R), 576) << "(8+1+35+148) * 3";
    EXPECT_EQ(Mempool::dust_threshold(bare_multisig_spk(), R), 786) << "(8+1+105+148) * 3";
    EXPECT_EQ(Mempool::dust_threshold(kTemplate, R), 492) << "(8+1+7+148) * 3";
    EXPECT_EQ(Mempool::dust_threshold({}, R), 471) << "an empty script: (8+1+0+148) * 3";
    // The compact-size length: 1 byte below 253, 3 bytes from 253.
    EXPECT_EQ(Mempool::dust_threshold(Bytes(252, 0x00), R), 1227) << "(8+1+252+148) * 3";
    EXPECT_EQ(Mempool::dust_threshold(Bytes(253, 0x00), R), 1236) << "(8+3+253+148) * 3";
    // Unspendable: OP_RETURN first, whatever follows, or longer than 10000 bytes.
    EXPECT_EQ(Mempool::dust_threshold(op_return_spk(0), R), 0);
    EXPECT_EQ(Mempool::dust_threshold(op_return_spk(75), R), 0);
    EXPECT_EQ(Mempool::dust_threshold({0x6a, 0xac}, R), 0) << "not push-only after OP_RETURN";
    EXPECT_EQ(Mempool::MAX_SCRIPT_SIZE, 10000u);
    EXPECT_EQ(Mempool::dust_threshold(Bytes(10000, 0x00), R), 30477) << "(8+3+10000+148) * 3";
    EXPECT_EQ(Mempool::dust_threshold(Bytes(10001, 0x00), R), 0);
    // Rate 0 (-dustrelayfee=0): nothing is dust. Off until the node arms it.
    EXPECT_EQ(Mempool::dust_threshold(p2pkh_spk(), 0), 0);
    Mempool unarmed;
    EXPECT_EQ(unarmed.dust_relay_fee(), 0);
}

// D2: exactly at the threshold is admitted, 1 duff below is refused: P2PKH,
// P2SH, and Core's odd rate (transaction_tests.cpp:416-421, :445-450).
TEST(DashDust, D2_ExactlyAtTheThresholdAdmittedOneDuffBelowRefused)
{
    struct Case { Bytes spk; int64_t rate; int64_t thr; const char* what; };
    const Case cases[] = {
        {p2pkh_spk(), 3000, 546, "P2PKH"},
        {p2sh_spk(), 3000, 540, "P2SH"},
        {p2pkh_spk(), 3702, 674, "P2PKH at 3702"},
    };
    uint32_t seed = 1;
    for (const auto& c : cases) {
        Armed a(c.rate);
        const uint256 lo = a.fund(seed), hi = a.fund(seed + 1);
        auto below = spend(lo, c.thr - 1, seed, c.spk);
        EXPECT_FALSE(a.mp.add_tx(below)) << c.what;
        EXPECT_FALSE(a.mp.contains(dash_txid(below))) << c.what;
        EXPECT_TRUE(a.mp.add_tx(spend(hi, c.thr, seed + 1, c.spk))) << c.what;
        EXPECT_EQ(a.mp.dust_refusals(), 1u) << c.what;
        seed += 2;
    }

    // Every output is checked: a dust change output after a large payment.
    Armed a;
    auto two = spend(a.fund(9), 50'000, 9);
    two.vout.push_back(out_to(545, p2pkh_spk()));
    EXPECT_FALSE(a.mp.add_tx(two));
    two.vout[1].value = 546;
    EXPECT_TRUE(a.mp.add_tx(two));
}

// D3: an OP_RETURN output of value 0 is never dust (threshold 0); a 0-value
// spendable output is.
TEST(DashDust, D3_OpReturnWithZeroValueAdmitted)
{
    Armed a;
    auto data = spend(a.fund(20), 50'000, 20);
    data.vout.push_back(out_to(0, op_return_spk(40)));
    EXPECT_TRUE(a.mp.add_tx(data));

    auto bare = spend(a.fund(21), 0, 21, op_return_spk(0));
    bare.vout.push_back(out_to(50'000, p2pkh_spk()));
    EXPECT_TRUE(a.mp.add_tx(bare)) << "a bare OP_RETURN, value 0, first";

    auto zero = spend(a.fund(22), 50'000, 22);
    zero.vout.push_back(out_to(0, p2pkh_spk()));
    EXPECT_FALSE(a.mp.add_tx(zero)) << "control: a 0-value P2PKH output is dust";
    EXPECT_EQ(a.mp.dust_refusals(), 1u);
}

// D4: an InstantSend lock does not exempt a tx from the dust rule: Core's
// standardness check has no lock exemption (policy/policy.cpp:76-152).
TEST(DashDust, D4_LockedTxBelowDustRefused)
{
    Armed a;
    const uint256 c1 = a.fund(30), c2 = a.fund(31), c3 = a.fund(32);

    auto verified = spend(c1, 545, 30);
    const uint256 vid = dash_txid(verified);
    const auto add = a.mp.add_verified_islock(vid, {{c1, 0u}});
    ASSERT_FALSE(add.refused);
    EXPECT_TRUE(add.tx_missing);
    EXPECT_FALSE(a.mp.add_tx(verified)) << "a verified lock does not waive the dust rule";
    EXPECT_FALSE(a.mp.contains(vid));
    EXPECT_TRUE(a.mp.verified_islock_held(vid)) << "the lock is kept";
    EXPECT_TRUE(a.mp.locked_tx_missing(vid));

    auto relayed = spend(c2, 545, 31);
    a.mp.add_islock(dash_txid(relayed), {{c2, 0u}});
    EXPECT_FALSE(a.mp.add_tx(relayed)) << "nor does a relay-lane lock";

    auto at = spend(c3, 546, 32);
    ASSERT_FALSE(a.mp.add_verified_islock(dash_txid(at), {{c3, 0u}}).refused);
    EXPECT_TRUE(a.mp.add_tx(at)) << "a locked tx at the threshold is admitted";
    EXPECT_EQ(a.mp.dust_refusals(), 2u);
}

// D5: no tx type is exempt. Provider types 1-4 and 10-12, the type 8 asset
// lock, the type 7 MNHF signal (exempt from the min relay fee, not from
// this), and the type 9 asset unlock (no inputs).
TEST(DashDust, D5_SpecialTxTypesHaveNoExemption)
{
    Armed a;
    a.mp.set_v24_admission(true);
    uint32_t seed = 40;
    for (uint16_t type : {1, 2, 3, 4, 8, 10, 11, 12}) {
        const uint256 lo = a.fund(seed), hi = a.fund(seed + 1);
        const Bytes pl(4, 0x5a);
        EXPECT_FALSE(a.mp.add_tx(typed(spend(lo, 545, seed), type, pl))) << "type " << type;
        EXPECT_TRUE(a.mp.add_tx(typed(spend(hi, 546, seed + 1), type, pl))) << "type " << type;
        seed += 2;
    }

    MutableTransaction sig_lo = spend(a.fund(60), 545, 60);
    sig_lo.version = 3;
    sig_lo.type = 7;
    EXPECT_FALSE(a.mp.add_tx(sig_lo)) << "type 7";
    MutableTransaction sig_hi = spend(a.fund(61), 546, 61);
    sig_hi.version = 3;
    sig_hi.type = 7;
    EXPECT_TRUE(a.mp.add_tx(sig_hi)) << "type 7";

    const auto unlock = [](int64_t out_value, uint32_t salt) {
        dash::coin::vendor::CAssetUnlockPayload pl;
        pl.index = salt;
        pl.fee = 10'000;
        pl.requestedHeight = 1000 + salt;
        MutableTransaction tx;
        tx.version = 3;
        tx.type = dash::coin::vendor::CAssetUnlockPayload::SPECIALTX_TYPE;
        tx.vout.push_back(out_to(out_value, p2pkh_spk()));
        auto ps = ::pack(pl);
        const auto sp = ps.get_span();
        const auto* d = reinterpret_cast<const unsigned char*>(sp.data());
        tx.extra_payload.assign(d, d + sp.size());
        return tx;
    };
    EXPECT_FALSE(a.mp.add_tx(unlock(545, 62))) << "type 9";
    EXPECT_TRUE(a.mp.add_tx(unlock(546, 63))) << "type 9";
    EXPECT_EQ(a.mp.dust_refusals(), 10u);
}

// D6: the one output Core skips (policy/policy.cpp:118-129): the shared-
// collateral template at the declared collateral index of a shared ProRegTx
// with internal collateral. The template anywhere else, in another tx type,
// or under a payload that is not a shared registration is checked.
TEST(DashDust, D6_SharedCollateralTemplateAtTheDeclaredIndexIsSkipped)
{
    const Bytes shared = unhex(kSharedRegPayload);
    {
        dash::coin::vendor::CProRegTx p;
        ASSERT_TRUE(dash::coin::vendor::decode_special_payload(shared, p));
        ASSERT_TRUE(p.IsShared());
        ASSERT_TRUE(p.collateralOutpoint.hash.IsNull());
        ASSERT_EQ(p.collateralOutpoint.index, 0u);
    }
    // Each case in its own pool: the same payload twice would be a provider
    // conflict, refused for that instead.
    const auto admitted = [](const MutableTransaction& tx, uint32_t seed) {
        Armed a;
        a.mp.set_v24_admission(true);
        MutableTransaction t = tx;
        t.vin[0].prevout.hash = a.fund(seed);
        const bool ok = a.mp.add_tx(t);
        EXPECT_EQ(a.mp.dust_refusals(), ok ? 0u : 1u) << "refused for dust, if refused";
        return ok;
    };
    EXPECT_TRUE(admitted(typed(spend({}, 100, 70, kTemplate), 1, shared), 70))
        << "the declared collateral output is skipped";

    auto at1 = spend({}, 50'000, 71);
    at1.vout.push_back(out_to(100, kTemplate));
    EXPECT_FALSE(admitted(typed(at1, 1, shared), 71)) << "the template at an undeclared index";

    EXPECT_FALSE(admitted(spend({}, 100, 72, kTemplate), 72)) << "a type 0 tx paying the template";

    EXPECT_FALSE(admitted(typed(spend({}, 100, 73, kTemplate), 1, Bytes(4, 0x5a)), 73))
        << "a type 1 payload that is not a shared registration";

    EXPECT_FALSE(admitted(typed(spend({}, 100, 74), 1, shared), 74)) << "only the template script is skipped";

    EXPECT_FALSE(admitted(typed(spend({}, 100, 75, kTemplate), 2, shared), 75))
        << "the shared payload under another special type";

    // The same registration, not shared (no shares), and shared with an
    // external collateral hash: both decode, neither is skipped.
    dash::coin::vendor::CProRegTx p;
    ASSERT_TRUE(dash::coin::vendor::decode_special_payload(shared, p));
    auto solo = p;
    solo.shares.clear();
    solo.vchJoinSigs.clear();
    const Bytes solo_pl = dash::coin::vendor::serialize_special_payload(solo);
    auto ext = p;
    ext.collateralOutpoint.hash = seed_hash(99);
    const Bytes ext_pl = dash::coin::vendor::serialize_special_payload(ext);
    {
        dash::coin::vendor::CProRegTx q;
        ASSERT_TRUE(dash::coin::vendor::decode_special_payload(solo_pl, q));
        ASSERT_FALSE(q.IsShared());
        ASSERT_TRUE(q.collateralOutpoint.hash.IsNull());
        ASSERT_EQ(q.collateralOutpoint.index, 0u);
        ASSERT_TRUE(dash::coin::vendor::decode_special_payload(ext_pl, q));
        ASSERT_TRUE(q.IsShared());
        ASSERT_FALSE(q.collateralOutpoint.hash.IsNull());
        ASSERT_EQ(q.collateralOutpoint.index, 0u);
    }
    EXPECT_FALSE(admitted(typed(spend({}, 100, 76, kTemplate), 1, solo_pl), 76)) << "not shared";
    EXPECT_FALSE(admitted(typed(spend({}, 100, 77, kTemplate), 1, ext_pl), 77)) << "external collateral";
}

// D7: the rule reads no input, so a tx this pool cannot price is checked too
// (Core checks it before it looks up any coin, validation.cpp:877 vs :974-990).
TEST(DashDust, D7_UnpricedTxIsCheckedToo)
{
    Armed a;
    const uint256 nowhere = seed_hash(80);
    EXPECT_FALSE(a.mp.add_tx(spend(nowhere, 545, 80)));
    auto at = spend(nowhere, 546, 81);
    ASSERT_TRUE(a.mp.add_tx(at));
    const auto e = a.mp.get_entry(dash_txid(at));
    ASSERT_TRUE(e.has_value());
    EXPECT_FALSE(e->fee_known) << "admitted unpriced";
    EXPECT_EQ(a.mp.dust_refusals(), 1u);
}

// D8: an inject is refused by name (inject-dust), and the dry run says so.
TEST(DashDust, D8_InjectRefusedByName)
{
    Armed a;
    a.arm_script_check();
    auto dust = spend(a.fund(90), 545, 90);
    EXPECT_EQ(a.mp.validate_inject(dust).gate, Mempool::InjectGate::Dust);
    EXPECT_EQ(a.mp.add_inject(dust), Mempool::InjectGate::Dust);
    EXPECT_STREQ(Mempool::inject_gate_name(Mempool::InjectGate::Dust), "inject-dust");
    EXPECT_FALSE(a.mp.contains(dash_txid(dust)));
    EXPECT_EQ(a.mp.add_inject(spend(a.fund(91), 546, 91)), Mempool::InjectGate::Ok);
}

// D9: a confirmed inject a rewind puts back meets the dust rule again, as
// Core's readmission of disconnected-block txs does (validation.cpp:450-452
// runs the full admission; only the fee limits are bypassed).
TEST(DashDust, D9_ReadmissionAfterARewindIsChecked)
{
    Armed a(/*dust_rate=*/0);
    a.arm_script_check();
    auto inj = spend(a.fund(95), 545, 95);
    ASSERT_EQ(a.mp.add_inject(inj), Mempool::InjectGate::Ok) << "dust rule off";
    dash::coin::BlockType b;
    b.m_txs.push_back(inj);
    a.mp.remember_confirmed_injects(b, 100);
    a.mp.remove_for_block(b);
    ASSERT_EQ(a.mp.confirmed_injects_kept(), 1u);

    a.mp.set_dust_relay_fee(Mempool::DUST_RELAY_TX_FEE);
    const auto r = a.mp.readmit_disconnected_injects(100);
    EXPECT_TRUE(r.readmitted.empty());
    ASSERT_EQ(r.refused.size(), 1u);
    EXPECT_EQ(r.refused[0].first, dash_txid(inj));
    EXPECT_EQ(r.refused[0].second, Mempool::InjectGate::Dust);
    EXPECT_FALSE(a.mp.contains(dash_txid(inj)));
}
