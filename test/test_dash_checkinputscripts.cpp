// SPDX-License-Identifier: AGPL-3.0-or-later
// PR-C4 — consensus-exact CheckInputScripts over the C1 fold view.
//
// Proves the reward-safety belt the dashd-cut tx-serving path needs: a served
// mempool tx whose scriptSig does NOT satisfy the referenced coin's
// scriptPubKey is EXCLUDED from the template (fail-closed), while a valid one is
// selected, and with the check OFF selection is byte-identical to master.
//
// The verifier under test is dashcore's OWN VerifyScript (dash_scriptcheck.so,
// the interpreter vendored byte-for-byte under coin/vendor/dashscript/), driven
// through the pure-C c2pool_dash_* API. The KAT signs a real P2PKH spend with
// the linked secp256k1 so the full EvalScript + legacy SignatureHash + ECDSA
// path is exercised end to end -- no hand-rolled fixture that could pass a
// broken interpreter.
//
// Folded into the test_dash_mempool executable (build.yml allowlisted) so it is
// always built and run -- never a NOT_BUILT sentinel.

#include <gtest/gtest.h>

#include <impl/dash/coin/mempool.hpp>
#include <impl/dash/coin/vendor/dashscript/c2pool_scriptcheck.h>

#include <core/uint256.hpp>
#include <core/coin/utxo_view_cache.hpp>

#include <secp256k1.h>

#include <btclibs/crypto/sha256.h>   // S2 A8: the independent sighash

#include <cstdint>
#include <cstring>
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
// OPScript lives in the global namespace (src/core/opscript.hpp).

namespace {

constexpr uint32_t kDashScriptFlagsAll =
    C2POOL_DASH_SCRIPT_VERIFY_P2SH | C2POOL_DASH_SCRIPT_VERIFY_DERSIG |
    C2POOL_DASH_SCRIPT_VERIFY_NULLDUMMY | C2POOL_DASH_SCRIPT_VERIFY_CLTV |
    C2POOL_DASH_SCRIPT_VERIFY_CSV;

std::vector<uint8_t> ser(const MutableTransaction& tx) {
    auto ps = ::pack(tx);
    auto sp = ps.get_span();
    const auto* b = reinterpret_cast<const uint8_t*>(sp.data());
    return std::vector<uint8_t>(b, b + sp.size());
}

OPScript to_script(const std::vector<uint8_t>& v) {
    return OPScript(v.data(), v.data() + v.size());
}

// One deterministic P2PKH keypair + scriptPubKey.
struct Key {
    secp256k1_context* ctx;
    uint8_t seckey[32];
    uint8_t pub[33];
    size_t publen = 33;
    std::vector<uint8_t> spk;   // OP_DUP OP_HASH160 <h160> OP_EQUALVERIFY OP_CHECKSIG

    Key(uint8_t seed) {
        ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN);
        std::memset(seckey, seed, 32);
        secp256k1_pubkey p;
        EXPECT_EQ(secp256k1_ec_pubkey_create(ctx, &p, seckey), 1);
        secp256k1_ec_pubkey_serialize(ctx, pub, &publen, &p, SECP256K1_EC_COMPRESSED);
        uint8_t h160[20];
        c2pool_dash_hash160(pub, (unsigned)publen, h160);
        spk = {0x76, 0xa9, 0x14};
        spk.insert(spk.end(), h160, h160 + 20);
        spk.push_back(0x88);
        spk.push_back(0xac);
    }
    ~Key() { secp256k1_context_destroy(ctx); }

    // scriptSig = <DER sig || SIGHASH_ALL> <pubkey>
    std::vector<uint8_t> sign_scriptsig(const std::vector<uint8_t>& sighash32) const {
        secp256k1_ecdsa_signature sig;
        EXPECT_EQ(secp256k1_ecdsa_sign(ctx, &sig, sighash32.data(), seckey, nullptr, nullptr), 1);
        uint8_t der[72]; size_t derlen = 72;
        secp256k1_ecdsa_signature_serialize_der(ctx, der, &derlen, &sig);
        std::vector<uint8_t> ss;
        ss.push_back((uint8_t)(derlen + 1));
        ss.insert(ss.end(), der, der + derlen);
        ss.push_back(0x01);                       // SIGHASH_ALL
        ss.push_back((uint8_t)publen);
        ss.insert(ss.end(), pub, pub + publen);
        return ss;
    }
};

// Build a signed 1-in 1-out P2PKH spend of (prev:0). Coin value = out+fee.
MutableTransaction make_signed_spend(const Key& k, const uint256& prev,
                                     int64_t out_value) {
    MutableTransaction tx;
    tx.version = 1; tx.type = 0; tx.locktime = 0;
    TxIn in; in.prevout.hash = prev; in.prevout.index = 0; in.sequence = 0xffffffffu;
    in.scriptSig = to_script(k.spk);   // scriptCode for the legacy sighash
    tx.vin.push_back(in);
    TxOut out; out.value = out_value; tx.vout.push_back(out);

    auto unsigned_bytes = ser(tx);
    uint8_t sighash[32];
    EXPECT_EQ(c2pool_dash_legacy_sighash(unsigned_bytes.data(), (unsigned)unsigned_bytes.size(),
                                         0, k.spk.data(), (unsigned)k.spk.size(),
                                         1 /*SIGHASH_ALL*/, sighash), 1);
    auto ss = k.sign_scriptsig(std::vector<uint8_t>(sighash, sighash + 32));
    tx.vin[0].scriptSig = to_script(ss);
    return tx;
}

uint256 prevhash(uint8_t b) { uint256 h; std::memset(h.begin(), b, 32); return h; }

} // namespace

// KAT (a): a valid scriptSig over a fold coin is script-verified => selectable.
TEST(DashCheckInputScripts, ValidScriptSigVerifiesAndIsSelectable)
{
    Key k(0x11);
    uint256 prev = prevhash(0xa1);
    auto tx = make_signed_spend(k, prev, 90'000);

    // Direct consensus-exact verify (dashcore VerifyScript).
    auto txb = ser(tx);
    EXPECT_EQ(c2pool_dash_verify_input(k.spk.data(), (unsigned)k.spk.size(),
                                       txb.data(), (unsigned)txb.size(), 0,
                                       kDashScriptFlagsAll), 1);

    // Selectable through the real mempool selector with the check ARMED.
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), /*height=*/1, /*cb=*/false));
    Mempool mp; mp.set_utxo(&utxo);
    ASSERT_TRUE(mp.add_tx(tx));
    mp.set_script_check([](const std::vector<uint8_t>& t, uint32_t n,
                           const std::vector<uint8_t>& s, uint32_t f) {
        return c2pool_dash_verify_input(s.data(), (unsigned)s.size(),
                                        t.data(), (unsigned)t.size(), n, f) == 1;
    });
    auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    ASSERT_EQ(selected.size(), 1u) << "valid signed tx must be selected with the check ON";
    EXPECT_EQ(fees, 10'000u);
}

// KAT (b): a mutated/invalid scriptSig is script-REJECTED => excluded.
TEST(DashCheckInputScripts, MutatedScriptSigIsRejectedAndExcluded)
{
    Key k(0x22);
    uint256 prev = prevhash(0xb2);
    auto good = make_signed_spend(k, prev, 90'000);

    // Flip one byte inside the DER signature (offset lands in the sig body).
    auto bad = good;
    {
        auto ss = bad.vin[0].scriptSig.m_data;   // <len><der..><01><pklen><pk>
        ASSERT_GT(ss.size(), 6u);
        ss[4] ^= 0x01;                            // corrupt the signature
        bad.vin[0].scriptSig = to_script(ss);
    }

    auto badb = ser(bad);
    EXPECT_EQ(c2pool_dash_verify_input(k.spk.data(), (unsigned)k.spk.size(),
                                       badb.data(), (unsigned)badb.size(), 0,
                                       kDashScriptFlagsAll), 0)
        << "a corrupted scriptSig must fail dashcore VerifyScript";

    // Through the mempool: the invalid tx is priceable (fee computed from the
    // UTXO value, independent of script validity) and WOULD be emitted on
    // master, but the ARMED check EXCLUDES it (fail-closed).
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    ASSERT_TRUE(mp.add_tx(bad));

    // OFF (master baseline): the script-invalid tx IS selected -- the exact gap
    // C4 closes (a template that would be rejected bad-txns-inputs-* on submit).
    {
        auto [sel_off, f_off] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
        EXPECT_EQ(sel_off.size(), 1u)
            << "OFF: master selects the tx purely on fee -- the invalid-script gap";
    }
    // ON: excluded.
    mp.set_script_check([](const std::vector<uint8_t>& t, uint32_t n,
                           const std::vector<uint8_t>& s, uint32_t f) {
        return c2pool_dash_verify_input(s.data(), (unsigned)s.size(),
                                        t.data(), (unsigned)t.size(), n, f) == 1;
    });
    {
        auto [sel_on, f_on] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
        EXPECT_EQ(sel_on.size(), 0u)
            << "ON: the script-invalid tx must be excluded from the template";
        EXPECT_EQ(f_on, 0u);
    }
}

// KAT (c): OFF (no callback wired) => selection byte-identical to master. The
// same valid AND invalid txs both flow through untouched when the check is not
// armed, and the selected set equals the pre-C4 (fee_fold_proven-only) set.
TEST(DashCheckInputScripts, OffIsByteIdenticalToMaster)
{
    Key k(0x33);
    uint256 prevGood = prevhash(0xc3);
    uint256 prevBad  = prevhash(0xc4);
    auto good = make_signed_spend(k, prevGood, 90'000);
    auto bad  = make_signed_spend(k, prevBad, 80'000);
    { // corrupt bad's scriptSig
        auto ss = bad.vin[0].scriptSig.m_data;
        ss[5] ^= 0x02;
        bad.vin[0].scriptSig = to_script(ss);
    }

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prevGood, 0), Coin(100'000, to_script(k.spk), 1, false));
    utxo.add_coin(Outpoint(prevBad, 0),  Coin(100'000, to_script(k.spk), 1, false));

    Mempool mp; mp.set_utxo(&utxo);
    ASSERT_TRUE(mp.add_tx(good));
    ASSERT_TRUE(mp.add_tx(bad));

    // No script check wired: has_script_check() false and BOTH txs (valid +
    // invalid) are selected exactly as master's fee_fold_proven-only selector
    // would -- proving the flag-off path is untouched.
    EXPECT_FALSE(mp.has_script_check());
    auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    EXPECT_EQ(selected.size(), 2u)
        << "OFF: selection is byte-identical to master (both priced txs kept)";
    EXPECT_EQ(fees, 30'000u);   // 10000 + 20000
}

// (S2, A8) dashd v23.1.9 PackVersionAndType (07494dd62): nVersion fills the
// low half of the 32-bit version field as raw bits. A tx whose wire field is
// 0x0001FFFF (nVersion -1, nType 1) must sign over ff ff 01 00, not the
// sign-extended ff ff ff ff that overwrote nType before. The expected sighash
// is assembled here independently (legacy SIGHASH_ALL preimage, SHA256d).
TEST(DashCheckInputScripts, PackVersionAndTypeSighashParity)
{
    const std::vector<uint8_t> spk = {0x76, 0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
                                      11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x88, 0xac};
    auto body = [&](bool with_script_code) {
        std::vector<uint8_t> t = {0xff, 0xff, 0x01, 0x00};          // nVersion -1, nType 1
        t.push_back(1);                                              // vin
        t.insert(t.end(), 32, 0x11);                                 // prevout hash
        t.insert(t.end(), {0, 0, 0, 0});                             // prevout n
        if (with_script_code) {
            t.push_back(static_cast<uint8_t>(spk.size()));
            t.insert(t.end(), spk.begin(), spk.end());
        } else {
            t.push_back(0);                                          // empty scriptSig
        }
        t.insert(t.end(), {0xff, 0xff, 0xff, 0xff});                 // nSequence
        t.push_back(1);                                              // vout
        t.insert(t.end(), {0xe8, 0x03, 0, 0, 0, 0, 0, 0});           // 1000
        t.push_back(static_cast<uint8_t>(spk.size()));
        t.insert(t.end(), spk.begin(), spk.end());
        t.insert(t.end(), {0, 0, 0, 0});                             // nLockTime
        return t;
    };
    const std::vector<uint8_t> tx = body(false);
    std::vector<uint8_t> preimage = body(true);
    preimage.insert(preimage.end(), {0x01, 0, 0, 0});                // SIGHASH_ALL
    uint8_t first[32], want[32];
    CSHA256().Write(preimage.data(), preimage.size()).Finalize(first);
    CSHA256().Write(first, 32).Finalize(want);

    uint8_t got[32];
    ASSERT_EQ(c2pool_dash_legacy_sighash(tx.data(), (unsigned)tx.size(), 0, spk.data(), (unsigned)spk.size(),
                                         1, got), 1);
    EXPECT_EQ(std::memcmp(got, want, 32), 0) << "the sighash preimage must start ff ff 01 00";

    c2pool_dash_tx_probe probe{};
    ASSERT_EQ(c2pool_dash_tx_decode_probe(tx.data(), (unsigned)tx.size(), &probe), 1);
    EXPECT_EQ(probe.n_version, -1);
    EXPECT_EQ(probe.n_type, 1u);
    EXPECT_EQ(probe.payload_len, 0u);
    EXPECT_EQ(probe.consumed, tx.size());
}

// ── One script check per entry and flag set ────────────────────────────────

namespace {

// `n_in` signed P2PKH inputs over coins (seed, i) of 100'000 each, one output.
MutableTransaction make_spend(const Key& k, const uint256& prev, uint32_t n_in, int64_t fee)
{
    MutableTransaction tx;
    tx.version = 1; tx.type = 0; tx.locktime = 0;
    for (uint32_t i = 0; i < n_in; ++i) {
        TxIn in; in.prevout.hash = prev; in.prevout.index = i; in.sequence = 0xffffffffu;
        tx.vin.push_back(in);
    }
    TxOut out; out.value = int64_t{100'000} * n_in - fee; out.scriptPubKey = to_script(k.spk);
    tx.vout.push_back(out);
    const auto unsigned_bytes = ser(tx);
    for (uint32_t i = 0; i < n_in; ++i) {
        uint8_t sighash[32];
        EXPECT_EQ(c2pool_dash_legacy_sighash(unsigned_bytes.data(), (unsigned)unsigned_bytes.size(), i,
                                             k.spk.data(), (unsigned)k.spk.size(), 1, sighash), 1);
        tx.vin[i].scriptSig = to_script(k.sign_scriptsig(std::vector<uint8_t>(sighash, sighash + 32)));
    }
    return tx;
}

int verify_all(const std::vector<uint8_t>& txb, const std::vector<std::vector<uint8_t>>& spks, uint32_t flags)
{
    std::vector<const unsigned char*> p;
    std::vector<unsigned int> l;
    for (const auto& s : spks) { p.push_back(s.data()); l.push_back((unsigned)s.size()); }
    return c2pool_dash_verify_tx(txb.data(), (unsigned)txb.size(), p.data(), l.data(), (unsigned)spks.size(), flags);
}

// A pool with the real checker behind two counters (per input, per tx).
struct Counted {
    UTXOViewCache utxo{nullptr};
    Mempool mp;
    int inputs = 0, txs = 0;
    Counted() { mp.set_utxo(&utxo); }
    void fund(const Key& k, const uint256& prev, uint32_t n)
    {
        for (uint32_t i = 0; i < n; ++i)
            utxo.add_coin(Outpoint(prev, i), Coin(100'000, to_script(k.spk), 1, false));
    }
    void arm(bool per_tx)
    {
        auto one = [this](const std::vector<uint8_t>& t, uint32_t n, const std::vector<uint8_t>& s, uint32_t f) {
            ++inputs;
            return c2pool_dash_verify_input(s.data(), (unsigned)s.size(), t.data(), (unsigned)t.size(), n, f) == 1;
        };
        if (!per_tx) { mp.set_script_check(one); return; }
        mp.set_script_check(one, [this](const std::vector<uint8_t>& t, const std::vector<std::vector<uint8_t>>& s,
                                        uint32_t f) { ++txs; return verify_all(t, s, f) == 1; });
    }
    std::pair<size_t, uint64_t> build(uint32_t height = 2'000'000u)
    {
        inputs = txs = 0;
        auto [selected, fees] = mp.get_sorted_txs_with_fees(2'000'000u, false, height, 0);
        return {selected.size(), fees};
    }
};

} // namespace

// Several transactions: the first build checks every input once, the next builds
// run no script and select the same set for the same fees.
TEST(DashCheckInputScripts, SecondBuildRunsNoScript)
{
    Key k(0x41);
    constexpr uint32_t kTxs = 3, kInputs = 4;
    for (const bool per_tx : {false, true}) {
        Counted c;
        for (uint32_t t = 0; t < kTxs; ++t) {
            const uint256 prev = prevhash(static_cast<uint8_t>(0x10 + t));
            c.fund(k, prev, kInputs);
            ASSERT_TRUE(c.mp.add_tx(make_spend(k, prev, kInputs, 10'000 + t)));
        }
        c.arm(per_tx);
        const auto first = c.build();
        EXPECT_EQ(first.first, kTxs);
        EXPECT_EQ(c.inputs, per_tx ? 0 : int(kTxs * kInputs));
        EXPECT_EQ(c.txs, per_tx ? int(kTxs) : 0);
        EXPECT_EQ(c.build(), first);
        EXPECT_EQ(c.inputs + c.txs, 0) << "a stored verdict answers the second build";
        EXPECT_EQ(c.build(2'000'001u), first);
        EXPECT_EQ(c.inputs + c.txs, 0) << "the next height has the same flags";
    }
}

// A tx that fails stays out on every build and is checked once.
TEST(DashCheckInputScripts, FailedVerdictIsKeptAndStaysExcluded)
{
    Key k(0x42);
    Counted c;
    const uint256 prev = prevhash(0x31);
    c.fund(k, prev, 3);
    auto tx = make_spend(k, prev, 3, 10'000);
    auto ss = tx.vin[2].scriptSig.m_data;
    ss[6] ^= 0x01;
    tx.vin[2].scriptSig = to_script(ss);
    ASSERT_TRUE(c.mp.add_tx(tx));
    c.arm(false);
    EXPECT_EQ(c.build().first, 0u);
    EXPECT_EQ(c.inputs, 3);
    EXPECT_EQ(c.build().first, 0u);
    EXPECT_EQ(c.inputs, 0);
}

// A verdict is for one flag set: when the flags change, the scripts run again.
TEST(DashCheckInputScripts, OtherFlagsAreCheckedAgain)
{
    Key k(0x43);
    Counted c;
    const uint256 prev = prevhash(0x32);
    c.fund(k, prev, 2);
    ASSERT_TRUE(c.mp.add_tx(make_spend(k, prev, 2, 10'000)));
    c.arm(false);
    EXPECT_EQ(c.build(939'455u).first, 1u);
    EXPECT_EQ(c.inputs, 2);
    EXPECT_EQ(c.build(939'456u).first, 1u);
    EXPECT_EQ(c.inputs, 2) << "NULLDUMMY is new at this height";
    EXPECT_EQ(c.build(939'457u).first, 1u);
    EXPECT_EQ(c.inputs, 0);
    EXPECT_EQ(c.build(939'455u).first, 1u);
    EXPECT_EQ(c.inputs, 2) << "fewer flags are another flag set too";
}

// A stored pass says nothing about the coins: with a spent input the tx stays
// out on the next build, and it rides again when the coin is back.
TEST(DashCheckInputScripts, StoredPassStillNeedsEveryCoin)
{
    Key k(0x44);
    Counted c;
    const uint256 prev = prevhash(0x33);
    c.fund(k, prev, 2);
    ASSERT_TRUE(c.mp.add_tx(make_spend(k, prev, 2, 10'000)));
    c.arm(false);
    EXPECT_EQ(c.build().first, 1u);
    ASSERT_TRUE(c.utxo.spend_coin(Outpoint(prev, 1)).has_value());
    EXPECT_EQ(c.build().first, 0u) << "a missing coin excludes the tx whatever its verdict";
    c.fund(k, prev, 2);
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(c.inputs, 0);
}

// The third coin source may trail the tip: while it still returns a coin that
// is spent in the view, a stored pass must not let the tx ride.
TEST(DashCheckInputScripts, StoredPassAndStaleThirdSource)
{
    Key k(0x4e);
    Counted c;
    const uint256 prev = prevhash(0x3b);
    c.fund(k, prev, 2);
    ASSERT_TRUE(c.mp.add_tx(make_spend(k, prev, 2, 10'000)));
    c.mp.set_fee_coin_lookup([&](const Outpoint& op, Coin& out) {
        if (op.txid != prev || op.index > 1) return false;
        out = Coin(100'000, to_script(k.spk), 1, false);
        return true;
    });
    c.arm(false);
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(c.inputs, 0);
    ASSERT_TRUE(c.utxo.spend_coin(Outpoint(prev, 1)).has_value());
    EXPECT_EQ(c.build().first, 0u);
}

// The same with the replay fold as the only coin source: without a UTXO view
// this lookup is the one place that sees the coin go.
TEST(DashCheckInputScripts, StoredPassStillNeedsEveryCoinFoldOnly)
{
    Key k(0x49);
    Counted c;
    const uint256 prev = prevhash(0x37);
    c.fund(k, prev, 2);
    ASSERT_TRUE(c.mp.add_tx(make_spend(k, prev, 2, 10'000)));   // priced from the view
    bool spent = false;
    c.mp.set_utxo(nullptr);
    c.mp.set_fold_coin_lookup([&](const Outpoint& op, Coin& out) {
        if (op.txid != prev || op.index > 1 || (spent && op.index == 1)) return false;
        out = Coin(100'000, to_script(k.spk), 1, false);
        return true;
    });
    c.arm(false);
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(c.inputs, 2);
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(c.inputs, 0);
    spent = true;
    EXPECT_EQ(c.build().first, 0u);
}

// A verdict is for the scriptPubKeys it was reached with: another script under
// the same outpoint is checked again, whatever the verdict was.
TEST(DashCheckInputScripts, OtherScriptPubKeyIsCheckedAgain)
{
    Key k(0x4a), other(0x4b);
    Counted c;
    const uint256 prev = prevhash(0x38);
    c.fund(k, prev, 2);
    ASSERT_TRUE(c.mp.add_tx(make_spend(k, prev, 2, 10'000)));
    c.arm(false);
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(c.inputs, 2);
    c.utxo.add_coin(Outpoint(prev, 1), Coin(100'000, to_script(other.spk), 1, false));
    EXPECT_EQ(c.build().first, 0u);
    EXPECT_EQ(c.inputs, 2);
    c.fund(k, prev, 2);
    EXPECT_EQ(c.build().first, 1u) << "and back";
    EXPECT_EQ(c.inputs, 2);
}

// The scriptPubKeys count one by one: the same bytes split differently over
// the inputs are other scripts.
TEST(DashCheckInputScripts, ScriptPubKeyLengthsCount)
{
    Key k(0x4d);
    Counted c;
    const uint256 prev = prevhash(0x3a);
    auto coins = [&](const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
        c.utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(a), 1, false));
        c.utxo.add_coin(Outpoint(prev, 1), Coin(100'000, to_script(b), 1, false));
    };
    coins({0x51, 0x52, 0x53}, {0x54});
    ASSERT_TRUE(c.mp.add_tx(make_spend(k, prev, 2, 10'000)));
    int calls = 0;
    c.mp.set_script_check([&](const std::vector<uint8_t>&, uint32_t, const std::vector<uint8_t>&, uint32_t) {
        ++calls;
        return true;
    });
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(calls, 2);
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(calls, 2);
    coins({0x51}, {0x52, 0x53, 0x54});
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(calls, 4);
}

// An entry that leaves the pool takes its verdict with it.
TEST(DashCheckInputScripts, ReAddedEntryIsCheckedAgain)
{
    Key k(0x4c);
    Counted c;
    const uint256 prev = prevhash(0x39);
    c.fund(k, prev, 2);
    const auto tx = make_spend(k, prev, 2, 10'000);
    ASSERT_TRUE(c.mp.add_tx(tx));
    c.arm(false);
    EXPECT_EQ(c.build().first, 1u);
    c.mp.remove_tx(dash_txid(tx));
    EXPECT_EQ(c.build().first, 0u);
    ASSERT_TRUE(c.mp.add_tx(tx));
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(c.inputs, 2);
}

// An input whose coin cannot be resolved is no verdict: the scripts run when
// the coin is there, and a bad script is still caught then.
TEST(DashCheckInputScripts, UnresolvedCoinLeavesNoVerdict)
{
    Key k(0x45);
    Counted c;
    const uint256 prev = prevhash(0x34);
    c.fund(k, prev, 2);
    ASSERT_TRUE(c.mp.add_tx(make_spend(k, prev, 2, 10'000)));
    ASSERT_TRUE(c.utxo.spend_coin(Outpoint(prev, 1)).has_value());
    c.arm(false);
    EXPECT_EQ(c.build().first, 0u);
    EXPECT_EQ(c.inputs, 0);
    c.fund(k, prev, 2);
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(c.inputs, 2);
}

// Wiring another checker drops the verdicts of the one before.
TEST(DashCheckInputScripts, NewCheckerStartsWithoutVerdicts)
{
    Key k(0x46);
    Counted c;
    const uint256 prev = prevhash(0x35);
    c.fund(k, prev, 2);
    ASSERT_TRUE(c.mp.add_tx(make_spend(k, prev, 2, 10'000)));
    c.mp.set_script_check([](const std::vector<uint8_t>&, uint32_t, const std::vector<uint8_t>&, uint32_t) {
        return false;
    });
    EXPECT_EQ(c.build().first, 0u);
    c.arm(false);
    EXPECT_EQ(c.build().first, 1u);
    EXPECT_EQ(c.inputs, 2);
}

// The one-call check equals the per-input check on every input: valid, one bad
// signature at each position, a wrong scriptPubKey, a wrong count, bad bytes.
TEST(DashCheckInputScripts, WholeTxCheckEqualsPerInputCheck)
{
    Key k(0x47), other(0x48);
    constexpr uint32_t n = 5;
    const auto tx = make_spend(k, prevhash(0x36), n, 10'000);
    const std::vector<std::vector<uint8_t>> spks(n, k.spk);
    auto per_input = [&](const std::vector<uint8_t>& b, const std::vector<std::vector<uint8_t>>& s) {
        for (uint32_t i = 0; i < s.size(); ++i)
            if (c2pool_dash_verify_input(s[i].data(), (unsigned)s[i].size(), b.data(), (unsigned)b.size(), i,
                                         kDashScriptFlagsAll) != 1) return 0;
        return 1;
    };
    const auto good = ser(tx);
    EXPECT_EQ(per_input(good, spks), 1);
    EXPECT_EQ(verify_all(good, spks, kDashScriptFlagsAll), 1);
    for (uint32_t i = 0; i < n; ++i) {
        auto bad = tx;
        auto ss = bad.vin[i].scriptSig.m_data;
        ss[6] ^= 0x01;
        bad.vin[i].scriptSig = to_script(ss);
        EXPECT_EQ(per_input(ser(bad), spks), 0) << i;
        EXPECT_EQ(verify_all(ser(bad), spks, kDashScriptFlagsAll), 0) << i;
        auto wrong = spks;
        wrong[i] = other.spk;
        EXPECT_EQ(per_input(good, wrong), 0) << i;
        EXPECT_EQ(verify_all(good, wrong, kDashScriptFlagsAll), 0) << i;
    }
    EXPECT_EQ(verify_all(good, {}, kDashScriptFlagsAll), 0);
    EXPECT_EQ(verify_all(good, std::vector<std::vector<uint8_t>>(n - 1, k.spk), kDashScriptFlagsAll), 0);
    EXPECT_EQ(verify_all(good, std::vector<std::vector<uint8_t>>(n + 1, k.spk), kDashScriptFlagsAll), 0);
    auto longer = good; longer.push_back(0);
    EXPECT_EQ(verify_all(longer, spks, kDashScriptFlagsAll), 0);
    EXPECT_EQ(verify_all(std::vector<uint8_t>(good.begin(), good.end() - 1), spks, kDashScriptFlagsAll), 0);
}
