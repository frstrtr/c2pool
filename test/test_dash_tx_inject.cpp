// SPDX-License-Identifier: AGPL-3.0-or-later
// #157 — miner/user TX-INJECTION runtime (M1: inject pool + validation + priority).
//
// Proves the four load-bearing properties of the injection runtime, each
// RED-on-master (master has no Mempool::add_inject and no `consumed` double-spend
// set) / GREEN-after:
//
//   1. PRIORITY — a 0-fee injected tx is selected AHEAD of a fee-paying tx and
//      clears the blockMinFeeRate floor (on master a 0-fee tx sinks below the
//      floor and is never selected). The priority is a scoring-only mapDeltas
//      delta: it does NOT touch the base fee that feeds the coinbase.
//   2. REWARD-SAFETY — an inject with a real fee f contributes exactly f (its
//      BASE fee) to total_fees, never f + INJECT_FEE_DELTA. The coinbase is
//      derived from total_fees, so the delta cannot inflate a single duff.
//   3. VALIDITY, NOT BYPASS — an injected tx rides the SAME selector guards:
//        * a double-spending inject is DROPPED per-tx (the `consumed` set),
//          the template is NOT refused (on master both would be selected → an
//          invalid bad-txns-inputs-* block);
//        * a bad-script inject is admitted to the pool but DROPPED at template
//          build (never served);
//        * a missing-input inject is REFUSED at submit (unpriceable, by name).
//   4. DoS + SEAM DISCIPLINE — oversize is refused by name; a new ingestion
//      seam refuses unless the consensus-exact CheckInputScripts callback is
//      armed (sole-ingestion-path invariant). The seam ALSO closes the two
//      admission rows the invariant used to argue N-A on relay-only ingestion:
//        * FAIL-CLOSED BIP68 (bad-txns-nonfinal) — a v2 inject that opts into a
//          relative sequence-lock is refused (inject-bip68-unsupported), since
//          SequenceLocks is not yet ported (M2);
//        * REWARD-SAFE value range (bad-txns-vout-*) — an inject with a vout
//          outside MoneyRange is refused (inject-bad-txns-vout-range), and the
//          shared compute_fee pricing path MoneyRange-guards out_sum so a
//          relay/BIP35 tx cannot wrap the sum into a fabricated coinbase fee.
//
// The signed-spend + script-verify scaffolding is the SAME dashcore VerifyScript
// (dash_scriptcheck.so) the KAT signs a real P2PKH spend against — no hand-rolled
// fixture. Folded into the test_dash_mempool executable (build.yml allowlisted).

#include <gtest/gtest.h>

#include <impl/dash/coin/mempool.hpp>
#include <impl/dash/coin/tx_inject_pool.hpp>
#include <impl/dash/coin/node_coin_state.hpp>   // #157 M2: submit_inject gate (relay routes through it)
#include <impl/dash/tx_inject_relay.hpp>        // #157 M2: ingest_peer_inject relay policy
#include <impl/dash/coin/inject_sandbox.hpp>    // #157 M3: bounded-work script-verify sandbox
#include <impl/dash/coin/inject_rate_limiter.hpp> // #157 M3: node-wide count+byte rate limiter
#include <impl/dash/coin/good_citizen_defaults.hpp>
#include <impl/dash/coin/checkscripts_policy.hpp>  // S3a: resolve_checkscripts_arm
#include <impl/dash/coin/inject_validate.hpp>      // N3: the dry run's reply
#include <impl/dash/coin/vendor/dashscript/c2pool_scriptcheck.h>
#include <impl/dash/coin/inject_ride_log.hpp>     // S4: per-build verdict into the ledger
#include <impl/dash/coin/chainlock_obs_json.hpp>  // S4: bestchainlock on getblockchaininfo
#include <core/inject_ledger_obs.hpp>             // S4: read-only per-inject ledger

// std-only: the c2wallet-qt mirror of the node caps, pinned below.
#include "../ui/c2wallet-qt/src/family/bitcoin/dash/InjectCaps.hpp"

#include <core/uint256.hpp>
#include <core/coin/utxo_view_cache.hpp>

#include <secp256k1.h>

#include "dash_utxo_full_fixture.hpp"   // S2: a full set built as the node builds it

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

using dash::coin::Mempool;
using dash::coin::TxInjectPool;
using dash::coin::MutableTransaction;
using dash::coin::dash_txid;
using ::core::coin::UTXOViewCache;
using ::core::coin::Outpoint;
using ::core::coin::Coin;
using ::bitcoin_family::coin::TxIn;
using ::bitcoin_family::coin::TxOut;

// ── c2wallet-qt mirror tripwire ─────────────────────────────────────────────
// The offline c2wallet-qt DASH inject builders (CollateralTx inject mode,
// SweepTx) refuse or split against a std-only COPY of the node's admission caps
// (ui/c2wallet-qt/src/family/bitcoin/dash/InjectCaps.hpp). Pin the copy to the
// real constants here, so changing either side breaks this build until both
// agree — a wallet that plans against stale caps would build txs the node
// refuses (or a template silently drops).
namespace c2w_caps = ::c2w::dash::caps;
static_assert(c2w_caps::kMaxInjectTxBytes == Mempool::kMaxInjectTxBytes,
              "c2wallet inject size cap != Mempool::kMaxInjectTxBytes");
static_assert(c2w_caps::kMaxInjectTxBytes == TxInjectPool::kMaxInjectTxBytes,
              "c2wallet inject size cap != TxInjectPool::kMaxInjectTxBytes");
static_assert(c2w_caps::kMaxInjectTxBytes == Mempool::kMaxPinnedTxBytes,
              "c2wallet inject size cap != the pin lane's kMaxPinnedTxBytes");
static_assert(c2w_caps::kMaxInjectInputs == dash::coin::InjectSandbox::kMaxInputs,
              "c2wallet inject input cap != InjectSandbox::kMaxInputs");
static_assert(c2w_caps::kMaxInjectOutputs == dash::coin::InjectSandbox::kMaxOutputs,
              "c2wallet inject output cap != InjectSandbox::kMaxOutputs");
static_assert(c2w_caps::kMaxInjectTotalBytes == TxInjectPool::kMaxInjectTotalBytes,
              "c2wallet pool budget != TxInjectPool::kMaxInjectTotalBytes");
static_assert(c2w_caps::kMaxInjectTotalBytes == Mempool::kMaxPinnedTotalBytes,
              "c2wallet pool budget != Mempool::kMaxPinnedTotalBytes");
static_assert(c2w_caps::kMaxInjectPoolEntries == TxInjectPool::INJECT_POOL_MAX_ENTRIES,
              "c2wallet pool entries != TxInjectPool::INJECT_POOL_MAX_ENTRIES");
static_assert(c2w_caps::kSequenceLocktimeDisableFlag == Mempool::SEQUENCE_LOCKTIME_DISABLE_FLAG,
              "c2wallet BIP68 flag != Mempool::SEQUENCE_LOCKTIME_DISABLE_FLAG");
static_assert((c2w_caps::kSequenceFinal & Mempool::SEQUENCE_LOCKTIME_DISABLE_FLAG) != 0,
              "c2wallet's built sequence would opt into BIP68 and be refused by add_inject");

namespace {

std::vector<uint8_t> ser(const MutableTransaction& tx) {
    auto ps = ::pack(tx);
    auto sp = ps.get_span();
    const auto* b = reinterpret_cast<const uint8_t*>(sp.data());
    return std::vector<uint8_t>(b, b + sp.size());
}

OPScript to_script(const std::vector<uint8_t>& v) {
    return OPScript(v.data(), v.data() + v.size());
}

// One deterministic P2PKH keypair + scriptPubKey (mirrors test_dash_checkinputscripts).
struct Key {
    secp256k1_context* ctx;
    uint8_t seckey[32];
    uint8_t pub[33];
    size_t publen = 33;
    std::vector<uint8_t> spk;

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

// Signed 1-in P2PKH spend of (prev:0) paying `outs`. The version and the
// input's sequence are set before signing (both are signed).
MutableTransaction make_signed_spend_outs(const Key& k, const uint256& prev,
                                          std::vector<TxOut> outs, int32_t version = 1,
                                          uint32_t sequence = 0xffffffffu) {
    MutableTransaction tx;
    tx.version = version; tx.type = 0; tx.locktime = 0;
    TxIn in; in.prevout.hash = prev; in.prevout.index = 0; in.sequence = sequence;
    in.scriptSig = to_script(k.spk);
    tx.vin.push_back(in);
    tx.vout = std::move(outs);

    auto unsigned_bytes = ser(tx);
    uint8_t sighash[32];
    EXPECT_EQ(c2pool_dash_legacy_sighash(unsigned_bytes.data(), (unsigned)unsigned_bytes.size(),
                                         0, k.spk.data(), (unsigned)k.spk.size(),
                                         1, sighash), 1);
    auto ss = k.sign_scriptsig(std::vector<uint8_t>(sighash, sighash + 32));
    tx.vin[0].scriptSig = to_script(ss);
    return tx;
}

// Signed 1-in 1-out P2PKH spend of (prev:0). Coin value = out + fee.
MutableTransaction make_signed_spend(const Key& k, const uint256& prev,
                                     int64_t out_value, int32_t version = 1,
                                     uint32_t sequence = 0xffffffffu) {
    TxOut out; out.value = out_value;
    return make_signed_spend_outs(k, prev, {out}, version, sequence);
}

uint256 prevhash(uint8_t b) { uint256 h; std::memset(h.begin(), b, 32); return h; }

// Wire the consensus-exact CheckInputScripts callback (dashcore VerifyScript).
void arm_script_check(Mempool& mp) {
    mp.set_script_check([](const std::vector<uint8_t>& t, uint32_t n,
                           const std::vector<uint8_t>& s, uint32_t f) {
        return c2pool_dash_verify_input(s.data(), (unsigned)s.size(),
                                        t.data(), (unsigned)t.size(), n, f) == 1;
    });
}

} // namespace

// (1) PRIORITY: a 0-fee inject is selected AHEAD of a fee-paying tx and clears
//     the min-fee floor. RED on master: no add_inject; a 0-fee tx is below the
//     blockMinFeeRate floor and never selected.
TEST(DashTxInject, ZeroFeeInjectSelectedAheadOfFeeSorted)
{
    Key k(0x11);
    uint256 prevFee = prevhash(0xa1);
    uint256 prevInj = prevhash(0xa2);
    auto tx_fee = make_signed_spend(k, prevFee, 90'000);   // fee 10'000
    auto tx_inj = make_signed_spend(k, prevInj, 100'000);  // fee 0

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prevFee, 0), Coin(100'000, to_script(k.spk), 1, false));
    utxo.add_coin(Outpoint(prevInj, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);

    ASSERT_TRUE(mp.add_tx(tx_fee));
    ASSERT_EQ(mp.add_inject(tx_inj), Mempool::InjectGate::Ok);

    auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    ASSERT_EQ(selected.size(), 2u) << "both the fee tx and the prioritised 0-fee inject must be in the body";
    // The inject sorts FIRST (its modified feerate dominates).
    EXPECT_EQ(dash_txid(selected[0].tx), dash_txid(tx_inj))
        << "the injected tx must be offered FIRST (priority class)";
    // REWARD-SAFETY: the 0-fee inject contributes 0; total_fees is the fee tx's
    // base fee only — the priority delta never reaches the coinbase.
    EXPECT_EQ(fees, 10'000u);
}

// (2) REWARD-SAFETY: an inject with a real fee f contributes exactly f (base),
//     NOT f + INJECT_FEE_DELTA.
TEST(DashTxInject, InjectFeeDeltaNeverInflatesCoinbase)
{
    Key k(0x22);
    uint256 prev = prevhash(0xb1);
    auto tx = make_signed_spend(k, prev, 95'000);          // real fee 5'000

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);
    ASSERT_EQ(mp.add_inject(tx), Mempool::InjectGate::Ok);

    auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    ASSERT_EQ(selected.size(), 1u);
    EXPECT_EQ(selected[0].fee, 5'000u) << "SelectedTx.fee is the BASE fee, delta excluded";
    EXPECT_EQ(fees, 5'000u) << "total_fees (→ coinbasevalue) must be the base fee, never base+delta";
}

// (3a) VALIDITY: a double-spending tx is DROPPED per-tx by the `consumed` set,
//      the template is NOT refused. RED on master: no consumed set → BOTH txs
//      are selected → an invalid intra-block double-spend.
TEST(DashTxInject, DoubleSpendIsDroppedPerTxNotTemplate)
{
    Key k(0x33);
    uint256 prev = prevhash(0xc1);
    // Two distinct txs (different output value ⇒ different txid) spending the
    // SAME outpoint (prev:0). Both are individually consensus-priceable.
    auto a = make_signed_spend(k, prev, 90'000);   // fee 10'000
    auto b = make_signed_spend(k, prev, 80'000);   // fee 20'000 (higher — wins)

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);
    ASSERT_TRUE(mp.add_tx(a));
    ASSERT_TRUE(mp.add_tx(b));

    auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    ASSERT_EQ(selected.size(), 1u)
        << "exactly ONE of two conflicting txs may be in the body (the other is dropped)";
    // The higher-feerate one (b, fee 20'000) is selected first and wins.
    EXPECT_EQ(dash_txid(selected[0].tx), dash_txid(b));
    EXPECT_EQ(fees, 20'000u);
}

// (3b) VALIDITY: even with the injection PRIORITY delta, a double-spending inject
//      cannot force BOTH into the block — priority is offered-first, not a guard
//      bypass. The inject wins (offered first) and the conflicting fee tx drops.
TEST(DashTxInject, InjectDoubleSpendStillDropsTheConflict)
{
    Key k(0x44);
    uint256 prev = prevhash(0xd1);
    auto body_tx = make_signed_spend(k, prev, 80'000);   // fee 20'000 (a rich body tx)
    auto inj_tx  = make_signed_spend(k, prev, 100'000);  // fee 0, but INJECTED (spends same coin)

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);
    ASSERT_TRUE(mp.add_tx(body_tx));
    ASSERT_EQ(mp.add_inject(inj_tx), Mempool::InjectGate::Ok);

    auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    ASSERT_EQ(selected.size(), 1u) << "a conflicting inject NEVER lets both into the block";
    EXPECT_EQ(dash_txid(selected[0].tx), dash_txid(inj_tx)) << "the inject is offered first";
    EXPECT_EQ(fees, 0u) << "the 0-fee inject won; the fee tx it conflicts with is dropped";
}

// (3c) VALIDITY (S3a, A4): a bad-script inject is priceable from the UTXO value
//      but REFUSED AT ADMISSION by the armed script check, by name, and rolled
//      back — it never occupies the pool. (Before S3a it was admitted and only
//      dropped at template build; the selector still re-checks as the belt.)
TEST(DashTxInject, BadScriptInjectRefusedAtAdmissionByName)
{
    Key k(0x55);
    uint256 prev = prevhash(0xe1);
    auto good = make_signed_spend(k, prev, 90'000);
    auto bad = good;
    { auto ss = bad.vin[0].scriptSig.m_data; ASSERT_GT(ss.size(), 6u); ss[4] ^= 0x01;
      bad.vin[0].scriptSig = to_script(ss); }

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);
    EXPECT_EQ(mp.add_inject(bad), Mempool::InjectGate::ScriptInvalid);
    EXPECT_STREQ(Mempool::inject_gate_name(Mempool::InjectGate::ScriptInvalid), "inject-script-invalid");
    EXPECT_FALSE(mp.get_entry(dash_txid(bad)).has_value()) << "rolled back";
    EXPECT_TRUE(mp.inject_txids_in_pool().empty());
    auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    EXPECT_EQ(selected.size(), 0u);
    EXPECT_EQ(fees, 0u);
    // The correctly signed spend of the same coin is admitted.
    EXPECT_EQ(mp.add_inject(good), Mempool::InjectGate::Ok);
}

// (S2, A3) A fee above the submitter's max_fee is refused by name and rolled
// back; the same tx with a ceiling that covers it is admitted.
TEST(DashTxInject, InjectFeeAboveMaxRefusedAndRolledBack)
{
    Key k(0x57);
    uint256 prev = prevhash(0xe3);
    auto tx = make_signed_spend(k, prev, 90'000);   // fee 10'000
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);
    EXPECT_EQ(mp.add_inject(tx, /*max_fee=*/0), Mempool::InjectGate::FeeAboveMax);
    EXPECT_STREQ(Mempool::inject_gate_name(Mempool::InjectGate::FeeAboveMax), "inject-fee-above-max");
    EXPECT_FALSE(mp.get_entry(dash_txid(tx)).has_value());
    EXPECT_TRUE(mp.inject_txids_in_pool().empty()) << "the priority delta is gone too";
    EXPECT_EQ(mp.add_inject(tx, /*max_fee=*/9'999), Mempool::InjectGate::FeeAboveMax);
    EXPECT_EQ(mp.add_inject(tx, /*max_fee=*/10'000), Mempool::InjectGate::Ok);
    ASSERT_EQ(mp.inject_txids_in_pool().size(), 1u);
    EXPECT_EQ(mp.get_entry(dash_txid(tx))->fee, 10'000u);
}

// (3d) VALIDITY: an inject whose input is not in the view is REFUSED at submit,
//      by name (unpriceable) — never left in the pool to be silently excluded.
TEST(DashTxInject, MissingInputInjectRefusedByName)
{
    Key k(0x66);
    uint256 prev = prevhash(0xf1);   // NOT added to the UTXO view
    auto tx = make_signed_spend(k, prev, 90'000);

    UTXOViewCache utxo(nullptr);
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);
    EXPECT_EQ(mp.add_inject(tx), Mempool::InjectGate::Unpriceable);
    // Rolled back — not left as a dead pool entry.
    auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    EXPECT_EQ(selected.size(), 0u);
    (void)fees;
}

// (4a) DoS: an oversize inject is refused by name, before any consensus work.
TEST(DashTxInject, OversizeInjectRefusedByName)
{
    MutableTransaction tx;
    tx.version = 1; tx.type = 0; tx.locktime = 0;
    TxIn in; in.prevout.hash = prevhash(0x01); in.prevout.index = 0; in.sequence = 0xffffffffu;
    tx.vin.push_back(in);
    TxOut out; out.value = 1;
    out.scriptPubKey = to_script(std::vector<uint8_t>(
        Mempool::kMaxInjectTxBytes + 64, 0x51));   // scriptPubKey alone exceeds the cap
    tx.vout.push_back(out);

    UTXOViewCache utxo(nullptr);
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);
    EXPECT_EQ(mp.add_inject(tx), Mempool::InjectGate::TooLarge);
}

// (4b) SEAM DISCIPLINE: a new ingestion seam refuses unless the consensus-exact
//      CheckInputScripts callback is armed (sole-ingestion-path invariant).
TEST(DashTxInject, InjectRefusedWhenScriptCheckUnarmed)
{
    Key k(0x77);
    uint256 prev = prevhash(0xab);
    auto tx = make_signed_spend(k, prev, 90'000);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    // NO set_script_check.
    EXPECT_FALSE(mp.has_script_check());
    EXPECT_EQ(mp.add_inject(tx), Mempool::InjectGate::ScriptCheckUnarmed);
}

// (4c) DoS pool ledger: the bounded TxInjectPool caps entries, per-tx bytes, and
//      cumulative bytes — each refusal named.
TEST(DashTxInject, InjectPoolDoSCaps)
{
    TxInjectPool pool;
    uint256 t1 = prevhash(0x10);
    // per-tx oversize (checked before the cumulative cap).
    EXPECT_EQ(pool.would_admit(t1, TxInjectPool::kMaxInjectTxBytes + 1),
              TxInjectPool::Admit::TooLarge);
    // admit one, then a duplicate is named.
    ASSERT_EQ(pool.admit(t1, 0, 0, 250), TxInjectPool::Admit::Ok);
    EXPECT_EQ(pool.would_admit(t1, 250), TxInjectPool::Admit::Duplicate);
    EXPECT_EQ(pool.size(), 1u);
    // CUMULATIVE byte cap: fill the pool with per-tx-legal entries up near the
    // total ceiling, then the next (also per-tx-legal) entry is refused by name.
    const uint32_t chunk = 90'000;   // < kMaxInjectTxBytes, so per-tx passes
    uint8_t seed = 0x20;
    while (pool.total_bytes() + chunk <= TxInjectPool::kMaxInjectTotalBytes) {
        uint256 id = prevhash(seed++);
        ASSERT_EQ(pool.admit(id, 0, 0, chunk), TxInjectPool::Admit::Ok);
    }
    uint256 over = prevhash(seed++);
    EXPECT_EQ(pool.would_admit(over, chunk), TxInjectPool::Admit::TotalBytesExceeded)
        << "a per-tx-legal inject that would exceed the cumulative cap is refused by name";
    // Expiry reap: an expiry_height==0 entry never expires; a set one drops at
    // height > expiry and is reported so the caller evicts it from the mempool.
    auto dropped = pool.reap_expired(/*height=*/0);
    EXPECT_TRUE(dropped.empty());
    uint256 tExp = prevhash(seed++);
    pool.clear();
    pool.admit(tExp, 0, /*expiry_height=*/100, 250);
    auto d2 = pool.reap_expired(/*height=*/101);
    ASSERT_EQ(d2.size(), 1u);
    EXPECT_EQ(d2[0], tExp);
}

// (4d) GAP-1 FAIL-CLOSED — BIP68 relative-locktime. This is a NEW ingestion
//      seam, so the sole-ingestion-path invariant's "relay-admitted txs are
//      final at admission" premise no longer holds: a directly-injected tx
//      never passed a relaying dashd's SequenceLocks. We port absolute-locktime
//      finality (is_final_tx) but NOT relative BIP68 (that is M2), so an inject
//      that OPTS IN to a relative lock — nVersion>=2 with an input whose
//      nSequence leaves SEQUENCE_LOCKTIME_DISABLE_FLAG clear — is FAIL-CLOSED
//      refused by name rather than risked into a bad-txns-nonfinal template.
//      RED on 9e859686: InjectGate::Bip68Unsupported does not exist and the tx
//      is admitted (Ok) → selectable → an invalid block. GREEN after: refused.
TEST(DashTxInject, Bip68RelativeLockInjectRefusedFailClosed)
{
    Key k(0x88);
    uint256 prev = prevhash(0xba);

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);

    // NEGATIVE: nVersion==2 with a BIP68 relative-lock input (bit 31 clear).
    // (Each tx is signed after its version and sequence are set: since S3a an
    // inject's scripts are verified at admission.)
    auto rel = make_signed_spend(k, prev, 90'000, /*version=*/2,
                                 /*sequence=*/0x0000000au);   // disable-flag clear ⇒ relative lock ON
    EXPECT_EQ(mp.add_inject(rel), Mempool::InjectGate::Bip68Unsupported)
        << "a v2 inject that opts into a BIP68 relative lock must be fail-closed refused";

    // POSITIVE TWIN 1: nVersion==2 but every input disables the relative lock
    // (SEQUENCE_FINAL has bit 31 set) ⇒ no BIP68 opt-in ⇒ admitted.
    auto v2_final = make_signed_spend(k, prev, 90'000, /*version=*/2);   // sequence 0xffffffff
    EXPECT_EQ(mp.add_inject(v2_final), Mempool::InjectGate::Ok)
        << "a v2 inject with no relative-lock input rides the normal path";

    // POSITIVE TWIN 2: nVersion==1 never activates BIP68, even with the same
    // relative-lock sequence bits — version-gated, exactly as consensus does it.
    uint256 prev2 = prevhash(0xbb);
    utxo.add_coin(Outpoint(prev2, 0), Coin(100'000, to_script(k.spk), 1, false));
    auto v1_rel = make_signed_spend(k, prev2, 90'000, /*version=*/1, /*sequence=*/0x0000000au);
    EXPECT_EQ(mp.add_inject(v1_rel), Mempool::InjectGate::Ok)
        << "BIP68 is nVersion>=2 only; a v1 inject is unaffected";
}

// (4e) GAP-2 REWARD-SAFETY — CheckTransaction output value-range (MoneyRange).
//      compute_fee casts vout.value to uint64 for out_sum, so an out-of-range
//      value (INT64_MIN) wraps the sum and fabricates a positive fee → inflated
//      total_fees → the coinbase value MOVES → an invalid, reward-unsafe block.
//      Two guards close it: add_inject refuses by name BEFORE pricing, and
//      compute_fee_locked (the shared pricing path every ingestion seam uses)
//      MoneyRange-guards out_sum so a relay/BIP35 tx is template-EXCLUDED.
//      RED on 9e859686: InjectGate::BadVoutRange does not exist, the inject is
//      admitted, and a 2×INT64_MIN relay tx prices to a fabricated fee and is
//      SELECTED. GREEN after: refused / excluded, coinbase untouched.
TEST(DashTxInject, VoutValueRangeInjectRefusedAndPricingFailClosed)
{
    Key k(0x99);
    uint256 prev = prevhash(0xca);

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);

    // NEGATIVE (add_inject gate): a vout outside MoneyRange (INT64_MIN — the
    // exact wrap value) is refused by name, ahead of admission/pricing.
    auto badneg = make_signed_spend(k, prev, 90'000);
    badneg.vout[0].value = INT64_MIN;
    EXPECT_EQ(mp.add_inject(badneg), Mempool::InjectGate::BadVoutRange)
        << "an inject with a vout below MoneyRange must be refused by name";

    // NEGATIVE (upper bound): a vout above MAX_MONEY is equally refused.
    auto badhi = make_signed_spend(k, prev, 90'000);
    badhi.vout[0].value = Mempool::DASH_MAX_MONEY + 1;
    EXPECT_EQ(mp.add_inject(badhi), Mempool::InjectGate::BadVoutRange)
        << "an inject with a vout above MoneyRange must be refused by name";

    // POSITIVE TWIN: an in-range inject prices normally and is served at its
    // true base fee — the guard is a no-op for any valid tx.
    auto good = make_signed_spend(k, prev, 90'000);   // fee 10'000
    EXPECT_EQ(mp.add_inject(good), Mempool::InjectGate::Ok);
    {
        auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
        ASSERT_EQ(selected.size(), 1u);
        EXPECT_EQ(dash_txid(selected[0].tx), dash_txid(good));
        EXPECT_EQ(fees, 10'000u) << "a valid inject prices to its true base fee (guard is a no-op)";
    }

    // compute_fee_locked GUARD via the RELAY seam (add_tx), which has NO inject
    // gate: two INT64_MIN vouts wrap out_sum to 0, so on 9e859686 the tx prices
    // to a fabricated fee (in_sum) and is SELECTED — a value-creating block.
    // Script-check is left UNARMED so the selector's fee_fold_proven gate is the
    // sole discriminator (no signature confound). GREEN after: MoneyRange makes
    // the tx unpriceable ⇒ fee_fold_proven false ⇒ template-excluded.
    uint256 prevW = prevhash(0xcb);
    UTXOViewCache utxo2(nullptr);
    utxo2.add_coin(Outpoint(prevW, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp2; mp2.set_utxo(&utxo2);
    // NO arm_script_check — isolate the pricing guard.
    MutableTransaction wrap;
    wrap.version = 1; wrap.type = 0; wrap.locktime = 0;
    TxIn win; win.prevout.hash = prevW; win.prevout.index = 0; win.sequence = 0xffffffffu;
    win.scriptSig = to_script(k.spk);
    wrap.vin.push_back(win);
    TxOut wo1; wo1.value = INT64_MIN; wo1.scriptPubKey = to_script(k.spk); wrap.vout.push_back(wo1);
    TxOut wo2; wo2.value = INT64_MIN; wo2.scriptPubKey = to_script(k.spk); wrap.vout.push_back(wo2);
    ASSERT_TRUE(mp2.add_tx(wrap));   // admitted (unpriceable txs are admitted, then excluded)
    auto [sel2, fees2] = mp2.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    EXPECT_EQ(sel2.size(), 0u)
        << "a relay tx whose vouts wrap out_sum must be template-excluded, not priced to a fake fee";
    EXPECT_EQ(fees2, 0u) << "the fabricated fee must never reach total_fees / the coinbase";
}

// (5) GOOD-CITIZEN: injection is opt-in ONLY. It is NOT a TxServeLever, so the
//     daemonless good-citizen resolver can never turn it on. This anchors the
//     "never defaulted ON" guarantee: the resolver's closed set arms the twelve
//     serving levers and has no injection concept at all.
TEST(DashTxInject, NeverGoodCitizenDefaulted)
{
    using namespace dash::coin;
    TxServeLevers req;   // everything unset
    TxServeResolution r = resolve_good_citizen_tx_serve(/*daemonless=*/true, req);
    // The resolver arms the known serving levers in daemonless posture...
    EXPECT_TRUE(r.serve_mempool_txs);
    EXPECT_TRUE(r.tx_serve_own_set);
    EXPECT_TRUE(r.defaulted_any);
    // ...and there is deliberately NO tx-inject field it could ever set. The
    // node-level flag (NodeCoinState::m_tx_inject_enabled) defaults false and is
    // flipped only by an explicit --embedded-tx-inject; see main_dash.cpp. This
    // test exists so a future refactor that tried to fold injection into the
    // good-citizen levers would have to delete it — a loud tripwire.
    SUCCEED();
}

// ═══════════════════════════════════════════════════════════════════════════
// #157 M2 — PEER TX-INJECTION RELAY (src/impl/dash/tx_inject_relay.hpp).
//
// These KATs drive dash::ingest_peer_inject — the transport-side policy that
// sits IN FRONT of submit_inject. They are RED on master by construction:
// tx_inject_relay.hpp does not exist there, so this TU fails to compile. GREEN
// after: the relay routes a peer's tx through the SAME M1 submit_inject gate,
// deduplicates, rate-limits, and first-see fans out.
// ═══════════════════════════════════════════════════════════════════════════

namespace {

using dash::coin::NodeCoinState;

// Arm the consensus-exact CheckInputScripts callback on a NodeCoinState's mempool
// (same VerifyScript the local hex loader uses), then enable injection.
void arm_ncs(NodeCoinState& st, UTXOViewCache& utxo) {
    st.mempool().set_utxo(&utxo);
    st.set_script_check([](const std::vector<uint8_t>& t, uint32_t n,
                           const std::vector<uint8_t>& s, uint32_t f) {
        return c2pool_dash_verify_input(s.data(), (unsigned)s.size(),
                                        t.data(), (unsigned)t.size(), n, f) == 1;
    });
    st.set_tx_inject_enabled(true);
}

// The submit_fn the handler builds: route the peer tx through submit_inject and
// collapse the rich result into the relay's InjectSubmitOutcome.
auto make_sink(NodeCoinState& st, const MutableTransaction& tx,
               uint32_t flags = 0, int32_t expiry = 0) {
    return [&st, tx, flags, expiry]() -> dash::InjectSubmitOutcome {
        auto r = st.submit_inject(tx, flags, expiry);
        return dash::InjectSubmitOutcome{ r.ok, r.cause };
    };
}

} // namespace

// (M2-1) A valid signed spend from a peer is ACCEPTED through submit_inject and
//        flagged for first-see fan-out; the inject lands in the pool + mempool.
TEST(DashTxInject, PeerInjectAcceptedAndForwardedOnFirstSee)
{
    Key k(0xa1);
    uint256 prev = prevhash(0x71);
    auto tx = make_signed_spend(k, prev, 100'000);   // fee 0 (injected)

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);

    dash::NodeInjectSeen node_seen;
    dash::PeerInjectGuard peer;
    const uint256 txid = dash_txid(tx);

    auto v = dash::ingest_peer_inject(/*enabled=*/true, node_seen, peer, txid,
                                      /*byte_size=*/225, /*now=*/1000,
                                      make_sink(st, tx));
    EXPECT_EQ(v.kind, dash::InjectRelayVerdict::Kind::Accepted);
    EXPECT_TRUE(v.forward) << "a first-see ACCEPT must fan out";
    EXPECT_EQ(v.txid, txid);
    EXPECT_EQ(st.inject_pool_size(), 1u);
    EXPECT_TRUE(node_seen.contains(txid));
}

// (M2-2) A missing-input tx is REJECTED by name (submit_inject → unpriceable)
//        and NOT forwarded.
TEST(DashTxInject, PeerInjectRejectedByNameNotForwarded)
{
    Key k(0xa2);
    uint256 prev = prevhash(0x72);   // NOT in the UTXO view
    auto tx = make_signed_spend(k, prev, 90'000);

    UTXOViewCache utxo(nullptr);     // empty
    NodeCoinState st; arm_ncs(st, utxo);

    dash::NodeInjectSeen node_seen;
    dash::PeerInjectGuard peer;
    const uint256 txid = dash_txid(tx);

    auto v = dash::ingest_peer_inject(true, node_seen, peer, txid, 225, 1000,
                                      make_sink(st, tx));
    EXPECT_EQ(v.kind, dash::InjectRelayVerdict::Kind::Rejected);
    EXPECT_EQ(v.cause, "inject-unpriceable");
    EXPECT_FALSE(v.forward);
    EXPECT_EQ(st.inject_pool_size(), 0u);
    // A rejected txid is still REMEMBERED (as rejected) so a re-send is not
    // re-validated.
    EXPECT_TRUE(node_seen.contains(txid));
}

// (M2-3) The same tx re-sent by the same peer, and by a DIFFERENT peer, is a
//        Duplicate — submit_inject is called EXACTLY ONCE (no re-validation).
TEST(DashTxInject, PeerInjectDuplicateNotReforwarded)
{
    Key k(0xa3);
    uint256 prev = prevhash(0x73);
    auto tx = make_signed_spend(k, prev, 100'000);

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);

    dash::NodeInjectSeen node_seen;
    dash::PeerInjectGuard peerA, peerB;
    const uint256 txid = dash_txid(tx);

    int submit_calls = 0;
    auto counting_sink = [&]() -> dash::InjectSubmitOutcome {
        ++submit_calls;
        auto r = st.submit_inject(tx, 0, 0);
        return dash::InjectSubmitOutcome{ r.ok, r.cause };
    };

    // First-see from peer A: accepted + forwarded, one submit.
    auto v1 = dash::ingest_peer_inject(true, node_seen, peerA, txid, 225, 1000, counting_sink);
    EXPECT_EQ(v1.kind, dash::InjectRelayVerdict::Kind::Accepted);
    EXPECT_TRUE(v1.forward);

    // Same tx again from peer A: per-peer duplicate, no submit, no forward.
    auto v2 = dash::ingest_peer_inject(true, node_seen, peerA, txid, 225, 1001, counting_sink);
    EXPECT_EQ(v2.kind, dash::InjectRelayVerdict::Kind::Duplicate);
    EXPECT_FALSE(v2.forward);

    // Same tx from peer B: node-wide duplicate, no submit, no forward.
    auto v3 = dash::ingest_peer_inject(true, node_seen, peerB, txid, 225, 1002, counting_sink);
    EXPECT_EQ(v3.kind, dash::InjectRelayVerdict::Kind::Duplicate);
    EXPECT_FALSE(v3.forward);

    EXPECT_EQ(submit_calls, 1) << "a duplicate must NEVER re-run the (script-checking) submit gate";
    EXPECT_EQ(st.inject_pool_size(), 1u);
}

// (M2-4) DoS: one peer sending many distinct injects inside a window is cut off
//        at the per-peer budget; the over-budget request never reaches submit.
TEST(DashTxInject, PeerInjectRateLimitedDoS)
{
    UTXOViewCache utxo(nullptr);
    NodeCoinState st; arm_ncs(st, utxo);   // view left empty on purpose

    dash::NodeInjectSeen node_seen;
    dash::PeerInjectGuard peer;

    int submit_calls = 0;
    const std::size_t cap = dash::PeerInjectGuard::kMaxInjectsPerPeerPerWindow;

    // Fire `cap` distinct txids inside one window (now fixed): each is allowed
    // through to submit (and rejected as unpriceable — irrelevant to the cap).
    for (std::size_t i = 0; i < cap; ++i) {
        uint256 id = prevhash(static_cast<uint8_t>(0x80 + i));
        auto v = dash::ingest_peer_inject(true, node_seen, peer, id, 225, /*now=*/5000,
            [&]() -> dash::InjectSubmitOutcome { ++submit_calls; return {false, "inject-unpriceable"}; });
        EXPECT_NE(v.kind, dash::InjectRelayVerdict::Kind::RateLimited)
            << "request " << i << " is within budget";
    }
    EXPECT_EQ(submit_calls, static_cast<int>(cap));

    // The next distinct txid in the SAME window is refused BEFORE submit.
    uint256 over = prevhash(static_cast<uint8_t>(0x80 + cap));
    auto vr = dash::ingest_peer_inject(true, node_seen, peer, over, 225, /*now=*/5000,
        [&]() -> dash::InjectSubmitOutcome { ++submit_calls; return {false, "x"}; });
    EXPECT_EQ(vr.kind, dash::InjectRelayVerdict::Kind::RateLimited);
    EXPECT_FALSE(vr.forward);
    EXPECT_EQ(submit_calls, static_cast<int>(cap)) << "the rate-limited request must not reach submit";

    // The window slides: the same txid a full window later is admitted through.
    auto vlater = dash::ingest_peer_inject(true, node_seen, peer, over, 225,
        /*now=*/5000 + dash::PeerInjectGuard::kWindowSeconds,
        [&]() -> dash::InjectSubmitOutcome { ++submit_calls; return {false, "x"}; });
    EXPECT_NE(vlater.kind, dash::InjectRelayVerdict::Kind::RateLimited)
        << "after the window slides the peer recovers its budget";
}

// (M2-5) FLAG OFF: a disabled node ignores every tx_inject — no submit, no state
//        mutation (node seen-set + peer guard untouched), no forward.
TEST(DashTxInject, PeerInjectIgnoredWhenFlagOff)
{
    Key k(0xa5);
    uint256 prev = prevhash(0x75);
    auto tx = make_signed_spend(k, prev, 100'000);

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; st.mempool().set_utxo(&utxo);
    st.set_tx_inject_enabled(false);   // DISABLED

    dash::NodeInjectSeen node_seen;
    dash::PeerInjectGuard peer;
    const uint256 txid = dash_txid(tx);

    int submit_calls = 0;
    auto v = dash::ingest_peer_inject(/*enabled=*/false, node_seen, peer, txid, 225, 1000,
        [&]() -> dash::InjectSubmitOutcome { ++submit_calls; return {true, "ok"}; });

    EXPECT_EQ(v.kind, dash::InjectRelayVerdict::Kind::Disabled);
    EXPECT_FALSE(v.forward);
    EXPECT_EQ(submit_calls, 0) << "a disabled node must not call submit_inject";
    EXPECT_EQ(node_seen.size(), 0u) << "no node-level state may be mutated when the flag is OFF";
    EXPECT_FALSE(peer.peer_has_seen(txid)) << "no per-peer state may be mutated when the flag is OFF";
    EXPECT_TRUE(peer.window.empty());
    EXPECT_EQ(st.inject_pool_size(), 0u);
}

// (M2-6) An accepted inject is an ordinary mempool body tx: it is SELECTED into
//        the template body (the same hashes register_template_txs would receive),
//        so it rides that path with zero extra code. Structural proof, no NodeImpl.
TEST(DashTxInject, InjectedTxRidesRegisterTemplateTxs)
{
    Key k(0xa6);
    uint256 prev = prevhash(0x76);
    auto tx = make_signed_spend(k, prev, 100'000);

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);

    dash::NodeInjectSeen node_seen;
    dash::PeerInjectGuard peer;
    const uint256 txid = dash_txid(tx);

    auto v = dash::ingest_peer_inject(true, node_seen, peer, txid, 225, 1000, make_sink(st, tx));
    ASSERT_EQ(v.kind, dash::InjectRelayVerdict::Kind::Accepted);

    // The body the template builder selects — the same {tx, fee} vector whose
    // hashes register_template_txs(m_txs, m_tx_hashes) would carry into m_known_txs.
    auto [selected, fees] = st.mempool().get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    ASSERT_EQ(selected.size(), 1u);
    EXPECT_EQ(dash_txid(selected[0].tx), txid)
        << "the accepted inject must be in the served body (rides register_template_txs)";
    EXPECT_EQ(fees, 0u) << "a 0-fee inject contributes 0 to total_fees — reward path unchanged";
}

// ─────────────────────────────────────────────────────────────────────────────
// #157 M3 — RATE-LIMITING + SANDBOXED SIGNER
//
// These KATs drive the two M3 additions that sit IN FRONT of the (unchanged) M1
// validity gate: the node-wide InjectRateLimiter (count + bytes/window), the
// per-peer VOLUME cap on PeerInjectGuard, and the bounded-work InjectSandbox on
// the script-verify surface. RED on master by construction (master has none of
// these types). Every case proves a DoS bound HOLDS and fails CLOSED by a NAMED
// cause — and the pre-existing M1/M2 acceptance KATs above double as the
// regression guard that M3 never blocks or loosens a normal inject.
// ─────────────────────────────────────────────────────────────────────────────

namespace {
using dash::coin::InjectSandbox;
using dash::coin::InjectRateLimiter;
using ::bitcoin_family::coin::TxIn;
using ::bitcoin_family::coin::TxOut;

// A minimal type-0 tx: 1 input (prevout hash = seed), 1 output, tiny scriptSig.
// Passes the sandbox (small) and the type check; used to exercise the rate
// limiter without paying for signing (it is rejected post-rate-charge by the
// validity gate, which is exactly what a flood looks like).
MutableTransaction minimal_tx(uint8_t seed) {
    MutableTransaction tx;
    tx.version = 1; tx.type = 0; tx.locktime = 0;
    TxIn in; in.prevout.hash = prevhash(seed); in.prevout.index = 0;
    in.sequence = 0xffffffffu;
    in.scriptSig = to_script({0x51});   // OP_1 — 1 byte, 0 sigops
    tx.vin.push_back(in);
    TxOut out; out.value = 1000; tx.vout.push_back(out);
    return tx;
}

// A type-0 tx with `n` inputs (each a distinct tiny prevout, tiny scriptSig).
MutableTransaction tx_with_inputs(std::size_t n) {
    MutableTransaction tx;
    tx.version = 1; tx.type = 0; tx.locktime = 0;
    for (std::size_t i = 0; i < n; ++i) {
        TxIn in; in.prevout.hash = prevhash(static_cast<uint8_t>(i & 0xff));
        in.prevout.index = static_cast<uint32_t>(i);
        in.sequence = 0xffffffffu;
        in.scriptSig = to_script({0x51});
        tx.vin.push_back(in);
    }
    TxOut out; out.value = 1000; tx.vout.push_back(out);
    return tx;
}
} // namespace

// (M3-1) SANDBOX accepts a normal signed spend untouched — the DoS bounds never
//        bind on a realistic inject (money-safety: M3 does not block normal txs).
TEST(DashTxInject, SandboxAcceptsNormalSpend)
{
    Key k(0xc1);
    auto tx = make_signed_spend(k, prevhash(0x31), 100'000);
    auto r = InjectSandbox::vet(tx);
    EXPECT_TRUE(r.ok()) << "a normal 1-in/1-out spend must clear every sandbox bound, got "
                        << r.name();
}

// (M3-2) SANDBOX bounds the input fan-out (each input = one VerifyScript call
//        per build). >kMaxInputs fails CLOSED by name.
TEST(DashTxInject, SandboxRefusesTooManyInputs)
{
    auto ok  = tx_with_inputs(InjectSandbox::kMaxInputs);
    EXPECT_TRUE(InjectSandbox::vet(ok).ok()) << "exactly the cap must pass";

    auto bad = tx_with_inputs(InjectSandbox::kMaxInputs + 1);
    auto r = InjectSandbox::vet(bad);
    EXPECT_EQ(r.verdict, InjectSandbox::Verdict::TooManyInputs);
    EXPECT_STREQ(r.name(), "inject-sandbox-too-many-inputs");
    EXPECT_EQ(r.value, InjectSandbox::kMaxInputs + 1);
    EXPECT_EQ(r.threshold, InjectSandbox::kMaxInputs);
}

// (M3-3) SANDBOX bounds a single scriptSig (interpreter stack/alloc). A scriptSig
//        above kMaxScriptSigBytes fails CLOSED before the interpreter sees it.
TEST(DashTxInject, SandboxRefusesOversizeScriptSig)
{
    MutableTransaction tx = minimal_tx(0x40);
    tx.vin[0].scriptSig = to_script(std::vector<uint8_t>(InjectSandbox::kMaxScriptSigBytes + 1, 0x00));
    auto r = InjectSandbox::vet(tx);
    EXPECT_EQ(r.verdict, InjectSandbox::Verdict::ScriptSigTooLarge);
    EXPECT_STREQ(r.name(), "inject-sandbox-scriptsig-too-large");
    EXPECT_EQ(r.threshold, InjectSandbox::kMaxScriptSigBytes);
}

// (M3-4) SANDBOX bounds AGGREGATE scriptSig bytes across inputs (each under the
//        per-script cap, summing past the total). Fails CLOSED by name.
TEST(DashTxInject, SandboxRefusesTotalScriptSigOverflow)
{
    MutableTransaction tx;
    tx.version = 1; tx.type = 0; tx.locktime = 0;
    // 12 inputs * 9000 bytes = 108000 > kMaxTotalScriptSigBytes(100000), each
    // 9000 < kMaxScriptSigBytes(10000) so the per-script cap never binds first.
    for (int i = 0; i < 12; ++i) {
        TxIn in; in.prevout.hash = prevhash(static_cast<uint8_t>(i));
        in.prevout.index = static_cast<uint32_t>(i); in.sequence = 0xffffffffu;
        in.scriptSig = to_script(std::vector<uint8_t>(9000, 0x00));  // pushes, 0 sigops
        tx.vin.push_back(in);
    }
    TxOut out; out.value = 1000; tx.vout.push_back(out);
    auto r = InjectSandbox::vet(tx);
    EXPECT_EQ(r.verdict, InjectSandbox::Verdict::TotalScriptSigTooLarge);
    EXPECT_STREQ(r.name(), "inject-sandbox-total-scriptsig-too-large");
    EXPECT_EQ(r.threshold, InjectSandbox::kMaxTotalScriptSigBytes);
}

// (M3-5) SANDBOX bounds the CHECKSIG work (dashd's own legacy sigop rules). A
//        scriptSig stuffed with OP_CHECKSIG past kMaxLegacySigOps fails CLOSED.
TEST(DashTxInject, SandboxRefusesSigOpFlood)
{
    MutableTransaction tx = minimal_tx(0x50);
    // kMaxLegacySigOps+1 OP_CHECKSIG (0xac) bytes: 4001 bytes < per-script cap
    // and < total cap, so only the sigop bound can trip.
    tx.vin[0].scriptSig = to_script(std::vector<uint8_t>(InjectSandbox::kMaxLegacySigOps + 1, 0xac));
    auto r = InjectSandbox::vet(tx);
    EXPECT_EQ(r.verdict, InjectSandbox::Verdict::TooManySigOps);
    EXPECT_STREQ(r.name(), "inject-sandbox-too-many-sigops");
    EXPECT_GT(r.value, static_cast<uint64_t>(InjectSandbox::kMaxLegacySigOps));
    EXPECT_EQ(r.threshold, InjectSandbox::kMaxLegacySigOps);
}

// (M3-6) GLOBAL RATE LIMITER — COUNT cap. The (N+1)th event in a window is the
//        one refused; a refusal mutates nothing (window untouched).
TEST(DashTxInject, RateLimiterCountCap)
{
    InjectRateLimiter rl;
    const std::time_t t = 10'000;
    for (std::size_t i = 0; i < InjectRateLimiter::kMaxInjectsPerWindow; ++i)
        EXPECT_TRUE(rl.try_consume(100, t).ok()) << "under cap must pass at i=" << i;

    auto over = rl.try_consume(100, t);
    EXPECT_FALSE(over.ok());
    EXPECT_EQ(over.verdict, InjectRateLimiter::Verdict::CountExceeded);
    EXPECT_STREQ(over.name(), "inject-rate-limited-count");
    EXPECT_EQ(rl.count_in_window(), InjectRateLimiter::kMaxInjectsPerWindow)
        << "a refused attempt must not be recorded";
}

// (M3-7) GLOBAL RATE LIMITER — BYTE cap. Few large events exhaust the byte
//        budget while the count cap is untouched; recovers as the window ages.
TEST(DashTxInject, RateLimiterByteCap)
{
    InjectRateLimiter rl;
    const std::time_t t = 20'000;
    const uint64_t big = InjectRateLimiter::kMaxBytesPerWindow / 2;   // 2 fit, 3rd overflows
    EXPECT_TRUE(rl.try_consume(big, t).ok());
    EXPECT_TRUE(rl.try_consume(big, t).ok());
    auto over = rl.try_consume(big, t);
    EXPECT_FALSE(over.ok());
    EXPECT_EQ(over.verdict, InjectRateLimiter::Verdict::BytesExceeded);
    EXPECT_STREQ(over.name(), "inject-rate-limited-bytes");

    // After the window rolls forward, the old bytes age out and it recovers.
    auto later = rl.try_consume(big, t + InjectRateLimiter::kWindowSeconds);
    EXPECT_TRUE(later.ok()) << "the window must recover once old events expire";
}

// (M3-8) GLOBAL RATE LIMITER end-to-end through submit_inject: a flood of
//        distinct injects is throttled at the node-wide count cap, refused BY
//        NAME, and the limiter counts every ATTEMPT (charged before validity so
//        an invalid-inject flood is throttled too). Reward path never touched.
TEST(DashTxInject, SubmitInjectGlobalRateLimitedByName)
{
    UTXOViewCache utxo(nullptr);
    NodeCoinState st; arm_ncs(st, utxo);

    // The cap is 200 and a uint8 seed only spans 256, but distinct prevout
    // INDEX keeps each txid unique; drive cap+1 distinct injects in one window.
    const std::size_t cap = InjectRateLimiter::kMaxInjectsPerWindow;
    for (std::size_t i = 0; i < cap; ++i) {
        MutableTransaction tx = minimal_tx(0x01);
        tx.vin[0].prevout.index = static_cast<uint32_t>(i);   // unique txid
        auto r = st.submit_inject(tx);
        // Rejected by the validity gate (no coin), NOT rate-limited — the point
        // is the attempt was CHARGED against the window without being throttled.
        EXPECT_NE(r.cause, "inject-rate-limited-count")
            << "under the cap must not be rate-limited at i=" << i;
    }
    EXPECT_EQ(st.inject_rate_count(), cap) << "every attempt is charged before validity";

    MutableTransaction over = minimal_tx(0x01);
    over.vin[0].prevout.index = static_cast<uint32_t>(cap);
    auto r = st.submit_inject(over);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.cause, "inject-rate-limited-count")
        << "the (cap+1)th inject in a window is throttled by name";
}

// (M3-9) SANDBOX end-to-end through submit_inject: a pathological inject is
//        refused BY NAME and NEVER enters the pool (never reaches the consensus
//        interpreter or a template). Proves the bound sits in front of the gate.
TEST(DashTxInject, SubmitInjectSandboxRefusedByName)
{
    UTXOViewCache utxo(nullptr);
    NodeCoinState st; arm_ncs(st, utxo);

    auto bad = tx_with_inputs(InjectSandbox::kMaxInputs + 1);
    auto r = st.submit_inject(bad);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.cause, "inject-sandbox-too-many-inputs");
    EXPECT_EQ(st.inject_pool_size(), 0u)
        << "a sandbox-refused inject must never enter the pool";
}

// (M3-10) PER-PEER VOLUME cap on the relay path: a peer under the per-peer COUNT
//         cap is still bounded by BYTES/window. Refused as RateLimited by name,
//         and submit_fn is never called for the throttled frame.
TEST(DashTxInject, PeerInjectByteVolumeRateLimited)
{
    dash::NodeInjectSeen node_seen;
    dash::PeerInjectGuard peer;
    const std::uint32_t big =
        static_cast<std::uint32_t>(dash::PeerInjectGuard::kMaxInjectBytesPerPeerPerWindow / 2);

    int submit_calls = 0;
    auto stub = [&]() -> dash::InjectSubmitOutcome { ++submit_calls; return {true, "ok"}; };

    // Two big frames (each half the byte budget) fit; the third overflows it —
    // all well under the 30/window COUNT cap, so only the byte cap can trip.
    auto v1 = dash::ingest_peer_inject(true, node_seen, peer, prevhash(0x01), big, 7000, stub);
    EXPECT_EQ(v1.kind, dash::InjectRelayVerdict::Kind::Accepted);
    auto v2 = dash::ingest_peer_inject(true, node_seen, peer, prevhash(0x02), big, 7000, stub);
    EXPECT_EQ(v2.kind, dash::InjectRelayVerdict::Kind::Accepted);
    auto v3 = dash::ingest_peer_inject(true, node_seen, peer, prevhash(0x03), big, 7000, stub);
    EXPECT_EQ(v3.kind, dash::InjectRelayVerdict::Kind::RateLimited);
    EXPECT_EQ(v3.cause, "peer-rate-limited-bytes");
    EXPECT_EQ(submit_calls, 2) << "the byte-throttled frame must not reach submit";

    // The count cap is untouched (only 2 events recorded there).
    EXPECT_LT(peer.window.size(), dash::PeerInjectGuard::kMaxInjectsPerPeerPerWindow);

    // Recovers once the window rolls past the old byte events.
    auto later = dash::ingest_peer_inject(true, node_seen, peer, prevhash(0x04), big,
        7000 + dash::PeerInjectGuard::kWindowSeconds, stub);
    EXPECT_EQ(later.kind, dash::InjectRelayVerdict::Kind::Accepted)
        << "the per-peer byte window must recover as old events expire";
}

// (M3-11) DoS — SIZE CAP BEFORE THE RATE CHARGE. An oversize inject is refused
//         by the named oversize cause BEFORE the node-wide rate limiter is
//         charged, so an oversize-blob flood cannot drain the shared byte-window
//         (8 MB/min) and starve legitimate injects. Regression guard for the
//         charge-then-reject ordering bug: a big junk frame must cost the window
//         NOTHING. Reward path never reached.
TEST(DashTxInject, OversizeInjectRefusedBeforeRateCharge)
{
    UTXOViewCache utxo(nullptr);
    NodeCoinState st; arm_ncs(st, utxo);

    // A serialized tx whose size exceeds the per-tx cap (scriptPubKey alone).
    MutableTransaction big = minimal_tx(0x60);
    big.vout[0].scriptPubKey =
        to_script(std::vector<uint8_t>(TxInjectPool::kMaxInjectTxBytes + 64, 0x51));
    ASSERT_GT(::pack(big).get_span().size(), TxInjectPool::kMaxInjectTxBytes)
        << "the crafted tx must actually exceed the per-tx byte cap";

    auto r = st.submit_inject(big);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.cause, "inject-pool-oversize")
        << "an oversize inject must be refused by the named oversize cause";

    // THE FIX: the oversize attempt consumed NEITHER the count NOR the byte
    // window — it was rejected strictly before the rate limiter was charged.
    EXPECT_EQ(st.inject_rate_count(), 0u)
        << "an oversize blob must not be charged to the node-wide count window";
    EXPECT_EQ(st.inject_rate_bytes(), 0u)
        << "an oversize blob must not drain the node-wide byte window";
}

// (M3-12) DoS — LOCAL-vs-PEER BUDGET SPLIT. A peer flood that exhausts the
//         aggregate-PEER rate budget CANNOT starve the local operator's own
//         inject: the two origins draw on SEPARATE node-wide budgets. Peer-origin
//         attempts are throttled by their own named cause, while a local inject
//         still passes the rate gate. Regression guard for the shared-budget
//         starvation the split fixes. Reward path never touched.
TEST(DashTxInject, PeerFloodDoesNotStarveLocalInject)
{
    using Origin = NodeCoinState::InjectOrigin;
    UTXOViewCache utxo(nullptr);           // empty view: injects fail post-charge
    NodeCoinState st; arm_ncs(st, utxo);

    const std::size_t cap = InjectRateLimiter::kMaxInjectsPerWindow;
    // Exhaust the PEER count budget with `cap` distinct peer-origin attempts
    // (each rejected on the empty view AFTER being charged — a flood's shape).
    for (std::size_t i = 0; i < cap; ++i) {
        MutableTransaction tx = minimal_tx(0x01);
        tx.vin[0].prevout.index = static_cast<uint32_t>(i);   // unique txid
        auto r = st.submit_inject(tx, 0, 0, Origin::Peer);
        EXPECT_NE(r.cause, "inject-rate-limited-peers-count")
            << "under the peer cap must not be rate-limited at i=" << i;
    }
    EXPECT_EQ(st.inject_rate_count_peer(), cap)
        << "every peer attempt is charged to the PEER budget";

    // The (cap+1)th PEER inject is throttled on the PEER budget, by its own name.
    {
        MutableTransaction over = minimal_tx(0x01);
        over.vin[0].prevout.index = static_cast<uint32_t>(cap);
        auto r = st.submit_inject(over, 0, 0, Origin::Peer);
        EXPECT_FALSE(r.ok);
        EXPECT_EQ(r.cause, "inject-rate-limited-peers-count")
            << "the (cap+1)th PEER inject is throttled on the peer budget by name";
    }

    // INVARIANT: the peer flood did NOT touch the LOCAL budget. A local inject
    // still passes the rate gate — it fails later on the empty view, NOT on the
    // rate limiter (never 'inject-rate-limited-*').
    MutableTransaction local = minimal_tx(0x02);
    auto rl = st.submit_inject(local, 0, 0, Origin::Local);
    EXPECT_FALSE(rl.ok) << "empty view: the local inject is unpriceable, not accepted";
    EXPECT_EQ(rl.cause, "inject-unpriceable")
        << "a local inject must clear the rate gate despite the peer flood";
    EXPECT_EQ(st.inject_rate_count(), 1u)
        << "only the single local attempt is charged to the LOCAL budget";
}


// ── Slice B (#157): the arm closure's PEER sink charges the PEER budget ──────
// Regression guard for the Slice-B re-land conflict resolution. main_dash's
// arm_tx_inject installs the p2p tx_inject sink as a closure that calls
// submit_inject with InjectOrigin::Peer. The stale orphan branch installed it
// with the DEFAULT origin (Local), which would re-merge the peer budget into
// the operator's local one and undo M3's anti-starvation split. This KAT builds
// the EXACT sink-closure shape main_dash installs and floods through IT (not a
// bare submit_inject with an explicit origin), proving the peer path charges the
// PEER budget and leaves the LOCAL budget untouched.
TEST(DashTxInject, SliceBArmSinkChargesPeerBudgetNotLocal)
{
    using Origin = NodeCoinState::InjectOrigin;
    UTXOViewCache utxo(nullptr);            // empty view: injects fail post-charge
    NodeCoinState st; arm_ncs(st, utxo);

    // The peer sink EXACTLY as main_dash's arm_tx_inject installs it -- built
    // through the SAME shared helper, so if main_dash's sink ever drops the
    // Origin::Peer arg (re-merging the budgets) this KAT builds the regressed
    // shape too and fails, instead of exercising a divergent test-local copy.
    auto peer_sink = dash::coin::make_peer_inject_sink(st);

    const std::size_t cap = InjectRateLimiter::kMaxInjectsPerWindow;
    for (std::size_t i = 0; i < cap; ++i) {
        MutableTransaction tx = minimal_tx(0x01);
        tx.vin[0].prevout.index = static_cast<uint32_t>(i);   // unique txid
        auto r = peer_sink(tx, 0, 0);
        EXPECT_NE(r.cause, "inject-rate-limited-peers-count")
            << "under the peer cap the sink must not be rate-limited at i=" << i;
    }
    EXPECT_EQ(st.inject_rate_count_peer(), cap)
        << "the peer sink must charge every attempt to the PEER budget";
    EXPECT_EQ(st.inject_rate_count(), 0u)
        << "the peer sink must NOT touch the LOCAL budget";

    // The (cap+1)th through the sink is throttled on the PEER budget by name.
    {
        MutableTransaction over = minimal_tx(0x01);
        over.vin[0].prevout.index = static_cast<uint32_t>(cap);
        auto r = peer_sink(over, 0, 0);
        EXPECT_FALSE(r.ok);
        EXPECT_EQ(r.cause, "inject-rate-limited-peers-count");
    }

    // A LOCAL operator inject still clears the rate gate despite the peer flood
    // (fails later on the empty view, never on the rate limiter).
    MutableTransaction local = minimal_tx(0x02);
    auto rl = st.submit_inject(local, 0, 0, Origin::Local);
    EXPECT_FALSE(rl.ok);
    EXPECT_EQ(rl.cause, "inject-unpriceable")
        << "a local inject must clear the rate gate despite a peer flood";
    EXPECT_EQ(st.inject_rate_count(), 1u)
        << "only the single local attempt is charged to the LOCAL budget";
}


// ── Slice 2 (#157 M3 status telemetry): submit_inject's rate-limit / sandbox ──
// refusal branches also TALLY the refusal into the read-only status snapshot
// (core::obs::inject_status()), the one the /api/tx-inject-status endpoint reads.
// The snapshot is process-global (shared across the whole test binary), so these
// KATs assert DELTAS from a baseline, never absolute values.

// (S2-1) A rate refusal increments the counter for the RIGHT scope+verdict and
//        NO other; the gate's refuse-by-name verdict is unchanged by the tally.
TEST(DashTxInject, RateLimitRefusalIncrementsStatusCounter)
{
    auto& obs = core::obs::inject_status();

    // ---- LOCAL scope, COUNT verdict ----
    {
        UTXOViewCache utxo(nullptr);
        NodeCoinState st; arm_ncs(st, utxo);

        const std::size_t cap = InjectRateLimiter::kMaxInjectsPerWindow;
        for (std::size_t i = 0; i < cap; ++i) {          // fill the LOCAL window to cap
            MutableTransaction tx = minimal_tx(0x01);
            tx.vin[0].prevout.index = static_cast<uint32_t>(i);
            st.submit_inject(tx);                        // Local origin (default)
        }
        const auto local_before  = obs.rl_local_count_refused.load();
        const auto peer_before   = obs.rl_peer_count_refused.load();
        const auto lbytes_before = obs.rl_local_bytes_refused.load();

        MutableTransaction over = minimal_tx(0x01);
        over.vin[0].prevout.index = static_cast<uint32_t>(cap);
        auto r = st.submit_inject(over);
        EXPECT_FALSE(r.ok);
        EXPECT_EQ(r.cause, "inject-rate-limited-count")   // gate verdict UNCHANGED
            << "the tally must not alter the refuse-by-name verdict";
        EXPECT_EQ(obs.rl_local_count_refused.load(), local_before + 1)
            << "a Local count refusal must bump rl_local_count_refused";
        EXPECT_EQ(obs.rl_peer_count_refused.load(), peer_before)
            << "a Local refusal must not touch the Peer tally";
        EXPECT_EQ(obs.rl_local_bytes_refused.load(), lbytes_before)
            << "a COUNT refusal must not touch the BYTES tally";
    }

    // ---- PEER scope, COUNT verdict ----
    {
        UTXOViewCache utxo(nullptr);
        NodeCoinState st; arm_ncs(st, utxo);
        using Origin = NodeCoinState::InjectOrigin;

        const std::size_t cap = InjectRateLimiter::kMaxInjectsPerWindow;
        for (std::size_t i = 0; i < cap; ++i) {          // fill the PEER window to cap
            MutableTransaction tx = minimal_tx(0x02);
            tx.vin[0].prevout.index = static_cast<uint32_t>(i);
            st.submit_inject(tx, 0, 0, Origin::Peer);
        }
        const auto peer_before  = obs.rl_peer_count_refused.load();
        const auto local_before = obs.rl_local_count_refused.load();

        MutableTransaction over = minimal_tx(0x02);
        over.vin[0].prevout.index = static_cast<uint32_t>(cap);
        auto r = st.submit_inject(over, 0, 0, Origin::Peer);
        EXPECT_FALSE(r.ok);
        EXPECT_EQ(r.cause, "inject-rate-limited-peers-count");
        EXPECT_EQ(obs.rl_peer_count_refused.load(), peer_before + 1)
            << "a Peer count refusal must bump rl_peer_count_refused";
        EXPECT_EQ(obs.rl_local_count_refused.load(), local_before)
            << "a Peer refusal must not touch the Local tally";
    }
}

// (S2-2) A sandbox refusal increments sb_refused_total + the by-cause counter
//        for the tripped bound, and NO other cause; the refuse-by-name verdict
//        is unchanged and the inject never enters the pool.
TEST(DashTxInject, SandboxRefusalIncrementsStatusCounter)
{
    auto& obs = core::obs::inject_status();
    UTXOViewCache utxo(nullptr);
    NodeCoinState st; arm_ncs(st, utxo);

    const auto total_before   = obs.sb_refused_total.load();
    const auto inputs_before  = obs.sb_refused_inputs.load();
    const auto outputs_before = obs.sb_refused_outputs.load();

    auto bad = tx_with_inputs(InjectSandbox::kMaxInputs + 1);   // too-many-inputs
    auto r = st.submit_inject(bad);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(r.cause, "inject-sandbox-too-many-inputs")        // gate verdict UNCHANGED
        << "the tally must not alter the refuse-by-name verdict";
    EXPECT_EQ(st.inject_pool_size(), 0u)
        << "a sandbox-refused inject must never enter the pool";
    EXPECT_EQ(obs.sb_refused_total.load(), total_before + 1)
        << "any sandbox refusal must bump the running total";
    EXPECT_EQ(obs.sb_refused_inputs.load(), inputs_before + 1)
        << "a too-many-inputs refusal must bump sb_refused_inputs";
    EXPECT_EQ(obs.sb_refused_outputs.load(), outputs_before)
        << "the too-many-inputs cause must not bump a different by-cause tally";
}

// (S2-3) The added tallies do NOT change the gate's ACCEPT verdict: a green-path
//        inject still succeeds and leaves EVERY refusal tally flat (a success is
//        never counted as a refusal).
TEST(DashTxInject, StatusCountersLeaveAcceptVerdictUnchanged)
{
    auto& obs = core::obs::inject_status();
    Key k(0xa1);
    uint256 prev = prevhash(0x77);
    auto tx = make_signed_spend(k, prev, 100'000);   // fee 0 (injected)

    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);

    const auto rl_local_c = obs.rl_local_count_refused.load();
    const auto rl_local_b = obs.rl_local_bytes_refused.load();
    const auto rl_peer_c  = obs.rl_peer_count_refused.load();
    const auto rl_peer_b  = obs.rl_peer_bytes_refused.load();
    const auto sb_total   = obs.sb_refused_total.load();

    auto r = st.submit_inject(tx);
    EXPECT_TRUE(r.ok) << "a valid inject must still be ACCEPTED (cause=" << r.cause << ")";
    EXPECT_EQ(r.cause, "ok");
    EXPECT_EQ(st.inject_pool_size(), 1u);

    // Not one refusal tally moved — the accept path stores none.
    EXPECT_EQ(obs.rl_local_count_refused.load(), rl_local_c);
    EXPECT_EQ(obs.rl_local_bytes_refused.load(), rl_local_b);
    EXPECT_EQ(obs.rl_peer_count_refused.load(),  rl_peer_c);
    EXPECT_EQ(obs.rl_peer_bytes_refused.load(),  rl_peer_b);
    EXPECT_EQ(obs.sb_refused_total.load(),       sb_total);

    // The accept also PUBLISHED the window + caps mirror (updated_at != 0 => the
    // endpoint renders rate_limit/sandbox rather than null), with the caps set.
    EXPECT_NE(obs.updated_at.load(), 0);
    EXPECT_EQ(obs.rl_max_per_window.load(), InjectRateLimiter::kMaxInjectsPerWindow);
    EXPECT_EQ(obs.sb_max_inputs.load(), InjectSandbox::kMaxInputs);
    EXPECT_GE(obs.rl_local_in_window.load(), 1u)
        << "the accepted local inject must show in the mirrored window occupancy";
}

// (S2, A11) An inject whose expiry_height the tip passes leaves the inject
// pool and the mempool on the tip advance itself, without a second submit.
TEST(DashTxInject, ExpiredInjectReapedOnTipAdvance)
{
    Key k(0xa7);
    uint256 prev = prevhash(0x77);
    auto tx = make_signed_spend(k, prev, 100'000);   // fee 0
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    auto r = st.submit_inject(tx, 0, /*expiry_height=*/101, NodeCoinState::InjectOrigin::Local, /*max_fee=*/0);
    ASSERT_TRUE(r.ok) << r.cause;
    EXPECT_EQ(st.inject_pool_size(), 1u);
    st.set_tip(101, prevhash(0x11), 0x1d00ffff, 0, 76, 16);   // next block 102 > expiry 101
    EXPECT_EQ(st.inject_pool_size(), 0u) << "reaped on the tip advance";
    EXPECT_FALSE(st.mempool().get_entry(dash_txid(tx)).has_value()) << "and evicted from the mempool";
}

// (#2122) An expired inject that a peer relays back is an ordinary mempool tx.
// The expiry withdrew its priority delta along with the entry, so the copy has
// no priority, and the inject ledger does not track it again (the operator's
// expiry_height holds).
TEST(DashTxInject, ExpiredInjectRelayedBackIsAnOrdinaryTx)
{
    Key k(0xa8);
    uint256 prev = prevhash(0x78);
    auto tx = make_signed_spend(k, prev, 100'000);   // fee 0
    const uint256 id = dash_txid(tx);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    auto r = st.submit_inject(tx, 0, /*expiry_height=*/101, NodeCoinState::InjectOrigin::Local, /*max_fee=*/0);
    ASSERT_TRUE(r.ok) << r.cause;
    ASSERT_EQ(st.mempool().inject_txids_in_pool().size(), 1u);
    st.set_tip(101, prevhash(0x11), 0x1d00ffff, 0, 76, 16);   // next block 102 > expiry 101
    ASSERT_EQ(st.inject_pool_size(), 0u);
    ASSERT_FALSE(st.mempool().get_entry(id).has_value());

    // A peer relays the same tx back.
    ASSERT_TRUE(st.mempool().add_tx(tx));
    const auto e = st.mempool().get_entry(id);
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->fee_delta, 0u) << "no inject priority left";
    EXPECT_EQ(e->modified_fee(), e->fee);
    EXPECT_TRUE(st.mempool().inject_txids_in_pool().empty());
    st.reconcile_inject_pool();
    EXPECT_EQ(st.inject_pool_size(), 0u) << "the inject ledger does not track it again";
    EXPECT_FALSE(st.inject_entry(id).has_value());
}

// (#2122) An inject that leaves the pool outside a block (size trim, age
// sweep, an islock conflict: remove_tx here) keeps its priority delta while
// the ledger holds its released record, so a copy relayed back within the
// undo-keep depth is re-tracked. Once the record is pruned the delta goes
// too, and a copy relayed back after that is an ordinary tx.
TEST(DashTxInject, PrunedReleasedInjectRelayedBackIsAnOrdinaryTx)
{
    Key k(0xa9);
    uint256 prev = prevhash(0x79);
    auto tx = make_signed_spend(k, prev, 100'000);   // fee 0
    const uint256 id = dash_txid(tx);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    auto r = st.submit_inject(tx, 0, /*expiry_height=*/0, NodeCoinState::InjectOrigin::Local, /*max_fee=*/0);
    ASSERT_TRUE(r.ok) << r.cause;

    // It leaves the pool outside a block; the reconcile releases it.
    st.mempool().remove_tx(id);
    st.reconcile_inject_pool();
    ASSERT_EQ(st.inject_pool_size(), 0u);
    const auto held = st.mempool().inject_delta_txids_outside_pool();
    ASSERT_EQ(std::count(held.begin(), held.end(), id), 1)
        << "the delta stays while the released record stands";

    // At the last tip the record is still kept, the delta stays.
    const uint32_t d = Mempool::kConfirmedInjectDepth;
    st.set_tip(100 + d, prevhash(0x12), 0x1d00ffff, 0, 76, 16);
    const auto still = st.mempool().inject_delta_txids_outside_pool();
    EXPECT_EQ(std::count(still.begin(), still.end(), id), 1);

    // One block further the record is pruned and the delta with it.
    st.set_tip(100 + d + 1, prevhash(0x13), 0x1d00ffff, 0, 76, 16);
    const auto after = st.mempool().inject_delta_txids_outside_pool();
    EXPECT_EQ(std::count(after.begin(), after.end(), id), 0)
        << "no record, no delta";

    // A peer relays the same tx back.
    ASSERT_TRUE(st.mempool().add_tx(tx));
    const auto e = st.mempool().get_entry(id);
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->fee_delta, 0u) << "no inject priority left";
    EXPECT_TRUE(st.mempool().inject_txids_in_pool().empty());
    st.reconcile_inject_pool();
    EXPECT_EQ(st.inject_pool_size(), 0u) << "the inject ledger does not track it again";
}

// (#2122) Within the undo-keep depth the same relayed copy is the inject
// again: its delta stood, and the reconcile re-tracks it from the released
// record.
TEST(DashTxInject, ReleasedInjectRelayedBackWithinTheKeepIsReTracked)
{
    Key k(0xaa);
    uint256 prev = prevhash(0x7a);
    auto tx = make_signed_spend(k, prev, 100'000);   // fee 0
    const uint256 id = dash_txid(tx);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    auto r = st.submit_inject(tx, 0, /*expiry_height=*/5000, NodeCoinState::InjectOrigin::Local, /*max_fee=*/0);
    ASSERT_TRUE(r.ok) << r.cause;
    st.mempool().remove_tx(id);
    st.reconcile_inject_pool();
    ASSERT_EQ(st.inject_pool_size(), 0u);

    st.set_tip(101, prevhash(0x11), 0x1d00ffff, 0, 76, 16);
    ASSERT_TRUE(st.mempool().add_tx(tx));
    const auto e = st.mempool().get_entry(id);
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->fee_delta, Mempool::INJECT_FEE_DELTA) << "the delta stood";
    st.reconcile_inject_pool();
    EXPECT_EQ(st.inject_pool_size(), 1u) << "re-tracked from the released record";
    const auto ie = st.inject_entry(id);
    ASSERT_TRUE(ie.has_value());
    EXPECT_EQ(ie->expiry_height, 5000) << "with its original expiry";
}

// (#2122) A released record whose expiry the next block passes is dropped,
// and its priority delta with it, as for a tracked inject. A copy a peer
// relays back after that is an ordinary tx, and the reconcile does not
// re-track it.
TEST(DashTxInject, ExpiredReleasedRecordIsDroppedWithItsDelta)
{
    Key k(0xab);
    uint256 prev = prevhash(0x7b);
    auto tx = make_signed_spend(k, prev, 100'000);   // fee 0
    const uint256 id = dash_txid(tx);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    auto r = st.submit_inject(tx, 0, /*expiry_height=*/110, NodeCoinState::InjectOrigin::Local, /*max_fee=*/0);
    ASSERT_TRUE(r.ok) << r.cause;

    // It leaves the pool outside a block at tip 105; the reconcile releases it.
    st.set_tip(105, prevhash(0x15), 0x1d00ffff, 0, 76, 16);
    st.mempool().remove_tx(id);
    st.reconcile_inject_pool();
    ASSERT_EQ(st.inject_pool_size(), 0u);
    ASSERT_TRUE(st.inject_pool().has_released(id));

    // Tip 109: the next block (110) does not pass the expiry. Record and
    // delta stay.
    st.set_tip(109, prevhash(0x19), 0x1d00ffff, 0, 76, 16);
    EXPECT_TRUE(st.inject_pool().has_released(id));
    const auto held = st.mempool().inject_delta_txids_outside_pool();
    EXPECT_EQ(std::count(held.begin(), held.end(), id), 1);

    // Tip 110: the next block (111) passes it.
    st.set_tip(110, prevhash(0x1a), 0x1d00ffff, 0, 76, 16);
    EXPECT_FALSE(st.inject_pool().has_released(id)) << "no released record";
    const auto after = st.mempool().inject_delta_txids_outside_pool();
    EXPECT_EQ(std::count(after.begin(), after.end(), id), 0) << "no delta";

    // A peer relays the same tx back at tip 120.
    st.set_tip(120, prevhash(0x20), 0x1d00ffff, 0, 76, 16);
    ASSERT_TRUE(st.mempool().add_tx(tx));
    const auto e = st.mempool().get_entry(id);
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->fee_delta, 0u) << "no inject priority left";
    EXPECT_TRUE(st.mempool().inject_txids_in_pool().empty());
    st.reconcile_inject_pool();
    EXPECT_EQ(st.inject_pool_size(), 0u) << "the inject ledger does not track it again";
    EXPECT_FALSE(st.inject_entry(id).has_value());
}

// (#2122) A copy relayed back while the released record stands carries the
// delta. When the next reconcile is the one whose next block passes the
// record's expiry, that copy is withdrawn (out of the mempool, no delta). It
// is not re-tracked from the record, and not tracked fresh with expiry 0.
TEST(DashTxInject, ExpiredReleasedRecordWithdrawsItsRelayedCopy)
{
    Key k(0xac);
    uint256 prev = prevhash(0x7c);
    auto tx = make_signed_spend(k, prev, 100'000);   // fee 0
    const uint256 id = dash_txid(tx);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    auto r = st.submit_inject(tx, 0, /*expiry_height=*/110, NodeCoinState::InjectOrigin::Local, /*max_fee=*/0);
    ASSERT_TRUE(r.ok) << r.cause;
    st.mempool().remove_tx(id);
    st.reconcile_inject_pool();
    ASSERT_TRUE(st.inject_pool().has_released(id));

    // A peer relays it back; no reconcile runs before the tip reaches 110.
    ASSERT_TRUE(st.mempool().add_tx(tx));
    {
        const auto back = st.mempool().get_entry(id);
        ASSERT_TRUE(back.has_value());
        ASSERT_EQ(back->fee_delta, Mempool::INJECT_FEE_DELTA) << "the delta stood with the record";
    }
    st.set_tip(110, prevhash(0x1a), 0x1d00ffff, 0, 76, 16);   // next block 111 > expiry 110
    EXPECT_FALSE(st.inject_entry(id).has_value()) << "not tracked";
    EXPECT_EQ(st.inject_pool_size(), 0u);
    EXPECT_FALSE(st.inject_pool().has_released(id));
    EXPECT_FALSE(st.mempool().get_entry(id).has_value()) << "withdrawn from the mempool";
    const auto held = st.mempool().inject_delta_txids_outside_pool();
    EXPECT_EQ(std::count(held.begin(), held.end(), id), 0) << "no delta";

    // Relayed again, it is an ordinary tx.
    ASSERT_TRUE(st.mempool().add_tx(tx));
    const auto e = st.mempool().get_entry(id);
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->fee_delta, 0u);
    st.reconcile_inject_pool();
    EXPECT_FALSE(st.inject_entry(id).has_value());
}

// (#2122) An expired released record removes only a copy that carries the
// inject delta. Here the released record stands while the pool holds an
// ordinary copy of the same txid with no inject delta (the state after a
// refused retrack: the delta is gone, the record stays, and a peer relays the
// tx). When the next block passes the record's expiry the record goes and the
// copy stays in the pool as an ordinary tx, as a copy relayed after the
// expiry does.
TEST(DashTxInject, ExpiredReleasedRecordLeavesAnOrdinaryCopyInThePool)
{
    Key k(0xad);
    uint256 prev = prevhash(0x7d);
    auto tx = make_signed_spend(k, prev, 100'000);   // fee 0
    const uint256 id = dash_txid(tx);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    auto r = st.submit_inject(tx, 0, /*expiry_height=*/110, NodeCoinState::InjectOrigin::Local, /*max_fee=*/0);
    ASSERT_TRUE(r.ok) << r.cause;

    // It leaves the pool outside a block; the reconcile releases it.
    st.mempool().remove_tx(id);
    st.reconcile_inject_pool();
    ASSERT_EQ(st.inject_pool_size(), 0u);
    ASSERT_TRUE(st.inject_pool().has_released(id));

    // The delta goes while the record stays, then a peer relays the tx.
    ASSERT_TRUE(st.mempool().drop_inject_delta_outside_pool(id));
    ASSERT_TRUE(st.mempool().add_tx(tx));
    {
        const auto copy = st.mempool().get_entry(id);
        ASSERT_TRUE(copy.has_value());
        ASSERT_EQ(copy->fee_delta, 0u) << "an ordinary copy";
    }
    ASSERT_TRUE(st.mempool().inject_txids_in_pool().empty());

    // Tip 109: the next block (110) does not pass the expiry. The record
    // stands, the copy is not tracked, and it stays.
    st.set_tip(109, prevhash(0x19), 0x1d00ffff, 0, 76, 16);
    ASSERT_TRUE(st.inject_pool().has_released(id));
    ASSERT_EQ(st.inject_pool_size(), 0u);
    ASSERT_TRUE(st.mempool().get_entry(id).has_value());

    // Tip 110: the next block (111) passes it. The record goes, the copy
    // stays.
    st.set_tip(110, prevhash(0x1a), 0x1d00ffff, 0, 76, 16);
    EXPECT_FALSE(st.inject_pool().has_released(id)) << "no released record";
    EXPECT_FALSE(st.inject_entry(id).has_value()) << "not tracked";
    EXPECT_EQ(st.inject_pool_size(), 0u);
    const auto e = st.mempool().get_entry(id);
    ASSERT_TRUE(e.has_value()) << "the ordinary copy stays in the pool";
    EXPECT_EQ(e->fee_delta, 0u);
    EXPECT_EQ(e->modified_fee(), e->fee);
    EXPECT_TRUE(st.mempool().inject_txids_in_pool().empty());
    const auto held = st.mempool().inject_delta_txids_outside_pool();
    EXPECT_EQ(std::count(held.begin(), held.end(), id), 0) << "no delta";
}

// (S2) The full UTXO set prices an inject whose input is older than any
// forward view (the 71-of-170 case): the same tx is inject-unpriceable on an
// accrual view and admitted against the full set; a fee-paying one is refused
// by the operator's max_fee 0 with the fee computed from the full set.
TEST(DashMempool, InjectPricedFromFullView)
{
    using namespace dash_utxo_full;
    Key k(0xb7);
    const uint256 prevA = prevhash(0x81), prevB = prevhash(0x82);
    auto zero_fee = make_signed_spend(k, prevA, 100'000);
    auto paying = make_signed_spend(k, prevB, 90'000);

    // Accrual view that never saw the coin's block.
    {
        UTXOViewCache accrual(nullptr);
        NodeCoinState st; arm_ncs(st, accrual);
        auto r = st.submit_inject(zero_fee, 0, 0, NodeCoinState::InjectOrigin::Local, 0);
        EXPECT_FALSE(r.ok);
        EXPECT_EQ(r.cause, "inject-unpriceable");
    }
    // The full set holds both coins (created at h=500, long before the base).
    TempDir tmp("inject");
    dash::coin::UtxoLane lane;
    SnapCoin a, b;
    a.op = Outpoint(prevA, 0);
    a.coin = Coin(100'000, to_script(k.spk), 500, false);
    b.op = Outpoint(prevB, 0);
    b.coin = Coin(100'000, to_script(k.spk), 500, false);
    ASSERT_TRUE(open_full_set(lane, tmp, {a, b}, 2000, prevhash(0x99)));
    NodeCoinState st; arm_ncs(st, *lane.cache());
    auto r = st.submit_inject(zero_fee, 0, 0, NodeCoinState::InjectOrigin::Local, 0);
    EXPECT_TRUE(r.ok) << r.cause;
    auto e = st.mempool().get_entry(dash_txid(zero_fee));
    ASSERT_TRUE(e.has_value());
    EXPECT_TRUE(e->fee_fold_proven);
    EXPECT_EQ(e->fee, 0u);
    auto r2 = st.submit_inject(paying, 0, 0, NodeCoinState::InjectOrigin::Local, 0);
    EXPECT_FALSE(r2.ok);
    EXPECT_EQ(r2.cause, "inject-fee-above-max");
}

// (S3a, A1) The script check is armed by default whenever an at-tip
// scriptPubKey source exists; the operator can opt out.
TEST(DashTxInject, CheckscriptsArmResolverDefaultOnWithView)
{
    using dash::coin::resolve_checkscripts_arm;
    EXPECT_TRUE(resolve_checkscripts_arm(false, false, /*view=*/true, false).on);
    EXPECT_STREQ(resolve_checkscripts_arm(false, false, true, false).reason, "default-on (view-backed)");
    EXPECT_TRUE(resolve_checkscripts_arm(false, false, false, /*fold=*/true).on);
    EXPECT_STREQ(resolve_checkscripts_arm(true, false, true, false).reason, "explicit");
    EXPECT_FALSE(resolve_checkscripts_arm(true, /*off=*/true, true, true).on);
    EXPECT_FALSE(resolve_checkscripts_arm(false, false, false, false).on);
    EXPECT_FALSE(resolve_checkscripts_arm(true, false, false, false).on) << "explicit with no source stays off";
}

// (VERIFY-S2 Must-Fix 1) An output with value 0 and an empty scriptPubKey is
// the shape the view's is_spent() sentinel reads as "no coin": the full set's
// lane refuses a block that creates one (utxo-spent-shaped-output) and, at
// the second refusal, withholds for good. dashd never relays such a tx (an
// empty scriptPubKey is non-standard), so only our own inject lane could put
// one into a block we mine: the gate refuses it by name, before pricing, and
// rolls nothing into the pool. A value-0 output WITH a script (OP_RETURN) and
// a valued output with an empty script are ordinary and still admitted.
TEST(DashTxInject, SpentShapedOutputRefusedAtAdmissionByName)
{
    Key k(0x5b);
    const uint256 prev = prevhash(0xe5), prev2 = prevhash(0xe6);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    utxo.add_coin(Outpoint(prev2, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);

    TxOut change; change.value = 90'000; change.scriptPubKey = to_script(k.spk);
    TxOut spent_shaped; spent_shaped.value = 0;               // value 0, empty script
    const auto bad = make_signed_spend_outs(k, prev, {change, spent_shaped});
    EXPECT_STREQ(Mempool::inject_gate_name(mp.add_inject(bad)), "inject-spent-shaped-output");
    EXPECT_FALSE(mp.get_entry(dash_txid(bad)).has_value()) << "nothing admitted";
    EXPECT_TRUE(mp.inject_txids_in_pool().empty()) << "no priority delta left behind";
    {
        auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
        EXPECT_TRUE(selected.empty());
        EXPECT_EQ(fees, 0u);
    }
    // The same shape as the only output.
    const auto bad_only = make_signed_spend(k, prev, 0);
    EXPECT_STREQ(Mempool::inject_gate_name(mp.add_inject(bad_only)), "inject-spent-shaped-output");

    // A value-0 output that carries a script is an ordinary output.
    TxOut burn; burn.value = 0; burn.scriptPubKey = to_script({0x6a});   // OP_RETURN
    const auto ok_burn = make_signed_spend_outs(k, prev, {change, burn});
    EXPECT_EQ(mp.add_inject(ok_burn), Mempool::InjectGate::Ok);
    // So is a valued output with an empty script.
    const auto ok_valued = make_signed_spend(k, prev2, 90'000);
    EXPECT_EQ(mp.add_inject(ok_valued), Mempool::InjectGate::Ok);
}

// (VERIFY-S2 Must-Fix 1, the relay seam) A peer that is not a dashd can relay
// the same shape (dashd itself never does). add_tx refuses it too, so no path
// serves a tx whose block our own full set would refuse.
// H0 (VERIFY-H0-S0-S1 N-H0-1): an injected type-8 asset lock that fails
// CheckAssetLockTx is refused at admission by name (the selector's type-8
// gate is the belt). The check is chain-state independent, so it answers
// before the script-check requirement; a lock Dash Core accepts goes on to the
// next gates.
TEST(DashTxInject, InvalidAssetLockRefusedAtAdmissionByName)
{
    Mempool mp;   // no script check armed: the shape gates answer first
    auto lock = [](uint8_t payload_version, bool p2sh_credit) {
        MutableTransaction tx;
        tx.version = 3; tx.type = 8;
        TxIn in; in.prevout.hash = prevhash(0xa8); in.prevout.index = 0;
        in.sequence = 0xffffffffu; tx.vin.push_back(in);
        TxOut marker; marker.value = 50'000; marker.scriptPubKey = to_script({0x6a, 0x00});
        tx.vout.push_back(marker);
        dash::coin::vendor::CAssetLockPayload pl; pl.nVersion = payload_version;
        TxOut credit; credit.value = 50'000;
        if (p2sh_credit) {
            std::vector<uint8_t> spk{0xa9, 0x14};
            spk.resize(22, 0x42);
            spk.push_back(0x87);
            credit.scriptPubKey = to_script(spk);
        } else {
            std::vector<uint8_t> spk{0x76, 0xa9, 0x14};
            spk.resize(23, 0x42);
            spk.push_back(0x88); spk.push_back(0xac);
            credit.scriptPubKey = to_script(spk);
        }
        pl.creditOutputs.push_back(credit);
        auto ps = ::pack(pl); auto sp = ps.get_span();
        tx.extra_payload.assign(reinterpret_cast<const unsigned char*>(sp.data()),
                                reinterpret_cast<const unsigned char*>(sp.data()) + sp.size());
        return tx;
    };
    const auto v2 = lock(2, false);
    const auto p2sh = lock(1, true);
    ASSERT_FALSE(dash::coin::check_asset_lock_tx(v2));
    ASSERT_FALSE(dash::coin::check_asset_lock_tx(p2sh));
    EXPECT_STREQ(Mempool::inject_gate_name(mp.add_inject(v2)), "inject-bad-assetlocktx");
    EXPECT_STREQ(Mempool::inject_gate_name(mp.add_inject(p2sh)), "inject-bad-assetlocktx");
    EXPECT_FALSE(mp.get_entry(dash_txid(v2)).has_value());
    EXPECT_TRUE(mp.inject_txids_in_pool().empty());
    // Control: a valid lock passes this gate (and stops at the next one).
    const auto good = lock(1, false);
    ASSERT_TRUE(dash::coin::check_asset_lock_tx(good));
    EXPECT_EQ(mp.add_inject(good), Mempool::InjectGate::ScriptCheckUnarmed);
}

TEST(DashMempool, RelaySeamNeverAdmitsASpentShapedOutput)
{
    Key k(0x5c);
    const uint256 prev = prevhash(0xe8);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);
    TxOut change; change.value = 90'000; change.scriptPubKey = to_script(k.spk);
    TxOut spent_shaped; spent_shaped.value = 0;
    const auto bad = make_signed_spend_outs(k, prev, {change, spent_shaped});
    EXPECT_FALSE(mp.add_tx(bad)) << "a relayed (value 0, empty script) output is never admitted";
    EXPECT_FALSE(mp.get_entry(dash_txid(bad)).has_value());
    auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    EXPECT_TRUE(selected.empty());
    EXPECT_EQ(fees, 0u);
    // The tx without that output is relayed as before.
    EXPECT_TRUE(mp.add_tx(make_signed_spend_outs(k, prev, {change})));
}

// (VERIFY-S2 S-2) An inject confirmed in a block that a reorg takes out is put
// back into the inject set by the rewind (dashd peers will not relay a
// zero-fee tx, so ours may be its only copy), through the normal admission
// gate, and leaves it again when the new branch confirms it.
TEST(DashTxInject, InjectInARewoundBlockIsBackInTheInjectSet)
{
    using namespace dash_utxo_full;
    Key k(0xc3);
    const uint256 prevA = prevhash(0x83);
    const auto inj = make_signed_spend(k, prevA, 100'000);   // zero fee

    constexpr uint32_t kB = 2000;
    TempDir tmp("rewind-inject");
    dash::coin::UtxoLane lane;
    SnapCoin a;
    a.op = Outpoint(prevA, 0);
    a.coin = Coin(100'000, to_script(k.spk), 500, false);
    const BlockType base_block = block(fake_hash(1999), {coinbase(50, 1999)}, 1999);
    const uint256 base_hash = hash_of(base_block);
    ASSERT_TRUE(open_full_set(lane, tmp, {a}, kB, base_hash));
    Chain chain;
    chain.hashes[kB] = base_hash;
    lane.set_hash_at_fn(chain.fn());
    lane.set_request_block_fn([](uint32_t) { return true; });
    Mempool mp;
    lane.attach(mp);
    arm_script_check(mp);
    lane.on_header_tip(kB);
    ASSERT_EQ(mp.add_inject(inj, /*max_fee=*/0), Mempool::InjectGate::Ok);

    // a1 confirms the inject: it leaves the pool.
    const BlockType a1 = block(base_hash, {coinbase(50, 2001), inj}, 2001);
    chain.hashes[kB + 1] = hash_of(a1);
    lane.on_block_connected(a1, kB + 1);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(a1));
    ASSERT_TRUE(mp.inject_txids_in_pool().empty());
    ASSERT_FALSE(mp.get_entry(dash_txid(inj)).has_value());

    // a1 leaves the header chain's best: the rewind puts the inject back.
    chain.hashes[kB + 1] = fake_hash(6001);
    lane.on_header_tip(kB + 1);
    ASSERT_EQ(lane.full_status().rewinds, 1u);
    ASSERT_EQ(lane.cache()->get_best_block(), base_hash);
    const auto back = mp.inject_txids_in_pool();
    ASSERT_EQ(back.size(), 1u) << "the rewound block's inject is back in the inject set";
    EXPECT_EQ(back[0], dash_txid(inj));
    const auto e = mp.get_entry(dash_txid(inj));
    ASSERT_TRUE(e.has_value());
    EXPECT_TRUE(e->fee_fold_proven);
    EXPECT_EQ(e->fee, 0u);
    {
        auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, kB + 1, 0);
        ASSERT_EQ(selected.size(), 1u) << "and it rides the next template";
        EXPECT_EQ(dash_txid(selected[0].tx), dash_txid(inj));
        EXPECT_EQ(fees, 0u);
    }

    // The new branch confirms it again: out of the pool again.
    const BlockType b1 = block(base_hash, {coinbase(50, 3001), inj}, 3001);
    chain.hashes[kB + 1] = hash_of(b1);
    lane.on_block_connected(b1, kB + 1);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(b1));
    EXPECT_TRUE(mp.inject_txids_in_pool().empty());
}

// (VERIFY-S2 S-2) The kept confirmed injects are bounded: as deep as the undo
// keep (a rewind cannot reach further), and a branch that was not rewound
// through the lane does not leave stale entries behind.
TEST(DashTxInject, ConfirmedInjectsKeptAsDeepAsTheUndoKeep)
{
    Key k(0xc4);
    const uint256 prev = prevhash(0x84);
    const auto inj = make_signed_spend(k, prev, 100'000);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);
    ASSERT_EQ(mp.add_inject(inj, 0), Mempool::InjectGate::Ok);
    dash::coin::BlockType b;
    b.m_txs.push_back(inj);
    mp.remember_confirmed_injects(b, 100);
    mp.remove_for_block(b);
    EXPECT_EQ(mp.confirmed_injects_kept(), 1u);
    dash::coin::BlockType empty;
    mp.remember_confirmed_injects(empty, 100 + Mempool::kConfirmedInjectDepth);
    EXPECT_EQ(mp.confirmed_injects_kept(), 1u) << "still reachable by a rewind";
    mp.remember_confirmed_injects(empty, 101 + Mempool::kConfirmedInjectDepth);
    EXPECT_EQ(mp.confirmed_injects_kept(), 0u) << "beyond the undo keep";
    EXPECT_TRUE(mp.readmit_disconnected_injects(100).readmitted.empty());
    static_assert(Mempool::kConfirmedInjectDepth == 288, "the undo keep, DASH_MIN_BLOCKS_TO_KEEP");

    // A non-inject (relayed) tx in a block is not kept.
    Mempool mr; mr.set_utxo(&utxo);
    arm_script_check(mr);
    ASSERT_TRUE(mr.add_tx(inj));
    mr.remember_confirmed_injects(b, 100);
    EXPECT_EQ(mr.confirmed_injects_kept(), 0u);

    // A connect at or below a kept height replaces that branch's entries.
    Mempool ms; ms.set_utxo(&utxo);
    arm_script_check(ms);
    ASSERT_EQ(ms.add_inject(inj, 0), Mempool::InjectGate::Ok);
    ms.remember_confirmed_injects(b, 200);
    ms.remove_for_block(b);
    ASSERT_EQ(ms.confirmed_injects_kept(), 1u);
    ms.remember_confirmed_injects(empty, 200);
    EXPECT_EQ(ms.confirmed_injects_kept(), 0u);
}

// (VERIFY-S2 S-3) The checkscripts=false start warning names the real trade:
// an unverified tx costs the block, not a fee.
TEST(DashTxInject, CheckscriptsOffWarningNamesTheLostBlock)
{
    const std::string w = dash::coin::kCheckscriptsOffConsequence;
    EXPECT_NE(w.find("NOT script-verified"), std::string::npos);
    EXPECT_NE(w.find("REJECTS the block"), std::string::npos);
    EXPECT_NE(w.find("lost block, not a lost fee"), std::string::npos);
    EXPECT_NE(w.find("inject-script-check-unarmed"), std::string::npos);
}

// (VERIFY-S2 N-1, M9) The script flags per served height are dashd 23.1.9's
// GetBlockScriptFlags with the mainnet buried heights: P2SH always, DERSIG
// from 245817, CLTV from 619382, CSV from 622944, NULLDUMMY from 939456
// (dashcore bit values: P2SH 1<<0, DERSIG 1<<2, NULLDUMMY 1<<4, CLTV 1<<9,
// CSV 1<<10). A height-0 caller and inject admission get every flag.
TEST(DashTxInject, ScriptFlagsPerServedHeightAreDashds)
{
    constexpr uint32_t P2SH = 1u << 0, DERSIG = 1u << 2, NULLDUMMY = 1u << 4,
                       CLTV = 1u << 9, CSV = 1u << 10;
    constexpr uint32_t ALL = P2SH | DERSIG | NULLDUMMY | CLTV | CSV;
    Key k(0x5d);
    const uint256 prev = prevhash(0xe7);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));

    uint32_t seen = 0;
    int calls = 0;
    auto spy = [&](const std::vector<uint8_t>&, uint32_t, const std::vector<uint8_t>&, uint32_t f) {
        seen = f;
        ++calls;
        return true;
    };
    const auto tx = make_signed_spend(k, prev, 90'000);
    auto flags_at = [&](uint32_t next_height) {
        // A fresh pool per height: an entry keeps its verdict per flag set.
        Mempool mp; mp.set_utxo(&utxo);
        mp.set_script_check(spy);
        EXPECT_TRUE(mp.add_tx(tx));
        seen = 0xffffffffu;
        calls = 0;
        auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, next_height, 0);
        EXPECT_EQ(selected.size(), 1u) << "h=" << next_height;
        EXPECT_EQ(calls, 1) << "h=" << next_height;
        return seen;
    };
    EXPECT_EQ(flags_at(1), P2SH);
    EXPECT_EQ(flags_at(245816), P2SH);
    EXPECT_EQ(flags_at(245817), P2SH | DERSIG);
    EXPECT_EQ(flags_at(619381), P2SH | DERSIG);
    EXPECT_EQ(flags_at(619382), P2SH | DERSIG | CLTV);
    EXPECT_EQ(flags_at(622943), P2SH | DERSIG | CLTV);
    EXPECT_EQ(flags_at(622944), P2SH | DERSIG | CLTV | CSV);
    EXPECT_EQ(flags_at(939455), P2SH | DERSIG | CLTV | CSV);
    EXPECT_EQ(flags_at(939456), ALL);
    EXPECT_EQ(flags_at(2564045), ALL);
    EXPECT_EQ(flags_at(0), ALL) << "a caller that serves no template gets every buried flag";

    // Inject admission checks with every flag.
    const uint256 prev2 = prevhash(0xe9);
    utxo.add_coin(Outpoint(prev2, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mi; mi.set_utxo(&utxo);
    mi.set_script_check(spy);
    seen = 0;
    calls = 0;
    ASSERT_EQ(mi.add_inject(make_signed_spend(k, prev2, 100'000)), Mempool::InjectGate::Ok);
    EXPECT_EQ(calls, 1);
    EXPECT_EQ(seen, ALL);
}

// (M9, the consensus side of the table) A signature in lax DER (a needless
// 0x00 pad on R) is valid before BIP66 and invalid from 245817 on, through
// the real dashcore VerifyScript: the served height's DERSIG flag decides.
TEST(DashTxInject, LaxDerSignatureServedOnlyBelowBip66)
{
    Key k(0x5e);
    const uint256 prev = prevhash(0xea);
    auto tx = make_signed_spend(k, prev, 90'000);
    {
        // scriptSig = <push L+1> <DER sig, sighash byte> <push 33> <pubkey>
        auto ss = tx.vin[0].scriptSig.m_data;
        ASSERT_EQ(ss[1], 0x30);
        ASSERT_EQ(ss[3], 0x02);
        std::vector<uint8_t> lax;
        lax.push_back(static_cast<uint8_t>(ss[0] + 1));
        lax.push_back(0x30);
        lax.push_back(static_cast<uint8_t>(ss[2] + 1));
        lax.push_back(0x02);
        lax.push_back(static_cast<uint8_t>(ss[4] + 1));
        lax.push_back(0x00);                       // the needless pad
        lax.insert(lax.end(), ss.begin() + 5, ss.end());
        tx.vin[0].scriptSig = to_script(lax);
    }
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);
    ASSERT_TRUE(mp.add_tx(tx));
    EXPECT_EQ(mp.get_sorted_txs_with_fees(1u << 20, false, 245816, 0).first.size(), 1u)
        << "lax DER is valid before BIP66";
    EXPECT_EQ(mp.get_sorted_txs_with_fees(1u << 20, false, 245817, 0).first.size(), 0u)
        << "and non-DER from BIP66 on";
    EXPECT_EQ(mp.get_sorted_txs_with_fees(1u << 20, false, 2564045, 0).first.size(), 0u);
}

// (VERIFY-S2b N-B, R3-2; the verifier's KAT V1, ported) A child inject
// spending a parent inject, confirmed in two consecutive blocks that a reorg
// takes out together: both come back, the parent first (re-admitting the
// child first refuses it inject-unpriceable), both priced at fee 0, and the
// next template carries P before C. Then the new branch double-spends P's
// input: P is conflict-evicted at the connect and the orphaned child is never
// served.
TEST(DashTxInject, ChainOfInjectsAcrossTwoRewoundBlocksComesBackParentFirst)
{
    using namespace dash_utxo_full;
    Key k(0xd1);
    const uint256 prevA = prevhash(0x91);
    TxOut toK; toK.value = 100'000; toK.scriptPubKey = to_script(k.spk);
    const auto P = make_signed_spend_outs(k, prevA, {toK});              // zero fee
    const auto C = make_signed_spend_outs(k, dash_txid(P), {toK});       // zero fee, spends P:0

    constexpr uint32_t kB = 2000;
    TempDir tmp("rewind-chain");
    dash::coin::UtxoLane lane;
    SnapCoin a;
    a.op = Outpoint(prevA, 0);
    a.coin = Coin(100'000, to_script(k.spk), 500, false);
    const BlockType base_block = block(fake_hash(1999), {coinbase(50, 1999)}, 1999);
    const uint256 base_hash = hash_of(base_block);
    ASSERT_TRUE(open_full_set(lane, tmp, {a}, kB, base_hash));
    Chain chain;
    chain.hashes[kB] = base_hash;
    lane.set_hash_at_fn(chain.fn());
    lane.set_request_block_fn([](uint32_t) { return true; });
    Mempool mp;
    lane.attach(mp);
    arm_script_check(mp);
    lane.on_header_tip(kB);

    ASSERT_EQ(mp.add_inject(P, 0), Mempool::InjectGate::Ok);
    const BlockType a1 = block(base_hash, {coinbase(50, 2001), P}, 2001);
    chain.hashes[kB + 1] = hash_of(a1);
    lane.on_block_connected(a1, kB + 1);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(a1));
    ASSERT_TRUE(mp.inject_txids_in_pool().empty());
    ASSERT_EQ(mp.confirmed_injects_kept(), 1u);

    ASSERT_EQ(mp.add_inject(C, 0), Mempool::InjectGate::Ok) << "P:0 is in the view now";
    const BlockType a2 = block(hash_of(a1), {coinbase(50, 2002), C}, 2002);
    chain.hashes[kB + 2] = hash_of(a2);
    lane.on_block_connected(a2, kB + 2);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(a2));
    ASSERT_TRUE(mp.inject_txids_in_pool().empty());
    ASSERT_EQ(mp.confirmed_injects_kept(), 2u);

    // Both blocks leave the header chain.
    chain.hashes[kB + 1] = fake_hash(6001);
    chain.hashes[kB + 2] = fake_hash(6002);
    lane.on_header_tip(kB + 2);
    ASSERT_EQ(lane.full_status().rewinds, 2u);
    ASSERT_EQ(lane.cache()->get_best_block(), base_hash);
    ASSERT_FALSE(lane.withheld());
    const auto back = mp.inject_txids_in_pool();
    ASSERT_EQ(back.size(), 2u) << "parent and child are both back";
    const auto eP = mp.get_entry(dash_txid(P));
    const auto eC = mp.get_entry(dash_txid(C));
    ASSERT_TRUE(eP.has_value());
    ASSERT_TRUE(eC.has_value());
    EXPECT_TRUE(eP->fee_fold_proven);
    EXPECT_TRUE(eC->fee_fold_proven);
    EXPECT_EQ(eP->fee, 0u);
    EXPECT_EQ(eC->fee, 0u);
    EXPECT_EQ(mp.confirmed_injects_kept(), 0u) << "each one left the kept list";
    {
        auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, kB + 1, 0);
        ASSERT_EQ(selected.size(), 2u) << "both ride the next template";
        EXPECT_EQ(dash_txid(selected[0].tx), dash_txid(P)) << "parent first";
        EXPECT_EQ(dash_txid(selected[1].tx), dash_txid(C));
        EXPECT_EQ(fees, 0u);
    }

    // The new branch double-spends P's input.
    TxOut toK90; toK90.value = 90'000; toK90.scriptPubKey = to_script(k.spk);
    const auto T = make_signed_spend_outs(k, prevA, {toK90});           // fee 10'000, not ours
    const BlockType b1 = block(base_hash, {coinbase(50, 3001), T}, 3001);
    chain.hashes[kB + 1] = hash_of(b1);
    lane.on_block_connected(b1, kB + 1);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(b1));
    EXPECT_FALSE(mp.get_entry(dash_txid(P)).has_value()) << "P conflicts with T: evicted";
    EXPECT_EQ(mp.confirmed_injects_kept(), 0u) << "b1 confirmed no inject of ours";
    {
        auto [selected, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, kB + 2, 0);
        EXPECT_TRUE(selected.empty()) << "the orphaned child is not served";
        EXPECT_EQ(fees, 0u);
    }
}

// (VERIFY-S2b S-B, R3-3; #2121 A4) A rewind puts back only the injects the
// inject ledger still wants: one whose expiry_height the next block passes
// stays out (it would otherwise come back untracked and never expire); one
// without an expiry comes back and is re-tracked. Run twice: with the lane's
// mempool-changed hook (main_dash's wiring: both injects are released at the
// connect, the put-back one is re-tracked when the rewind returns) and
// without it (the set_tip belt does both, one promotion later).
TEST(DashTxInject, ExpiredInjectIsNotPutBackByARewind)
{
    using namespace dash_utxo_full;
    for (const bool hook : {true, false}) {
        SCOPED_TRACE(hook ? "with the lane hook" : "set_tip belt only");
        Key k(0xc5);
        const uint256 prevA = prevhash(0x85), prevB = prevhash(0x86);
        const auto expiring = make_signed_spend(k, prevA, 100'000);
        const auto standing = make_signed_spend(k, prevB, 100'000);

        constexpr uint32_t kB = 2000;
        TempDir tmp(hook ? "rewind-expiry-hook" : "rewind-expiry-belt");
        dash::coin::UtxoLane lane;
        SnapCoin a, b;
        a.op = Outpoint(prevA, 0);
        a.coin = Coin(100'000, to_script(k.spk), 500, false);
        b.op = Outpoint(prevB, 0);
        b.coin = Coin(100'000, to_script(k.spk), 500, false);
        const BlockType base_block = block(fake_hash(1999), {coinbase(50, 1999)}, 1999);
        const uint256 base_hash = hash_of(base_block);
        ASSERT_TRUE(open_full_set(lane, tmp, {a, b}, kB, base_hash));
        Chain chain;
        chain.hashes[kB] = base_hash;
        lane.set_hash_at_fn(chain.fn());
        lane.set_request_block_fn([](uint32_t) { return true; });
        NodeCoinState st;
        arm_ncs(st, *lane.cache());
        lane.attach(st.mempool());
        if (hook) lane.set_mempool_changed_fn([&st]() { st.reconcile_inject_pool(); });
        lane.on_header_tip(kB);
        st.set_tip(kB, base_hash, 0x1b104be3u, 1'700'000'000u, 76, 16);
        ASSERT_TRUE(st.submit_inject(expiring, 0, /*expiry_height=*/kB + 1,
                                     NodeCoinState::InjectOrigin::Local, 0).ok);
        ASSERT_TRUE(st.submit_inject(standing, 0, /*expiry_height=*/0,
                                     NodeCoinState::InjectOrigin::Local, 0).ok);

        const BlockType a1 = block(base_hash, {coinbase(50, 2301), expiring, standing}, 2301);
        chain.hashes[kB + 1] = hash_of(a1);
        lane.on_block_connected(a1, kB + 1);
        ASSERT_EQ(lane.cache()->get_best_block(), hash_of(a1));
        ASSERT_EQ(st.mempool().confirmed_injects_kept(), 2u);
        EXPECT_EQ(st.inject_pool_size(), hook ? 0u : 2u)
            << "the hook releases both at the connect; without it they wait for the tip";
        // The tip moves to kB+1: the next block is kB+2, past the expiry.
        st.set_tip(kB + 1, hash_of(a1), 0x1b104be3u, 1'700'000'100u, 76, 16);
        ASSERT_EQ(st.inject_pool_size(), 0u)
            << "both released on confirm; the expired one is also past its expiry";
        EXPECT_EQ(st.inject_pool_bytes(), 0u);

        chain.hashes[kB + 1] = fake_hash(6301);
        lane.on_header_tip(kB + 1);
        ASSERT_EQ(lane.full_status().rewinds, 1u);
        const auto back = st.mempool().inject_txids_in_pool();
        ASSERT_EQ(back.size(), 1u) << "only the inject the ledger still wants comes back";
        EXPECT_EQ(back[0], dash_txid(standing));
        EXPECT_FALSE(st.mempool().get_entry(dash_txid(expiring)).has_value());
        EXPECT_EQ(st.mempool().confirmed_injects_kept(), 0u);
        if (!hook) {
            EXPECT_EQ(st.inject_pool_size(), 0u) << "not re-tracked until the next reconcile";
            st.set_tip(kB + 1, fake_hash(6301), 0x1b104be3u, 1'700'000'200u, 76, 16);
        }
        EXPECT_EQ(st.inject_pool_size(), 1u) << "the put-back inject is tracked again";
        const auto e = st.inject_entry(dash_txid(standing));
        ASSERT_TRUE(e.has_value());
        EXPECT_EQ(e->expiry_height, 0);
        EXPECT_FALSE(st.inject_entry(dash_txid(expiring)).has_value());
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// #2121 — a mined or evicted inject leaves the inject pool. Before the fix the
// ledger only reaped injects with an expiry_height, so a confirmed inject with
// the default expiry 0 kept counting against INJECT_POOL_MAX_ENTRIES and
// kMaxInjectTotalBytes until a restart. After every reconcile the active set
// equals Mempool::inject_txids_in_pool(); a released inject keeps a record in
// the bounded released ledger so a rewind puts it back and re-tracks it.
// ═══════════════════════════════════════════════════════════════════════════

namespace {

// A distinct txid-shaped id per index (more than prevhash's 256).
uint256 nth_id(uint32_t i, uint8_t tag = 0x5a) {
    uint256 h;
    std::memset(h.begin(), tag, 32);
    std::memcpy(h.begin(), &i, sizeof(i));
    return h;
}

} // namespace

// (#2121 A1, the issue's repro) A mined inject submitted with expiry 0 leaves
// the pool, its bytes leave the caps, and the status mirror says so. The rate
// window is not refunded; the mempool still keeps the body for a rewind.
TEST(DashTxInject, MinedInjectWithoutExpiryLeavesThePoolOnConfirm)
{
    Key k(0xe1);
    const uint256 prev = prevhash(0xa1);
    const auto tx = make_signed_spend(k, prev, 100'000);   // zero fee
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    auto r = st.submit_inject(tx, 0, /*expiry_height=*/0, NodeCoinState::InjectOrigin::Local, 0);
    ASSERT_TRUE(r.ok) << r.cause;
    ASSERT_EQ(st.inject_pool_size(), 1u);
    ASSERT_EQ(st.inject_pool_bytes(), ser(tx).size());
    ASSERT_EQ(st.inject_rate_count(), 1u);

    dash::coin::BlockType b;
    b.m_txs.push_back(tx);
    st.mempool().remember_confirmed_injects(b, 101);
    st.mempool().remove_for_block(b);
    st.set_tip(101, prevhash(0x11), 0x1d00ffff, 0, 76, 16);

    EXPECT_EQ(st.inject_pool_size(), 0u) << "a mined inject no longer counts against the pool";
    EXPECT_EQ(st.inject_pool_bytes(), 0u) << "nor against the byte budget";
    EXPECT_EQ(core::obs::inject_status().pool_entries.load(), 0u);
    EXPECT_EQ(core::obs::inject_status().pool_bytes.load(), 0u);
    EXPECT_EQ(st.inject_rate_count(), 1u) << "the rate window is not refunded";
    EXPECT_EQ(st.mempool().confirmed_injects_kept(), 1u) << "the body is still kept for a rewind";
}

// (#2121 A2) An inject a block conflict-evicts (another tx spends its input)
// leaves the pool; it is not a confirmed inject, so nothing keeps it.
TEST(DashTxInject, ConflictEvictedInjectLeavesThePool)
{
    Key k(0xe2);
    const uint256 prev = prevhash(0xa2);
    const auto inj = make_signed_spend(k, prev, 100'000);   // zero fee
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    ASSERT_TRUE(st.submit_inject(inj, 0, 0, NodeCoinState::InjectOrigin::Local, 0).ok);
    ASSERT_EQ(st.inject_pool_size(), 1u);

    TxOut toK90; toK90.value = 90'000; toK90.scriptPubKey = to_script(k.spk);
    const auto T = make_signed_spend_outs(k, prev, {toK90});   // spends the same coin
    ASSERT_NE(dash_txid(T), dash_txid(inj));
    dash::coin::BlockType b;
    b.m_txs.push_back(T);
    st.mempool().remember_confirmed_injects(b, 101);
    st.mempool().remove_for_block(b);
    st.set_tip(101, prevhash(0x11), 0x1d00ffff, 0, 76, 16);

    EXPECT_EQ(st.inject_pool_size(), 0u);
    EXPECT_EQ(st.inject_pool_bytes(), 0u);
    EXPECT_EQ(st.mempool().confirmed_injects_kept(), 0u);
    EXPECT_FALSE(st.mempool().get_entry(dash_txid(inj)).has_value());
}

// (#2121 A3) With main_dash's wiring (the lane's mempool-changed hook), the
// connect that confirms an inject releases it before any tip promotion; a
// rewind that puts it back re-tracks it with its original metadata, without
// charging the rate window; the new branch confirming it releases it again.
TEST(DashTxInject, ReleasedInjectIsRetrackedWhenARewindPutsItBack)
{
    using namespace dash_utxo_full;
    Key k(0xe3);
    const uint256 prevA = prevhash(0xa3);
    const auto standing = make_signed_spend(k, prevA, 100'000);   // zero fee
    const uint256 id = dash_txid(standing);

    constexpr uint32_t kB = 2000;
    TempDir tmp("retrack-inject");
    dash::coin::UtxoLane lane;
    SnapCoin a;
    a.op = Outpoint(prevA, 0);
    a.coin = Coin(100'000, to_script(k.spk), 500, false);
    const BlockType base_block = block(fake_hash(1999), {coinbase(50, 1999)}, 1999);
    const uint256 base_hash = hash_of(base_block);
    ASSERT_TRUE(open_full_set(lane, tmp, {a}, kB, base_hash));
    Chain chain;
    chain.hashes[kB] = base_hash;
    lane.set_hash_at_fn(chain.fn());
    lane.set_request_block_fn([](uint32_t) { return true; });
    NodeCoinState st;
    arm_ncs(st, *lane.cache());
    lane.attach(st.mempool());
    lane.set_mempool_changed_fn([&st]() { st.reconcile_inject_pool(); });
    lane.on_header_tip(kB);
    st.set_tip(kB, base_hash, 0x1b104be3u, 1'700'000'000u, 76, 16);
    constexpr uint32_t kFlags = 0x5;   // zero-fee intent + priority request
    ASSERT_TRUE(st.submit_inject(standing, kFlags, /*expiry_height=*/0,
                                 NodeCoinState::InjectOrigin::Local, 0).ok);
    const auto e0 = st.inject_entry(id);
    ASSERT_TRUE(e0.has_value());
    const auto t0 = e0->submit_time;
    ASSERT_EQ(st.inject_rate_count(), 1u);

    // a1 confirms it: released by the lane's hook, no set_tip.
    const BlockType a1 = block(base_hash, {coinbase(50, 2401), standing}, 2401);
    chain.hashes[kB + 1] = hash_of(a1);
    lane.on_block_connected(a1, kB + 1);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(a1));
    EXPECT_EQ(st.inject_pool_size(), 0u) << "released at the connect, before any promotion";
    EXPECT_EQ(st.inject_pool_bytes(), 0u);
    EXPECT_EQ(st.mempool().confirmed_injects_kept(), 1u);

    // a1 leaves the header chain's best: the rewind puts it back.
    chain.hashes[kB + 1] = fake_hash(6401);
    lane.on_header_tip(kB + 1);
    ASSERT_EQ(lane.full_status().rewinds, 1u);
    const auto back = st.mempool().inject_txids_in_pool();
    ASSERT_EQ(back.size(), 1u) << "the released inject is still wanted and comes back";
    EXPECT_EQ(back[0], id);
    EXPECT_EQ(st.inject_pool_size(), 1u) << "and is tracked again";
    EXPECT_EQ(st.inject_pool_bytes(), ser(standing).size());
    const auto e1 = st.inject_entry(id);
    ASSERT_TRUE(e1.has_value());
    EXPECT_EQ(e1->submit_time, t0) << "original metadata, not a fresh track";
    EXPECT_EQ(e1->expiry_height, 0);
    EXPECT_EQ(e1->flags, kFlags);
    EXPECT_EQ(e1->byte_size, ser(standing).size());
    EXPECT_EQ(st.inject_rate_count(), 1u) << "a retrack is not an attempt";

    // The new branch confirms it again: released again.
    const BlockType b1 = block(base_hash, {coinbase(50, 3401), standing}, 3401);
    chain.hashes[kB + 1] = hash_of(b1);
    lane.on_block_connected(b1, kB + 1);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(b1));
    EXPECT_EQ(st.inject_pool_size(), 0u);
    EXPECT_EQ(st.inject_pool_bytes(), 0u);
    EXPECT_TRUE(st.mempool().inject_txids_in_pool().empty());
}

// (#2121 A5, guard) An inject still in the mempool stays tracked across a
// block that does not carry it.
TEST(DashTxInject, LiveInjectStaysTrackedAcrossTipAdvance)
{
    Key k(0xe5);
    const uint256 prev = prevhash(0xa5);
    const auto inj = make_signed_spend(k, prev, 100'000);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    ASSERT_TRUE(st.submit_inject(inj, 0, 0, NodeCoinState::InjectOrigin::Local, 0).ok);

    dash::coin::BlockType b;   // a block without the inject
    st.mempool().remember_confirmed_injects(b, 101);
    st.mempool().remove_for_block(b);
    st.set_tip(101, prevhash(0x11), 0x1d00ffff, 0, 76, 16);
    EXPECT_EQ(st.inject_pool_size(), 1u);
    EXPECT_EQ(st.inject_pool_bytes(), ser(inj).size());
    EXPECT_TRUE(st.mempool().get_entry(dash_txid(inj)).has_value());
    st.reconcile_inject_pool();
    EXPECT_EQ(st.inject_pool_size(), 1u) << "a reconcile is idempotent on a live inject";
}

// (#2121 A7) The released ledger is bounded by count and pruned by depth;
// still_wanted follows it.
TEST(DashTxInject, ReleasedLedgerIsBoundedAndPruned)
{
    TxInjectPool pool;
    constexpr uint32_t h = 100;
    constexpr uint32_t n = 1100;
    for (uint32_t i = 0; i < n; ++i) {
        ASSERT_EQ(pool.admit(nth_id(i), 0, 0, 250), TxInjectPool::Admit::Ok);
        ASSERT_TRUE(pool.release(nth_id(i), h));
    }
    EXPECT_EQ(pool.size(), 0u);
    EXPECT_EQ(pool.total_bytes(), 0u);
    // (#2122) release() keeps every record; trim_released() bounds the ledger.
    EXPECT_EQ(pool.released_size(), n);
    EXPECT_EQ(pool.trim_released(), n - TxInjectPool::kMaxReleased);
    EXPECT_EQ(pool.released_size(), TxInjectPool::kMaxReleased);
    EXPECT_FALSE(pool.still_wanted(nth_id(0), int32_t(h + 1))) << "the oldest record was dropped";
    EXPECT_TRUE(pool.still_wanted(nth_id(n - 1), int32_t(h + 1))) << "a kept record is wanted";
    EXPECT_EQ(pool.would_retrack(nth_id(0)), TxInjectPool::Admit::NotTracked);

    constexpr uint32_t depth = Mempool::kConfirmedInjectDepth;
    EXPECT_EQ(pool.prune_released(h + depth, depth), 0u) << "still reachable by a rewind";
    EXPECT_EQ(pool.prune_released(h + depth + 1, depth), TxInjectPool::kMaxReleased);
    EXPECT_EQ(pool.released_size(), 0u);
    EXPECT_FALSE(pool.still_wanted(nth_id(n - 1), int32_t(h + depth + 2)));

    // An expired released record is not wanted (as reap_expired: next > expiry).
    const uint256 x = nth_id(5000);
    ASSERT_EQ(pool.admit(x, 0, /*expiry_height=*/150, 250), TxInjectPool::Admit::Ok);
    ASSERT_TRUE(pool.release(x, h));
    EXPECT_TRUE(pool.still_wanted(x, 150));
    EXPECT_FALSE(pool.still_wanted(x, 151));
    // A fresh admission of the same txid supersedes its released record.
    ASSERT_EQ(pool.admit(x, 0, 0, 250), TxInjectPool::Admit::Ok);
    EXPECT_EQ(pool.released_size(), 0u);
    EXPECT_TRUE(pool.still_wanted(x, 151)) << "active is always wanted";

    // (#2122) reap_expired drops an expired released record too.
    const uint256 y = nth_id(5001);
    ASSERT_EQ(pool.admit(y, 0, /*expiry_height=*/150, 250), TxInjectPool::Admit::Ok);
    ASSERT_TRUE(pool.release(y, h));
    EXPECT_TRUE(pool.reap_expired(150).empty());
    EXPECT_TRUE(pool.has_released(y));
    const auto reaped = pool.reap_expired(151);
    ASSERT_EQ(reaped.size(), 1u);
    EXPECT_EQ(reaped[0], y);
    EXPECT_FALSE(pool.has_released(y));
    EXPECT_TRUE(pool.contains(x)) << "an active record with expiry 0 stays";
}

// (#2121 A8) A retrack goes through the same count/byte caps as a fresh
// admit, and restores the inject's exact bytes and metadata.
TEST(DashTxInject, RetrackHonoursTheCaps)
{
    TxInjectPool pool;
    constexpr int32_t h = 100;
    const uint256 R = nth_id(0, 0x6b);
    ASSERT_EQ(pool.admit(R, /*flags=*/3, /*expiry_height=*/500, 333), TxInjectPool::Admit::Ok);
    const auto r0 = pool.entry(R);
    ASSERT_TRUE(r0.has_value());
    for (uint32_t i = 1; i < TxInjectPool::INJECT_POOL_MAX_ENTRIES; ++i)
        ASSERT_EQ(pool.admit(nth_id(i, 0x6b), 0, 0, 250), TxInjectPool::Admit::Ok);
    ASSERT_EQ(pool.size(), TxInjectPool::INJECT_POOL_MAX_ENTRIES);
    const size_t full_bytes = pool.total_bytes();

    ASSERT_TRUE(pool.release(R, h));
    EXPECT_EQ(pool.total_bytes(), full_bytes - 333);
    const uint256 X = nth_id(9999, 0x6b);
    ASSERT_EQ(pool.admit(X, 0, 0, 250), TxInjectPool::Admit::Ok) << "the released slot is free";
    EXPECT_EQ(pool.would_retrack(R), TxInjectPool::Admit::PoolFull);
    EXPECT_FALSE(pool.still_wanted(R, h + 1)) << "no room: a rewind leaves it out";
    EXPECT_EQ(pool.retrack(R), TxInjectPool::Admit::PoolFull);
    EXPECT_EQ(pool.released_size(), 1u) << "a refused retrack keeps the record";

    ASSERT_TRUE(pool.release(X, h));
    EXPECT_TRUE(pool.still_wanted(R, h + 1));
    EXPECT_EQ(pool.retrack(R), TxInjectPool::Admit::Ok);
    EXPECT_EQ(pool.total_bytes(), full_bytes) << "bytes restored exactly";
    EXPECT_EQ(pool.size(), TxInjectPool::INJECT_POOL_MAX_ENTRIES);
    const auto r1 = pool.entry(R);
    ASSERT_TRUE(r1.has_value());
    EXPECT_EQ(r1->flags, r0->flags);
    EXPECT_EQ(r1->expiry_height, r0->expiry_height);
    EXPECT_EQ(r1->byte_size, r0->byte_size);
    EXPECT_EQ(r1->submit_time, r0->submit_time);
    EXPECT_EQ(pool.retrack(R), TxInjectPool::Admit::NotTracked) << "the record moved to active";
    EXPECT_EQ(pool.released_size(), 1u) << "only X's record is left";
}

// (#2121 A9) An inject in the mempool that the ledger never admitted (a bare
// Mempool::add_inject) is tracked fresh by the next reconcile, so the
// invariant holds unconditionally; it charges no rate window.
TEST(DashTxInject, ReconcileTracksABareInjectFresh)
{
    Key k(0xe9);
    const uint256 prev = prevhash(0xa9);
    const auto tx = make_signed_spend(k, prev, 100'000);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    ASSERT_EQ(st.mempool().add_inject(tx, 0), Mempool::InjectGate::Ok);
    EXPECT_EQ(st.inject_pool_size(), 0u);
    st.reconcile_inject_pool();
    ASSERT_EQ(st.inject_pool_size(), 1u);
    const auto e = st.inject_entry(dash_txid(tx));
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(e->expiry_height, 0);
    EXPECT_EQ(e->flags, 0u);
    const auto me = st.mempool().get_entry(dash_txid(tx));
    ASSERT_TRUE(me.has_value());
    EXPECT_EQ(e->byte_size, me->base_size);
    EXPECT_EQ(st.inject_pool_bytes(), me->base_size);
    EXPECT_EQ(st.inject_rate_count(), 0u);
}

// (#2121 A10) A child inject and its parent across reorgs, with the lane hook:
// rewinding only the child's block puts the child back on top of the view's
// parent output (selected alone); rewinding the parent's block too puts the
// parent back in the same call, so both are tracked and selected parent first;
// a branch that confirms only the parent releases it and the child rides on
// the parent's now-confirmed output.
TEST(DashTxInject, ChildInjectWaitsForItsReorgedParent)
{
    using namespace dash_utxo_full;
    Key k(0xea);
    const uint256 prevA = prevhash(0xaa);
    TxOut toK; toK.value = 100'000; toK.scriptPubKey = to_script(k.spk);
    const auto P = make_signed_spend_outs(k, prevA, {toK});          // zero fee
    const auto C = make_signed_spend_outs(k, dash_txid(P), {toK});   // zero fee, spends P:0
    const uint256 idP = dash_txid(P), idC = dash_txid(C);

    constexpr uint32_t kB = 2000;
    TempDir tmp("rewind-child");
    dash::coin::UtxoLane lane;
    SnapCoin a;
    a.op = Outpoint(prevA, 0);
    a.coin = Coin(100'000, to_script(k.spk), 500, false);
    const BlockType base_block = block(fake_hash(1999), {coinbase(50, 1999)}, 1999);
    const uint256 base_hash = hash_of(base_block);
    ASSERT_TRUE(open_full_set(lane, tmp, {a}, kB, base_hash));
    Chain chain;
    chain.hashes[kB] = base_hash;
    lane.set_hash_at_fn(chain.fn());
    lane.set_request_block_fn([](uint32_t) { return true; });
    NodeCoinState st;
    arm_ncs(st, *lane.cache());
    lane.attach(st.mempool());
    lane.set_mempool_changed_fn([&st]() { st.reconcile_inject_pool(); });
    lane.on_header_tip(kB);
    st.set_tip(kB, base_hash, 0x1b104be3u, 1'700'000'000u, 76, 16);

    // P confirmed in a1; C admitted on top of the view's P:0, confirmed in a2.
    ASSERT_TRUE(st.submit_inject(P, 0, 0, NodeCoinState::InjectOrigin::Local, 0).ok);
    const BlockType a1 = block(base_hash, {coinbase(50, 2501), P}, 2501);
    chain.hashes[kB + 1] = hash_of(a1);
    lane.on_block_connected(a1, kB + 1);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(a1));
    ASSERT_EQ(st.inject_pool_size(), 0u);
    st.set_tip(kB + 1, hash_of(a1), 0x1b104be3u, 1'700'000'100u, 76, 16);
    auto rc = st.submit_inject(C, 0, 0, NodeCoinState::InjectOrigin::Local, 0);
    ASSERT_TRUE(rc.ok) << rc.cause << " (P:0 is in the view)";
    const BlockType a2 = block(hash_of(a1), {coinbase(50, 2502), C}, 2502);
    chain.hashes[kB + 2] = hash_of(a2);
    lane.on_block_connected(a2, kB + 2);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(a2));
    ASSERT_EQ(st.inject_pool_size(), 0u);
    ASSERT_EQ(st.mempool().confirmed_injects_kept(), 2u);
    st.set_tip(kB + 2, hash_of(a2), 0x1b104be3u, 1'700'000'200u, 76, 16);

    // Rewind a2 only: C is back, P stays confirmed in a1.
    chain.hashes[kB + 2] = fake_hash(6502);
    lane.on_header_tip(kB + 2);
    ASSERT_EQ(lane.full_status().rewinds, 1u);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(a1));
    {
        const auto back = st.mempool().inject_txids_in_pool();
        ASSERT_EQ(back.size(), 1u);
        EXPECT_EQ(back[0], idC);
    }
    EXPECT_EQ(st.inject_pool_size(), 1u);
    EXPECT_TRUE(st.inject_entry(idC).has_value());
    EXPECT_FALSE(st.inject_entry(idP).has_value());
    {
        auto [selected, fees] = st.mempool().get_sorted_txs_with_fees(1u << 20, false, kB + 2, 0);
        ASSERT_EQ(selected.size(), 1u) << "C rides alone on the view's P:0";
        EXPECT_EQ(dash_txid(selected[0].tx), idC);
        EXPECT_EQ(fees, 0u);
    }

    // Rewind a1 too: P is back in the same call, both are tracked, P first.
    chain.hashes[kB + 1] = fake_hash(6501);
    lane.on_header_tip(kB + 2);
    ASSERT_EQ(lane.full_status().rewinds, 2u);
    ASSERT_EQ(lane.cache()->get_best_block(), base_hash);
    ASSERT_FALSE(lane.withheld());
    EXPECT_EQ(st.mempool().inject_txids_in_pool().size(), 2u);
    EXPECT_EQ(st.inject_pool_size(), 2u);
    EXPECT_TRUE(st.inject_entry(idP).has_value());
    EXPECT_TRUE(st.inject_entry(idC).has_value());
    {
        auto [selected, fees] = st.mempool().get_sorted_txs_with_fees(1u << 20, false, kB + 1, 0);
        ASSERT_EQ(selected.size(), 2u) << "both ride the next template";
        EXPECT_EQ(dash_txid(selected[0].tx), idP) << "parent first";
        EXPECT_EQ(dash_txid(selected[1].tx), idC);
        EXPECT_EQ(fees, 0u);
    }

    // A branch that confirms P only: P released, C stays and rides on P:0.
    const BlockType b1 = block(base_hash, {coinbase(50, 3501), P}, 3501);
    chain.hashes[kB + 1] = hash_of(b1);
    lane.on_block_connected(b1, kB + 1);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(b1));
    EXPECT_EQ(st.inject_pool_size(), 1u);
    EXPECT_FALSE(st.inject_entry(idP).has_value()) << "P confirmed: released";
    EXPECT_TRUE(st.inject_entry(idC).has_value()) << "C still live: tracked";
    EXPECT_EQ(st.inject_pool_bytes(), ser(C).size());
    {
        auto [selected, fees] = st.mempool().get_sorted_txs_with_fees(1u << 20, false, kB + 2, 0);
        ASSERT_EQ(selected.size(), 1u);
        EXPECT_EQ(dash_txid(selected[0].tx), idC) << "C rides on the confirmed P:0";
        EXPECT_EQ(fees, 0u);
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// S4 — the read-only per-inject ledger (core::obs::inject_ledger(), served by
// the loopback GET /api/tx-inject/ledger) mirrors the inject pool's active set
// and the ride log's per-build verdict; best_chainlock_json renders the
// adopted ChainLock for getblockchaininfo.
// ═══════════════════════════════════════════════════════════════════════════

// The ledger's bound is the inject pool's entry cap.
static_assert(core::obs::InjectLedger::kMaxEntries == TxInjectPool::INJECT_POOL_MAX_ENTRIES,
              "the ledger mirror's bound != TxInjectPool::INJECT_POOL_MAX_ENTRIES");

namespace {

// By value: callers pass a temporary snapshot().
std::optional<core::obs::InjectLedgerEntry> ledger_find(const std::vector<core::obs::InjectLedgerEntry>& v,
                                                        const uint256& id) {
    for (const auto& e : v)
        if (e.txid == id) return e;
    return std::nullopt;
}

} // namespace

// (S4 B1) Admit puts the inject in the ledger with the pool's metadata; the
// confirm that releases it from the pool removes it; a rewind that puts it
// back brings it back with its original submit time.
TEST(DashTxInject, LedgerMirrorsAdmitAndRelease)
{
    auto& ledger = core::obs::inject_ledger();
    ledger.reset();
    {
        Key k(0xf1);
        const uint256 prev = prevhash(0xb1);
        const auto tx = make_signed_spend(k, prev, 100'000);
        const uint256 id = dash_txid(tx);
        UTXOViewCache utxo(nullptr);
        utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
        NodeCoinState st; arm_ncs(st, utxo);
        st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
        ASSERT_TRUE(st.submit_inject(tx, /*flags=*/0x1, /*expiry_height=*/150,
                                     NodeCoinState::InjectOrigin::Local, 0).ok);
        const auto snap = ledger.snapshot();
        ASSERT_EQ(snap.size(), 1u);
        EXPECT_EQ(snap[0].txid, id);
        const auto pe = st.inject_entry(id);
        ASSERT_TRUE(pe.has_value());
        EXPECT_EQ(snap[0].submit_time, static_cast<int64_t>(pe->submit_time));
        EXPECT_EQ(snap[0].expiry_height, 150);
        EXPECT_EQ(snap[0].flags, 0x1u);
        EXPECT_EQ(snap[0].byte_size, ser(tx).size());
        EXPECT_TRUE(snap[0].in_mempool);
        EXPECT_FALSE(snap[0].last_build.has_value()) << "no build has seen it yet";
        EXPECT_EQ(ledger.tip(), 100u);
        EXPECT_NE(ledger.updated_at(), 0);

        dash::coin::BlockType b;
        b.m_txs.push_back(tx);
        st.mempool().remember_confirmed_injects(b, 101);
        st.mempool().remove_for_block(b);
        st.reconcile_inject_pool();
        EXPECT_TRUE(ledger.snapshot().empty()) << "released from the pool, gone from the ledger";
    }

    // Rewind variant (the A3 fixture): back with the original submit time.
    using namespace dash_utxo_full;
    Key k(0xf2);
    const uint256 prevA = prevhash(0xb2);
    const auto standing = make_signed_spend(k, prevA, 100'000);
    const uint256 id = dash_txid(standing);
    constexpr uint32_t kB = 2000;
    TempDir tmp("ledger-rewind");
    dash::coin::UtxoLane lane;
    SnapCoin a;
    a.op = Outpoint(prevA, 0);
    a.coin = Coin(100'000, to_script(k.spk), 500, false);
    const BlockType base_block = block(fake_hash(1999), {coinbase(50, 1999)}, 1999);
    const uint256 base_hash = hash_of(base_block);
    ASSERT_TRUE(open_full_set(lane, tmp, {a}, kB, base_hash));
    Chain chain;
    chain.hashes[kB] = base_hash;
    lane.set_hash_at_fn(chain.fn());
    lane.set_request_block_fn([](uint32_t) { return true; });
    NodeCoinState st;
    arm_ncs(st, *lane.cache());
    lane.attach(st.mempool());
    lane.set_mempool_changed_fn([&st]() { st.reconcile_inject_pool(); });
    lane.on_header_tip(kB);
    st.set_tip(kB, base_hash, 0x1b104be3u, 1'700'000'000u, 76, 16);
    ASSERT_TRUE(st.submit_inject(standing, 0, 0, NodeCoinState::InjectOrigin::Local, 0).ok);
    ASSERT_EQ(ledger.snapshot().size(), 1u);
    const int64_t t0 = ledger.snapshot()[0].submit_time;

    const BlockType a1 = block(base_hash, {coinbase(50, 2601), standing}, 2601);
    chain.hashes[kB + 1] = hash_of(a1);
    lane.on_block_connected(a1, kB + 1);
    ASSERT_EQ(lane.cache()->get_best_block(), hash_of(a1));
    EXPECT_TRUE(ledger.snapshot().empty());

    chain.hashes[kB + 1] = fake_hash(6601);
    lane.on_header_tip(kB + 1);
    ASSERT_EQ(lane.full_status().rewinds, 1u);
    const auto back = ledger.snapshot();
    ASSERT_EQ(back.size(), 1u) << "the put-back inject is in the ledger again";
    EXPECT_EQ(back[0].txid, id);
    EXPECT_EQ(back[0].submit_time, t0) << "with its original submit time";
    EXPECT_TRUE(back[0].in_mempool);
}

// (S4 B2) Each build records the ride log's verdict in the ledger, before the
// log's dedup: the ledger always holds the current verdict, while the log
// stays quiet on a repeat (its dedup key is height + rides, unchanged).
TEST(DashTxInject, LedgerVerdictMirrorsTheRideLogLine)
{
    auto& ledger = core::obs::inject_ledger();
    ledger.reset();
    Key k(0xf3);
    const uint256 prev = prevhash(0xb3);
    const auto tx = make_signed_spend(k, prev, 100'000);   // zero fee
    const uint256 id = dash_txid(tx);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);
    ASSERT_TRUE(st.submit_inject(tx, 0, 0, NodeCoinState::InjectOrigin::Local, 0).ok);

    constexpr uint32_t h = 101;
    auto [sel, fees] = st.mempool().get_sorted_txs_with_fees(1u << 20, false, h, 0);
    ASSERT_EQ(sel.size(), 1u);
    EXPECT_EQ(fees, 0u);
    auto lines = dash::coin::log_inject_rides(st.mempool(), sel, h, false);
    ASSERT_EQ(lines.size(), 1u);
    EXPECT_NE(lines[0].find("inject RIDES h=" + std::to_string(h)), std::string::npos) << lines[0];
    auto e = ledger_find(ledger.snapshot(), id);
    ASSERT_TRUE(e.has_value());
    ASSERT_TRUE(e->last_build.has_value());
    EXPECT_EQ(*e->last_build, (core::obs::InjectLedgerBuild{h, true, "ok", 1, 0}));

    // A coinbase-only build at h+1: HELD, and the ledger says why.
    lines = dash::coin::log_inject_rides(st.mempool(), {}, h + 1, true);
    ASSERT_EQ(lines.size(), 1u);
    EXPECT_NE(lines[0].find("inject HELD h=" + std::to_string(h + 1)), std::string::npos) << lines[0];
    EXPECT_NE(lines[0].find("cause=coinbase-only-template"), std::string::npos) << lines[0];
    e = ledger_find(ledger.snapshot(), id);
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(*e->last_build, (core::obs::InjectLedgerBuild{h + 1, false, "coinbase-only-template", 0, 0}));

    // Rebuilt at the same height without the coinbase-only gate: still HELD, so
    // the log dedups (same height, same verdict) but the ledger has the cause.
    lines = dash::coin::log_inject_rides(st.mempool(), {}, h + 1, false);
    EXPECT_TRUE(lines.empty()) << "the ride log's dedup is unchanged";
    e = ledger_find(ledger.snapshot(), id);
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(*e->last_build, (core::obs::InjectLedgerBuild{h + 1, false, "not-selected", 0, 0}));

    // Not selected at h+2: a line; the same build again: no line, same verdict.
    lines = dash::coin::log_inject_rides(st.mempool(), {}, h + 2, false);
    ASSERT_EQ(lines.size(), 1u);
    EXPECT_NE(lines[0].find("cause=not-selected"), std::string::npos) << lines[0];
    lines = dash::coin::log_inject_rides(st.mempool(), {}, h + 2, false);
    EXPECT_TRUE(lines.empty()) << "dedup";
    e = ledger_find(ledger.snapshot(), id);
    ASSERT_TRUE(e.has_value());
    EXPECT_EQ(*e->last_build, (core::obs::InjectLedgerBuild{h + 2, false, "not-selected", 0, 0}));
}

// (S4 B3) An inject the pool does not track gets no ledger entry from a build;
// the reconcile that tracks it fresh (A9) creates the entry.
TEST(DashTxInject, LedgerIgnoresUntrackedInjects)
{
    auto& ledger = core::obs::inject_ledger();
    ledger.reset();
    Key k(0xf4);
    const uint256 prev = prevhash(0xb4);
    const auto tx = make_signed_spend(k, prev, 100'000);
    const uint256 id = dash_txid(tx);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    NodeCoinState st; arm_ncs(st, utxo);
    ASSERT_EQ(st.mempool().add_inject(tx, 0), Mempool::InjectGate::Ok);   // bare: no ledger entry

    const auto lines = dash::coin::log_inject_rides(st.mempool(), {}, 101, false);
    EXPECT_EQ(lines.size(), 1u) << "the log still names it";
    EXPECT_FALSE(ledger_find(ledger.snapshot(), id).has_value()) << "but the ledger creates no entry";

    st.reconcile_inject_pool();
    const auto e = ledger_find(ledger.snapshot(), id);
    ASSERT_TRUE(e.has_value()) << "tracked fresh, so mirrored";
    EXPECT_EQ(e->expiry_height, 0);
    EXPECT_EQ(e->byte_size, ser(tx).size());
    EXPECT_FALSE(e->last_build.has_value());
}

// (S4) getblockchaininfo's bestchainlock: known_block true / false / null, and
// the named absence before any adoption.
TEST(DashTxInject, BestChainlockJsonKnownBlock)
{
    using core::obs::BestChainLock;
    uint256 locked; std::memset(locked.begin(), 0x3c, 32);
    uint256 other;  std::memset(other.begin(), 0x3d, 32);
    std::map<uint32_t, uint256> chain{{2565260u, locked}};
    const dash::coin::ChainHashAtHeightFn at = [&chain](uint32_t h) -> std::optional<uint256> {
        auto it = chain.find(h);
        if (it == chain.end()) return std::nullopt;
        return it->second;
    };

    // Before any adoption: no field, a named absence.
    nlohmann::json r = {{"chain", "main"}};
    dash::coin::add_best_chainlock(r, std::nullopt, at);
    EXPECT_FALSE(r.contains("bestchainlock"));
    ASSERT_TRUE(r.contains("unavailable"));
    EXPECT_TRUE(r["unavailable"]["bestchainlock"].is_string());
    EXPECT_TRUE(dash::coin::best_chainlock_json(std::nullopt, at).is_null());

    // On the chain we hold: known_block true.
    BestChainLock cl{2565260, locked, "bls-verified", 1762069990};
    nlohmann::json r2 = {{"chain", "main"}, {"unavailable", {{"chainwork", "x"}}}};
    dash::coin::add_best_chainlock(r2, cl, at);
    ASSERT_TRUE(r2.contains("bestchainlock"));
    EXPECT_FALSE(r2["unavailable"].contains("bestchainlock"));
    EXPECT_EQ(r2["bestchainlock"]["height"].get<int32_t>(), 2565260);
    EXPECT_EQ(r2["bestchainlock"]["blockhash"].get<std::string>(), locked.GetHex());
    EXPECT_EQ(r2["bestchainlock"]["provenance"].get<std::string>(), "bls-verified");
    EXPECT_EQ(r2["bestchainlock"]["known_block"], true);

    // A different block at that height: false.
    cl.blockhash = other;
    EXPECT_EQ(dash::coin::best_chainlock_json(cl, at)["known_block"], false);
    // A height the chain does not hold: false.
    cl.blockhash = locked; cl.height = 2565999;
    EXPECT_EQ(dash::coin::best_chainlock_json(cl, at)["known_block"], false);
    // A chain-committed adoption without a hash: blockhash and known_block null.
    BestChainLock cc{2565260, uint256(), "chain-committed", 1762069990};
    const auto jc = dash::coin::best_chainlock_json(cc, at);
    EXPECT_TRUE(jc["blockhash"].is_null());
    EXPECT_TRUE(jc["known_block"].is_null());
    // No height index wired: known_block null, never a guess.
    EXPECT_TRUE(dash::coin::best_chainlock_json(BestChainLock{2565260, locked, "bls-verified", 0},
                                                dash::coin::ChainHashAtHeightFn{})["known_block"].is_null());
    // A refusal (non-object) is left untouched.
    nlohmann::json refusal = "no tip";
    dash::coin::add_best_chainlock(refusal, cl, at);
    EXPECT_TRUE(refusal.is_string());
}

// ── #2121 A-L2: re-tracking after a rewind is parent-first ─────────────────
// still_wanted checks each put-back inject against the same active set, before
// any of them is back, so a rewind can return more than the caps hold. The
// retrack then refuses some of them; it must never keep a child whose parent it
// refused (the child's input would be neither in the view nor in the pool, and
// it would hold a slot it can never use).

namespace {

// A zero-fee spend of (prev:0) worth `value`, with `n_out` outputs to `k`.
MutableTransaction filler_tx(const Key& k, const uint256& prev, int64_t value, uint32_t n_out) {
    std::vector<TxOut> outs(n_out);
    for (auto& o : outs) { o.value = 100; o.scriptPubKey = to_script(k.spk); }
    outs.back().value = value - 100 * static_cast<int64_t>(n_out - 1);
    return make_signed_spend_outs(k, prev, std::move(outs));
}

// A full set holding `coins` (100'000 each) plus filler coins, all spendable by
// `k`, with the lane wired to a NodeCoinState through main_dash's hook.
struct RewindCapsFixture {
    static constexpr uint32_t kB = 2000;
    static constexpr int64_t  kFillerValue = 1'000'000;
    static constexpr uint32_t kFillers = 32;
    Key k;
    dash_utxo_full::TempDir tmp;
    dash::coin::UtxoLane lane;
    dash_utxo_full::Chain chain;
    NodeCoinState st;
    uint256 base_hash;
    std::vector<uint256> filler_coins;
    size_t next_filler = 0;
    bool ok = false;

    RewindCapsFixture(uint8_t seed, const std::string& tag, const std::vector<uint256>& coins)
        : k(seed), tmp(tag) {
        using namespace dash_utxo_full;
        std::vector<SnapCoin> snap;
        for (const auto& c : coins) {
            SnapCoin s;
            s.op = Outpoint(c, 0);
            s.coin = Coin(100'000, to_script(k.spk), 500, false);
            snap.push_back(s);
        }
        for (uint32_t i = 0; i < kFillers; ++i) {
            filler_coins.push_back(nth_id(i, seed));
            SnapCoin s;
            s.op = Outpoint(filler_coins.back(), 0);
            s.coin = Coin(kFillerValue, to_script(k.spk), 500, false);
            snap.push_back(s);
        }
        const BlockType base_block = block(fake_hash(1999), {coinbase(50, 1999)}, 1999);
        base_hash = hash_of(base_block);
        ok = open_full_set(lane, tmp, snap, kB, base_hash);
        if (!ok) return;
        chain.hashes[kB] = base_hash;
        lane.set_hash_at_fn(chain.fn());
        lane.set_request_block_fn([](uint32_t) { return true; });
        arm_ncs(st, *lane.cache());
        lane.attach(st.mempool());
        lane.set_mempool_changed_fn([this]() { st.reconcile_inject_pool(); });
        lane.on_header_tip(kB);
        st.set_tip(kB, base_hash, 0x1b104be3u, 1'700'000'000u, 76, 16);
    }

    bool submit(const MutableTransaction& tx) {
        const auto r = st.submit_inject(tx, 0, 0, NodeCoinState::InjectOrigin::Local, 0);
        EXPECT_TRUE(r.ok) << r.cause;
        return r.ok;
    }

    // Connect a block carrying `txs` at `h` on `prev`, then promote the tip.
    uint256 connect(uint32_t h, const uint256& prev, std::vector<MutableTransaction> txs, uint32_t salt) {
        using namespace dash_utxo_full;
        std::vector<MutableTransaction> all{coinbase(50, salt)};
        for (auto& t : txs) all.push_back(std::move(t));
        const BlockType b = block(prev, std::move(all), salt);
        const uint256 bh = hash_of(b);
        chain.hashes[h] = bh;
        lane.on_block_connected(b, h);
        EXPECT_EQ(lane.cache()->get_best_block(), bh);
        st.set_tip(h, bh, 0x1b104be3u, 1'700'000'000u + h, 76, 16);
        return bh;
    }

    // Submit fillers until the pool's free byte room is near the middle of
    // [lo, hi); returns the room reached (the caller asserts the window).
    size_t fill_to_room(size_t lo, size_t hi) {
        const size_t cap = TxInjectPool::kMaxInjectTotalBytes;
        const size_t target = (lo + hi) / 2;
        const size_t one_out = ser(filler_tx(k, filler_coins[0], kFillerValue, 1)).size();
        const size_t big = ser(filler_tx(k, filler_coins[0], kFillerValue, 1000)).size();
        auto want = [&]() { return cap - target - st.inject_pool_bytes(); };
        while (want() > big && next_filler + 1 < filler_coins.size())
            submit(filler_tx(k, filler_coins[next_filler++], kFillerValue, 500));
        const size_t w = want();
        // size(n) = one_out + 34 * (n - 1), plus 2 once n needs a 3-byte varint.
        uint32_t n = 1 + static_cast<uint32_t>((w - one_out) / 34);
        if (n >= 253) n = 1 + static_cast<uint32_t>((w - one_out - 2) / 34);
        submit(filler_tx(k, filler_coins[next_filler++], kFillerValue, n));
        return cap - st.inject_pool_bytes();
    }
};

} // namespace

// (#2121 A-L2, A11) A parent and its child come back together with room for
// only one: the parent takes it and the child is refused and evicted. The
// child is chosen to sort BEFORE its parent by txid, the order the retrack
// used to walk (it refused the parent and kept the child).
TEST(DashTxInject, RewindRetrackIsParentFirstAtTheCapsEdge)
{
    using namespace dash_utxo_full;
    constexpr uint32_t kB = RewindCapsFixture::kB;
    const uint256 prevA = prevhash(0xc1);
    RewindCapsFixture f(0xec, "caps-parent-first", {prevA});
    ASSERT_TRUE(f.ok);
    TxOut toK; toK.value = 100'000; toK.scriptPubKey = to_script(f.k.spk);
    const auto P = make_signed_spend_outs(f.k, prevA, {toK});
    MutableTransaction C;
    uint32_t seq = 0xffffffffu;
    do { C = make_signed_spend_outs(f.k, dash_txid(P), {toK}, 1, seq--); }
    while (!(dash_txid(C) < dash_txid(P)));
    const uint256 idP = dash_txid(P), idC = dash_txid(C);

    ASSERT_TRUE(f.submit(P));
    const uint256 a1 = f.connect(kB + 1, f.base_hash, {P}, 2701);
    ASSERT_TRUE(f.submit(C)) << "P:0 is in the view";
    f.connect(kB + 2, a1, {C}, 2702);
    ASSERT_EQ(f.st.inject_pool_size(), 0u);

    const size_t sP = ser(P).size(), sC = ser(C).size();
    const size_t room = f.fill_to_room(std::max(sP, sC), sP + sC);
    ASSERT_GE(room, std::max(sP, sC)) << "each one fits alone, so both are wanted";
    ASSERT_LT(room, sP + sC) << "but not both";
    const size_t entries = f.st.inject_pool_size();

    f.chain.hashes[kB + 1] = fake_hash(6701);
    f.chain.hashes[kB + 2] = fake_hash(6702);
    f.lane.on_header_tip(kB + 2);
    ASSERT_EQ(f.lane.full_status().rewinds, 2u);
    EXPECT_TRUE(f.st.inject_entry(idP).has_value()) << "the parent takes the room";
    EXPECT_TRUE(f.st.mempool().get_entry(idP).has_value());
    EXPECT_FALSE(f.st.inject_entry(idC).has_value()) << "the child is refused";
    EXPECT_FALSE(f.st.mempool().get_entry(idC).has_value()) << "and evicted";
    EXPECT_EQ(f.st.inject_pool_size(), entries + 1);
    EXPECT_EQ(f.st.inject_pool_bytes(), TxInjectPool::kMaxInjectTotalBytes - room + sP);
}

// (#2121 A-L2, A12) A refused parent takes its put-back child with it even
// when the child alone would fit: an unrelated put-back inject X (smallest
// txid) takes room first, the larger parent P no longer fits, and the smaller
// child C, which would, is refused by name with it.
TEST(DashTxInject, RefusedRetrackTakesItsUntrackedChildWithIt)
{
    using namespace dash_utxo_full;
    constexpr uint32_t kB = RewindCapsFixture::kB;
    const uint256 prevX = prevhash(0xc2), prevP = prevhash(0xc3);
    RewindCapsFixture f(0xed, "caps-cascade", {prevX, prevP});
    ASSERT_TRUE(f.ok);
    TxOut q; q.value = 25'000; q.scriptPubKey = to_script(f.k.spk);
    TxOut whole; whole.value = 100'000; whole.scriptPubKey = to_script(f.k.spk);
    const auto P = make_signed_spend_outs(f.k, prevP, {q, q, q, q});   // larger than C
    const auto C = make_signed_spend_outs(f.k, dash_txid(P), {q});      // spends P:0
    MutableTransaction X;
    uint32_t seq = 0xffffffffu;
    do { X = make_signed_spend_outs(f.k, prevX, {whole}, 1, seq--); }
    while (!(dash_txid(X) < dash_txid(P) && dash_txid(X) < dash_txid(C)));
    const uint256 idX = dash_txid(X), idP = dash_txid(P), idC = dash_txid(C);

    ASSERT_TRUE(f.submit(X));
    ASSERT_TRUE(f.submit(P));
    const uint256 a1 = f.connect(kB + 1, f.base_hash, {X, P}, 2801);
    ASSERT_TRUE(f.submit(C));
    f.connect(kB + 2, a1, {C}, 2802);
    ASSERT_EQ(f.st.inject_pool_size(), 0u);

    const size_t sX = ser(X).size(), sP = ser(P).size(), sC = ser(C).size();
    ASSERT_GT(sP, sC + 72) << "the window below must be wider than the filler step";
    const size_t room = f.fill_to_room(sX + sC, sX + sP);
    ASSERT_GE(room, sX + sC) << "after X, C would still fit";
    ASSERT_LT(room, sX + sP) << "after X, P does not";
    ASSERT_GE(room, sP) << "P alone fits, so the rewind wants it";

    f.chain.hashes[kB + 1] = fake_hash(6801);
    f.chain.hashes[kB + 2] = fake_hash(6802);
    f.lane.on_header_tip(kB + 2);
    ASSERT_EQ(f.lane.full_status().rewinds, 2u);
    EXPECT_TRUE(f.st.inject_entry(idX).has_value());
    EXPECT_FALSE(f.st.inject_entry(idP).has_value()) << "P is refused by the caps";
    EXPECT_FALSE(f.st.mempool().get_entry(idP).has_value());
    EXPECT_FALSE(f.st.inject_entry(idC).has_value()) << "C is refused with its parent";
    EXPECT_FALSE(f.st.mempool().get_entry(idC).has_value());
    EXPECT_EQ(f.st.inject_pool_bytes(), TxInjectPool::kMaxInjectTotalBytes - room + sX);
    // (#2122) A refusal keeps the released record: P's (the caps refused its
    // retrack) and C's (refused with its parent, never asked for a retrack).
    EXPECT_TRUE(f.st.inject_pool().has_released(idP)) << "P's released record stays";
    EXPECT_TRUE(f.st.inject_pool().has_released(idC)) << "C's released record stays";
    EXPECT_FALSE(f.st.inject_pool().has_released(idX)) << "X was re-tracked from its record";

    // (#2122) Both refusals withdrew the inject: P (the caps) and its
    // untracked child C (parent refused). Copies a peer relays back are
    // ordinary txs, with no priority and no inject-ledger entry.
    ASSERT_TRUE(f.st.mempool().add_tx(P));
    ASSERT_TRUE(f.st.mempool().add_tx(C));
    const auto live = f.st.mempool().inject_txids_in_pool();
    for (const uint256& id : {idP, idC}) {
        const auto e = f.st.mempool().get_entry(id);
        ASSERT_TRUE(e.has_value());
        EXPECT_EQ(e->fee_delta, 0u) << "no inject priority left on " << id.GetHex().substr(0, 16);
        EXPECT_EQ(std::count(live.begin(), live.end(), id), 0);
    }
    f.st.reconcile_inject_pool();
    EXPECT_FALSE(f.st.inject_entry(idP).has_value());
    EXPECT_FALSE(f.st.inject_entry(idC).has_value());
    EXPECT_TRUE(f.st.inject_entry(idX).has_value());
}

// (#2121 A-L2, A13) A child already back and tracked (an earlier rewind took
// only its block) is evicted when a later rewind puts its parent back and the
// caps refuse the parent.
TEST(DashTxInject, RefusedRetrackEvictsItsTrackedChild)
{
    using namespace dash_utxo_full;
    constexpr uint32_t kB = RewindCapsFixture::kB;
    const uint256 prevX = prevhash(0xc4), prevP = prevhash(0xc5);
    RewindCapsFixture f(0xee, "caps-tracked-child", {prevX, prevP});
    ASSERT_TRUE(f.ok);
    TxOut toK; toK.value = 100'000; toK.scriptPubKey = to_script(f.k.spk);
    const auto P = make_signed_spend_outs(f.k, prevP, {toK});
    const auto C = make_signed_spend_outs(f.k, dash_txid(P), {toK});
    MutableTransaction X;
    uint32_t seq = 0xffffffffu;
    do { X = make_signed_spend_outs(f.k, prevX, {toK}, 1, seq--); }
    while (!(dash_txid(X) < dash_txid(P)));
    const uint256 idX = dash_txid(X), idP = dash_txid(P), idC = dash_txid(C);

    ASSERT_TRUE(f.submit(X));
    ASSERT_TRUE(f.submit(P));
    const uint256 a1 = f.connect(kB + 1, f.base_hash, {X, P}, 2901);
    ASSERT_TRUE(f.submit(C));
    f.connect(kB + 2, a1, {C}, 2902);
    ASSERT_EQ(f.st.inject_pool_size(), 0u);

    // Rewind a2 only: C is back and tracked on top of the view's P:0.
    f.chain.hashes[kB + 2] = fake_hash(6902);
    f.lane.on_header_tip(kB + 2);
    ASSERT_EQ(f.lane.full_status().rewinds, 1u);
    ASSERT_TRUE(f.st.inject_entry(idC).has_value());

    const size_t sX = ser(X).size(), sP = ser(P).size(), sC = ser(C).size();
    const size_t room = f.fill_to_room(std::max(sX, sP), sX + sP);
    ASSERT_GE(room, std::max(sX, sP)) << "X and P each fit alone";
    ASSERT_LT(room, sX + sP) << "but not both";

    // Rewind a1: X and P come back; X is retracked first, P is refused, and
    // the tracked C, whose input is now nowhere, goes with it.
    f.chain.hashes[kB + 1] = fake_hash(6901);
    f.lane.on_header_tip(kB + 2);
    ASSERT_EQ(f.lane.full_status().rewinds, 2u);
    EXPECT_TRUE(f.st.inject_entry(idX).has_value());
    EXPECT_FALSE(f.st.inject_entry(idP).has_value());
    EXPECT_FALSE(f.st.mempool().get_entry(idP).has_value());
    EXPECT_FALSE(f.st.inject_entry(idC).has_value()) << "the tracked child is evicted with its parent";
    EXPECT_FALSE(f.st.mempool().get_entry(idC).has_value());
    EXPECT_EQ(f.st.inject_pool_bytes(), TxInjectPool::kMaxInjectTotalBytes - room + sX - sC);

    // (#2122) Both evictions withdrew the inject: the refused P (readmit
    // refused) and its tracked child C (parent refused). Copies a peer relays
    // back are ordinary txs, with no priority and no inject-ledger entry.
    ASSERT_TRUE(f.st.mempool().add_tx(P));
    ASSERT_TRUE(f.st.mempool().add_tx(C));
    const auto live = f.st.mempool().inject_txids_in_pool();
    for (const uint256& id : {idP, idC}) {
        const auto e = f.st.mempool().get_entry(id);
        ASSERT_TRUE(e.has_value());
        EXPECT_EQ(e->fee_delta, 0u) << "no inject priority left on " << id.GetHex().substr(0, 16);
        EXPECT_EQ(std::count(live.begin(), live.end(), id), 0);
    }
    f.st.reconcile_inject_pool();
    EXPECT_FALSE(f.st.inject_entry(idP).has_value());
    EXPECT_FALSE(f.st.inject_entry(idC).has_value());
    EXPECT_TRUE(f.st.inject_entry(idX).has_value());
}

// (#2122) An expired released record is not brought back by a rewind below
// its expiry. X (expiry kB+2) is confirmed at kB+1 and released; at tip kB+2
// the next block passes the expiry and the record is dropped. The tip then
// moves back to kB, where the next block (kB+1) does not pass the expiry: the
// ledger still holds no record of X, so the rewind's readmit reports the
// confirmed X as not wanted and does not put it back.
TEST(DashTxInject, ARewindBelowItsExpiryDoesNotBringBackAnExpiredReleasedInject)
{
    constexpr uint32_t kB = RewindCapsFixture::kB;
    const uint256 prevX = prevhash(0xc6);
    RewindCapsFixture f(0xef, "rewind-below-expiry", {prevX});
    ASSERT_TRUE(f.ok);
    TxOut toK; toK.value = 100'000; toK.scriptPubKey = to_script(f.k.spk);
    const auto X = make_signed_spend_outs(f.k, prevX, {toK});
    const uint256 idX = dash_txid(X);

    const auto r = f.st.submit_inject(X, 0, /*expiry_height=*/static_cast<int32_t>(kB + 2),
                                      NodeCoinState::InjectOrigin::Local, /*max_fee=*/0);
    ASSERT_TRUE(r.ok) << r.cause;
    const uint256 a1 = f.connect(kB + 1, f.base_hash, {X}, 3001);
    ASSERT_EQ(f.st.inject_pool_size(), 0u);
    ASSERT_TRUE(f.st.inject_pool().has_released(idX))
        << "tip kB+1: the next block (kB+2) does not pass the expiry";
    ASSERT_EQ(f.st.mempool().confirmed_injects_kept(), 1u);

    // Tip kB+2: the next block (kB+3) passes the expiry.
    f.connect(kB + 2, a1, {}, 3002);
    ASSERT_FALSE(f.st.inject_pool().has_released(idX)) << "the expired record is dropped";
    ASSERT_EQ(f.st.mempool().confirmed_injects_kept(), 1u) << "the mempool still keeps the body";

    // The tip moves back below the expiry, then the rewind asks for the
    // injects confirmed at kB+1 and above.
    f.st.set_tip(kB, f.base_hash, 0x1b104be3u, 1'700'000'000u, 76, 16);
    ASSERT_FALSE(f.st.inject_pool().has_released(idX));
    const auto back = f.st.mempool().readmit_disconnected_injects(kB + 1);
    ASSERT_EQ(back.not_wanted.size(), 1u) << "no record: not wanted";
    EXPECT_EQ(back.not_wanted[0], idX);
    EXPECT_TRUE(back.readmitted.empty());
    EXPECT_TRUE(back.refused.empty());
    EXPECT_EQ(f.st.mempool().confirmed_injects_kept(), 0u);
    EXPECT_FALSE(f.st.mempool().get_entry(idX).has_value()) << "not put back";
    EXPECT_TRUE(f.st.mempool().inject_txids_in_pool().empty());
    const auto held = f.st.mempool().inject_delta_txids_outside_pool();
    EXPECT_EQ(std::count(held.begin(), held.end(), idX), 0) << "no delta";
    f.st.reconcile_inject_pool();
    EXPECT_EQ(f.st.inject_pool_size(), 0u);
    EXPECT_FALSE(f.st.inject_entry(idX).has_value());
}

// (#2122) A record whose tx a peer relayed back is re-tracked before the
// released ledger is trimmed. The ledger is full (kMaxReleased records, X's
// the oldest), X's copy is back in the mempool, and in the same reconcile
// another inject Y is released past the bound. X is re-tracked from its
// record with its expiry, never tracked fresh with expiry 0. The trim at the
// end of a reconcile then holds the bound.
TEST(DashTxInject, ARelayedCopyIsReTrackedBeforeTheReleasedLedgerIsTrimmed)
{
    constexpr size_t kMax = TxInjectPool::kMaxReleased;
    Key k(0xae);
    // X, F0, kMax - 2 more fillers and Y: kMax + 1 txs, one coin each.
    UTXOViewCache utxo(nullptr);
    std::vector<MutableTransaction> txs;
    txs.reserve(kMax + 1);
    for (uint32_t i = 0; i < kMax + 1; ++i) {
        const uint256 prev = nth_id(i, 0x7d);
        utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
        txs.push_back(make_signed_spend(k, prev, 100'000));   // fee 0
    }
    const MutableTransaction X = txs.front();
    const uint256 idX = dash_txid(X);
    const uint256 idF0 = dash_txid(txs[1]);
    const uint256 idY = dash_txid(txs.back());
    NodeCoinState st; arm_ncs(st, utxo);
    st.set_tip(100, prevhash(0x10), 0x1d00ffff, 0, 76, 16);

    // X (expiry 5000), then F0, leave the pool outside a block: the two
    // oldest records.
    auto r = st.submit_inject(X, 0, /*expiry_height=*/5000, NodeCoinState::InjectOrigin::Local, /*max_fee=*/0);
    ASSERT_TRUE(r.ok) << r.cause;
    st.mempool().remove_tx(idX);
    st.reconcile_inject_pool();
    ASSERT_EQ(st.mempool().add_inject(txs[1]), Mempool::InjectGate::Ok);
    st.reconcile_inject_pool();   // F0 is tracked fresh
    st.mempool().remove_tx(idF0);
    st.reconcile_inject_pool();   // and released after X
    // The rest enter as injects; all but Y leave the pool.
    for (size_t i = 2; i < txs.size(); ++i)
        ASSERT_EQ(st.mempool().add_inject(txs[i]), Mempool::InjectGate::Ok);
    st.reconcile_inject_pool();
    ASSERT_EQ(st.inject_pool_size(), kMax - 1);
    for (size_t i = 2; i + 1 < txs.size(); ++i)
        st.mempool().remove_tx(dash_txid(txs[i]));
    st.reconcile_inject_pool();
    ASSERT_EQ(st.inject_pool_size(), 1u);
    ASSERT_TRUE(st.inject_entry(idY).has_value());
    ASSERT_EQ(st.inject_pool().released_size(), kMax) << "the released ledger is full";
    ASSERT_TRUE(st.inject_pool().has_released(idX));

    // A peer relays X back (its delta stood with the record) and Y leaves the
    // pool. One reconcile releases Y past the bound and re-tracks X.
    ASSERT_TRUE(st.mempool().add_tx(X));
    st.mempool().remove_tx(idY);
    st.reconcile_inject_pool();
    const auto e = st.inject_entry(idX);
    ASSERT_TRUE(e.has_value()) << "X is tracked";
    EXPECT_EQ(e->expiry_height, 5000) << "from its record, not fresh with expiry 0";
    EXPECT_TRUE(st.mempool().get_entry(idX).has_value());
    EXPECT_FALSE(st.inject_pool().has_released(idX));
    EXPECT_TRUE(st.inject_pool().has_released(idY));
    EXPECT_EQ(st.inject_pool().released_size(), kMax) << "Y in, X out";

    // X leaves the pool again: one record past the bound. The reconcile's
    // trim drops the oldest (F0), and the closing sweep drops F0's delta.
    st.mempool().remove_tx(idX);
    st.reconcile_inject_pool();
    EXPECT_EQ(st.inject_pool().released_size(), kMax);
    EXPECT_FALSE(st.inject_pool().has_released(idF0)) << "the oldest record is trimmed";
    EXPECT_TRUE(st.inject_pool().has_released(idX));
    const auto held = st.mempool().inject_delta_txids_outside_pool();
    EXPECT_EQ(std::count(held.begin(), held.end(), idF0), 0);
    EXPECT_EQ(std::count(held.begin(), held.end(), idX), 1);
}

namespace {

// Record `n` new prioritisation deltas in `mp`: the DSTX deltas of distinct
// txs (inputs nth_id(first ..):0). add_dstx records the delta before it
// admits the tx, so each call adds one FIFO entry.
void record_fee_deltas(Mempool& mp, uint32_t first, uint32_t n) {
    for (uint32_t i = first; i < first + n; ++i) {
        MutableTransaction tx;
        tx.version = 1; tx.type = 0; tx.locktime = 0;
        TxIn in;
        in.prevout.hash = nth_id(i, 0x7e);
        in.prevout.index = 0;
        in.sequence = 0xffffffffu;
        tx.vin.push_back(in);
        TxOut out;
        out.value = 1000;
        tx.vout.push_back(out);
        mp.add_dstx(tx);
    }
}

} // namespace

// (#2122) A txid has one FIFO entry in the prioritisation deltas. A block
// erases a confirmed inject's delta and leaves its FIFO entry; when a rewind
// records the delta again, that stale entry is removed first, so it cannot
// end the new delta when it reaches the front of the FIFO.
TEST(DashTxInject, ARewoundInjectDeltaOutlivesItsStaleFifoEntry)
{
    constexpr size_t kCap = Mempool::fee_delta_cap();
    Key k(0xaf);
    const uint256 prevX = prevhash(0x7f), prevS = prevhash(0x80);
    const auto X = make_signed_spend(k, prevX, 100'000);   // fee 0
    const auto S = make_signed_spend(k, prevS, 100'000);   // fee 0
    const uint256 idX = dash_txid(X), idS = dash_txid(S);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prevX, 0), Coin(100'000, to_script(k.spk), 1, false));
    utxo.add_coin(Outpoint(prevS, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);

    ASSERT_EQ(mp.add_inject(X), Mempool::InjectGate::Ok);
    dash::coin::BlockType b;
    b.m_txs.push_back(X);
    mp.remember_confirmed_injects(b, 101);
    mp.remove_for_block(b);
    ASSERT_TRUE(mp.inject_txids_in_pool().empty()) << "the block took X's delta";

    // S: an inject that left the pool outside a block. Its delta stays, and
    // inject_delta_txids_outside_pool shows when the FIFO ends it.
    ASSERT_EQ(mp.add_inject(S), Mempool::InjectGate::Ok);
    mp.remove_tx(idS);
    record_fee_deltas(mp, 0, 100);

    const auto back = mp.readmit_disconnected_injects(101);
    ASSERT_EQ(back.readmitted.size(), 1u) << "a rewind puts X back with its delta";
    ASSERT_EQ(mp.inject_txids_in_pool().size(), 1u);

    // The FIFO holds S, 100 fillers, X. kCap - 50 more deltas end S and 51
    // fillers; X's delta stands. A stale entry of X ahead of S would have
    // ended X's delta first.
    record_fee_deltas(mp, 100, static_cast<uint32_t>(kCap - 50));
    const auto out = mp.inject_delta_txids_outside_pool();
    EXPECT_EQ(std::count(out.begin(), out.end(), idS), 0) << "the FIFO moved past S";
    const auto live = mp.inject_txids_in_pool();
    EXPECT_EQ(std::count(live.begin(), live.end(), idX), 1) << "X's delta, recorded after S, stands";
}

// (#2122) The same with a withdraw between: confirmed, put back by a rewind,
// withdrawn, then resubmitted. The resubmit's delta keeps its full FIFO
// lifetime; no FIFO entry of the earlier deltas is left to end it.
TEST(DashTxInject, AWithdrawnRewoundInjectResubmitKeepsItsDelta)
{
    constexpr size_t kCap = Mempool::fee_delta_cap();
    Key k(0xb0);
    const uint256 prevX = prevhash(0x81), prevS = prevhash(0x82);
    const auto X = make_signed_spend(k, prevX, 100'000);   // fee 0
    const auto S = make_signed_spend(k, prevS, 100'000);   // fee 0
    const uint256 idX = dash_txid(X), idS = dash_txid(S);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prevX, 0), Coin(100'000, to_script(k.spk), 1, false));
    utxo.add_coin(Outpoint(prevS, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);

    ASSERT_EQ(mp.add_inject(X), Mempool::InjectGate::Ok);
    dash::coin::BlockType b;
    b.m_txs.push_back(X);
    mp.remember_confirmed_injects(b, 101);
    mp.remove_for_block(b);
    const auto back = mp.readmit_disconnected_injects(101);
    ASSERT_EQ(back.readmitted.size(), 1u);
    mp.withdraw_inject(idX);
    ASSERT_FALSE(mp.get_entry(idX).has_value());
    const auto none = mp.inject_delta_txids_outside_pool();
    ASSERT_EQ(std::count(none.begin(), none.end(), idX), 0) << "withdrawn with its delta";

    ASSERT_EQ(mp.add_inject(S), Mempool::InjectGate::Ok);
    mp.remove_tx(idS);
    record_fee_deltas(mp, 0, 100);
    ASSERT_EQ(mp.add_inject(X), Mempool::InjectGate::Ok) << "resubmitted";

    // The FIFO holds S, 100 fillers, X: as above.
    record_fee_deltas(mp, 100, static_cast<uint32_t>(kCap - 50));
    const auto out = mp.inject_delta_txids_outside_pool();
    EXPECT_EQ(std::count(out.begin(), out.end(), idS), 0) << "the FIFO moved past S";
    const auto live = mp.inject_txids_in_pool();
    EXPECT_EQ(std::count(live.begin(), live.end(), idX), 1) << "the resubmit's delta stands";
}

// ── N3 (c2wallet Scan & Plan): POST /api/tx-inject/validate, the dry run ────
// NodeCoinState::validate_inject / Mempool::validate_inject answer what a
// submit would, plus what admission does not check (input maturity at the
// next height, a pool tx already spending an input), and change nothing.

namespace {

// Everything the dry run must leave as it was, observed from outside: the
// pool (size, the given entries' fee / delta / flags, its injects, its
// spends of the given coins, what a template would select), the inject
// ledger, both rate windows and the status counters.
std::string dry_run_state(NodeCoinState& st, const std::vector<uint256>& txids,
                          const std::vector<Outpoint>& ops)
{
    std::ostringstream o;
    auto& mp = st.mempool();
    o << "size=" << mp.size() << " kept=" << mp.confirmed_injects_kept();
    for (const auto& t : mp.inject_txids_in_pool()) o << " inj=" << t.GetHex();
    for (const auto& t : txids) {
        const auto e = mp.get_entry(t);
        o << " e=" << t.GetHex();
        if (e)
            o << ":" << e->fee << "/" << e->fee_delta << "/" << e->fee_known << e->fee_fold_proven;
        else
            o << ":absent";
    }
    for (const auto& [op, by] : mp.pool_spenders(ops))
        o << " sp=" << op.txid.GetHex() << ":" << op.index << ">" << by.GetHex();
    const auto [sel, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
    o << " sel=" << sel.size() << " fees=" << fees;
    for (const auto& s : sel) o << " " << dash_txid(s.tx).GetHex();
    o << " ledger=" << st.inject_pool_size() << " rl=" << st.inject_rate_count() << "/"
      << st.inject_rate_count_peer() << "/" << st.inject_rate_bytes();
    auto& obs = core::obs::inject_status();
    o << " obs=" << obs.sb_refused_total.load() << "/" << obs.rl_local_count_refused.load() << "/"
      << obs.rl_local_bytes_refused.load() << "/" << obs.pool_entries.load() << "/"
      << obs.rl_local_in_window.load();
    return o.str();
}

} // namespace

// V1: a valid zero-fee spend — would admit, cause "ok", the fee and the input
// as the pool resolves it — and the pool, the ledger, the rate windows and the
// counters are exactly as before, a second time too. No fee delta is left:
// the same tx admitted afterwards on the relay path carries none.
TEST(DashTxInjectValidate, ValidTxWouldAdmitAndNothingChanges)
{
    Key k(0xd1);
    const uint256 prev = prevhash(0xd1);
    const auto tx = make_signed_spend(k, prev, 100'000);   // fee 0
    Key k2(0xd2);
    const uint256 prev2 = prevhash(0xd2);
    const auto other = make_signed_spend(k2, prev2, 90'000);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 40, /*coinbase=*/true));
    utxo.add_coin(Outpoint(prev2, 0), Coin(100'000, to_script(k2.spk), 30, false));
    NodeCoinState st;
    arm_ncs(st, utxo);
    st.set_tip(200, prevhash(0x20), 0x1d00ffff, 0, 76, 16);   // next 201: h 40 is mature
    ASSERT_TRUE(st.mempool().add_tx(other));   // a non-empty pool
    const std::vector<uint256> ids{dash_txid(tx), dash_txid(other)};
    const std::vector<Outpoint> ops{Outpoint(prev, 0), Outpoint(prev2, 0)};
    const auto before = dry_run_state(st, ids, ops);
    ASSERT_EQ(st.inject_validate_rate_count(), 0u);

    const auto r = st.validate_inject(tx, /*max_fee=*/0);
    EXPECT_EQ(st.inject_validate_rate_count(), 1u) << "charged to the dry run's own budget";
    EXPECT_TRUE(r.ok);
    EXPECT_TRUE(r.would_admit);
    EXPECT_EQ(r.cause, "ok");
    EXPECT_EQ(r.gate, "ok");
    EXPECT_TRUE(r.armed);
    EXPECT_EQ(r.txid, dash_txid(tx));
    EXPECT_EQ(r.next_height, 201u);
    EXPECT_EQ(r.immature_at_next_height, 0u);
    ASSERT_TRUE(r.analysed);
    EXPECT_TRUE(r.dry.priced);
    EXPECT_EQ(r.dry.fee, 0u);
    ASSERT_EQ(r.dry.inputs.size(), 1u);
    const auto& in = r.dry.inputs[0];
    EXPECT_TRUE(in.resolved);
    EXPECT_STREQ(in.source, "utxo");
    EXPECT_EQ(in.value, 100'000);
    EXPECT_EQ(in.height, 40u);
    EXPECT_TRUE(in.coinbase);
    EXPECT_FALSE(in.pool_spender.has_value());
    EXPECT_EQ(dry_run_state(st, ids, ops), before) << "the dry run changed state";
    EXPECT_EQ(st.validate_inject(tx, 0).cause, "ok");
    EXPECT_EQ(dry_run_state(st, ids, ops), before) << "a second dry run changed state";
    EXPECT_EQ(st.inject_validate_rate_count(), 2u);

    const auto j = dash::coin::inject_validate_json(r);
    EXPECT_EQ(j["ok"], true);
    EXPECT_EQ(j["dry_run"], true);
    EXPECT_EQ(j["http_status"], 200);
    EXPECT_EQ(j["fee"], 0);
    EXPECT_EQ(j["next_height"], 201);
    ASSERT_EQ(j["inputs"].size(), 1u);
    EXPECT_EQ(j["inputs"][0]["txid"], prev.GetHex());
    EXPECT_EQ(j["inputs"][0]["vout"], 0);
    EXPECT_EQ(j["inputs"][0]["spendable_from_height"], 140);
    EXPECT_EQ(j["inputs"][0]["immature"], false);
    EXPECT_TRUE(j["conflicts"].empty());

    ASSERT_TRUE(st.mempool().add_tx(tx));
    EXPECT_EQ(st.mempool().get_entry(dash_txid(tx))->fee_delta, 0u) << "no inject delta left behind";
    EXPECT_TRUE(st.mempool().inject_txids_in_pool().empty());
}

// V2: a coinbase input below 100 confirmations at the next height is named
// (inject-immature-coinbase-input, the companion's reserved name) while the
// gate itself would admit the tx — the template build would drop it
// silently. Mature one block later.
TEST(DashTxInjectValidate, ImmatureCoinbaseInputIsNamed)
{
    Key k(0xd3);
    const uint256 prev = prevhash(0xd3);
    const auto tx = make_signed_spend(k, prev, 100'000);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 150, /*coinbase=*/true));
    NodeCoinState st;
    arm_ncs(st, utxo);
    st.set_tip(200, prevhash(0x21), 0x1d00ffff, 0, 76, 16);   // next 201 < 150 + 100

    auto r = st.validate_inject(tx, 0);
    EXPECT_FALSE(r.ok);
    EXPECT_TRUE(r.would_admit) << "admission does not check maturity";
    EXPECT_EQ(r.gate, "ok");
    EXPECT_EQ(r.cause, "inject-immature-coinbase-input");
    EXPECT_EQ(r.immature_at_next_height, 1u);
    auto j = dash::coin::inject_validate_json(r);
    EXPECT_EQ(j["http_status"], 422);
    EXPECT_EQ(j["immature_at_next_height"], 1);
    EXPECT_EQ(j["inputs"][0]["immature"], true);
    EXPECT_EQ(j["inputs"][0]["spendable_from_height"], 250);
    EXPECT_EQ(j["inputs"][0]["coinbase"], true);
    EXPECT_EQ(j["inputs"][0]["height"], 150);

    st.set_tip(248, prevhash(0x22), 0x1d00ffff, 0, 76, 16);   // next 249: one short
    EXPECT_EQ(st.validate_inject(tx, 0).cause, "inject-immature-coinbase-input");
    st.set_tip(249, prevhash(0x23), 0x1d00ffff, 0, 76, 16);   // next 250 = 150 + 100
    r = st.validate_inject(tx, 0);
    EXPECT_TRUE(r.ok) << r.cause;
    EXPECT_EQ(r.immature_at_next_height, 0u);

    // A plain (non-coinbase) coin as young is spendable at once.
    Key k2(0xd4);
    const uint256 prev2 = prevhash(0xd4);
    utxo.add_coin(Outpoint(prev2, 0), Coin(50'000, to_script(k2.spk), 249, false));
    EXPECT_EQ(st.validate_inject(make_signed_spend(k2, prev2, 50'000), 0).cause, "ok");

    // The tip unknown: maturity cannot be judged, so not ok, by name.
    NodeCoinState fresh;
    arm_ncs(fresh, utxo);
    r = fresh.validate_inject(tx, 0);
    EXPECT_TRUE(r.would_admit);
    EXPECT_EQ(r.cause, "inject-tip-unknown");
    EXPECT_EQ(r.next_height, 0u);
    j = dash::coin::inject_validate_json(r);
    EXPECT_TRUE(j["next_height"].is_null());
    EXPECT_TRUE(j["inputs"][0]["immature"].is_null());
}

// V3: an input no source knows, or one a block already spent, is the gate's
// inject-unpriceable with the input unresolved; an input another pool tx
// already spends is admitted by the gate (the selector keeps one of the two)
// and the dry run names the conflict and the spender.
TEST(DashTxInjectValidate, UnknownSpentAndPoolDoubleSpendInputsAreNamed)
{
    Key k(0xd5);
    const uint256 known = prevhash(0xd5), unknown = prevhash(0xd6), spent = prevhash(0xd7);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(known, 0), Coin(100'000, to_script(k.spk), 10, false));
    utxo.add_coin(Outpoint(spent, 0), Coin(100'000, to_script(k.spk), 10, false));
    ASSERT_TRUE(utxo.spend_coin(Outpoint(spent, 0)).has_value());   // gone: spent in a block
    NodeCoinState st;
    arm_ncs(st, utxo);
    st.set_tip(300, prevhash(0x24), 0x1d00ffff, 0, 76, 16);

    for (const auto& prev : {unknown, spent}) {
        const auto r = st.validate_inject(make_signed_spend(k, prev, 100'000), 0);
        EXPECT_FALSE(r.would_admit);
        EXPECT_EQ(r.gate, "inject-unpriceable");
        EXPECT_EQ(r.cause, "inject-unpriceable");
        ASSERT_EQ(r.dry.inputs.size(), 1u);
        EXPECT_FALSE(r.dry.inputs[0].resolved);
        EXPECT_STREQ(r.dry.inputs[0].source, "none");
        const auto j = dash::coin::inject_validate_json(r);
        EXPECT_TRUE(j["fee"].is_null());
        EXPECT_TRUE(j["inputs"][0]["value"].is_null());
        EXPECT_EQ(j["http_status"], 422);
    }

    const auto body_tx = make_signed_spend(k, known, 80'000);   // a relay tx, fee 20'000
    ASSERT_TRUE(st.mempool().add_tx(body_tx));
    const auto inj = make_signed_spend(k, known, 100'000);
    const auto before = dry_run_state(st, {dash_txid(inj), dash_txid(body_tx)}, {Outpoint(known, 0)});
    const auto r = st.validate_inject(inj, 0);
    EXPECT_TRUE(r.would_admit);
    EXPECT_EQ(r.gate, "ok");
    EXPECT_EQ(r.cause, "inject-input-spent-in-mempool");
    ASSERT_TRUE(r.dry.inputs[0].pool_spender.has_value());
    EXPECT_EQ(*r.dry.inputs[0].pool_spender, dash_txid(body_tx));
    const auto j = dash::coin::inject_validate_json(r);
    ASSERT_EQ(j["conflicts"].size(), 1u);
    EXPECT_EQ(j["conflicts"][0]["txid"], known.GetHex());
    EXPECT_EQ(j["conflicts"][0]["spent_by"], dash_txid(body_tx).GetHex());
    EXPECT_EQ(j["inputs"][0]["mempool_spent_by"], dash_txid(body_tx).GetHex());
    EXPECT_EQ(dry_run_state(st, {dash_txid(inj), dash_txid(body_tx)}, {Outpoint(known, 0)}), before);
}

// V4: the dry run's gate equals add_inject's, case by case, on the same pool,
// and the dry run leaves that pool as it was.
TEST(DashTxInjectValidate, VerdictMatchesAddInjectCaseByCase)
{
    using G = Mempool::InjectGate;
    Key k(0xd8);
    struct Case {
        const char* name;
        MutableTransaction tx;
        uint64_t max_fee;
        G want;
        bool arm = true;
        std::function<void(UTXOViewCache&, Mempool&, const MutableTransaction&)> setup;
    };
    const uint256 p = prevhash(0xe0);
    auto coin_at = [&](UTXOViewCache& u, int64_t v) {
        u.add_coin(Outpoint(p, 0), Coin(v, to_script(k.spk), 10, false));
    };
    auto bad_sig = make_signed_spend(k, p, 90'000);
    { auto ss = bad_sig.vin[0].scriptSig.m_data; ss[4] ^= 0x01; bad_sig.vin[0].scriptSig = to_script(ss); }
    MutableTransaction neg_out = minimal_tx(0xe1);
    neg_out.vout[0].value = -1;
    MutableTransaction spent_shaped = minimal_tx(0xe2);
    spent_shaped.vout[0].value = 0;
    MutableTransaction oversize = minimal_tx(0xe3);
    oversize.vout[0].scriptPubKey = to_script(std::vector<uint8_t>(Mempool::kMaxInjectTxBytes + 64, 0x51));
    MutableTransaction neg_version = make_signed_spend(k, p, 100'000);
    neg_version.version = -1;
    const auto mined = make_signed_spend(k, prevhash(0xe4), 100'000);   // its input gone, its output a coin

    std::vector<Case> cases;
    cases.push_back({"ok", make_signed_spend(k, p, 100'000), 0, G::Ok, true,
                     [&](UTXOViewCache& u, Mempool&, const MutableTransaction&) { coin_at(u, 100'000); }});
    cases.push_back({"fee-above-max", make_signed_spend(k, p, 90'000), 0, G::FeeAboveMax, true,
                     [&](UTXOViewCache& u, Mempool&, const MutableTransaction&) { coin_at(u, 100'000); }});
    cases.push_back({"fee-within-max", make_signed_spend(k, p, 90'000), 10'000, G::Ok, true,
                     [&](UTXOViewCache& u, Mempool&, const MutableTransaction&) { coin_at(u, 100'000); }});
    cases.push_back({"script-invalid", bad_sig, 20'000, G::ScriptInvalid, true,
                     [&](UTXOViewCache& u, Mempool&, const MutableTransaction&) { coin_at(u, 100'000); }});
    cases.push_back({"unpriceable", make_signed_spend(k, p, 100'000), 0, G::Unpriceable, true, {}});
    cases.push_back({"bip68", make_signed_spend(k, p, 100'000, /*version=*/2, /*sequence=*/0), 0,
                     G::Bip68Unsupported, true,
                     [&](UTXOViewCache& u, Mempool&, const MutableTransaction&) { coin_at(u, 100'000); }});
    cases.push_back({"vout-range", neg_out, 0, G::BadVoutRange, true, {}});
    cases.push_back({"spent-shaped", spent_shaped, 0, G::SpentShapedOutput, true, {}});
    cases.push_back({"oversize", oversize, 0, G::TooLarge, true, {}});
    cases.push_back({"version", neg_version, 0, G::BadVersionOrType, true,
                     [&](UTXOViewCache& u, Mempool&, const MutableTransaction&) { coin_at(u, 100'000); }});
    cases.push_back({"unarmed", make_signed_spend(k, p, 100'000), 0, G::ScriptCheckUnarmed, false,
                     [&](UTXOViewCache& u, Mempool&, const MutableTransaction&) { coin_at(u, 100'000); }});
    cases.push_back({"already-known", make_signed_spend(k, p, 100'000), 0, G::AlreadyKnown, true,
                     [&](UTXOViewCache& u, Mempool& mp, const MutableTransaction& tx) {
                         coin_at(u, 100'000);
                         ASSERT_TRUE(mp.add_tx(tx));
                     }});
    cases.push_back({"already-confirmed", mined, 0, G::AlreadyConfirmed, true,
                     [&](UTXOViewCache& u, Mempool&, const MutableTransaction& tx) {
                         u.add_coin(Outpoint(dash_txid(tx), 0), Coin(100'000, OPScript(), 20, false));
                     }});

    for (const auto& c : cases) {
        UTXOViewCache utxo(nullptr);
        Mempool mp;
        mp.set_utxo(&utxo);
        if (c.arm) arm_script_check(mp);
        if (c.setup) c.setup(utxo, mp, c.tx);
        auto pool_state = [&] {
            std::ostringstream o;
            o << mp.size() << "/" << mp.inject_txids_in_pool().size();
            if (const auto e = mp.get_entry(dash_txid(c.tx))) o << "/" << e->fee_delta;
            const auto [sel, fees] = mp.get_sorted_txs_with_fees(1u << 20, false, 2'000'000u, 0);
            o << "/" << sel.size() << "/" << fees;
            return o.str();
        };
        const auto before = pool_state();
        const auto dry = mp.validate_inject(c.tx, c.max_fee);
        EXPECT_EQ(pool_state(), before) << c.name;
        EXPECT_EQ(dry.txid, dash_txid(c.tx)) << c.name;
        EXPECT_EQ(dry.gate, c.want) << c.name << ": dry run " << Mempool::inject_gate_name(dry.gate);
        const auto real = mp.add_inject(c.tx, c.max_fee);
        EXPECT_EQ(dry.gate, real) << c.name << ": dry run " << Mempool::inject_gate_name(dry.gate)
                                  << " vs add_inject " << Mempool::inject_gate_name(real);
        if (c.want == G::ScriptInvalid) {
            ASSERT_TRUE(dry.script_failed_input.has_value());
            EXPECT_EQ(*dry.script_failed_input, 0u);
        }
        if (c.want == G::Ok || c.want == G::FeeAboveMax) {
            EXPECT_TRUE(dry.priced) << c.name;
        }
    }
}

// V5: the dry run is charged to a local budget of its own, on attempt, as a
// submit is to its budget: a tight loop is throttled by name at the
// per-window cap with nothing analysed, while the submit windows, the status
// counters and the pool stay untouched and a real submit still has its whole
// budget. The type and size checks are charge-free (as for a submit).
TEST(DashTxInjectValidate, ATightLoopIsThrottledAndSubmitsKeepTheirBudget)
{
    Key k(0xd9);
    const uint256 prev = prevhash(0xd9);
    const auto tx = make_signed_spend(k, prev, 100'000);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 10, false));
    NodeCoinState st;
    arm_ncs(st, utxo);
    st.set_tip(400, prevhash(0x25), 0x1d00ffff, 0, 76, 16);

    auto typed = tx;
    typed.type = 1;
    EXPECT_EQ(st.validate_inject(typed, 0).cause, "inject-type-unsupported");
    MutableTransaction big = minimal_tx(0x61);
    big.vout[0].scriptPubKey = to_script(std::vector<uint8_t>(TxInjectPool::kMaxInjectTxBytes + 64, 0x51));
    EXPECT_EQ(st.validate_inject(big, 0).cause, "inject-pool-oversize");
    EXPECT_EQ(st.inject_validate_rate_count(), 0u) << "the type and size checks are charge-free";

    const auto before = dry_run_state(st, {dash_txid(tx)}, {Outpoint(prev, 0)});
    const std::size_t cap = InjectRateLimiter::kMaxInjectsPerWindow;
    for (std::size_t i = 0; i < cap; ++i) ASSERT_EQ(st.validate_inject(tx, 0).cause, "ok") << i;
    const auto r = st.validate_inject(tx, 0);
    EXPECT_EQ(r.cause, "inject-rate-limited-count") << "the loop is throttled by name";
    EXPECT_FALSE(r.analysed) << "a throttled dry run runs no script verify";
    EXPECT_FALSE(r.would_admit);
    EXPECT_FALSE(r.ok);
    EXPECT_EQ(dash::coin::inject_validate_json(r)["http_status"], 422);
    EXPECT_EQ(st.validate_inject(tx_with_inputs(InjectSandbox::kMaxInputs + 1), 0).cause,
              "inject-rate-limited-count") << "throttled before the sandbox, as a submit is";
    EXPECT_EQ(st.inject_validate_rate_count(), cap);

    EXPECT_EQ(dry_run_state(st, {dash_txid(tx)}, {Outpoint(prev, 0)}), before)
        << "dry runs touched a submit window, a counter or the pool";
    EXPECT_EQ(st.inject_rate_count(), 0u);
    EXPECT_EQ(st.inject_rate_count_peer(), 0u);
    const auto submitted = st.submit_inject(tx, 0, 0, NodeCoinState::InjectOrigin::Local, 0);
    EXPECT_TRUE(submitted.ok) << submitted.cause << ": the submit budget is the operator's, whole";
    EXPECT_EQ(st.inject_rate_count(), 1u);
}

// V5b: disarmed, the cause is inject-disabled (submit order) but the inputs
// are still analysed, so the dry run is still charged; the sandbox runs after
// the charge, as in a submit, and counts nowhere.
TEST(DashTxInjectValidate, DisarmedStillAnalysesAndIsCharged)
{
    Key k(0xda);
    const uint256 prev = prevhash(0xda);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(70'000, to_script(k.spk), 10, false));
    NodeCoinState st;
    arm_ncs(st, utxo);
    st.set_tip(400, prevhash(0x27), 0x1d00ffff, 0, 76, 16);
    st.set_tx_inject_enabled(false);
    const auto sb_before = core::obs::inject_status().sb_refused_total.load();

    auto r = st.validate_inject(make_signed_spend(k, prev, 70'000), 0);
    EXPECT_FALSE(r.armed);
    EXPECT_FALSE(r.would_admit);
    EXPECT_EQ(r.cause, "inject-disabled");
    EXPECT_EQ(r.gate, "ok") << "disarmed, the inputs are still analysed";
    EXPECT_TRUE(r.analysed);
    EXPECT_EQ(dash::coin::inject_validate_json(r)["http_status"], 409);
    EXPECT_EQ(st.inject_validate_rate_count(), 1u);

    r = st.validate_inject(tx_with_inputs(InjectSandbox::kMaxInputs + 1), 0);
    EXPECT_EQ(r.cause, "inject-disabled") << "submit order: disarmed first";
    EXPECT_FALSE(r.analysed);
    EXPECT_EQ(r.gate, "");
    EXPECT_EQ(st.inject_validate_rate_count(), 2u) << "charged before the sandbox, as a submit is";
    EXPECT_EQ(core::obs::inject_status().sb_refused_total.load(), sb_before)
        << "a dry run's sandbox refusal counts nowhere";
    EXPECT_EQ(st.inject_rate_count(), 0u);
}

// V6: an input from an unconfirmed pool parent resolves from the pool (the
// fee and the script are known) and reports no height: unknown is null,
// never guessed.
TEST(DashTxInjectValidate, AnInputFromAPoolParentHasNoHeight)
{
    Key k(0xdb);
    const uint256 prev = prevhash(0xdb);
    TxOut back;
    back.value = 100'000;
    back.scriptPubKey = to_script(k.spk);
    const auto parent = make_signed_spend_outs(k, prev, {back});
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 10, false));
    NodeCoinState st;
    arm_ncs(st, utxo);
    st.set_tip(500, prevhash(0x26), 0x1d00ffff, 0, 76, 16);
    ASSERT_TRUE(st.mempool().add_tx(parent));
    const auto child = make_signed_spend(k, dash_txid(parent), 100'000);
    const auto r = st.validate_inject(child, 0);
    EXPECT_TRUE(r.ok) << r.cause;
    ASSERT_EQ(r.dry.inputs.size(), 1u);
    EXPECT_STREQ(r.dry.inputs[0].source, "mempool");
    EXPECT_EQ(r.dry.inputs[0].value, 100'000);
    const auto j = dash::coin::inject_validate_json(r);
    EXPECT_EQ(j["inputs"][0]["source"], "mempool");
    EXPECT_EQ(j["inputs"][0]["value"], 100'000);
    EXPECT_TRUE(j["inputs"][0]["height"].is_null());
    EXPECT_TRUE(j["inputs"][0]["spendable_from_height"].is_null());
    EXPECT_TRUE(j["inputs"][0]["immature"].is_null());
    EXPECT_FALSE(j["inputs"][0].contains("mempool_spent_by")) << "the parent is not a conflict";
}

// The relay tx-size rule (Mempool::MAX_STANDARD_TX_SIZE, >= 100000 refused)
// does not apply to the inject lane: its own gate refuses only above
// kMaxInjectTxBytes, so a 100,000-byte inject is admitted while the same
// size on relay is refused.
TEST(DashTxInject, InjectKeepsItsOwnSizeGate)
{
    Key k(0x5a);
    const uint256 prev = prevhash(0x5a);
    UTXOViewCache utxo(nullptr);
    utxo.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
    Mempool mp; mp.set_utxo(&utxo);
    arm_script_check(mp);

    // Pad the output script until the signed tx is exactly 100,000 bytes.
    // The DER signature length moves by a byte between messages, so a pad
    // correction alone can alternate around the target; each attempt also
    // changes the output value, which gives a new signature to measure.
    size_t pad = 0;
    MutableTransaction tx;
    for (int i = 0; i < 200; ++i) {
        TxOut out; out.value = 90'000 - i;
        out.scriptPubKey = to_script(std::vector<uint8_t>(pad, 0x00));
        tx = make_signed_spend_outs(k, prev, {out});
        const size_t got = ser(tx).size();
        if (got == Mempool::MAX_STANDARD_TX_SIZE) break;
        pad = pad + Mempool::MAX_STANDARD_TX_SIZE - got;
    }
    ASSERT_EQ(ser(tx).size(), Mempool::MAX_STANDARD_TX_SIZE);
    ASSERT_LE(ser(tx).size(), Mempool::kMaxInjectTxBytes);

    {
        UTXOViewCache u2(nullptr);
        u2.add_coin(Outpoint(prev, 0), Coin(100'000, to_script(k.spk), 1, false));
        Mempool relay; relay.set_utxo(&u2);
        EXPECT_FALSE(relay.add_tx(tx)) << "relay refuses tx-size at 100,000 bytes";
        EXPECT_EQ(relay.limit_stats().refused_tx_size, 1u);
    }
    EXPECT_EQ(mp.add_inject(tx), Mempool::InjectGate::Ok);
    EXPECT_TRUE(mp.contains(dash_txid(tx)));
    EXPECT_EQ(mp.limit_stats().refused_tx_size, 0u);
}
