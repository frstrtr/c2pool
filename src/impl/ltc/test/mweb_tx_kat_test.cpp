// SPDX-License-Identifier: AGPL-3.0-or-later
// Litecoin Core's relay checks of one transaction
// (../mweb_native/mweb_tx.hpp): every reason it can give, the order of the
// checks, what it reports about the transaction, the policy and the scripts.

#include "mweb_tx_test_util.hpp"

#include "ltc_mweb_tx_fixtures.hpp"

#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <policy/policy.h>
#include <pubkey.h>
#include <script/standard.h>

#include <gtest/gtest.h>

#include <functional>
#include <limits>
#include <set>

using namespace mweb_tx_test;
namespace fx = ltc_mweb_tx_fixture;
using Status = native::TxStatus;

namespace {

native::TxCheck check(const Bytes& b) { return native::check_relay_tx(b.data(), b.size()); }
native::TxCheck check(const CMutableTransaction& tx) { return check(network_bytes(tx)); }

std::string shown(const native::TxCheck& r)
{
    return std::to_string(static_cast<int>(r.status)) + " " + r.reason + " (" + r.detail + ")";
}

uint8_t as_class(TxValidationResult r) { return static_cast<uint8_t>(r); }
const uint8_t kConsensus = as_class(TxValidationResult::TX_CONSENSUS);
const uint8_t kRecentChange = as_class(TxValidationResult::TX_RECENT_CONSENSUS_CHANGE);
const uint8_t kNotStandard = as_class(TxValidationResult::TX_NOT_STANDARD);
const uint8_t kWitnessMutated = as_class(TxValidationResult::TX_WITNESS_MUTATED);

using Change = std::function<void(CMutableTransaction&)>;

// ----- the faults, in Core's order -----

void output_negative(CMutableTransaction& t) { t.vout[0].nValue = -1; }
void no_prevout_beside_one(CMutableTransaction& t) { t.vin.push_back(CTxIn(COutPoint())); }
void coinbase(CMutableTransaction& t) { t.vin = {CTxIn(COutPoint(), CScript() << OP_1 << OP_1)}; }
void hogex(CMutableTransaction& t)
{
    t.m_hogEx = true;
    t.mweb_tx.SetNull();
}
void duplicate_pegins(CMutableTransaction& t)
{
    const CTxOut pegin_out(1000, pegin_script(SecretKey::Random().GetBigInt()));
    t.vout.push_back(pegin_out);
    t.vout.push_back(pegin_out);
}
void version_3(CMutableTransaction& t) { t.nVersion = 3; }
// 81 bytes without the witness.
void small_tx(CMutableTransaction& t) { t.vout = {CTxOut(0, CScript() << OP_RETURN << Bytes(19, 7))}; }
// 222 outputs of weight 18 and kernels of weight 2: 3,996 + 2 `kernels`.
mw::Transaction::CPtr heavy(int kernels)
{
    const test::Tx one = test::Tx::CreatePegIn(1000);
    const Kernel k = Kernel::Create(BlindingFactor::Random(), boost::none, 5, boost::none, {}, boost::none);
    return mw::Transaction::Create(
        BlindingFactor::Random(), BlindingFactor::Random(), {},
        std::vector<Output>(222, one.GetTransaction()->GetOutputs()[0]), std::vector<Kernel>(kernels, k));
}
mw::Transaction::CPtr with_inputs(size_t n)
{
    const Input input = Input::Create(SecretKey::Random().GetBigInt(), Commitment::Blinded(BlindingFactor::Random(), 5),
                                      SecretKey::Random(), SecretKey::Random());
    return mw::Transaction::Create(BlindingFactor::Random(), BlindingFactor::Random(), std::vector<Input>(n, input), {},
                                   {Kernel::Create(BlindingFactor::Random(), boost::none, 5, boost::none, {}, boost::none)});
}

struct Case {
    const char* reason;   // nullptr: no refusal
    uint8_t core_class;
    CMutableTransaction tx;
};

Case changed(const char* reason, uint8_t core_class, const Change& f, CMutableTransaction tx = plain())
{
    f(tx);
    return {reason, core_class, tx};
}

void expect_cases(const std::vector<Case>& cases)
{
    for (size_t i = 0; i < cases.size(); ++i) {
        const Case& c = cases[i];
        const native::TxCheck r = check(c.tx);
        SCOPED_TRACE("case " + std::to_string(i) + ", expected " + (c.reason ? c.reason : "ok") + ", got " + shown(r));
        EXPECT_EQ(r.status, c.reason ? Status::Refused : Status::Ok);
        EXPECT_EQ(r.reason, c.reason ? c.reason : "");
        EXPECT_EQ(r.core_class, c.core_class);
        EXPECT_EQ(r.facts.txid == native::Id{}, c.reason != nullptr);
    }
}

} // namespace

TEST(MwebRelayTx, BytesThatAreNotOneTransactionAreMalformed)
{
    const Bytes good = network_bytes(plain()), part = network_bytes(mweb_only(pegin()));
    ASSERT_EQ(check(good).status, Status::Ok);
    std::vector<Bytes> bad = {{}, Bytes(1, 2), Bytes(4, 0), Bytes(good.begin(), good.end() - 1),
                              Bytes(part.begin(), part.end() - 1), Bytes(part.begin(), part.begin() + 40)};
    bad.push_back(good);
    bad.back().push_back(0);
    bad.push_back(part);
    bad.back().push_back(0);
    // Input count 2^32 - 1.
    bad.push_back({2, 0, 0, 0, 0xfe, 0xff, 0xff, 0xff, 0xff});
    for (const Bytes& b : bad) {
        const native::TxCheck r = check(b);
        EXPECT_EQ(r.status, Status::Refused) << shown(r);
        EXPECT_EQ(r.reason, native::kTxMalformed) << shown(r);
        EXPECT_EQ(r.core_class, 0);
        EXPECT_FALSE(r.detail.empty());
    }
}

TEST(MwebRelayTx, CoresFirstChecksGiveTheirReasons)
{
    const CScript key_script = Key(9).p2wpkh();
    expect_cases({
        {nullptr, 0, plain()},
        // No input, but an MWEB part and an output: not an MWEB-only one.
        changed("bad-txns-vin-empty", kConsensus, [](CMutableTransaction& t) { t.vin.clear(); }, with_pegins(pegin())),
        changed("bad-txns-vout-empty", kConsensus, [](CMutableTransaction& t) { t.vout.clear(); }),
        changed("bad-txns-oversize", kConsensus,
                [](CMutableTransaction& t) { t.vout[0].scriptPubKey = repeated(OP_1, MAX_BLOCK_WEIGHT / 4); }),
        changed("bad-txns-vout-negative", kConsensus, output_negative),
        changed("bad-txns-vout-toolarge", kConsensus, [](CMutableTransaction& t) { t.vout[0].nValue = MAX_MONEY + 1; }),
        changed("bad-txns-txouttotal-toolarge", kConsensus,
                [&](CMutableTransaction& t) { t.vout = {CTxOut(MAX_MONEY, key_script), CTxOut(1, key_script)}; }),
        changed(nullptr, 0, [&](CMutableTransaction& t) { t.vout = {CTxOut(MAX_MONEY, key_script)}; }),
        changed("bad-txns-inputs-duplicate", kConsensus, [](CMutableTransaction& t) { t.vin.push_back(t.vin[0]); }),
        changed("bad-cb-length", kConsensus, [](CMutableTransaction& t) { t.vin = {CTxIn(COutPoint(), CScript() << OP_1)}; }),
        changed("bad-txns-prevout-null", kConsensus, no_prevout_beside_one),
        changed("coinbase", kConsensus, coinbase),
        changed("hogex", kConsensus, hogex),
        changed("tx-size-small", kNotStandard, small_tx),
        // A witness does not make it larger. (With an MWEB part it has a
        // peg-in output, and 94 bytes or more.)
        changed("tx-size-small", kNotStandard, [](CMutableTransaction& t) {
            small_tx(t);
            t.vin[0].scriptWitness.stack = {Bytes(72, 1), Bytes(33, 2)};
        }),
        changed(nullptr, 0, [](CMutableTransaction& t) { t.vout = {CTxOut(0, CScript() << OP_RETURN << Bytes(20, 7))}; }),
    });
}

TEST(MwebRelayTx, StandardRulesGiveTheirReasons)
{
    const Key key(9);
    const CScript script = key.p2wpkh(), data = CScript() << OP_RETURN << Bytes(4, 7);
    const auto weight_of = [&](size_t outputs) {
        return [&script, outputs](CMutableTransaction& t) { t.vout.assign(outputs, CTxOut(10'000, script)); };
    };
    // (4 + 1 + 41 + 3 + 31 n + 4) x 4 = 212 + 124 n.
    expect_cases({
        changed("version", kNotStandard, version_3),
        changed("version", kNotStandard, [](CMutableTransaction& t) { t.nVersion = 0; }),
        changed(nullptr, 0, [](CMutableTransaction& t) { t.nVersion = 1; }),
        changed(nullptr, 0, weight_of(3224)),
        changed("tx-size", kNotStandard, weight_of(3225)),
        changed(nullptr, 0, [](CMutableTransaction& t) { t.vin[0].scriptSig = repeated(OP_1, 1650); }),
        changed("scriptsig-size", kNotStandard, [](CMutableTransaction& t) { t.vin[0].scriptSig = repeated(OP_1, 1651); }),
        changed("scriptsig-not-pushonly", kNotStandard, [](CMutableTransaction& t) { t.vin[0].scriptSig = CScript() << OP_DUP; }),
        changed("scriptpubkey", kNotStandard, [](CMutableTransaction& t) { t.vout.push_back(CTxOut(10'000, repeated(OP_1, 3))); }),
        // Bare multisig is standard by default.
        changed(nullptr, 0, [&](CMutableTransaction& t) {
            t.vout.push_back(CTxOut(100'000, CScript() << OP_1 << key.public_key() << OP_1 << OP_CHECKMULTISIG)); }),
        // A P2WPKH output of 31 bytes is spent with 67 more: 98 x 30.
        changed("dust", kNotStandard, [&](CMutableTransaction& t) { t.vout.push_back(CTxOut(2939, script)); }),
        changed(nullptr, 0, [&](CMutableTransaction& t) { t.vout.push_back(CTxOut(2940, script)); }),
        changed(nullptr, 0, [&](CMutableTransaction& t) { t.vout.push_back(CTxOut(0, data)); }),
        changed("multi-op-return", kNotStandard, [&](CMutableTransaction& t) { t.vout.insert(t.vout.end(), 2, CTxOut(0, data)); }),
    });
}

TEST(MwebRelayTx, MwebRulesGiveTheirReasons)
{
    const PegOutCoin paid(50'000, Key(9).p2wpkh()), odd(50'000, repeated(OP_1, 3));
    // A peg-in kernel and one more: no ordinary output names the second.
    const mw::Transaction::CPtr two_kernels =
        test::TxBuilder().AddPeginKernel(1'000'000).AddPlainKernel(5'000).AddOutput(995'000).Build().GetTransaction();
    const auto pegin_value = [](CMutableTransaction& t) { t.vout[1].nValue += 1; };
    const auto other_pegin = [](CMutableTransaction& t) {
        t.vout[1].scriptPubKey = pegin_script(SecretKey::Random().GetBigInt()); };
    expect_cases({
        {nullptr, 0, mweb_only(one_kernel(0))},
        {nullptr, 0, mweb_only(one_kernel(0, {paid}))},
        {nullptr, 0, with_pegins(pegin())},
        {"mweb-txn-too-many-inputs", kNotStandard, mweb_only(with_inputs(1001))},
        {"bad-mweb-txn", kWitnessMutated, mweb_only(with_inputs(1000))},
        {"mweb-txn-oversize", kNotStandard, mweb_only(heavy(3))},
        {"bad-mweb-txn", kWitnessMutated, mweb_only(heavy(2))},
        changed("duplicate-tx-pegins", kRecentChange, duplicate_pegins),
        changed("pegin-count-mismatch", kWitnessMutated, [](CMutableTransaction& t) {
            t.vout.push_back(CTxOut(1'000, pegin_script(SecretKey::Random().GetBigInt()))); }),
        changed("pegin-count-mismatch", kWitnessMutated, [](CMutableTransaction& t) { t.vout.resize(1); }, with_pegins(pegin())),
        changed("pegin-mismatch", kWitnessMutated, pegin_value, with_pegins(pegin())),
        changed("pegin-mismatch", kWitnessMutated, other_pegin, with_pegins(pegin())),
        {"bad-mweb-txn", kWitnessMutated, mweb_only(unbalanced(one_kernel(0)))},
        {"bad-mweb-txn", kWitnessMutated, with_pegins(unbalanced(pegin()))},
        {"kernel-mismatch", kNotStandard, with_pegins(two_kernels)},
        {"non-standard-mweb-tx", kNotStandard, mweb_only(one_kernel(Kernel::EXTRA_DATA_FEATURE_BIT, {}, {1, 2, 3}))},
        {"scriptpubkey", kNotStandard, mweb_only(one_kernel(0, {odd}))},
        // What the HogEx pays is dust under the same rule.
        {"dust", kNotStandard, mweb_only(one_kernel(0, {PegOutCoin(2939, Key(9).p2wpkh())}))},
    });
}

// With two faults the reason is that of the check Core makes first.
TEST(MwebRelayTx, TheFirstCheckInCoresOrderGivesTheReason)
{
    const auto both = [](const Change& a, const Change& b) {
        return [a, b](CMutableTransaction& t) {
            a(t);
            b(t);
        };
    };
    const auto none = [](CMutableTransaction&) {};
    expect_cases({
        changed("bad-txns-vout-negative", kConsensus, output_negative, with_pegins(with_inputs(1001))),
        changed("mweb-txn-too-many-inputs", kNotStandard, duplicate_pegins, with_pegins(with_inputs(1001))),
        changed("duplicate-tx-pegins", kRecentChange, both(coinbase, duplicate_pegins)),
        changed("coinbase", kConsensus, both(coinbase, hogex)),
        changed("coinbase", kConsensus, both(coinbase, version_3)),
        changed("hogex", kConsensus, both(hogex, version_3)),
        changed("bad-mweb-txn", kWitnessMutated, version_3, with_pegins(unbalanced(pegin()))),
        changed("version", kNotStandard, both(version_3, small_tx)),
        changed("version", kNotStandard, both(none, version_3)),
    });
}

TEST(MwebRelayTx, MainnetTransactionsPassWithTheirFacts)
{
    const Bytes in = from_hex(fx::kPeginTxHex), out = from_hex(fx::kPegoutTxHex);
    const auto rpc = [](const std::string& hex) {
        const Bytes b = from_hex(hex);
        native::Id id;
        std::copy(b.rbegin(), b.rend(), id.begin());
        return id;
    };
    const auto raw = [](const std::string& hex) {
        const Bytes b = from_hex(hex);
        native::Id id;
        std::copy(b.begin(), b.end(), id.begin());
        return id;
    };
    const native::TxCheck a = check(in), b = check(out);
    ASSERT_EQ(a.status, Status::Ok) << shown(a);
    EXPECT_EQ(a.facts.txid, rpc(fx::kPeginTxid));
    EXPECT_EQ(a.facts.wtxid, rpc(fx::kPeginWtxid));
    EXPECT_FALSE(a.facts.mweb_only);
    EXPECT_FALSE(a.facts.has_pegout);
    EXPECT_EQ(a.facts.mweb_weight, fx::kPeginMwebWeight);
    EXPECT_TRUE(a.facts.has_mweb_fee);
    EXPECT_EQ(a.facts.mweb_fee, fx::kPeginKernelFee);
    EXPECT_EQ(a.facts.pegout_sigops, 0u);
    EXPECT_EQ(a.facts.kernel_ids, std::vector<native::Id>{raw(fx::kPeginKernelId)});
    EXPECT_TRUE(a.facts.spent_ids.empty());

    ASSERT_EQ(b.status, Status::Ok) << shown(b);
    EXPECT_EQ(b.facts.txid, rpc(fx::kPegoutTxid));
    EXPECT_TRUE(b.facts.mweb_only);
    EXPECT_TRUE(b.facts.has_pegout);
    EXPECT_EQ(b.facts.mweb_weight, fx::kPegoutMwebWeight);
    EXPECT_EQ(b.facts.mweb_fee, fx::kPegoutKernelFee);
    EXPECT_EQ(b.facts.kernel_ids, std::vector<native::Id>{raw(fx::kPegoutKernelId)});
    EXPECT_FALSE(b.facts.spent_ids.empty());
    // The HogEx's output: 8 + 1 + 22 bytes.
    EXPECT_EQ(b.facts.weight, 31 * 4);
}

// One changed bit in any byte of the MWEB part refuses the transaction, and
// the copy can still have the good one's txid. The lock time that follows
// the part is the pool's to check.
TEST(MwebRelayTx, EveryChangedByteOfTheMwebPartIsRefused)
{
    for (const auto& real : {std::make_pair(fx::kPeginTxHex, fx::kPeginMwTxLen), std::make_pair(fx::kPegoutTxHex, fx::kPegoutMwTxLen)}) {
        const Bytes good = from_hex(real.first);
        ASSERT_EQ(check(good).status, Status::Ok);
        const size_t end = good.size() - 4, begin = end - real.second;
        std::set<std::string> reasons;
        for (size_t i = begin; i < end; ++i) {
            Bytes b = good;
            b[i] ^= static_cast<uint8_t>(1u << (i % 8));
            const native::TxCheck r = check(b);
            ASSERT_EQ(r.status, Status::Refused) << "byte " << i - begin << " of the part: " << shown(r);
            reasons.insert(r.reason);
        }
        EXPECT_EQ(reasons.count("bad-mweb-txn"), 1u);
        Bytes later = good;
        later[end] ^= 1;
        EXPECT_EQ(check(later).status, Status::Ok);
    }
}

TEST(MwebRelayTx, FactsOfABuiltTransaction)
{
    // Two in, three out, two kernels with a lock height.
    const mw::Transaction::CPtr part = test::TxBuilder().AddInput(700'000).AddInput(400'000)
        .AddOutput(10'000).AddOutput(20'000).AddOutput(30'000)
        .AddPlainKernel(5'000, true, 1234).AddPlainKernel(1'035'000, false, 1200).Build().GetTransaction();
    const native::TxCheck m = check(mweb_only(part));
    ASSERT_EQ(m.status, Status::Ok) << shown(m);
    EXPECT_TRUE(m.facts.mweb_only);
    EXPECT_FALSE(m.facts.has_pegout);
    EXPECT_EQ(m.facts.weight, 0);
    EXPECT_EQ(m.facts.mweb_weight, 3u * 18 + 3 + 2);
    EXPECT_EQ(m.facts.mweb_fee, 1'040'000);
    EXPECT_EQ(m.facts.lock_height, 1234);
    ASSERT_EQ(m.facts.kernel_ids.size(), 2u);
    ASSERT_EQ(m.facts.spent_ids.size(), 2u);
    for (size_t i = 0; i < 2; ++i) {
        const Bytes kernel = part->GetKernels()[i].GetKernelID().vec(), spent = part->GetInputs()[i].GetOutputID().vec();
        EXPECT_TRUE(std::equal(kernel.begin(), kernel.end(), m.facts.kernel_ids[i].begin()));
        EXPECT_TRUE(std::equal(spent.begin(), spent.end(), m.facts.spent_ids[i].begin()));
    }

    const std::vector<PegOutCoin> pegouts = {PegOutCoin(50'000, Key(9).p2pkh()), PegOutCoin(60'000, Key(9).p2wpkh())};
    const native::TxCheck o = check(mweb_only(one_kernel(0, pegouts, {}, 4321)));
    ASSERT_EQ(o.status, Status::Ok) << shown(o);
    EXPECT_TRUE(o.facts.mweb_only);
    EXPECT_TRUE(o.facts.has_pegout);
    EXPECT_EQ(o.facts.pegout_sigops, 1u);            // OP_CHECKSIG of the first
    EXPECT_EQ(o.facts.lock_height, 4321);
    EXPECT_EQ(o.facts.weight, ((8 + 1 + 25) + (8 + 1 + 22)) * 4);
    // One output, one kernel, and one unit for each peg-out's script.
    EXPECT_EQ(o.facts.mweb_weight, 18u + 2 + 2);
    EXPECT_EQ(o.facts.mweb_fee, 10'000);
    EXPECT_EQ(o.facts.txid, o.facts.kernel_ids.at(0)) << "an MWEB-only transaction has its first kernel's id";
    EXPECT_EQ(o.facts.spent_ids.size(), 1u);

    // Ordinary data around an MWEB part: the peg-in's input in the HogEx
    // counts 41 x 4.
    CMutableTransaction in = with_pegins(pegin());
    const Bytes without_witness = network_bytes(in);
    in.vin[0].scriptWitness.stack = {Bytes(72, 1), Bytes(33, 2)};
    const native::TxCheck w = check(in), n = check(without_witness);
    ASSERT_EQ(w.status, Status::Ok) << shown(w);
    EXPECT_EQ(w.facts.txid, n.facts.txid);
    EXPECT_NE(w.facts.wtxid, n.facts.wtxid);
    // 82 + 43 bytes, and marker, flag and witness 2 + 1 + 73 + 34.
    EXPECT_EQ(n.facts.weight, (82 + 43) * 4 + 164);
    EXPECT_EQ(w.facts.weight, (82 + 43) * 4 + 164 + 2 + 1 + 73 + 34);
}

// The place of every created output, with ordinary data and a lock time
// around it, names bytes that read back as that output.
TEST(MwebRelayTx, OutputPlacesNameTheOutputsBytes)
{
    const auto expect_places = [](const CMutableTransaction& tx, size_t outputs) {
        const Bytes bytes = network_bytes(tx);
        const native::TxCheck r = check(bytes);
        ASSERT_EQ(r.status, Status::Ok) << shown(r);
        ASSERT_EQ(r.facts.outputs.size(), outputs);
        const std::vector<Output>& made = tx.mweb_tx.m_transaction->GetOutputs();
        for (size_t i = 0; i < outputs; ++i) {
            const native::TxOutputPlace& p = r.facts.outputs[i];
            ASSERT_LE(size_t{p.offset} + p.length, bytes.size());
            const Bytes part(bytes.begin() + p.offset, bytes.begin() + p.offset + p.length);
            VectorReader reader(SER_NETWORK, PROTOCOL_VERSION, part, 0);
            Output read;
            reader >> read;
            EXPECT_TRUE(reader.empty());
            const Bytes id = read.GetOutputID().vec();
            EXPECT_TRUE(std::equal(id.begin(), id.end(), p.id.begin()));
            EXPECT_EQ(read.GetOutputID(), made[i].GetOutputID());
        }
    };
    test::TxBuilder many;
    many.AddInput(5'000'000).AddInput(6'000'000).AddInput(1'000);
    for (int i = 0; i < 7; ++i) many.AddOutput(1'000'000 + i);
    CMutableTransaction only = mweb_only(many.AddPlainKernel(4'001'000 - 21, true).Build().GetTransaction());
    only.nLockTime = 77;
    expect_places(only, 7);
    CMutableTransaction both = with_pegins(pegin());
    both.vin[0].scriptWitness.stack = {Bytes(72, 1), Bytes(33, 2)};
    both.nLockTime = 0xffffffff;
    expect_places(both, 1);
    expect_places(mweb_only(one_kernel(0, {PegOutCoin(60'000, Key(9).p2wpkh())})), 1);
}

// ----- policy with the coins -----

namespace {

native::TxPolicy policy(const Spend& s, int64_t fee = 10'000, bool taproot_active = true)
{
    const Bytes b = s.bytes();
    return native::check_tx_policy(b.data(), b.size(), s.coins, fee, taproot_active);
}

std::string shown(const native::TxPolicy& r)
{
    return std::to_string(static_cast<int>(r.status)) + " " + r.reason + " (" + r.detail + ") scripts "
        + (r.scripts_ok ? "ok" : r.script_reason);
}

// Spends one coin of `script`.
Spend spend_one(const CScript& script, const CScript& script_sig = CScript(), std::vector<Bytes> witness = {})
{
    Spend s;
    s.tx = plain();
    s.tx.vin.clear();
    s.input(script, script_sig, std::move(witness));
    return s;
}
Spend spend_p2sh(const CScript& redeem) { return spend_one(p2sh(redeem), CScript() << as_bytes(redeem)); }
Spend spend_p2wsh(const CScript& script, std::vector<Bytes> stack = {})
{
    stack.push_back(as_bytes(script));
    return spend_one(p2wsh(script), CScript(), std::move(stack));
}

void expect_refused(const Spend& s, const char* reason, TxValidationResult core_class, bool taproot_active = true)
{
    const native::TxPolicy r = policy(s, 10'000, taproot_active);
    EXPECT_EQ(r.status, Status::Refused) << reason << ": " << shown(r);
    EXPECT_EQ(r.reason, reason);
    EXPECT_EQ(r.core_class, as_class(core_class));
    EXPECT_FALSE(r.scripts_ok);
}
void expect_scripts(const Spend& s, const std::string& reason, uint8_t core_class)
{
    const native::TxPolicy r = policy(s);
    ASSERT_EQ(r.status, Status::Ok) << shown(r);
    EXPECT_EQ(r.scripts_ok, reason.empty()) << shown(r);
    EXPECT_EQ(r.script_reason, reason);
    EXPECT_EQ(r.script_class, core_class);
}

} // namespace

TEST(MwebTxPolicy, InputsThatAreNotStandardAreRefused)
{
    const char* const reason = "bad-txns-nonstandard-inputs";
    const TxValidationResult kind = TxValidationResult::TX_INPUTS_NOT_STANDARD;
    expect_refused(spend_one(repeated(OP_1, 3)), reason, kind);
    expect_refused(spend_one(CScript() << OP_16 << Bytes(32, 1)), reason, kind);   // an unknown witness version
    // Sixteen signature operations in a P2SH script, and fifteen.
    const auto sigops = [](size_t n) {
        CScript s = CScript() << OP_0 << OP_IF;
        for (size_t i = 0; i < n; ++i) s << OP_CHECKSIG;
        return s << OP_ENDIF << OP_1;
    };
    expect_refused(spend_p2sh(sigops(16)), reason, kind);
    EXPECT_EQ(policy(spend_p2sh(sigops(15))).status, Status::Ok);
    // Taproot is asked of the caller.
    const Spend taproot = signed_spend({Kind::P2tr});
    expect_refused(taproot, reason, kind, false);
    EXPECT_EQ(policy(taproot).status, Status::Ok);
}

TEST(MwebTxPolicy, AWitnessThatIsNotStandardIsRefused)
{
    const char* const reason = "bad-witness-nonstandard";
    const TxValidationResult kind = TxValidationResult::TX_WITNESS_MUTATED;
    Spend on_p2pkh = signed_spend({Kind::P2pkh});
    on_p2pkh.tx.vin[0].scriptWitness.stack = {Bytes(1, 1)};
    expect_refused(on_p2pkh, reason, kind);
    expect_refused(spend_p2wsh(repeated(OP_1, 3601)), reason, kind);
    EXPECT_EQ(policy(spend_p2wsh(repeated(OP_1, 3600))).status, Status::Ok);
    expect_refused(spend_p2wsh(repeated(OP_1, 1), {Bytes(81, 1)}), reason, kind);
}

TEST(MwebTxPolicy, SigopsVirtualSizeAndFees)
{
    // A witness OP_CHECKMULTISIG without a key count is 20; the limit is
    // 16,000.
    const Spend at_limit = spend_p2wsh(repeated(OP_CHECKMULTISIG, 800)), over = spend_p2wsh(repeated(OP_CHECKMULTISIG, 801));
    const native::TxPolicy a = policy(at_limit, 123'456), b = policy(over);
    ASSERT_EQ(a.status, Status::Ok) << shown(a);
    EXPECT_EQ(a.sigop_cost, 16'000);
    EXPECT_EQ(a.vsize, 16'000 * 20 / 4);
    EXPECT_EQ(a.min_fee, 80'000);
    EXPECT_EQ(a.fee_per_kb, 123'456 * 1000 / 80'000);
    EXPECT_EQ(b.status, Status::Refused);
    EXPECT_EQ(b.reason, "bad-txns-too-many-sigops");
    EXPECT_EQ(b.detail, "16020");
    EXPECT_EQ(b.core_class, kNotStandard);

    // By weight: 82 bytes, and 2 + 1 + 1 + signature + 1 + 33 of witness.
    const Spend key = signed_spend({Kind::P2wpkh});
    const int64_t weight = 82 * 4 + 2 + 1 + 1 + static_cast<int64_t>(key.tx.vin[0].scriptWitness.stack[0].size()) + 1 + 33;
    const native::TxPolicy c = policy(key, 5'000);
    ASSERT_EQ(c.status, Status::Ok) << shown(c);
    EXPECT_EQ(c.sigop_cost, 1);
    EXPECT_EQ(c.vsize, (weight + 3) / 4);
    EXPECT_EQ(c.min_fee, c.vsize);
    EXPECT_EQ(c.fee_per_kb, 5'000 * 1000 / c.vsize);

    // Each unit of MWEB weight costs 100, before the rate is taken.
    Spend in;
    in.tx = with_pegins(pegin());
    in.coins.push_back(coin(Key(5).p2wpkh()));
    const native::TxCheck facts = check(in.tx);
    ASSERT_EQ(facts.status, Status::Ok) << shown(facts);
    const native::TxPolicy d = policy(in, 50'000);
    ASSERT_EQ(d.status, Status::Ok) << shown(d);
    const int64_t mweb_fee = static_cast<int64_t>(facts.facts.mweb_weight) * 100;
    EXPECT_EQ(d.vsize, (facts.facts.weight + 3) / 4);
    EXPECT_EQ(d.min_fee, d.vsize + mweb_fee);
    EXPECT_EQ(d.fee_per_kb, (50'000 - mweb_fee) * 1000 / d.vsize);
    EXPECT_EQ(policy(in, mweb_fee - 1).fee_per_kb, 0);
}

TEST(MwebTxPolicy, AnMwebOnlyTransactionHasNoCoins)
{
    const Bytes out = from_hex(fx::kPegoutTxHex);
    const native::TxPolicy r = native::check_tx_policy(out.data(), out.size(), {}, fx::kPegoutKernelFee, false);
    ASSERT_EQ(r.status, Status::Ok) << shown(r);
    EXPECT_TRUE(r.scripts_ok);
    EXPECT_EQ(r.sigop_cost, 0);
    EXPECT_EQ(r.vsize, 31);
    EXPECT_EQ(r.min_fee, 31 + static_cast<int64_t>(fx::kPegoutMwebWeight) * 100);
    EXPECT_GE(fx::kPegoutKernelFee, r.min_fee);
    // Without a peg-out it has no ordinary size at all.
    Spend only;
    only.tx = mweb_only(one_kernel(0));
    const native::TxPolicy none = policy(only);
    ASSERT_EQ(none.status, Status::Ok) << shown(none);
    EXPECT_EQ(none.vsize, 0);
    EXPECT_EQ(none.fee_per_kb, 0);
}

TEST(MwebTxPolicy, SignedSpendsPassTheirScripts)
{
    expect_scripts(signed_spend({Kind::P2pkh}), "", 0);
    expect_scripts(signed_spend({Kind::P2wpkh}), "", 0);
    expect_scripts(signed_spend({Kind::P2tr}), "", 0);
    expect_scripts(signed_spend({Kind::P2tr, Kind::P2pkh, Kind::P2wpkh, Kind::P2tr}), "", 0);
    expect_scripts(spend_p2sh(CScript() << OP_1), "", 0);
    expect_scripts(spend_p2wsh(CScript() << OP_1), "", 0);
}

// A Taproot script path: the leaf OP_1 under a tweaked key.
TEST(MwebTxPolicy, ATaprootScriptPathIsChecked)
{
    const Key key(5);
    const Bytes leaf = as_bytes(CScript() << OP_1);
    const Bytes leaf_hash = Key::tagged("TapLeaf", {{0xc0, static_cast<uint8_t>(leaf.size())}, leaf});
    const auto output = key.tweaked(Key::tagged("TapTweak", {key.x_only(), leaf_hash}));
    Bytes control = {static_cast<uint8_t>(0xc0 | output.second)};
    const Bytes internal = key.x_only();
    control.insert(control.end(), internal.begin(), internal.end());
    const CScript script = CScript() << OP_1 << output.first;
    expect_scripts(spend_one(script, CScript(), {leaf, control}), "", 0);
    Bytes wrong = control;
    wrong[0] ^= 1;
    expect_scripts(spend_one(script, CScript(), {leaf, wrong}),
                   "non-mandatory-script-verify-flag (Witness program hash mismatch)", kNotStandard);
}

TEST(MwebTxPolicy, ScriptFailuresAreMandatoryOrNotAsInCore)
{
    const auto wrong_on = [](unsigned int input) {
        return [input](unsigned int i, const uint256& h) { return i == input ? Hash(Bytes{1}) : h; };
    };
    const std::string mandatory = "mandatory-script-verify-flag-failed (", other = "non-mandatory-script-verify-flag (";
    const std::string null_fail = "Signature must be zero for failed CHECK(MULTI)SIG operation)";
    expect_scripts(signed_spend({Kind::P2pkh}, wrong_on(0)), mandatory + null_fail, kConsensus);
    // Without the witness flag Core sees an output anyone can spend.
    expect_scripts(signed_spend({Kind::P2wpkh}, wrong_on(0)), other + null_fail, kNotStandard);
    expect_scripts(signed_spend({Kind::P2tr}, wrong_on(0)), other + "Invalid Schnorr signature)", kNotStandard);
    expect_scripts(signed_spend({Kind::P2pkh}, wrong_on(9), /*high_s=*/true),
                   other + "Non-canonical signature: S value is unnecessarily high)", kNotStandard);
    // The first input that fails decides.
    expect_scripts(signed_spend({Kind::P2pkh, Kind::P2wpkh}, wrong_on(1)), other + null_fail, kNotStandard);
    expect_scripts(signed_spend({Kind::P2wpkh, Kind::P2pkh}, wrong_on(1)), mandatory + null_fail, kConsensus);
    // The amount and the script of the coin are what was signed.
    Spend amount = signed_spend({Kind::P2wpkh});
    amount.coins[0].value += 1;
    expect_scripts(amount, other + null_fail, kNotStandard);
    Spend script = signed_spend({Kind::P2pkh});
    script.coins[0].script = as_bytes(Key(6).p2pkh());
    expect_scripts(script, mandatory + "Script failed an OP_EQUALVERIFY operation)", kConsensus);
}

TEST(MwebTxPolicy, CoinsThatDoNotFitAreAFaultAndNoVerdict)
{
    const auto expect_fault = [](const native::TxPolicy& r) {
        EXPECT_EQ(r.status, Status::Fault) << shown(r);
        EXPECT_TRUE(r.reason.empty());
        EXPECT_FALSE(r.detail.empty());
        EXPECT_FALSE(r.scripts_ok);
    };
    const Spend good = signed_spend({Kind::P2pkh, Kind::P2wpkh});
    ASSERT_TRUE(policy(good).scripts_ok);
    Spend s = good;
    s.coins.pop_back();
    expect_fault(policy(s));
    s = good;
    s.coins.push_back(s.coins[0]);
    expect_fault(policy(s));
    expect_fault(policy(good, -1));
    expect_fault(policy(good, MAX_MONEY + 1));
    // The highest fee whose rate Core's own arithmetic holds.
    const int64_t highest = std::numeric_limits<int64_t>::max() / 1'000'000 * policy(good).vsize;
    ASSERT_LT(highest, MAX_MONEY);
    EXPECT_EQ(policy(good, highest).status, Status::Ok);
    expect_fault(policy(good, highest + 1));
    expect_fault(policy(good, MAX_MONEY));
    s = good;
    s.coins[1].script = {OP_RETURN};
    expect_fault(policy(s));
    for (const CAmount value : {CAmount{-1}, CAmount{-2}, MAX_MONEY + 1}) {
        s = good;
        s.coins[1].value = value;
        expect_fault(policy(s));
    }
    Bytes cut = good.bytes();
    cut.pop_back();
    expect_fault(native::check_tx_policy(cut.data(), cut.size(), good.coins, 10'000, true));
}

// Core's BIP340 vectors (src/test/key_tests.cpp): the vendored library
// verifies Taproot signatures as Core's own does.
TEST(MwebTxPolicy, SchnorrVerificationAgreesWithBip340)
{
    struct Vector {
        const char* key;
        const char* message;
        const char* signature;
        bool valid;
    };
    static const Vector kVectors[] = {
        {"f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9", "0000000000000000000000000000000000000000000000000000000000000000",
         "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0", true},
        {"dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
         "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a", true},
        {"dd308afec5777e13121fa72b9cc1b7cc0139715309b086c960e18fd969774eb8", "7e2d58d8b3bcdf1abadec7829054f90dda9805aab56c77333024b9d0a508b75c",
         "5831aaeed7b44bb74e5eab94ba9d4294c49bcf2a60728d8b4c200f50dd313c1bab745879a5ad954a72c45a91c3a51d3c7adea98d82f8481e0e1e03674a6f3fb7", true},
        {"25d1dff95105f5253c4022f628a996ad3a0d95fbf21d468a1b33f8c160d8f517", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         "7eb0509757e246f19449885651611cb965ecc1a187dd51b64fda1edc9637d5ec97582b9cb13db3933705b32ba982af5af25fd78881ebb32771fc5922efc66ea3", true},
        {"d69c3509bb99e412e68b0fe8544e72837dfa30746d8be2aa65975f29d22dc7b9", "4df3c3f68fcc83b27e9d42c90431a72499f17875c81a599b566c9889b9696703",
         "00000000000000000000003b78ce563f89a0ed9414f5aa28ad0d96d6795f9c6376afb1548af603b3eb45c9f8207dee1060cb71c04e80f593060b07d28308d7f4", true},
        {"eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
         "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e17776969e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b", false},
        {"dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
         "fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a14602975563cc27944640ac607cd107ae10923d9ef7a73c643e166be5ebeafa34b1ac553e2", false},
        {"dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
         "1fa62e331edbc21c394792d2ab1100a7b432b013df3f6ff4f99fcb33e0e1515f28890b3edb6e7189b630448b515ce4f8622a954cfe545735aaea5134fccdb2bd", false},
        {"dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
         "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769961764b3aa9b2ffcb6ef947b6887a226e8d7c93e00c5ed0c1834ff0d0c2e6da6", false},
        {"dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
         "0000000000000000000000000000000000000000000000000000000000000000123dda8328af9c23a94c1feecfd123ba4fb73476f0d594dcb65c6425bd186051", false},
        {"dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
         "00000000000000000000000000000000000000000000000000000000000000017615fbaf5ae28864013c099742deadb4dba87f11ac6754f93780d5a1837cf197", false},
        {"dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
         "4a298dacae57395a15d0795ddbfd1dcb564da82b0f269bc70a74f8220429ba1d69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b", false},
        {"dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
         "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f69e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b", false},
        {"dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
         "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e177769fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", false},
        {"fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc30", "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
         "6cff5c3ba86c69ea4b7376f31a9bcb4f74c1976089b2d9963da2e5543e17776969e89b4c5564d00349106b8497785dd7d1d713a8ae82b32fa79d5f7fc407d39b", false},
    };
    ASSERT_TRUE(policy(signed_spend({Kind::P2tr})).scripts_ok);   // makes Core's context for the checks
    for (const Vector& v : kVectors)
        EXPECT_EQ(XOnlyPubKey(from_hex(v.key)).VerifySchnorr(uint256(from_hex(v.message)), from_hex(v.signature)), v.valid)
            << v.signature;
}
