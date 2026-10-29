// core::coin::verify_tx_scripts / verify_input_script: the API the LTC/DOGE
// mempool will call, driven with spends signed HERE by the linked
// libsecp256k1 (ECDSA, BIP340 Schnorr with a BIP341 tweak), so a broken
// interpreter, sighash or key parser cannot pass by agreeing with itself.
// Each case pairs a valid spend with the smallest change that must fail, and
// the flags come from the per-coin tables where the coin decides the answer.
//
// btclibs headers only (no core/ c2pool headers) -- see script_vectors_test.cpp.

#include <core/coin/script_verify.hpp>
#include <impl/doge/coin/script_flags.hpp>
#include <impl/ltc/coin/script_flags.hpp>

#include <btclibs/hash.h>
#include <btclibs/primitives/transaction.h>
#include <btclibs/pubkey.h>
#include <btclibs/script/interpreter.h>
#include <btclibs/script/script.h>
#include <btclibs/script/script_error.h>
#include <btclibs/serialize.h>
#include <btclibs/streams.h>
#include <btclibs/uint256.h>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <vector>

namespace {

using core::coin::RequestError;
using core::coin::SpentOutput;
using core::coin::verify_input_script;
using core::coin::verify_tx_scripts;
using legacy::CAmount;
using legacy::CMutableTransaction;
using legacy::CTxIn;
using legacy::CTxOut;
using legacy::SigVersion;

namespace f = core::coin::script_flags;

// Tip-of-chain consensus flags of each coin, from the tables.
const uint32_t kLtcFlags = ltc::coin::ltc_script_flags(3'000'000);
const uint32_t kDogeFlags = doge::coin::doge_script_flags(5'900'000);

constexpr CAmount kAmount = 150'000'000;

class Secp {
public:
    Secp() : ctx_(secp256k1_context_create(SECP256K1_CONTEXT_NONE)) {}
    ~Secp() { secp256k1_context_destroy(ctx_); }
    Secp(const Secp&) = delete;
    Secp& operator=(const Secp&) = delete;
    secp256k1_context* get() const { return ctx_; }

private:
    secp256k1_context* ctx_;
};

using SecKey = std::array<unsigned char, 32>;

SecKey seckey(unsigned char seed)
{
    SecKey k;
    k.fill(seed);
    k[0] = 0x01;  // well below the group order, never zero
    return k;
}

std::vector<unsigned char> pubkey33(const Secp& s, const SecKey& k)
{
    secp256k1_pubkey pk;
    EXPECT_EQ(secp256k1_ec_pubkey_create(s.get(), &pk, k.data()), 1);
    std::vector<unsigned char> out(33);
    size_t len = out.size();
    secp256k1_ec_pubkey_serialize(s.get(), out.data(), &len, &pk, SECP256K1_EC_COMPRESSED);
    return out;
}

/// DER ECDSA signature + hashtype byte, as a scriptSig / witness carries it.
std::vector<unsigned char> ecdsa_sig(const Secp& s, const SecKey& k, const legacy::uint256& hash,
                                     unsigned char hashtype = legacy::SIGHASH_ALL)
{
    secp256k1_ecdsa_signature sig;
    EXPECT_EQ(secp256k1_ecdsa_sign(s.get(), &sig, hash.begin(), k.data(), nullptr, nullptr), 1);
    std::vector<unsigned char> der(72);
    size_t len = der.size();
    secp256k1_ecdsa_signature_serialize_der(s.get(), der.data(), &len, &sig);
    der.resize(len);
    der.push_back(hashtype);
    return der;
}

std::vector<uint8_t> bytes(const CMutableTransaction& tx)
{
    DataStream ss{};
    ss << legacy::TX_WITH_WITNESS(tx);
    return {reinterpret_cast<const uint8_t*>(ss.data()), reinterpret_cast<const uint8_t*>(ss.data()) + ss.size()};
}

std::vector<uint8_t> spk_bytes(const CScript& s) { return {s.begin(), s.end()}; }

CScript p2pkh(const std::vector<unsigned char>& pub)
{
    return CScript() << OP_DUP << OP_HASH160 << ToByteVector(legacy::Hash160(pub)) << OP_EQUALVERIFY << OP_CHECKSIG;
}

/// A spend of `n_inputs` coins (txid 0x11.., vouts 0..n-1) to one output.
CMutableTransaction spend(unsigned int n_inputs = 1)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.nLockTime = 0;
    for (unsigned int i = 0; i < n_inputs; ++i) {
        CTxIn in;
        in.prevout = legacy::COutPoint{legacy::TxidFromString(std::string(64, '1')), i};
        in.nSequence = CTxIn::SEQUENCE_FINAL;
        tx.vin.push_back(in);
    }
    tx.vout.emplace_back(kAmount - 10'000, CScript() << OP_RETURN);
    return tx;
}

int err_code(legacy::ScriptError e) { return static_cast<int>(e); }

} // namespace

// Legacy P2PKH (DOGE's everyday spend): valid, wrong key, one byte flipped.
TEST(ScriptVerifyApi, P2pkhSignedSpendVerifiesAndBadSignaturesFail)
{
    Secp s;
    const SecKey key = seckey(0x21), other = seckey(0x42);
    const auto pub = pubkey33(s, key);
    const CScript spk = p2pkh(pub);

    CMutableTransaction tx = spend();
    const legacy::uint256 h = legacy::SignatureHash(spk, tx, 0, legacy::SIGHASH_ALL, kAmount, SigVersion::BASE);
    tx.vin[0].scriptSig = CScript() << ecdsa_sig(s, key, h) << pub;

    for (const uint32_t flags : {kDogeFlags, kLtcFlags}) {
        const auto v = verify_tx_scripts(bytes(tx), {{spk_bytes(spk), kAmount}}, flags);
        EXPECT_TRUE(v.ok) << v.error;
        EXPECT_EQ(v.error_code, core::coin::kScriptErrOk);
        EXPECT_EQ(verify_input_script(bytes(tx), 0, spk_bytes(spk), kAmount, flags), core::coin::kScriptErrOk);
    }

    CMutableTransaction wrong_key = tx;
    wrong_key.vin[0].scriptSig = CScript() << ecdsa_sig(s, other, h) << pub;
    auto v = verify_tx_scripts(bytes(wrong_key), {{spk_bytes(spk), kAmount}}, kDogeFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.request, RequestError::none);
    EXPECT_EQ(v.failing_input, 0u);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_EVAL_FALSE));
    EXPECT_EQ(v.error, core::coin::script_error_string(v.error_code));

    auto sig = ecdsa_sig(s, key, h);
    sig[10] ^= 0x01;  // inside R: still strict DER, no longer a signature
    CMutableTransaction flipped = tx;
    flipped.vin[0].scriptSig = CScript() << sig << pub;
    v = verify_tx_scripts(bytes(flipped), {{spk_bytes(spk), kAmount}}, kDogeFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_EVAL_FALSE));
    EXPECT_EQ(verify_input_script(bytes(flipped), 0, spk_bytes(spk), kAmount, kDogeFlags),
              err_code(legacy::SCRIPT_ERR_EVAL_FALSE));

    // The pubkey does not hash to the scriptPubKey's key hash.
    CMutableTransaction wrong_pub = tx;
    wrong_pub.vin[0].scriptSig = CScript() << ecdsa_sig(s, other, h) << pubkey33(s, other);
    v = verify_tx_scripts(bytes(wrong_pub), {{spk_bytes(spk), kAmount}}, kDogeFlags);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_EQUALVERIFY));
}

// Inputs are checked in order; the verdict names the first one that fails.
TEST(ScriptVerifyApi, FirstFailingInputIsReported)
{
    Secp s;
    const SecKey key = seckey(0x23);
    const auto pub = pubkey33(s, key);
    const CScript spk = p2pkh(pub);

    CMutableTransaction tx = spend(3);
    for (unsigned int i = 0; i < 3; ++i) {
        const legacy::uint256 h = legacy::SignatureHash(spk, tx, i, legacy::SIGHASH_ALL, kAmount, SigVersion::BASE);
        tx.vin[i].scriptSig = CScript() << ecdsa_sig(s, key, h) << pub;
    }
    const std::vector<SpentOutput> spent(3, SpentOutput{spk_bytes(spk), kAmount});
    EXPECT_TRUE(verify_tx_scripts(bytes(tx), spent, kDogeFlags).ok);

    // Input 1 carries input 0's signature: it commits to the wrong input.
    CMutableTransaction bad = tx;
    bad.vin[1].scriptSig = tx.vin[0].scriptSig;
    const auto v = verify_tx_scripts(bytes(bad), spent, kDogeFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.failing_input, 1u);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_EVAL_FALSE));
}

// P2WPKH (LTC): BIP143 signs the amount, and the witness is required.
TEST(ScriptVerifyApi, P2wpkhCommitsToAmountAndNeedsItsWitness)
{
    Secp s;
    const SecKey key = seckey(0x31);
    const auto pub = pubkey33(s, key);
    const CScript spk = CScript() << OP_0 << ToByteVector(legacy::Hash160(pub));

    CMutableTransaction tx = spend();
    const legacy::uint256 h =
        legacy::SignatureHash(p2pkh(pub), tx, 0, legacy::SIGHASH_ALL, kAmount, SigVersion::WITNESS_V0);
    tx.vin[0].scriptWitness.stack = {ecdsa_sig(s, key, h), pub};

    auto v = verify_tx_scripts(bytes(tx), {{spk_bytes(spk), kAmount}}, kLtcFlags);
    EXPECT_TRUE(v.ok) << v.error;
    EXPECT_EQ(verify_input_script(bytes(tx), 0, spk_bytes(spk), kAmount, kLtcFlags), core::coin::kScriptErrOk);

    // The coin is worth one litoshi more than the signature says.
    v = verify_tx_scripts(bytes(tx), {{spk_bytes(spk), kAmount + 1}}, kLtcFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_EVAL_FALSE));

    // A P2WPKH witness must be exactly <sig> <pubkey> (BIP141): an empty one is
    // WITNESS_PROGRAM_MISMATCH (WITNESS_EMPTY is the P2WSH error).
    CMutableTransaction stripped = tx;
    stripped.vin[0].scriptWitness.stack.clear();
    v = verify_tx_scripts(bytes(stripped), {{spk_bytes(spk), kAmount}}, kLtcFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH));

    // Without WITNESS (DOGE: segwit never activated) a v0 program is a plain
    // push and the stripped spend passes -- the flags, not the interpreter,
    // decide, which is why each coin gets its own table.
    EXPECT_TRUE(verify_tx_scripts(bytes(stripped), {{spk_bytes(spk), kAmount}}, kDogeFlags).ok);
}

// P2TR key path (LTC, Taproot active with MWEB at 2265984): a BIP340 signature
// by the BIP341-tweaked key over the BIP341 sighash, which signs EVERY input's
// coin -- so only the whole-tx API can check it.
TEST(ScriptVerifyApi, P2trKeyPathSpendVerifiesWithAllSpentOutputs)
{
    Secp s;
    const SecKey key = seckey(0x41);
    secp256k1_keypair keypair;
    ASSERT_EQ(secp256k1_keypair_create(s.get(), &keypair, key.data()), 1);
    secp256k1_xonly_pubkey internal_x;
    ASSERT_EQ(secp256k1_keypair_xonly_pub(s.get(), &internal_x, nullptr, &keypair), 1);
    unsigned char internal32[32];
    secp256k1_xonly_pubkey_serialize(s.get(), internal32, &internal_x);
    const legacy::XOnlyPubKey internal{Span<const unsigned char>{internal32, 32}};

    const legacy::uint256 tweak = internal.ComputeTapTweakHash(nullptr);
    ASSERT_EQ(secp256k1_keypair_xonly_tweak_add(s.get(), &keypair, tweak.data()), 1);
    secp256k1_xonly_pubkey output_x;
    int parity = 0;
    ASSERT_EQ(secp256k1_keypair_xonly_pub(s.get(), &output_x, &parity, &keypair), 1);
    unsigned char output32[32];
    secp256k1_xonly_pubkey_serialize(s.get(), output32, &output_x);

    // The vendored pubkey.cpp derives the same output key.
    const auto created = internal.CreateTapTweak(nullptr);
    ASSERT_TRUE(created.has_value());
    EXPECT_EQ(std::vector<unsigned char>(created->first.begin(), created->first.end()),
              std::vector<unsigned char>(output32, output32 + 32));
    EXPECT_EQ(created->second, parity != 0);

    const CScript spk = CScript() << OP_1 << std::vector<unsigned char>(output32, output32 + 32);
    CMutableTransaction tx = spend();
    // force: the unsigned tx has no witness yet, so Init could not tell that
    // input 0 is a Taproot spend (as Core's own signer passes force).
    legacy::PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{CTxOut{kAmount, spk}}, /*force=*/true);
    legacy::ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    legacy::uint256 h;
    ASSERT_TRUE(legacy::SignatureHashSchnorr(h, execdata, tx, 0, legacy::SIGHASH_DEFAULT, SigVersion::TAPROOT, txdata,
                                             legacy::MissingDataBehavior::FAIL));
    std::vector<unsigned char> sig(64);
    const unsigned char aux[32] = {0};
    ASSERT_EQ(secp256k1_schnorrsig_sign32(s.get(), sig.data(), h.data(), &keypair, aux), 1);
    tx.vin[0].scriptWitness.stack = {sig};

    auto v = verify_tx_scripts(bytes(tx), {{spk_bytes(spk), kAmount}}, kLtcFlags);
    EXPECT_TRUE(v.ok) << v.error;

    // One bit of the signature.
    CMutableTransaction flipped = tx;
    flipped.vin[0].scriptWitness.stack[0][0] ^= 0x01;
    v = verify_tx_scripts(bytes(flipped), {{spk_bytes(spk), kAmount}}, kLtcFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_SCHNORR_SIG));

    // BIP341 signs every spent amount.
    v = verify_tx_scripts(bytes(tx), {{spk_bytes(spk), kAmount - 1}}, kLtcFlags);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_SCHNORR_SIG));

    // The single-input API has no other spent outputs: a Taproot spend fails
    // closed (MissingDataBehavior::FAIL makes SignatureHashSchnorr return false,
    // which Core reports as SCHNORR_SIG_HASHTYPE), never passes, never asserts.
    EXPECT_EQ(verify_input_script(bytes(tx), 0, spk_bytes(spk), kAmount, kLtcFlags),
              err_code(legacy::SCRIPT_ERR_SCHNORR_SIG_HASHTYPE));

    // Before Taproot activates, witness v1 is an unknown version and passes.
    const uint32_t pre_taproot = ltc::coin::ltc_script_flags(2'265'983);
    EXPECT_EQ(pre_taproot & f::TAPROOT, 0u);
    EXPECT_TRUE(verify_tx_scripts(bytes(flipped), {{spk_bytes(spk), kAmount}}, pre_taproot).ok);
}

// DOGE P2SH 2-of-3 multisig (design KAT 6, interpreter half), and BIP147
// NULLDUMMY: enforced on LTC since segwit, never on DOGE.
TEST(ScriptVerifyApi, DogeP2shMultisigAndNullDummyFollowTheCoin)
{
    Secp s;
    const SecKey k1 = seckey(0x51), k2 = seckey(0x52), k3 = seckey(0x53), outsider = seckey(0x54);
    const auto p1 = pubkey33(s, k1), p2 = pubkey33(s, k2), p3 = pubkey33(s, k3);
    const CScript redeem = CScript() << OP_2 << p1 << p2 << p3 << OP_3 << OP_CHECKMULTISIG;
    const CScript spk = CScript() << OP_HASH160 << ToByteVector(legacy::Hash160(redeem)) << OP_EQUAL;
    const std::vector<unsigned char> redeem_bytes(redeem.begin(), redeem.end());

    CMutableTransaction tx = spend();
    const legacy::uint256 h = legacy::SignatureHash(redeem, tx, 0, legacy::SIGHASH_ALL, kAmount, SigVersion::BASE);
    const auto sig1 = ecdsa_sig(s, k1, h), sig3 = ecdsa_sig(s, k3, h);

    tx.vin[0].scriptSig = CScript() << OP_0 << sig1 << sig3 << redeem_bytes;
    EXPECT_TRUE(verify_tx_scripts(bytes(tx), {{spk_bytes(spk), kAmount}}, kDogeFlags).ok);

    CMutableTransaction not_member = tx;
    not_member.vin[0].scriptSig = CScript() << OP_0 << sig1 << ecdsa_sig(s, outsider, h) << redeem_bytes;
    auto v = verify_tx_scripts(bytes(not_member), {{spk_bytes(spk), kAmount}}, kDogeFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_EVAL_FALSE));

    CMutableTransaction dummy_one = tx;
    dummy_one.vin[0].scriptSig = CScript() << OP_1 << sig1 << sig3 << redeem_bytes;
    EXPECT_TRUE(verify_tx_scripts(bytes(dummy_one), {{spk_bytes(spk), kAmount}}, kDogeFlags).ok);
    v = verify_tx_scripts(bytes(dummy_one), {{spk_bytes(spk), kAmount}}, kLtcFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_SIG_NULLDUMMY));
}

// BIP66 strict DER: a signature with a superfluous zero byte in front of R is
// accepted by the lax parser before DOGE block 1034383 and refused from it on.
TEST(ScriptVerifyApi, DogeDersigFollowsTheHeightTable)
{
    Secp s;
    const SecKey key = seckey(0x61);
    const auto pub = pubkey33(s, key);
    const CScript spk = p2pkh(pub);
    CMutableTransaction tx = spend();
    const legacy::uint256 h = legacy::SignatureHash(spk, tx, 0, legacy::SIGHASH_ALL, kAmount, SigVersion::BASE);

    // DER: 30 len 02 lenR R 02 lenS S; pad R with 0x00 (not needed for sign).
    std::vector<unsigned char> sig = ecdsa_sig(s, key, h);
    ASSERT_EQ(sig[0], 0x30);
    ASSERT_EQ(sig[2], 0x02);
    const unsigned char len_r = sig[3];
    std::vector<unsigned char> padded(sig.begin(), sig.begin() + 4);
    padded[1] = static_cast<unsigned char>(sig[1] + 1);
    padded[3] = static_cast<unsigned char>(len_r + 1);
    padded.push_back(0x00);
    padded.insert(padded.end(), sig.begin() + 4, sig.end());
    tx.vin[0].scriptSig = CScript() << padded << pub;

    const auto before = doge::coin::doge_script_flags(1'034'382);
    const auto after = doge::coin::doge_script_flags(1'034'383);
    EXPECT_TRUE(verify_tx_scripts(bytes(tx), {{spk_bytes(spk), kAmount}}, before).ok);
    const auto v = verify_tx_scripts(bytes(tx), {{spk_bytes(spk), kAmount}}, after);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_SIG_DER));
}

// Requests the interpreter must not be run on are refused, never passed.
TEST(ScriptVerifyApi, MalformedRequestsAreRefused)
{
    Secp s;
    const SecKey key = seckey(0x71);
    const auto pub = pubkey33(s, key);
    const CScript spk = p2pkh(pub);
    CMutableTransaction tx = spend();
    const legacy::uint256 h = legacy::SignatureHash(spk, tx, 0, legacy::SIGHASH_ALL, kAmount, SigVersion::BASE);
    tx.vin[0].scriptSig = CScript() << ecdsa_sig(s, key, h) << pub;
    const auto good = bytes(tx);
    const std::vector<SpentOutput> spent{{spk_bytes(spk), kAmount}};
    ASSERT_TRUE(verify_tx_scripts(good, spent, kDogeFlags).ok);

    auto refused = [&](const std::vector<uint8_t>& b, const std::vector<SpentOutput>& sp, uint32_t flags) {
        return verify_tx_scripts(b, sp, flags).request;
    };

    EXPECT_EQ(refused({0x01, 0x02, 0x03}, spent, kDogeFlags), RequestError::tx_deserialize);
    EXPECT_EQ(refused({}, spent, kDogeFlags), RequestError::tx_deserialize);

    auto trailing = good;
    trailing.push_back(0x00);
    EXPECT_EQ(refused(trailing, spent, kDogeFlags), RequestError::tx_size_mismatch);

    // nVersion, then the extended-format marker with LTC's MWEB flag (0x08):
    // "Unknown transaction optional data" -- an MWEB tx is never checkable here.
    std::vector<uint8_t> mweb(good.begin(), good.begin() + 4);
    mweb.push_back(0x00);
    mweb.push_back(0x08);
    mweb.insert(mweb.end(), good.begin() + 4, good.end());
    EXPECT_EQ(refused(mweb, spent, kLtcFlags), RequestError::tx_deserialize);

    // Witness marker with every witness empty: "Superfluous witness record".
    std::vector<uint8_t> superfluous(good.begin(), good.begin() + 4);
    superfluous.push_back(0x00);
    superfluous.push_back(0x01);
    superfluous.insert(superfluous.end(), good.begin() + 4, good.end() - 4);
    superfluous.push_back(0x00);  // input 0: empty witness stack
    superfluous.insert(superfluous.end(), good.end() - 4, good.end());
    EXPECT_EQ(refused(superfluous, spent, kLtcFlags), RequestError::tx_deserialize);

    EXPECT_EQ(refused(good, {}, kDogeFlags), RequestError::spent_output_count);
    EXPECT_EQ(refused(good, {spent[0], spent[0]}, kDogeFlags), RequestError::spent_output_count);

    // Flag sets VerifyScript asserts on, and bits it does not define.
    EXPECT_EQ(refused(good, spent, f::WITNESS), RequestError::invalid_flags);
    EXPECT_EQ(refused(good, spent, f::P2SH | legacy::SCRIPT_VERIFY_CLEANSTACK), RequestError::invalid_flags);
    EXPECT_EQ(refused(good, spent, kDogeFlags | (1u << 30)), RequestError::invalid_flags);

    const auto v = verify_tx_scripts(good, spent, f::WITNESS);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.error_code, core::coin::kScriptErrUnknown);
    EXPECT_EQ(v.error, "invalid-flags");

    RequestError why = RequestError::none;
    EXPECT_EQ(verify_input_script(good, 1, spk_bytes(spk), kAmount, kDogeFlags, &why), core::coin::kScriptErrUnknown);
    EXPECT_EQ(why, RequestError::tx_input_index);
    EXPECT_EQ(verify_input_script(trailing, 0, spk_bytes(spk), kAmount, kDogeFlags, &why), core::coin::kScriptErrUnknown);
    EXPECT_EQ(why, RequestError::tx_size_mismatch);
    EXPECT_EQ(verify_input_script(good, 0, spk_bytes(spk), kAmount, kDogeFlags, &why), core::coin::kScriptErrOk);
    EXPECT_EQ(why, RequestError::none);
}

TEST(ScriptVerifyApi, ErrorStringsAreCores)
{
    EXPECT_EQ(core::coin::script_error_string(core::coin::kScriptErrOk), "No error");
    EXPECT_EQ(core::coin::script_error_string(err_code(legacy::SCRIPT_ERR_EVAL_FALSE)),
              "Script evaluated without error but finished with a false/empty top stack element");
    EXPECT_EQ(core::coin::script_error_string(-1), "unknown error");
    EXPECT_EQ(core::coin::script_error_string(legacy::SCRIPT_ERR_ERROR_COUNT), "unknown error");
    EXPECT_STREQ(core::coin::request_error_string(RequestError::tx_deserialize), "tx-deserialize");
}
