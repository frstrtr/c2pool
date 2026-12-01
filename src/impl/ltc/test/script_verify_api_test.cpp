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

#include <btclibs/crypto/sha256.h>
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

std::vector<unsigned char> script_vec(const CScript& s) { return {s.begin(), s.end()}; }

std::vector<SpentOutput> spent_outputs(const std::vector<CTxOut>& coins)
{
    std::vector<SpentOutput> out;
    for (const CTxOut& c : coins) out.push_back({spk_bytes(c.scriptPubKey), c.nValue});
    return out;
}

/// A BIP340 key: its keypair and x-only public key.
struct SchnorrKey {
    secp256k1_keypair keypair;
    std::vector<unsigned char> xonly;  ///< 32 bytes
};

SchnorrKey schnorr_key(const Secp& s, unsigned char seed)
{
    SchnorrKey k;
    const SecKey sk = seckey(seed);
    EXPECT_EQ(secp256k1_keypair_create(s.get(), &k.keypair, sk.data()), 1);
    secp256k1_xonly_pubkey x;
    EXPECT_EQ(secp256k1_keypair_xonly_pub(s.get(), &x, nullptr, &k.keypair), 1);
    k.xonly.resize(32);
    secp256k1_xonly_pubkey_serialize(s.get(), k.xonly.data(), &x);
    return k;
}

legacy::XOnlyPubKey xonly(const SchnorrKey& k)
{
    return legacy::XOnlyPubKey{Span<const unsigned char>{k.xonly.data(), k.xonly.size()}};
}

std::vector<unsigned char> schnorr_sig(const Secp& s, const secp256k1_keypair& kp, const legacy::uint256& h)
{
    std::vector<unsigned char> sig(64);
    const unsigned char aux[32] = {0};
    EXPECT_EQ(secp256k1_schnorrsig_sign32(s.get(), sig.data(), h.data(), &kp, aux), 1);
    return sig;
}

/// BIP341 signature hash (SIGHASH_DEFAULT) of input `n_in` over every spent
/// coin: the key path when `leaf_hash` is null, else that tapscript leaf
/// (key version 0, no OP_CODESEPARATOR executed).
legacy::uint256 taproot_sighash(const CMutableTransaction& tx, unsigned int n_in, const std::vector<CTxOut>& coins,
                                const legacy::uint256* leaf_hash)
{
    legacy::PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{coins}, /*force=*/true);
    legacy::ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    if (leaf_hash) {
        execdata.m_tapleaf_hash_init = true;
        execdata.m_tapleaf_hash = *leaf_hash;
        execdata.m_codeseparator_pos_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFFu;
    }
    legacy::uint256 h;
    EXPECT_TRUE(legacy::SignatureHashSchnorr(h, execdata, tx, n_in, legacy::SIGHASH_DEFAULT,
                                             leaf_hash ? SigVersion::TAPSCRIPT : SigVersion::TAPROOT, txdata,
                                             legacy::MissingDataBehavior::FAIL));
    return h;
}

/// A Taproot output whose script tree is one leaf: the scriptPubKey, the
/// leaf's hash (the merkle root) and the control block that opens it.
struct TapLeaf {
    CScript spk;
    legacy::uint256 leaf_hash;
    std::vector<unsigned char> control;
};

TapLeaf tap_leaf(const legacy::XOnlyPubKey& internal, const CScript& leaf,
                 uint8_t leaf_version = legacy::TAPROOT_LEAF_TAPSCRIPT)
{
    TapLeaf t;
    t.leaf_hash = legacy::ComputeTapleafHash(leaf_version, Span<const unsigned char>{leaf.data(), leaf.size()});
    const auto output = internal.CreateTapTweak(&t.leaf_hash);
    EXPECT_TRUE(output.has_value());
    t.spk = CScript() << OP_1 << std::vector<unsigned char>(output->first.begin(), output->first.end());
    t.control.push_back(static_cast<unsigned char>(leaf_version | (output->second ? 1 : 0)));
    t.control.insert(t.control.end(), internal.begin(), internal.end());
    return t;
}

/// A key-path-only P2TR output (BIP341 tweak with no script tree) and the
/// tweaked keypair that signs for it.
struct KeyPathOutput {
    CScript spk;
    secp256k1_keypair tweaked;
};

KeyPathOutput key_path_output(const Secp& s, unsigned char seed)
{
    const SchnorrKey k = schnorr_key(s, seed);
    KeyPathOutput o;
    o.tweaked = k.keypair;
    const legacy::uint256 tweak = xonly(k).ComputeTapTweakHash(nullptr);
    EXPECT_EQ(secp256k1_keypair_xonly_tweak_add(s.get(), &o.tweaked, tweak.data()), 1);
    secp256k1_xonly_pubkey x;
    EXPECT_EQ(secp256k1_keypair_xonly_pub(s.get(), &x, nullptr, &o.tweaked), 1);
    std::vector<unsigned char> out32(32);
    secp256k1_xonly_pubkey_serialize(s.get(), out32.data(), &x);
    o.spk = CScript() << OP_1 << out32;
    return o;
}

/// P2WSH scriptPubKey of a witness script.
CScript p2wsh(const CScript& witness_script)
{
    std::vector<unsigned char> h(32);
    CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(h.data());
    return CScript() << OP_0 << h;
}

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

// Witness data while WITNESS is not in force is refused before any script
// runs: VerifyScript never reads a witness it is not told to check, so a valid
// legacy spend carrying one would pass, and no block may carry it
// ("unexpected-witness"; on DOGE always).
TEST(ScriptVerifyApi, WitnessWithoutTheWitnessFlagIsRefused)
{
    Secp s;
    const SecKey key = seckey(0x81);
    const auto pub = pubkey33(s, key);
    const CScript spk = p2pkh(pub);
    CMutableTransaction tx = spend();
    const legacy::uint256 h = legacy::SignatureHash(spk, tx, 0, legacy::SIGHASH_ALL, kAmount, SigVersion::BASE);
    tx.vin[0].scriptSig = CScript() << ecdsa_sig(s, key, h) << pub;
    const std::vector<SpentOutput> spent{{spk_bytes(spk), kAmount}};
    ASSERT_TRUE(verify_tx_scripts(bytes(tx), spent, kDogeFlags).ok);

    CMutableTransaction junk = tx;
    junk.vin[0].scriptWitness.stack = {{0xde, 0xad, 0xbe, 0xef}};
    // The interpreter alone passes it under DOGE's flags.
    legacy::ScriptError direct = legacy::SCRIPT_ERR_UNKNOWN_ERROR;
    EXPECT_TRUE(legacy::VerifyScript(junk.vin[0].scriptSig, spk, &junk.vin[0].scriptWitness, kDogeFlags,
                                     legacy::MutableTransactionSignatureChecker(&junk, 0, kAmount,
                                                                                legacy::MissingDataBehavior::FAIL),
                                     &direct));

    auto v = verify_tx_scripts(bytes(junk), spent, kDogeFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.request, RequestError::unexpected_witness);
    EXPECT_EQ(v.error_code, core::coin::kScriptErrUnknown);
    EXPECT_EQ(v.error, "unexpected-witness");
    RequestError why = RequestError::none;
    EXPECT_EQ(verify_input_script(bytes(junk), 0, spk_bytes(spk), kAmount, kDogeFlags, &why),
              core::coin::kScriptErrUnknown);
    EXPECT_EQ(why, RequestError::unexpected_witness);

    // LTC below its segwit height: the same refusal.
    const uint32_t pre_segwit = ltc::coin::ltc_script_flags(1'201'535);
    ASSERT_EQ(pre_segwit & f::WITNESS, 0u);
    EXPECT_EQ(verify_tx_scripts(bytes(junk), spent, pre_segwit).request, RequestError::unexpected_witness);

    // With WITNESS the interpreter checks it: a witness on a non-witness spend.
    v = verify_tx_scripts(bytes(junk), spent, kLtcFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.request, RequestError::none);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_WITNESS_UNEXPECTED));
}

// No inputs or no outputs: refused (Core CheckTransaction bad-txns-vin-empty /
// bad-txns-vout-empty), though such bytes parse and the scripts could pass.
TEST(ScriptVerifyApi, TxWithoutInputsOrOutputsIsRefused)
{
    CMutableTransaction empty;
    empty.nVersion = 2;
    const auto empty_bytes = bytes(empty);
    ASSERT_EQ(empty_bytes.size(), 10u);  // nVersion, 0 inputs, 0 outputs, nLockTime
    for (const uint32_t flags : {kDogeFlags, kLtcFlags}) {
        const auto v = verify_tx_scripts(empty_bytes, {}, flags);
        EXPECT_FALSE(v.ok);
        EXPECT_EQ(v.request, RequestError::tx_vin_empty);
        EXPECT_EQ(v.error, "tx-vin-empty");
    }
    RequestError why = RequestError::none;
    EXPECT_EQ(verify_input_script(empty_bytes, 0, {}, 0, kDogeFlags, &why), core::coin::kScriptErrUnknown);
    EXPECT_EQ(why, RequestError::tx_vin_empty);

    // One input signed (SIGHASH_ALL) over no outputs.
    Secp s;
    const SecKey key = seckey(0x82);
    const auto pub = pubkey33(s, key);
    const CScript spk = p2pkh(pub);
    CMutableTransaction tx = spend();
    tx.vout.clear();
    const legacy::uint256 h = legacy::SignatureHash(spk, tx, 0, legacy::SIGHASH_ALL, kAmount, SigVersion::BASE);
    tx.vin[0].scriptSig = CScript() << ecdsa_sig(s, key, h) << pub;
    legacy::ScriptError direct = legacy::SCRIPT_ERR_UNKNOWN_ERROR;
    EXPECT_TRUE(legacy::VerifyScript(tx.vin[0].scriptSig, spk, &tx.vin[0].scriptWitness, kDogeFlags,
                                     legacy::MutableTransactionSignatureChecker(&tx, 0, kAmount,
                                                                                legacy::MissingDataBehavior::FAIL),
                                     &direct));
    const auto v = verify_tx_scripts(bytes(tx), {{spk_bytes(spk), kAmount}}, kDogeFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.request, RequestError::tx_vout_empty);
    EXPECT_EQ(v.error, "tx-vout-empty");
    EXPECT_EQ(verify_input_script(bytes(tx), 0, spk_bytes(spk), kAmount, kDogeFlags, &why),
              core::coin::kScriptErrUnknown);
    EXPECT_EQ(why, RequestError::tx_vout_empty);
}

// verify_input_script and Taproot script paths: a leaf that checks no
// signature needs no sighash and verifies with one coin; a leaf that checks a
// signature needs every spent coin and fails closed there.
TEST(ScriptVerifyApi, TaprootScriptPathWithoutSignatureVerifiesWithOneCoin)
{
    Secp s;
    const SchnorrKey internal = schnorr_key(s, 0x91), signer = schnorr_key(s, 0x92);

    const CScript open_leaf = CScript() << OP_TRUE;
    const TapLeaf open = tap_leaf(xonly(internal), open_leaf);
    CMutableTransaction tx = spend();
    tx.vin[0].scriptWitness.stack = {script_vec(open_leaf), open.control};
    EXPECT_TRUE(verify_tx_scripts(bytes(tx), {{spk_bytes(open.spk), kAmount}}, kLtcFlags).ok);
    EXPECT_EQ(verify_input_script(bytes(tx), 0, spk_bytes(open.spk), kAmount, kLtcFlags), core::coin::kScriptErrOk);

    // The control block with the other parity does not open the output.
    CMutableTransaction wrong_parity = tx;
    wrong_parity.vin[0].scriptWitness.stack[1][0] ^= 0x01;
    EXPECT_EQ(verify_input_script(bytes(wrong_parity), 0, spk_bytes(open.spk), kAmount, kLtcFlags),
              err_code(legacy::SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH));

    const CScript checksig_leaf = CScript() << signer.xonly << OP_CHECKSIG;
    const TapLeaf locked = tap_leaf(xonly(internal), checksig_leaf);
    CMutableTransaction tx2 = spend();
    const std::vector<CTxOut> coins{CTxOut{kAmount, locked.spk}};
    const auto sig = schnorr_sig(s, signer.keypair, taproot_sighash(tx2, 0, coins, &locked.leaf_hash));
    tx2.vin[0].scriptWitness.stack = {sig, script_vec(checksig_leaf), locked.control};
    const auto v = verify_tx_scripts(bytes(tx2), spent_outputs(coins), kLtcFlags);
    EXPECT_TRUE(v.ok) << v.error;
    EXPECT_EQ(verify_input_script(bytes(tx2), 0, spk_bytes(locked.spk), kAmount, kLtcFlags),
              err_code(legacy::SCRIPT_ERR_SCHNORR_SIG_HASHTYPE));
}

// BIP341 signs every input's coin: changing only input 1's coin (its amount or
// its scriptPubKey) makes input 0's signature fail, and input 0 is reported.
TEST(ScriptVerifyApi, P2trSignatureCommitsToEveryInputsCoin)
{
    Secp s;
    const KeyPathOutput a = key_path_output(s, 0xa1), b = key_path_output(s, 0xa2), c = key_path_output(s, 0xa3);
    CMutableTransaction tx = spend(2);
    const std::vector<CTxOut> coins{CTxOut{kAmount, a.spk}, CTxOut{kAmount + 5'000, b.spk}};
    for (unsigned int i = 0; i < 2; ++i) {
        tx.vin[i].scriptWitness.stack = {schnorr_sig(s, i == 0 ? a.tweaked : b.tweaked,
                                                     taproot_sighash(tx, i, coins, nullptr))};
    }
    const std::vector<SpentOutput> spent = spent_outputs(coins);
    auto v = verify_tx_scripts(bytes(tx), spent, kLtcFlags);
    EXPECT_TRUE(v.ok) << v.error;

    std::vector<SpentOutput> more = spent;
    more[1].amount += 1;
    v = verify_tx_scripts(bytes(tx), more, kLtcFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.failing_input, 0u);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_SCHNORR_SIG));

    std::vector<SpentOutput> other = spent;
    other[1].script_pubkey = spk_bytes(c.spk);
    v = verify_tx_scripts(bytes(tx), other, kLtcFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.failing_input, 0u);
    EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_SCHNORR_SIG));

    // The coins in the other order: both signatures commit to the order.
    v = verify_tx_scripts(bytes(tx), {spent[1], spent[0]}, kLtcFlags);
    EXPECT_FALSE(v.ok);
    EXPECT_EQ(v.failing_input, 0u);
}

// BIP342 OP_CHECKSIGADD: a 2-of-2 counts valid signatures; an empty signature
// counts 0, a non-empty invalid one fails the script; OP_CHECKMULTISIG is
// disabled in tapscript.
TEST(ScriptVerifyApi, TapscriptChecksigAddCountsSignatures)
{
    Secp s;
    const SchnorrKey internal = schnorr_key(s, 0xb1), ka = schnorr_key(s, 0xb2), kb = schnorr_key(s, 0xb3);
    const CScript leaf = CScript() << ka.xonly << OP_CHECKSIG << kb.xonly << OP_CHECKSIGADD << OP_2 << OP_NUMEQUAL;
    const TapLeaf t = tap_leaf(xonly(internal), leaf);
    const CMutableTransaction tx = spend();
    const std::vector<CTxOut> coins{CTxOut{kAmount, t.spk}};
    const legacy::uint256 h = taproot_sighash(tx, 0, coins, &t.leaf_hash);
    const auto sa = schnorr_sig(s, ka.keypair, h), sb = schnorr_sig(s, kb.keypair, h);
    // Witness: <sig for kb> <sig for ka> <leaf> <control>; ka's check runs first.
    auto with = [&](const std::vector<unsigned char>& sig_b, const std::vector<unsigned char>& sig_a) {
        CMutableTransaction m = tx;
        m.vin[0].scriptWitness.stack = {sig_b, sig_a, script_vec(leaf), t.control};
        return verify_tx_scripts(bytes(m), spent_outputs(coins), kLtcFlags);
    };
    const auto ok = with(sb, sa);
    EXPECT_TRUE(ok.ok) << ok.error;
    EXPECT_EQ(with({}, sa).error_code, err_code(legacy::SCRIPT_ERR_EVAL_FALSE));
    EXPECT_EQ(with(sb, {}).error_code, err_code(legacy::SCRIPT_ERR_EVAL_FALSE));
    auto bad = sb;
    bad[5] ^= 0x01;
    EXPECT_EQ(with(bad, sa).error_code, err_code(legacy::SCRIPT_ERR_SCHNORR_SIG));
    EXPECT_EQ(with(sa, sb).error_code, err_code(legacy::SCRIPT_ERR_SCHNORR_SIG));

    const CScript multisig_leaf = CScript() << OP_1 << ka.xonly << OP_1 << OP_CHECKMULTISIG;
    const TapLeaf m = tap_leaf(xonly(internal), multisig_leaf);
    CMutableTransaction mtx = spend();
    mtx.vin[0].scriptWitness.stack = {sa, script_vec(multisig_leaf), m.control};
    EXPECT_EQ(verify_tx_scripts(bytes(mtx), {{spk_bytes(m.spk), kAmount}}, kLtcFlags).error_code,
              err_code(legacy::SCRIPT_ERR_TAPSCRIPT_CHECKMULTISIG));
}

// BIP342 OP_SUCCESSx: a tapscript containing one succeeds whatever follows
// (DISCOURAGE_OP_SUCCESS is policy only); the same bytes as a witness v0
// script execute 0x50 as OP_RESERVED, a bad opcode.
TEST(ScriptVerifyApi, TapscriptOpSuccessSucceedsOnlyInTapscript)
{
    Secp s;
    const SchnorrKey internal = schnorr_key(s, 0xc1);
    const CScript leaf = CScript() << OP_RESERVED << OP_RETURN;  // 0x50 = OP_SUCCESS80 in tapscript
    const TapLeaf t = tap_leaf(xonly(internal), leaf);
    CMutableTransaction tx = spend();
    tx.vin[0].scriptWitness.stack = {script_vec(leaf), t.control};
    const std::vector<SpentOutput> spent{{spk_bytes(t.spk), kAmount}};
    const auto v = verify_tx_scripts(bytes(tx), spent, kLtcFlags);
    EXPECT_TRUE(v.ok) << v.error;
    EXPECT_EQ(verify_tx_scripts(bytes(tx), spent, kLtcFlags | legacy::SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS).error_code,
              err_code(legacy::SCRIPT_ERR_DISCOURAGE_OP_SUCCESS));

    CMutableTransaction v0 = spend();
    v0.vin[0].scriptWitness.stack = {script_vec(leaf)};
    EXPECT_EQ(verify_tx_scripts(bytes(v0), {{spk_bytes(p2wsh(leaf)), kAmount}}, kLtcFlags).error_code,
              err_code(legacy::SCRIPT_ERR_BAD_OPCODE));
}

// BIP342 MINIMALIF is consensus in tapscript: OP_IF takes exactly empty or
// 0x01. In witness v0 it is policy only.
TEST(ScriptVerifyApi, TapscriptMinimalIfIsConsensus)
{
    Secp s;
    const SchnorrKey internal = schnorr_key(s, 0xc2);
    const CScript leaf = CScript() << OP_IF << OP_1 << OP_ELSE << OP_1 << OP_ENDIF;
    const TapLeaf t = tap_leaf(xonly(internal), leaf);
    auto tap = [&](const std::vector<unsigned char>& arg) {
        CMutableTransaction m = spend();
        m.vin[0].scriptWitness.stack = {arg, script_vec(leaf), t.control};
        return verify_tx_scripts(bytes(m), {{spk_bytes(t.spk), kAmount}}, kLtcFlags);
    };
    EXPECT_TRUE(tap({0x01}).ok);
    EXPECT_TRUE(tap({}).ok);
    EXPECT_EQ(tap({0x02}).error_code, err_code(legacy::SCRIPT_ERR_TAPSCRIPT_MINIMALIF));
    EXPECT_EQ(tap({0x00}).error_code, err_code(legacy::SCRIPT_ERR_TAPSCRIPT_MINIMALIF));
    EXPECT_EQ(tap({0x01, 0x00}).error_code, err_code(legacy::SCRIPT_ERR_TAPSCRIPT_MINIMALIF));

    auto v0 = [&](const std::vector<unsigned char>& arg, uint32_t flags) {
        CMutableTransaction m = spend();
        m.vin[0].scriptWitness.stack = {arg, script_vec(leaf)};
        return verify_tx_scripts(bytes(m), {{spk_bytes(p2wsh(leaf)), kAmount}}, flags);
    };
    EXPECT_TRUE(v0({0x02}, kLtcFlags).ok);
    EXPECT_EQ(v0({0x02}, kLtcFlags | legacy::SCRIPT_VERIFY_MINIMALIF).error_code,
              err_code(legacy::SCRIPT_ERR_MINIMALIF));
}

// BIP342 signature budget: 50 + the serialized witness size, 50 per executed
// signature check with a non-empty signature. One signature checked 1 + n
// times (OP_DUP <key> OP_CHECKSIGVERIFY, n times, then <key> OP_CHECKSIG):
// each repetition adds 35 witness bytes and costs 50, so the budget runs out
// at n = 10.
TEST(ScriptVerifyApi, TapscriptSignatureBudgetFollowsWitnessSize)
{
    Secp s;
    const SchnorrKey internal = schnorr_key(s, 0xd1), k = schnorr_key(s, 0xd2);
    int first_over_budget = -1;
    for (int n = 0; n <= 12; ++n) {
        CScript leaf;
        for (int i = 0; i < n; ++i) leaf << OP_DUP << k.xonly << OP_CHECKSIGVERIFY;
        leaf << k.xonly << OP_CHECKSIG;
        const TapLeaf t = tap_leaf(xonly(internal), leaf);
        CMutableTransaction tx = spend();
        const std::vector<CTxOut> coins{CTxOut{kAmount, t.spk}};
        // One leaf, no OP_CODESEPARATOR: every check signs the same message.
        tx.vin[0].scriptWitness.stack = {schnorr_sig(s, k.keypair, taproot_sighash(tx, 0, coins, &t.leaf_hash)),
                                         script_vec(leaf), t.control};
        const int64_t budget =
            VALIDATION_WEIGHT_OFFSET + static_cast<int64_t>(legacy::GetSerializeSize(tx.vin[0].scriptWitness.stack));
        const int64_t cost = VALIDATION_WEIGHT_PER_SIGOP_PASSED * (n + 1);
        const auto v = verify_tx_scripts(bytes(tx), spent_outputs(coins), kLtcFlags);
        if (cost <= budget) {
            EXPECT_TRUE(v.ok) << "n=" << n << " " << v.error;
        } else {
            EXPECT_FALSE(v.ok) << "n=" << n;
            EXPECT_EQ(v.error_code, err_code(legacy::SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT)) << "n=" << n;
            if (first_over_budget < 0) first_over_budget = n;
        }
    }
    EXPECT_EQ(first_over_budget, 10);
}
