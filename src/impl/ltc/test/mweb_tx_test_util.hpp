// SPDX-License-Identifier: AGPL-3.0-or-later
// Transactions for the tests of Core's relay checks
// (../mweb_native/mweb_tx.hpp): ordinary ones, signed here with the linked
// libsecp256k1-zkp, and MWEB ones from libmw's own test framework.
//
// Litecoin's header space: include no c2pool header beside this one except
// the facade's.
#pragma once

#include "../mweb_native/mweb_tx.hpp"

#include <amount.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <streams.h>
#include <version.h>

#include <test_framework/TxBuilder.h>
#include <test_framework/models/Tx.h>

#include <secp256k1.h>

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace mweb_tx_test {

namespace native = ltc::mweb::native;
using Bytes = std::vector<uint8_t>;

inline void must(int ok, const char* what)
{
    if (ok != 1) throw std::runtime_error(what);
}

inline Bytes network_bytes(const CMutableTransaction& tx)
{
    Bytes out;
    CVectorWriter(SER_NETWORK, PROTOCOL_VERSION, out, 0, tx);
    return out;
}

inline Bytes from_hex(const std::string& hex)
{
    const auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
    Bytes out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<uint8_t>(digit(hex[i]) * 16 + digit(hex[i + 1])));
    return out;
}

// ----- ordinary scripts -----

inline Bytes as_bytes(const CScript& s) { return Bytes(s.begin(), s.end()); }

// `n` times the one byte `op`.
inline CScript repeated(opcodetype op, size_t n)
{
    const Bytes b(n, static_cast<uint8_t>(op));
    return CScript(b.begin(), b.end());
}

inline CScript p2sh(const CScript& redeem)
{
    return CScript() << OP_HASH160 << ToByteVector(Hash160(as_bytes(redeem))) << OP_EQUAL;
}

inline CScript p2wsh(const CScript& witness_script)
{
    Bytes h(32);
    CSHA256().Write(witness_script.data(), witness_script.size()).Finalize(h.data());
    return CScript() << OP_0 << h;
}

// A key and the scripts that pay it.
class Key
{
public:
    explicit Key(uint8_t seed) : m_secret(32, seed)
    {
        m_secret[0] = 1;   // below the group's order
        m_public = compressed(m_secret);
    }

    const Bytes& public_key() const { return m_public; }
    Bytes hash160() const { return ToByteVector(Hash160(m_public)); }
    CScript p2pkh() const { return CScript() << OP_DUP << OP_HASH160 << hash160() << OP_EQUALVERIFY << OP_CHECKSIG; }
    CScript p2wpkh() const { return CScript() << OP_0 << hash160(); }
    // The output key is the key itself: a key path without a tweak.
    CScript p2tr() const { return CScript() << OP_1 << x_only(); }

    Bytes ecdsa(const uint256& hash, bool high_s = false) const
    {
        secp256k1_ecdsa_signature s;
        must(secp256k1_ecdsa_sign(ctx(), &s, hash.begin(), m_secret.data(), nullptr, nullptr), "signature");
        if (high_s) {
            Bytes compact(64);
            secp256k1_ecdsa_signature_serialize_compact(ctx(), compact.data(), &s);
            must(secp256k1_ec_seckey_negate(ctx(), compact.data() + 32), "negate");
            must(secp256k1_ecdsa_signature_parse_compact(ctx(), &s, compact.data()), "parse");
        }
        Bytes out(72);
        size_t n = out.size();
        must(secp256k1_ecdsa_signature_serialize_der(ctx(), out.data(), &n, &s), "der");
        out.resize(n);
        out.push_back(SIGHASH_ALL);
        return out;
    }
    // BIP340, by its formulas: the library's own call is another scheme.
    // `tweak`: the output key is this key plus the tweak's point (BIP341).
    Bytes schnorr(const uint256& hash, const Bytes& tweak = {}) const
    {
        Bytes d = even(m_secret);
        if (!tweak.empty()) {
            must(secp256k1_ec_seckey_tweak_add(ctx(), d.data(), tweak.data()), "tweak");
            d = even(d);
        }
        const Bytes k = even(tagged("test/nonce", {d, ToByteVector(hash)}));
        const Bytes r = x_of(k), e = tagged("BIP0340/challenge", {r, x_of(d), ToByteVector(hash)});
        Bytes s = d;
        must(secp256k1_ec_privkey_tweak_mul(ctx(), s.data(), e.data()), "e * d");
        must(secp256k1_ec_seckey_tweak_add(ctx(), s.data(), k.data()), "k + e * d");
        Bytes out = r;
        out.insert(out.end(), s.begin(), s.end());
        return out;
    }
    Bytes x_only() const { return Bytes(m_public.begin() + 1, m_public.end()); }
    // This key plus the tweak's point: its x, and whether its y is odd.
    std::pair<Bytes, bool> tweaked(const Bytes& tweak) const
    {
        Bytes d = even(m_secret);
        must(secp256k1_ec_seckey_tweak_add(ctx(), d.data(), tweak.data()), "tweak");
        return {x_of(d), compressed(d)[0] == 3};
    }
    static Bytes tagged(const std::string& tag, const std::vector<Bytes>& parts)
    {
        Bytes t(32), out(32);
        CSHA256().Write(reinterpret_cast<const uint8_t*>(tag.data()), tag.size()).Finalize(t.data());
        CSHA256 h;
        h.Write(t.data(), 32).Write(t.data(), 32);
        for (const Bytes& p : parts) h.Write(p.data(), p.size());
        h.Finalize(out.data());
        return out;
    }

private:
    static const secp256k1_context* ctx()
    {
        static const secp256k1_context* const c =
            secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
        return c;
    }
    static Bytes compressed(const Bytes& secret)
    {
        secp256k1_pubkey p;
        must(secp256k1_ec_pubkey_create(ctx(), &p, secret.data()), "public key");
        size_t n = 33;
        Bytes out(n);
        secp256k1_ec_pubkey_serialize(ctx(), out.data(), &n, &p, SECP256K1_EC_COMPRESSED);
        return out;
    }
    static Bytes x_of(const Bytes& secret)
    {
        const Bytes p = compressed(secret);
        return Bytes(p.begin() + 1, p.end());
    }
    // The secret whose point has the same x and an even y.
    static Bytes even(Bytes secret)
    {
        if (compressed(secret)[0] == 3) must(secp256k1_ec_seckey_negate(ctx(), secret.data()), "negate");
        return secret;
    }
    Bytes m_secret, m_public;
};

const CAmount kCoinValue = 10'000'000;

inline COutPoint outpoint(uint8_t n)
{
    return COutPoint(Hash(Bytes{n, 1, 2, 3}), n);
}

inline native::TxCoin coin(const CScript& script, CAmount value = kCoinValue)
{
    native::TxCoin c;
    c.value = value;
    c.script = as_bytes(script);
    return c;
}

// A transaction and the coins it spends.
struct Spend {
    CMutableTransaction tx;
    std::vector<native::TxCoin> coins;

    Bytes bytes() const { return network_bytes(tx); }
    void input(const CScript& script, const CScript& script_sig = CScript(), std::vector<Bytes> witness = {})
    {
        CTxIn in(outpoint(static_cast<uint8_t>(coins.size() + 1)), script_sig);
        in.scriptWitness.stack = std::move(witness);
        tx.vin.push_back(std::move(in));
        coins.push_back(coin(script));
    }
};

// One input, one output to a key: 82 bytes without the signature.
inline CMutableTransaction plain()
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.push_back(CTxIn(outpoint(1)));
    tx.vout.push_back(CTxOut(kCoinValue - 1000, Key(9).p2wpkh()));
    return tx;
}

// Core's own message for a Schnorr signature: the checker's virtual call
// receives it.
class SchnorrMessage final : public TransactionSignatureChecker
{
public:
    static uint256 of(const CTransaction& tx, unsigned int i, const PrecomputedTransactionData& txdata,
                      SigVersion version, const ScriptExecutionData& execdata)
    {
        const SchnorrMessage m(tx, i, txdata);
        const Bytes any_key(32, 1), any_signature(64, 1);
        if (!m.CheckSchnorrSignature(any_signature, any_key, version, execdata, nullptr))
            throw std::runtime_error("no Schnorr message");
        return m.m_message;
    }

private:
    SchnorrMessage(const CTransaction& tx, unsigned int i, const PrecomputedTransactionData& txdata)
        : TransactionSignatureChecker(&tx, i, kCoinValue, txdata) {}
    bool VerifySchnorrSignature(Span<const unsigned char>, const XOnlyPubKey&, const uint256& message) const override
    {
        m_message = message;
        return true;
    }
    mutable uint256 m_message;
};

enum class Kind { P2pkh, P2wpkh, P2tr };

// `kinds`, each input a coin of `key`, all signed. `sign_hash` lets a test
// sign something else.
template <typename F>
Spend signed_spend(const std::vector<Kind>& kinds, F&& sign_hash, bool high_s = false)
{
    const Key key(5);
    Spend s;
    s.tx.nVersion = 2;
    const auto script = [&key](Kind k) {
        return k == Kind::P2pkh ? key.p2pkh() : k == Kind::P2wpkh ? key.p2wpkh() : key.p2tr();
    };
    // Core prepares the hashes of the inputs that have a witness; what it
    // holds is in none of them.
    for (const Kind k : kinds) s.input(script(k), CScript(), k == Kind::P2pkh ? std::vector<Bytes>{} : std::vector<Bytes>{Bytes(1)});
    s.tx.vout.push_back(CTxOut(kCoinValue - 1000, Key(9).p2wpkh()));
    const CTransaction unsigned_tx(s.tx);
    std::vector<CTxOut> spent;
    for (const native::TxCoin& c : s.coins) spent.push_back(CTxOut(c.value, CScript(c.script.begin(), c.script.end())));
    PrecomputedTransactionData txdata;
    txdata.Init(unsigned_tx, std::move(spent));
    for (unsigned int i = 0; i < kinds.size(); ++i) {
        uint256 hash;
        if (kinds[i] == Kind::P2tr) {
            ScriptExecutionData execdata;
            execdata.m_annex_init = true;
            execdata.m_annex_present = false;
            hash = SchnorrMessage::of(unsigned_tx, i, txdata, SigVersion::TAPROOT, execdata);
            s.tx.vin[i].scriptWitness.stack = {key.schnorr(sign_hash(i, hash))};
        } else if (kinds[i] == Kind::P2wpkh) {
            hash = SignatureHash(key.p2pkh(), unsigned_tx, i, SIGHASH_ALL, kCoinValue, SigVersion::WITNESS_V0, &txdata);
            s.tx.vin[i].scriptWitness.stack = {key.ecdsa(sign_hash(i, hash), high_s), key.public_key()};
        } else {
            hash = SignatureHash(key.p2pkh(), unsigned_tx, i, SIGHASH_ALL, kCoinValue, SigVersion::BASE, &txdata);
            s.tx.vin[i].scriptSig = CScript() << key.ecdsa(sign_hash(i, hash), high_s) << key.public_key();
        }
    }
    return s;
}
inline Spend signed_spend(const std::vector<Kind>& kinds)
{
    return signed_spend(kinds, [](unsigned int, const uint256& h) { return h; });
}

// ----- MWEB parts -----

inline CScript pegin_script(const mw::Hash& kernel_id) { return CScript() << OP_9 << kernel_id.vec(); }

inline CMutableTransaction mweb_only(const mw::Transaction::CPtr& part)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.mweb_tx = MWEB::Tx(part);
    return tx;
}

// plain() with one more output for each peg-in kernel of `part`.
inline CMutableTransaction with_pegins(const mw::Transaction::CPtr& part)
{
    CMutableTransaction tx = plain();
    for (const PegInCoin& p : part->GetPegIns()) tx.vout.push_back(CTxOut(p.GetAmount(), pegin_script(p.GetKernelID())));
    tx.mweb_tx = MWEB::Tx(part);
    return tx;
}

// One coin in, one out, and one kernel of any features and any peg-outs,
// with extra data if it is given: what TxBuilder has no call for. Valid.
inline mw::Transaction::CPtr one_kernel(uint8_t features, const std::vector<PegOutCoin>& pegouts = {},
                                        const Bytes& extra_data = {}, const boost::optional<int32_t>& lock_height = boost::none)
{
    const CAmount fee = 10'000;
    CAmount out = 1'000'000, in = out + fee;
    for (const PegOutCoin& p : pegouts) in += p.GetAmount();
    const BlindingFactor in_blind = BlindingFactor::Random(), excess = BlindingFactor::Random();
    const SecretKey spend_key = SecretKey::Random(), input_key = SecretKey::Random(), sender = SecretKey::Random();
    const Input input = Input::Create(SecretKey::Random().GetBigInt(), Commitment::Blinded(in_blind, in), input_key, spend_key);
    const test::TxOutput output = test::TxOutput::Create(sender, SecretKey::Random(), SecretKey::Random(), out);

    const uint8_t all = features | Kernel::FEE_FEATURE_BIT | (pegouts.empty() ? 0 : Kernel::PEGOUT_FEATURE_BIT)
        | (lock_height ? Kernel::HEIGHT_LOCK_FEATURE_BIT : 0);
    const Commitment commitment = Commitment::Blinded(excess, 0);
    const mw::Hash message = Kernel::GetSignatureMessage(all, commitment, boost::none, fee, boost::none, pegouts,
                                                         lock_height, extra_data);
    const Kernel kernel(all, fee, boost::none, pegouts, lock_height, boost::none, extra_data, commitment,
                        Schnorr::Sign(excess.data(), message));
    return mw::Transaction::Create(Blinds().Add(output.GetBlind()).Sub(in_blind).Sub(excess).Total(),
                                   Blinds().Add(input_key).Add(sender).Sub(spend_key).Total(), {input},
                                   {output.GetOutput()}, {kernel});
}

// One peg-in kernel that pays `fee`, and one output with the rest. (With a
// fee, TxBuilder's own peg-in does not balance.)
inline mw::Transaction::CPtr pegin(CAmount amount = 1'000'000, CAmount fee = 5'000)
{
    const BlindingFactor excess = BlindingFactor::Random();
    const SecretKey sender = SecretKey::Random();
    const test::TxOutput output = test::TxOutput::Create(sender, SecretKey::Random(), SecretKey::Random(), amount - fee);
    return mw::Transaction::Create(Blinds().Add(output.GetBlind()).Sub(excess).Total(), Blinds().Add(sender).Total(), {},
                                   {output.GetOutput()},
                                   {Kernel::Create(excess, boost::none, fee, amount, {}, boost::none)});
}

// `part` with another kernel offset: the sums no longer hold.
inline mw::Transaction::CPtr unbalanced(const mw::Transaction::CPtr& part)
{
    return mw::Transaction::Create(BlindingFactor::Random(), part->GetStealthOffset(), part->GetInputs(),
                                   part->GetOutputs(), part->GetKernels());
}

} // namespace mweb_tx_test
