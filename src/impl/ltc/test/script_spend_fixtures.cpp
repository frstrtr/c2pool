// SPDX-License-Identifier: AGPL-3.0-or-later
// ---------------------------------------------------------------------------
// script_spend_fixtures.hpp: spends signed here by the linked libsecp256k1
// (ECDSA for P2PKH and P2WPKH, BIP340 Schnorr with the BIP341 tweak for a P2TR
// key path) over the sighashes of the vendored Bitcoin Core interpreter.
//
// btclibs headers only (no core/ c2pool headers) -- see script_vectors_test.cpp.
// ---------------------------------------------------------------------------

#include "script_spend_fixtures.hpp"

#include <btclibs/hash.h>
#include <btclibs/primitives/transaction.h>
#include <btclibs/pubkey.h>
#include <btclibs/script/interpreter.h>
#include <btclibs/script/script.h>
#include <btclibs/serialize.h>
#include <btclibs/streams.h>
#include <btclibs/uint256.h>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_schnorrsig.h>

#include <stdexcept>

namespace script_fixtures {

namespace {

using legacy::CMutableTransaction;
using legacy::CTxIn;
using legacy::CTxOut;
using legacy::SigVersion;

secp256k1_context* ctx()
{
    static secp256k1_context* c = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    return c;
}

void check(int ok, const char* what)
{
    if (ok != 1)
        throw std::runtime_error(what);
}

std::array<unsigned char, 32> seckey(uint8_t seed)
{
    std::array<unsigned char, 32> k;
    k.fill(seed);
    k[0] = 0x01;   // well below the group order, never zero
    return k;
}

std::vector<unsigned char> pubkey33(uint8_t seed)
{
    const auto k = seckey(seed);
    secp256k1_pubkey pk;
    check(secp256k1_ec_pubkey_create(ctx(), &pk, k.data()), "pubkey");
    std::vector<unsigned char> out(33);
    size_t len = out.size();
    secp256k1_ec_pubkey_serialize(ctx(), out.data(), &len, &pk, SECP256K1_EC_COMPRESSED);
    return out;
}

/// DER ECDSA signature + SIGHASH_ALL, as a scriptSig or witness carries it.
std::vector<unsigned char> ecdsa_sig(uint8_t seed, const legacy::uint256& hash)
{
    const auto k = seckey(seed);
    secp256k1_ecdsa_signature sig;
    check(secp256k1_ecdsa_sign(ctx(), &sig, hash.begin(), k.data(), nullptr, nullptr), "ecdsa sign");
    std::vector<unsigned char> der(72);
    size_t len = der.size();
    secp256k1_ecdsa_signature_serialize_der(ctx(), der.data(), &len, &sig);
    der.resize(len);
    der.push_back(legacy::SIGHASH_ALL);
    return der;
}

/// The BIP341-tweaked keypair of `seed` (key path only) and its output key.
struct TapKey {
    secp256k1_keypair tweaked;
    std::vector<unsigned char> out32;
};

TapKey tap_key(uint8_t seed)
{
    const auto sk = seckey(seed);
    TapKey t;
    check(secp256k1_keypair_create(ctx(), &t.tweaked, sk.data()), "keypair");
    secp256k1_xonly_pubkey internal;
    check(secp256k1_keypair_xonly_pub(ctx(), &internal, nullptr, &t.tweaked), "xonly");
    std::vector<unsigned char> in32(32);
    secp256k1_xonly_pubkey_serialize(ctx(), in32.data(), &internal);
    const legacy::XOnlyPubKey xk{Span<const unsigned char>{in32.data(), in32.size()}};
    const legacy::uint256 tweak = xk.ComputeTapTweakHash(nullptr);
    check(secp256k1_keypair_xonly_tweak_add(ctx(), &t.tweaked, tweak.data()), "tweak");
    secp256k1_xonly_pubkey out;
    check(secp256k1_keypair_xonly_pub(ctx(), &out, nullptr, &t.tweaked), "output key");
    t.out32.resize(32);
    secp256k1_xonly_pubkey_serialize(ctx(), t.out32.data(), &out);
    return t;
}

CScript p2pkh_of(const std::vector<unsigned char>& pub)
{
    return CScript() << OP_DUP << OP_HASH160 << ToByteVector(legacy::Hash160(pub)) << OP_EQUALVERIFY << OP_CHECKSIG;
}

CScript script_of(Kind kind, uint8_t seed)
{
    switch (kind) {
    case Kind::p2pkh:
        return p2pkh_of(pubkey33(seed));
    case Kind::p2wpkh:
        return CScript() << OP_0 << ToByteVector(legacy::Hash160(pubkey33(seed)));
    case Kind::p2tr:
        return CScript() << OP_1 << tap_key(seed).out32;
    }
    return {};
}

/// BIP341 key-path signature hash (SIGHASH_DEFAULT) of input `n_in` over
/// every spent coin.
legacy::uint256 taproot_sighash(const CMutableTransaction& tx, unsigned int n_in, const std::vector<CTxOut>& coins)
{
    legacy::PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{coins}, /*force=*/true);
    legacy::ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    legacy::uint256 h;
    if (!legacy::SignatureHashSchnorr(h, execdata, tx, n_in, legacy::SIGHASH_DEFAULT, SigVersion::TAPROOT, txdata,
                                      legacy::MissingDataBehavior::FAIL))
        throw std::runtime_error("taproot sighash");
    return h;
}

legacy::uint256 other_message(legacy::uint256 h)
{
    *h.begin() ^= 0x01;
    return h;
}

} // namespace

std::vector<uint8_t> script_for(Kind kind, uint8_t seed)
{
    const CScript s = script_of(kind, seed);
    return {s.begin(), s.end()};
}

std::vector<uint8_t> signed_spend(const SpendSpec& spec)
{
    CMutableTransaction tx;
    tx.nVersion = spec.version;
    tx.nLockTime = 0;
    for (const Prevout& p : spec.prevouts) {
        CTxIn in;
        in.prevout = legacy::COutPoint{
            legacy::Txid::FromUint256(legacy::uint256{Span<const unsigned char>{p.txid.data(), p.txid.size()}}),
            p.index};
        in.nSequence = CTxIn::SEQUENCE_FINAL;
        tx.vin.push_back(in);
    }
    for (const Out& o : spec.outputs)
        tx.vout.emplace_back(o.value, script_of(o.kind, o.seed));

    const CScript spk = script_of(spec.kind, spec.seed);
    const auto pub = pubkey33(spec.seed);
    std::vector<CTxOut> coins(spec.prevouts.size(), CTxOut(spec.amount, spk));
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        const bool first = i == 0;
        const int64_t amount = (first && spec.signed_amount >= 0) ? spec.signed_amount : spec.amount;
        switch (spec.kind) {
        case Kind::p2pkh: {
            legacy::uint256 h = legacy::SignatureHash(spk, tx, i, legacy::SIGHASH_ALL, amount, SigVersion::BASE);
            if (first && spec.bad_signature)
                h = other_message(h);
            tx.vin[i].scriptSig = CScript() << ecdsa_sig(spec.seed, h) << pub;
            break;
        }
        case Kind::p2wpkh: {
            legacy::uint256 h =
                legacy::SignatureHash(p2pkh_of(pub), tx, i, legacy::SIGHASH_ALL, amount, SigVersion::WITNESS_V0);
            if (first && spec.bad_signature)
                h = other_message(h);
            tx.vin[i].scriptWitness.stack = {ecdsa_sig(spec.seed, h), pub};
            break;
        }
        case Kind::p2tr: {
            std::vector<CTxOut> signed_coins = coins;
            if (first && spec.signed_amount >= 0)
                signed_coins[0].nValue = spec.signed_amount;
            legacy::uint256 h = taproot_sighash(tx, i, signed_coins);
            if (first && spec.bad_signature)
                h = other_message(h);
            const TapKey k = tap_key(spec.seed);
            std::vector<unsigned char> sig(64);
            const unsigned char aux[32] = {0};
            check(secp256k1_schnorrsig_sign32(ctx(), sig.data(), h.data(), &k.tweaked, aux), "schnorr sign");
            tx.vin[i].scriptWitness.stack = {sig};
            break;
        }
        }
    }
    DataStream ss{};
    ss << legacy::TX_WITH_WITNESS(tx);
    return {reinterpret_cast<const uint8_t*>(ss.data()), reinterpret_cast<const uint8_t*>(ss.data()) + ss.size()};
}

} // namespace script_fixtures
