// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// E1 Phase-L — cryptographic verification of REAL (non-null) type-6 quorum
/// commitments, reusing Dash Core's own verify logic + BLS backend.
///
/// This is the piece the MineableCommitmentCache::set_bls_verify_fn seam
/// (dkg_commitments.hpp) was cut for. Without it no DKG-window slot can ever
/// be satisfied, so every DKG-window height fails closed to the dashd fallback
/// — c2pool does NOT take dashd's "mine the null commitment" arm (null-serving
/// a SUCCEEDED DKG diverged merkleRootQuorums at block 1520106; see
/// dkg_commitments.hpp HEIGHT COMPLETENESS). With it, a peer-relayed commitment
/// that PASSES dashcore's CFinalCommitment::Verify may be INCLUDED in the
/// template, so a mainnet DKG-window block carries the same REAL commitment
/// dashd's block carries.
///
/// REUSE-FIRST (operator mandate — vendor Dash Core, do not hand-roll):
///
///   * build_commitment_hash  == dashcore llmq/commitment.cpp BuildCommitmentHash
///     (the signed preimage; byte-exact, locked by a from-wire KAT).
///   * verify_final_commitment == dashcore CFinalCommitment::VerifySignatureAsync
///     (checkSigs path): membersSig = VerifySecureAggregated over the signers'
///     pubKeyOperator, quorumSig = VerifyInsecure against quorumPublicKey, both
///     over the commitment hash. Post-V19 BASIC scheme (the serve floor in
///     dkg_commitments.hpp guarantees post-V19).
///   * The BLS math is dashpay/bls-signatures ("dashbls", relic-backed,
///     Apache-2.0 — the SAME library dashd wraps in src/bls/bls.h) — linked
///     only when C2POOL_DASH_BLS is defined (see src/impl/dash/CMakeLists.txt).
///
/// FAIL-CLOSED (reward-critical embedded consensus): when the BLS backend is
/// not compiled in, OR the member operator key set cannot be sourced, OR any
/// size is wrong, OR the BLS verify FAILS, every entry point returns false and
/// the caller (MineableCommitmentCache::verified_for) yields nullopt → the
/// provider mines the always-valid NULL commitment (or falls back to dashd).
/// An unverified/forged relayed commitment is NEVER served.
///
/// WHY membersSig IS MANDATORY (not quorumSig alone): the commitment hash binds
/// quorumPublicKey, and quorumSig is a self-signature by that key — a malicious
/// peer can mint its own (sk, pk) and produce a valid quorumSig. Only membersSig
/// (an aggregate over the ACTUAL quorum members' operator keys, which the peer
/// does not control) proves authenticity. So Phase-L REQUIRES the real member
/// operator key set; without it we fail closed.

#include <impl/dash/coin/vendor/llmq_commitment.hpp>
#include <impl/dash/coin/vendor/opkey_conversions.hpp>

#include <core/uint256.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <vector>
#include <algorithm>

#include <impl/dash/coin/vendor/bls_mode_guard.hpp>   // one BLS mode per binary

#ifdef C2POOL_DASH_BLS
// Pulled ONLY under the BLS backend (which already links dashbls): the opkey
// scheme helpers below are inline so a BLS-OFF translation unit that includes
// this header (e.g. the fold/replay test targets, which do not link
// dash_bls_verify) resolves them via the byte-fallback path with no new link
// dependency — while the real crypto is exercised in every BLS-ON build.
#include <dashbls/bls.hpp>
#include <dashbls/schemes.hpp>
#include <dashbls/elements.hpp>
#endif

namespace dash {
namespace coin {
namespace vendor {

/// One quorum member's BLS operator public key, carrying the wire scheme the
/// key was serialized under. The SML (E3, CSimplifiedMNListEntry) records this
/// per entry via nVersion (VER_LEGACY_BLS == 1 → legacy, VER_BASIC_BLS == 2 →
/// basic), so production sourcing is UNAMBIGUOUS — unlike a bare RPC hex string
/// (a mixed quorum has keys valid under BOTH encodings; only the SML nVersion
/// disambiguates). legacy_scheme MUST reflect that flag.
struct MemberOperatorKey {
    std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE> pubKeyOperator{};
    bool legacy_scheme{false};
    /// The member's proRegTxHash — the identity dashd's PoSe pass punishes
    /// (specialtxman.cpp:159-174: PoSePunish(members[i]->proTxHash, ...)),
    /// index-aligned with the commitment's validMembers bitset exactly like
    /// the key. The BLS verify ignores it; sml_pose_fold.hpp consumes it.
    /// Null => not sourced (the PoSe pass then refuses, never guesses).
    uint256 proTxHash;
};

/// dashcore llmq/commitment.cpp BuildCommitmentHash (@ v23.1.x, verbatim
/// preimage): CHashWriter(SER_GETHASH) << llmqType << quorumHash
/// << DYNBITSET(validMembers) << quorumPublicKey << quorumVvecHash, then
/// SHA256d. No BLS dependency — usable + testable regardless of C2POOL_DASH_BLS.
uint256 build_commitment_hash(uint8_t llmq_type, const uint256& quorum_hash,
                              const std::vector<bool>& valid_members,
                              const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& quorum_public_key,
                              const uint256& quorum_vvec_hash);

/// True iff the dashbls backend is compiled in (C2POOL_DASH_BLS). When false,
/// verify_final_commitment / the produced verifier fn always return false and
/// the serve path fails closed — a build without BLS keeps the pre-Phase-L
/// posture exactly: every DKG-window height refuses and falls back to dashd
/// (it does NOT null-serve).
bool bls_backend_available();

/// Human-readable name of the linked BLS backend: "dashbls" for a real build,
/// "stub" for a fail-closed (BLS-dark) build. Defined in BOTH build modes (never
/// #ifdef-gated away) so identity surfaces (--version, /node_info, logs) can name
/// the backend regardless of C2POOL_DASH_BLS — the proof cannot vanish with the
/// crypto (issue #1671).
const char* bls_backend_name();

/// Verify one commitment's crypto EXACTLY as dashcore CFinalCommitment::Verify
/// (checkSigs) does, post-V19 basic scheme. `members` MUST be the full ordered
/// quorum member set (index-aligned with c.signers; members.size() ==
/// c.signers.size() == params.size). Returns true only when BOTH the aggregate
/// membersSig and the quorumSig verify. Fail-closed (false) on: backend absent,
/// size mismatch, empty signer set, or any BLS verify failure. Never throws.
bool verify_final_commitment(const CFinalCommitment& c,
                             const std::vector<MemberOperatorKey>& members);

/// Sources the ordered member operator key set for a (llmqType, quorumHash).
/// Returns std::nullopt when the set cannot be established with certainty
/// (member selection not resolvable, SML gap, historical base list unavailable)
/// — in which case the verifier fails closed. The keys MUST be index-aligned
/// with the commitment's signers/validMembers bitsets.
using MemberKeysProvider =
    std::function<std::optional<std::vector<MemberOperatorKey>>(
        uint8_t llmq_type, const uint256& quorum_hash)>;

/// Build the MineableCommitmentCache::BlsVerifyFn (std::function<bool(const
/// CFinalCommitment&)>) main_dash installs via set_bls_verify_fn. It sources
/// the member set via `provider`, then runs verify_final_commitment. When the
/// BLS backend is absent OR the provider yields nullopt, the returned fn is
/// fail-closed (always false). `provider` may be null (always fail closed).
std::function<bool(const CFinalCommitment&)>
make_commitment_bls_verifier(MemberKeysProvider provider);

// ── R3: governance-vote operator-key signature verify ───────────────────────
//
// Daemonless superblock serving (E-SUPERBLOCK) needs to VERIFY that a relayed
// TRIGGER funding vote was really signed by the voting masternode — else the
// GovernanceStore tally counts nothing (fail closed) and every superblock
// height falls back to dashd. This is the SINGLE-signature analogue of the
// aggregate quorum-commitment verify above: one sig, one operator key, no
// aggregation.
//
// Contract (dashcore CGovernanceVote::CheckSignature(const CBLSPublicKey&)):
//   CBLSSignature sig; sig.SetByteVector(vchSig, legacy);
//   sig.VerifyInsecure(pubKeyOperator, GetSignatureHash(), legacy);
// i.e. VerifyInsecure == scheme.Verify(pubKeyOperator_G1, digest_bytes,
// vchSig_G2). TRIGGER funding votes are signed by the MN's OPERATOR key (NOT
// the ECDSA voting key — that path is PROPOSAL-funding-only). `digest` is the
// govvote_signature_hash preimage (governance_object.hpp), i.e. dashcore
// GetSignatureHash(). `key_legacy_scheme` reflects the operator key's declared
// wire scheme (MNState nVersion: LEGACY_BLS => true, BASIC_BLS => false).
// IMPORTANT (pinned against a real from-wire testnet vote): the key's
// wire-encoding and the SIGNING scheme are INDEPENDENT — a LEGACY_BLS-registered
// MN keeps a legacy-encoded pubkey but post-V19 signs under the BASIC scheme
// (basic-encoded sig + basic DST). The implementation therefore varies the two
// axes independently (network sig-scheme BASIC-first for sig-encoding+DST; the
// key's declared scheme first for the pubkey encoding). A forged/tampered sig or
// wrong key verifies under NO combination — this only broadens which LEGITIMATE
// encodings are accepted, never what is cryptographically valid.
//
// FAIL-CLOSED (reward-critical): returns false when the BLS backend is absent,
// vch_sig is not 96 bytes, either point fails to deserialize, or the BLS verify
// fails — so an unverified vote is NEVER tallied. Never throws.
//
// `pubkey_scheme_fallback` = false (P-3): decode the key ONLY under
// `key_legacy_scheme`. Keys from the payee-projection store are canonical
// BASIC bytes; reading them under the other scheme can decode to -P, which
// would accept a vote signed with -sk that dashd rejects.
bool verify_govvote_operator_sig(
    const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& pubkey_operator,
    bool key_legacy_scheme,
    const uint256& digest,
    const std::vector<uint8_t>& vch_sig,
    bool pubkey_scheme_fallback = true);

// ── B.9: ProUpServTx / ProUpRevTx operator-signature verify ─────────────────
//
// dashd CheckProUpServTx / CheckProUpRevTx (evo/specialtxman.cpp @ v23.1.9):
//     CheckHashSig(*opt_ptx, dmn->pdmnState->pubKeyOperator.Get(), state)
//       => proTx.sig.VerifyInsecure(pubKey, ::SerializeHash(proTx))
// against the operator key of the masternode in the PRE-block list. Fail
// => bad-protx-sig, the whole block is invalid. The two axes, as dashd reads
// them:
//   * the 96-byte `sig` is DESERIALIZED per the payload version
//     (CBLSSignatureVersionWrapper, legacy iff nVersion == LegacyBLS) — the
//     stream path resets a sig that is only canonical under the OTHER scheme,
//     so there is no fallback: `sig_legacy` decodes, nothing else does;
//   * the verify runs under the network's scheme (bls_legacy_scheme, BASIC
//     since V19) — BasicSchemeMPL, like verify_govvote_operator_sig.
// The operator key is the stored key; its wire encoding follows the entry
// version (legacy iff nVersion < BasicBLS) with the other encoding as a
// fallback, exactly the govvote pubkey axis (dashd hands VerifyInsecure an
// already-decoded point; a forged sig verifies under no encoding).
// `sign_hash` is vendor::protx_operator_sign_hash(payload).
//
// FAIL-CLOSED: false when the BLS backend is absent, the key is null or fails
// to decode, the sig fails to decode, or the verify fails. Never throws.
bool verify_protx_operator_sig(
    const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& pubkey_operator,
    bool key_legacy_scheme,
    const uint256& sign_hash,
    const std::array<uint8_t, CFinalCommitment::BLS_SIG_SIZE>& sig,
    bool sig_legacy_scheme);

// ── ChainLock recovered-threshold-signature verify ──────────────────────────
//
// dashcore llmq::VerifyRecoveredSig's final step (src/llmq/quorumsman.cpp:749-751):
//     SignHash signHash{llmqType, quorum->qc->quorumHash, id, msgHash};
//     sig.VerifyInsecure(quorum->qc->quorumPublicKey, signHash.Get());
// and VerifyInsecure (src/bls/bls.cpp:294-310) is
//     Scheme(legacy)->Verify(pubKey.impl, bls::Bytes(hash.begin(), 32), impl)
// i.e. the 32 sign-hash bytes are the MESSAGE handed to the scheme, which
// applies its own hash-to-curve — do NOT pre-hash them again here.
//
// SCHEME IS HARD-PINNED TO BASIC (fLegacy=false), for BOTH the 96-byte
// signature wire decode and the verify DST, and for the 48-byte G1 quorum
// public key. dashcore flips bls::bls_legacy_scheme to false at V19 activation
// (src/evo/specialtxman.cpp) and every live ChainLock we can act on is
// post-V19. Unlike the govvote path there is NO pubkey-encoding fallback: the
// quorumPublicKey reaches us from a mnlistdiff-sourced CFinalCommitment whose
// wire encoding is basic post-V19, and a legacy retry here would only ever
// broaden what we accept on a consensus-critical adoption.
//
// The caller (chainlock_verify.hpp) is responsible for having selected the
// CORRECT signing quorum — this function only answers "did THIS key sign THIS
// hash". Passing the wrong quorum's key yields false (fail closed).
//
// FAIL-CLOSED: returns false when the BLS backend is absent, either point
// fails to deserialize, or the verify fails. Never throws.
bool verify_chainlock_sig(
    const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& quorum_public_key,
    const uint256& sign_hash,
    const std::array<uint8_t, CFinalCommitment::BLS_SIG_SIZE>& sig);


// Scheme-FAITHFUL operator-pubkey point equality — the 1:1 port of dashd's
// operator-key reset gate compare (specialtxman.cpp:388
// `newState->pubKeyOperator != opt_proTx->pubKeyOperator`, a CBLSPublicKey
// operator== / bls.h:512 POINT compare). Each side is decoded under EXACTLY
// its declared scheme with NO fallback to the other scheme: `a` under
// a_legacy, `b` under b_legacy. Returns true iff BOTH decode (validly) under
// their declared scheme AND encode the SAME underlying G1 point.
//
// WHY (h=1874081 divergence): the DML store canonicalizes every operator key to
// BASIC (opkey_to_basic), so the STORED side is basic (a_legacy=false). A
// ProUpRegTx serializes its operator key in the scheme its payload nVersion
// dictates (legacy iff nVersion < BASIC_BLS, providertx.h:221), so the WIRE side
// MUST be decoded under that scheme. When a v1 (legacy) wire key is BYTE-IDENTICAL
// to a stored basic key but is a DIFFERENT point, dashd resets — a dual-scheme
// intersection read of the wire under BASIC would find the stored point and
// falsely report "same" (no reset). This helper reads the wire ONLY under its
// declared scheme so the points differ and the reset fires, exactly as dashd
// does. Fail-closed (NOT-EQUAL) when either side fails to decode under its
// declared scheme. Without a BLS backend, falls back to byte-equality only when
// the declared schemes match.
//
// Defined inline (not in bls_verify.cpp) so a BLS-OFF test target that folds a
// TU which ODR-uses these (the fold/replay suite computes SML roots via
// to_sml_entry → opkey_for_leaf) links via the fallback path without pulling
// dash_bls_verify.
inline bool opkey_point_eq(const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& a, bool a_legacy,
                           const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& b, bool b_legacy)
{
#ifndef C2POOL_DASH_BLS
    // No BLS backend: bytes are only comparable as points when serialized under
    // the SAME scheme; differing schemes are unresolvable → conservatively false.
    return a_legacy == b_legacy && a == b;
#else
    bls::G1Element pa, pb;
    try {
        // DECLARED scheme only — a v1 wire key read under basic would decode to a
        // DIFFERENT point and mask a real key change (the h=1874081 bug).
        pa = bls::G1Element::FromBytes(bls::Bytes(a.data(), a.size()), a_legacy);
        pb = bls::G1Element::FromBytes(bls::Bytes(b.data(), b.size()), b_legacy);
    } catch (...) {
        return false;   // either side undecodable under its declared scheme
    }
    if (!pa.IsValid() || !pb.IsValid()) return false;
    return pa == pb;    // G1Element::operator== — scheme-insensitive point compare
#endif
}


// --- opkey scheme normalization (dashd stores a POINT and serializes per the
// entry nVersion; we store raw bytes, so we must convert explicitly). A same
// G1 point encodes differently under the LEGACY (pre-v19) and BASIC (v19+)
// schemes; a basic key even mis-parses under legacy to a DIFFERENT valid point.
// We canonicalize every STORED opkey to BASIC (opkey_to_basic) so the store is
// scheme-unambiguous, then emit each SML leaf in the scheme its nVersion dictates
// (opkey_for_leaf: legacy iff nVersion < BASIC_BLS). Both no-op the a==b path and
// fall back to the input on decode failure. Both remember what they converted
// (opkey_conversions.hpp); the _compute functions are the conversions themselves.
inline std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>
opkey_to_basic_compute(const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& wire, bool wire_legacy)
{
#ifndef C2POOL_DASH_BLS
    (void)wire_legacy;
    return wire;
#else
    const bls::Bytes bb(wire.data(), wire.size());
    // Decode with the declared wire scheme first (a v1 tx carries legacy, a v2 tx
    // basic); fall back to the other scheme, then to the raw bytes.
    for (bool legacy : { wire_legacy, !wire_legacy }) {
        try {
            bls::G1Element e = bls::G1Element::FromBytes(bb, legacy);
            if (e.IsValid()) {
                const std::vector<uint8_t> v = e.Serialize(false); // basic
                std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE> out{};
                std::copy_n(v.begin(), std::min(v.size(), out.size()), out.begin());
                return out;
            }
        } catch (...) { /* try the other scheme */ }
    }
    return wire;
#endif
}

inline std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>
opkey_to_basic(const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& wire, bool wire_legacy)
{
#ifndef C2POOL_DASH_BLS
    return opkey_to_basic_compute(wire, wire_legacy);   // nothing to convert
#else
    using Kind = OpkeyConversions::Kind;
    return OpkeyConversions::instance().get(
        wire_legacy ? Kind::BasicFromLegacy : Kind::BasicFromBasic, wire,
        [wire_legacy](const auto& k) { return opkey_to_basic_compute(k, wire_legacy); });
#endif
}

inline std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>
opkey_for_leaf_compute(const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& stored_basic, bool want_legacy)
{
#ifndef C2POOL_DASH_BLS
    (void)want_legacy;
    return stored_basic;
#else
    const bls::Bytes bb(stored_basic.data(), stored_basic.size());
    // The store is canonical BASIC; decode basic first, fall back to legacy, then raw.
    for (bool legacy : { false, true }) {
        try {
            bls::G1Element e = bls::G1Element::FromBytes(bb, legacy);
            if (e.IsValid()) {
                const std::vector<uint8_t> v = e.Serialize(want_legacy);
                std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE> out{};
                std::copy_n(v.begin(), std::min(v.size(), out.size()), out.begin());
                return out;
            }
        } catch (...) { /* try the other scheme */ }
    }
    return stored_basic;
#endif
}

inline std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>
opkey_for_leaf(const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& stored_basic, bool want_legacy)
{
#ifndef C2POOL_DASH_BLS
    return opkey_for_leaf_compute(stored_basic, want_legacy);   // nothing to convert
#else
    using Kind = OpkeyConversions::Kind;
    return OpkeyConversions::instance().get(
        want_legacy ? Kind::LeafLegacy : Kind::LeafBasic, stored_basic,
        [want_legacy](const auto& k) { return opkey_for_leaf_compute(k, want_legacy); });
#endif
}

// CBLSLazyWrapper<CBLSPublicKey>::Get().IsValid() as Dash Core v24 evaluates it
// for an operator key read under the payload's scheme (bls/bls.h SetBytes +
// CheckMalleable): the bytes are not all zero, decode to a valid G1 point under
// EXACTLY the declared scheme, and that point re-serializes under the same
// scheme to the same bytes (a non-canonical encoding is "malleable" and
// invalid). The ProTx checks (protx_check.hpp) answer bad-protx-key-null when
// this is false. FAIL-CLOSED: false without the BLS backend.
inline bool opkey_valid_canonical(const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& wire,
                                  bool legacy)
{
    bool all_zero = true;
    for (uint8_t b : wire) if (b != 0) { all_zero = false; break; }
    if (all_zero) return false;
#ifndef C2POOL_DASH_BLS
    (void)legacy;
    return false;
#else
    try {
        bls::G1Element e = bls::G1Element::FromBytes(bls::Bytes(wire.data(), wire.size()), legacy);
        if (!e.IsValid()) return false;
        const std::vector<uint8_t> back = e.Serialize(legacy);
        return back.size() == wire.size() && std::equal(back.begin(), back.end(), wire.begin());
    } catch (...) {
        return false;
    }
#endif
}

// CBLSSignature unserialization under the payload's scheme (bls/bls.h
// Unserialize: SetBytes then CheckMalleable, which throws "malleable BLS
// object" so GetTxPayload fails with bad-protx-payload): all-zero bytes are
// the null signature and parse; anything else must decode under EXACTLY the
// declared scheme and re-serialize to the same bytes. FAIL-CLOSED: false
// without the BLS backend (unless all zero).
inline bool blssig_parses_canonical(const std::array<uint8_t, CFinalCommitment::BLS_SIG_SIZE>& wire,
                                    bool legacy)
{
    bool all_zero = true;
    for (uint8_t b : wire) if (b != 0) { all_zero = false; break; }
    if (all_zero) return true;
#ifndef C2POOL_DASH_BLS
    (void)legacy;
    return false;
#else
    try {
        bls::G2Element e = bls::G2Element::FromBytes(bls::Bytes(wire.data(), wire.size()), legacy);
        const std::vector<uint8_t> back = e.Serialize(legacy);
        return back.size() == wire.size() && std::equal(back.begin(), back.end(), wire.begin());
    } catch (...) {
        return false;
    }
#endif
}

// dashd keys its masternode unique-property map (and the mempool's
// mapProTxBlsPubKeyHashes) by the operator key's BYTES under the scheme its
// holder read it with — legacy iff the holder's nVersion < BasicBLS
// (CBLSLazyWrapper::Serialize / GetHash, bls/bls.h) — never by point. For a
// LEGACY holder whose key we store as canonical basic B(P), "the holder's
// bytes equal `wire`" is L(P) == wire, i.e. `wire` is the CANONICAL legacy
// encoding of P. This returns B(P) for that P — the basic bytes of the point
// `wire` canonically encodes under the LEGACY scheme — so a store compare
// replaces one opkey_for_leaf per holder with one decode per ProTx. nullopt
// when `wire` is not a canonical legacy encoding (no legacy holder can then
// match). Without the BLS backend the store holds the raw bytes, so this is
// the identity.
inline std::optional<std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>>
opkey_legacy_wire_to_basic(const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& wire)
{
#ifndef C2POOL_DASH_BLS
    return wire;
#else
    try {
        bls::G1Element e = bls::G1Element::FromBytes(
            bls::Bytes(wire.data(), wire.size()), /*fLegacy=*/true);
        if (!e.IsValid()) return std::nullopt;
        const std::vector<uint8_t> legacy = e.Serialize(/*fLegacy=*/true);
        if (legacy.size() != wire.size()
            || !std::equal(legacy.begin(), legacy.end(), wire.begin()))
            return std::nullopt;   // decodes, but not the canonical legacy bytes
        const std::vector<uint8_t> basic = e.Serialize(/*fLegacy=*/false);
        std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE> out{};
        std::copy_n(basic.begin(), std::min(basic.size(), out.size()), out.begin());
        return out;
    } catch (...) {
        return std::nullopt;
    }
#endif
}

// --- ingest canonicalization (P-3) -----------------------------------------
// The payee projection's store holds every operator key as canonical BASIC
// bytes, the only form in which a byte compare IS a point compare: legacy
// and basic encodings of G1 points overlap (L(P) can be byte-for-byte B(-P),
// and B(P) read as legacy can decode to -P), so a store that mixes them
// cannot tell a rotation to the negated key from "unchanged". Every source
// that prints a key in the entry's OWN scheme -- dashd `protx list` JSON and
// the checkpoint rows -- goes through this at ingest: legacy for a v1 entry,
// basic otherwise. Strict, no fallback: a v1 key must be the canonical
// legacy encoding of a valid point, else nullopt (the caller refuses the
// seed). All-zero (a null key, e.g. after a revocation) stays null. Without
// the BLS backend the bytes are kept as they are: the stub build keeps
// master's behaviour, behind its startup gate (main_dash refuses the
// daemonless posture without --allow-stub-bls).
inline std::optional<std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>>
opkey_canonical_from_own_scheme(const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& key,
                                uint16_t entry_version)
{
    bool zero = true;
    for (uint8_t b : key) if (b != 0) { zero = false; break; }
    if (zero || entry_version >= 2) return key;   // dashd prints v2+ keys in basic
    return opkey_legacy_wire_to_basic(key);
}

/// True for null bytes or the canonical BASIC encoding of a valid point --
/// the only forms the projection store holds. Without the BLS backend the
/// bytes cannot be checked and pass.
inline bool opkey_is_canonical_basic_or_null(const std::array<uint8_t, CFinalCommitment::BLS_PUBKEY_SIZE>& key)
{
    bool zero = true;
    for (uint8_t b : key) if (b != 0) { zero = false; break; }
    if (zero) return true;
#ifndef C2POOL_DASH_BLS
    return true;
#else
    try {
        const bls::G1Element e = bls::G1Element::FromBytes(bls::Bytes(key.data(), key.size()), /*fLegacy=*/false);
        if (!e.IsValid()) return false;
        const std::vector<uint8_t> v = e.Serialize(/*fLegacy=*/false);
        return v.size() == key.size() && std::equal(v.begin(), v.end(), key.begin());
    } catch (...) {
        return false;
    }
#endif
}

} // namespace vendor
} // namespace coin
} // namespace dash
