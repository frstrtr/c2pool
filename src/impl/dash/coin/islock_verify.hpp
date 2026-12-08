// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Live-path deterministic-InstantSend-lock (isdlock, DIP-0022) verification —
/// the gate an isdlock MUST pass before its outpoints may enter
/// Mempool::add_islock and arm the G4 conflict-tx-lock selection guard.
///
/// WHY THIS EXISTS. Mempool::add_islock + the G4 selection guard shipped in
/// #1110 fully inert: nothing called them, because nothing acquired islocks.
/// This header is the missing verify half of the acquire->verify->use leg,
/// mirroring the #1071 ChainLock port (chainlock_verify.hpp). Adopting an
/// isdlock UNVERIFIED would let an arbitrary peer evict arbitrary mempool txs
/// from our served templates (add_islock evicts conflicts immediately and the
/// G4 guard excludes their outpoints from selection) — fee loss on demand.
/// Refusal fails CLOSED to the behaviour without this lane (the unverified
/// relay lane's map, unchanged selection). It is not free: dashd rejects a
/// block carrying a tx that conflicts with a known islock unless that block
/// is already ChainLocked (v24.0.2 validation.cpp:2811-2829), and only a
/// VERIFIED lock may drive the emit-gate refusal and the forced work refresh
/// that keep such a tx out of a template served before the lock arrived (N2,
/// Mempool::add_verified_islock).
///
/// REUSE-FIRST (operator mandate — mirror Dash Core, do not invent). Every
/// step is dashcore v23.1.7, cited at the line it came from, cross-checked
/// against the local checkout at tmp/dashd-src:
///
///   requestId = SerializeHash("islock"sv || inputs)
///               -- src/instantsend/lock.cpp:15-24 (GetRequestId,
///                  ISLOCK_REQUESTID_PREFIX at :15). The string_view
///                  serializes as CompactSize(6) + "islock"; inputs as
///                  CompactSize(n) + n x COutPoint (32B txid + 4B LE index).
///
///   signHeight: the isdlock's cycleHash names the DKG cycle-start block of
///               the signing quorum's cycle. dashd derives
///               nSignHeight = cycleHeight + dkgInterval - 1 when that cycle
///               is old enough, else tip (src/instantsend/
///               net_instantsend.cpp:106-118), purely so that ScanQuorums
///               snaps BACK to cycleHash's own mining window. We key the
///               candidate set on cycleHash directly (below), which is the
///               same selection whenever the cycle's commitments were mined —
///               and a fail-closed refusal when they were not.
///
///   quorum    = SelectQuorumForSigning(...), ROTATED branch
///               -- src/llmq/quorumsman.cpp:676-717. THE DIVERGENCE FROM THE
///                  #1071 PORT: llmqTypeDIP0024InstantSend is LLMQ_60_75
///                  (type 5, useRotation=true, signingActiveQuorumCount=32,
///                  dkgInterval=288 — src/llmq/params.h llmq_60_75), so
///                  selection is NOT the score-sort chainlock_verify.hpp:241
///                  implements. The rotated arm (quorumsman.cpp:694-717):
///                    n      = log2(signingActiveQuorumCount)         // = 5
///                    b      = requestId.GetUint64(3)   // last 8 bytes, LE
///                    signer = ((1 << n) - 1) & (b >> (64 - n - 1))   // >>58
///                    quorum = the scan-set entry with quorumIndex == signer
///                  ported VERBATIM below, including the (64 - n - 1) shift
///                  (which discards the top bit) — do NOT "fix" it.
///
///   scan set  : dashd's rotated ScanQuorums returns the last mined
///               commitment per quorumIndex until the snapped store block
///               (quorums.cpp ScanQuorums + blockprocessor.cpp
///               GetMinedCommitmentsIndexedUntilBlock) — for a healthy cycle,
///               exactly the 32 quorums whose commitments were mined in
///               cycleHash's own mining window. Rotated commitments satisfy
///               baseHeight % dkgInterval == quorumIndex (commitment.cpp:52),
///               i.e. baseHeight == cycleHeight + quorumIndex; we take the
///               qmgr's active type-5 entries and keep exactly those whose
///               base block sits at cycleHeight + quorumIndex. A cycle where
///               some index's DKG failed makes dashd fall back to the
///               previous cycle's commitment for that index; we cannot see
///               "mined until" from the active set, so that case selects
///               nothing (QuorumNotHeld, see select_rotated_quorum) instead
///               of guessing.
///
///   signHash  = SHA256d(u8(llmqType) || quorumHash || requestId || txid)
///               -- llmq::SignHash (src/llmq/signhash.h), msgHash is the
///                  isdlock's txid (net_instantsend.cpp:128). REUSED verbatim
///                  from chainlock_verify.hpp build_sign_hash.
///
///   verify    = sig.VerifyInsecure(quorum.quorumPublicKey, signHash)
///               -- same vendor call as ChainLocks
///                  (vendor/bls_verify.cpp verify_chainlock_sig, legacy/basic
///                  scheme fallback).
///
/// FAIL-CLOSED. Every entry point returns false / nullopt when anything is
/// uncertain: unknown cycleHash, cycle not at a dkgInterval boundary, no
/// candidate at the designated quorumIndex, out-of-range signer. Only a
/// signature that verifies against the designated quorum adopts a lock.
/// classify_islock (below) tells the refusals apart: a lock that fails Dash
/// Core's pre-signature checks (Invalid) or a signature that fails against a
/// quorum we hold (BadSignature) is revoked; a lock that passes those checks
/// but names a quorum we do not hold (QuorumNotHeld) keeps only its relay-lane
/// outpoint exclusion (Mempool::keep_unverifiable_islock).

#include <impl/dash/coin/chainlock_verify.hpp>   // sha256d_of, build_sign_hash, QuorumCandidate
#include <impl/dash/coin/dkg_commitments.hpp>    // LlmqParamsView, kLlmq60_75, LlmqNetwork
#include <type_traits>

#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace dash {
namespace coin {
namespace islock {

/// One candidate signing quorum for the rotated (DIP-24) lane: the base block
/// (whose hash IS the quorumHash), that block's height, the commitment's
/// quorumIndex, and the aggregate quorum public key.
struct RotatedQuorumCandidate {
    uint256                                                        quorum_hash;
    uint32_t                                                       base_height{0};
    uint16_t                                                       quorum_index{0};
    std::array<uint8_t, vendor::CFinalCommitment::BLS_PUBKEY_SIZE> quorum_public_key{};
};

/// dashcore instantsend::InstantSendLock::GetRequestId
/// (src/instantsend/lock.cpp:18-24). Preimage: CompactSize(6) || "islock" ||
/// CompactSize(n) || n x (32B txid || u32LE index), then SHA256d.
inline uint256
gen_islock_request_id(const std::vector<std::pair<uint256, uint32_t>>& inputs)
{
    static constexpr std::string_view kPrefix{"islock"};
    ::PackStream s;
    WriteCompactSize(s, kPrefix.size());
    s.write(std::as_bytes(std::span{kPrefix.data(), kPrefix.size()}));
    WriteCompactSize(s, inputs.size());
    for (const auto& in : inputs) {
        s << in.first;      // txid (raw 32 bytes)
        s << in.second;     // index (uint32, little-endian)
    }
    return chainlock::sha256d_of(s);
}

/// The rotated signer-index derivation, dashcore SelectQuorumForSigning
/// rotated arm (src/llmq/quorumsman.cpp:699-704), ported VERBATIM:
///   n      = log2(signingActiveQuorumCount)
///   b      = selectionHash.GetUint64(3)          // bytes 24..31, LE
///   signer = ((1 << n) - 1) & (b >> (64 - n - 1))
/// For LLMQ_60_75 (count 32): n = 5, shift 58, mask 0x1f — bits 58..62 of the
/// last-64-bit word; the top bit is DISCARDED by upstream's own (64 - n - 1).
/// Keep the quirk: "fixing" it selects different quorums than dashd.
inline uint64_t rotated_signer_index(const LlmqParamsView& p,
                                     const uint256& selection_hash)
{
    int n = 0;
    while ((1u << (n + 1)) <= p.signing_active_quorum_count) ++n;  // floor(log2)
    const uint64_t b = selection_hash.GetUint64(3);
    return ((1ull << n) - 1) & (b >> (64 - n - 1));
}

/// Select the rotated quorum that must have signed an isdlock: among the
/// candidates belonging to cycle `cycle_height` (base_height ==
/// cycle_height + quorum_index, the rotated-commitment invariant
/// dashcore/src/llmq/commitment.cpp:52 enforces), the one whose quorumIndex
/// equals the requestId-derived signer index. Fail-closed nullopt on: params
/// not rotated, cycle not at a dkgInterval boundary, signer index outside the
/// signing set (upstream's `signer > quorums.size()` guard, quorumsman.cpp:706,
/// taken against the full list), or no candidate at that index.
inline std::optional<RotatedQuorumCandidate>
select_rotated_quorum(const LlmqParamsView& p,
                      const std::vector<RotatedQuorumCandidate>& candidates,
                      uint32_t cycle_height, const uint256& request_id)
{
    if (!p.use_rotation || p.dkg_interval == 0) return std::nullopt;
    if (cycle_height % p.dkg_interval != 0) return std::nullopt;   // not a cycle base

    // The cycle's own quorums: base block at cycleHeight + quorumIndex.
    std::vector<const RotatedQuorumCandidate*> cycle_set;
    cycle_set.reserve(p.signing_active_quorum_count);
    for (const auto& c : candidates) {
        if (c.quorum_index >= p.signing_active_quorum_count) continue;
        if (static_cast<uint64_t>(c.base_height)
                != static_cast<uint64_t>(cycle_height) + c.quorum_index) continue;
        cycle_set.push_back(&c);
    }
    if (cycle_set.empty()) return std::nullopt;

    const uint64_t signer = rotated_signer_index(p, request_id);
    // Upstream's `signer > quorums.size()` guard (quorumsman.cpp:706-708) is
    // taken against the FULL signing list (signingActiveQuorumCount entries),
    // where it never fires. Our cycle_set is a filtered subset (only the
    // candidates we hold), so comparing against its size would refuse a valid
    // index whenever some of the cycle's quorums are missing (e.g. a failed
    // DKG leaves one index on the previous cycle). Compare against the full
    // count; the loop below decides membership.
    if (signer >= p.signing_active_quorum_count) return std::nullopt;
    // A cycle without a quorum at the designated index selects nothing here,
    // so classify_islock answers QuorumNotHeld for such a lock (its relay-lane
    // outpoint exclusion is kept, nothing else). Dash Core instead takes the
    // last commitment mined for that index before the cycle: ScanQuorums'
    // rotated arm (llmq/quorumsman.cpp:260-265@v24.0.5) ->
    // GetMinedCommitmentsIndexedUntilBlock -> GetLastMinedCommitmentsPerQuorum
    // IndexUntilBlock -> GetLastMinedCommitmentsByQuorumIndexUntilBlock
    // (llmq/blockprocessor.cpp:808-826, :791-806, :743-789@v24.0.5). That
    // fallback is a separate parity item (#118).
    for (const auto* c : cycle_set)
        if (static_cast<uint64_t>(c->quorum_index) == signer) return *c;
    return std::nullopt;
}

/// The full pre-BLS half of dashd's isdlock verification: from the lock's
/// inputs + txid + cycle base height, pick the rotated quorum that must have
/// signed it and build the sign hash its recovered threshold signature has to
/// verify against. Returns nullopt (fail closed) when no quorum is selectable.
struct IslockSignTarget {
    RotatedQuorumCandidate quorum;
    uint256                request_id;
    uint256                sign_hash;
};

inline std::optional<IslockSignTarget>
build_islock_sign_target(const LlmqParamsView& p,
                         const std::vector<RotatedQuorumCandidate>& candidates,
                         uint32_t cycle_height,
                         const std::vector<std::pair<uint256, uint32_t>>& inputs,
                         const uint256& txid)
{
    if (inputs.empty() || txid.IsNull()) return std::nullopt;
    const uint256 request_id = gen_islock_request_id(inputs);
    auto q = select_rotated_quorum(p, candidates, cycle_height, request_id);
    if (!q) return std::nullopt;

    IslockSignTarget t;
    t.quorum     = *q;
    t.request_id = request_id;
    // msgHash is the isdlock's txid (net_instantsend.cpp:128); the hash
    // construction is llmq::SignHash, identical to the ChainLock one.
    t.sign_hash  = chainlock::build_sign_hash(p.type, q->quorum_hash,
                                              request_id, txid);
    return t;
}

/// Which quorum set verified an isdlock (None = not verified).
enum class IslockVerifyPass : uint8_t { None = 0, Active = 1, Previous = 2 };

/// What the verifier decided about one isdlock; CoinStateMaintainer::
/// on_new_isdlock acts on it.
///   * Verified      the designated quorum's signature verifies: adopted.
///   * BadSignature  a quorum we hold was selected (either pass) and the
///                   signature does not verify against it: refused, the relay
///                   lane's effects revoked.
///   * QuorumNotHeld the lock passes every check Dash Core runs before
///                   signature work (islock_passes_prechecks), and no quorum we
///                   hold can be selected for it: an older cycle, the previous
///                   cycle while the retained set is empty or has aged out, a
///                   designated index missing from the set. The relay lane's
///                   outpoint exclusion is kept; nothing else.
///   * Invalid       fails one of those pre-signature checks: refused, the
///                   relay lane's effects revoked.
enum class IslockVerifyResult : uint8_t {
    Verified      = 0,
    BadSignature  = 1,
    QuorumNotHeld = 2,
    Invalid       = 3,
};

struct IslockVerifyOutcome {
    IslockVerifyResult result{IslockVerifyResult::Invalid};
    IslockVerifyPass   pass{IslockVerifyPass::None};
};

/// Dash Core InstantSendLock::MAX_INPUTS = MaxBlockSize() / 41
/// (instantsend/lock.h:31@v24.0.5), MaxBlockSize() = 2,000,000 with DIP0001
/// active; the same bound as p2p::MAX_ISDLOCK_INPUTS (decode).
inline constexpr size_t kIslockMaxInputs = 2'000'000 / 41;

/// The checks Dash Core runs on an isdlock before any signature work
/// (NetInstantSend::ProcessMessage, instantsend/net_instantsend.cpp:238-288
/// @v24.0.5), in its order:
///   * more than MAX_INPUTS inputs (:250-256);
///   * TriviallyValid (:260 -> :64-72; instantsend/lock.cpp:30-39): a non-null
///     txid, at least one input, at most MAX_INPUTS, no input twice;
///   * cycleHash names a block Core knows (:267-272, ResolveCycleHeight
///     :74-87, LookupBlockIndex). `cycle_height` is that block's height in our
///     header chain, nullopt when the header chain does not hold it;
///   * that height is on a dkgInterval boundary of the InstantSend LLMQ
///     (:274-279, ValidateDeterministicCycleHeight :89-101).
/// The version byte is checked by the isdlock handler before either lane.
inline bool islock_passes_prechecks(const LlmqParamsView& p,
                                    const std::vector<std::pair<uint256, uint32_t>>& inputs,
                                    const uint256& txid,
                                    std::optional<uint32_t> cycle_height)
{
    if (txid.IsNull() || inputs.empty() || inputs.size() > kIslockMaxInputs) return false;
    if (inputs.size() > 1) {
        std::vector<std::pair<uint256, uint32_t>> sorted(inputs);
        std::sort(sorted.begin(), sorted.end());
        if (std::adjacent_find(sorted.begin(), sorted.end()) != sorted.end()) return false;
    }
    if (!cycle_height) return false;
    if (!p.use_rotation || p.dkg_interval == 0) return false;
    return *cycle_height % p.dkg_interval == 0;
}

/// How long a retired rotated quorum stays usable as a candidate: its base
/// block may be at most this far below the tip. A cycle's quorums sit at
/// cycleHeight + quorumIndex and retire about one dkgInterval later (at the
/// next rotation diff); they are needed only for the few blocks after that,
/// while the network still signs at tip - SIGN_HEIGHT_OFFSET. Two intervals
/// plus a 64-block margin covers that with room to spare.
inline uint32_t previous_cycle_max_age(const LlmqParamsView& p)
{
    return 2u * p.dkg_interval + 64u;
}

/// A lock names its signing quorum's own cycle (cycleHash). Signers pick the
/// quorum at tip - SIGN_HEIGHT_OFFSET, so for a few blocks after a rotation
/// they still sign with the previous cycle, and Dash Core verifies such a lock
/// against the cycle it names (v24.0.2 net_instantsend.cpp:136-145: an old
/// cycle is resolved at cycleHeight + dkgInterval - 1). Our active set drops
/// that cycle at the rotation diff, so a verifier with only the active set
/// refused every one of those locks (mainnet 11-20: the 8 blocks after each
/// rotation, ~224 refusals per node per cycle).
///
/// Pass 1 selects among `active` (the current rotated quorums); only if that
/// fails, pass 2 selects among the retained ones `previous()` returns
/// (QuorumManager::retired_entries, collected lazily), ignoring any whose base
/// block is more than previous_cycle_max_age() below `tip_height`. Selection
/// is keyed on the lock's own cycle (base_height == cycle_height +
/// quorumIndex) and the two sets hold different quorums, so a lock selects a
/// quorum for at most one BLS verification in practice. This is NOT Dash
/// Core's second pass (signOffset = dkgInterval, which re-checks against the
/// cycle before the named one); it widens the candidate pool of Core's first
/// pass to quorums we no longer hold as active. `verify(pubkey, sign_hash)` is
/// the BLS check.
///
/// The outcome is Verified (with its pass), BadSignature when a quorum was
/// selected in either pass and no selected quorum verifies the signature, or
/// QuorumNotHeld when neither pass selects a quorum. No pre-signature checks
/// here (classify_islock runs them first).
template <typename ActiveFn, typename PreviousFn, typename VerifyFn>
    requires std::is_invocable_v<ActiveFn&> && std::is_invocable_v<PreviousFn&>
IslockVerifyOutcome
select_and_verify_islock(const LlmqParamsView& p, ActiveFn&& active, PreviousFn&& previous,
                         uint32_t tip_height, uint32_t cycle_height,
                         const std::vector<std::pair<uint256, uint32_t>>& inputs,
                         const uint256& txid, VerifyFn&& verify)
{
    bool selected = false;
    if (auto t = build_islock_sign_target(p, active(), cycle_height, inputs, txid)) {
        selected = true;
        if (verify(t->quorum.quorum_public_key, t->sign_hash))
            return {IslockVerifyResult::Verified, IslockVerifyPass::Active};
    }

    const std::vector<RotatedQuorumCandidate> retained = previous();
    std::vector<RotatedQuorumCandidate> recent;
    recent.reserve(retained.size());
    const uint32_t max_age = previous_cycle_max_age(p);
    for (const auto& c : retained)
        if (c.base_height <= tip_height && tip_height - c.base_height <= max_age)
            recent.push_back(c);
    if (auto t = build_islock_sign_target(p, recent, cycle_height, inputs, txid)) {
        selected = true;
        if (verify(t->quorum.quorum_public_key, t->sign_hash))
            return {IslockVerifyResult::Verified, IslockVerifyPass::Previous};
    }
    return {selected ? IslockVerifyResult::BadSignature : IslockVerifyResult::QuorumNotHeld,
            IslockVerifyPass::None};
}

template <typename PreviousFn, typename VerifyFn>
    requires std::is_invocable_v<PreviousFn&>
IslockVerifyPass
verify_islock_two_pass(const LlmqParamsView& p,
                       const std::vector<RotatedQuorumCandidate>& active,
                       PreviousFn&& previous,
                       uint32_t tip_height, uint32_t cycle_height,
                       const std::vector<std::pair<uint256, uint32_t>>& inputs,
                       const uint256& txid, VerifyFn&& verify)
{
    return select_and_verify_islock(p, [&active]() -> const std::vector<RotatedQuorumCandidate>& {
                                        return active;
                                    },
                                    std::forward<PreviousFn>(previous), tip_height, cycle_height,
                                    inputs, txid, std::forward<VerifyFn>(verify))
        .pass;
}

/// The verifier's full decision on one isdlock: Dash Core's pre-signature
/// checks first (islock_passes_prechecks; a failure is Invalid), then the
/// two-pass selection and BLS check (select_and_verify_islock). The rule that
/// separates the two refusals: BadSignature needs a quorum we hold to have
/// been selected for the lock; QuorumNotHeld is only ever the answer when no
/// quorum we hold could be selected. `active` and `previous` return the
/// candidate sets and run only for a lock that passes the checks.
template <typename ActiveFn, typename PreviousFn, typename VerifyFn>
    requires std::is_invocable_v<ActiveFn&> && std::is_invocable_v<PreviousFn&>
IslockVerifyOutcome
classify_islock(const LlmqParamsView& p, ActiveFn&& active, PreviousFn&& previous,
                uint32_t tip_height, std::optional<uint32_t> cycle_height,
                const std::vector<std::pair<uint256, uint32_t>>& inputs,
                const uint256& txid, VerifyFn&& verify)
{
    if (!islock_passes_prechecks(p, inputs, txid, cycle_height)) return {};   // Invalid
    return select_and_verify_islock(p, std::forward<ActiveFn>(active),
                                    std::forward<PreviousFn>(previous), tip_height,
                                    *cycle_height, inputs, txid, std::forward<VerifyFn>(verify));
}

/// Convenience overload: both candidate sets as ready vectors.
template <typename VerifyFn>
IslockVerifyOutcome
classify_islock(const LlmqParamsView& p,
                const std::vector<RotatedQuorumCandidate>& active,
                const std::vector<RotatedQuorumCandidate>& previous,
                uint32_t tip_height, std::optional<uint32_t> cycle_height,
                const std::vector<std::pair<uint256, uint32_t>>& inputs,
                const uint256& txid, VerifyFn&& verify)
{
    return classify_islock(
        p, [&active]() -> const std::vector<RotatedQuorumCandidate>& { return active; },
        [&previous] { return previous; }, tip_height, cycle_height, inputs, txid,
        std::forward<VerifyFn>(verify));
}

/// Convenience overload: the retained candidates as a ready vector.
template <typename VerifyFn>
IslockVerifyPass
verify_islock_two_pass(const LlmqParamsView& p,
                       const std::vector<RotatedQuorumCandidate>& active,
                       const std::vector<RotatedQuorumCandidate>& previous,
                       uint32_t tip_height, uint32_t cycle_height,
                       const std::vector<std::pair<uint256, uint32_t>>& inputs,
                       const uint256& txid, VerifyFn&& verify)
{
    return verify_islock_two_pass(p, active, [&previous] { return previous; },
                                  tip_height, cycle_height, inputs, txid,
                                  std::forward<VerifyFn>(verify));
}

/// Whether the verifier is ready to decide the locks of the current cycle:
/// the active set holds `rotated_quorums` quorums of the InstantSend LLMQ, at
/// least a full signing set (`p.signing_active_quorum_count`: 32 quorums,
/// llmq/params.h:394@v24.0.5), and the header tip is within `slack` blocks
/// of `peer_height` (a known one; main_dash passes the median start height
/// of the handshaked peers, CoinClient::median_peer_start_height). The
/// coin-P2P lock drain and the lock-file read-back wait for it, each with
/// its own upper bound on the wait.
inline bool islock_checker_ready(size_t rotated_quorums, const LlmqParamsView& p,
                                 uint32_t header_height, uint32_t peer_height,
                                 uint32_t slack = 2)
{
    return rotated_quorums >= p.signing_active_quorum_count && peer_height > 0
        && static_cast<uint64_t>(header_height) + slack >= peer_height;
}

/// The LLMQ type used for DIP-24 deterministic InstantSend signing:
/// llmqTypeDIP0024InstantSend = LLMQ_60_75 on BOTH mainnet and testnet
/// (dashcore src/chainparams.cpp).
inline const LlmqParamsView* islock_params(LlmqNetwork /*net*/)
{
    return &kLlmq60_75;
}

} // namespace islock
} // namespace coin
} // namespace dash
