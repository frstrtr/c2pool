// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Phase C-PAY step 4: per-block DMN state machine.
///
/// Mirrors dashcore's evo/specialtxman.cpp::RebuildListFromBlock @ cfad414
/// in the order-of-operations + the field-update semantics. This is the
/// piece that turns the bootstrap state from step 3a/3b into a live,
/// auto-maintained DMN list that step 5 can project payee selections
/// against.
///
/// Apply order (matches dashcore exactly):
///
///   Pass 1 — special-tx records (skip coinbase, walk i=1+):
///     PROVIDER_REGISTER (type 1):  AddMN with proRegTxHash = tx.GetHash()
///         + collateralOutpoint resolution (null hash → tx's own output)
///         + collateral-collision check (replaces an existing MN that
///           shared the same external collateral outpoint)
///     PROVIDER_UPDATE_SERVICE (type 2): netInfo + scriptOperatorPayout
///         + Evo platform fields; PoSe-revive if MN was banned
///     PROVIDER_UPDATE_REGISTRAR (type 3): pubKeyOperator + keyIDVoting
///         + scriptPayout; if pubKeyOperator changed, ResetOperatorFields
///         + BanIfNotBanned (until a ProUpServTx revives)
///     PROVIDER_UPDATE_REVOKE (type 4): ResetOperatorFields + ban +
///         nRevocationReason
///
///   Pass 2 — collateral spends (skip coinbase, walk i=1+):
///     For each vin, check m_collateral_index; if matched, remove the MN.
///     dashcore does this AFTER pass 1 so a brand-new MN registered THIS
///     block can have its collateral spent in a later tx of the same
///     block (rare but consensus-correct). We mirror.
///
///   Pass 3 — payee resolution (PROJECTION attribution, dashd-exact):
///     Mirrors dashcore evo/deterministicmns.cpp BuildNewListFromBlock:
///     the payee is COMPUTED from the pre-block list (GetMNPayee on
///     pindexPrev == find_expected_payee() before pass 1) and — if still
///     present after passes 1/2 (newList.HasMN) — marked
///     nLastPaidHeight = height. The coinbase is only used as a
///     CROSS-CHECK: if it does not pay the projected MN's
///     first_payout_script() (scriptPayout, or scriptOperatorPayout for a
///     full nOperatorReward == 10000 split, which dashd pays as ONE operator
///     output), this state has desynced from the network's payment schedule and
///     the apply reports payee_desync (caller fails closed + re-seeds)
///     instead of guessing an attribution.
///
///     HISTORY (soak-found 2026-07-22, e4-e1e2b, 13x bad-cb-payee):
///     the previous OBSERVATION attribution (scan coinbase outputs,
///     pick_paid_mn per matching output) was not idempotent: any
///     duplicated/replayed attribution of one block re-picked within a
///     shared-payoutAddress group (53 testnet MNs share one address) and
///     marked the NEXT MN of the group, silently shifting the group's
///     payment cursor one slot ahead FOREVER. The embedded arm then
///     emitted the wrong coinbase payee at every height where the
///     one-ahead group cursor changed the projected address (~10% of
///     serves; dashd rejected each with bad-cb-payee). Projection
///     attribution + the whole-apply monotonic-height guard remove the
///     divergence class structurally; the desync flag turns any residual
///     mismatch into an immediate fail-closed instead of silent wrongness.
///     For Evo MNs, nConsecutivePayments increments if last payment was
///     at height-1, else resets to 1 (unchanged).
///
/// Things we DELIBERATELY don't model (with consequence notes):
///   - Confirmation pass (dashcore: nMasternodeMinimumConfirmations →
///     confirmedHash). Phase L doesn't use confirmedHash; the SML
///     already sync'd from the network has the correct confirmedHash
///     equivalent baked in. Defer.
///   - DecreaseScores (PoSe penalty decay). We don't track nPoSePenalty
///     beyond storing the field. Phase C-PAY's projection algorithm
///     doesn't read nPoSePenalty (only nPoSeBanHeight via isValid),
///     so this is acceptable.
///   - Quorum commitment processing inside per-block (Phase C-QUO's
///     QuorumManager already handles this via the SML diff path,
///     separately).
///   - Operator-payout tracking (scriptOperatorPayout matches in
///     coinbase). Smaller revenue stream; defer until consumer needs it.
///   - PoSe ban via empty netInfo at registration (dashcore's
///     BanIfNotBanned at line specialtxman.cpp:304). Edge case for
///     newly-registered MNs that haven't yet sent a ProUpServTx; the
///     net effect for projection is the same as nLastPaidHeight=0
///     (they sort to the bottom of the payee queue).
///
/// Reorg story: the state machine is forward-only. On a chain reorg
/// the caller (main_dash tip-changed handler) wipes mn_state_db AND
/// calls load() with the empty vector, then re-bootstraps from the
/// snapshot path; subsequent on_full_block calls re-apply forward
/// from snapshot height.

#include <impl/dash/coin/dash_txid.hpp>
#include <impl/dash/coin/block.hpp>
#include <impl/dash/coin/mn_state_db.hpp>
#include <impl/dash/coin/tx_version_rules.hpp>      // ContextualCheckTransaction (v23.1.9)
#include <impl/dash/coin/v24_state.hpp>             // Dash Core v24 state transitions
#include <impl/dash/coin/v24_activation.hpp>        // the v24 switch of a mined block
#include <impl/dash/coin/vendor/providertx.hpp>
#include <impl/dash/coin/vendor/bls_verify.hpp>   // opkey_to_basic — canonical-BASIC store contract (#154 legacy<->basic ProUpReg)
#include <impl/dash/coin/vendor/llmq_commitment.hpp>  // failed members of a quorum commitment
#include <impl/dash/coin/vendor/simplifiedmns.hpp>
#include <impl/bitcoin_family/coin/base_transaction.hpp>

#include <core/hash.hpp>
#include <core/log.hpp>
#include <core/pack.hpp>
#include <core/uint256.hpp>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace dash {
namespace coin {

// Strict weak ordering on TxPrevOut (uint256 + uint32) for std::map
// keys. We use uint256 operator< (CompareTo, big-endian-integer
// ordering) — the map is INTERNAL (never compared against dashcore
// wire data), so any consistent ordering works. NOT the memcmp
// ordering Bug A required for the SML merkle leaf sort.
struct TxPrevOutLess {
    bool operator()(const bitcoin_family::coin::TxPrevOut& a,
                    const bitcoin_family::coin::TxPrevOut& b) const
    {
        if (a.hash != b.hash) return a.hash < b.hash;
        return a.index < b.index;
    }
};

class MnStateMachine
{
public:
    struct ApplyResult {
        size_t registered{0};
        size_t updated{0};
        size_t revoked{0};
        // ── REINSTATEMENT, measured ──────────────────────────────────────
        // A PoSe revive reaches us as a ProUpServTx (dashcore
        // specialtxman.cpp:361-370). Before these two counters existed the
        // revive branch incremented only `updated`, so a bridge could report
        // "REINSTATED: 0" whether it had seen no revive, or had seen one and
        // silently thrown it away. Those are different facts and now have
        // different counters.
        //
        // revived: ProUpServTx revives APPLIED (banHeight cleared,
        //          revivedHeight set) — the reinstatement actually happened.
        size_t revived{0};
        // revive_dropped_unknown: ProUpServTx naming a proTxHash this set has
        //          NO entry for. This is the SEED-COMPLETENESS defect's
        //          signature: a `protx list valid`-filtered seed omits
        //          PoSe-banned masternodes entirely, and the replay's only
        //          insertion path is ProRegTx — which a long-registered
        //          masternode will never emit again. Every count here is a
        //          masternode dashd has put back in the payment queue and we
        //          have not, i.e. a permanent one-slot offset in every later
        //          projection. NON-ZERO IS A DEFECT, not a statistic.
        size_t revive_dropped_unknown{0};
        // ── THE BAN WE NEVER MEASURED ────────────────────────────────────
        // dashcore revives on a ProUpServTx ONLY when the masternode
        // IsBanned() at that point (specialtxman.cpp:361-370), and the branch
        // below mirrors that gate exactly. The mirror is only as good as our
        // belief about who is banned — and a PoSe ban is not a transaction. A
        // block replay NEVER observes one; we learn of bans only by folding a
        // masternode list sampled at discrete heights. So a masternode banned
        // AND revived strictly BETWEEN two folds is, to this machine, never
        // banned at all: the ProUpServTx arrives, the gate is false, and
        // nPoSeRevivedHeight is left alone. dashd set it. From then on
        // payee_score() scores that masternode by its stale nLastPaidHeight
        // instead of its revive height, and we project it as queue head
        // roughly one full queue length before dashd will pay it.
        //
        // TRACED ON MAINNET (2026-08-03, anchor 2513000, fold interval 500):
        // proTx 80b4892b… PoSe-banned at 2514570 and revived by a ProUpServTx
        // at 2514574 — a four-block ban, entirely inside the 2514150..2514650
        // fold interval. dashd scores it 2514574; we scored it 2513453, its
        // last payment. At h=2515511 that put it at the head of OUR queue and
        // at rank 1116 of dashd's. Five of the window's 22 ProUpServTx had
        // this shape, and their our-score ranks predict the failure order
        // exactly: 2515511, ~2516175, ~2516176, ~2516332, ~2517466.
        //
        // "Just set revivedHeight on every ProUpServTx" is REFUTED by the
        // same dataset: 2 of those 22 were service updates from masternodes
        // that were NOT banned (d07e1f49… at 2515068, ban height -1, penalty
        // 0), and dashd set no revive height for them. Guessing a revive
        // there pushes the masternode 1568 blocks DOWN the queue and fails
        // the other way round. The ban state is not derivable from the
        // transaction; it has to be measured.
        //
        // revive_unmeasured: ProUpServTx applied for a masternode this set
        //          holds and believes NOT banned, where no masternode list
        //          settles that belief: none is dated at the pre-block height,
        //          or a quorum commitment earlier in the same block names a
        //          failed member. The outcome is UNKNOWN — not "no revive" —
        //          so BOTH places in the queue stay possible for it
        //          (MNState::laterPlaces) until paid blocks settle it.
        size_t revive_unmeasured{0};
        // The proTxHashes behind revive_unmeasured, so a caller can name them
        // instead of reporting a bare count.
        std::vector<uint256> revive_unmeasured_protx;
        // revive_declined_measured: ProUpServTx for a masternode a list dated
        //          EXACTLY at height-1 attests NOT banned. dashcore revives
        //          nothing here and neither do we — and that zero IS a
        //          measurement.
        size_t revive_declined_measured{0};
        size_t spent{0};       // collateral spent → MN removed
        size_t paid{0};        // the payee this block paid, marked paid
        // Masternodes that stood in front of the paid one and were not paid:
        // the block proves they stand at a later place (settle_payment).
        size_t places_moved{0};
        // The payment of this block fits several masternodes that could be its
        // payee. Nothing is proven, so nobody is marked paid: every one of them
        // gets this height as one more possible place.
        bool payee_ambiguous{false};
        size_t total_after{0};
        // Duplicate / out-of-order delivery: height <= last applied height.
        // The WHOLE apply was skipped (no state mutation). A re-run of the
        // old observation-attribution over an already-applied block marked
        // the NEXT MN of a shared-payoutAddress group — the soak-found
        // bad-cb-payee corruption this guard closes.
        bool skipped_out_of_order{false};
        // NON-CONTIGUOUS delivery: height > cursor + 1 — one or more blocks
        // between the cursor (seed as-of height or last applied block) and
        // this one were NEVER folded. dashd advanced its DIP-3 payment
        // cursor at each skipped block; ours did not, so from here on the
        // projected payee is some earlier queue slot than dashd's. Within a
        // shared-payoutAddress group that divergence is INVISIBLE to the
        // pass-3 coinbase cross-check (the script still matches) and only
        // surfaces — as a served bad-cb-payee — when the lagged cursor
        // crosses an address-group boundary. The WHOLE apply is refused (no
        // state mutation); the caller must fail closed + re-seed, exactly
        // like payee_desync.
        //
        // SOAK EVIDENCE (E4 re-soak 2026-07-23, binary 7daa4d61): seed
        // as-of 1519820; blocks 1519821+1519822 mined during header sync
        // were never folded; folds 1519823..1519826 each marked the wrong
        // (2-slots-behind) yeRZB-group MN silently; at 1519827 dashd's head
        // rotated to the yVXDA group while ours was still yeRZB-member
        // 05b68797... -> bad-cb-payee served for the whole window.
        bool gap_detected{false};
        // The coinbase does NOT pay the MN this machine projects as the
        // deterministic payee: this state desynced from the network's DMN
        // payment schedule (missed block / corrupted seed / replay). The
        // payment was NOT attributed — never guess. Caller must fail
        // closed (stop backing templates with this payee set) + re-seed.
        bool payee_desync{false};
        // The DIP-3 payee this machine projected from the PRE-block list
        // (pass 0). Present whenever the pre-block list was non-empty,
        // whether or not the coinbase agreed. Surfaced so a caller can name
        // the MN in its own diagnostics without re-deriving it — and
        // re-deriving POST-apply gives a DIFFERENT answer, because a
        // successful mark moves that MN to the back of the queue.
        std::optional<uint256> projected_payee;
        // Number of ranked candidates PERMANENTLY excluded this block by the
        // SML-attested PoSe-ban recovery walk (see set_sml_validity_fn). 0 on
        // every ordinary block. A nonzero value means the projected payee
        // disagreed with the coinbase AND the SML proved the disagreement was
        // a post-anchor consensus PoSe ban rather than a real desync.
        size_t sml_recovered{0};
        // ── Operator-reward split observation (incident h=2516595) ───────
        // The canonical coinbase is the network's own attestation of the
        // paid MN's CURRENT payout set. When the projected payee matched,
        // pass 3 also reads the split it was paid with:
        //
        // split_adopted: this MN's split provenance was UNKNOWN (filtered/
        //          legacy seed) and the observed payment proved it — a
        //          2-output MN payment uniquely determines the bps
        //          (interval width 10000/mnShare << 1: bps =
        //          ceil(op*10000/(own+op)), floor-verified), a
        //          single-output payment proves the operator script is
        //          currently unset. The entry was promoted to SPLIT_KNOWN.
        // split_desync: the observed payout set CONTRADICTED a SPLIT_KNOWN
        //          entry (stale operator script / wrong bps — the exact
        //          bad-cb-payee class of h=2516595). The entry was demoted
        //          to SPLIT_UNKNOWN, so the serve gate refuses it
        //          (cause=mn-payout-split-unprovable) until a fresh
        //          observation or ProTx re-proves it. NON-ZERO MEANS THIS
        //          MACHINE WOULD HAVE BUILT A REJECTED COINBASE — a
        //          defect signature, not a statistic.
        size_t split_adopted{0};
        size_t split_desync{0};
        // ── CONSENSUS REFUSAL (Dash Core v23.1.9 port) ───────────────────
        // Non-empty: dashd rejects this block, named by its reject reason
        // (ContextualCheckTransaction: bad-txns-type / bad-txns-cb-type /
        // bad-txns-version for a negative nVersion; ProUpServTx bad-protx-type
        // / bad-protx-type-mismatch). The WHOLE apply was refused BEFORE any
        // mutation and the cursor did not move — the held set is still exactly
        // the post-state of the cursor block. The caller must not serve on
        // this block (demote); the valid block at this height still folds.
        //
        // Also set, with the same no-mutation guarantee, when the block
        // carries a provider tx this machine cannot fold exactly (Dash Core
        // v24 fail-closed rule, see provider_tx_unfoldable): a ProTx payload
        // that does not parse or has a version this state model cannot
        // represent (ExtAddr v3 or unknown), a v24 provider type 10-12, or a
        // ProTx naming a masternode whose state is version 3. Those reasons
        // start with "unfoldable:" -- the block may be valid for dashd; the
        // projection just refuses to guess its effect.
        std::string refused;
    };

    /// One masternode of the payment queue as it stood BEFORE a block: its
    /// place, whether a later place is still possible for it, and the script
    /// the block carries if this masternode is its payee.
    struct QueueSlot {
        uint256                    protx;
        int                        place{0};
        bool                       certain{true};
        std::vector<unsigned char> script;
    };

    /// ─────────────────────────────────────────────────────────────────────
    /// WHAT A MISMATCH LEAVES BEHIND, SO IT CAN BE RE-ASKED
    /// ─────────────────────────────────────────────────────────────────────
    /// When pass 3 reports payee_desync it has already refused to attribute
    /// anything — no state was guessed. But the block's own passes 1/2 DID
    /// run, and `ranked` was computed from the PRE-block list, which no longer
    /// exists once those passes have run. So a caller that later obtains a
    /// BETTER-DATED masternode list cannot simply re-apply the block: the
    /// forward-only cursor refuses it, and re-deriving `ranked` post-apply
    /// gives a different queue.
    ///
    /// This is the exact context needed to re-adjudicate ONLY pass 3 against a
    /// list we did not have when the block arrived. It is written on every
    /// payee_desync and cleared the moment another block is applied, so it can
    /// only ever describe the height the cursor is standing on.
    struct PendingPayeeAdjudication {
        bool                   present{false};
        uint32_t               height{0};
        std::vector<QueueSlot> ranked;      ///< PRE-block DIP-3 queue, in order
        std::optional<uint256> projected;   ///< ranked.front()
    };
    const PendingPayeeAdjudication& pending_payee_adjudication() const
    {
        return m_pending;
    }

    /// Outcome of readjudicate_payee(). `refusal` is a sentence, not a code:
    /// it lands verbatim in the lane's fail-closed line, which is the only
    /// record an operator gets.
    struct ReadjudicateResult {
        bool                   recovered{false};
        size_t                 excluded{0};   ///< queue heads permanently retired
        std::optional<uint256> accepted;      ///< who the payment was attributed to
        std::string            refusal;
    };

    /// Optional validity attestation for a proTxHash, sourced from the
    /// Simplified Masternode List. THREE-state on purpose:
    ///
    ///   std::nullopt — the proTxHash is ABSENT from the SML. No opinion.
    ///                  Never treated as evidence of anything.
    ///   false        — the SML ATTESTS INVALID (PoSe-banned / revoked).
    ///   true         — the SML ATTESTS VALID.
    ///
    /// The distinction is load-bearing. "Absent" and "attested valid" both
    /// BLOCK a demotion; only "attested invalid" may license one. A two-state
    /// bool would collapse "I don't know" into one of the other two answers
    /// and, either way, let the recovery walk act on non-evidence.
    ///
    /// DEFAULT IS NULL. With no hook installed this class behaves EXACTLY as
    /// it did before the hook existed — same mutations, same ApplyResult
    /// flags, same log lines. Every pre-existing caller and KAT is untouched.
    using SmlValidityFn = std::function<std::optional<bool>(const uint256&)>;

    void set_sml_validity_fn(SmlValidityFn fn) { m_sml_validity = std::move(fn); }

    /// Optional superblock-height predicate (same cycle the serve path
    /// uses). When set, pass-3 payout-split ADOPTION and the 2-output-shape
    /// demotion are SKIPPED at superblock heights: a funded superblock with
    /// exactly one treasury payee presents the same unambiguous-looking
    /// 2-output coinbase shape as an operator split, and a lone treasury
    /// amount CAN floor-verify against a plausible bps (observed in the
    /// superblock KATs: a 50/50 payee adopts as bps=5000). The exact-pair
    /// presence cross-check for KNOWN splits stays active at all heights
    /// (extra treasury outputs cannot un-match a pair that is present).
    /// NULL (default) keeps the shape guards only — correct for callers
    /// that never fold superblock-height coinbases.
    void set_superblock_height_fn(std::function<bool(uint32_t)> fn)
    {
        m_is_superblock_height = std::move(fn);
    }
    bool has_sml_validity_fn() const { return static_cast<bool>(m_sml_validity); }

    /// Cumulative budget for SML-attested exclusions over the lifetime of
    /// this machine (i.e. per bridge). The recovery walk REPAIRS a bounded,
    /// expected phenomenon — a handful of masternodes PoSe-banned in the
    /// window between a pinned anchor and the tip. A replay that needs dozens
    /// of them is not being repaired, it is being overridden, and the honest
    /// response to that is to fail closed. The caller sizes the budget
    /// against its replay distance; see MnCheckpointLane::pump().
    /// FRESHNESS GATE for the reactive demotion walk. The height the
    /// installed SML is CURRENT AT (0 = unknown, which keeps the pre-gate
    /// behaviour for callers that do not track it).
    ///
    /// Why this is load-bearing: settle_payment() turns an attestation
    /// into a PERMANENT exclusion. A STALE SML can attest isValid=false for a
    /// masternode that has since been revived; combined with a coincidental
    /// runner-up script match, that licenses a wrong permanent demotion and a
    /// published queue that diverges from dashd's for the rest of the run.
    /// An SML older than the height being adjudicated cannot speak to that
    /// height, so it is not evidence — nullopt, never false.
    /// Setting this ONCE opts the machine into fail-closed freshness: from
    /// then on a height of 0 means "the SML covers NOTHING", not "covers
    /// everything". The distinction matters because 0 is exactly what a warm
    /// restart (F1) and an unpaired list/height (F2) produce, and in both
    /// cases the honest answer is that we cannot date the attestation.
    /// Callers that never call this keep the pre-gate behaviour byte for byte.
    void set_sml_current_height(uint32_t h)
    {
        m_sml_height       = h;
        m_sml_height_known = true;
    }
    uint32_t sml_current_height() const     { return m_sml_height; }

    void set_sml_recovery_cap(size_t n) { m_sml_recovery_cap = n; }
    size_t sml_recovery_cap() const     { return m_sml_recovery_cap; }
    size_t sml_recovered_total() const  { return m_sml_recovered_total; }
    /// Zero the SPENT half of the per-bridge demotion-walk budget.
    ///
    /// load() deliberately does NOT do this — it reloads the ENTRIES, and a
    /// caller that reloads a snapshot mid-run must not thereby hand itself a
    /// fresh licence to override the projection. But a bridge that is RE-ARMED
    /// from its anchor is a NEW bridge: the budget is documented as
    /// "per-bridge", and carrying the previous bridge's spend into it would
    /// start the replay with the walk already exhausted — silently converting
    /// the first post-anchor PoSe ban into a terminal fail-close. Only
    /// MnCheckpointLane::rearm() calls this, on exactly that boundary.
    void reset_sml_recovery_budget() { m_sml_recovered_total = 0; }

    /// Carry the SPENT half of the per-bridge budget across a restart: a
    /// resumed bridge is the SAME bridge, so it continues with what the
    /// previous process already spent (the persisted record's count), never
    /// with a fresh budget.
    void restore_sml_recovery_spent(size_t spent) { m_sml_recovered_total = spent; }

    /// How deep pass 0's ranked candidate list goes. The recovery walk can
    /// never look past this depth, which bounds both the work and the blast
    /// radius: a genuine desync cannot be "walked off" by marching down an
    /// unbounded queue until something happens to match.
    static constexpr size_t kPayeeCandidates = 8;

    /// dashcore CompareByLastPaid_GetHeight (deterministicmns.cpp:158-167),
    /// extracted so the projection scan, the shared-payoutAddress
    /// disambiguator and the premature-exclusion recovery can never drift
    /// apart. Also normalises dashd's -1 "never" sentinels (stored as
    /// UINT32_MAX by older snapshots), which cast back to int would otherwise
    /// beat every real height.
    static int payee_score(const MNState& st)
    {
        constexpr uint32_t SENTINEL = std::numeric_limits<uint32_t>::max();
        auto sane = [](uint32_t v) -> uint32_t {
            return (v == SENTINEL) ? 0u : v;
        };
        const uint32_t lastPaid = sane(st.nLastPaidHeight);
        const uint32_t revived  = sane(st.nPoSeRevivedHeight);
        int h = static_cast<int>(lastPaid);
        if (revived != 0 && static_cast<int>(revived) > h) {
            h = static_cast<int>(revived);
        } else if (h == 0) {
            h = static_cast<int>(st.nRegisteredHeight);
        }
        return h;
    }

    /// dashcore CompareByLastPaid: score ascending, ties by proTxHash memcmp
    /// ascending (LE-byte wire order, NOT c2pool's CompareTo).
    static bool payee_order_before(int a_score, const uint256& a,
                                   int b_score, const uint256& b)
    {
        if (a_score != b_score) return a_score < b_score;
        return std::memcmp(a.data(), b.data(), 32) < 0;
    }

    /// as_of_height: the chain height this snapshot is CURRENT AT (0 =
    /// unknown / cold). It seeds the forward-contiguous apply cursor: the
    /// snapshot's lastPaidHeight set IS the DIP-3 payment queue as dashd
    /// held it AFTER connecting block as_of_height, so the ONLY block
    /// apply_block may fold next is as_of_height + 1. Folding a later block
    /// on top of the seed (the E4 soak's 1519823-on-a-1519820-seed) means
    /// the skipped blocks' payments were never attributed and the queue
    /// cursor is stale — apply_block reports gap_detected instead.
    void load(std::vector<std::pair<uint256, MNState>> entries,
              uint32_t as_of_height = 0)
    {
        m_entries.clear();
        m_collateral_index.clear();
        m_last_applied_height = as_of_height;
        m_loaded_at = as_of_height;
        // The ban-state measurement described the ENTRIES, not the machine.
        // Replacing the entries retires it: a fold dated at some height says
        // nothing about a set that was not the one it was folded into.
        m_ban_state_measured_at = 0;
        m_ban_state_measured_before = 0;
        // A pending mismatch describes a queue that no longer exists once the
        // set is reloaded. Leaving it would let a re-armed lane re-adjudicate
        // an old height against a new set.
        m_pending = PendingPayeeAdjudication{};
        // The possible places in the queue (MNState::laterPlaces) belong to the
        // entries, so they come and go with them.
        for (auto& [h, st] : entries) {
            m_collateral_index[st.collateralOutpoint] = h;
            m_entries.emplace(h, std::move(st));
        }
    }

    // Height of the last block folded by apply_block (0 = none since load).
    // apply_block is FORWARD-ONLY: any call at height <= this is skipped
    // whole (see ApplyResult::skipped_out_of_order).
    uint32_t last_applied_height() const { return m_last_applied_height; }

    /// DIP3 activation height for the ContextualCheckTransaction pre-scan in
    /// apply_block: the rules apply to a block at height >= this value
    /// (dashd DeploymentActiveAfter(pindexPrev, DIP0003)). Defaults to the
    /// MAINNET value (1028160); a smaller real value on another network only
    /// leaves blocks in between unchecked, never refuses a valid one.
    void set_dip0003_height(uint32_t h) { m_dip0003_height = h; }
    /// DEPLOYMENT_V24 activation height (first block with the v24 rules) and
    /// the chain's netInfo rules (SetStateVersion conversions). The node
    /// pushes the height from its deployment tracking (V24ActivationWire);
    /// apply_block checks every block's CbTx version against it.
    /// The block's own CbTx version decides how it folds; the height (or
    /// kV24HeightUnknown, a withdrawal) only cross-checks it and decides the
    /// blocks that state nothing (v24_activation.hpp).
    void set_v24_height(uint32_t h) { m_v24_height = h; }
    /// The earliest height v24 can be active on this network
    /// (v24_earliest_unmeasured_activation); a block stating v24 below it is
    /// refused. 0 (default): not checked.
    void set_v24_earliest(uint32_t h) { m_v24_earliest = h; }
    /// The network's V20 height: from it a block's CbTx must be version 3+,
    /// before it below 3 (CheckCbTx). 0 (default): not checked.
    void set_v20_height(uint32_t h) { m_v20_height = h; }
    void set_netinfo_rules(const vendor::NetInfoRules& r) { m_netinfo_rules = r; }
    uint32_t v24_height() const { return m_v24_height; }
    /// Blocks whose CbTx statement disagreed with the pushed height.
    uint64_t v24_contradictions() const { return m_v24_contradictions; }

    /// The height a wholesale masternode-list fold last reconciled this set's
    /// PoSe ban state at (0 = never). Set by sync_validity_from_sml(), which
    /// is the ONLY path that can observe a consensus PoSe ban, and cleared by
    /// load(). This is what turns "we do not believe it is banned" into
    /// either a measurement or an assumption.
    uint32_t ban_state_measured_at() const { return m_ban_state_measured_at; }

    /// True when the ban state this machine holds was measured against a list
    /// dated at the block BEFORE `height` — i.e. the exact pre-block list
    /// dashcore consults when it decides whether a ProUpServTx revives.
    ///
    /// The list of `height` itself may already be in: at the tip it often
    /// arrives before the block. What counts then is that the list before it
    /// was the one of height-1.
    bool ban_state_measured_for(uint32_t height) const
    {
        if (m_ban_state_measured_at == 0) return false;
        if (m_ban_state_measured_at + 1 == height) return true;
        return m_ban_state_measured_at == height
            && m_ban_state_measured_before != 0
            && m_ban_state_measured_before + 1 == height;
    }

    /// Declare the PoSe ban state of THIS set measured as-of `height` — the
    /// same fact sync_validity_from_sml() records, but for a set loaded from
    /// the diff store instead of folded from a fetched SML.
    ///
    /// The diff store's reconstruct() only ever returns a list that RE-HASHES
    /// to the block's committed merkleRootMNList (mn_diff_store.hpp:849-857),
    /// and the SML entry commits isValid — so a store-reconstructed list AT
    /// `height` carries dashd's own pre-block ban state at `height`, exactly
    /// what a fetched height-exact snapshot would. load() clears
    /// m_ban_state_measured_at (the measurement described the OLD entries), so
    /// a store-sourced load must re-assert it or ban_state_measured_for()
    /// stays false and the caller wastes a network probe on a set it already
    /// measured. Reward-safe by construction: a wrong store row cannot reach
    /// here — it is REFUSED at reconstruct() before load() is ever called.
    void mark_ban_state_measured(uint32_t height)
    {
        m_ban_state_measured_at     = height;
        m_ban_state_measured_before = 0;
    }

    /// Could this transaction have PoSe-banned somebody? A quorum commitment
    /// punishes every member it marks as failed (HandleQuorumCommitment). Which
    /// masternodes those are needs the quorum's member list; that one failed is
    /// enough here. A payload that does not parse counts as "yes".
    static bool commitment_may_ban(const MutableTransaction& tx)
    {
        if (tx.type != vendor::CFinalCommitmentTxPayload::SPECIALTX_TYPE)
            return false;
        vendor::CFinalCommitmentTxPayload qc;
        if (!vendor::parse_qfcommit_payload(tx.extra_payload, qc)) return true;
        // Null commitment: no DKG result, nobody is punished.
        if (qc.commitment.CountSigners() == 0 && qc.commitment.CountValidMembers() == 0)
            return false;
        return static_cast<size_t>(qc.commitment.CountValidMembers())
            != qc.commitment.validMembers.size();
    }

    /// Every place that is still possible for a masternode behind the one it
    /// stands at, as (proTxHash, height) pairs, ascending per masternode. This
    /// is how the bridge cursor record keeps MNState::laterPlaces.
    static std::vector<std::pair<uint256, uint32_t>> later_places_of(
        const std::map<uint256, MNState>& entries)
    {
        std::vector<std::pair<uint256, uint32_t>> out;
        for (const auto& [h, st] : entries)
            for (const uint32_t at : st.laterPlaces) out.emplace_back(h, at);
        return out;
    }
    std::vector<std::pair<uint256, uint32_t>> later_places() const
    {
        return later_places_of(m_entries);
    }

    /// Masternodes with more than one possible place in the queue.
    size_t uncertain_places() const
    {
        size_t n = 0;
        for (const auto& [h, st] : m_entries)
            if (!st.place_certain()) ++n;
        return n;
    }

    /// How many masternodes of `other`, a list as of the same block, are missing
    /// here, stand at another place, differ in validity or in the payout script,
    /// or are not in it.
    size_t payment_queue_differences(const std::vector<std::pair<uint256, MNState>>& other) const
    {
        size_t n = 0, both = 0;
        for (const auto& [h, o] : other) {
            const auto it = m_entries.find(h);
            if (it == m_entries.end()) { ++n; continue; }
            ++both;
            const MNState& e = it->second;
            if (e.isValid != o.isValid || e.scriptPayout != o.scriptPayout
                || (e.isValid && payee_score(e) != payee_score(o))) ++n;
        }
        return n + (m_entries.size() - both);
    }

    /// Re-adopt what a persisted record carried for the SAME entries just
    /// load()ed from it: the height its ban state was measured at, and the
    /// possible later places. A resumed set must know what a continuous one
    /// knows.
    void restore_measurement_ledgers(uint32_t ban_state_measured_at,
                                     const std::vector<std::pair<uint256, uint32_t>>& later)
    {
        m_ban_state_measured_at     = ban_state_measured_at;
        m_ban_state_measured_before = 0;
        for (auto& [h, st] : m_entries) st.laterPlaces.clear();
        for (const auto& [h, at] : later) {
            auto it = m_entries.find(h);
            if (it != m_entries.end()) add_later_place(it->second, at);
        }
    }

    /// The proTxHashes in `block` whose revive outcome this machine cannot
    /// decide: a ProUpServTx for a masternode it HOLDS and believes NOT
    /// banned, at a height whose pre-block ban state was never measured.
    ///
    /// Called BEFORE apply_block so a caller can go and measure — the cursor
    /// is standing exactly on height-1 at that moment, which is the one
    /// position at which a fold for height-1 is valid. The two share the
    /// predicate below so they cannot drift apart. One case is not in here,
    /// because no list can decide it: a commitment with a failed member earlier
    /// in the same block (ApplyResult::revive_unmeasured).
    std::vector<uint256> unmeasured_revive_candidates(
        const dash::coin::BlockType& block, uint32_t height) const
    {
        std::vector<uint256> out;
        if (ban_state_measured_for(height)) return out;
        for_each_proupserv(block, [&](const uint256& protx) {
            auto it = m_entries.find(protx);
            if (it == m_entries.end()) return;          // revive_dropped_unknown
            if (it->second.nPoSeBanHeight != 0) return; // gate already true
            out.push_back(protx);
        });
        return out;
    }

    size_t size() const { return m_entries.size(); }

    using Entries = std::map<uint256, MNState>;
    const Entries& entries() const { return m_entries; }

    std::optional<uint256> find_by_collateral(
        const bitcoin_family::coin::TxPrevOut& outpoint) const
    {
        auto it = m_collateral_index.find(outpoint);
        if (it == m_collateral_index.end()) return std::nullopt;
        return it->second;
    }

    // Linear scan over scriptPayout — used by pass 3 (payee resolution)
    // and by Phase C-PAY step 5 (`[PAY]` log-only verification). At
    // ~3000 active MNs and a typical 10-output coinbase that's ~30k
    // memcmp comparisons per block (microseconds). Acceptable.
    /// Does `st` hold the operator key whose canonical BASIC bytes are
    /// `point_basic`? Core compares the deserialized points
    /// (CBLSLazyPublicKey). The store holds every key as canonical basic
    /// bytes -- keys this projection writes (opkey_to_basic) and every seed
    /// source, converted at ingest (vendor::opkey_canonical_from_own_scheme;
    /// MnStateDb format 3 clears the older mixed stores) -- so equal bytes
    /// ARE an equal point. No reinterpretation of the stored bytes: legacy
    /// and basic forms overlap (L(P) can equal B(-P)), so any byte rule
    /// accepting both would read a rotation to the negated key as unchanged.
    static bool stored_opkey_is_point(
        const MNState& st,
        const std::array<uint8_t, vendor::BLS_PUBKEY_SIZE>& point_basic)
    {
        return st.pubKeyOperator == point_basic;
    }

    // The owner-side script a coinbase output is matched against: below v3
    // scriptPayout, exactly as before; a v3 or shared state (Dash Core v24)
    // has no scriptPayout and is paid at its payout list / share split, of
    // which v24::guaranteed_payout_script is always present.
    static const std::vector<unsigned char>& owner_match_script(const MNState& st)
    {
        if (st.nVersion >= vendor::ProTxVersion::EXT_ADDR || !st.v24.shares.empty())
            return v24::guaranteed_payout_script(st);
        return st.scriptPayout.m_data;
    }

    std::optional<uint256> find_by_payout_script(
        const std::vector<unsigned char>& script) const
    {
        if (script.empty()) return std::nullopt;
        for (const auto& [h, st] : m_entries) {
            if (owner_match_script(st) == script) return h;
        }
        return std::nullopt;
    }

    // Walk a block's coinbase outputs and return the FIRST output that
    // matches a known MN's scriptPayout. Used by step 5 to cross-check
    // projection vs observation. Returns nullopt if nothing matched
    // (DMN state empty pre-bootstrap, OR coinbase paid an unknown
    // address — e.g. superblock budget output).
    std::optional<uint256> find_paid_in_block_first(
        const dash::coin::BlockType& block) const
    {
        if (block.m_txs.empty()) return std::nullopt;
        for (const auto& vout : block.m_txs[0].vout) {
            // Use pick_paid_mn (lowest-h disambiguation) instead of
            // find_by_payout_script (first-map-iteration), to mirror
            // dashd's GetMNPayee selection when multiple MNs share a
            // scriptPayout. MUST be called PRE-apply_block so the
            // lowest-h MN is the one dashd actually paid; post-apply
            // the just-paid MN has the highest h and would be missed.
            if (auto m = pick_paid_mn(vout.scriptPubKey.m_data)) {
                return m;
            }
        }
        return std::nullopt;
    }

    // Selection-aware payee lookup (the fix for the shared-payoutAddress
    // attribution bug). When N MNs map to the same scriptPayout, dashd's
    // CDeterministicMNList::GetMNPayee picks the one with the lowest
    // CompareByLastPaid_GetHeight. Mirror that here so apply_block
    // attributes payments to the correct MN in our state, keeping us in
    // sync with dashd's projection.
    std::optional<uint256> pick_paid_mn(
        const std::vector<unsigned char>& script) const
    {
        if (script.empty()) return std::nullopt;
        constexpr uint32_t SENTINEL = std::numeric_limits<uint32_t>::max();
        auto sane = [](uint32_t v) {
            return (v == SENTINEL) ? 0u : v;
        };
        std::optional<uint256> best;
        int best_h = std::numeric_limits<int>::max();
        for (const auto& [hash, st] : m_entries) {
            if (!st.isValid) continue;
            // Bug 14 guard: nPoSeBanHeight is write-only on the selection
            // path, so a divergent persisted snapshot could carry
            // isValid==true alongside a live ban height and pay a banned MN
            // on the boolean alone. Reconciled invariant: isValid==true =>
            // ban height clear (0, or the -1/UINT32_MAX never-banned
            // sentinel). Fail-closed (a crash here would kill the daemonless
            // payee projection outright, worse than a skip) with a logged
            // warning so the invariant violation is never silent.
            if (sane(st.nPoSeBanHeight) != 0) {
                LOG_INFO << "[MNS] fail-closed: valid MN " << hash.GetHex().substr(0,16)
                         << " carries live PoSe banHeight=" << st.nPoSeBanHeight
                         << " (divergent snapshot) -- excluded from selection";
                continue;
            }
            if (owner_match_script(st) != script) continue;
            const int h = payee_score(st);
            bool better = !best.has_value()
                       || payee_order_before(h, hash, best_h, *best);
            if (better) {
                best_h = h;
                best   = hash;
            }
        }
        return best;
    }

    // Phase C-PAY step 5: vendor of dashcore
    // CDeterministicMNList::GetMNPayee() @ cfad414 (deterministicmns.cpp:184).
    //
    // For Dash mainnet at height > 2,128,896 (MN_RR activation), the
    // Evo 4-in-a-row bonus path is DEAD (`if isv19Active &&
    // !isMNRewardReallocation` evaluates to false). All current and
    // future blocks just use the standard CompareByLastPaid scan.
    // c2pool-dash's header checkpoint is at h=2.4M so we always
    // operate post-MN_RR — we omit the Evo bonus path with a TODO
    // for testnet support pre-1,066,900.
    //
    // CompareByLastPaid_GetHeight (line 158-167):
    //   h = nLastPaidHeight
    //   if nPoSeRevivedHeight > h: h = nPoSeRevivedHeight
    //   else if h == 0: h = nRegisteredHeight
    //
    // CompareByLastPaid (line 169-177):
    //   ah == bh: tiebreak by proTxHash ascending
    //   else:     ah < bh
    //
    // CRITICAL: tiebreaker uses dashcore's uint256 operator< which is
    // memcmp(LE-byte) — NOT c2pool's CompareTo (BE-integer). Same
    // gotcha as Bug A in vendor/simplifiedmns.hpp's sort. We use
    // std::memcmp directly to match dashcore's wire semantics.
    // Dump a MN's projection-relevant state (one-shot diagnostic).
    void debug_dump_mn(const uint256& hash, const char* tag) const {
        auto it = m_entries.find(hash);
        if (it == m_entries.end()) {
            LOG_INFO << "[MNS-DBG " << tag << "] hash=" << hash.GetHex().substr(0,16)
                     << " NOT IN m_entries";
            return;
        }
        const auto& s = it->second;
        // Hex-dump scriptPayout for byte-level comparison vs coinbase outputs.
        std::string sphex;
        sphex.reserve(s.scriptPayout.m_data.size() * 2);
        const char* hex = "0123456789abcdef";
        for (auto b : s.scriptPayout.m_data) {
            sphex.push_back(hex[(b >> 4) & 0xf]);
            sphex.push_back(hex[b & 0xf]);
        }
        LOG_INFO << "[MNS-DBG " << tag << "] hash=" << hash.GetHex().substr(0,16)
                 << " isValid=" << s.isValid
                 << " nType=" << int(s.nType)
                 << " lastPaid=" << s.nLastPaidHeight
                 << " registered=" << s.nRegisteredHeight
                 << " revived=" << s.nPoSeRevivedHeight
                 << " banHeight=" << s.nPoSeBanHeight
                 << " revoke=" << int(s.nRevocationReason)
                 << " scriptPayout(" << s.scriptPayout.m_data.size() << ")=" << sphex;
    }

    /// The first `k` masternodes of the DIP-3 payment queue, in dashd's
    /// CompareByLastPaid order (ascending). ranked[0] IS find_expected_payee()
    /// — the two share this scan so they can never disagree.
    ///
    /// Why a LIST and not just the winner: PoSe bans are consensus-driven and
    /// never appear as a transaction, so apply_block cannot observe one. If
    /// dashd banned the MN at the head of our queue after our snapshot was
    /// taken, dashd's payee is the SECOND entry of OUR queue and the coinbase
    /// cross-check fails. Only the SML carries that ban. Recovering needs the
    /// runners-up, in order, computed on the SAME pre-block state dashd
    /// projects from.
    std::vector<uint256> rank_payee_candidates(size_t k) const
    {
        std::vector<std::pair<int, uint256>> cands;
        if (k == 0) return {};
        cands.reserve(m_entries.size());
        // Defensive: dashd's protx info JSON reports "lastPaidHeight": -1
        // (and PoSeRevivedHeight: -1, PoSeBanHeight: -1) as sentinel for
        // "never paid / never revived / never banned". Snapshots dumped by
        // earlier c2pool versions stored those sentinels as UINT32_MAX
        // (uint32_t wrap of int -1). When cast back to `int` for the
        // CompareByLastPaid_GetHeight scoring, UINT32_MAX → -1, which beats
        // every positive height — the lowest-proTxHash never-paid MN wins
        // forever, producing a constant `expected` across all heights and
        // a 100% [PAY] MISMATCH rate. Normalize here so a buggy in-tree
        // snapshot still produces correct payee selection without re-dump.
        constexpr uint32_t SENTINEL = std::numeric_limits<uint32_t>::max();
        auto sane_height = [](uint32_t v) -> uint32_t {
            return (v == SENTINEL) ? 0u : v;
        };
        for (const auto& [hash, st] : m_entries) {
            if (!st.isValid) continue;
            // Bug 14 guard (see pick_paid_mn): fail-closed on the write-only
            // ban field so a divergent snapshot cannot project a banned MN.
            if (sane_height(st.nPoSeBanHeight) != 0) {
                LOG_INFO << "[MNS] fail-closed: valid MN " << hash.GetHex().substr(0,16)
                         << " carries live PoSe banHeight=" << st.nPoSeBanHeight
                         << " (divergent snapshot) -- excluded from projection";
                continue;
            }
            cands.emplace_back(payee_score(st), hash);
        }
        // dashcore CompareByLastPaid: score ascending, ties broken by
        // proTxHash memcmp ascending (LE-byte, NOT c2pool's CompareTo).
        auto by_last_paid = [](const std::pair<int, uint256>& a,
                               const std::pair<int, uint256>& b) {
            return payee_order_before(a.first, a.second, b.first, b.second);
        };
        if (cands.size() > k) {
            std::partial_sort(cands.begin(), cands.begin() + k, cands.end(),
                              by_last_paid);
            cands.resize(k);
        } else {
            std::sort(cands.begin(), cands.end(), by_last_paid);
        }
        std::vector<uint256> out;
        out.reserve(cands.size());
        for (auto& c : cands) out.push_back(c.second);
        return out;
    }

    std::optional<uint256> find_expected_payee() const
    {
        auto ranked = rank_payee_candidates(1);
        if (ranked.empty()) return std::nullopt;
        return ranked.front();
    }

    /// The masternode at the head of the queue while a later place is still
    /// possible for it, else nullopt. Then the payee of the next block is NOT
    /// certain: it is this one, or it already stands further back and the
    /// payee is somebody behind it. The next block names its payee and settles
    /// it (settle_payment), so this lasts one block.
    std::optional<uint256> uncertain_payee() const
    {
        const auto head = find_expected_payee();
        if (!head) return std::nullopt;
        auto it = m_entries.find(*head);
        if (it == m_entries.end() || it->second.place_certain())
            return std::nullopt;
        return head;
    }

    /// The front of the payment queue, in order: the first `certain_max`
    /// masternodes whose place is certain, and every uncertain one in front of
    /// the last of them. With certain_max == 1 these are exactly the possible
    /// payees of the next block: whoever stands first and is certain is paid,
    /// unless an uncertain one before it really stands where it seems to.
    ///
    /// Nobody whose revive lies in `height`, the block to be paid, or behind
    /// it: a list that arrived ahead of this block has revived it already, and
    /// dashd pays from the list before the block.
    std::vector<QueueSlot> queue_front(size_t certain_max, uint32_t height) const
    {
        std::vector<QueueSlot> out;
        size_t certain = 0;
        // That many entries hold `certain_max` certain ones, or are the queue.
        for (const auto& h : rank_payee_candidates(certain_max + uncertain_places())) {
            const MNState& st = m_entries.at(h);
            if (st.nPoSeRevivedHeight >= height
                && st.nPoSeRevivedHeight != std::numeric_limits<uint32_t>::max())
                continue;
            out.push_back(QueueSlot{h, payee_score(st), st.place_certain(),
                                    st.first_payout_script()});
            if (st.place_certain() && ++certain >= certain_max) break;
        }
        return out;
    }

    // Dump entire current state for persistence (mn_state_db.write_all).
    std::vector<std::pair<uint256, MNState>> snapshot() const
    {
        std::vector<std::pair<uint256, MNState>> out;
        out.reserve(m_entries.size());
        for (const auto& [h, st] : m_entries) {
            out.emplace_back(h, st);
        }
        return out;
    }

    // ─────────────────────────────────────────────────────────────────
    // sync_validity_from_sml — reconcile per-MN liveness from the SML
    // ─────────────────────────────────────────────────────────────────
    //
    // Phase C-PAY Bug 12 fix (2026-05-03), extended by Bug 14 (2026-05-04).
    //
    // **Problem (Bug 12).** PoSe bans aren't tx-driven. Dash Core applies
    // them via consensus rules (CDeterministicMNManager triggers a ban
    // when an MN crosses MAX_PoSe_PENALTY from missed quorums). They
    // never appear as a special tx in any block. So apply_block(), which
    // walks special txs, can never observe them — the MN stays
    // isValid=true in MnStateMachine forever after a real-world ban.
    // find_expected_payee() then deterministically picks that phantom-
    // eligible MN until manually re-snapshotted from RPC.
    //
    // **Problem (Bug 14).** The mirror class on the revive side: when an
    // implicitly-banned MN is later revived by a ProUpServTx, the apply
    // path's revival branch is gated on `nPoSeBanHeight != 0` (mirroring
    // dashcore specialtxman.cpp:361-370). If we never observed the ban
    // (Bug 12 territory), banHeight stays 0 and the gate fails — so
    // nPoSeRevivedHeight stays at its OLD value. find_expected_payee
    // uses max(nLastPaidHeight, nPoSeRevivedHeight) for queue position,
    // so the MN keeps winning as oldest-unpaid until manually reseeded.
    // Live-observed 2026-05-04: MN 13dcc4eb...4e8c, dashd
    // PoSeRevivedHeight=2465346, our state revived=2396789 → 57+ [PAY]
    // MISMATCH all with the same expected= over ~6 hours.
    //
    // **Fix.** The SML feed (Phase C-SML, mnlistdiff p2p messages,
    // root-verified bit-exact against the coinbase's
    // merkleRootMNList) carries the authoritative
    // CSimplifiedMNListEntry::isValid for every active MN. After each
    // successful root MATCH we project that view onto our m_entries.
    // Bug 12 synced isValid alone; Bug 14 extends the contract to the
    // full causally-coupled triple — see "Field-ownership contract"
    // below.
    //
    // **Field-ownership contract** (post-Bug-14):
    //   - SML owns the triple (isValid, nPoSeBanHeight, nPoSeRevivedHeight)
    //     — they're causally one piece of state. SML's isValid is the
    //     boolean projection of dashd's authoritative ban/revive epoch;
    //     when SML flips it we update banHeight + revivedHeight
    //     consistently using current_height as a conservative bound.
    //   - this owns: nLastPaidHeight, nRegisteredHeight, scriptPayout,
    //                collateralOutpoint, nType (timing + identity facets
    //                that are tx-driven and reach us via apply_block)
    //
    // **Sync semantics** (per flip direction):
    //   - false→true (revive): set nPoSeRevivedHeight = max(existing,
    //     current_height) — monotonic, never rolls back; clear
    //     nPoSeBanHeight = 0. After this, apply_block's ProUpServTx
    //     revival branch becomes consistent: the next explicit ProUpServTx
    //     (if any) is a no-op on these fields, not a stale-state trap.
    //   - true→false (ban): set nPoSeBanHeight = current_height ONLY if
    //     not already set (preserve apply_block's exact ban height when
    //     known via tx; SML's view is approximate by ≤ diff cadence).
    //
    // **Why current_height is a safe bound.** SML diffs lag the chain
    // tip by ≤ a small number of blocks (<= the diff request cadence).
    // The actual ban/revive height ≤ current_height always. For the
    // scheduler this means: revivedHeight may be slightly later than
    // chain (worst case: MN gets pushed slightly further back in queue
    // than dashd would — a transient under-payment of 1-2 blocks);
    // banHeight may be slightly later (banned-window length metric is
    // truncated, but ban itself is correctly observed). Both directions
    // are strictly better than the pre-fix behavior of a stuck queue.
    //
    // Idempotent: safe to call after every SML root MATCH (live diff)
    // and once at startup post-load_sml + post-load_into (catches any
    // persisted divergence). O(|SML|) — ~3700 entries on Dash mainnet,
    // microseconds.
    struct SyncFromSmlResult {
        size_t scanned{0};            // SML entries iterated
        size_t matched{0};            // also present in m_entries
        size_t flipped_to_invalid{0}; // m_entries[h].isValid: true → false
        size_t flipped_to_valid{0};   // m_entries[h].isValid: false → true
        size_t revived_height_set{0}; // Bug 14: nPoSeRevivedHeight
                                      // bumped on a flip-to-valid
        size_t ban_height_set{0};     // Bug 14: nPoSeBanHeight set
                                      // on a flip-to-invalid (was 0)
        // SML had it, m_entries didn't. A NO-OP THAT DOES NOT SELF-HEAL.
        //
        // This field used to be commented "apply_block will register on the
        // next ProRegTx for this MN (or the next load() reseed from
        // snapshot)". BOTH of those are FALSE for the case that matters — a
        // masternode PoSe-banned before the set was seeded:
        //   • there is no next ProRegTx. The masternode registered long ago;
        //     ProRegTx is emitted ONCE per registration and will not recur.
        //     Its revive arrives as a ProUpServTx, which apply_block drops
        //     for an unknown proTxHash (revive_dropped_unknown).
        //   • a reseed re-reads the SAME source. If that source was
        //     `protx list valid` it filters the banned masternode out again,
        //     so the reseed reproduces the gap exactly.
        // A comment asserting a recovery that cannot happen is why the gap
        // went unseen; the recovery is SEED COMPLETENESS (seed the REGISTERED
        // set, carrying PoSeBanHeight), not this counter.
        //
        // With a registered-set seed this number is ~0, and a non-zero value
        // is a real anomaly worth reporting — an SML entry we have no record
        // of at all.
        size_t sml_only{0};
    };
    SyncFromSmlResult sync_validity_from_sml(
        const vendor::CSimplifiedMNList& sml,
        uint32_t current_height)
    {
        SyncFromSmlResult r;
        // This IS the ban-state measurement. A fold is the only input this
        // machine has that can carry a consensus PoSe ban, so the height it
        // is dated at is the height up to which "not banned" means something.
        // Recorded before the walk so it holds even when nothing flipped —
        // "nothing flipped" is the most important case to be able to date.
        // The date before it is kept for the block this list arrived ahead of
        // (ban_state_measured_for).
        if (m_ban_state_measured_at != current_height)
            m_ban_state_measured_before = m_ban_state_measured_at;
        m_ban_state_measured_at = current_height;
        std::vector<uint256> reopened;
        for (const auto& sml_entry : sml.mnList) {
            ++r.scanned;
            auto it = m_entries.find(sml_entry.proRegTxHash);
            if (it == m_entries.end()) {
                ++r.sml_only;
                continue;
            }
            ++r.matched;
            if (it->second.isValid == sml_entry.isValid) continue;

            // Flip detected — apply the (isValid, banHeight,
            // revivedHeight) triple update atomically.
            if (sml_entry.isValid) {
                // false→true (revive): clear ban, bump revivedHeight
                // monotonically. Whether the original ban was tx-driven
                // (we observed it via apply_block's ProUpRevTx /
                // ProUpRegTx-key-change branches) or implicit (Bug 12
                // class — dashd's PoSePenalty consensus rule), the SML
                // flipping back to valid is the authoritative signal
                // that the MN is back. Setting revivedHeight here
                // closes the apply_block-revival-gate hole (Bug 14
                // class) for implicit revivals. If the block with the
                // ProUpServTx is still to come, it writes its own height
                // over this one (note_service_update).
                ++r.flipped_to_valid;
                if (current_height > it->second.nPoSeRevivedHeight) {
                    it->second.nPoSeRevivedHeight = current_height;
                    ++r.revived_height_set;
                }
                it->second.nPoSeBanHeight = 0;
            } else {
                // true→false (ban): record banHeight only if we don't
                // already have one. apply_block sets it precisely when
                // the ban is tx-driven (ProUpRevTx, key-change in
                // ProUpRegTx); SML's current_height is an upper bound
                // for the implicit case. Don't clobber a precise
                // height with our approximation.
                ++r.flipped_to_invalid;
                it->second.laterPlaces.clear();   // out of the queue
                if (payment_unproven(it->second, m_ban_state_measured_before))
                    reopened.push_back(it->first);
                if (it->second.nPoSeBanHeight == 0) {
                    it->second.nPoSeBanHeight = current_height;
                    ++r.ban_height_set;
                }
            }
            it->second.isValid = sml_entry.isValid;
        }
        // After the walk, so that the queue holds only what this list calls
        // valid.
        for (const auto& h : reopened) {
            const MNState& st = m_entries.at(h);
            reopen_payment(h, st.first_payout_script(), st.nLastPaidHeight);
        }
        return r;
    }

    /// Masternodes that would be projected as payee: valid, with no live PoSe
    /// ban height. This — NOT size() — is the number to compare against
    /// dashd's `protx list valid`. size() counts REGISTERED masternodes, and
    /// the two moving in opposite directions is precisely the defect the
    /// bridge's wholesale sync_validity_from_sml() fold exists to fix.
    size_t eligible_size() const
    {
        constexpr uint32_t SENTINEL = std::numeric_limits<uint32_t>::max();
        size_t n = 0;
        for (const auto& [hash, st] : m_entries) {
            if (!st.isValid) continue;
            const uint32_t ban =
                (st.nPoSeBanHeight == SENTINEL) ? 0u : st.nPoSeBanHeight;
            if (ban != 0) continue;
            ++n;
        }
        return n;
    }

    /// Masternodes PRESENT in the set but payee-INELIGIBLE (PoSe-banned).
    /// size() - eligible_size().
    ///
    /// This exists so a caller can tell "no masternode needed reinstating"
    /// apart from "reinstatement is structurally impossible here". A set
    /// seeded from `protx list valid` carries ZERO ineligible entries — not
    /// because none were banned, but because the banned ones were filtered
    /// out — and in such a set no ProUpServTx revive can ever find an entry
    /// to revive, so a "REINSTATED: 0" is not a measurement.
    size_t ineligible_size() const { return m_entries.size() - eligible_size(); }

    /// What the installed SML hook says about a proTxHash, verbatim (nullopt
    /// = absent from the SML / no hook). Exposed so a caller's fail-closed
    /// diagnostic can NAME the masternode it projected and state whether the
    /// SML considers it valid, instead of listing hypotheses.
    std::optional<bool> sml_opinion(const uint256& h) const
    {
        if (!m_sml_validity) return std::nullopt;
        return m_sml_validity(h);
    }

    /// True when the installed SML is new enough to speak about `height`.
    /// Exposed so a caller's fail-closed diagnostic can say "the SML is
    /// STALE" rather than "the SML had no opinion", which are different
    /// operator actions.
    bool sml_covers(uint32_t height) const
    {
        // Caller never declared a height: pre-gate behaviour, unchanged.
        if (!m_sml_height_known) return true;
        // Declared, but zero — warm restart with no height restored, or a
        // list/height pair that desynchronised. FAIL CLOSED: an undated
        // attestation cannot license a permanent exclusion.
        if (m_sml_height == 0) return false;
        return m_sml_height >= height;
    }

    /// ─────────────────────────────────────────────────────────────────────
    /// readjudicate_payee — the ON-DEMAND arm of the PoSe repair
    /// ─────────────────────────────────────────────────────────────────────
    ///
    /// THE DEFECT THIS CLOSES, measured on mainnet (contabo daemonless soak,
    /// anchor 2513000):
    ///
    ///     h=2513000  protx list valid 2068  projected payee PRESENT   <- fold
    ///     h=2513400                   2068  PRESENT
    ///     h=2513488                   2066  ABSENT   <- PoSe-banned in here
    ///     h=2513489                   2066  ABSENT   <- we projected it anyway
    ///     next scheduled fold point   2513500        <- ELEVEN BLOCKS LATE
    ///
    /// The fold MECHANISM was right; its GRANULARITY was wrong. A ban landing
    /// strictly INSIDE a fold interval is invisible to fold points, and the
    /// reactive walk that does fire at the mismatch was consulting a list up
    /// to `fold_interval - 1` blocks stale.
    ///
    /// Shrinking the interval is the wrong fix twice over: it pays a network
    /// round trip continuously, AND it still leaves a window. Asking AT the
    /// mismatch pays a round trip only when a mismatch actually happens, and
    /// leaves NO window — the list is dated at the very height being judged.
    ///
    /// CONTRACT. `sml` MUST be dated exactly at `height` and MUST already have
    /// been DIP-4 client-verified by the caller (historical_sml.hpp). This
    /// function does not authenticate; it adjudicates. `height` must be the
    /// height of the pending mismatch AND the current apply cursor — both are
    /// checked, and a mismatch on either is a refusal, never an attempt.
    ///
    /// WHY A LIST DATED AT `height` IS THE RIGHT JUDGE. dashd chooses block
    /// H's payee from the list as of H-1, so a masternode banned exactly AT H
    /// would still have been paid at H. We only get here because the projected
    /// masternode was NOT paid, so any ban this list attests for it either
    /// predates H (the case we are repairing) or is simultaneous with H — and
    /// in the simultaneous case the masternode is genuinely out from H onward,
    /// so retiring it with banHeight=H is exactly right for every later block.
    ///
    /// The ACCEPTANCE evidence is unchanged and unrelaxed: the accepted
    /// candidate's scriptPayout must EXACTLY equal an output this block pays.
    /// A better-dated list buys a better attestation; it never buys a guess.
    ///
    /// NO BUDGET IS SPENT. The budgeted case (the live SML, in apply_block) is bounded
    /// because it acts on the LIVE TIP list — an approximation, dated
    /// elsewhere, that could in principle license a wrong permanent demotion.
    /// This walk acts on a list whose merkle root is committed in the coinbase
    /// of the very block being adjudicated, so the bound that matters is on
    /// the number of ROUND TRIPS, which is the caller's on-demand fold cap.
    /// Charging both would make one legitimate ban cost two budgets.
    ReadjudicateResult readjudicate_payee(const dash::coin::BlockType& block,
                                          uint32_t height,
                                          const vendor::CSimplifiedMNList& sml)
    {
        ReadjudicateResult out;
        if (!m_pending.present) {
            out.refusal = "there is no pending payee mismatch to re-adjudicate";
            return out;
        }
        if (m_pending.height != height) {
            out.refusal = "the pending mismatch is at h="
                        + std::to_string(m_pending.height) + ", not h="
                        + std::to_string(height);
            return out;
        }
        // BACKSTOP, not enforcement. The lane pauses its replay while the
        // request is outstanding, so nothing can move the cursor between the
        // mismatch and this call — and mutation testing agrees: deleting this
        // guard produces no red today. It is kept because the load-bearing
        // pause lives in ANOTHER file, and a future caller that reaches here
        // by a third route must not adjudicate a height it is not standing on.
        if (m_last_applied_height != height) {
            out.refusal = "the apply cursor has moved to h="
                        + std::to_string(m_last_applied_height)
                        + " since the mismatch at h=" + std::to_string(height)
                        + " — refusing to adjudicate a height we are no longer"
                          " standing on";
            return out;
        }
        if (block.m_txs.empty()) {
            out.refusal = "the block carries no coinbase to cross-check against";
            return out;
        }

        // The attestation source for THIS walk is the passed list and nothing
        // else. m_sml_validity (the live tip list) is deliberately not
        // consulted: mixing a tip-dated opinion into a height-exact
        // adjudication would reintroduce the staleness this exists to remove.
        std::map<uint256, bool> attested;
        for (const auto& e : sml.mnList) attested[e.proRegTxHash] = e.isValid;
        auto attest = [&attested](const uint256& h) -> std::optional<bool> {
            auto it = attested.find(h);
            if (it == attested.end()) return std::nullopt;
            return it->second;
        };
        auto paid_in_cb = [&block](const std::vector<unsigned char>& script) {
            if (script.empty()) return false;
            for (const auto& vout : block.m_txs[0].vout)
                if (vout.scriptPubKey.m_data == script) return true;
            return false;
        };

        // The list just applied may have opened a place (reopen_payment).
        note_open_places(m_pending.ranked, height);
        const Settlement set =
            settle_payment(m_pending.ranked, attest, paid_in_cb);
        if (set.refusal) {
            out.refusal = std::string("the masternode list dated exactly at h=")
                        + std::to_string(height) + " does not license a repair: "
                        + set.refusal;
            return out;
        }

        commit_settlement(set, m_pending.ranked, height);
        out.recovered = true;
        out.excluded  = set.excluded.size();
        if (set.paid.size() == 1) out.accepted = m_pending.ranked[set.paid.front()].protx;
        LOG_WARNING << "[MNS-SM] ON-DEMAND PoSe RE-ADJUDICATION h=" << height
                    << ": projected payee(s) [" << slot_names(m_pending.ranked, set.excluded)
                    << "] attested INVALID by the masternode list dated EXACTLY"
                       " at h=" << height << " (DIP-4 client-verified against"
                       " this block's own coinbase commitment) — excluded"
                       " for the rest of this replay with banHeight=" << height
                    << " (REVOCABLE: the entry is KEPT, so a later ProUpServTx"
                       " revive reinstates it — see ApplyResult::revived); "
                    << set.moved.size() << " masternode(s) in front moved to a"
                       " later possible place; payment attributed to ["
                    << slot_names(m_pending.ranked, set.paid)
                    << "] whose payout script matches this coinbase exactly. No"
                       " demotion-walk budget was spent: this list is not an"
                       " approximation of the height it judges, it IS that"
                       " height.";
        m_pending = PendingPayeeAdjudication{};
        return out;
    }

    // Process a single block. Mutates state per dashcore's
    // RebuildListFromBlock algorithm. Returns counts for logging.
    ApplyResult apply_block(const dash::coin::BlockType& block,
                            uint32_t height)
    {
        ApplyResult r;

        // ── Pass 0: forward-only guard + payee projection ──────────
        // dashcore connects blocks strictly forward; mirror that here so a
        // duplicated or out-of-order delivery can NEVER mutate this state.
        // (Soak-found 2026-07-22: one extra attribution pass over an
        // already-applied block shifted a shared-payoutAddress group's
        // payment cursor one slot ahead permanently -> intermittent
        // bad-cb-payee on the embedded serve arm.)
        if (m_last_applied_height != 0 && height <= m_last_applied_height) {
            r.skipped_out_of_order = true;
            r.total_after = m_entries.size();
            return r;
        }

        // Forward-CONTIGUITY guard (E4 re-soak fix, shared-address cursor
        // lag): dashcore's BuildNewListFromBlock folds every block in
        // sequence — the payee mark at height N is computed on the list
        // that folded N-1. A gap (height > cursor + 1) means dashd
        // advanced the payment queue at blocks we never saw; folding this
        // block on the stale queue would attribute its payment to an
        // earlier queue slot than dashd did. With shared payout addresses
        // that wrong-specific-MN advance passes the pass-3 script
        // cross-check (same address) and stays silently wrong until an
        // address-group boundary — where the arm serves bad-cb-payee.
        // Refuse the whole apply; the caller fails closed + re-seeds an
        // authoritative snapshot (never guess across a gap).
        if (m_last_applied_height != 0
            && height > m_last_applied_height + 1) {
            r.gap_detected = true;
            r.total_after = m_entries.size();
            LOG_WARNING << "[MNS-SM] PAYEE APPLY GAP: block h=" << height
                        << " on cursor h=" << m_last_applied_height
                        << " (" << (height - m_last_applied_height - 1)
                        << " block(s) never folded) — apply refused"
                           " (fail closed, re-seed required)";
            return r;
        }

        // Dash Core v24 switch for THIS block (v24_activation.hpp): the CbTx
        // version the block states (4 exactly when v24 is active) decides how
        // it folds; the pushed activation height only cross-checks it. A v24
        // statement below the earliest possible activation is a block dashd
        // rejects: refused before any mutation.
        {
            const auto sw = v24_block_switch(height, m_v24_height, block_cbtx_version(block), m_v24_earliest,
                                             m_v20_height);
            if (sw.invalid) {
                r.refused = *sw.invalid;
                r.total_after = m_entries.size();
                LOG_WARNING << "[MNS-SM] block h=" << height << " REFUSED: " << r.refused
                            << " — dashd rejects this block; apply skipped, cursor stays at h="
                            << m_last_applied_height;
                return r;
            }
            if (sw.contradiction) {
                const uint64_t n = ++m_v24_contradictions;
                if (n <= 3 || n % 100 == 0)
                    LOG_ERROR << "[MNS-SM] " << *sw.contradiction << " (contradictions=" << n << ")";
            }
            m_block_v24 = std::make_pair(height, sw.active);
        }

        // Consensus pre-scan (v23.1.9 port), BEFORE any mutation: a block
        // dashd rejects is refused whole — see ApplyResult::refused.
        if (auto why = consensus_refusal(block, height)) {
            r.refused = *why;
            r.total_after = m_entries.size();
            LOG_WARNING << "[MNS-SM] block h=" << height << " REFUSED: "
                        << r.refused << " — dashd rejects this block; apply"
                           " skipped, cursor stays at h="
                        << m_last_applied_height;
            return r;
        }

        // dashcore BuildNewListFromBlock computes the payee from the
        // PRE-block list (oldList.GetMNPayee(pindexPrev)) BEFORE folding
        // this block's special txs; the mark lands after passes 1/2 (and
        // only if the MN survived them — newList.HasMN). Mirror exactly.
        //
        // We keep the front of the queue, not just the winner. ranked[0] IS
        // what find_expected_payee() returns, so the ordinary path is
        // unchanged; the rest is for a masternode whose place is not certain
        // and for the SML-attested PoSe-ban recovery, both in pass 3. It is
        // computed HERE, from the PRE-block state, because that is the list
        // dashd projects from.
        std::vector<QueueSlot> ranked = queue_front(kPayeeCandidates, height);
        const std::optional<uint256> projected =
            ranked.empty() ? std::optional<uint256>{}
                           : std::optional<uint256>{ranked.front().protx};
        r.projected_payee = projected;

        // -- Pre-block payout snapshot (dashd payment ordering) ----
        // dashd pays block H's masternode from the PRE-block list: payments.cpp
        // GetBlockTxOuts reads oldList.GetMNPayee(pindexPrev)->pdmnState->
        // scriptPayout, i.e. the payout AS OF H-1, BEFORE this block's special
        // txs are folded (deterministicmns.cpp BuildNewListFromBlock applies the
        // ProUpRegTx only afterwards). The pass-3 coinbase cross-check below must
        // therefore compare against that pre-block script, NOT the entry pass 1
        // is about to rewrite. queue_front() has captured it for every slot,
        // before pass 1 -- exactly as DmlFoldEngine::fold_block captures
        // payee_script_pre (replay_fold_engine.hpp). Without it, when the
        // projected payee's OWN ProUpRegTx rides the
        // very block it is paid in (mainnet h=2525714, proTx f5a49888...:
        // scriptPayout a7f7252d -> Xv4Ys1mi in-block, coinbase pays the pre-block
        // a7f7252d), pass 1 rewrites scriptPayout to Xv4Ys1mi and pass 3 no longer
        // finds the paid script -- a FALSE payee_desync that fail-closes the
        // daemonless bridge.
        // The script dashd's coinbase must carry for a payee is the operator's
        // for a full (bps == 10000) operator split, the owner's otherwise
        // (masternode/payments.cpp:65-79; see MNState::first_payout_script).

        // Past the guards, so this block WILL be applied: any pending
        // re-adjudication belongs to an earlier height and is now unusable
        // (its `ranked` was computed on a list this block is about to change).
        // Dropping it here is what makes pending_payee_adjudication() mean
        // "the cursor is standing on an unresolved mismatch" and nothing else.
        m_pending = PendingPayeeAdjudication{};

        // ── Pass 1: special-tx records ─────────────────────────────
        // Walk all non-coinbase txs (i=1+). The order of types within
        // a block is whatever the miner included; dashcore handles
        // them in tx-list order via the if/else-if chain.
        const bool v24_on = v24_at(height);
        // Dash Core applies the block's transactions in their order
        // (RebuildListFromBlock). A quorum commitment punishes its failed
        // members and may ban one, and a ProUpServTx behind it in the SAME
        // block then revives it. The lists of the block before and of this one
        // both say "valid", so no list shows it.
        bool failed_member_before = false;
        for (size_t i = 1; i < block.m_txs.size(); ++i) {
            const auto& tx = block.m_txs[i];
            if (commitment_may_ban(tx)) failed_member_before = true;
            if (v24_on) {
                // Dash Core v24: every provider type, v3 payloads and
                // shared masternodes (v24_state.hpp). The pre-scan has
                // already dry-run each transition.
                if ((tx.type >= 1 && tx.type <= 4) || tx_type_is_v24_provider(tx.type)) {
                    if (!tx.extra_payload.empty()) apply_provider_tx_v24(tx, height, failed_member_before, r);
                }
                continue;
            }
            if (tx.type < 1 || tx.type > 4) continue;
            if (tx.extra_payload.empty()) continue;
            switch (tx.type) {
              case 1: { // PROVIDER_REGISTER
                vendor::CProRegTx ptx;
                if (!vendor::parse_protx_payload(tx.extra_payload, ptx)) {
                    LOG_WARNING << "[MNS-SM] CProRegTx parse failed h=" << height;
                    break;
                }
                uint256 proRegTxHash = compute_tx_hash(tx);
                MNState st;
                st.nVersion          = ptx.nVersion;
                st.nType             = ptx.nType;
                st.nRegisteredHeight = height;
                st.nLastPaidHeight   = 0;
                st.isValid           = true;
                // collateralOutpoint resolution: null hash means
                // "this tx's own output at index N is the collateral".
                if (ptx.collateralOutpoint.hash.IsNull()) {
                    st.collateralOutpoint.hash  = proRegTxHash;
                    st.collateralOutpoint.index = ptx.collateralOutpoint.index;
                } else {
                    st.collateralOutpoint = ptx.collateralOutpoint;
                }
                st.keyIDOwner        = ptx.keyIDOwner;
                // STORE CONTRACT: canonical BASIC (#1327 seed ingest / fold_proupreg
                // parity) — a v1 (LEGACY_BLS) payload carries the legacy wire encoding
                // of the SAME G1 point; storing it raw makes every later byte-compare
                // see a phantom operator change.
                st.pubKeyOperator    = vendor::opkey_to_basic(
                    ptx.pubKeyOperator, ptx.nVersion < vendor::ProTxVersion::BASIC_BLS);
                st.keyIDVoting       = ptx.keyIDVoting;
                st.nOperatorReward   = ptx.nOperatorReward;
                st.scriptPayout.m_data = ptx.scriptPayout.m_data;
                // Dash Core: a service whose address is not valid is an
                // EMPTY MnNetInfo, and a registration with an empty netInfo
                // starts BANNED until a ProUpServTx (specialtxman.cpp
                // BuildNewListFromBlock; v23.1.7 and v24.0.0).
                st.netInfo           = ptx.netInfo.canonical();
                if (ptx.netInfo.IsEmpty()) {
                    st.nPoSeBanHeight = height;
                    st.isValid        = false;
                }
                // The ProRegTx IS the split's registration: nOperatorReward
                // is immutable from here on and scriptOperatorPayout is
                // provably unset until a ProUpServTx (which we also parse)
                // sets it. The payout set is PROVEN by construction.
                st.payoutSplitProvenance = MNState::SPLIT_KNOWN;
                if (ptx.nType == vendor::MnType::EVO) {
                    st.platformNodeID    = ptx.platformNodeID;
                    st.platformP2PPort   = ptx.platformP2PPort;
                    st.platformHTTPPort  = ptx.platformHTTPPort;
                }
                // Replace any existing MN sharing the same collateral
                // outpoint (external-collateral re-registration case
                // — dashcore specialtxman.cpp:267-279).
                auto coll_it = m_collateral_index.find(st.collateralOutpoint);
                if (coll_it != m_collateral_index.end()) {
                    m_entries.erase(coll_it->second);
                    m_collateral_index.erase(coll_it);
                }
                m_collateral_index[st.collateralOutpoint] = proRegTxHash;
                m_entries.emplace(proRegTxHash, std::move(st));
                ++r.registered;
                break;
              }
              case 2: { // PROVIDER_UPDATE_SERVICE
                vendor::CProUpServTx ptx;
                if (!vendor::parse_protx_payload(tx.extra_payload, ptx)) {
                    LOG_WARNING << "[MNS-SM] CProUpServTx parse failed h=" << height;
                    break;
                }
                auto it = m_entries.find(ptx.proTxHash);
                if (it == m_entries.end()) {
                    // NOT a benign no-op. A ProUpServTx is the ONLY way a
                    // PoSe-banned masternode gets revived, and the only
                    // insertion paths this machine has are the seed and
                    // ProRegTx — neither of which will ever produce an entry
                    // for a masternode that registered long before the seed
                    // and was banned before it. Dropping this silently is how
                    // a seed built from `protx list valid` (which filters
                    // banned masternodes OUT) puts our payment queue
                    // permanently one slot ahead of dashd's. Count it and
                    // NAME it.
                    ++r.revive_dropped_unknown;
                    LOG_WARNING
                        << "[MNS-SM] ProUpServTx h=" << height << " for proTx "
                        << ptx.proTxHash.GetHex().substr(0, 16)
                        << " DROPPED: no entry in this masternode set. If that"
                           " masternode was PoSe-banned when the set was"
                           " seeded, the seed was `valid`-filtered and is"
                           " INCOMPLETE — dashd has just put this masternode"
                           " back in the payment queue and we cannot, so every"
                           " later payee projection is one queue slot ahead."
                           " Re-seed from `protx list registered true` / a"
                           " registered-set checkpoint anchor.";
                    break;
                }
                it->second.netInfo = ptx.netInfo.canonical();
                it->second.scriptOperatorPayout.m_data =
                    ptx.scriptOperatorPayout.m_data;
                // Consensus (bad-protx-operator-payee) only ACCEPTS a
                // ProUpServTx carrying an operator payout script when the
                // MN's registered nOperatorReward != 0. If we hold bps==0
                // while the chain just proved bps>0, our bps is a
                // filtered/legacy-seed zero — the split is UNPROVEN until
                // the next canonical payment reveals it (pass-3 adoption).
                if (!ptx.scriptOperatorPayout.m_data.empty()
                    && it->second.nOperatorReward == 0
                    && it->second.payoutSplitProvenance
                           == MNState::SPLIT_KNOWN) {
                    it->second.payoutSplitProvenance = MNState::SPLIT_UNKNOWN;
                    LOG_WARNING
                        << "[MNS-SM] ProUpServTx h=" << height << " mn="
                        << ptx.proTxHash.GetHex().substr(0, 16)
                        << " sets an operator payout script while this state"
                           " holds nOperatorReward=0 — consensus proves the"
                           " real bps>0. Split demoted to SPLIT_UNKNOWN"
                           " (cause=mn-payout-split-unprovable when"
                           " scheduled) until observed.";
                }
                if (ptx.nType == vendor::MnType::EVO) {
                    it->second.platformNodeID = ptx.platformNodeID;
                    if (ptx.nVersion < vendor::ProTxVersion::EXT_ADDR) {
                        it->second.platformP2PPort  = ptx.platformP2PPort;
                        it->second.platformHTTPPort = ptx.platformHTTPPort;
                    }
                }
                // PoSe revive (dashcore specialtxman.cpp:361-370). This is
                // also what makes every PERMANENT exclusion this machine
                // records REVOCABLE: the demotion walk and the on-demand
                // re-adjudication both retire a masternode by setting a
                // NONZERO banHeight and leaving the entry in place, precisely
                // so this branch can undo it when the chain says so.
                if (it->second.nPoSeBanHeight != 0) {
                    revive_entry(it->second, height);
                    ++r.revived;
                } else {
                    note_service_update(it, height, failed_member_before, r);
                }
                ++r.updated;
                break;
              }
              case 3: { // PROVIDER_UPDATE_REGISTRAR
                vendor::CProUpRegTx ptx;
                if (!vendor::parse_protx_payload(tx.extra_payload, ptx)) {
                    LOG_WARNING << "[MNS-SM] CProUpRegTx parse failed h=" << height;
                    break;
                }
                auto it = m_entries.find(ptx.proTxHash);
                if (it == m_entries.end()) break;
                // #154 h=2526494 payee-desync class: the stored side is canonical
                // BASIC; a v1 ProUpRegTx payload encodes the SAME point in the LEGACY
                // scheme (h=2525069: 04c4... wire vs 84c4... stored). A raw byte
                // compare manufactures a phantom operator change -> spurious
                // dashd-semantics PoSe-ban -> SML-fold revive re-orders the payment
                // queue -> fail-closed one cycle later. dashd compares deserialized
                // points (CBLSLazyPublicKey), so canonicalize-then-compare is the
                // scheme-faithful equivalent (canonical serialization is injective).
                const auto incoming_opkey_basic = vendor::opkey_to_basic(
                    ptx.pubKeyOperator, ptx.nVersion < vendor::ProTxVersion::BASIC_BLS);
                // Seeded masternodes used to carry their key as dashd prints
                // it (LEGACY bytes for a v1 state), so this compare turned an
                // unchanged key into an operator change: reset, ban and a
                // cleared operator payout Core never applies (a wrong payee /
                // operator split, an invalid block). Every ingest now stores
                // canonical basic bytes; compare those (stored_opkey_is_point).
                const bool key_changed =
                    !stored_opkey_is_point(it->second, incoming_opkey_basic);
                it->second.pubKeyOperator   = incoming_opkey_basic;
                it->second.keyIDVoting      = ptx.keyIDVoting;
                it->second.scriptPayout.m_data = ptx.scriptPayout.m_data;
                if (key_changed) {
                    // dashcore: ResetOperatorFields + BanIfNotBanned
                    // (deterministicmns.cpp; dmnstate.h ResetOperatorFields
                    // clears addr, scriptOperatorPayout, nRevocationReason,
                    // platformNodeID — the new operator must ProUpServTx its
                    // own service + payout script). The old code banned but
                    // KEPT the previous operator's payout script; had the MN
                    // been revalidated (SML fold) and scheduled, the builder
                    // would have paid a script dashd no longer pays —
                    // the h=2516595 bad-cb-payee class. The split itself
                    // stays PROVEN: bps is immutable, and the operator
                    // script is now provably unset.
                    it->second.nPoSeBanHeight = height;
                    it->second.isValid        = false;
                    it->second.laterPlaces.clear();   // out of the queue
                    it->second.netInfo        = vendor::LegacyNetService{};
                    it->second.scriptOperatorPayout.m_data.clear();
                    it->second.nRevocationReason =
                        vendor::CProUpRevTx::REASON_NOT_SPECIFIED;
                    it->second.platformNodeID = uint160{};
                }
                ++r.updated;
                break;
              }
              case 4: { // PROVIDER_UPDATE_REVOKE
                vendor::CProUpRevTx ptx;
                if (!vendor::parse_protx_payload(tx.extra_payload, ptx)) {
                    LOG_WARNING << "[MNS-SM] CProUpRevTx parse failed h=" << height;
                    break;
                }
                auto it = m_entries.find(ptx.proTxHash);
                if (it == m_entries.end()) break;
                it->second.nPoSeBanHeight   = height;
                it->second.isValid          = false;
                it->second.laterPlaces.clear();       // out of the queue
                it->second.nRevocationReason = ptx.nReason;
                // dashcore ResetOperatorFields (dmnstate.h): the revoked
                // operator's service AND payout script go with the key —
                // a revived MN's new operator sets its own via
                // ProUpServTx. Keeping the stale script was the same
                // pay-a-script-dashd-does-not class as the type-3 case.
                it->second.pubKeyOperator.fill(0);
                it->second.netInfo          = vendor::LegacyNetService{};
                it->second.scriptOperatorPayout.m_data.clear();
                it->second.platformNodeID   = uint160{};
                ++r.revoked;
                break;
              }
            }
        }

        // ── Pass 2: collateral spends ──────────────────────────────
        // Walk all non-coinbase txs again; for each vin, check if it
        // spends a known MN's collateral. dashcore does this AFTER
        // pass 1 — we mirror.
        for (size_t i = 1; i < block.m_txs.size(); ++i) {
            const auto& tx = block.m_txs[i];
            for (const auto& in : tx.vin) {
                auto it = m_collateral_index.find(in.prevout);
                if (it == m_collateral_index.end()) continue;
                m_entries.erase(it->second);
                m_collateral_index.erase(it);
                ++r.spent;
            }
        }

        // ── Pass 3: payee resolution (PROJECTION, dashd-exact) ─────
        // dashcore evo/deterministicmns.cpp BuildNewListFromBlock: mark the
        // PROJECTED payee (computed pass 0 from the pre-block list), not an
        // MN inferred from scanning coinbase outputs. Observation-based
        // attribution (the pre-2026-07 code) re-derived the paid MN with
        // pick_paid_mn per matching output; that inference is not
        // idempotent under duplicated/replayed applies within a
        // shared-payoutAddress group and once wrong stayed wrong forever
        // (self-perpetuating one-slot-ahead group cursor; soak-found
        // bad-cb-payee at ~10% of embedded serves). The coinbase is now
        // only the CROSS-CHECK: an accepted block by definition pays
        // dashd's projected MN, so if it does not pay OURS, our queue has
        // desynced — report payee_desync, attribute nothing, and let the
        // caller fail closed + re-seed (never guess).
        //
        // The one exception is a masternode in front whose place is not
        // certain (MNState::laterPlaces): that the block pays somebody behind
        // it is then no desync but the answer. settle_payment() has the rule.
        if (projected && !block.m_txs.empty()) {
            // Exact script-equality against a coinbase output. Reused by the
            // recovery walk below — "the accepted candidate's script matches
            // an output the block actually pays" is the ONLY acceptance
            // evidence, and it is never relaxed to "close enough".
            auto paid_in_cb = [&](const std::vector<unsigned char>& script) {
                if (script.empty()) return false;
                for (const auto& vout : block.m_txs[0].vout) {
                    if (vout.scriptPubKey.m_data == script) return true;
                }
                return false;
            };
            // Mirrors dashcore's newList.HasMN(payee->proRegTxHash): a
            // payee whose MN was removed by THIS block's passes 1/2 is
            // silently skipped (no mark, no desync).
            const bool payee_left =
                ranked.front().certain && m_entries.count(*projected) == 0;
            if (!payee_left) {
                note_open_places(ranked, height);
                // Cross-check the coinbase against the PRE-block payouts
                // (captured at pass 0), mirroring dashd GetBlockTxOuts. The
                // live SML is asked only if the payment does not fit.
                const Settlement set = settle_payment(
                    ranked,
                    [this, height](const uint256& h) { return sml_attest(h, height); },
                    paid_in_cb);
                const bool over_budget = !set.refusal
                    && m_sml_recovered_total + set.excluded.size() > m_sml_recovery_cap
                    && !set.excluded.empty();
                if (over_budget)
                    LOG_WARNING << "[MNS-SM] SML BAN-RECOVERY REFUSED h=" << height
                                << ": " << set.excluded.size()
                                << " further exclusion(s) would exceed the"
                                   " per-bridge cap of " << m_sml_recovery_cap
                                << " (already used " << m_sml_recovered_total
                                << ") — failing closed instead of overriding the"
                                   " projection wholesale";
                if (!set.refusal && !over_budget) {
                    commit_settlement(set, ranked, height);
                    r.places_moved    = set.moved.size();
                    r.payee_ambiguous = set.paid.size() > 1;
                    r.paid            = r.payee_ambiguous ? 0
                        : m_entries.count(ranked[set.paid.front()].protx);
                    r.sml_recovered   = set.excluded.size();
                    m_sml_recovered_total += set.excluded.size();
                    if (!set.excluded.empty())
                        LOG_WARNING
                            << "[MNS-SM] SML BAN-RECOVERY h=" << height
                            << ": projected payee(s) ["
                            << slot_names(ranked, set.excluded)
                            << "] attested INVALID by the SML (consensus PoSe ban, not"
                               " tx-visible) — excluded for the rest of this replay"
                               " with banHeight=" << height
                            << " (REVOCABLE: the entry is KEPT, so a later ProUpServTx"
                               " revive reinstates it); payment attributed to ["
                            << slot_names(ranked, set.paid)
                            << "] whose payout script matches this coinbase exactly"
                               " (bridge total " << m_sml_recovered_total << "/"
                            << m_sml_recovery_cap << ")";
                    // The accepted coinbase also attests the paid MN's
                    // CURRENT operator-reward split — cross-check a KNOWN
                    // split / prove an UNKNOWN one (incident h=2516595).
                    if (set.paid.size() == 1 && set.excluded.empty()) {
                        auto it = m_entries.find(ranked[set.paid.front()].protx);
                        if (it != m_entries.end())
                            observe_payout_split(it, block, height, r);
                    }
                } else {
                    r.payee_desync = true;
                    // Keep the PRE-block queue alive so a caller that goes and
                    // fetches a masternode list dated exactly at this height
                    // can re-adjudicate ONLY this decision, without re-applying
                    // a block the forward-only cursor would refuse.
                    m_pending.present   = true;
                    m_pending.height    = height;
                    m_pending.ranked    = ranked;
                    m_pending.projected = projected;
                    LOG_WARNING << "[MNS-SM] PAYEE DESYNC h=" << height
                                << ": coinbase does not pay projected MN "
                                << projected->GetHex().substr(0, 16)
                                << " — attribution withheld (fail closed)";
                }
            }
        }

        m_last_applied_height = height;
        r.total_after = m_entries.size();
        return r;
    }

private:
    // ─────────────────────────────────────────────────────────────────────
    // observe_payout_split — read the paid MN's split off the canonical
    // coinbase (incident h=2516595 bad-cb-payee)
    // ─────────────────────────────────────────────────────────────────────
    //
    // Precondition: pass 3 verified the coinbase pays `it`'s
    // first_payout_script() — the projection matched, so the coinbase's MN
    // payment outputs describe THIS MN's current payout set as dashd computed
    // it. dashd masternode/payments.cpp:65-79 (GetBlockTxOuts), verbatim:
    //
    //     operatorReward = 0;
    //     if (nOperatorReward != 0 && scriptOperatorPayout != CScript()) {
    //         operatorReward    = (masternodeReward * nOperatorReward) / 10000;
    //         masternodeReward -= operatorReward;
    //     }
    //     if (masternodeReward > 0) emplace_back(masternodeReward, scriptPayout);
    //     if (operatorReward  > 0) emplace_back(operatorReward,  scriptOperatorPayout);
    //
    // so the MN payment is an output SET whose shape depends on bps:
    //   no operator script / bps 0 : {owner: share}
    //   0 < bps < 10000           : {owner: share - op, operator: op} with
    //                               op = floor(share * bps / 10000), and
    //                               {owner: share} alone when op floors to 0
    //   bps == 10000              : {operator: share} — owner remainder is 0,
    //                               so there is NO owner output at all
    // (mainnet 2549648/49/50, 2550029, 2562669/70/71: four anchor rows with
    // bps=10000, each paid as one output to the operator script).
    //
    // Superblock safety WITHOUT knowing the superblock cycle: the demotion
    // checks are pure presence/consistency scans over ALL coinbase outputs
    // (extra treasury outputs cannot un-match a set that is present), and
    // the adoption paths require an UNAMBIGUOUS output shape — exactly one
    // (single-owner proof) or exactly two (split derivation, floor-verified:
    // an unrelated output passes floor-consistency for a ceil-derived bps
    // only with probability ~(own+op)/10000 per duff-exactness, ~1e-4) non-
    // OP_RETURN outputs — which a funded superblock coinbase (many treasury
    // outputs) never presents.
    void observe_payout_split(Entries::iterator it, const BlockType& block,
                              uint32_t height, ApplyResult& r)
    {
        MNState& st = it->second;
        if (st.scriptPayout.m_data.empty()) return;
        const auto& outs = block.m_txs[0].vout;

        // Shape scan: non-OP_RETURN outputs; owner-script matches.
        std::vector<size_t> owner_idx, other_idx;
        for (size_t i = 0; i < outs.size(); ++i) {
            const auto& sc = outs[i].scriptPubKey.m_data;
            if (sc.empty() || sc[0] == 0x6a) continue;   // credit-pool burn / OP_RETURN
            if (sc == st.scriptPayout.m_data) owner_idx.push_back(i);
            else                              other_idx.push_back(i);
        }
        // owner_idx MAY be empty here: a bps == 10000 masternode whose
        // operator script differs from its owner script is paid at the
        // operator script only (no owner output — dashd :74 skips a zero
        // remainder). The checks below scan for the expected output SET
        // rather than assuming an owner output exists.

        const auto floor_split = [](int64_t total, uint16_t bps) -> int64_t {
            return (total * static_cast<int64_t>(bps)) / 10000;
        };

        const bool expect_operator_out =
            st.nOperatorReward > 0 && st.nOperatorReward <= 10000
            && !st.scriptOperatorPayout.m_data.empty();

        // Superblock heights: a lone treasury payee presents the same
        // 2-output shape as an operator split and can floor-verify against
        // a plausible bps — adoption/shape-demotion are ambiguous there.
        const bool ambiguous_height =
            m_is_superblock_height && m_is_superblock_height(height);

        if (st.payoutSplitProvenance == MNState::SPLIT_KNOWN) {
            if (expect_operator_out) {
                // The output SET dashd's GetBlockTxOuts derives from OUR
                // fields must be present. Presence/consistency scan only, so
                // it is valid at any height class (superblock included).
                bool consistent = false;
                if (st.nOperatorReward == 10000) {
                    // Full operator share: operatorReward == masternodeReward,
                    // the owner remainder is 0 and dashd (:74) emits NO owner
                    // output — the ONE MN output is the operator's, for the
                    // whole share. Every value v satisfies
                    // floor(v * 10000 / 10000) == v, so presence of a
                    // non-zero output at the operator script IS the whole
                    // check. When the operator script equals the owner
                    // script this is the same single output pass 3 matched;
                    // demanding a second one is the 2026-10-28 false desync.
                    for (const auto& o : outs) {
                        if (o.value > 0
                            && o.scriptPubKey.m_data
                                   == st.scriptOperatorPayout.m_data) {
                            consistent = true;
                            break;
                        }
                    }
                } else {
                    // 0 < bps < 10000: the exact (owner, operator) pair must
                    // be present and floor-consistent with OUR bps.
                    // NOTE the operator script MAY equal the owner script (an
                    // operator paid to the owner's address): scan ALL non-burn
                    // outputs as operator candidates, excluding only the
                    // output standing as owner in the current pairing.
                    for (size_t oi : owner_idx) {
                        for (size_t pj = 0; pj < outs.size() && !consistent; ++pj) {
                            if (pj == oi) continue;
                            if (outs[pj].scriptPubKey.m_data
                                != st.scriptOperatorPayout.m_data) continue;
                            const int64_t total = outs[oi].value + outs[pj].value;
                            if (floor_split(total, st.nOperatorReward)
                                == outs[pj].value) consistent = true;
                        }
                        if (consistent) break;
                    }
                    // The floor-zero edge (dashd :68-70 comment, :77): when
                    // floor(share * bps / 10000) == 0 dashd emits NO operator
                    // output and the owner output carries the whole share.
                    // Consistent iff an owner output v > 0 floors to a zero
                    // operator amount at OUR bps AND no other output pays the
                    // operator script (one that did would be an operator
                    // payment this branch says cannot exist). Unreachable at
                    // today's reward (share ~7.7e7 duffs, bps >= 1 → op >=
                    // 7705); pinned so a falling subsidy cannot turn it into
                    // a false desync.
                    for (size_t oi : owner_idx) {
                        if (consistent) break;
                        const int64_t v = outs[oi].value;
                        if (v <= 0 || floor_split(v, st.nOperatorReward) != 0)
                            continue;
                        bool op_out_elsewhere = false;
                        for (size_t pj = 0; pj < outs.size(); ++pj) {
                            if (pj == oi) continue;
                            if (outs[pj].scriptPubKey.m_data
                                == st.scriptOperatorPayout.m_data) {
                                op_out_elsewhere = true;
                                break;
                            }
                        }
                        if (!op_out_elsewhere) consistent = true;
                    }
                }
                if (!consistent) {
                    ++r.split_desync;
                    st.payoutSplitProvenance = MNState::SPLIT_UNKNOWN;
                    LOG_WARNING
                        << "[MNS-SM] payout-split DESYNC h=" << height
                        << " mn=" << it->first.GetHex().substr(0, 16)
                        << ": coinbase does not pay the (owner,operator) set"
                           " this state predicts (bps=" << st.nOperatorReward
                        << ") — a template built from it is the h=2516595"
                           " bad-cb-payee class. Demoted to"
                           " SPLIT_UNKNOWN (serve gate refuses this payee"
                           " until re-proven).";
                }
            } else if (st.nOperatorReward > 0 && !ambiguous_height
                       && owner_idx.size() == 1 && other_idx.size() == 1) {
                // We predict a SINGLE owner output (bps registered but no
                // operator script known) yet the unambiguous 2-output shape
                // floor-verifies against OUR bps: the network is paying an
                // operator script we do not hold — stale knowledge.
                const int64_t total =
                    outs[owner_idx[0]].value + outs[other_idx[0]].value;
                if (floor_split(total, st.nOperatorReward)
                    == outs[other_idx[0]].value) {
                    ++r.split_desync;
                    st.payoutSplitProvenance = MNState::SPLIT_UNKNOWN;
                    LOG_WARNING
                        << "[MNS-SM] payout-split DESYNC h=" << height
                        << " mn=" << it->first.GetHex().substr(0, 16)
                        << ": coinbase pays an operator output (bps="
                        << st.nOperatorReward << ") but this state holds no"
                           " operator script. Demoted to SPLIT_UNKNOWN.";
                }
            }
            return;
        }

        // SPLIT_UNKNOWN → adoption from the chain's own attestation.
        //
        // NOT A RECOVERY PATH ON MAINNET. Both branches need the coinbase's
        // non-burn outputs to be exactly the MN payment (one owner output, or
        // owner + one other), but every mainnet coinbase also pays the miner:
        // the single-owner branch never matches, and the two-output branch
        // floor-tests (MN output, miner output) as if the miner output were an
        // operator payment, which fails with probability ~1 - 1e-4 → stay
        // UNKNOWN. A SPLIT_UNKNOWN entry therefore stays UNKNOWN until a
        // fresh anchor/seed reloads it. Do NOT widen this to "make it work": an
        // adoption off a miner output is a wrong split, i.e. bad-cb-payee on
        // a won block.
        if (ambiguous_height) return;   // never adopt off a superblock coinbase
        if (owner_idx.size() == 1 && other_idx.empty()) {
            // Exactly one non-burn output and it is the owner: the operator
            // script is provably unset RIGHT NOW. bps stays as-held; if a
            // later ProUpServTx sets a script while we hold bps==0, the
            // type-2 handler re-demotes (consensus proves the real bps>0).
            st.scriptOperatorPayout.m_data.clear();
            st.payoutSplitProvenance = MNState::SPLIT_KNOWN;
            ++r.split_adopted;
            LOG_INFO << "[MNS-SM] payout-split ADOPTED h=" << height
                     << " mn=" << it->first.GetHex().substr(0, 16)
                     << " set=single-owner (observed canonical payout)";
        } else if (owner_idx.size() == 1 && other_idx.size() == 1) {
            // Unambiguous 2-output shape: derive bps. A 2-output MN payment
            // uniquely determines it — bps = ceil(op*10000/total) and the
            // truncating recomputation must reproduce the operator amount
            // exactly (interval width 10000/total << 1).
            const int64_t own   = outs[owner_idx[0]].value;
            const int64_t op    = outs[other_idx[0]].value;
            const int64_t total = own + op;
            if (total > 0 && op > 0) {
                const int64_t bps = (op * 10000 + total - 1) / total; // ceil
                if (bps >= 1 && bps <= 10000
                    && floor_split(total, static_cast<uint16_t>(bps)) == op) {
                    st.nOperatorReward = static_cast<uint16_t>(bps);
                    st.scriptOperatorPayout.m_data =
                        outs[other_idx[0]].scriptPubKey.m_data;
                    st.payoutSplitProvenance = MNState::SPLIT_KNOWN;
                    ++r.split_adopted;
                    LOG_INFO << "[MNS-SM] payout-split ADOPTED h=" << height
                             << " mn=" << it->first.GetHex().substr(0, 16)
                             << " bps=" << bps
                             << " (derived from observed canonical payout,"
                                " floor-verified)";
                }
                // floor-verify failed: the second output is not this MN's
                // operator payment (e.g. lone treasury payee) — stay
                // UNKNOWN, adopt nothing.
            }
        }
        // >2-output shapes (funded superblock): ambiguous — stay UNKNOWN.
    }

    // ─────────────────────────────────────────────────────────────────────
    // settle_payment — whom did this block pay?
    // ─────────────────────────────────────────────────────────────────────
    //
    // Every masternode stands at its EARLIEST possible place in the queue and
    // carries the later places that are still possible (MNState::laterPlaces).
    // `queue` is the front of that queue before the block (queue_front).
    //
    // 1. POSSIBLE PAYEES are the uncertain masternodes at the front and the
    //    first certain one behind them, and nobody else. With a certain head
    //    that is the head alone: the ordinary case.
    // 2. THE BLOCK NAMES THE PAYEE BY ITS PAYMENT: the script of the pre-block
    //    list must EXACTLY equal an output the block pays. Never a prefix,
    //    never an address-family guess, never "the only unexplained output".
    //    If exactly one possible payee fits, that one was paid. Everybody in
    //    front of it was not, so each of them stands at its next possible place
    //    behind it. The paid one then stands first by construction.
    // 3. If the payment fits SEVERAL of them (a shared payout script), nothing
    //    is proven. Each of them gets this height as one more possible place.
    //    Only the first of them loses the place it had: either it was paid now,
    //    or it stands behind the others.
    // 4. A masternode that had to be paid and was not, with no later place
    //    left, is either banned or our queue is wrong. Only an ATTESTED INVALID
    //    excludes it. Absent from the list is not evidence. Attested valid is
    //    counter-evidence. In both cases this is a real difference, and it is
    //    refused.
    //
    // Why step 4 exists: a PoSe ban is applied by dashd from consensus and
    // never appears as a transaction, so apply_block is STRUCTURALLY incapable
    // of seeing one. A masternode banned after our snapshot keeps its place at
    // the head of our queue while dashd skips it.
    //
    // The exclusion is STANDING — it holds for every later block — but NOT
    // IRREVOCABLE: the entry stays with a NONZERO ban height, so pass 1's
    // ProUpServTx revival lifts it (mainnet e8626fcd… was excluded here and
    // revived by a ProUpServTx at 2515219, inside the same bridge window).
    //
    // Three callers share these rules: the ordinary block, the same block with
    // the live SML (budgeted), and the on-demand re-adjudication against a list
    // dated exactly at the height. Two copies would be two places for the
    // acceptance evidence to rot. Mutates NOTHING. `refusal` names the rule
    // that stopped it.
    struct Settlement {
        std::vector<size_t>                      paid;      ///< fits, in queue order
        std::vector<std::pair<size_t, uint32_t>> moved;     ///< slot -> its place now
        std::vector<size_t>                      excluded;  ///< attested invalid
        const char*                              refusal{nullptr};
    };

    template <typename AttestFn, typename PaidInCbFn>
    Settlement settle_payment(const std::vector<QueueSlot>& queue,
                              const AttestFn& attest,
                              const PaidInCbFn& paid_in_cb) const
    {
        Settlement s;
        auto refuse = [&s](const char* why) { s.refusal = why; return s; };
        std::vector<bool> out(queue.size(), false);
        for (size_t end = 0;; ) {
            // Up to and including the first certain one still in the queue.
            while (end < queue.size() && (out[end] || !queue[end].certain)) ++end;
            const size_t stop = std::min(end + 1, queue.size());
            for (size_t i = 0; i < stop; ++i)
                if (!out[i] && paid_in_cb(queue[i].script)) s.paid.push_back(i);
            if (!s.paid.empty()) break;
            // Nobody fits. The certain one had to be paid, unless it is banned.
            if (end + 1 >= queue.size())
                return refuse(queue.size() < 2
                    ? "fewer than two payee candidates were ranked, so there"
                      " is no runner-up to attribute the payment to"
                    : "no candidate in the ranked queue has a scriptPayout"
                      " this coinbase pays exactly");
            const std::optional<bool> att = attest(queue[end].protx);
            if (!att.has_value())
                return refuse("the list has NO ENTRY for the projected candidate,"
                              " and absent is never evidence of a ban");
            if (*att)
                return refuse("the list attests the projected candidate VALID —"
                              " that is counter-evidence, not a missed ban");
            out[end] = true;
            s.excluded.push_back(end);
        }
        const QueueSlot& first = queue[s.paid.front()];
        for (size_t i = 0; i < s.paid.front(); ++i) {
            if (out[i]) continue;
            const auto at = place_behind(queue[i].protx, first);
            if (!at) {
                const std::optional<bool> att = attest(queue[i].protx);
                if (!att.has_value() || *att)
                    return refuse("a masternode in front of the paid one has no"
                                  " later place left, and the list does not"
                                  " attest it banned");
                s.excluded.push_back(i);
            } else if (*at != 0) {
                s.moved.emplace_back(i, *at);
            }
        }
        return s;
    }

    /// The first place behind `slot` that is possible for `h`, a masternode
    /// this block did not pay: 0 when it stands there already or left the queue
    /// in this very block, nullopt when there is none.
    std::optional<uint32_t> place_behind(const uint256& h, const QueueSlot& slot) const
    {
        auto it = m_entries.find(h);
        if (it == m_entries.end() || !it->second.isValid) return 0u;
        if (payee_order_before(slot.place, slot.protx, payee_score(it->second), h))
            return 0u;
        for (const uint32_t at : it->second.laterPlaces)
            if (payee_order_before(slot.place, slot.protx, static_cast<int>(at), h))
                return at;
        return std::nullopt;
    }

    /// `queue` was taken before the block. If no list is dated there, a service
    /// update IN the block says that its masternode may have been banned, so
    /// its place before the block is not certain either. The same holds if the
    /// block first gives it a new operator key: that ban is seen, and its
    /// revive is exact, but a ban from before the block would stay unseen.
    void note_open_places(std::vector<QueueSlot>& queue, uint32_t height) const
    {
        if (ban_state_measured_for(height)) return;
        for (QueueSlot& q : queue) {
            auto it = m_entries.find(q.protx);
            if (it == m_entries.end()) continue;
            if (!it->second.place_certain() || it->second.nPoSeRevivedHeight == height)
                q.certain = false;
        }
    }

    /// `who` is not known to have been in the queue when block `paid_at` was
    /// paid to it: no list is dated at the block before, and by now a list says
    /// it is banned, or it sent a service update. If it was banned then, the
    /// payment was for the next masternode with the same payout script, which
    /// was paid without our noticing. That block is one more possible place
    /// for the masternodes of that script at the front of the queue, up to the
    /// first one whose place is certain: it was payable then, so the payee
    /// cannot stand behind it.
    void reopen_payment(const uint256& who, const std::vector<unsigned char>& script,
                        uint32_t paid_at)
    {
        for (const auto& h : rank_payee_candidates(1 + uncertain_places())) {
            if (h == who) continue;
            MNState& st = m_entries.at(h);
            if (payee_score(st) >= static_cast<int>(paid_at)) break;
            const bool last = st.place_certain();
            if (st.first_payout_script() == script) add_later_place(st, paid_at);
            if (last) break;
        }
    }
    /// The last payment of `st` is not proven by a list: it lies after the
    /// block behind the list of `since`. A set is loaded as it stands, so
    /// without a list its own height counts.
    bool payment_unproven(const MNState& st, uint32_t since) const
    {
        const uint32_t at = st.nLastPaidHeight;
        if (since == 0) since = m_loaded_at;
        return at != std::numeric_limits<uint32_t>::max() && at > since + 1;
    }

    /// Write an accepted Settlement into the set.
    void commit_settlement(const Settlement& s, const std::vector<QueueSlot>& queue,
                           uint32_t height)
    {
        for (const size_t i : s.excluded) {
            auto it = m_entries.find(queue[i].protx);
            if (it == m_entries.end()) continue;
            it->second.isValid        = false;
            it->second.nPoSeBanHeight = height;
            it->second.laterPlaces.clear();
        }
        for (const auto& [i, at] : s.moved) {
            auto it = m_entries.find(queue[i].protx);
            if (it != m_entries.end()) stand_at(it->second, at);
            LOG_INFO << "[MNS-SM] h=" << height << " did not pay "
                     << queue[i].protx.GetHex().substr(0, 16) << " although it"
                        " stood in front: its place in the payment queue is h="
                     << at << " now, not h=" << queue[i].place;
        }
        if (s.paid.size() == 1) {
            auto it = m_entries.find(queue[s.paid.front()].protx);
            if (it != m_entries.end()) mark_paid_entry(it, height);
            return;
        }
        for (const size_t i : s.paid) {
            auto it = m_entries.find(queue[i].protx);
            if (it != m_entries.end() && it->second.isValid)
                add_later_place(it->second, height);
        }
        const auto at = place_behind(queue[s.paid[0]].protx, queue[s.paid[1]]);
        auto it = m_entries.find(queue[s.paid[0]].protx);
        if (it != m_entries.end() && at && *at != 0) stand_at(it->second, *at);
        LOG_INFO << "[MNS-SM] h=" << height << " pays a script that "
                 << s.paid.size() << " possible payees share ["
                 << slot_names(queue, s.paid) << "]: their places in the payment"
                    " queue stay open until a later block settles them";
    }

    static std::string slot_names(const std::vector<QueueSlot>& queue,
                                  const std::vector<size_t>& which)
    {
        std::string out;
        for (const size_t i : which) {
            if (!out.empty()) out += ",";
            out += queue[i].protx.GetHex().substr(0, 16);
        }
        return out;
    }

    /// Move a masternode to one of its later places. The queue orders by
    /// max(last payment, revive height), so the place is written as the revive
    /// height — which is what it is, unless rule 3 of settle_payment left a
    /// possible payment there.
    static void stand_at(MNState& st, uint32_t at)
    {
        st.nPoSeRevivedHeight = at;
        auto& l = st.laterPlaces;
        l.erase(l.begin(), std::upper_bound(l.begin(), l.end(), at));
    }

    /// One more place that is possible for `st`, behind the one it stands at.
    static void add_later_place(MNState& st, uint32_t at)
    {
        if (static_cast<int>(at) <= payee_score(st)) return;
        auto& l = st.laterPlaces;
        const auto pos = std::lower_bound(l.begin(), l.end(), at);
        if (pos == l.end() || *pos != at) l.insert(pos, at);
    }

    /// dashcore CDeterministicMNState::Revive.
    static void revive_entry(MNState& st, uint32_t height)
    {
        st.nPoSeBanHeight     = 0;
        st.nPoSeRevivedHeight = height;
        st.isValid            = true;
        st.laterPlaces.clear();
    }

    /// A ProUpServTx on a masternode this set does not hold as banned. Dash
    /// Core revives only a banned one (specialtxman.cpp:361-370), so what it
    /// did depends on a ban this set may not have seen.
    void note_service_update(Entries::iterator it, uint32_t height,
                             bool ban_possible_before, ApplyResult& r)
    {
        MNState& st = it->second;
        // A list ahead of this block has already called it valid again
        // (sync_validity_from_sml) and could only write its own height. The
        // first service update after the ban is the revive, and this is it.
        if (st.nPoSeRevivedHeight >= height
            && st.nPoSeRevivedHeight != std::numeric_limits<uint32_t>::max()) {
            revive_entry(st, height);
            ++r.revived;
            return;
        }
        const bool measured = ban_state_measured_for(height);
        if (measured && !ban_possible_before) {
            // The gate is false and we KNOW it: a list dated exactly at
            // height-1 — the same pre-block list dashcore's IsBanned() reads —
            // attests this masternode not banned. dashcore revives nothing
            // here either. This zero is a measurement, so it gets its own
            // counter rather than disappearing into `updated`.
            ++r.revive_declined_measured;
            return;
        }
        // The gate is false and we DO NOT KNOW it. Nothing is guessed in
        // either direction — a guessed revive is as wrong as a missed one, and
        // both have been measured on mainnet. Both places stay possible: the
        // one it has, and the one dashd wrote if it was banned.
        ++r.revive_unmeasured;
        r.revive_unmeasured_protx.push_back(it->first);
        add_later_place(st, height);
        // A list ahead of this block says nothing about the blocks before it.
        const uint32_t since = m_ban_state_measured_at < height
            ? m_ban_state_measured_at : m_ban_state_measured_before;
        if (!measured && payment_unproven(st, since))
            reopen_payment(it->first, st.first_payout_script(), st.nLastPaidHeight);
        LOG_WARNING
            << "[MNS-SM] ProUpServTx h=" << height << " for proTx "
            << it->first.GetHex().substr(0, 16)
            << " applied as a plain service update: this set believes the"
               " masternode NOT PoSe-banned, but "
            << (measured
                    ? std::string("a quorum commitment earlier in this block names"
                                  " a failed member and may have banned it")
                    : "that belief was never measured — the last wholesale"
                      " ban-state fold is dated h="
                      + (m_ban_state_measured_at == 0
                             ? std::string("NEVER")
                             : std::to_string(m_ban_state_measured_at))
                      + ", not h=" + std::to_string(height == 0 ? 0u : height - 1))
            << ". If dashd had it banned here it set nPoSeRevivedHeight=" << height
            << ", so it has two possible places in the payment queue. It stands"
               " at the earlier one until a paid block settles it, and no"
               " template is served while it stands first.";
    }

    /// dashcore's payee mark (nLastPaidHeight + the EVO consecutive-payment
    /// counter), shared by every path that attributes a payment.
    void mark_paid_entry(Entries::iterator it, uint32_t height)
    {
        const bool was_consecutive = (it->second.nLastPaidHeight == height - 1);
        it->second.nLastPaidHeight = height;
        if (it->second.nType == vendor::MnType::EVO) {
            it->second.nConsecutivePayments =
                was_consecutive ? it->second.nConsecutivePayments + 1 : 1;
        } else {
            it->second.nConsecutivePayments = 0;
        }
        it->second.laterPlaces.clear();   // it was not banned: this is its place
    }

    Entries                                                             m_entries;
    std::map<bitcoin_family::coin::TxPrevOut, uint256, TxPrevOutLess>   m_collateral_index;

    // The unresolved mismatch the cursor is standing on, if any. Written by
    // pass 3, cleared by the next apply_block and by a successful
    // readjudicate_payee(). See PendingPayeeAdjudication.
    PendingPayeeAdjudication m_pending;

    // Optional SML attestation hook (see set_sml_validity_fn). NULL by
    // default: no hook, no recovery, byte-identical pre-hook behaviour.
    /// Attestation AS USED BY THE WALK: sml_opinion() narrowed by the
    /// freshness gate. A stale SML is downgraded to "no opinion" per entry,
    /// which is exactly what stops it licensing a permanent demotion.
    std::optional<bool> sml_attest(const uint256& h, uint32_t height) const
    {
        if (!m_sml_validity) return std::nullopt;
        if (!sml_covers(height)) {
            LOG_WARNING << "[MNS-SM] SML CANNOT DATE h=" << height
                        << ": applied SML height="
                        << (m_sml_height == 0 ? std::string("UNKNOWN (warm"
                               " restart with no restored height, or a"
                               " list/height pair that desynchronised)")
                                              : std::to_string(m_sml_height))
                        << " — treating it as NO OPINION (an undated or stale"
                           " ban attestation would license a PERMANENT"
                           " demotion of a since-revived masternode)";
            return std::nullopt;
        }
        return m_sml_validity(h);
    }

    SmlValidityFn m_sml_validity;

    // Optional superblock-height predicate (see set_superblock_height_fn).
    // NULL by default: shape guards only.
    std::function<bool(uint32_t)> m_is_superblock_height;
    uint32_t      m_sml_height{0};
    bool          m_sml_height_known{false};
    size_t        m_sml_recovery_cap{0};
    size_t        m_sml_recovered_total{0};

    // Forward-only apply cursor: height of the last block folded by
    // apply_block (0 = none since load). See ApplyResult::skipped_out_of_order.
    uint32_t m_last_applied_height{0};

    // ContextualCheckTransaction gate (set_dip0003_height). Mainnet default.
    uint32_t m_dip0003_height{1028160};

    // DEPLOYMENT_V24 (set_v24_height): the cross-check height, unknown by
    // default; the node's deployment tracking pushes it (V24ActivationWire).
    // m_block_v24 is the switch of the block apply_block is folding, from its
    // own CbTx version (v24_activation.hpp).
    uint32_t m_v24_height{kV24HeightUnknown};
    uint32_t m_v24_earliest{0};
    uint32_t m_v20_height{0};
    uint64_t m_v24_contradictions{0};
    std::optional<std::pair<uint32_t, bool>> m_block_v24;
    vendor::NetInfoRules m_netinfo_rules{vendor::NetInfoRules::mainnet()};

    /// The block-level rejects apply_block mirrors, as dashd's reject reason
    /// ("tx[i]: <reason>"), or nullopt. Pure: reads the pre-block set only.
    ///   * ContextualCheckTransaction (validation.cpp:317-349 @ v23.1.9) on
    ///     every tx, coinbase included, once DIP3 is active for the block.
    ///   * ProUpServTx (#7488, specialtxman.cpp RebuildListFromBlock +
    ///     CheckProUpServTx): IsValidMnType(nType) else bad-protx-type, and
    ///     nType must equal the registered MN's nType else
    ///     bad-protx-type-mismatch. A ProUpServTx naming an MN this set does
    ///     not hold stays the counted revive_dropped_unknown path below.
    std::optional<std::string> consensus_refusal(const dash::coin::BlockType& block,
                                                 uint32_t height) const
    {
        for (size_t i = 0; i < block.m_txs.size(); ++i) {
            const auto& tx = block.m_txs[i];
            const bool v24_on = v24_at(height);
            if (height >= m_dip0003_height) {
                if (auto why = v24::contextual_tx_check_at(tx, i == 0, v24_on))
                    return "tx[" + std::to_string(i) + "]: " + std::string(*why);
            }
            if (v24_on) {
                // Dash Core v24 shared-collateral covenant: the template
                // script only as a shared registration's collateral (every
                // tx, coinbase too), and a shared masternode's collateral
                // spent only by a ProDisTx.
                if (auto why = v24::shared_collateral_create_refusal(tx))
                    return "tx[" + std::to_string(i) + "]: " + *why;
                if (i != 0 && !(tx_is_special_version(tx.version)
                                && tx.type == tx_type::PROVIDER_DISSOLVE)) {
                    for (const auto& in : tx.vin) {
                        auto ci = m_collateral_index.find(in.prevout);
                        if (ci == m_collateral_index.end()) continue;
                        auto ei = m_entries.find(ci->second);
                        if (ei != m_entries.end() && ei->second.v24.IsShared())
                            return "tx[" + std::to_string(i) + "]: bad-shared-collateral-spend";
                    }
                }
            }
            if (i != 0) {
                if (auto why = provider_tx_unfoldable(tx, height))
                    return "tx[" + std::to_string(i) + "]: " + *why;
            }
            if (i == 0 || tx.type != vendor::CProUpServTx::SPECIALTX_TYPE
                || tx.extra_payload.empty())
                continue;
            vendor::CProUpServTx ptx;
            if (!vendor::parse_protx_payload(tx.extra_payload, ptx)) continue;
            if (ptx.nType != vendor::MnType::REGULAR && ptx.nType != vendor::MnType::EVO)
                return "tx[" + std::to_string(i) + "]: bad-protx-type (ProUpServTx nType="
                     + std::to_string(ptx.nType) + ")";
            auto it = m_entries.find(ptx.proTxHash);
            if (it != m_entries.end() && it->second.nType != ptx.nType)
                return "tx[" + std::to_string(i) + "]: bad-protx-type-mismatch (ProUpServTx nType="
                     + std::to_string(ptx.nType) + ", registered nType="
                     + std::to_string(it->second.nType) + ")";
        }
        return std::nullopt;
    }

    /// BanIfNotBanned in this state's convention (0 = not banned).
    static void ban_if_not_banned(MNState& e, uint32_t height)
    {
        if (e.nPoSeBanHeight == 0) e.nPoSeBanHeight = height;
        e.isValid = false;
        e.laterPlaces.clear();   // out of the queue
    }

    /// Pass 1 for one provider tx of a DEPLOYMENT_V24 block: Dash Core v24
    /// ApplyTxToList (specialtxman.cpp:346-697) through v24_state.hpp. The
    /// payee-model extras of the pre-v24 cases (operator-split provenance,
    /// the measured/unmeasured revive bookkeeping, the unknown-MN counter)
    /// are kept as they are there.
    void apply_provider_tx_v24(const MutableTransaction& tx, uint32_t height,
                               bool failed_member_before, ApplyResult& r)
    {
        auto log_error = [&](const char* what, const v24::Transition& t) {
            if (t.error)
                LOG_WARNING << "[MNS-SM] v24 " << what << " h=" << height << ": " << *t.error
                            << " (the pre-scan dry run accepted it: same-block interaction)";
        };
        switch (tx.type) {
        case 1: {
            vendor::CProRegTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return;
            const uint256 pro = compute_tx_hash(tx);
            MNState st;
            st.nType = p.nType;
            st.nRegisteredHeight = height;
            st.nLastPaidHeight = 0;
            st.isValid = true;
            if (p.collateralOutpoint.hash.IsNull()) {
                st.collateralOutpoint.hash = pro;
                st.collateralOutpoint.index = p.collateralOutpoint.index;
            } else {
                st.collateralOutpoint = p.collateralOutpoint;
            }
            v24::state_from_proreg(st, p, vendor::opkey_to_basic(
                p.pubKeyOperator, p.nVersion < vendor::ProTxVersion::BASIC_BLS));
            st.nOperatorReward = p.nOperatorReward;
            st.payoutSplitProvenance = MNState::SPLIT_KNOWN;
            if (v24::netinfo_empty(st)) ban_if_not_banned(st, height);
            auto coll_it = m_collateral_index.find(st.collateralOutpoint);
            if (coll_it != m_collateral_index.end()) {
                m_entries.erase(coll_it->second);
                m_collateral_index.erase(coll_it);
            }
            m_collateral_index[st.collateralOutpoint] = pro;
            m_entries[pro] = std::move(st);
            ++r.registered;
            return;
        }
        case 2: {
            vendor::CProUpServTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return;
            auto it = m_entries.find(p.proTxHash);
            if (it == m_entries.end()) {
                ++r.revive_dropped_unknown;
                LOG_WARNING << "[MNS-SM] ProUpServTx h=" << height << " for proTx "
                            << p.proTxHash.GetHex().substr(0, 16)
                            << " DROPPED: no entry in this masternode set (see the pre-v24 case)";
                return;
            }
            auto& e = it->second;
            const auto t = v24::apply_proupserv(e, p, e.nType, m_netinfo_rules);
            log_error("ProUpServTx", t);
            if (!p.scriptOperatorPayout.m_data.empty() && e.nOperatorReward == 0
                && e.payoutSplitProvenance == MNState::SPLIT_KNOWN)
                e.payoutSplitProvenance = MNState::SPLIT_UNKNOWN;
            if (e.nPoSeBanHeight != 0) {
                if (v24::revive_allowed(e)) {
                    revive_entry(e, height);
                    ++r.revived;
                }
            } else {
                note_service_update(it, height, failed_member_before, r);
            }
            ++r.updated;
            return;
        }
        case 3: {
            vendor::CProUpRegTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return;
            auto it = m_entries.find(p.proTxHash);
            if (it == m_entries.end()) return;
            auto& e = it->second;
            const auto in = vendor::opkey_to_basic(p.pubKeyOperator, p.nVersion < vendor::ProTxVersion::BASIC_BLS);
            const auto t = v24::apply_proupreg(e, p, e.nType, !stored_opkey_is_point(e, in), in, m_netinfo_rules);
            log_error("ProUpRegTx", t);
            if (t.ban) ban_if_not_banned(e, height);
            ++r.updated;
            return;
        }
        case 4: {
            vendor::CProUpRevTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return;
            auto it = m_entries.find(p.proTxHash);
            if (it == m_entries.end()) return;
            const auto t = v24::apply_prouprev(it->second, p, it->second.nType, m_netinfo_rules);
            log_error("ProUpRevTx", t);
            ban_if_not_banned(it->second, height);
            ++r.revoked;
            return;
        }
        case tx_type::PROVIDER_DISSOLVE:
            return;   // no list action: removal is the collateral spend (pass 2)
        case tx_type::PROVIDER_UPDATE_SHARE: {
            vendor::CProUpShareTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return;
            auto it = m_entries.find(p.proTxHash);
            if (it == m_entries.end()) return;
            log_error("ProUpShareTx", v24::apply_proupshare(it->second, p));
            ++r.updated;
            return;
        }
        case tx_type::PROVIDER_UPDATE_SHARED_REGISTRAR: {
            vendor::CProUpSharedRegTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return;
            auto it = m_entries.find(p.proTxHash);
            if (it == m_entries.end()) return;
            auto& e = it->second;
            const auto in = vendor::opkey_to_basic(p.pubKeyOperator, false);
            const auto t = v24::apply_proupsharedreg(e, p, e.nType, !stored_opkey_is_point(e, in), in, m_netinfo_rules);
            log_error("ProUpSharedRegTx", t);
            if (t.ban) ban_if_not_banned(e, height);
            ++r.updated;
            return;
        }
        }
    }

    /// FAIL-CLOSED RULE for provider txs (Dash Core v24; the B4 hotfix of the
    /// v24 design). Before this rule a ProTx payload that failed to parse was
    /// logged and SKIPPED by apply_block, so the payee set silently drifted
    /// from dashd's. Now the whole block is refused before any mutation when
    /// it carries a provider tx whose effect this machine cannot fold
    /// exactly:
    ///   * a type 1-4 payload that does not parse, or whose version is not
    ///     one the codec knows (vendor::parse_protx_payload);
    ///   * a version-3 (ExtAddr) payload: MNState has no payout list, share
    ///     table or extended netInfo yet (the v24 state transitions are
    ///     slice S3);
    ///   * a type 2-4 payload naming a held masternode whose state is
    ///     version 3, for the same reason;
    ///   * a v24 provider type 10-12 (contextual_tx_check already refuses
    ///     these at DIP3 heights as bad-txns-type; this covers every height).
    /// Before DEPLOYMENT_V24 none of these can occur in a block dashd
    /// accepts, so a valid pre-v24 block folds exactly as before.
    std::optional<std::string> provider_tx_unfoldable(const MutableTransaction& tx, uint32_t height) const
    {
        if (v24_at(height)) return provider_tx_unfoldable_v24(tx);
        if (tx_type_is_v24_provider(tx.type))
            return "unfoldable: v24 provider tx type " + std::to_string(tx.type)
                 + " (shared-masternode transitions are not ported) - fail closed";
        if (tx.type < 1 || tx.type > 4) return std::nullopt;
        if (!tx_has_extra_payload(tx.version, tx.type) && tx.extra_payload.empty()) return std::nullopt;

        uint16_t version{0};
        const uint256* target{nullptr};
        bool parsed{false};
        vendor::CProRegTx reg;
        vendor::CProUpServTx serv;
        vendor::CProUpRegTx upreg;
        vendor::CProUpRevTx rev;
        switch (tx.type) {
        case 1: parsed = vendor::parse_protx_payload(tx.extra_payload, reg);   version = reg.nVersion; break;
        case 2: parsed = vendor::parse_protx_payload(tx.extra_payload, serv);  version = serv.nVersion;
                target = &serv.proTxHash;  break;
        case 3: parsed = vendor::parse_protx_payload(tx.extra_payload, upreg); version = upreg.nVersion;
                target = &upreg.proTxHash; break;
        case 4: parsed = vendor::parse_protx_payload(tx.extra_payload, rev);   version = rev.nVersion;
                target = &rev.proTxHash;   break;
        }
        static constexpr const char* kNames[] = {"", "ProRegTx", "ProUpServTx", "ProUpRegTx", "ProUpRevTx"};
        if (!parsed)
            return std::string("unfoldable: ") + kNames[tx.type] + " payload does not parse (nVersion="
                 + std::to_string(version) + ") - fail closed, never skipped";
        if (version >= vendor::ProTxVersion::EXT_ADDR)
            return std::string("unfoldable: ") + kNames[tx.type] + " nVersion="
                 + std::to_string(version)
                 + " (ExtAddr, Dash Core v24): no payout-list / extended-netInfo state yet - fail closed";
        if (target) {
            auto it = m_entries.find(*target);
            if (it != m_entries.end() && it->second.nVersion >= vendor::ProTxVersion::EXT_ADDR)
                return std::string("unfoldable: ") + kNames[tx.type] + " for masternode "
                     + target->GetHex().substr(0, 16) + " whose state is nVersion="
                     + std::to_string(it->second.nVersion) + " (ExtAddr) - fail closed";
        }
        return std::nullopt;
    }

    /// The v24 form of the rule: every provider type folds, so only a
    /// payload that does not parse (or has an unknown version), a legacy
    /// registration, or a transition Core would reject refuses. The
    /// transitions are dry-run on a copy of the pre-block state so the
    /// refusal still happens before any mutation.
    std::optional<std::string> provider_tx_unfoldable_v24(const MutableTransaction& tx) const
    {
        const bool provider = (tx.type >= 1 && tx.type <= 4) || tx_type_is_v24_provider(tx.type);
        if (!provider) return std::nullopt;
        if (!tx_has_extra_payload(tx.version, tx.type) && tx.extra_payload.empty()) return std::nullopt;
        auto unparsed = [&](const char* what) {
            return std::optional<std::string>{std::string("unfoldable: ") + what
                                              + " payload does not parse - fail closed, never skipped"};
        };
        // `refuse_unknown`: Core rejects an update naming a masternode the
        // pre-block list does not hold (bad-protx-hash), so on a mined block
        // that means OUR set drifted -- refuse (fail closed) instead of
        // silently skipping. A ProUpServTx keeps the pre-v24 tolerance (the
        // apply counts it as revive_dropped_unknown).
        auto dry = [&](const uint256& pro, auto&& run, bool refuse_unknown = true) -> std::optional<std::string> {
            auto it = m_entries.find(pro);
            if (it == m_entries.end()) {
                if (!refuse_unknown) return std::nullopt;
                const char* name = tx.type == 3 ? "ProUpRegTx" : tx.type == 4 ? "ProUpRevTx"
                                 : tx.type == tx_type::PROVIDER_UPDATE_SHARE ? "ProUpShareTx"
                                 : tx.type == tx_type::PROVIDER_UPDATE_SHARED_REGISTRAR ? "ProUpSharedRegTx"
                                 : "provider tx";
                return std::string("unfoldable: ") + name + " names masternode "
                     + pro.GetHex().substr(0, 16)
                     + " this set does not hold (Core: bad-protx-hash) - fail closed, never skipped";
            }
            MNState copy = it->second;
            const v24::Transition t = run(copy);
            if (t.error) return "unfoldable: " + *t.error;
            return std::nullopt;
        };
        switch (tx.type) {
        case 1: {
            vendor::CProRegTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return unparsed("ProRegTx");
            if (p.nVersion < vendor::ProTxVersion::BASIC_BLS)
                return std::string("bad-protx-version-disallowed (legacy ProRegTx after DEPLOYMENT_V24)");
            return std::nullopt;
        }
        case 2: {
            vendor::CProUpServTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return unparsed("ProUpServTx");
            return dry(p.proTxHash, [&](MNState& c) { return v24::apply_proupserv(c, p, c.nType, m_netinfo_rules); },
                       /*refuse_unknown=*/false);
        }
        case 3: {
            vendor::CProUpRegTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return unparsed("ProUpRegTx");
            return dry(p.proTxHash, [&](MNState& c) {
                const auto in = vendor::opkey_to_basic(p.pubKeyOperator, p.nVersion < vendor::ProTxVersion::BASIC_BLS);
                return v24::apply_proupreg(c, p, c.nType, !stored_opkey_is_point(c, in), in, m_netinfo_rules);
            });
        }
        case 4: {
            vendor::CProUpRevTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return unparsed("ProUpRevTx");
            return dry(p.proTxHash, [&](MNState& c) { return v24::apply_prouprev(c, p, c.nType, m_netinfo_rules); });
        }
        case tx_type::PROVIDER_DISSOLVE: {
            vendor::CProDisTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return unparsed("ProDisTx");
            // CheckProDisTxForList: an existing, shared masternode.
            auto it = m_entries.find(p.proTxHash);
            if (it == m_entries.end())
                return "bad-prodis-hash (ProDisTx names masternode "
                     + p.proTxHash.GetHex().substr(0, 16) + " this set does not hold)";
            if (it->second.v24.shares.empty())
                return "bad-prodis-not-shared (ProDisTx names masternode "
                     + p.proTxHash.GetHex().substr(0, 16) + ")";
            return std::nullopt;
        }
        case tx_type::PROVIDER_UPDATE_SHARE: {
            vendor::CProUpShareTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return unparsed("ProUpShareTx");
            return dry(p.proTxHash, [&](MNState& c) { return v24::apply_proupshare(c, p); });
        }
        case tx_type::PROVIDER_UPDATE_SHARED_REGISTRAR: {
            vendor::CProUpSharedRegTx p;
            if (!vendor::parse_protx_payload(tx.extra_payload, p)) return unparsed("ProUpSharedRegTx");
            return dry(p.proTxHash, [&](MNState& c) {
                const auto in = vendor::opkey_to_basic(p.pubKeyOperator, false);
                return v24::apply_proupsharedreg(c, p, c.nType, !stored_opkey_is_point(c, in), in, m_netinfo_rules);
            });
        }
        }
        return std::nullopt;
    }

    bool v24_at(uint32_t height) const
    {
        if (m_block_v24 && m_block_v24->first == height) return m_block_v24->second;
        return height >= m_v24_height;
    }

    // Height of the last wholesale ban-state reconcile (sync_validity_from_sml).
    // 0 = the ban state in this set has NEVER been measured against a dated
    // list; it is whatever the seed carried plus whatever transactions moved.
    uint32_t m_ban_state_measured_at{0};
    // The height of the reconcile before that one (0 = none), for a list that
    // arrives ahead of its block. See ban_state_measured_for().
    uint32_t m_ban_state_measured_before{0};
    // The as-of height of the set load() took (0 = unknown).
    uint32_t m_loaded_at{0};

    /// Walk every ProUpServTx in a block, in tx order, handing the caller the
    /// proTxHash it names. The pre-scan and the apply BOTH go through here so
    /// "what this block will do to the revive gate" has one definition.
    /// Parse failures are skipped silently: apply_block logs them at the point
    /// where it can also name the height.
    template <typename Fn>
    static void for_each_proupserv(const dash::coin::BlockType& block, Fn&& fn)
    {
        for (size_t i = 1; i < block.m_txs.size(); ++i) {
            const auto& tx = block.m_txs[i];
            if (tx.type != 2) continue;
            if (tx.extra_payload.empty()) continue;
            vendor::CProUpServTx ptx;
            if (!vendor::parse_protx_payload(tx.extra_payload, ptx)) continue;
            fn(ptx.proTxHash);
        }
    }

    // Compute a tx's identifying hash. Mirrors dashcore's
    // CTransaction::GetHash() which is SHA256d(serialized_tx).
    // Dash has no segwit so there's no witness/non-witness distinction.
    static uint256 compute_tx_hash(const MutableTransaction& tx)
    {
        return dash_txid(tx);   // dash_txid.hpp (stable txid of v2 asset unlocks)
    }
};

} // namespace coin
} // namespace dash