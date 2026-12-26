// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

/// Phase C-TEMPLATE step 6 (S8 embedded_gbt live-wire, follow-on to #672):
/// the node-held embedded coin-state bundle that flips select_dash_work()'s
/// hot arm live.
///
/// #672 landed select_dash_work() (work_source.hpp) as the stable branch
/// point, but every caller still presents has_state=false, so 100% of the
/// running node's get_work path routes to the retained dashd
/// getblocktemplate fallback. This holder is the in-process coin-state the
/// DASH node maintains as mnlistdiff / mempool / header-tip updates arrive --
/// masternode list + mempool + header-tip params. make_embedded_work_inputs()
/// presents it as a viable() EmbeddedWorkInputs so select_dash_work() takes
/// the oracle-parity embedded path (build_embedded_workdata, pinned by
/// test_dash_embedded_gbt vs frstrtr/p2pool-dash getwork()).
///
/// STRICTLY single-coin: src/impl/dash/ only, no bitcoin_family / src/core
/// reach. The external-daemon (dashd RPC) arm is NEVER removed -- populated()
/// == false always routes there, and it remains the [GBT-XCHECK] cross-check.

#include <impl/dash/coin/work_source.hpp>        // EmbeddedWorkInputs, select_dash_work, WorkSelection
#include <core/address_utils.hpp>                // script_to_address (emit gate payee tokens)
#include <impl/dash/coin/mn_state_machine.hpp>   // MnStateMachine
#include <impl/dash/coin/mempool.hpp>            // Mempool
#include <impl/dash/coin/tx_inject_pool.hpp>     // TxInjectPool (#157 miner/user tx-injection)
#include <impl/dash/coin/inject_sandbox.hpp>     // #157 M3: InjectSandbox (bounded-work script-verify guard)
#include <impl/dash/coin/inject_rate_limiter.hpp> // #157 M3: InjectRateLimiter (node-wide count+byte cap)
#include <impl/dash/coin/inject_dry_run_causes.hpp> // N3: the causes only the dry run answers
#include <impl/dash/coin/rpc_data.hpp>           // DashWorkData
#include <impl/dash/coin/quorum_manager.hpp>     // QuorumManager (merkleRootQuorums source)
#include <impl/dash/coin/quorum_root.hpp>        // compute_merkle_root_quorums (pre-emit recompute)
#include <impl/dash/coin/dkg_commitments.hpp>    // QcBlockPlan (E1 daemonless DKG-window serving)
#include <impl/dash/coin/vendor/simplifiedmns.hpp> // vendor::CSimplifiedMNList (merkleRootMNList source)
#include <impl/dash/coin/sml_projection.hpp>     // confirmedHash rollover projection + collateral-spend predicate
#include <impl/dash/coin/vendor/cbtx.hpp>        // vendor::parse_cbtx (pre-emit CbTx self-check)
#include <impl/dash/coin/cbtx_asset_unlocks.hpp> // Dash Core v24: required CbTx version + unlock root
#include <impl/dash/coin/subsidy.hpp>            // compute_dash_platform_reward_post_v20_mn_rr (creditPool re-check)

#include <impl/dash/coin/governance_object.hpp>  // SuperblockPayment (daemonless superblock schedule)
#include <impl/dash/coin/superblock.hpp>         // SuperblockResolution (tri-state superblock verdict)
#include <impl/dash/coin/deployment_status.hpp> // V24State (Dash Core v24 deployment state)

#include <core/uint256.hpp>
#include <core/p2p_message_stats.hpp>    // core::obs::inject_status (#157 read-only status mirror)
#include <core/inject_ledger_obs.hpp>    // core::obs::inject_ledger (S4 per-inject read-only mirror)

#include <algorithm>
#include <ctime>

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace dash {
namespace coin {

/// Where the currently-held best ChainLock came from. The bestCL* fields are
/// COMMITTED into the coinbase of every template we serve, and dashcore
/// re-verifies a non-null committed signature with BLS
/// (specialtxman.cpp:74-88 VerifyChainLock => bad-cbtx-invalid-clsig), so
/// "how do we justify this signature" is a consensus question, not bookkeeping.
///
///  - Unknown        : no provenance recorded. FAIL-CLOSED — the consensus-exact
///                     gate refuses to serve from it. This is the DEFAULT for
///                     set_best_cl() so that any future/unaudited writer cannot
///                     silently make the gate permissive.
///  - ChainCommitted : read out of a connected block's own coinbase CCbTx. The
///                     network already accepted that signature IN that block, so
///                     re-committing it needs no local BLS at all — this is
///                     exactly what dashd's own miner does when it holds nothing
///                     fresher (dash v23.1.7 src/node/miner.cpp:143-146,153-156).
///  - BlsVerified    : a live clsig off the wire that PASSED local BLS
///                     verification against its signing quorum
///                     (CoinStateMaintainer::on_new_chainlock, itself fail-closed
///                     when no verifier is installed).
enum class ClProvenance { Unknown, ChainCommitted, BlsVerified };

/// Policy for the bestCL viability/pre-emit gate. See set_bestcl_policy().
///
///  - Off             : no bestCL gate (pre-#780 behaviour).
///  - Freshness       : the ORIGINAL proxy — require the best observed ChainLock
///                      to be within one block of the tip. Over-restrictive;
///                      kept selectable (--bestcl-policy freshness) as the
///                      rollback.
///  - ConsensusExact  : require exactly what dashcore requires, no more. The
///                      node DEFAULT (kDefaultBestClPolicy).
enum class BestClPolicy { Off, Freshness, ConsensusExact };

/// The policy a node runs when its embedded arm is armed and --bestcl-policy
/// is not given.
///
/// ConsensusExact, under the operator's C4 rule (2026-08-08): a consensus-exact
/// check may change served bytes unflagged. It refuses only what dashcore's
/// CheckCbTxBestChainlock would refuse; Freshness is a stricter proxy that
/// dashd itself never applies.
///
/// THE INCIDENT THAT MOVED THE DEFAULT (DASH mainnet, 2026-10-25). Blocks
/// 2561315..2561318 carried no ChainLock. Under Freshness the gate declined
/// every template for 376 s; the node is daemonless, so nothing else served,
/// and the miners kept hashing the last job. They found 2561316 on a parent
/// the network had already left, and it was orphaned. Under ConsensusExact the
/// node re-commits block H-1's ChainLock, as dashd's own miner does, and keeps
/// serving.
inline constexpr BestClPolicy kDefaultBestClPolicy = BestClPolicy::ConsensusExact;

/// The --bestcl-policy spelling of a policy. "off" is printed for Off but is
/// not a selectable value: Off is what a node without an embedded arm runs.
constexpr const char* bestcl_policy_name(BestClPolicy p)
{
    switch (p) {
    case BestClPolicy::Freshness:      return "freshness";
    case BestClPolicy::ConsensusExact: return "consensus-exact";
    default:                           return "off";
    }
}

/// Parse a --bestcl-policy value. nullopt for anything that is not a
/// selectable policy; the node refuses to start on it rather than guess.
inline std::optional<BestClPolicy> parse_bestcl_policy(const std::string& s)
{
    if (s == bestcl_policy_name(BestClPolicy::ConsensusExact))
        return BestClPolicy::ConsensusExact;
    if (s == bestcl_policy_name(BestClPolicy::Freshness))
        return BestClPolicy::Freshness;
    return std::nullopt;
}

/// The policy a node installs on its NodeCoinState. Off without an embedded
/// arm (work_source never consults viability then); otherwise the
/// --bestcl-policy value, and the default for a value that does not parse
/// (unreachable from the CLI, which refuses one).
inline BestClPolicy resolve_bestcl_policy(bool embedded_arm_enabled,
                                          const std::string& flag)
{
    if (!embedded_arm_enabled) return BestClPolicy::Off;
    return parse_bestcl_policy(flag).value_or(kDefaultBestClPolicy);
}

/// What the embedded arm does while the UTXO/fee lane is below its maturity
/// depth (UtxoLane::mining_utxo_ready == false, i.e. blocks_connected < 106).
/// See set_utxo_immature_policy() for the reasoning and the default.
///
///  - Refuse          : DEFAULT — p2pool semantics, the project design law: an
///                      unsynced node does not serve block templates. Refuse
///                      the arm ("utxo-immature") and route to the dashd
///                      fallback (full templates where one is armed) for the
///                      whole immature window.
///  - ServeEmptyTxSet : explicit OPT-IN for pure-daemonless deployments with
///                      no fallback to route to: stay viable and serve a
///                      COINBASE-ONLY template. Consensus never requires a
///                      mempool transaction, so a tx-free block is fully
///                      valid; with zero txs the fee term is exactly 0, so
///                      subsidy / MN payment / creditPool are all exact and
///                      nothing can be overstated.
enum class UtxoImmaturePolicy { ServeEmptyTxSet, Refuse };

/// The DISCRIMINATING tail of a block-hash display hex, for log/diagnostic use.
///
/// WHY THIS EXISTS (measured, production node, 2026-08-06). Every
/// `dmn-stale` refusal in a 5h33m window printed
///
///     cause=dmn-stale value=000000000000 threshold=000000000000
///
/// — 114 of 114 identical, and the two sides equal, on a refusal whose ENTIRE
/// meaning is that the two sides DIFFER. The fields were not unpopulated: they
/// were `uint256::GetHex().substr(0, 12)`, i.e. the twelve MOST-significant
/// nibbles of a PROOF-OF-WORK hash, which are zero by construction. The live
/// tip hashes in the same log confirm it directly: `000000000000000e`,
/// `000000000000001c`, `0000000000000018` — at mainnet difficulty the first
/// ~14 nibbles are the difficulty padding and carry no information at all.
///
/// So the operator contract established by #1039 ("every decline names cause,
/// value and threshold") was honoured in SHAPE and empty in SUBSTANCE, and no
/// one could tell a genuinely stale DML from a broken predicate. Taking the
/// TAIL instead of the head is the whole fix: the low-order nibbles are the
/// hash's entropy.
///
/// Deliberately NOT applied to ProTx / transaction hashes elsewhere in this
/// file (`mn-confirm-rollover-pending`, `mn-payout-split-unprovable`): those
/// are ordinary double-SHA256 tx ids with no difficulty padding, so their
/// leading nibbles ARE discriminating and their existing rendering is correct.
inline std::string discriminating_hash_tail(const uint256& h, size_t n = 12)
{
    const std::string hex = h.GetHex();
    return hex.size() <= n ? hex : hex.substr(hex.size() - n);
}

/// In-process coin-state the running node maintains for LOCAL template
/// assembly. Non-copyable: it owns a Mempool (itself non-copyable) and is
/// node-owned, never duplicated. The maintainer mutates mnstates()/mempool()
/// in place and calls set_tip() once the tip advances; get_work reads it
/// through select_work().
class NodeCoinState {
public:
    NodeCoinState() {
        // VERIFY-S2b S-B / #2121: a rewind puts back only the injects this
        // ledger still wants. The ledger releases an inject when it leaves the
        // mempool (reconcile_inject_pool) but keeps its record in the released
        // ledger as deep as the mempool's confirmed keep, so a confirmed inject
        // a rewind takes out is put back and re-tracked with its original
        // metadata. One whose expiry_height the next block passes, or one the
        // active caps have no room for, stays out instead of coming back
        // untracked. Called inside Mempool::readmit_disconnected_injects on the
        // io thread (the lane's rewind).
        m_mempool.set_inject_still_wanted_fn([this](const uint256& txid) {
            return m_inject_pool.still_wanted(txid, next_block_height());
        });
        // Dash Core's provider-tx admission conflicts read the masternode
        // list at the tip (txmempool.cpp existsProviderTxConflict: "not in
        // the list", one pending operator key change per masternode). Only a
        // projection folded up to the tip answers (the emit gate's condition);
        // otherwise Unknown, and those rules are skipped. The store keeps the
        // canonical basic encoding. Admission runs on the io thread, where the
        // maintainer mutates m_mnstates.
        m_mempool.set_tip_operator_key_fn([this](const uint256& protx) {
            Mempool::TipOperatorKey k;
            if (m_prev_height == 0 || m_mnstates.entries().empty()
                || m_mnstates.last_applied_height() != m_prev_height)
                return k;
            const auto it = m_mnstates.entries().find(protx);
            if (it == m_mnstates.entries().end()) {
                k.state = Mempool::TipMn::Absent;
                return k;
            }
            k.state = Mempool::TipMn::Listed;
            k.key = it->second.pubKeyOperator;
            return k;
        });
    }
    NodeCoinState(const NodeCoinState&) = delete;
    NodeCoinState& operator=(const NodeCoinState&) = delete;

    // Mutable accessors for the maintainer (the reception / think slices seed
    // these from mnlistdiff + relayed mempool txs).
    //
    // D2 (2026-08-07/08 production freeze, remaining half of the class): handing
    // out a MUTABLE reference to any input of the two committed-root
    // computations bumps the root-memo epoch — the caller MAY mutate, and a
    // memoized root that survives a mutation is a WRONG BLOCK
    // (bad-cbtx-mnmerkleroot / bad-cbtx-quorummerkleroot, silently lost).
    // Over-invalidation on a read-through-non-const access only costs one
    // recompute; under-invalidation costs a block — so the bump rides the
    // accessor, not the callers' discipline. Read-only callers on the
    // emit-ok hot path must use the const accessors (std::as_const at the
    // main_dash qc-plan sites) or they re-chill the memo every evaluation.
    // mnstates() bumps too: the confirmation-pass projection reads MN
    // registration heights from it (sml_projection.hpp).
    MnStateMachine& mnstates() { bump_root_memo_epoch(); return m_mnstates; }
    // Read-only view (no epoch bump): the payee ordered-connect cursor and the
    // gap-seed capture read the queue per block and per tick.
    const MnStateMachine& mnstates() const { return m_mnstates; }
    // Mempool contents feed the template TX SET, not either committed root —
    // no epoch bump (a per-tx bump would chill the memo for nothing).
    Mempool&        mempool()  { return m_mempool; }

    // ── SML / quorum consensus-commitment state (daemonless CCbTx) ────────
    // The deterministic MN list + LLMQ quorum set the CCbTx extra_payload
    // commits to. Populated by CoinStateMaintainer::on_mnlistdiff (apply_diff
    // + QuorumManager::apply) off the live coin-P2P mnlistdiff feed. These are
    // the merkleRootMNList / merkleRootQuorums sources build_embedded_workdata
    // needs to emit a MAINNET-VALID type-5 coinbase. Persisted across restarts
    // by SMLDb/QuorumDb (sml_quorum_db.hpp): main_dash warms these on startup
    // from the last root-verified state and requests an INCREMENTAL
    // mnlistdiff(persisted-tip, tip) rather than a cold mnlistdiff(zero, tip);
    // a corrupt/stale store fails closed to the cold path.
    // Non-const access == possible mutation == root-memo epoch bump (see the
    // mnstates() note above; same rule, same failure mode).
    vendor::CSimplifiedMNList& sml() { bump_root_memo_epoch(); return m_sml; }
    QuorumManager&             qmgr() { bump_root_memo_epoch(); return m_qmgr; }
    const vendor::CSimplifiedMNList& sml() const { return m_sml; }
    const QuorumManager&             qmgr() const { return m_qmgr; }

    /// Root-memo mutation epoch (D2). Bumped by every non-const accessor /
    /// setter whose target feeds the projected-SML root or the quorum root; a
    /// cached root is valid only while its epoch matches. All mutators run on
    /// the single-threaded ioc, so a plain uint64 needs no lock — do not add
    /// one. Exposed read-only as a test seam.
    uint64_t root_memo_epoch() const { return m_root_memo_epoch; }
    /// Folded-root (P-2 superset arm) memo misses: how many evaluations ran
    /// the projection + fold + root hash. Test/diagnostic only.
    uint64_t fold_root_computes_dbg() const { return m_fold_root_computes; }

    /// Mark whether a valid SML is present (set by the maintainer after the
    /// first accepted mnlistdiff yields a non-empty list). When require_sml
    /// is enabled (the mainnet / DIP-0004 posture), viability additionally
    /// requires this — the embedded arm must NOT serve a template with an
    /// empty/absent CCbTx (that block would be consensus-invalid).
    void set_have_sml(bool v) { m_have_sml = v; }
    bool have_sml() const { return m_have_sml; }

    /// The block hash the applied SML is CURRENT AT (== the last accepted
    /// mnlistdiff's blockHash; ZERO before the first diff / after a reorg wipe).
    /// Under require_sml, template viability additionally requires this to equal
    /// the tip we are building on (prev_hash) — so during the tip-change ->
    /// getmnlistd round-trip, before the fresh diff lands, the embedded arm
    /// serves nothing (H-6: no stale-SML template at a moved tip; fail to the
    /// dashd fallback until the SML catches up to the new tip).
    void set_sml_current_hash(const uint256& h) { m_sml_current_hash = h; }
    const uint256& sml_current_hash() const { return m_sml_current_hash; }

    /// #127 null-arm freshness predicate (the require_sml tip-currency half).
    /// TRUE iff the folded SML is current AT the tip we build on: non-null and
    /// equal to prev_hash. This is exactly the conjunct the viability gate
    /// enforces before it refuses (see the `m_require_sml && m_sml_current_hash
    /// != m_prev_hash` refuse below), exposed so the DkgNullEvidenceFn can
    /// re-assert the SAME freshness the arm's own viability already proved —
    /// defence in depth, so a null can never be decided on a view the arm
    /// would itself reject. The height-DATABLE half (sml_height_paired) lives
    /// in the maintainer and is AND'd there by the production null-evidence fn.
    bool sml_current_at_prev() const {
        return !m_sml_current_hash.IsNull() && m_sml_current_hash == m_prev_hash;
    }

    /// The HEIGHT that same applied SML is current at, authoritative off the
    /// accepted diff's own cbTx.nHeight (CoinStateMaintainer::m_sml_current_height).
    /// -1 = never reported.
    ///
    /// DIAGNOSTIC-ONLY — nothing in the viability decision reads it. It exists
    /// because the `dmn-stale` refusal below compares two BLOCK HASHES, and a
    /// hash can only ever say "different", never "how far behind". Every long
    /// dmn-stale episode measured on the production node (2026-08-06: 5 episodes,
    /// 586 s of the 592 s total) was closed by the NEXT BLOCK arriving rather
    /// than by the SML catching up at the same tip — a distinction the hash
    /// alone cannot express, and the height makes obvious at a glance.
    ///
    /// Published from the SAME statement that publishes the hash, so the pair
    /// can never disagree about which block it describes.
    void set_sml_current_height(int64_t h) { m_sml_current_height = h; }
    int64_t sml_current_height_dbg() const { return m_sml_current_height; }

    /// Seed the version-appropriate CCbTx fields the SML/quorum roots do not
    /// carry: the best-ChainLock height+signature and the DIP-0027 credit-pool
    /// balance. Sourced by the maintainer from the diff's embedded cbTx (the
    /// authoritative wire form as-of blockHash) and from new_chainlock events.
    /// `prov` records HOW this signature is justified — see ClProvenance. It
    /// defaults to Unknown (fail-closed under BestClPolicy::ConsensusExact) so
    /// that a writer added later cannot make the gate permissive by omission.
    void set_best_cl(int32_t height, const std::array<uint8_t, 96>& sig,
                     ClProvenance prov = ClProvenance::Unknown) {
        m_best_cl_height = height;
        m_best_cl_sig    = sig;
        m_best_cl_prov   = prov;
    }
    ClProvenance best_cl_provenance() const { return m_best_cl_prov; }

    /// Record the ChainLock the TIP BLOCK ITSELF committed, straight off that
    /// block's coinbase CCbTx.
    ///
    /// THIS IS THE DATUM THE CONSENSUS RULE IS STATED IN. dashcore's
    /// CheckCbTxBestChainlock (src/evo/specialtxman.cpp:32-98, the same in dash
    /// v23.1.7 and v23.1.8) constrains our block at height H only RELATIVE to
    /// what block H-1 committed:
    ///
    ///     prevCL = GetNonNullCoinbaseChainlock(pindex->pprev)   // :54-60
    ///     if (prevCL) {                                         // :62-71
    ///         if (!cbTx.bestCLSignature.IsValid())      -> bad-cbtx-null-clsig    // :64-67
    ///         if (cbTx.bestCLHeightDiff > prevCL.diff+1) -> bad-cbtx-older-clsig  // :68-70
    ///     }
    ///
    /// i.e. "committed CL height must not go BACKWARDS from the previous
    /// block's". Nothing in the rule mentions the tip, wall-clock freshness, or
    /// how recently a ChainLock was produced. Knowing block H-1's committed
    /// (sig, heightDiff) is therefore NECESSARY AND SUFFICIENT to prove our own
    /// committed value legal before we serve it.
    ///
    /// `block_height` is the height of the block whose coinbase supplied this
    /// (validated by the caller against the CCbTx's own nHeight), `has_sig` is
    /// false when that coinbase committed a NULL bestCLSignature (dashcore then
    /// imposes NO constraint on us at all), and `cl_height` is the absolute
    /// height that coinbase's committed ChainLock refers to,
    /// block_height - bestCLHeightDiff - 1.
    void set_tip_cbtx_chainlock(int32_t block_height, bool has_sig, int32_t cl_height) {
        // Monotonic on the block axis: a late/duplicate delivery of an OLDER
        // block must not roll the provenance height back (same discipline as
        // the credit-pool seed's Nit-C guard).
        if (block_height <= m_tip_cbtx_at_height) return;
        m_tip_cbtx_at_height = block_height;
        m_tip_cbtx_cl_null   = !has_sig;
        m_tip_cbtx_cl_height = has_sig ? cl_height : -1;
    }
    int32_t tip_cbtx_at_height() const { return m_tip_cbtx_at_height; }
    int32_t tip_cbtx_cl_height() const { return m_tip_cbtx_cl_height; }
    bool    tip_cbtx_cl_null()   const { return m_tip_cbtx_cl_null; }
    /// Seed the DIP-0027 credit-pool balance, its block hash, AND its HEIGHT.
    /// The seed rides a SEPARATE on_mnlistdiff step (the diff's embedded cbTx)
    /// from the SML/merkleRoot axis and can LAG one block while the SML is already
    /// at the tip (re-soak bad-cbtx-assetlocked-amount). at_height is the seed
    /// cbTx's OWN nHeight (authoritative off the wire) — the block the balance is
    /// current after. The freshness gate keys on this HEIGHT vs the tip
    /// (m_prev_height): an INDEPENDENT check. A hash tag or a value self-check
    /// cannot catch a seed one block behind — its built value is stale_seed +
    /// reward, self-consistent but wrong; comparing the seed's own height to the
    /// tip does. (3 consecutive soaks refuted the hash- and value-self-checks.)
    void set_credit_pool(int64_t balance, const uint256& at_hash, int32_t at_height) {
        m_credit_pool = balance;
        m_credit_pool_current_hash = at_hash;
        m_credit_pool_height = at_height;
    }
    int32_t best_cl_height() const { return m_best_cl_height; }
    const std::array<uint8_t, 96>& best_cl_signature() const { return m_best_cl_sig; }
    int64_t credit_pool() const { return m_credit_pool; }
    const uint256& credit_pool_current_hash() const { return m_credit_pool_current_hash; }
    int32_t credit_pool_height() const { return m_credit_pool_height; }

    /// MN-payee freshness gate (E4 re-soak fix, bad-cb-payee at 1519827).
    /// The projected masternode payee for height prev+1 is only dashd-exact
    /// when the payee queue (MnStateMachine) has folded EVERY block through
    /// the tip we build on: dashd computes GetMNPayee(pindexPrev) on the
    /// list that connected pindexPrev. When enabled, viability + the
    /// pre-emit gate require mnstates().last_applied_height() == prev_height
    /// (the load(as_of) seed counts as "folded through as_of"). A queue
    /// still catching up — the soak's seed-at-1519820 serving 1519823..27,
    /// or a tip header that outran its full block — fails closed to the
    /// reward-safe dashd fallback instead of serving a stale-cursor payee.
    /// Default OFF preserves prior unit-test posture.
    void set_require_fresh_mn_payee(bool v) { m_require_fresh_mn_payee = v; }

    /// #996 payee fail-closed gate. When enabled (default ON), viability
    /// refuses the embedded arm at any height where a MN payment is due but
    /// the NON-empty payee queue cannot resolve it to a live SML entry — the
    /// builder would otherwise emit a coinbase claiming m_payment_amount with
    /// no MN output (fail-OPEN, bad-cb-payee). An EMPTY queue never trips:
    /// it means no masternode set at all (a network with none serves
    /// normally; a mid-sync empty queue is already fail-closed by
    /// require_sml + require_fresh_mn_payee), not a resolution failure.
    /// Refusal downgrades to the reward-safe dashd GBT fallback; it is a
    /// template-SERVE refusal (free), never a block-SUBMIT refusal. Exposed
    /// for the negative-pass test.
    void set_require_resolvable_payee(bool v) { m_require_resolvable_payee = v; }
    void set_require_provable_payout_split(bool v) { m_require_provable_payout_split = v; }

    /// creditPool freshness gate (soak fix). dashcore CheckCreditPoolDiffForBlock
    /// rejects a block whose committed creditPoolBalance is off by a block's
    /// accrual (bad-cbtx-assetlocked-amount). When enabled, viability + the
    /// pre-emit gate require the credit-pool seed to be current AT the tip
    /// (credit_pool_current_hash == prev_hash); a lagged seed fails closed to the
    /// reward-safe dashd fallback. Default OFF preserves prior unit-test posture.
    void set_require_fresh_credit_pool(bool v) { m_require_fresh_credit_pool = v; }

    /// #107 PHASE 2 (--embedded-accrue-asset-locks, default OFF). When ON, the
    /// embedded CbTx creditPoolBalance accrues the pending type-8 DIP-0027
    /// asset-lock term (Σ first-OP_RETURN value over the mempool's pending
    /// locks, asset_lock_fold.hpp / dashd creditpool.cpp:262-276) so it matches
    /// what dashd commits — the gbt-xcheck-modulo-special-explained swap then
    /// stops firing on the type-8-only case. The SAME term is added to the
    /// emit-gate's expected creditPool (embedded_template_emit_ok) so a fresh
    /// build satisfies the freshness gate instead of tripping
    /// emit-creditpool-value-drift (PR body B2). Consensus caveat (B1): a block
    /// committing this accrual is valid ONLY once the same type-8 txs ride the
    /// served body (tx-serving, blocked on #125); until then the accrual makes
    /// the classification match but a submitted coinbase-only block would be
    /// bad-cbtx-assetlocked-amount. Hence default OFF.
    void set_accrue_pending_asset_locks(bool v) { m_accrue_pending_asset_locks = v; }
    bool accrue_pending_asset_locks() const { return m_accrue_pending_asset_locks; }

    /// SUPERSET (--embedded-include-mn-special-txs): admit provider special txs
    /// (types 1-4) into the served body and fold them into the committed
    /// merkleRootMNList. Default OFF (canary phase); the emit gate re-derives
    /// the folded root over the served body and refuses on any mismatch.
    // The fold-config setters below bump the root-memo epoch: each is an input
    // of the folded root, and none is in the folded-root memo key on its own.
    void set_include_mn_special_txs(bool v) { m_include_mn_special_txs = v; bump_root_memo_epoch(); }
    bool include_mn_special_txs() const { return m_include_mn_special_txs; }

    /// --embedded-include-v24-provider-txs (default ON): with the superset
    /// above armed and Dash Core v24 active, OFF keeps the shared-masternode
    /// types 10-12 (ProDisTx, ProUpShareTx, ProUpSharedRegTx) and every type
    /// 1-4 tx that is not a parsed version 1/2 ProTx (version 3, shared
    /// registrations included, and any payload that does not parse;
    /// is_v24_opt_out_protx) out of the served body while version 1/2 ProTx
    /// still ride; the emit gate then refuses any body that carries one. ON
    /// is today's behaviour.
    void set_include_v24_provider_txs(bool v) { m_include_v24_provider_txs = v; bump_root_memo_epoch(); }
    bool include_v24_provider_txs() const { return m_include_v24_provider_txs; }

    /// GBT-xcheck label aid (gbt_xcheck_dashd_only_collateral.hpp): the
    /// builder keeps its committed fold in the template so the xcheck can
    /// label a collateral spend only dashd's template carries. main_dash sets
    /// it exactly when it arms the GBT-xcheck; default OFF (nothing kept).
    void set_xcheck_collateral_aid(bool v) { m_xcheck_collateral_aid = v; }

    /// B.9: the BLS verifier for the operator signature of ProUpServTx /
    /// ProUpRevTx in the types 1-4 fold — the builder's and the emit gate's
    /// (one context, sml_special_fold.hpp). c2pool-dash wires
    /// vendor::verify_protx_operator_sig. UNSET (default) => the fold refuses
    /// both types: no provider tx whose signature we cannot check ever rides.
    void set_protx_operator_sig_verifier(MnFoldContext::OperatorSigFn fn)
    {
        m_protx_sig_verifier = std::move(fn);
        bump_root_memo_epoch();
    }

    /// Dash Core's full CheckPro*Tx for template selection (protx_check.hpp):
    /// the network and the ECDSA verifier. The builder and the emit gate run
    /// it on every provider tx they fold. UNSET (default) => no provider tx is
    /// checkable, so none rides the template (fail closed).
    void set_protx_check_env(ProTxCheckEnv env) { m_protx_check_env = std::move(env); bump_root_memo_epoch(); }

    /// Dash Core's CheckMNHFTx for type-7 signals (mnhf_check.hpp): the chain
    /// lookup, the quorum keys, the BLS verifier and the EHF tracker's staged
    /// signals. The builder (under --embedded-include-mn-special-txs) and the
    /// emit gate run it on every signal. UNSET (default) => no signal rides.
    void set_mnhf_check_env(MnhfCheckEnv env) { m_mnhf_check_env = std::move(env); }

    /// Network MN_RR activation height (dashcore Params().GetConsensus()
    /// .MN_RRHeight — per-chainparams). Gates the DIP-0027 platform-share
    /// credit-pool accrual in the template build, the pre-emit value re-check,
    /// and the per-block advance. main_dash sets the testnet value; the
    /// mainnet default keeps every existing caller byte-unchanged. E4 re-soak
    /// fix: leaving the MAINNET constant in force on testnet zeroes the
    /// platform reward and biases every committed creditPoolBalance low by
    /// exactly one block's platform reward (constant 66,966,830 duffs).
    void set_mn_rr_height(int h) { m_mn_rr_height = h; }
    int mn_rr_height() const { return m_mn_rr_height; }

    /// Dash Core v24: DeploymentActiveAfter(prev, DEPLOYMENT_V24) for the
    /// block at a height (deployment_status.hpp). Unset => the process-wide
    /// answer for the network (dash::coin::v24_state(net, h): the installed
    /// status, else INACTIVE only below the earliest possible activation and
    /// UNKNOWN from it on), so an unwired caller fails closed past the
    /// earliest v24 height instead of building pre-v24 blocks. UNKNOWN
    /// refuses the embedded template (cause v24-state-unknown): every v24 rule
    /// of the block being built depends on it.
    using V24StateFn = std::function<V24State(uint32_t height)>;
    void set_v24_state_fn(V24StateFn fn) { m_v24_state_fn = std::move(fn); bump_root_memo_epoch(); }
    void set_v24_network(DashNetwork net) { m_v24_net = net; bump_root_memo_epoch(); }

    /// #143 / Dash Core v24: type-9 admission for the template at `height`
    /// on `prev_hash` (credit_pool_lane.hpp admit). Null result => every
    /// unlock is excluded. Unset => never called.
    using AssetUnlockAdmitFn = std::function<std::shared_ptr<const AssetUnlockAdmission>(
        uint32_t height, const uint256& prev_hash,
        const std::vector<MutableTransaction>& candidates, const QuorumManager& qmgr)>;
    void set_asset_unlock_admit_fn(AssetUnlockAdmitFn fn) { m_asset_unlock_admit_fn = std::move(fn); }

    /// Testnet (Dash Core fPowAllowMinDifficultyBlocks): bits for a block at a
    /// given time on top of a given parent (HeaderChain::next_work_required_at).
    /// Passed to the work source, which applies it at the template's curtime.
    using BitsAtTimeFn = std::function<std::optional<uint32_t>(const uint256& prev_hash, uint32_t block_time)>;
    void set_bits_at_time_fn(BitsAtTimeFn fn) { m_bits_at_time_fn = std::move(fn); }

    /// Heights the embedded arm declined because the scheduled payee is paid
    /// through a v24 payout list (cause mn-payee-v24-payout-list), and the
    /// last such height. Counted once per height (templates rebuild).
    uint64_t v24_payout_list_declines() const { return m_v24_payout_list_declines.load(); }
    uint32_t v24_payout_list_last_height() const { return m_v24_payout_list_last_h.load(); }
    /// Heights the embedded arm declined because the payee was not certain
    /// until the next block (cause mn-payee-uncertain), and the last of them.
    uint64_t payee_uncertain_declines() const { return m_payee_uncertain_declines.load(); }
    uint32_t payee_uncertain_last_height() const { return m_payee_uncertain_last_h.load(); }

    /// The masternode store expects the block at `next_h` to pay another
    /// masternode than the payment queue in use, and has no list to replace it
    /// with: no embedded template for that height (cause mn-payee-disputed).
    /// 0 ends it.
    void set_payee_disputed(uint32_t next_h) { m_payee_disputed_h.store(next_h); }
    bool payee_disputed_at_tip() const
    {
        const uint32_t h = m_payee_disputed_h.load();
        return h != 0 && h == m_prev_height + 1;
    }
    V24State v24_state_for(uint32_t height) const
    {
        return m_v24_state_fn ? m_v24_state_fn(height) : dash::coin::v24_state(m_v24_net, height);
    }

    /// Network nMasternodeMinimumConfirmations (dashcore Params().GetConsensus()
    /// .nMasternodeMinimumConfirmations — per-chainparams: mainnet 15, testnet/
    /// devnet/regtest 1; see sml_projection.hpp). Gates the confirmedHash
    /// rollover projection in the template build, the viability clause and the
    /// pre-emit root re-check. main_dash sets the testnet value next to
    /// set_mn_rr_height; the mainnet default keeps every existing caller
    /// byte-unchanged.
    void set_mn_min_confirmations(int c) {
        bump_root_memo_epoch();   // D2: projection threshold input
        m_mn_min_confirmations = c;
    }
    int mn_min_confirmations() const { return m_mn_min_confirmations; }

    /// HEADER-SYNC gate (the DASH half of a cross-lane asymmetry: bch 13, ltc
    /// 12, nmc 12, btc 6, dgb 6 callers of is_synced(); DASH had ZERO —
    /// HeaderChain::is_synced() was DEFINED AND NEVER CALLED, machinery that
    /// compiled and could not be reached).
    ///
    /// Every other freshness gate on this class is RELATIVE to our own tip:
    /// credit-pool height == prev_height, SML hash == prev_hash, payee cursor
    /// == prev_height. All of them hold perfectly on a node thousands of blocks
    /// behind but internally CONSISTENT — a peer answering getmnlistd at OUR
    /// tip returns a diff for that old block, the credit pool advances off the
    /// same old blocks, and the payee queue folds them in step. Nothing in the
    /// set can tell "current" from "self-consistently stale", because none of
    /// them compares against anything outside our own view.
    ///
    /// This is that comparison. LTC's builder is the reference pattern in our
    /// own tree: template_builder.hpp:116 defaults is_synced() to FALSE so a
    /// subclass must positively PROVE sync, and :376 THROWS rather than serve.
    /// Unset here (default) leaves the clause unevaluated so every pre-existing
    /// KAT is byte-unchanged; main_dash wires it to HeaderChain::is_synced() so
    /// the production daemonless arm cannot mine on a stale tip.
    void set_chain_synced_fn(std::function<bool()> fn) {
        m_chain_synced_fn = std::move(fn);
    }

    /// DIAGNOSTIC: which half of the publish precondition the maintainer is
    /// still missing. `populated()` is set by set_tip() only when the
    /// maintainer holds BOTH a tip and an authoritative MN set, so a bare
    /// "not-populated" collapses two very different operator situations —
    /// "still syncing headers" and "the MN set has not been seeded/bridged" —
    /// into one uninformative word. The maintainer publishes both bits here so
    /// the refusal can carry them as its MEASURED value. Never read by any
    /// serve or reward path. Unset => the report prints "n/a", not "0".
    void set_populate_inputs(bool have_tip, bool have_mn) {
        m_have_tip_dbg = have_tip ? 1 : 0;
        m_have_mn_dbg  = have_mn ? 1 : 0;
    }

    /// DIAGNOSTIC (body-first serve tip): the maintainer knows a newer header
    /// tip whose block inputs (body / tip-targeted mnlistdiff cbTx) have not
    /// been parsed yet. This is the NORMAL ~1-2 s propagation transient of
    /// the body-first split, not an error state; publishing it here lets a
    /// not-populated refusal during that window (cold start / overdue demote)
    /// carry its own name instead of masquerading as a header-sync fault.
    /// Never read by any serve or reward path.
    void set_tip_body_pending_dbg(bool v) { m_tip_body_pending_dbg = v; }
    bool tip_body_pending_dbg() const { return m_tip_body_pending_dbg; }

    /// WHICH promotion conjunct is the one still unmet, as a static string
    /// literal ("credit-pool-seed" / "payee-cursor" / "sml-currency" /
    /// "header-tip"). `tip-body-pending` names a WAIT; on its own it does NOT
    /// name what is being waited FOR, and the three axes have different owners
    /// and different repair paths — the credit-pool seed and the payee cursor
    /// both come from the tip BLOCK BODY (one getdata BLOCK on the coin-P2P
    /// leg), while the SML currency comes from a SEPARATE getmnlistd round
    /// trip that the block body cannot supply (a cbTx commits
    /// merkleRootMNList, and a root is not a list). An operator reading
    /// `cause=tip-body-pending` alone cannot tell a slow body from a silently
    /// dropped diff request; `awaiting=sml-currency` says it in one line.
    ///
    /// LIFETIME: the pointer must be a string literal (every call site passes
    /// one). Diagnostic only; no serve or reward path reads it.
    void set_tip_body_pending_axis(const char* axis) {
        m_tip_body_pending_axis = axis ? axis : "";
    }
    const char* tip_body_pending_axis() const { return m_tip_body_pending_axis; }

    /// The same two bits, READABLE. They existed only inside the decline
    /// string, so the standing state ("why would this node not serve RIGHT
    /// NOW, before anyone asks it for work") could not be printed at all — an
    /// operator had to provoke a decline to learn it. -1 == never reported.
    /// Telemetry only; no serve or reward path reads these.
    int have_tip_dbg() const { return m_have_tip_dbg; }
    int have_mn_dbg()  const { return m_have_mn_dbg; }

    /// Enable the SML-required viability gate. main_dash.cpp turns this on for
    /// the embedded coin-P2P arm so a template is only served once the CCbTx
    /// commitment inputs are present (review finding H3: no mid-sync half-built block).
    /// Default OFF preserves the pre-CCbTx KAT/testnet posture byte-for-byte.
    void set_require_sml(bool v) { m_require_sml = v; }

    /// Record the header-tip parameters and mark the bundle live. Call after
    /// the tip advances AND the MN list + mempool are seeded; until then the
    /// selector must route to the dashd fallback. curtime/version left 0 use
    /// build_embedded_workdata()'s own SAFE-ADDITIVE defaults.
    void set_tip(uint32_t prev_height, const uint256& prev_hash,
                 uint32_t bits_for_next, uint32_t mtp_at_tip,
                 uint8_t address_version, uint8_t address_p2sh_version,
                 uint32_t curtime = 0, uint32_t version = 0,
                 bool mtp_window_complete = true) {
        m_mtp_window_complete  = mtp_window_complete;
        // D2: prev_height/prev_hash are inputs of the confirmation-pass
        // projection (confirmations = prev_height - reg_height; confirmedHash
        // = prev_hash), so a tip move invalidates the memoized projected root.
        bump_root_memo_epoch();
        m_prev_height          = prev_height;
        m_prev_hash            = prev_hash;
        m_bits_for_next        = bits_for_next;
        m_mtp_at_tip           = mtp_at_tip;
        m_address_version      = address_version;
        m_address_p2sh_version = address_p2sh_version;
        m_curtime              = curtime;
        m_version              = version;
        m_populated            = true;
        // Dash Core v24: the mempool admits the v24 type list (10-12) once
        // DEPLOYMENT_V24 is active for the block after this tip.
        m_mempool.set_v24_admission(v24_state_for(prev_height + 1) == V24State::ACTIVE);
        // S2: an inject whose expiry_height the new tip reached leaves the pool
        // and the mempool now, not at the next submit. #2121: so does one that
        // left the mempool (the lane's hook usually released it already).
        reconcile_inject_pool();
    }

    /// Invalidate the bundle (reorg / mempool flush / MN list gap) so the next
    /// get_work falls back to dashd until the state is rebuilt.
    void invalidate() { m_populated = false; }

    bool populated() const { return m_populated; }

    /// Coinbase-maturity mining gate (E2b/#738) — the dash analog of the LTC
    /// EmbeddedCoinNode::set_utxo_ready_fn (main_ltc.cpp ~1785-1801). When
    /// set, the predicate (UtxoLane::mining_utxo_ready: blocks_connected >= 106)
    /// reports whether the UTXO view is deep enough to price mempool txs, so a
    /// template can never include a tx whose fee we cannot compute exactly.
    ///
    /// WHAT THE ARM DOES while that predicate is false is set separately by
    /// set_utxo_immature_policy(): by DEFAULT (Refuse -- p2pool semantics, an
    /// unsynced node does not serve templates) it declines ("utxo-immature")
    /// and get_work routes to the retained dashd fallback for the whole
    /// window, the pre-existing behaviour. Under the opt-in
    /// UtxoImmaturePolicy::ServeEmptyTxSet the arm stays viable and serves a
    /// COINBASE-ONLY template (fees exactly 0, nothing to overstate). Unset
    /// (default) leaves both moot: with no predicate installed the window does
    /// not exist and nothing is suppressed.
    void set_utxo_ready_fn(std::function<bool()> fn) {
        m_utxo_ready_fn = std::move(fn);
    }

    /// WINDOW-2 currency gate (--embedded-serve-mempool-txs only). Optional
    /// predicate answering "has the embedded UTXO view already connected+
    /// evicted the block whose hash is passed?" (UtxoLane::utxo_current_at).
    /// When set AND mempool-tx serving is armed, make_embedded_work_inputs
    /// suppresses the fee-carrying body while the just-promoted serve tip is
    /// NOT yet current in the UTXO/mempool view -- the diff-driven promotion
    /// can race ahead of the full-block connect, and a template built on that
    /// tip could otherwise select a tx already spent/conflicted by it (an
    /// invalid, thrown-away block). Coinbase-only in that sub-second window
    /// reproduces dashd's invariant (removeForBlock runs inside ConnectBlock,
    /// before any template on the new tip). Unset (default) => no Window-2
    /// gate, byte-identical to the pre-existing behaviour.
    void set_utxo_current_fn(std::function<bool(const uint256&)> fn) {
        m_utxo_current_fn = std::move(fn);
    }

    /// What to do during the immature window the predicate above reports.
    ///
    /// ── WHY THE DEFAULT IS Refuse (operator design law, p2pool semantics) ────
    /// An unsynced node is a node with unverified state, and the project rule --
    /// stated repeatedly by the operator, and the behaviour p2pool always had --
    /// is that an unsynced node does not serve block templates. Miners idling is
    /// the correct posture: cheaper than hashing work the node cannot fully
    /// stand behind. Where an external dashd fallback is armed, the refusal is
    /// also strictly better than any degraded serve -- the fallback returns FULL
    /// templates. So the default refuses ("utxo-immature") for the whole
    /// blocks_connected < 106 window, exactly as before this policy existed.
    ///
    /// ── WHY ServeEmptyTxSet EXISTS AS AN OPT-IN ──────────────────────────────
    /// On a PURE-DAEMONLESS node there is no fallback to route to: the refusal
    /// costs the whole window (~106 blocks x ~150 s ~= 4.4 h of a cold start)
    /// with nothing served by anyone. For operators who prefer a subsidy-only
    /// block over no block, the opt-in serves a COINBASE-ONLY template instead.
    /// That is consensus-safe by construction: consensus never requires a
    /// mempool transaction, and with zero selected txs the fee term is exactly
    /// 0 -- there is nothing to overstate, so the bad-cb-amount risk the
    /// maturity gate guards (this builder has no TestBlockValidity equivalent;
    /// fee exactness rides entirely on the UTXO lane) is structurally absent in
    /// that mode. Every other viability gate -- chain-synced, qc plan,
    /// superblock, bestCL, credit pool, payee freshness, SML/quorum roots --
    /// still has to pass either way. The cost is the forgone fees, which the
    /// builder reports on every such template (m_txset_forgone_fees).
    ///
    /// main_dash: --embedded-utxo-immature-serve-empty selects the opt-in;
    /// flag absent = Refuse, byte-identical to the pre-policy behaviour.
    void set_utxo_immature_policy(UtxoImmaturePolicy p) {
        m_utxo_immature_policy = p;
    }
    UtxoImmaturePolicy utxo_immature_policy() const {
        return m_utxo_immature_policy;
    }

    /// ── Mempool-tx serving switch (--embedded-serve-mempool-txs) ─────────
    /// DEFAULT OFF: the embedded arm serves a COINBASE-ONLY body even with a
    /// mature UTXO lane (suppress_mempool_txs=true, cause
    /// "mempool-txs-disabled"). Consensus never requires a mempool tx, and
    /// with zero txs every committed value (subsidy, MN payment, creditPool)
    /// is exact — the same argument as the utxo-immature serving mode.
    ///
    /// Turning it ON puts the whole mempool-tx body path in the block
    /// production lane: topological selection (G1), sigop caps (G2),
    /// coinbase-maturity (G3) and islock-conflict (G4) guards all live in
    /// Mempool::get_sorted_txs_with_fees (see
    /// DASH_CONNECTBLOCK_REJECT_SURFACE_AUDIT.md). Fees ride the coinbase.
    /// The switch exists so the fee-carrying path is an explicit operator
    /// decision, soak-gated like every other production posture — not an
    /// implicit consequence of the UTXO lane maturing.
    void set_serve_mempool_txs(bool on) { m_serve_mempool_txs = on; }
    bool serve_mempool_txs() const { return m_serve_mempool_txs; }

    /// ── MINER/USER TX-INJECTION (#157, --embedded-tx-inject, default OFF) ────
    /// Opt-in, post-cut Tier-3. A submitted consensus-valid tx is admitted to
    /// the mempool with PRIORITY (Mempool::add_inject → a large mapDeltas delta)
    /// so it lands in the block c2pool mines regardless of its fee rate, and is
    /// non-standard-tolerant — the ONLY gate is consensus-validity, enforced by
    /// the SAME get_sorted_txs_with_fees selector guards (topology, double-spend,
    /// script, finality, sigops, maturity, islock) that every served body tx
    /// passes. REWARD-SAFE: an inject is an ordinary body tx; the coinbase /
    /// subsidy / PPLNS / payee path is byte-unchanged (a 0-fee inject adds 0 to
    /// total_fees). Injected txs ride the served-body path, so this augments —
    /// and requires — the serve-mempool-txs / daemonless serve posture.
    void set_tx_inject_enabled(bool on) { m_tx_inject_enabled = on; publish_inject_status(); }
    bool tx_inject_enabled() const { return m_tx_inject_enabled; }

    /// Named outcome of a submit_inject call — every refusal carries its cause
    /// (DEF3 discipline: no silent drops).
    struct InjectSubmitResult {
        bool        ok{false};
        std::string cause;    // "ok" or a named refusal
        uint256     txid;
    };

    /// #157 M3 — where an inject entered from. Selects which node-wide rate
    /// budget it draws on: a peer-origin inject charges the aggregate-PEER
    /// limiter, a local operator inject the LOCAL limiter. Because the budgets
    /// are separate, a peer flood exhausts only the peer budget and can NEVER
    /// starve the operator's own inject. Default Local (the hex-loader path).
    enum class InjectOrigin : uint8_t { Local, Peer };

    /// Submit a raw transaction for injection. Cheapest-checks-first gate
    /// (design §4.3): feature-enabled → DoS caps (pool full / total bytes / per-
    /// tx size, TxInjectPool) → mempool admission (Mempool::add_inject: size,
    /// script-check-armed, dedup, already-confirmed, priceable). Priority is
    /// applied by add_inject; the authoritative consensus validation (scripts /
    /// finality / double-spend) runs at template build and DROPS an invalid
    /// inject there — it is never served. `flags` and `expiry_height` are the
    /// design's wire fields (carried for M2/M3). io-thread only.
    /// `max_fee` (S2): the highest fee the submitter allows; a priced fee above
    /// it refuses inject-fee-above-max. The library default is no cap; the
    /// operator entry points in main_dash pass 0 (the zero-fee sweep) unless
    /// the submit body names one.
    InjectSubmitResult submit_inject(const MutableTransaction& tx,
                                     uint32_t flags = 0,
                                     int32_t expiry_height = 0,
                                     InjectOrigin origin = InjectOrigin::Local,
                                     uint64_t max_fee = std::numeric_limits<uint64_t>::max()) {
        InjectSubmitResult r;
        r.txid = dash::coin::dash_txid(tx);
        if (!m_tx_inject_enabled) { r.cause = "inject-disabled"; return r; }
        // PR-1: classic (type-0) txs only. Special types interact with the CbTx
        // roots the template commits; refuse by name (staged to a later PR).
        if (tx.type != 0 || tx.vin.empty() || tx.vout.empty()) {
            r.cause = "inject-type-unsupported"; return r;
        }
        const uint32_t byte_size =
            static_cast<uint32_t>(::pack(tx).get_span().size());
        // #157 M3 — PER-TX SIZE CAP, CHARGED-FREE. Refuse an oversize blob HERE,
        // before the rate limiter is charged and before the sandbox runs, so an
        // oversize-blob flood cannot drain the node-wide byte-window (8 MB/min)
        // and starve legitimate injects — 3 peers each pushing one ~2.9 MB junk
        // frame would otherwise empty the shared byte budget on attempts that get
        // rejected anyway. TxInjectPool::would_admit re-checks this exact cap, so
        // hoisting it changes NO accept decision: an oversize inject was always
        // refused; it now refuses EARLIER, by the SAME named cause. Every CHARGED
        // attempt is therefore <= kMaxInjectTxBytes and the count cap dominates.
        // Reward-safe: an earlier refusal only — never loosens a check.
        if (byte_size > dash::coin::TxInjectPool::kMaxInjectTxBytes) {
            r.cause = dash::coin::TxInjectPool::admit_name(
                          dash::coin::TxInjectPool::Admit::TooLarge);
            return r;
        }
        // #157 M3 — RATE LIMIT (node-wide count + bytes per window), CHARGED ON
        // ATTEMPT before any consensus/script work so an INVALID-inject flood is
        // throttled too. The budget is SPLIT BY ORIGIN: a peer-origin inject
        // draws on the aggregate-PEER limiter, a local operator inject on the
        // LOCAL limiter. This is the invariant a single shared limiter could not
        // give — a peer flood (7 peers @30/min, or a few @3 MB, or a per-peer
        // guard reset on reconnect) exhausts ONLY the peer budget and can NEVER
        // starve the operator's own inject. Reward-safe: a ceiling in front of
        // the validity gate — only refuses.
        {
            dash::coin::InjectRateLimiter& limiter =
                (origin == InjectOrigin::Peer) ? m_inject_rate_peer : m_inject_rate;
            const std::time_t now = std::time(nullptr);
            auto rl = limiter.try_consume(byte_size, now);
            if (!rl.ok()) {
                // #157 M3 status (Slice 2): tally the refusal by SCOPE + VERDICT.
                // Read-only observability store; does NOT change the refusal below.
                auto& obs = core::obs::inject_status();
                const bool by_count =
                    (rl.verdict == dash::coin::InjectRateLimiter::Verdict::CountExceeded);
                if (origin == InjectOrigin::Peer) {
                    (by_count ? obs.rl_peer_count_refused : obs.rl_peer_bytes_refused)
                        .fetch_add(1, std::memory_order_relaxed);
                } else {
                    (by_count ? obs.rl_local_count_refused : obs.rl_local_bytes_refused)
                        .fetch_add(1, std::memory_order_relaxed);
                }
                LOG_WARNING << "[MEMPOOL] inject rate-limited cause=" << rl.name()
                            << " value=" << rl.value << " threshold=" << rl.threshold
                            << " origin=" << (origin == InjectOrigin::Peer ? "peer" : "local")
                            << " txid=" << r.txid.GetHex().substr(0, 16);
                r.cause = rl.name(); return r;
            }
        }
        // #157 M3 — SANDBOX (bounded-work guard on the script-verify surface).
        // Cheap, chain-state-independent structural bounds run BEFORE the tx can
        // enter the pool, so a pathological blob never reaches the consensus-exact
        // interpreter (at admission or at any later build). FAIL-CLOSED: any
        // breach refuses by name. Reward-safe: a DoS bound in front of the
        // validity gate — it only refuses, never loosens a check.
        {
            auto sb = dash::coin::InjectSandbox::vet(tx);
            if (!sb.ok()) {
                // #157 M3 status (Slice 2): tally the refusal by VERDICT (which
                // bound tripped) plus a running total. Read-only observability
                // store; does NOT change the refusal below or the accept-set.
                auto& obs = core::obs::inject_status();
                obs.sb_refused_total.fetch_add(1, std::memory_order_relaxed);
                switch (sb.verdict) {
                    case dash::coin::InjectSandbox::Verdict::TooManyInputs:
                        obs.sb_refused_inputs.fetch_add(1, std::memory_order_relaxed); break;
                    case dash::coin::InjectSandbox::Verdict::TooManyOutputs:
                        obs.sb_refused_outputs.fetch_add(1, std::memory_order_relaxed); break;
                    case dash::coin::InjectSandbox::Verdict::ScriptSigTooLarge:
                        obs.sb_refused_scriptsig.fetch_add(1, std::memory_order_relaxed); break;
                    case dash::coin::InjectSandbox::Verdict::TotalScriptSigTooLarge:
                        obs.sb_refused_total_scriptsig.fetch_add(1, std::memory_order_relaxed); break;
                    case dash::coin::InjectSandbox::Verdict::TooManySigOps:
                        obs.sb_refused_sigops.fetch_add(1, std::memory_order_relaxed); break;
                    case dash::coin::InjectSandbox::Verdict::Ok: break;
                }
                LOG_WARNING << "[MEMPOOL] inject sandbox-refused cause=" << sb.name()
                            << " value=" << sb.value << " threshold=" << sb.threshold
                            << " txid=" << r.txid.GetHex().substr(0, 16);
                r.cause = sb.name(); return r;
            }
        }
        // Reconcile the pool with the mempool before admitting: release any
        // tracked inject no longer in the mempool (confirmed / evicted) and
        // reap expired ones, so the caps reflect what is actually live.
        reconcile_inject_pool();
        // DoS caps FIRST (cheap, no consensus work): a full / over-cap pool
        // refuses before the mempool pays for pricing.
        auto pv = m_inject_pool.would_admit(r.txid, byte_size);
        if (pv != dash::coin::TxInjectPool::Admit::Ok) {
            r.cause = dash::coin::TxInjectPool::admit_name(pv); return r;
        }
        // Mempool admission with priority (runs the validity/dedup/script-armed
        // gate). Priority = offered first, NOT a guard bypass.
        auto gv = m_mempool.add_inject(tx, max_fee);
        if (gv != dash::coin::Mempool::InjectGate::Ok) {
            r.cause = dash::coin::Mempool::inject_gate_name(gv); return r;
        }
        // Track it for DoS accounting + expiry.
        m_inject_pool.admit(r.txid, flags, expiry_height, byte_size);
        publish_inject_status();
        // S4: mirror the new entry into the read-only per-inject ledger.
        if (const auto e = m_inject_pool.entry(r.txid))
            core::obs::inject_ledger().upsert(to_ledger_entry(*e));
        r.ok = true;
        r.cause = "ok";
        return r;
    }

    /// Outcome of validate_inject (POST /api/tx-inject/validate).
    struct InjectValidateResult {
        bool        ok{false};           // would_admit, a known tip, no input immature at
                                         // next_height, no other pool tx spending an input
        bool        would_admit{false};  // submit_inject would answer "ok" now (its rate
                                         // limiter aside: the dry run does not charge it)
        std::string cause;               // the first refusal in submit order, then
                                         // the dry-run-only causes
                                         // (inject_dry_run_causes.hpp); else "ok"
        std::string gate;                // Mempool::add_inject's verdict ("" when a
                                         // structural check refused before it)
        uint256     txid;
        bool        armed{false};
        uint32_t    next_height{0};      // 0: tip unknown
        uint32_t    immature_at_next_height{0};
        bool        analysed{false};     // the mempool dry run ran (inputs / fee below)
        Mempool::InjectDryRun dry;
    };

    /// Dash coinbase maturity (consensus.h COINBASE_MATURITY).
    static constexpr uint32_t kCoinbaseMaturity = 100;

    /// The dry run of submit_inject (c2wallet Scan & Plan N3): the same gate
    /// in the same order, answered without admitting anything — the inject
    /// ledger, the mempool, the fee deltas, the submit rate windows and the
    /// status counters are left exactly as they were (no reconcile, no
    /// admission; Mempool::validate_inject prices on a scratch entry). Its
    /// one write is its own budget: like a submit it is charged on attempt
    /// (after the charge-free type and size checks, before the sandbox and
    /// the script verify, armed or not) to m_inject_rate_validate, a local
    /// window of its own, so a preflight loop cannot hold the io thread and
    /// cannot spend the operator's submit budget. It adds what admission does
    /// not check: each input's coin, its maturity at the next height (a
    /// coinbase input needs height + 100 <= next_height; the template build
    /// would drop an immature inject silently), and any other pool tx
    /// spending an input. A tx the structural checks refuse (type, size,
    /// sandbox) or the budget refuses is not analysed. io-thread only, like
    /// submit_inject (it reads the inject ledger and the tip).
    InjectValidateResult validate_inject(const MutableTransaction& tx,
                                         uint64_t max_fee = std::numeric_limits<uint64_t>::max()) {
        InjectValidateResult r;
        r.txid = dash::coin::dash_txid(tx);
        r.armed = m_tx_inject_enabled;
        r.next_height = m_prev_height != 0 ? m_prev_height + 1 : 0;
        std::string structural;
        const uint32_t byte_size = static_cast<uint32_t>(::pack(tx).get_span().size());
        if (tx.type != 0 || tx.vin.empty() || tx.vout.empty()) {
            structural = "inject-type-unsupported";
        } else if (byte_size > dash::coin::TxInjectPool::kMaxInjectTxBytes) {
            structural = dash::coin::TxInjectPool::admit_name(dash::coin::TxInjectPool::Admit::TooLarge);
        }
        if (structural.empty()) {
            const auto rl = m_inject_rate_validate.try_consume(byte_size, std::time(nullptr));
            if (!rl.ok()) {
                r.cause = rl.name();   // the dry run itself was refused, armed or not
                return r;
            }
            const auto sb = dash::coin::InjectSandbox::vet(tx);
            if (!sb.ok()) structural = sb.name();
        }
        if (!structural.empty()) {
            r.cause = r.armed ? structural : "inject-disabled";
            return r;
        }
        r.dry = m_mempool.validate_inject(tx, max_fee);
        r.analysed = true;
        r.gate = dash::coin::Mempool::inject_gate_name(r.dry.gate);
        const auto pv = m_inject_pool.would_admit(r.txid, byte_size);
        bool conflict = false;
        for (const auto& in : r.dry.inputs) {
            if (in.pool_spender) conflict = true;
            if (r.next_height != 0 && in.resolved && in.coinbase &&
                static_cast<uint64_t>(in.height) + kCoinbaseMaturity > r.next_height)
                ++r.immature_at_next_height;
        }
        r.would_admit = r.armed && pv == dash::coin::TxInjectPool::Admit::Ok &&
                        r.dry.gate == dash::coin::Mempool::InjectGate::Ok;
        if (!r.armed) r.cause = "inject-disabled";
        else if (pv != dash::coin::TxInjectPool::Admit::Ok) r.cause = dash::coin::TxInjectPool::admit_name(pv);
        else if (r.dry.gate != dash::coin::Mempool::InjectGate::Ok) r.cause = r.gate;
        else if (r.next_height == 0) r.cause = inject_dry_run_cause::kTipUnknown;
        else if (r.immature_at_next_height != 0) r.cause = inject_dry_run_cause::kImmatureCoinbaseInput;
        else if (conflict) r.cause = inject_dry_run_cause::kInputSpentInMempool;
        else r.cause = "ok";
        r.ok = r.cause == "ok";
        return r;
    }

    /// Reconcile the inject ledger with the live mempool + tip (#2121). After
    /// it, the active set equals Mempool::inject_txids_in_pool(): nothing that
    /// left the mempool counts against the caps, and every inject in the
    /// mempool is tracked. Five steps, io thread:
    ///   1. expiry: reap the records the next block passes (expiry_height != 0
    ///      && next height > expiry_height), tracked and released alike
    ///      (#2122), and evict their txs from the mempool. A tracked one goes
    ///      through Mempool::withdraw_inject, which also drops the priority
    ///      delta, so a relayed copy comes back as an ordinary tx (#2122). A
    ///      released one goes through Mempool::withdraw_inject_copy: its pool
    ///      entry leaves only when it carries INJECT_FEE_DELTA, and an
    ///      ordinary copy of the same txid (no inject delta) stays;
    ///   2. read the injects live in the mempool;
    ///   3. release every tracked inject that is not live (confirmed or
    ///      conflict-evicted by a block); its record stays in the released
    ///      ledger for a rewind. A release never trims the ledger;
    ///   4. re-track every live inject that is not tracked: a rewind put it
    ///      back (original metadata from the released ledger), or it has no
    ///      record (tracked fresh: flags 0, expiry 0, its mempool size). A
    ///      refusal by the caps evicts it from the mempool again by name;
    ///   5. prune released records the undo-keep depth no longer reaches, trim
    ///      the released ledger to kMaxReleased (oldest first), then the
    ///      closing sweep (#2122): every txid with INJECT_FEE_DELTA, no pool
    ///      entry and no record (neither tracked nor released) loses the
    ///      delta. The trim runs after step 4, so a record whose tx is back in
    ///      the mempool was re-tracked before it.
    /// Then the status mirror is published. Called from submit_inject (before
    /// the caps check), set_tip (every tip advance), and the UTXO lane's
    /// mempool-changed hook (main_dash: after every block connect / rewind the
    /// lane runs, so a confirm releases before the next promotion).
    /// Rate-limiter windows are never refunded here.
    void reconcile_inject_pool() {
        const int32_t next_h = next_block_height();
        // (1) Expiry against our own tip, tracked and released records alike.
        //     A tracked inject is withdrawn, entry and delta. A released
        //     record has no tracked pool entry: only a copy that carries the
        //     inject delta is removed with it; a pool entry without that delta
        //     is an ordinary tx and stays.
        if (m_prev_height != 0) {
            const std::vector<uint256> tracked = m_inject_pool.tracked_ids();
            const std::set<uint256> was_tracked(tracked.begin(), tracked.end());
            for (const auto& id : m_inject_pool.reap_expired(next_h)) {
                if (was_tracked.count(id))
                    m_mempool.withdraw_inject(id);
                else
                    m_mempool.withdraw_inject_copy(id);
            }
        }
        // (2) The injects live in the mempool.
        const std::vector<uint256> live = m_mempool.inject_txids_in_pool();
        const std::set<uint256> live_set(live.begin(), live.end());
        // (3) Release what left the mempool. No trim here: a record whose tx
        //     a peer relayed back is re-tracked in (4) first.
        for (const auto& id : m_inject_pool.tracked_ids()) {
            if (live_set.count(id)) continue;
            m_inject_pool.release(id, m_prev_height);
            LOG_INFO << "[MEMPOOL] inject released txid=" << id.GetHex().substr(0, 16)
                     << " cause=left-mempool height=" << m_prev_height;
        }
        // (4) Re-track what came back (or was never tracked), PARENTS FIRST. A
        //     rewind can put back a parent and its child together while the
        //     caps have room for only part of the set (still_wanted checked
        //     each one against the same active set, before any of them came
        //     back). In txid order the parent could be the one refused, leaving
        //     the child live and tracked with an input that is neither in the
        //     view nor in the pool. In topological order the parent takes the
        //     room first, and a refused inject takes its live descendants with
        //     it: an untracked one is refused by name, a tracked one evicted.
        std::vector<uint256> untracked;
        for (const auto& id : live)
            if (!m_inject_pool.contains(id)) untracked.push_back(id);
        std::set<uint256> refused;
        std::vector<uint256> retracked;
        for (const auto& id : inject_parents_first(untracked)) {
            const char* how = "rewind";
            std::string cause;
            if (spends_one_of(id, refused)) {
                cause = "inject-pool-parent-refused";
            } else {
                auto v = m_inject_pool.retrack(id);
                if (v == TxInjectPool::Admit::NotTracked) {
                    how = "untracked";
                    const auto e = m_mempool.get_entry(id);
                    v = m_inject_pool.admit(id, 0, 0, e ? e->base_size : 0u);
                }
                if (v != TxInjectPool::Admit::Ok) cause = TxInjectPool::admit_name(v);
            }
            if (!cause.empty()) {
                refused.insert(id);
                m_mempool.withdraw_inject(id);
                LOG_WARNING << "[MEMPOOL] inject readmit refused txid=" << id.GetHex().substr(0, 16)
                            << " cause=" << cause
                            << "; evicted from the mempool without its priority (a resubmit is"
                               " refused inject-already-known while a relayed copy is in the mempool)";
            } else {
                LOG_INFO << "[MEMPOOL] inject re-tracked txid=" << id.GetHex().substr(0, 16)
                         << " cause=" << how;
                retracked.push_back(id);
            }
        }
        // A tracked inject that spends a refused one (its child came back in an
        // earlier rewind) cannot ride without it: evict it too, transitively.
        for (bool more = !refused.empty(); more;) {
            more = false;
            for (const auto& id : m_inject_pool.tracked_ids()) {
                if (!spends_one_of(id, refused)) continue;
                refused.insert(id);
                m_inject_pool.forget(id);
                m_mempool.withdraw_inject(id);
                LOG_WARNING << "[MEMPOOL] inject evicted txid=" << id.GetHex().substr(0, 16)
                            << " cause=inject-pool-parent-refused"
                            << "; evicted from the mempool without its priority (a resubmit is"
                               " refused inject-already-known while a relayed copy is in the mempool)";
                more = true;
            }
        }
        // (5) Released records a rewind can no longer reach, then the oldest
        //     past kMaxReleased. Then (#2122) the closing sweep: the inject
        //     deltas of txids the ledger holds no record of. An inject that
        //     left the pool outside a block keeps its delta while its released
        //     record stands (a relayed copy is re-tracked with its original
        //     expiry), except one whose readmit (4) refused: withdraw_inject
        //     dropped that delta and the record stays. With the record pruned
        //     or trimmed, a relayed copy is an ordinary tx.
        if (m_prev_height != 0)
            m_inject_pool.prune_released(m_prev_height, Mempool::kConfirmedInjectDepth);
        m_inject_pool.trim_released();
        for (const auto& id : m_mempool.inject_delta_txids_outside_pool())
            if (!m_inject_pool.contains(id) && !m_inject_pool.has_released(id))
                m_mempool.drop_inject_delta_outside_pool(id);
        publish_inject_status();
        // S4: the read-only per-inject ledger follows the active set: the
        // re-tracked / fresh entries are (re)inserted, everything else that
        // is no longer tracked (released, reaped, refused) is dropped.
        auto& ledger = core::obs::inject_ledger();
        for (const auto& id : retracked)
            if (const auto e = m_inject_pool.entry(id)) ledger.upsert(to_ledger_entry(*e));
        ledger.retain(m_inject_pool.tracked_ids());
        ledger.set_tip(m_prev_height);
    }

    size_t inject_pool_size() const { return m_inject_pool.size(); }
    /// The inject ledger, read-only (diagnostics, KATs).
    const dash::coin::TxInjectPool& inject_pool() const { return m_inject_pool; }
    /// Bytes the active inject set counts against kMaxInjectTotalBytes.
    size_t inject_pool_bytes() const { return m_inject_pool.total_bytes(); }
    /// The active ledger entry for `txid` (nullopt when it is not tracked).
    std::optional<InjectEntry> inject_entry(const uint256& txid) const {
        return m_inject_pool.entry(txid);
    }

    /// Publish the current tx-inject lane state into the process-global
    /// read-only observability snapshot (core::obs::inject_status()),
    /// consumed by the loopback /api/tx-inject-status endpoint. Pure MIRROR
    /// of state the node already owns: NO money-path, NO config write, NO
    /// arming — it only lets a panel DISPLAY the flag + inflight pool.
    /// Cheap relaxed-atomic stores; called on arm and after each pool
    /// mutation (io thread).
    void publish_inject_status() const {
        auto& s = core::obs::inject_status();
        s.enabled.store(m_tx_inject_enabled, std::memory_order_relaxed);
        s.pool_entries.store(m_inject_pool.size(), std::memory_order_relaxed);
        s.pool_bytes.store(m_inject_pool.total_bytes(), std::memory_order_relaxed);
        s.max_entries.store(TxInjectPool::INJECT_POOL_MAX_ENTRIES, std::memory_order_relaxed);
        s.max_total_bytes.store(TxInjectPool::kMaxInjectTotalBytes, std::memory_order_relaxed);
        s.max_tx_bytes.store(TxInjectPool::kMaxInjectTxBytes, std::memory_order_relaxed);
        // #157 M3 status (Slice 2): mirror the rate-limiter window occupancy and
        // the (constant) caps for both budgets. Refusal tallies are NOT touched
        // here — they are cumulative and stored at the refusal site in
        // submit_inject; publish only refreshes the live window + cap view.
        s.rl_local_in_window.store(m_inject_rate.count_in_window(), std::memory_order_relaxed);
        s.rl_peer_in_window.store(m_inject_rate_peer.count_in_window(), std::memory_order_relaxed);
        s.rl_local_bytes_in_window.store(m_inject_rate.bytes_in_window, std::memory_order_relaxed);
        s.rl_peer_bytes_in_window.store(m_inject_rate_peer.bytes_in_window, std::memory_order_relaxed);
        s.rl_max_per_window.store(dash::coin::InjectRateLimiter::kMaxInjectsPerWindow, std::memory_order_relaxed);
        s.rl_max_bytes_per_window.store(dash::coin::InjectRateLimiter::kMaxBytesPerWindow, std::memory_order_relaxed);
        s.rl_window_sec.store(static_cast<std::uint64_t>(dash::coin::InjectRateLimiter::kWindowSeconds), std::memory_order_relaxed);
        // #157 M3 status (Slice 2): sandbox bounds (constants).
        s.sb_max_inputs.store(dash::coin::InjectSandbox::kMaxInputs, std::memory_order_relaxed);
        s.sb_max_outputs.store(dash::coin::InjectSandbox::kMaxOutputs, std::memory_order_relaxed);
        s.sb_max_scriptsig.store(dash::coin::InjectSandbox::kMaxScriptSigBytes, std::memory_order_relaxed);
        s.sb_max_total_scriptsig.store(dash::coin::InjectSandbox::kMaxTotalScriptSigBytes, std::memory_order_relaxed);
        s.sb_max_sigops.store(dash::coin::InjectSandbox::kMaxLegacySigOps, std::memory_order_relaxed);
        s.updated_at.store(static_cast<std::int64_t>(std::time(nullptr)), std::memory_order_relaxed);
    }
    // #157 M3: number of injects the LOCAL rate limiter still counts inside its
    // current window (test/observability accessor; no consensus effect).
    size_t inject_rate_count() const { return m_inject_rate.count_in_window(); }
    // #157 M3: same, for the aggregate-PEER rate limiter.
    size_t inject_rate_count_peer() const { return m_inject_rate_peer.count_in_window(); }
    // N3: dry runs (validate_inject) the dry-run budget still counts in its window.
    size_t inject_validate_rate_count() const { return m_inject_rate_validate.count_in_window(); }
    // #157 M3: bytes the LOCAL rate limiter still counts in its window — proves
    // an oversize blob was refused BEFORE the byte-window was charged.
    uint64_t inject_rate_bytes() const { return m_inject_rate.bytes_in_window; }

    /// PINNED LOCAL TX (--pin-local-tx-hex, donation-dust consolidation): an
    /// operator-supplied, externally-signed, zero-fee tx that can only reach
    /// the chain through OUR OWN block. Stored by value; the work-inputs
    /// bundle hands the builder a pointer, and the builder re-gates admission
    /// against the live UTXO view on every template
    /// (Mempool::pinned_tx_admissible) — exclusion-only failure, never a
    /// template refusal. Call on the io thread before serving starts.
    /// PIN GATE for the SERVED-DASHD arm, as a VALUE (#1134).
    ///
    /// The embedded builder gates and appends in one place because both happen
    /// beside the coin state. The served-dashd arm cannot: it appends on the
    /// re-source thread, where touching m_mempool/m_mnstates is the serve-path
    /// heap-corruption shape. So the gate runs HERE and only the verdict
    /// crosses. `out_tx` receives a pointer to the pin, which is safe to hand
    /// out because it is written once before serving and never mutated.
    ///
    /// The height is OURS (m_prev_height + 1), not the template's: a served
    /// dashd template can reach the splice with height 0, and a zero height
    /// makes the coinbase-maturity arm read every coinbase-sourced input as
    /// immature. An unknown tip is REFUSED by name rather than guessed at.
    /// One verdict PER PIN, in file order. The vector is empty when no pin is
    /// configured. Judged at OUR tip; an unknown tip refuses by name rather
    /// than guessing (a zero height marks every coinbase input immature).
    std::vector<PinVerdict> evaluate_pinned_txs(
        const std::vector<MutableTransaction>** out_txs) const {
        std::vector<PinVerdict> out;
        if (!m_have_pinned_local_tx) return out;
        if (out_txs) *out_txs = &m_pinned_local_txs;
        out.reserve(m_pinned_local_txs.size());
        for (const auto& tx : m_pinned_local_txs) {
            if (m_prev_height == 0) {
                PinVerdict v; v.cause = "tip-unknown"; out.push_back(v);
                continue;
            }
            out.push_back(pin_gate_verdict(tx, m_mempool, m_mnstates,
                                           m_prev_height + 1));
        }
        return out;
    }

    /// Is ANY pin configured? Read by the legacy get_work() adapter, which has
    /// no splice, so it can NAME the omission instead of shipping a template
    /// that silently lacks the donation.
    bool has_pinned_local_txs() const { return m_have_pinned_local_tx; }

    void set_pinned_local_tx(MutableTransaction tx) {
        m_pinned_local_txs.clear();
        m_pinned_local_txs.push_back(std::move(tx));
        m_have_pinned_local_tx = true;
    }
    void set_pinned_local_txs(std::vector<MutableTransaction> txs) {
        m_pinned_local_txs = std::move(txs);
        m_have_pinned_local_tx = !m_pinned_local_txs.empty();
    }

    /// Second source for the PIN GATE's coin lookups (money-path). Forwarded
    /// to the mempool, which consults it only for inputs its own UTXO view
    /// cannot resolve — see Mempool::set_external_coin_lookup for why that is
    /// not a relaxation. Wired once at startup, before any template build.
    void set_pin_external_coin_lookup(
        std::function<bool(const ::core::coin::Outpoint&, ::core::coin::Coin&)> fn)
    {
        m_mempool.set_external_coin_lookup(std::move(fn));
    }

    /// PR-C1 (embedded-fold-live): wire the full-history replay UTXO fold as the
    /// LIVE serve-path input-pricing source (main_dash.cpp, under
    /// --embedded-fold-live). Forwarded to the mempool, which consults it in
    /// compute_fee_locked ONLY after the forward UTXO view and every in-pool
    /// parent miss -- so a mempool tx whose inputs predate the forward view (was
    /// permanently fee-unknown and template-excluded) is priced from a set proven
    /// byte-equal to dashd's and becomes fee_fold_proven. The pin gate's own
    /// second-source seam (set_pin_external_coin_lookup) is separately pointed at
    /// the same fold, retiring the gettxout/--coin-rpc pin lookup. Unset
    /// (default) => viability + fee pricing are byte-identical to master.
    void set_fold_coin_lookup(
        std::function<bool(const ::core::coin::Outpoint&, ::core::coin::Coin&)> fn)
    {
        m_mempool.set_fold_coin_lookup(std::move(fn));
    }

    /// PR-C1 (embedded-fold-live) AT-TIP SERVING GUARD forwarder. Carries the
    /// FoldLiveController::at_tip answer (fold caught up to the serve tip AND
    /// chain-identical) into the mempool, which consults the fold ONLY while it
    /// holds. Behind tip / mid-reorg / stranded => the mempool withholds
    /// (byte-identical to master). Unset (default) => no guard, fold never wired.
    void set_fold_at_tip_gate(std::function<bool()> fn)
    {
        m_mempool.set_fold_at_tip_gate(std::move(fn));
    }

    /// PR-C4 (embedded-fold-checkscripts): forward the consensus-exact
    /// CheckInputScripts callback (dashcore VerifyScript over the at-tip fold
    /// view) to the mempool template selector. Wired in main_dash.cpp ONLY under
    /// --embedded-fold-checkscripts (which itself requires --embedded-fold-live).
    /// Unset (default) => the selector runs no script check and template
    /// selection is byte-identical to master.
    /// `all_inputs` is the same check in one call per tx (Mempool::TxScriptCheckFn).
    void set_script_check(dash::coin::Mempool::ScriptCheckFn fn,
                          dash::coin::Mempool::TxScriptCheckFn all_inputs = {})
    {
        m_mempool.set_script_check(std::move(fn), std::move(all_inputs));
    }

    /// Superblock-height guard. On a Dash superblock height the coinbase MUST
    /// pay the governance/treasury (superblock) outputs; the embedded template
    /// does not compute those, so emitting a normal coinbase there is a
    /// consensus-invalid (bad-superblock) block. When set, viability refuses the
    /// embedded arm for a next-block height the predicate flags as a superblock,
    /// routing get_work to the reward-safe dashd fallback (which returns the
    /// correct superblock template). main_dash supplies the network-aware cycle.
    /// The predicate takes the NEXT block height (prev_height + 1). Unset
    /// (default) preserves prior behaviour exactly.
    void set_is_superblock_fn(std::function<bool(uint32_t)> fn) {
        m_is_superblock_fn = fn;
        // Same cycle for the payee machine's pass-3 payout-split
        // observation: a lone treasury payee at a superblock height
        // presents the same 2-output shape as an operator split, so
        // adoption there is ambiguous and must be skipped (h=2516595
        // split-provenance lane).
        m_mnstates.set_superblock_height_fn(std::move(fn));
    }

    /// Daemonless superblock provider (E-SUPERBLOCK). When enabled (see
    /// set_require_superblock_provider), the superblock-height guard consults
    /// this instead of unconditionally refusing. The provider takes the NEXT
    /// block height and returns:
    ///   - nullopt              => NOT trigger-confident (govsync incomplete /
    ///                             stale / votes unverified) => FAIL CLOSED to
    ///                             the reward-safe dashd fallback;
    ///   - empty vector         => confidently UNFUNDED superblock => the arm
    ///                             may serve a NORMAL template (no extra outs);
    ///   - non-empty vector     => the winning trigger's budget-valid (script,
    ///                             amount) schedule => the arm serves and emits
    ///                             exactly those treasury outputs.
    /// The provider is only ever CALLED at superblock heights (gated by
    /// m_is_superblock_fn), so a non-superblock height never touches it.
    void set_superblock_provider(
        std::function<std::optional<std::vector<SuperblockPayment>>(uint32_t)> fn) {
        m_superblock_provider = std::move(fn);
    }

    /// The tri-state form of the provider (production: CoinStateMaintainer::
    /// superblock_resolution). Preferred over set_superblock_provider when
    /// both are set: besides the verdict it names WHY a height is Unknown, so
    /// the refusal carries a distinct value (govsync-incomplete,
    /// trigger-ambiguous, trigger-latched, trigger-unverified-pending, ...)
    /// instead of one opaque "not-trigger-confident".
    void set_superblock_resolver(std::function<SuperblockResolution(uint32_t)> fn) {
        m_superblock_resolver = std::move(fn);
    }

    /// Enable the daemonless superblock arm (--embedded-superblock opt-in).
    /// Default OFF preserves the prior REWARD-SAFE posture EXACTLY: every
    /// superblock height refuses the embedded arm and routes to the dashd
    /// fallback (which builds the correct superblock template). When ON, the
    /// superblock provider above resolves the schedule daemonlessly, still
    /// failing closed on any under-synced / unverified / over-budget view.
    void set_require_superblock_provider(bool v) { m_require_superblock_provider = v; }

    /// GOVSYNC-COMPLETENESS GATE (structural reward-safety invariant, R5).
    /// The dangerous failure mode of daemonless superblock sourcing is a
    /// PARTIAL governance view: a store missing the higher-yes competing
    /// trigger (or its votes) yields a CONFIDENT wrong winner — dashd
    /// validates against ITS best trigger and rejects our block. A per-trigger
    /// threshold cannot see what it never received, so trigger-confidence
    /// alone is NOT sufficient to serve.
    ///
    /// This predicate must return true ONLY when the governance sync is
    /// provably COMPLETE (objects+votes fully streamed and quiesced against
    /// enough peers, counts cross-checked). It is DEFAULT-ABSENT, and
    /// resolve_superblock REFUSES the serve path while it is absent or false
    /// — so landing vote-verification alone can NEVER open the serve path;
    /// the completeness predicate must be wired deliberately, together with
    /// its own proof obligations. No production caller sets it yet.
    void set_superblock_sync_complete_fn(std::function<bool()> fn) {
        m_superblock_sync_complete_fn = std::move(fn);
    }

    /// DKG mining-phase guard (review PR #780 BLOCKER-1, CRITICAL). On a height
    /// where a quorum commitment (type-6) is required in-block, the embedded arm
    /// cannot produce a valid block: it strips all special txs (so it omits the
    /// mandatory commitment => bad-qc-missing) AND computes merkleRootQuorums
    /// without the current block's commitments (=> wrong root). When the
    /// predicate flags the next-block height as a commitment window, viability
    /// refuses the embedded arm and get_work routes to the reward-safe dashd
    /// fallback (which builds the correct qc block). The predicate takes the NEXT
    /// block height (prev_height + 1). Unset (default) preserves prior behaviour.
    void set_commitment_window_fn(std::function<bool(uint32_t)> fn) {
        m_commitment_window_fn = std::move(fn);
    }

    /// E1 — daemonless DKG-window serving. When set, this SUPERSEDES the
    /// commitment-window refusal: at every height the plan fn derives the
    /// mandatory type-6 commitment set + the with-block merkleRootQuorums
    /// from local state only (header chain + mnlistdiff-fed QuorumManager,
    /// see dkg_commitments.hpp). nullopt => the set cannot be derived
    /// safely and viability fails closed to the dashd fallback — the same
    /// reward-safe outcome as the PHASE-1 refusal, but now only when
    /// genuinely unable instead of for the whole 9-block window. Unset
    /// (default) preserves the refusal posture exactly.
    ///
    /// TWO shapes, and the two-argument one is what production wires. A bare
    /// `std::optional<QcBlockPlan>` throws away the identity of what was
    /// missing, and the refusal downstream then had nothing to print but the
    /// literal "nullopt" — a value that cannot disagree with anything. The
    /// QcPlanGap out-parameter carries the offending quorum (llmqType,
    /// quorumIndex, quorumHash, per-slot gap reason) to the decline's VALUE
    /// field. The one-argument overload stays for providers that genuinely
    /// have no reason to report; it names ITSELF ("reason-unreported") rather
    /// than pretending the gap was measured.
    void set_qc_plan_fn(
        std::function<std::optional<QcBlockPlan>(uint32_t, QcPlanGap*)> fn) {
        m_qc_plan_fn = std::move(fn);
    }
    void set_qc_plan_fn(std::function<std::optional<QcBlockPlan>(uint32_t)> fn) {
        m_qc_plan_fn = [f = std::move(fn)](uint32_t h, QcPlanGap* gap)
            -> std::optional<QcBlockPlan> {
            auto plan = f(h);
            if (!plan && gap != nullptr) {
                *gap = QcPlanGap{};
                gap->stage = QcPlanStage::Unreported;
            }
            return plan;
        };
    }

    /// #1203 — "ask, don't just wait". When a height fails closed with
    /// cause=qc-plan-underivable the offending quorum's identity is KNOWN
    /// (QcPlanGap::slot_known, the SlotUnsatisfied stage). dashd relays
    /// quorum commitments by inventory ONLY, so a node that missed the inv
    /// has no path to that commitment and the refusal tail runs to ~10 min
    /// (issue #1203). This hook is invoked at the refusal site WITH that gap
    /// so a targeted re-request (a getqrinfo for the named quorum) can be
    /// issued to shorten the tail. It NEVER mints a null commitment and NEVER
    /// changes what is served — the refusal is still reward-safe and still
    /// fails closed to the dashd arm. Fired only when the gap names a single
    /// quorum; the SlotSetUnderivable / Unreported stages have nothing to ask
    /// for. UNSET (default) => byte-identical to today: the refusal simply
    /// waits for the next inventory relay.
    void set_qc_pull_fn(std::function<void(const QcPlanGap&)> fn) {
        m_qc_pull_fn = std::move(fn);
    }

    /// PoSe-pass inputs for REAL (non-null) type-6 commitments — the
    /// enforcement of the #1083 landmine, now as dashd's own pass instead of
    /// the old "every listed member valid" predicate (incident h=2561514:
    /// that predicate refused correct templates at most DKG windows).
    ///
    /// dashd's verifier PoSe-punishes every member a non-null in-block
    /// commitment marks invalid (specialtxman.cpp:159-174), and a punishment
    /// that crosses the ban threshold flips that MN's validity in the SAME
    /// block's list — the committed merkleRootMNList must carry it or the
    /// block is bad-cbtx-mnmerkleroot. sml_pose_fold.hpp runs that pass in
    /// dashd order (DecreaseScores -> punish -> ban) on certainty bounds:
    ///   `members` — the index-aligned member proTxHashes of a quorum (the
    ///               set the BLS verifier used); nullopt => not sourced;
    ///   `oracle`  — nPoSePenalty bounds at the tip (no wire carries them).
    /// A ban provable either way is SERVED (folded into the committed root);
    /// anything else refuses with a stage-named cause
    /// (emit-qc-real-pose-unfolded / qc-real-pose-unfolded).
    ///
    /// UNSET members (default) => every non-null commitment refuses
    /// (members-missing) — fail closed. UNSET oracle => every punishment of a
    /// listed, valid MN refuses (penalty-unknown), i.e. exactly the old
    /// refusal set minus the two free exact no-op proofs: the punished member
    /// is absent from the list, or already banned. Null commitments are
    /// exempt by dashd's own IsNull() guard (specialtxman.cpp:432).
    ///
    /// `oracle_cursor` (optional) names the block the oracle's penalties
    /// describe; when supplied, an oracle not at this state's tip refuses
    /// with stage=oracle-not-at-tip instead of being consulted.
    void set_qc_pose_fold_inputs(QcMembersFn members_fn,
                                 PoSeOracleFn oracle_fn = {},
                                 PoSeOracleCursorFn oracle_cursor = {}) {
        m_qc_pose_members_fn    = std::move(members_fn);
        m_qc_pose_oracle.penalty = std::move(oracle_fn);
        m_qc_pose_oracle.cursor  = std::move(oracle_cursor);
    }

    /// The PoSe pass over `commitments` against the tip this state serves —
    /// the SAME decision the viability probe, the builder and the pre-emit
    /// gate take. Pure; exposed for diagnostics ([QC-NULL-ARM] logs whether
    /// an instant upgrade will be refused) and tests.
    QcPoseDecision qc_pose_decision(
        const std::vector<vendor::CFinalCommitment>& commitments) const {
        return decide_qc_pose(m_sml, commitments, m_qc_pose_members_fn,
                              &m_qc_pose_oracle, m_prev_height, m_prev_hash);
    }

    /// The refusal VALUE for a PoSe-pass decision: names the commitment by
    /// llmqType, quorumIndex and the DISCRIMINATING quorum-hash tail (the
    /// head of a mainnet block hash is difficulty padding), and the stage.
    static std::string qc_pose_value(const QcPoseDecision& d) {
        std::string stage = qc_pose_stage_name(d.stage);
        if (d.stage == QcPoseStage::PenaltyInexact)
            stage += "(protx=" + d.pro_tx_hash.GetHex().substr(0, 12) + ")";
        else if (!d.pro_tx_hash.IsNull())
            stage += ",protx=" + d.pro_tx_hash.GetHex().substr(0, 12);
        return "qc[" + std::to_string(d.qc_index) + "]:type="
             + std::to_string(static_cast<int>(d.llmq_type))
             + ",qi=" + std::to_string(d.quorum_index)
             + ",quorum=..." + discriminating_hash_tail(d.quorum_hash)
             + ",stage=" + stage;
    }
    static constexpr const char* kQcPoseThreshold =
        "pose-pass-exact(ban-decision-provable)";

    /// The tip this state builds on (prev_height + 1 is the template height).
    uint32_t prev_height() const { return m_prev_height; }

    /// bestCL freshness guard (review PR #780 BLOCKER-2, HIGH). dashcore
    /// CheckCbTxBestChainlock rejects a block whose committed bestCLSignature is
    /// null or older than the previous block's committed ChainLock
    /// (bad-cbtx-null-clsig / -older-clsig), and the arm cannot self-verify BLS.
    /// When enabled, viability requires the best observed ChainLock height to be
    /// within one block of the tip (best_cl_height >= prev_height - 1) — a
    /// sufficient condition: the previous block's committed ChainLock height is
    /// <= prev_height - 1, so a CL that fresh is guaranteed non-null and >= it.
    /// If we have not observed a recent clsig (post-restart / relay gap) the arm
    /// fails closed to the dashd fallback. Default OFF preserves prior behaviour.
    ///
    /// ⚠ THE FRESHNESS PREDICATE IS A PROXY, AND IT IS EXPENSIVE. See
    /// set_bestcl_policy() for the consensus-exact replacement and the measured
    /// cost of keeping this one. This setter is retained verbatim: it selects
    /// BestClPolicy::Freshness, so every existing caller and KAT keeps
    /// byte-identical behaviour. The node no longer calls it; it installs
    /// resolve_bestcl_policy(), whose default is ConsensusExact.
    void set_require_fresh_bestcl(bool v) {
        m_require_fresh_bestcl = v;
        m_bestcl_policy = v ? BestClPolicy::Freshness : BestClPolicy::Off;
    }

    /// Select the bestCL gate policy. `Freshness` is the original #780
    /// BLOCKER-2 proxy, kept as the rollback. `ConsensusExact` enforces
    /// dashcore's ACTUAL rule and nothing more, and is the node default
    /// (kDefaultBestClPolicy, with the incident that made it so).
    ///
    /// WHY THE PROXY IS WRONG (and it is a proxy — its own docs above call it
    /// "a sufficient condition"). dashcore constrains the committed ChainLock
    /// ONLY relative to the previous block's committed ChainLock; it never asks
    /// for freshness. dashd's own miner, when it holds nothing newer than what
    /// block H-1 committed, RE-COMMITS block H-1's exact signature with
    /// heightDiff = prevDiff + 1 and mines on (dash v23.1.7
    /// src/node/miner.cpp:143-146 "We don't know any CL, therefore inserting the
    /// CL of the previous block" and :153-156 "Our best CL isn't newer:
    /// inserting CL from previous block"). That path needs no ChainLock of our
    /// own and no BLS verification whatsoever. Our builder already produces
    /// byte-identically the same CCbTx in that situation — embedded_gbt.hpp
    /// computes heightDiff = prev_height - best_cl_height, which for a bestCL
    /// sourced from block H-1's coinbase is exactly prevDiff + 1. Only this
    /// gate stopped us serving it.
    ///
    /// WHAT ConsensusExact REQUIRES INSTEAD. Not freshness, but PROVENANCE: we
    /// must hold block H-1's OWN committed ChainLock (set_tip_cbtx_chainlock,
    /// fed from the connected block's coinbase), because that is the only term
    /// the consensus inequality is stated against. Given it, the value we would
    /// commit is provably legal before we serve. Without it we fail closed to
    /// the dashd fallback, exactly as before.
    ///
    /// FAIL-CLOSED ON A BLS-DARK BUILD. ConsensusExact never becomes permissive
    /// when BLS is stubbed out. Committing something NEWER than block H-1's
    /// ChainLock is the only case dashcore makes us prove with BLS, and that
    /// case additionally requires ClProvenance::BlsVerified — which
    /// on_new_chainlock can only produce through an installed, succeeding
    /// verifier. A BLS-dark build therefore holds only ChainCommitted values and
    /// re-commits block H-1's signature: dashd's own no-ChainLock behaviour.
    void set_bestcl_policy(BestClPolicy p) {
        m_bestcl_policy = p;
        m_require_fresh_bestcl = (p != BestClPolicy::Off);
    }
    BestClPolicy bestcl_policy() const { return m_bestcl_policy; }

    /// The ONE bestCL decision, shared by viability and the pre-emit gate so
    /// they can never drift apart. Returns nullopt when the bestCL axis is
    /// viable; otherwise {cause, value, threshold} for the decline report.
    ///
    /// Every refusal below is a refusal to SERVE — the caller routes to the
    /// reward-safe dashd fallback, exactly as the freshness proxy did.
    std::optional<std::array<std::string, 3>> bestcl_decline() const {
        const int32_t prev_h = static_cast<int32_t>(m_prev_height);
        auto no = [](const char* c, std::string v, std::string t) {
            return std::optional<std::array<std::string, 3>>{
                std::array<std::string, 3>{c, std::move(v), std::move(t)}};
        };
        switch (m_bestcl_policy) {
        case BestClPolicy::Off:
            return std::nullopt;

        case BestClPolicy::Freshness:
            // best_cl_height 0 means "no clsig ever observed", NOT "ChainLock at
            // height 0" — print n/a rather than report a measurement never taken.
            if (m_best_cl_height < prev_h - 1)
                return no("bestcl-stale",
                          m_best_cl_height > 0 ? std::to_string(m_best_cl_height)
                                               : std::string("n/a"),
                          ">=" + std::to_string(static_cast<int64_t>(prev_h) - 1));
            return std::nullopt;

        case BestClPolicy::ConsensusExact:
            // (1) PROVENANCE OF THE CONSTRAINT. Without block H-1's own
            // committed ChainLock we cannot evaluate dashcore's inequality at
            // all, so we must not serve. This is the same INDEPENDENT-HEIGHT
            // discipline the credit-pool seed uses: a value alone cannot tell
            // you it is one block behind; its height can.
            if (m_tip_cbtx_at_height != prev_h)
                return no("bestcl-tip-cbtx-stale",
                          m_tip_cbtx_at_height > 0
                              ? std::to_string(m_tip_cbtx_at_height)
                              : std::string("n/a"),
                          std::to_string(prev_h));

            if (m_tip_cbtx_cl_null) {
                // Block H-1 committed a NULL ChainLock =>
                // GetNonNullCoinbaseChainlock returns nullopt and dashcore
                // imposes NO constraint (specialtxman.cpp:62-71 is skipped
                // entirely). We may commit null, or any signature we can
                // justify. Committing null is what dashd does here when it
                // holds nothing (miner.cpp:167-171).
                if (m_best_cl_height <= 0) return std::nullopt;
                break;   // non-null: fall through to the justification check
            }

            // (2) NON-NULL. dashcore :64-67 bad-cbtx-null-clsig — once block
            // H-1 committed a real ChainLock, ours may not be null.
            if (m_best_cl_height <= 0)
                return no("bestcl-absent", "n/a",
                          "non-null (prev committed CL @"
                              + std::to_string(m_tip_cbtx_cl_height) + ")");
            // (3) NOT OLDER. dashcore :68-70 bad-cbtx-older-clsig, restated on
            // the absolute-height axis: bestCLHeightDiff > prevDiff + 1 is
            // exactly "our committed CL height < the previous block's".
            if (m_best_cl_height < m_tip_cbtx_cl_height)
                return no("bestcl-older-than-prev",
                          std::to_string(m_best_cl_height),
                          ">=" + std::to_string(m_tip_cbtx_cl_height));
            break;
        }

        // (4) JUSTIFICATION. Reached only under ConsensusExact with a non-null
        // value about to be committed. dashcore BLS-verifies what we commit
        // (specialtxman.cpp:74-88 => bad-cbtx-invalid-clsig; a validator skips
        // the check only for a value equal to its own best ChainLock), so we
        // must be able to say why this signature is good:
        //   - ChainCommitted: the network already accepted it inside block H-1.
        //     Re-committing it is dashd's own fallback and needs no local BLS.
        //   - BlsVerified: we verified it ourselves against its signing quorum.
        // Anything ELSE — including a value ADVANCED past block H-1's committed
        // ChainLock without local verification — is refused. This is what keeps
        // a BLS-dark build from silently becoming permissive: with no verifier
        // installed on_new_chainlock adopts nothing, so nothing ever advances
        // past ChainCommitted and this arm is never reached with an unproven
        // signature.
        const bool advancing =
            !m_tip_cbtx_cl_null && m_best_cl_height > m_tip_cbtx_cl_height;
        if (advancing && m_best_cl_prov != ClProvenance::BlsVerified)
            return no("bestcl-unverified-advance",
                      std::to_string(m_best_cl_height) + "@"
                          + prov_name(m_best_cl_prov),
                      ">" + std::to_string(m_tip_cbtx_cl_height)
                          + " requires bls-verified");
        if (m_best_cl_prov == ClProvenance::Unknown)
            return no("bestcl-unjustified", "provenance=unknown",
                      "chain-committed|bls-verified");
        return std::nullopt;
    }

    static const char* prov_name(ClProvenance p) {
        switch (p) {
        case ClProvenance::ChainCommitted: return "chain-committed";
        case ClProvenance::BlsVerified:    return "bls-verified";
        default:                           return "unknown";
        }
    }

    /// Quorum-set health (review PR #780 nit): parse_quorum_tail fails SAFE (keeps
    /// SML sync, skips quorum tracking). On a malformed tail the QuorumManager is
    /// left STALE while the SML advances, so merkleRootQuorums would be computed
    /// over the wrong set with no other viability signal. The maintainer sets
    /// this false when a diff's quorum tail fails to parse; viability then refuses
    /// the embedded arm. Default true (an empty tail parses fine).
    void set_quorum_healthy(bool v) { m_quorum_healthy = v; }
    bool quorum_healthy() const { return m_quorum_healthy; }

    /// DIAGNOSTIC MIRROR of the maintainer's payee-desync latch, so
    /// classify_decline() can report "mn-needs-reseed" instead of the far less
    /// useful "not-populated". Purely observational: nothing on the serve or
    /// reward path reads it.
    void set_mn_needs_reseed(bool v) { m_mn_needs_reseed = v; }
    bool mn_needs_reseed() const { return m_mn_needs_reseed; }

    /// Number of times embedded_template_emit_ok() has been evaluated on this
    /// state (counted at the top of the gate, before any early return). Test
    /// seam: pins that submit-path tip reads never evaluate the serve gate
    /// (the 2026-08-07/08 production freeze amplifier).
    uint64_t emit_ok_call_count() const { return m_emit_ok_calls; }

    /// BLOCKER-3 pre-emit HARD GATE. Before the embedded arm's template is
    /// served/mined, re-validate the BUILT CbTx against consensus invariants;
    /// any failure => the caller must fall back to the reward-safe dashd path.
    /// This is the active safety cross-check on the hot path (the shadow
    /// gbt_xcheck/cbtx_xcheck only run in run_mine_block/tests). Checks:
    ///   - height-class guards re-asserted (superblock / DKG commitment window /
    ///     bestCL freshness) — defence in depth even if viability was bypassed;
    ///   - the payload is a parseable CCbTx at nHeight == prev+1;
    ///   - both merkle roots re-derived from the current SML/QuorumManager match
    ///     the committed roots (catches encode/plumb drift);
    ///   - a non-null ChainLock is committed when freshness is required.
    /// Only enforced under the require_sml (embedded/CCbTx) posture; the legacy
    /// empty-payload posture is unchanged.
    /// `why` mirrors dashd's `TestBlockValidity(BlockValidationState& state, ...)`
    /// (dashcore src/node/miner.cpp:337): an optional out-param naming the
    /// FAILING check, so the caller can say what it discarded instead of
    /// logging a bare "pre-emit check FAILED". Defaulted null keeps every
    /// existing caller and KAT source-compatible.
    bool embedded_template_emit_ok(const DashWorkData& w,
                                   DeclineReport* why = nullptr) const {
        // Call counter FIRST, before any early return: the regression gate in
        // test_dash_submit_gate_scaling.cpp pins that a submit-path tip READ
        // (get_current_gbt_prevhash) never evaluates this gate -- the
        // 2026-08-07/08 production freeze was this method's SML CalcMerkleRoot
        // running per share submit on the io thread.
        ++m_emit_ok_calls;
        auto reject = [why](const char* c, std::string v, std::string t) -> bool {
            if (why) {
                why->viable    = false;
                why->cause     = c;
                why->value     = std::move(v);
                why->threshold = std::move(t);
            }
            return false;
        };
        if (why) *why = DeclineReport{};
        if (!m_require_sml) return true;
        // Symmetry with viability (review PR #780 nit): a stale quorum set must
        // never reach emit. (Under the H-1 heal this is already gated by
        // have_sml=false, but re-asserting keeps the defence-in-depth uniform.)
        if (!m_quorum_healthy)
            return reject("emit-quorum-unhealthy", "quorum-tail-parse-failed", "parsed-ok");
        // Defence in depth (the pre-emit gate re-asserts the height-class
        // guards even if viability was bypassed): a cached template built while
        // synced must not be SERVED after the chain has fallen behind.
        if (m_chain_synced_fn && !m_chain_synced_fn())
            return reject("emit-chain-not-synced",
                          "tip=" + std::to_string(m_prev_height) + ",synced=false",
                          "header-tip-current");
        const uint32_t next_h = m_prev_height + 1;
        // Superblock height-class guard (E-SUPERBLOCK): refuse unless the
        // tri-state verdict for this height is Triggered (exact schedule) or
        // PROVEN NotTriggered (normal coinbase); the refusal value names the
        // gate (arm disabled / govsync incomplete / ambiguous / latched ...).
        if (const auto sbd = resolve_superblock(next_h); !sbd.ok) {
            return reject("emit-superblock-refused", sbd.reason,
                          "triggered-or-proven-unfunded@h=" + std::to_string(next_h));
        } else {
            // The verdict may have moved since the template was BUILT (a
            // trigger crossed the threshold, a vote landed): the built
            // treasury slice must equal what the verdict demands NOW — 0 for
            // a non-superblock or proven-unfunded height, the schedule total
            // when triggered. A normal coinbase served after the network's
            // trigger got funded is exactly the lost-block case.
            uint64_t want = 0;
            for (const auto& sp : sbd.payments) want += static_cast<uint64_t>(sp.amount);
            if (w.m_tx_serve_stamp.superblock_total != want)
                return reject("emit-superblock-drift",
                              "built=" + std::to_string(w.m_tx_serve_stamp.superblock_total),
                              "verdict=" + std::to_string(want) + "@h=" +
                                  std::to_string(next_h));
            // ...and the ORDERED payee list itself (CSuperblock::IsValid
            // matches payment by payment, in order — superblock.cpp:296-333):
            // the builder appends the schedule as the LAST packed payments, so
            // the tail must be exactly the verdict's schedule, entry by entry.
            const size_t n = sbd.payments.size();
            if (n > w.m_packed_payments.size())
                return reject("emit-superblock-drift",
                              "built-payees=" + std::to_string(w.m_packed_payments.size()),
                              "schedule=" + std::to_string(n));
            const size_t off = w.m_packed_payments.size() - n;
            for (size_t i = 0; i < n; ++i) {
                const auto& pp = w.m_packed_payments[off + i];
                const auto& sp = sbd.payments[i];
                if (pp.payee != superblock_payee_token(sp.script) ||
                    pp.amount != static_cast<uint64_t>(sp.amount))
                    return reject("emit-superblock-drift",
                                  "payee[" + std::to_string(i) + "]=" + pp.payee + ":" +
                                      std::to_string(pp.amount),
                                  "schedule-order@h=" + std::to_string(next_h));
            }
        }
        // E1: with a qc plan installed the DKG-window heights are SERVED,
        // not refused — re-derive the mandatory type-6 set here and require
        // the BUILT template to carry exactly it (count + payload bytes, in
        // order). Any drift => discard for the reward-safe fallback. Without
        // a plan fn the PHASE-1 refusal stays.
        std::optional<QcBlockPlan> qc_plan;
        // MNs the PoSe pass PROVES banned in this block (empty: no real
        // commitment / no punishment crosses max). Folded into the expected
        // merkleRootMNList below.
        std::vector<uint256> pose_bans;
        if (m_qc_plan_fn) {
            QcPlanGap qc_gap;
            qc_plan = m_qc_plan_fn(next_h, &qc_gap);
            if (!qc_plan) {  // underivable — fail closed, NAMING what was missing
                // #1203: ASK for the named quorum rather than only waiting for
                // the next inventory relay (unset hook => unchanged wait).
                if (m_qc_pull_fn && qc_gap.slot_known) m_qc_pull_fn(qc_gap);
                return reject("emit-qc-plan-underivable", qc_gap.describe(),
                              "derivable-qc-plan@h=" + std::to_string(next_h));
            }
            // Collect the type-6 payloads actually in the template.
            std::vector<std::vector<unsigned char>> got;
            for (const auto& tx : w.m_txs)
                if (tx.type == vendor::CFinalCommitmentTxPayload::SPECIALTX_TYPE)
                    got.push_back(tx.extra_payload);
            if (got.size() != qc_plan->commitments.size())
                return reject("emit-qc-count-drift", std::to_string(got.size()),
                              std::to_string(qc_plan->commitments.size()));
            for (size_t i = 0; i < got.size(); ++i) {
                auto expect = build_qc_tx(next_h, qc_plan->commitments[i]);
                if (got[i] != expect.extra_payload)
                    return reject("emit-qc-payload-drift", "qc[" + std::to_string(i) + "]-bytes",
                                  "planned-qc[" + std::to_string(i) + "]-bytes");
            }
            // ── PoSe pass on REAL commitments (the #1083 landmine) ──────
            // A verified real commitment carrying !validMembers[i] for a
            // listed member makes dashd's verifier PoSePunish that MN
            // (specialtxman.cpp:159-174), and a punishment crossing the ban
            // threshold flips the MN's validity in THIS block's list. The
            // pass (sml_pose_fold.hpp: DecreaseScores -> punish -> ban, on
            // oracle certainty bounds) either PROVES the ban decision — and
            // the expected root below then carries every proven ban — or
            // refuses, naming the commitment and the stage. Same decision
            // the viability probe and the builder take. Null commitments are
            // exempt by dashd's own IsNull() guard (specialtxman.cpp:432) —
            // all-null plans are byte-unchanged through here.
            const QcPoseDecision pose = qc_pose_decision(qc_plan->commitments);
            if (!pose.ok())
                return reject("emit-qc-real-pose-unfolded", qc_pose_value(pose),
                              kQcPoseThreshold);
            pose_bans = pose.bans;
        } else if (m_commitment_window_fn && m_commitment_window_fn(next_h)) {
            return reject("emit-dkg-commitment-window",
                          "in-window@h=" + std::to_string(next_h), "off-window");
        }
        // Same single decision as viability, prefixed for the emit surface.
        if (auto cl = bestcl_decline()) {
            const std::string cause = "emit-" + (*cl)[0];
            return reject(cause.c_str(), (*cl)[1], (*cl)[2]);
        }
        // SOAK FIX (independent HEIGHT check): the credit-pool seed's OWN cbTx
        // height must be the tip we build on, else the accrual commits a stale
        // creditPoolBalance (bad-cbtx-assetlocked-amount). Independent of the
        // seed's value/hash — the only check that catches a one-block-behind seed.
        if (m_require_fresh_credit_pool
            && m_credit_pool_height != static_cast<int32_t>(m_prev_height))
            return reject("emit-creditpool-stale",
                          m_credit_pool_height >= 0 ? std::to_string(m_credit_pool_height)
                                                    : std::string("n/a"),
                          std::to_string(m_prev_height));
        // E4 re-soak fix: the payee queue must have folded every block
        // through the tip this template builds on, else the projected
        // masternode payee is a stale queue slot (bad-cb-payee). Re-assert
        // at emit so a cached template built before the queue lagged (or a
        // viability bypass) can never reach a miner.
        if (m_require_fresh_mn_payee
            && m_mnstates.last_applied_height() != m_prev_height)
            return reject("emit-payee-stale",
                          m_mnstates.last_applied_height() != 0
                              ? std::to_string(m_mnstates.last_applied_height())
                              : std::string("n/a"),
                          std::to_string(m_prev_height));
        // Mirror of the viability clause mn-payee-uncertain: the payee of
        // this height is not certain until the next block settles it.
        if (m_require_resolvable_payee)
            if (auto protx = mn_payee_uncertain_at_tip())
                return reject("emit-mn-payee-uncertain",
                              "protx=" + protx->GetHex().substr(0, 12),
                              "settled-by-next-block");
        if (m_require_resolvable_payee && payee_disputed_at_tip())
            return reject("emit-mn-payee-disputed",
                          "h=" + std::to_string(m_prev_height + 1),
                          "same-payee-in-mn-store");
        // Incident h=2516595 (bad-cb-payee) mirror of the viability clause:
        // a template whose scheduled MN has an UNPROVEN operator-reward
        // split must never reach a miner, even via a cached template or a
        // viability bypass.
        if (m_require_provable_payout_split) {
            if (auto protx = mn_payout_split_unprovable_at_tip())
                return reject("emit-mn-payout-split-unprovable",
                              "protx=" + protx->GetHex().substr(0, 12),
                              "payout-set-known");
            // Structural re-derivation (defence in depth against a builder
            // that ignores the split — the exact h=2516595 defect): the
            // BUILT template's MN payment amounts must be dashd's
            // GetBlockTxOuts split of ITS OWN m_payment_amount —
            //   operator = floor(mn_payment * bps / 10000), owner = rest —
            // whenever the scheduled entry says a split is due. Amount
            // presence is checked (not scripts: the packed payee is an
            // address token; the builder KATs pin script identity).
            const auto expected = m_mnstates.find_expected_payee();
            if (expected && w.m_payment_amount > 0) {
                const auto it = m_mnstates.entries().find(*expected);
                if (it != m_mnstates.entries().end()) {
                    const int64_t mn_payment =
                        static_cast<int64_t>(w.m_payment_amount);
                    // The payout SET dashd's GetBlockTxOuts derives for this
                    // payee (v24::expected_mn_outputs, the Core v24 port:
                    // owner payouts / share split, then the operator; each
                    // only when > 0; a full 10000-bps operator share has NO
                    // owner output). Checked whenever more than one output,
                    // or an operator output, is due -- the h=2516595 class
                    // and every v24 multi-output payee -- as (payee, amount)
                    // pairs: the template must carry each due output at its
                    // script (as the packed-payment token the builder
                    // writes) AND amount, occurrence-counted (Dash Core v24
                    // strict multiplicity: each expected output consumes a
                    // distinct coinbase output), so a 50/50 split needs two
                    // outputs and a same-amount payment at another script
                    // (a superblock entry) cannot stand in for a missing one.
                    const auto due = v24::expected_mn_outputs(it->second, mn_payment);
                    const bool op_due = it->second.operator_payment_of(mn_payment) > 0;
                    if (due.size() >= 2 || op_due) {
                        auto token_of = [&](const std::vector<unsigned char>& script) {
                            std::string addr = ::core::script_to_address(
                                script, /*bech32_hrp=*/"", m_address_version, m_address_p2sh_version);
                            if (!addr.empty()) return addr;
                            static const char* digits = "0123456789abcdef";
                            std::string hx = "!";
                            for (uint8_t b : script) { hx += digits[b >> 4]; hx += digits[b & 0xF]; }
                            return hx;
                        };
                        std::vector<std::pair<std::string, uint64_t>> have;
                        for (const auto& p : w.m_packed_payments)
                            if (p.payee != "!6a") have.emplace_back(p.payee, p.amount);
                        const auto& st = it->second;
                        const bool multi = !st.v24.shares.empty()
                            || st.nVersion >= vendor::ProTxVersion::EXT_ADDR;
                        const char* owner_role = !st.v24.shares.empty() ? "share" : "payout";
                        std::string report;
                        bool all_present = true;
                        for (size_t i = 0; i < due.size(); ++i) {
                            const bool is_op = op_due && i + 1 == due.size();
                            const std::string role = is_op ? std::string("operator")
                                : multi ? owner_role + std::to_string(i)
                                        : std::string("owner");
                            const std::pair<std::string, uint64_t> want{
                                token_of(due[i].script), static_cast<uint64_t>(due[i].amount)};
                            auto f = std::find(have.begin(), have.end(), want);
                            const bool present = f != have.end();
                            if (present) have.erase(f);
                            all_present = all_present && present;
                            report += (report.empty() ? "" : ",") + role + "="
                                    + std::to_string(due[i].amount)
                                    + (present ? "-present" : "-MISSING");
                        }
                        if (!all_present)
                            return reject("emit-mn-payout-split-drift", report,
                                          "every-payout-set-output-in-template");
                    }
                }
            }
        }
        // FINDING-2 defence in depth: no template tx may spend a known MN
        // collateral outpoint. dashd's verifier removes that MN from the list
        // for THIS block (specialtxman.cpp:457-464, ALL txs, no special-tx
        // guard), so a committed root built from the unmodified list is
        // bad-cbtx-mnmerkleroot — a silently lost block on a winning share.
        // The builder already filters these out of selection; re-assert here
        // so a cached/bypassed template can never reach a miner.
        // Dash Core v24: a ProDisTx spends its shared masternode's collateral
        // by design. With the special-tx fold armed it is allowed through here
        // and the fold below checks it and removes the masternode (refusing the
        // template on any doubt). Under the v24 provider opt-out no type 10-12
        // tx, and no type 1-4 tx but a parsed version 1/2 ProTx, may ride at
        // all, and a ProDisTx is a collateral spend like any other.
        const bool v24_fold = m_include_mn_special_txs && m_include_v24_provider_txs
                              && v24_state_for(next_h) == V24State::ACTIVE;
        for (const auto& tx : w.m_txs) {
            uint256 protx;
            if (!m_include_v24_provider_txs && tx_is_special_version(tx.version)) {
                if (tx_type_is_v24_provider(tx.type))
                    return reject("emit-v24-provider-tx-opted-out",
                                  "type=" + std::to_string(tx.type),
                                  "no-v24-provider-tx-in-template");
                if (is_v24_opt_out_protx(tx))
                    return reject("emit-v24-provider-tx-opted-out",
                                  "type=" + std::to_string(tx.type)
                                      + (protx_payload_version(tx) ? "-v3-protx" : "-unparsed-protx"),
                                  "no-v24-provider-tx-in-template");
            }
            if (v24_fold && tx_is_special_version(tx.version) && tx.type == tx_type::PROVIDER_DISSOLVE)
                continue;
            if (tx_spends_mn_collateral(m_mnstates, tx, &protx))
                return reject("emit-collateral-spend-in-template",
                              "mn=" + protx.GetHex().substr(0, 12),
                              "no-template-tx-spends-mn-collateral");
        }
        // Body topology: no body tx may spend an output of a mempool tx that
        // is not earlier in the body. That output exists neither on chain nor
        // in the block, so a won block is bad-txns-inputs-missingorspent. The
        // builder drops such txs (drop_txs_spending_unserved_mempool_parents);
        // re-asserted here on the final body, because nothing else checks
        // input topology: the tx-serve referee checks fees, fee-fold proofs
        // and double-spends, and the other checks here are CbTx and list
        // checks. The builder's txids are used when they line up with the
        // body (they are the ids the header's merkle root commits).
        {
            const bool ids_aligned = w.m_tx_hashes.size() == w.m_txs.size();
            const auto pooled = pooled_input_txids(
                w.m_txs, [](const auto& t) -> const auto& { return t; }, m_mempool);
            std::set<uint256> in_body;
            for (size_t i = 0; i < w.m_txs.size(); ++i) {
                const auto& tx = w.m_txs[i];
                const uint256 id = ids_aligned ? w.m_tx_hashes[i]
                                               : dash_txid(MutableTransaction(tx));
                if (const auto parent = unserved_mempool_parent(tx, in_body, pooled))
                    return reject("emit-tx-spends-unserved-mempool-parent",
                                  "tx=" + id.GetHex().substr(0, 12)
                                      + ":parent=" + parent->GetHex().substr(0, 12),
                                  "every-mempool-parent-earlier-in-body");
                in_body.insert(id);
            }
        }
        // N2 belt: no body tx may spend an outpoint a VERIFIED islock assigns
        // to a different txid. Dash Core rejects such a block unless it is
        // already ChainLocked (v24.0.2 validation.cpp:2811-2829,
        // conflict-tx-lock). Selection already excludes these from NEW
        // templates; this catches a template built before the lock arrived
        // when it is served again from cache. Verified locks only: the
        // unverified relay lane must not be able to refuse templates.
        if (const auto c = m_mempool.verified_islock_conflict_in(w.m_txs, w.m_tx_hashes))
            return reject("emit-islock-conflict",
                          "tx=" + c->txid.GetHex().substr(0, 12)
                              + ":locked-to=" + c->locked_txid.GetHex().substr(0, 12),
                          "no-body-tx-conflicts-with-a-verified-islock");
        // MNHF signals (type 7): every one the body carries must pass Dash
        // Core's CheckMNHFTx and the block's duplicate rules (mnhf_check.hpp).
        // A signal never pays a fee, so this re-check only refuses.
        if (std::any_of(w.m_txs.begin(), w.m_txs.end(), [](const Transaction& t) {
                return t.type == vendor::MNHFTxPayload::SPECIALTX_TYPE;
            })) {
            std::vector<MutableTransaction> body(w.m_txs.begin(), w.m_txs.end());
            {
                const auto why = mnhf_select(body, m_mnhf_check_env ? &*m_mnhf_check_env : nullptr,
                                             m_prev_height, m_mtp_at_tip);
                for (size_t i = 0; i < why.size(); ++i)
                    if (!why[i].empty())
                        return reject("emit-mnhf-refused",
                                      dash_txid(body[i]).GetHex().substr(0, 12) + ":" + why[i],
                                      "dash-core-checkmnhftx");
            }
        }
        vendor::CCbTx cb;
        if (!vendor::parse_cbtx(w.m_coinbase_payload, cb))
            return reject("emit-cbtx-unparseable",
                          std::to_string(w.m_coinbase_payload.size()) + "-payload-bytes",
                          "parseable-CCbTx");
        if (cb.nHeight != static_cast<int32_t>(next_h))
            return reject("emit-cbtx-height-drift", std::to_string(cb.nHeight),
                          std::to_string(next_h));
        // Dash Core v24 CheckCbTx: version 4 exactly when v24 is active for
        // this block (bad-cbtx-version otherwise), committing the asset-unlock
        // root of THIS body (bad-cbtx-assetunlockmerkleroot).
        {
            const V24State v24 = v24_state_for(next_h);
            if (v24 == V24State::UNKNOWN)
                return reject("emit-v24-state-unknown", "h=" + std::to_string(next_h),
                              "ehf-scan-or-pin");
            const uint16_t want = required_cbtx_version(/*v20_active=*/true,
                                                        v24 == V24State::ACTIVE);
            if (cb.nVersion != want)
                return reject("emit-cbtx-version", std::to_string(cb.nVersion),
                              std::to_string(want));
            if (cb.nVersion >= vendor::CCbTx::VERSION_MERKLE_ROOT_ASSETUNLOCKS) {
                const uint256 root = compute_merkle_root_asset_unlocks(w.m_txs);
                if (cb.merkleRootAssetUnlocks != root)
                    return reject("emit-asset-unlock-root-drift",
                                  cb.merkleRootAssetUnlocks.GetHex().substr(0, 16),
                                  root.GetHex().substr(0, 16));
            }
        }
        // FINDING-1: the root block next_h must commit is the tip SML with the
        // verifier's height-driven confirmation pass applied (specialtxman.cpp
        // :206-215 — see sml_projection.hpp). Comparing against the RAW tip
        // root here would re-approve the exact stale root the rollover
        // poisons, so re-derive the PROJECTED root; fail closed when the pass
        // is unprojectable (a null-confirmedHash entry with no known
        // registration height — at most ~nMasternodeMinimumConfirmations
        // blocks per unknown registration).
        //
        // D2 (2026-08-07/08 production freeze, remaining half of the class): the
        // projection returns a FRESH ~450 KB copy of the SML by value and its
        // root was re-hashed (~2000 x SHA256d) on EVERY evaluation — ~3 per
        // session per notify on the single io thread even after D1 removed
        // the per-share amplifier. Both the projected root and the quorum
        // root below are memoized at THIS level (per-NodeCoinState, epoch-
        // invalidated), because a memo on the per-call projection object is
        // cold by construction — that dead-end is what the deleted
        // "CalcMerkleRoot() caches upstream" comment in embedded_gbt.hpp
        // wrongly assumed. On an epoch match the projection copy itself is
        // skipped, not just the hashing. WHERE-and-HOW-OFTEN only: the
        // memoized value is byte-identical to the fresh computation
        // (test_dash_root_memo.cpp T3), and any epoch bump forces a full
        // recompute (T2 — a memo that never invalidates serves a stale root,
        // which is a silently LOST BLOCK, strictly worse than the freeze).
        if (!(m_sml_root_memo_valid
              && m_sml_root_memo_epoch == m_root_memo_epoch)) {
            auto proj = project_sml_confirmations(m_sml, m_prev_height,
                                                  m_prev_hash, m_mnstates,
                                                  m_mn_min_confirmations);
            if (!proj.ok)   // NOT memoized: fail-closed stays re-evaluated
                return reject("emit-mn-confirm-rollover-pending",
                              "protx=" + proj.unprojectable_protx.GetHex().substr(0, 12),
                              "known-registration-height");
            m_sml_root_memo       = proj.sml.CalcMerkleRoot();
            m_sml_root_memo_epoch = m_root_memo_epoch;
            m_sml_root_memo_valid = true;
        }
        // merkleRootMNList expected value. By default this is the memoized
        // projected root (no provider special txs in the body). When the
        // SUPERSET arm (--embedded-include-mn-special-txs) is on, the served
        // body may carry types 1-4, so the committed root must be the FOLDED
        // root — re-derive it over w.m_txs on a projected COPY (dashd
        // BuildNewListFromBlock parity, sml_special_fold.hpp) and refuse the
        // template if the fold cannot apply the body exactly (fail-closed:
        // an unfoldable body must never be served with a guessed root).
        //
        // PoSe pass (fold order = dashd's: confirmations -> PoSe -> special
        // txs, specialtxman.cpp:206-229 then vtx order — the type-6 txs lead
        // the body). A proven ban changes the expected root; the memo above
        // is deliberately NOT keyed on the plan or the oracle: it stays the
        // pre-PoSe projected root. The post-ban root has its OWN memo, keyed
        // on (epoch, the exact ban list): the projection it is derived from
        // is the one the epoch already covers, and the bans are the only
        // other input, so a different ban list (an oracle or plan move) can
        // never land on it. Without it a banning height re-ran the full
        // projection + root hash on EVERY evaluation — the D2 freeze shape
        // above, at exactly the height a proven ban is being served.
        uint256 expected_mn_root = m_sml_root_memo;
        if (m_include_mn_special_txs) {
            // D2 for the SUPERSET arm. Without this memo every evaluation
            // re-ran the projection (a fresh ~450 KB SML copy), the fold and
            // the full root hash — ~3 times per session per notify on the io
            // thread: the D2 freeze shape, which is why the P-2 hotel flip
            // was held. The key:
            //   - m_root_memo_epoch: any SML / MnStateMachine / quorum write,
            //     and every fold-config setter (P-2 arm, operator-sig
            //     verifier, ProTxCheckEnv, v24 state fn / network);
            //   - m_prev_hash: the tip the block builds on;
            //   - the v24-active bit for the next height (the fold's rules);
            //   - pose_bans: the exact ban list applied before the fold;
            //   - the body's txids in order: the special txs the fold applies
            //     and any in-body collateral they reference.
            //   - the chain-coin ANSWERS the fold got (Mempool::
            //     prove_chain_coin: the recent-spend ring, the UTXO view, the
            //     replay fold). That view moves without a new tip or a list
            //     write, so a hit re-asks every recorded outpoint and needs
            //     the same answer (Mempool::chain_coin_answers_unchanged). A
            //     body whose provider txs read no chain coin records none, so
            //     the check is free; one that does (a ProRegTx reusing an
            //     external collateral, a ProUpRegTx: Dash Core's check reads
            //     its masternode's collateral) costs a few map and view
            //     lookups instead of the projection, fold and root.
            // The builder's txids are used when they line up with the body
            // (same rule as the parent-topology check above). PRECONDITION:
            // every producer that reaches this gate pushes dash_txid(tx) in
            // step with the tx (embedded_gbt.hpp) and never edits a built body;
            // the dashd path never reaches it. Only a CLEAN fold is stored: a
            // refusal is re-evaluated every time, so a fact that becomes
            // provable later is never masked. The memoized root is
            // byte-identical to the fresh one (test_dash_root_memo P2-*).
            const bool ids_aligned = w.m_tx_hashes.size() == w.m_txs.size();
            const bool v24_next = v24_state_for(next_h) == V24State::ACTIVE;
            auto body_matches = [&]() {
                if (ids_aligned) return m_fold_root_memo_body == w.m_tx_hashes;
                if (m_fold_root_memo_body.size() != w.m_txs.size()) return false;
                for (size_t i = 0; i < w.m_txs.size(); ++i)
                    if (m_fold_root_memo_body[i]
                        != dash::coin::dash_txid(MutableTransaction(w.m_txs[i])))
                        return false;
                return true;
            };
            if (!(m_fold_root_memo_valid
                  && m_fold_root_memo_epoch == m_root_memo_epoch
                  && m_fold_root_memo_prev == m_prev_hash
                  && m_fold_root_memo_v24 == v24_next
                  && m_fold_root_memo_bans == pose_bans
                  && body_matches()
                  && m_mempool.chain_coin_answers_unchanged(m_fold_root_memo_coins))) {
                m_fold_root_memo_valid = false;   // no half-written key can hit
                ++m_fold_root_computes;
                // Every chain-coin answer from here to the fold's end lands in
                // coin_answers (this thread only).
                std::vector<Mempool::ChainCoinAnswer> coin_answers;
                std::optional<Mempool::ChainCoinRecorder> recorder;
                recorder.emplace(coin_answers);
                auto proj = project_sml_confirmations(m_sml, m_prev_height,
                                                      m_prev_hash, m_mnstates,
                                                      m_mn_min_confirmations);
                if (!proj.ok)
                    return reject("emit-mn-confirm-rollover-pending",
                                  "protx=" + proj.unprojectable_protx.GetHex().substr(0, 12),
                                  "known-registration-height");
                apply_qc_pose_bans(proj.sml, pose_bans);
                // The SAME context the builder folded with
                // (make_template_fold_context): pre-block list, collateral
                // proofs, operator-signature verifier.
                const MnFoldContext fold_ctx = make_template_fold_context(
                    m_mnstates, m_mempool,
                    m_protx_sig_verifier ? &m_protx_sig_verifier : nullptr,
                    m_protx_check_env ? &*m_protx_check_env : nullptr, next_h,
                    v24_next);
                auto fold = fold_mn_special_txs(
                    proj.sml, w.m_txs,
                    [](const Transaction& t) {
                        return dash::coin::dash_txid(MutableTransaction(t));
                    },
                    fold_ctx);
                recorder.reset();
                if (!fold.clean())
                    return reject("emit-mnlist-fold-refused",
                                  std::to_string(fold.refused)
                                      + (fold.refused_reasons.empty()
                                             ? std::string()
                                             : ":" + fold.refused_reasons.front()),
                                  "0-refused");
                m_fold_root_memo       = fold.sml.CalcMerkleRoot();
                m_fold_root_memo_epoch = m_root_memo_epoch;
                m_fold_root_memo_prev  = m_prev_hash;
                m_fold_root_memo_v24   = v24_next;
                m_fold_root_memo_bans  = pose_bans;
                m_fold_root_memo_coins = std::move(coin_answers);
                if (ids_aligned) {
                    m_fold_root_memo_body = w.m_tx_hashes;
                } else {
                    m_fold_root_memo_body.clear();
                    m_fold_root_memo_body.reserve(w.m_txs.size());
                    for (const auto& t : w.m_txs)
                        m_fold_root_memo_body.push_back(
                            dash::coin::dash_txid(MutableTransaction(t)));
                }
                m_fold_root_memo_valid = true;
                expected_mn_root = m_fold_root_memo;
            } else {
                expected_mn_root = m_fold_root_memo;
            }
        } else if (!pose_bans.empty()) {
            if (!(m_ban_root_memo_valid
                  && m_ban_root_memo_epoch == m_root_memo_epoch
                  && m_ban_root_memo_bans == pose_bans)) {
                auto proj = project_sml_confirmations(m_sml, m_prev_height,
                                                      m_prev_hash, m_mnstates,
                                                      m_mn_min_confirmations);
                if (!proj.ok)   // unreachable: the memo path above passed
                    return reject("emit-mn-confirm-rollover-pending",
                                  "protx=" + proj.unprojectable_protx.GetHex().substr(0, 12),
                                  "known-registration-height");
                apply_qc_pose_bans(proj.sml, pose_bans);
                m_ban_root_memo       = proj.sml.CalcMerkleRoot();
                m_ban_root_memo_epoch = m_root_memo_epoch;
                m_ban_root_memo_bans  = pose_bans;
                m_ban_root_memo_valid = true;
            }
            expected_mn_root = m_ban_root_memo;
        }
        if (cb.merkleRootMNList != expected_mn_root)
            return reject("emit-mnlist-root-drift",
                          cb.merkleRootMNList.GetHex().substr(0, 12),
                          expected_mn_root.GetHex().substr(0, 12));
        // E1: under a qc plan the committed root must be the WITH-BLOCK root
        // (fold of the plan's commitments over the active set — equal to the
        // plain root while the plan is all-null, diverging only once Phase L
        // serves real commitments). Without a plan, the plain PROVEN root —
        // memoized on the same epoch (D2: compute_merkle_root_quorums
        // re-serializes and SHA256d's every active commitment per call, the
        // second unmemoized root on this same path).
        if (!qc_plan
            && !(m_quorum_root_memo_valid
                 && m_quorum_root_memo_epoch == m_root_memo_epoch)) {
            m_quorum_root_memo       = compute_merkle_root_quorums(m_qmgr);
            m_quorum_root_memo_epoch = m_root_memo_epoch;
            m_quorum_root_memo_valid = true;
        }
        const uint256 expected_quorum_root = qc_plan
            ? qc_plan->merkle_root_quorums
            : m_quorum_root_memo;
        if (cb.merkleRootQuorums != expected_quorum_root)
            return reject("emit-quorum-root-drift",
                          cb.merkleRootQuorums.GetHex().substr(0, 12),
                          expected_quorum_root.GetHex().substr(0, 12));
        // A null committed clsig is a defect ONLY when dashcore forbids it —
        // i.e. when block H-1 itself committed a non-null ChainLock
        // (specialtxman.cpp:64-67). Under ConsensusExact, when block H-1
        // committed null, a null commit is legal and is what dashd emits
        // (miner.cpp:167-171); refusing it there would be pure loss.
        const bool null_commit_forbidden =
            m_bestcl_policy == BestClPolicy::ConsensusExact
                ? !m_tip_cbtx_cl_null
                : m_require_fresh_bestcl;
        if (null_commit_forbidden && !cb.has_best_cl_signature())
            return reject("emit-bestcl-null-committed", "null-clsig", "non-null-clsig");
        // SOAK RE-FIX (build-vs-serve skew): re-derive the expected creditPool
        // from the CURRENT seed at emit/serve time and require the BUILT CbTx to
        // commit exactly that — mirroring the merkle-root re-derivation above.
        // The prior hash-tag proxy (credit_pool_current_hash == prev_hash) passed
        // while a CACHED template still carried a stale creditPoolBalance built
        // from an older seed; this VALUE check catches it (the seed baked into
        // the cached CbTx no longer matches m_credit_pool + this block's reward).
        // Uses the SAME accrual build_embedded_workdata does, so it is a pure
        // seed-delta check (the platform reward cancels): built == current seed.
        if (m_require_fresh_credit_pool) {
            int64_t expected_credit_pool =
                m_credit_pool
                + compute_dash_platform_reward_post_v20_mn_rr(next_h,
                                                              m_mn_rr_height);
            // BODY re-derivation (frozen design failclosed_gate): dashd derives
            // the committed creditPoolBalance from the BLOCK'S OWN txs, so the
            // emit gate re-derives the asset-lock/unlock terms over the SERVED
            // BODY (w.m_txs) — NOT a mempool snapshot — killing the build-vs-emit
            // snapshot race the old m_mempool.pending_asset_lock_txs() source
            // tolerated. Each type-8 adds its first-OP_RETURN value (the SAME
            // asset_lock_fold.hpp arithmetic the builder used); each type-9 (only
            // the admitted set can be present) subtracts its gross = payload.fee
            // + Σvout (dashd GetDataFromUnlockTx). When no special tx rode this
            // body (the default posture) both terms are 0 and the check is
            // byte-identical to before. NOTE: the type-9 deduction term is a HARD
            // prerequisite of arming #143 — without it an admitted-unlock template
            // would self-reject here.
            expected_credit_pool += pending_asset_lock_fold(w.m_txs).accrued;
            for (const auto& t : w.m_txs) {
                if (t.type != vendor::CAssetUnlockPayload::SPECIALTX_TYPE) continue;
                vendor::CAssetUnlockPayload upl;
                if (!vendor::parse_assetunlock_payload(t.extra_payload, upl))
                    continue;
                int64_t gross = static_cast<int64_t>(upl.fee);
                for (const auto& o : t.vout) gross += o.value;
                expected_credit_pool -= gross;
            }
            if (cb.creditPoolBalance != expected_credit_pool)
                return reject("emit-creditpool-value-drift",
                              std::to_string(cb.creditPoolBalance),
                              std::to_string(expected_credit_pool));
        }
        return true;
    }

    /// Assemble the selector input. has_state is populated() gated by the
    /// optional UTXO-maturity predicate; the two required pointers are always
    /// non-null (members), so viable() reduces to that gate -- exactly the
    /// semantics work_source.hpp documents.
    EmbeddedWorkInputs make_embedded_work_inputs() const {
        EmbeddedWorkInputs e;
        // E1: with a qc plan fn installed, DKG-window heights are SERVED
        // daemonlessly — the plan carries the mandatory type-6 set + the
        // with-block merkleRootQuorums. A nullopt plan (header gap / below
        // serve floor) refuses exactly like the PHASE-1 posture. Without a
        // plan fn the BLOCKER-1 window refusal below stays authoritative.
        std::optional<QcBlockPlan> qc_plan;
        // The gap is the qc clause's VALUE. It travels WITH the bool, because
        // a bare bool is exactly what left the refusal with nothing to print.
        QcPlanGap qc_gap;
        bool qc_ok = true;
        if (m_qc_plan_fn && m_populated) {
            qc_plan = m_qc_plan_fn(m_prev_height + 1, &qc_gap);
            qc_ok = qc_plan.has_value();
            // #1203: ASK for the named quorum on the underivable refusal
            // instead of only waiting for the next inventory relay.
            if (!qc_ok && m_qc_pull_fn && qc_gap.slot_known) m_qc_pull_fn(qc_gap);
        }
        // Resolve the superblock disposition ONCE (fail-closed unless the
        // daemonless provider is trigger-confident) and thread the schedule.
        SuperblockDisposition sb = resolve_superblock(m_prev_height + 1);
        // #996 fail-closed: a MN payment is due at the tip we build on but the
        // NON-empty payee queue resolves no payee (find_expected_payee()
        // nullopt -- every entry isValid=false -- or, defensively, a projected
        // payee absent from the SML entry set); an empty queue means no
        // masternode set at all, not a resolution failure, and never trips.
        // The embedded builder would omit the MN coinbase output while
        // m_payment_amount still claims it:
        // fail-OPEN on a money path (bad-cb-payee). Refusing downgrades to the
        // dashd GBT fallback -- a template-SERVE refusal (free), not a
        // block-SUBMIT refusal.
        const bool payee_resolvable =
            !m_require_resolvable_payee || mn_payee_resolvable_at_tip();
        // Evaluated ONCE here, like qc_ok / sb_ok, and threaded into BOTH the
        // viability clause and the tx-suppression flag -- so the decision to
        // serve and the decision about what to serve cannot observe different
        // answers from the same predicate.
        const bool utxo_immature = m_utxo_ready_fn && !m_utxo_ready_fn();
        // ── THE decision, and its reason, from ONE evaluation ────────────────
        // dashd's ValidationState idiom (consensus/validation.h:69): the call
        // that returns false is the call that records why. Previously this was
        // a ten-clause AND producing a bare bool, with classify_decline()
        // holding an independent SECOND transcription of the same clauses for
        // logging — and the two had already drifted (classify_decline never
        // checked payee_resolvable, so a #996 money-path refusal surfaced as
        // "viable-race"). There is now exactly one list.
        // The PoSe pass over the plan's REAL commitments, decided ONCE here
        // (no SML copy, no hashing — presence/isValid lookups only) and
        // threaded into the viability clause; the builder and the pre-emit
        // gate take the same decision over the same plan.
        std::optional<QcPoseDecision> qc_pose;
        if (qc_plan) qc_pose = qc_pose_decision(qc_plan->commitments);
        e.decline   = evaluate_viability(qc_ok, qc_gap, sb, payee_resolvable,
                                         utxo_immature,
                                         qc_pose ? &*qc_pose : nullptr);
        e.has_state = e.decline.viable;
        // Dash Core v24: decided for the block being built (its parent is our
        // tip). Never served on UNKNOWN; the dashd fallback (a v24 dashd)
        // serves instead.
        {
            const V24State v24 = v24_state_for(m_prev_height + 1);
            e.v24_active = v24 == V24State::ACTIVE;
            if (e.has_state && v24 == V24State::UNKNOWN) {
                e.decline.viable    = false;
                e.decline.cause     = "v24-state-unknown";
                e.decline.value     = "h=" + std::to_string(m_prev_height + 1);
                e.decline.threshold = "ehf-scan-or-pin";
                e.has_state         = false;
            }
        }
        // #143 / Dash Core v24: the credit-pool follower admits type-9 unlocks
        // for this template (only when the pool holds any; null => excluded).
        if (e.has_state && m_asset_unlock_admit_fn) {
            auto cands = m_mempool.asset_unlock_candidates();
            if (!cands.empty())
                e.asset_unlocks = m_asset_unlock_admit_fn(m_prev_height + 1, m_prev_hash, cands, m_qmgr);
        }
        // NAME THE STATE: while the UTXO lane is immature under the OPT-IN
        // serving policy we DO serve, but only a coinbase-only body. The
        // builder marks the template (m_txset_empty_cause) and logs the
        // forgone fees, so this degraded-but-valid mode is never silent.
        // Two suppressed-body producers, most-specific cause first: the
        // utxo-immature serving window names itself; otherwise the default-OFF
        // --embedded-serve-mempool-txs posture does. Fee-carrying templates
        // require BOTH a mature UTXO lane AND the explicit operator opt-in.
        const bool utxo_immature_serving =
            utxo_immature
            && m_utxo_immature_policy == UtxoImmaturePolicy::ServeEmptyTxSet;
        // WINDOW 2 (intra-node eviction lag). The serve tip was promoted to H
        // by the diff-driven path (mnlistdiff-at-tip / cbTx credit-pool
        // re-anchor) BEFORE the embedded UTXO lane connected block H, so the
        // view is still at H-1: H's spent outpoints resolve as unspent and the
        // selection stale-input guard (which checks vins against the LIVE view)
        // is structurally blind to them, so H's txs would be packed into an H+1
        // template -> bad-txns-inputs-missingorspent on a winning share = a
        // thrown-away found block. dashd cannot expose this window because
        // CTxMemPool::removeForBlock runs synchronously inside ConnectBlock
        // before SetTip. Reproduce that invariant fail-closed: while the just-
        // promoted serve tip is NOT yet current in the UTXO/mempool view, serve
        // coinbase-only (fees=0, exact). Only armed when mempool-tx serving is
        // ON and the currency fn is wired; self-heals when the raced full_block
        // connects and evicts (median tip-body window 0.771s, p90 2.9s).
        const bool utxo_stale_at_tip =
            m_serve_mempool_txs
            && static_cast<bool>(m_utxo_current_fn)
            && !m_utxo_current_fn(m_prev_hash);
        e.suppress_mempool_txs =
            utxo_immature_serving || utxo_stale_at_tip || !m_serve_mempool_txs;
        // Most-specific cause first so soak greps attribute the window. The
        // cold-start immature window names itself; the Window-2 eviction lag is
        // next; the default-OFF posture is the residual.
        e.suppress_cause =
              utxo_immature_serving ? "utxo-immature-serving"
            : utxo_stale_at_tip     ? "utxo-stale-at-tip"
            :                         "mempool-txs-disabled";
        if (m_require_resolvable_payee && !payee_resolvable) {
            LOG_WARNING << "[EMBED-GATE] h=" << (m_prev_height + 1)
                        << " REFUSE embedded template: MN payment due but payee"
                        << " unresolvable from a non-empty MN set"
                        << " (find_expected_payee nullopt or projected payee"
                        << " absent from SML set) -- falling back to dashd GBT"
                        << " [#996 bad-cb-payee fail-closed].";
        }
        e.prev_height          = m_prev_height;
        e.prev_hash            = m_prev_hash;
        e.mnstates             = &m_mnstates;
        e.mempool              = &m_mempool;
        e.bits_for_next        = m_bits_for_next;
        e.bits_at_time         = m_bits_at_time_fn;
        e.mtp_at_tip           = m_mtp_at_tip;
        e.mtp_window_complete  = m_mtp_window_complete;
        e.address_version      = m_address_version;
        e.address_p2sh_version = m_address_p2sh_version;
        e.curtime              = m_curtime;
        e.version              = m_version;
        e.mn_rr_height         = m_mn_rr_height;
        e.mn_min_confirmations = m_mn_min_confirmations;
        // Pinned local tx: pointer into this state (same lifetime discipline
        // as mnstates/mempool); the builder gates admission per template.
        e.pinned_local_txs     = m_have_pinned_local_tx
                                     ? &m_pinned_local_txs : nullptr;
        // #107 phase 2: accrue pending type-8 asset locks into the CbTx pool.
        e.accrue_pending_asset_locks = m_accrue_pending_asset_locks;
        // SUPERSET: include provider special txs (types 1-4) + fold them into
        // the committed merkleRootMNList. Default OFF (canary flag).
        e.include_mn_special_txs = m_include_mn_special_txs;
        // v24 provider types 10-12 and non-legacy ProTx (default ON;
        // OFF keeps them out).
        e.include_v24_provider_txs = m_include_v24_provider_txs;
        // GBT-xcheck label aid (never served; false => nothing kept).
        e.want_xcheck_aid = m_xcheck_collateral_aid;
        // E-SUPERBLOCK: hand the resolved treasury schedule to the builder.
        // Empty at non-superblock heights and confidently-unfunded superblocks
        // (normal block); the winning trigger's payees at a funded superblock.
        e.superblock_payments  = std::move(sb.payments);
        // CCbTx seams: pass the SML + quorum set ONLY when present, so a
        // legacy/testnet-without-SML bundle still builds the pre-CCbTx template
        // (empty payload) byte-for-byte, while a live daemonless bundle emits
        // the real type-5 coinbase. build_embedded_workdata folds these into
        // build_embedded_cbtx (merkleRootMNList + merkleRootQuorums + bestCL* +
        // creditPool) when both pointers are non-null.
        if (m_have_sml) {
            e.sml              = &m_sml;
            e.qmgr             = &m_qmgr;
            e.best_cl_height   = m_best_cl_height;
            e.best_cl_sig      = m_best_cl_sig;
            e.credit_pool      = m_credit_pool;
        }
        // E1: hand the daemonless qc plan to the template builder — the
        // mandatory type-6 txs to place after the coinbase and the
        // with-block merkleRootQuorums the CbTx must commit.
        if (qc_plan) {
            e.qc_commitments       = std::move(qc_plan->commitments);
            e.has_quorum_root_override = true;
            e.quorum_root_override = qc_plan->merkle_root_quorums;
        }
        // PoSe pass inputs for the builder's own fold over qc_commitments
        // (pointers into this state, like mnstates/mempool).
        e.qc_pose_members = m_qc_pose_members_fn ? &m_qc_pose_members_fn : nullptr;
        e.qc_pose_oracle  = &m_qc_pose_oracle;
        // B.9: same verifier the emit gate folds with (unset => refused).
        e.protx_sig_verifier = m_protx_sig_verifier ? &m_protx_sig_verifier : nullptr;
        e.protx_check_env = m_protx_check_env ? &*m_protx_check_env : nullptr;
        e.mnhf_check_env = m_mnhf_check_env ? &*m_mnhf_check_env : nullptr;
        return e;
    }

    /// Live get_work entry point: prefer the locally-assembled embedded
    /// template when this bundle is populated, else the supplied dashd
    /// getblocktemplate fallback. Thin wrapper over select_dash_work() so the
    /// node call site is one line. dashd_fallback is REQUIRED -- it is the
    /// always-reachable safety path and the cross-check arm.
    WorkSelection select_work(
        const std::function<DashWorkData()>& dashd_fallback) const {
        return select_dash_work(make_embedded_work_inputs(), dashd_fallback);
    }

    /// DIAGNOSTIC surface over the SINGLE evaluation in
    /// make_embedded_work_inputs(). This does NOT re-derive anything: it runs
    /// the same bundle assembly and returns the reason that assembly recorded,
    /// so the name an operator reads is by construction the name of the branch
    /// that actually fired. (Before, this method held its own copy of the
    /// clause list — the drift that mislabelled #996 payee-unresolvable
    /// refusals as "viable-race".)
    ///
    /// NOTE: this classifies embedded VIABILITY only. The live get_work mainnet
    /// gate (--embedded-mainnet, work_source.cpp) sits ABOVE it; a wholly-unfed
    /// bundle surfaces as "not-populated", which on a gate-off node is how the
    /// absent mainnet opt-in manifests here.
    DeclineReport describe_decline() const {
        return make_embedded_work_inputs().decline;
    }

    /// Legacy string form — byte-identical wire text for every pre-existing
    /// cause, because the shadow ledger and its KATs key on it. New callers
    /// should take describe_decline(), which keeps value and threshold apart.
    std::string classify_decline() const {
        const DeclineReport d = describe_decline();
        if (d.viable) return "viable-race";
        if (d.cause == "bestcl-stale")
            return d.cause + " h=" + d.value + " vs tip=" + std::to_string(m_prev_height);
        if (d.cause == "creditpool-stale" || d.cause == "payee-stale")
            return d.cause + " h=" + d.value + " vs tip=" + d.threshold;
        if (d.cause == "dmn-stale")
            return "dmn-stale sml=" + d.value + " vs tip=" + d.threshold;
        return d.cause;
    }

private:
    /// The height of the block the next template builds (tip + 1), or 0 while
    /// no tip is known (the inject ledger then treats nothing as expired).
    int32_t next_block_height() const {
        return m_prev_height ? static_cast<int32_t>(m_prev_height + 1) : 0;
    }

    /// S4: the read-only ledger's copy of an active inject entry. in_mempool
    /// is true by the reconcile invariant (the active set equals the injects
    /// live in the mempool); last_build is left to the ride log.
    static core::obs::InjectLedgerEntry to_ledger_entry(const InjectEntry& e) {
        core::obs::InjectLedgerEntry le;
        le.txid          = e.txid;
        le.submit_time   = static_cast<int64_t>(e.submit_time);
        le.expiry_height = e.expiry_height;
        le.byte_size     = e.byte_size;
        le.flags         = e.flags;
        le.in_mempool    = true;
        return le;
    }

    /// Whether the mempool tx `id` spends an output of a tx in `txids`.
    bool spends_one_of(const uint256& id, const std::set<uint256>& txids) const {
        if (txids.empty()) return false;
        const auto e = m_mempool.get_entry(id);
        if (!e) return false;
        for (const auto& in : e->tx.vin)
            if (txids.count(in.prevout.hash)) return true;
        return false;
    }

    /// `ids` (mempool txids) reordered so every tx comes after the txs of
    /// `ids` it spends; otherwise the given order is kept.
    std::vector<uint256> inject_parents_first(const std::vector<uint256>& ids) const {
        const std::set<uint256> in_set(ids.begin(), ids.end());
        std::map<uint256, std::vector<uint256>> parents;
        for (const auto& id : ids) {
            const auto e = m_mempool.get_entry(id);
            if (!e) continue;
            for (const auto& vin : e->tx.vin)
                if (vin.prevout.hash != id && in_set.count(vin.prevout.hash))
                    parents[id].push_back(vin.prevout.hash);
        }
        std::vector<uint256> out;
        out.reserve(ids.size());
        std::set<uint256> placed;
        // Iterative post-order walk (a chain of injects can be long).
        for (const auto& root : ids) {
            if (placed.count(root)) continue;
            std::vector<std::pair<uint256, size_t>> stack{{root, 0}};
            std::set<uint256> on_stack{root};
            while (!stack.empty()) {
                auto& [cur, next] = stack.back();
                const auto it = parents.find(cur);
                if (it != parents.end() && next < it->second.size()) {
                    const uint256 p = it->second[next++];
                    if (!placed.count(p) && !on_stack.count(p)) {
                        on_stack.insert(p);
                        stack.emplace_back(p, 0);
                    }
                    continue;
                }
                placed.insert(cur);
                out.push_back(cur);
                on_stack.erase(cur);
                stack.pop_back();
            }
        }
        return out;
    }

    /// The packed-payment token the embedded builder emits for a superblock
    /// payee (embedded_gbt.hpp superblock block): the base58 address for a
    /// standard script under the tip's version bytes, "!<hex>" otherwise.
    std::string superblock_payee_token(const std::vector<uint8_t>& script) const {
        std::string addr = ::core::script_to_address(
            script, /*bech32_hrp=*/"", m_address_version, m_address_p2sh_version);
        if (!addr.empty()) return addr;
        static const char* digits = "0123456789abcdef";
        std::string hex = "!";
        hex.reserve(1 + script.size() * 2);
        for (uint8_t b : script) {
            hex.push_back(digits[(b >> 4) & 0xF]);
            hex.push_back(digits[b & 0xF]);
        }
        return hex;
    }

    /// Superblock disposition for a candidate next height. ok=false => refuse
    /// (fail closed, `reason` names the gate). payments empty+ok => normal
    /// block (non-superblock height, or a PROVEN unfunded superblock);
    /// non-empty+ok => emit exactly those treasury outputs.
    struct SuperblockDisposition {
        bool ok{true};
        std::vector<SuperblockPayment> payments;
        std::string reason{"none"};

        static SuperblockDisposition refuse(std::string why) {
            SuperblockDisposition d;
            d.ok = false;
            d.reason = std::move(why);
            return d;
        }
    };

    /// THE clause list. The ONLY transcription of embedded-arm viability:
    /// make_embedded_work_inputs() derives has_state from `.viable`, and
    /// describe_decline()/classify_decline() read the very same object, so the
    /// decision and its name are one thing. Clauses are evaluated in the order
    /// the old AND used, and the FIRST unmet one is returned — exactly one
    /// named cause, never a list of maybes.
    ///
    /// qc_ok / sb / payee_resolvable are passed IN because the caller has
    /// already paid for them (the qc plan and superblock schedule are needed by
    /// the builder regardless); re-invoking those predicates here would double
    /// the cost on a per-template path and, worse, could observe a different
    /// answer than the one the bundle was built from.
    /// `qc_gap` rides alongside `qc_ok` for the same reason the other inputs
    /// are passed in: it was measured at the one place that CAN measure it —
    /// the plan call — and re-deriving it here would mean a second plan build
    /// that could answer differently. It is meaningful only when !qc_ok.
    /// `qc_pose` is the PoSe-pass decision over the same plan (null when no
    /// plan was derived), passed in for the same reason as qc_gap.
    DeclineReport evaluate_viability(bool qc_ok, const QcPlanGap& qc_gap,
                                     const SuperblockDisposition& sb,
                                     bool payee_resolvable,
                                     bool utxo_immature,
                                     const QcPoseDecision* qc_pose = nullptr) const {
        const uint32_t next_h = m_prev_height + 1;
        const std::string tip = std::to_string(m_prev_height);
        auto refuse = [](const char* c, std::string v, std::string t) {
            DeclineReport r;
            r.viable    = false;
            r.cause     = c;
            r.value     = std::move(v);
            r.threshold = std::move(t);
            return r;
        };

        // Evaluated once; the SAME value the pre-emit gate uses.
        const auto cl_decline = bestcl_decline();

        DeclineReport d;   // viable by default

        if (!m_populated)
            // Say WHICH half the maintainer is missing. -1 means it has never
            // reported, which is "n/a" — not "0", which would read as "we
            // measured have_tip and it was false".
            d = refuse("not-populated",
                       (m_have_tip_dbg < 0 || m_have_mn_dbg < 0)
                           ? std::string("n/a")
                           : "have_tip=" + std::to_string(m_have_tip_dbg)
                                 + ",have_mn=" + std::to_string(m_have_mn_dbg),
                       "have_tip=1,have_mn=1");
        else if (m_chain_synced_fn && !m_chain_synced_fn())
            // Checked EARLY: on a stale tip every relative gate below can be
            // satisfied and still be wrong, so their answers are not evidence.
            d = refuse("chain-not-synced", "tip=" + tip + ",synced=false",
                       "header-tip-current");
        else if (!qc_ok)
            // NAME THE MISSING QUORUM. "nullopt" satisfied the #1038/#1039
            // cause/value/threshold shape and defeated its purpose: it is a
            // value that cannot disagree with anything, so the largest
            // addressable refusal class was unactionable from the log alone.
            d = refuse("qc-plan-underivable", qc_gap.describe(),
                       "derivable-qc-plan@h=" + std::to_string(next_h));
        else if (utxo_immature
                 && m_utxo_immature_policy == UtxoImmaturePolicy::Refuse)
            // The DEFAULT posture (p2pool semantics: an unsynced node does not
            // serve templates). Under the opt-in ServeEmptyTxSet policy the
            // immature window is SERVED with a coinbase-only body instead --
            // see set_utxo_immature_policy(); the arm stays viable and
            // make_embedded_work_inputs sets suppress_mempool_txs so the
            // builder emits no mempool txs.
            d = refuse("utxo-immature", "utxo_ready=false", "utxo_ready=true");
        else if (!sb.ok)
            // The value names WHICH superblock gate refused (the tri-state
            // verdict's reason), never one opaque token.
            d = refuse("superblock-refused", sb.reason,
                       "triggered-or-proven-unfunded@h=" + std::to_string(next_h));
        else if (!m_qc_plan_fn && m_commitment_window_fn && m_commitment_window_fn(next_h))
            d = refuse("dkg-commitment-window", "in-window@h=" + std::to_string(next_h),
                       "off-window");
        else if (cl_decline)
            // ONE decision, shared with the pre-emit gate (bestcl_decline()).
            d = refuse((*cl_decline)[0].c_str(), (*cl_decline)[1], (*cl_decline)[2]);
        else if (m_require_fresh_credit_pool
                 && m_credit_pool_height != static_cast<int32_t>(m_prev_height))
            // -1 is the member's own "never seeded" sentinel.
            d = refuse("creditpool-stale",
                       m_credit_pool_height >= 0 ? std::to_string(m_credit_pool_height)
                                                 : std::string("n/a"),
                       tip);
        else if (m_require_fresh_mn_payee
                 && m_mnstates.last_applied_height() != m_prev_height)
            // 0 means the payee queue has never folded a block.
            d = refuse("payee-stale",
                       m_mnstates.last_applied_height() != 0
                           ? std::to_string(m_mnstates.last_applied_height())
                           : std::string("n/a"),
                       tip);
        else if (m_require_sml && !m_have_sml)
            d = refuse("no-dmn-set", std::to_string(m_sml.size()) + "-entries",
                       ">=1-entry");
        else if (m_require_sml && !m_quorum_healthy)
            d = refuse("quorum-unhealthy", "quorum-tail-parse-failed", "parsed-ok");
        else if (m_require_sml && m_sml_current_hash != m_prev_hash)
            // A ZERO sml hash is "cold / wiped by reorg", not a block hash.
            //
            // Report the HEIGHT first and the discriminating hash TAIL second.
            // Both halves are load-bearing:
            //   * the height answers the only question an operator can act on —
            //     HOW FAR behind is the DML? one block (the ordinary tip-change
            //     round trip, ~54 ms measured) or many (a lost diff that will
            //     not self-heal until the next block)?
            //   * the hash tail still distinguishes a same-height fork from a
            //     lag, which the height alone cannot.
            // Before this, both fields rendered as twelve zeros — see
            // discriminating_hash_tail() for the measurement.
            d = refuse("dmn-stale",
                       m_sml_current_hash.IsNull()
                           ? std::string("cold/wiped")
                           : "h=" + (m_sml_current_height >= 0
                                         ? std::to_string(m_sml_current_height)
                                         : std::string("n/a"))
                                 + ",..." + discriminating_hash_tail(m_sml_current_hash),
                       "h=" + tip + ",..." + discriminating_hash_tail(m_prev_hash));
        else if (m_require_sml && find_unprojectable_confirmation(m_sml, m_mnstates))
            // FINDING-1 fail-closed fallback: an SML entry awaits its
            // height-driven confirmedHash rollover (specialtxman.cpp:206-215)
            // but the DMN view holds no registration height for it, so the
            // pass — and therefore the merkleRootMNList block next_h must
            // commit — cannot be projected. Refusing here costs at most
            // ~nMasternodeMinimumConfirmations blocks of embedded serve per
            // unknown registration; serving would risk a committed stale root
            // (bad-cbtx-mnmerkleroot = a silently lost winning share).
            d = refuse("mn-confirm-rollover-pending",
                       "protx=" + find_unprojectable_confirmation(m_sml, m_mnstates)
                                      ->GetHex().substr(0, 12),
                       "known-registration-height");
        else if (m_require_sml && qc_pose != nullptr && !qc_pose->ok())
            // The PoSe sibling of the clause above: a REAL commitment in the
            // plan punishes a listed MN whose ban decision cannot be PROVEN
            // (sml_pose_fold.hpp — member set unsourced, no oracle / oracle
            // not at the tip, or bounds straddling the threshold), so the
            // merkleRootMNList block next_h must commit cannot be derived.
            // Same decision the pre-emit gate takes
            // (emit-qc-real-pose-unfolded); refusing HERE names it before a
            // template is built only to be discarded.
            d = refuse("qc-real-pose-unfolded", qc_pose_value(*qc_pose),
                       kQcPoseThreshold);
        else if (!payee_resolvable)
            d = refuse("payee-unresolvable",
                       std::to_string(m_mnstates.entries().size())
                           + "-entries-none-payable",
                       "expected-payee-in-SML@h=" + std::to_string(next_h));
        else if (const auto unsure = m_require_resolvable_payee
                     ? mn_payee_uncertain_at_tip() : std::optional<uint256>{}) {
            // The masternode at the head of the payment queue may already
            // stand further back (MNState::laterPlaces): then this height pays
            // somebody else, and a template with a guessed payee loses a won
            // block. The next block names its payee and settles it.
            d = refuse("mn-payee-uncertain",
                       "protx=" + unsure->GetHex().substr(0, 12),
                       "settled-by-next-block");
            if (m_payee_uncertain_last_h.exchange(next_h) != next_h) {
                m_payee_uncertain_declines.fetch_add(1);
                LOG_WARNING << "[EMBED-GATE] h=" << next_h
                            << " REFUSE embedded template: payee not certain until"
                               " the next block. Masternode "
                            << unsure->GetHex().substr(0, 16)
                            << " stands first in the payment queue, but it may have"
                               " been PoSe-banned and revived unseen and then stands"
                               " further back. Embedded work is back with the next"
                               " block.";
            }
        }
        else if (m_require_resolvable_payee && payee_disputed_at_tip())
            d = refuse("mn-payee-disputed", "h=" + std::to_string(next_h),
                       "same-payee-in-mn-store");
        else if (m_require_provable_payout_split) {
            // Incident h=2516595 (bad-cb-payee): serving a height whose
            // scheduled MN carries an UNPROVEN operator-reward split builds
            // a coinbase dashd deterministically rejects — the won block is
            // lost. The value names the masternode so the operator can see
            // WHICH entry is starving the arm (a fresh checkpoint reseed or
            // one canonical payment of that MN clears it).
            if (auto protx = mn_payout_split_unprovable_at_tip())
                d = refuse("mn-payout-split-unprovable",
                           "protx=" + protx->GetHex().substr(0, 12),
                           "payout-set-known");
        }
        // Dash Core v24: a payee paid through a payout list the builder
        // cannot build yet (S4). Explicit, and counted per height.
        if (d.viable && m_require_resolvable_payee) {
            if (auto protx = mn_payee_unpayable_at_tip()) {
                d = refuse("mn-payee-v24-payout-list",
                           "protx=" + protx->GetHex().substr(0, 12),
                           "v24-payee-builder");
                if (m_v24_payout_list_last_h.exchange(next_h) != next_h)
                    m_v24_payout_list_declines.fetch_add(1);
            }
        }

        if (d.viable) return d;

        // DIAGNOSTIC REFINEMENT — renames an already-taken refusal, never
        // creates one. Both of these are strictly more informative than the
        // clause they replace, and neither is part of has_state, so they can
        // only run once viability has already failed. (The old classify_decline
        // checked m_prev_hash.IsNull() unconditionally and could therefore
        // report "no-tip" for an arm that was in fact serving.)
        if (m_mn_needs_reseed) {
            // The smoke rig once reported 639 consecutive "not-populated"
            // declines while the real cause was a payee desync that only an
            // authoritative re-seed clears — invisible to anyone reading the
            // classification.
            d.cause     = "mn-needs-reseed";
            d.value     = "latched";
            d.threshold = "cleared-by-authoritative-reseed";
        } else if (d.cause == "not-populated" && m_tip_body_pending_dbg
                   && m_have_tip_dbg == 0 && m_have_mn_dbg == 1) {
            // Body-first serve tip: a header tip is known but its block
            // inputs have not been parsed yet (cold start before the first
            // promotion, or an overdue-demoted pending window). The named
            // transient — NOT a header-sync fault, NOT an error state; the
            // value keeps both populate halves visible.
            //
            // ONLY WHEN THE TIP HALF IS THE ONE UNMET (have_tip=0, have_mn=1).
            // The pending flag says a header tip is awaiting its body; it does
            // NOT say the body is what is holding serving back. Two states the
            // unguarded rename got wrong, both measured on the instrumented
            // daemonless soak (86406d07, 2026-08-09 14:39–15:53):
            //
            //   have_tip=0, have_mn=0 — cold start. At 14:40:55 the arm was
            //   relabelled `tip-body-pending` while BOTH halves were unmet,
            //   and the MN half was the LONGER pole: the body folded at
            //   14:41:15 (have_tip 0→1) but the arm stayed down another 5 s
            //   waiting on have_mn. 19 s were charged to the block body when
            //   the MN seed owned the whole 126 s cold-start episode.
            //
            //   have_tip=1, have_mn=0 — a body-pending window opened while a
            //   serve tip already exists (steady state: we keep serving H-1
            //   work, which is correct and not a decline at all) and the MN
            //   set is what went away. There the tip body is not blocking
            //   ANYTHING and naming it sends the operator at the wrong lane.
            //
            // Both now keep `not-populated`, whose value already names the two
            // halves. The rename survives exactly where it is true: no serve
            // tip, MN set ready, the tip block's inputs the only thing missing.
            d.cause     = "tip-body-pending";
            d.threshold = "tip-body-folded";
            // …and WHICH input. See set_tip_body_pending_axis: the credit-pool
            // seed and the payee cursor arrive with the block body, the SML
            // currency only with a getmnlistd reply, so the two point at
            // different repair paths. Appended, never substituted — the
            // populate halves stay visible.
            if (m_tip_body_pending_axis && *m_tip_body_pending_axis)
                d.value += std::string(",awaiting=") + m_tip_body_pending_axis;
        } else if (d.cause == "not-populated" && m_prev_hash.IsNull()
                   && m_have_tip_dbg < 0) {
            // ONLY when the maintainer has told us nothing (never reported).
            //
            // Measured on the daemonless rig 2026-08-03: the header chain was
            // at h=2515420 and advancing every ~60 s, and this refinement was
            // reporting "no-tip". THIS CLASS's m_prev_hash is null merely
            // BECAUSE set_tip() has not run — a consequence of not publishing,
            // not an independent fact — and set_tip() only runs once the
            // maintainer holds BOTH halves. So while the MN set is unseeded,
            // prev_hash stays null forever no matter how current the headers
            // are, and relabelling to "no-tip" told the operator the exact
            // opposite of the truth: chase a header-sync fault that does not
            // exist, while the real blocker (have_mn=0) went unnamed.
            //
            // When the maintainer HAS reported, its have_tip/have_mn pair is
            // strictly better information than our own null pointer, in both
            // directions — have_tip=0 says headers, have_tip=1 says MN set —
            // so it wins.
            d.cause     = "no-tip";
            d.value     = "prev_hash=null,maintainer-never-reported";
            d.threshold = "prev_hash!=null";
        }
        return d;
    }

    // #996 helper: is the MN payee the embedded builder will need actually
    // resolvable at the tip we build on? Mirrors embedded_gbt.hpp's build-time
    // condition (build_embedded_workdata gates the MN PackedPayment on
    // mn_payment > 0). Returns false ONLY when a MN payment is due and the
    // NON-empty payee queue resolves no payee: every entry isValid=false (an
    // unobserved PoSe ban) or, defensively, the projection names a payee
    // absent from entries(). An EMPTY queue is not a resolution failure -- it
    // means no masternode set at all: either a network that legitimately has
    // none (the builder emits no MN output and dashd expects none) or a queue
    // not yet seeded, which the armed posture already fails closed via
    // require_sml (have_sml + sml current at tip) and require_fresh_mn_payee
    // (last_applied_height == prev_height). Firing on the empty set made the
    // embedded arm permanently non-viable on no-MN-set networks. Uses the
    // fee-free subsidy floor: mempool fees only RAISE block_value, so if the
    // floor MN payment is <= 0 no MN output is due and an absent payee is
    // legitimately fine -- the gate never over-refuses at a genuine
    // no-MN-payment height.
    bool mn_payee_resolvable_at_tip() const {
        if (m_mnstates.entries().empty()) return true;  // no MN set: nothing to resolve
        const uint32_t next_h = m_prev_height + 1;
        const int64_t reward = compute_dash_block_reward_post_v20(next_h);
        const int64_t platform_reward =
            compute_dash_platform_reward_post_v20_mn_rr(next_h, m_mn_rr_height);
        const int64_t mn_payment_floor =
            compute_dash_mn_payment_post_v20(reward) - platform_reward;
        if (mn_payment_floor <= 0) return true;   // no MN payment due at this height
        const auto expected = m_mnstates.find_expected_payee();
        if (!expected) return false;              // #996: nullopt while payment due
        return m_mnstates.entries().find(*expected) != m_mnstates.entries().end();
    }

    /// The safety net for the masternode payee builder: the scheduled payee
    /// must be payable, i.e. every output Dash Core's GetBlockTxOuts expects
    /// for it (v24::expected_mn_outputs: the v3 payout list, a shared
    /// masternode's share split, or scriptPayout, then the operator) has a
    /// script. A payee with no payout data at all would be paid to an empty
    /// script (bad-cb-payee). Returns the scheduled proRegTxHash when the
    /// height must be REFUSED (cause=mn-payee-v24-payout-list), nullopt when
    /// serving is safe. Same no-payment-due carve-outs as
    /// mn_payee_resolvable_at_tip(). (Testnet shadow h=1586594, VM504 dashd
    /// 24.0.0: before the v24 payee builder, an Evo masternode with a v3
    /// payout list was paid to an empty scriptPayout.)
    std::optional<uint256> mn_payee_unpayable_at_tip() const {
        if (m_mnstates.entries().empty()) return std::nullopt;
        const uint32_t next_h = m_prev_height + 1;
        const int64_t reward = compute_dash_block_reward_post_v20(next_h);
        const int64_t platform_reward =
            compute_dash_platform_reward_post_v20_mn_rr(next_h, m_mn_rr_height);
        if (compute_dash_mn_payment_post_v20(reward) - platform_reward <= 0) return std::nullopt;
        const auto expected = m_mnstates.find_expected_payee();
        if (!expected) return std::nullopt;   // payee-unresolvable owns this
        const auto it = m_mnstates.entries().find(*expected);
        if (it == m_mnstates.entries().end()) return std::nullopt;
        const auto due = v24::expected_mn_outputs(it->second, int64_t{1'000'000'000'000});
        bool payable = !due.empty();
        for (const auto& o : due) payable = payable && !o.script.empty();
        if (payable) return std::nullopt;
        return *expected;
    }


    /// The masternode at the head of the payment queue while a later place is
    /// still possible for it (MnStateMachine::uncertain_payee), or nullopt when
    /// the payee of this height is certain. Same no-payment-due carve-out as
    /// mn_payee_resolvable_at_tip().
    std::optional<uint256> mn_payee_uncertain_at_tip() const {
        if (m_mnstates.entries().empty()) return std::nullopt;
        const uint32_t next_h = m_prev_height + 1;
        const int64_t reward = compute_dash_block_reward_post_v20(next_h);
        const int64_t platform_reward =
            compute_dash_platform_reward_post_v20_mn_rr(next_h, m_mn_rr_height);
        if (compute_dash_mn_payment_post_v20(reward) - platform_reward <= 0) return std::nullopt;
        return m_mnstates.uncertain_payee();
    }

    // Incident h=2516595 (bad-cb-payee): the scheduled payee's operator-
    // reward split must be PROVEN before the embedded arm may build the
    // height. dashd pays the MN share as a SET (owner + optional operator
    // output, masternode/payments.cpp GetBlockTxOuts) and validates scripts
    // AND amounts; the SML wire can never prove the split
    // (CSimplifiedMNListEntry keeps the payout scripts mem-only), so
    // provenance comes from checkpoint/seed rows, ProTx replay, or observed
    // canonical payouts — see MNState::payoutSplitProvenance. Returns the
    // scheduled proRegTxHash when the height must be REFUSED
    // (cause=mn-payout-split-unprovable), nullopt when serving is safe.
    // Follows mn_payee_resolvable_at_tip()'s no-payment-due carve-outs so
    // it can never over-refuse a height with no MN payment.
    std::optional<uint256> mn_payout_split_unprovable_at_tip() const {
        if (m_mnstates.entries().empty()) return std::nullopt;
        const uint32_t next_h = m_prev_height + 1;
        const int64_t reward = compute_dash_block_reward_post_v20(next_h);
        const int64_t platform_reward =
            compute_dash_platform_reward_post_v20_mn_rr(next_h, m_mn_rr_height);
        const int64_t mn_payment_floor =
            compute_dash_mn_payment_post_v20(reward) - platform_reward;
        if (mn_payment_floor <= 0) return std::nullopt;
        const auto expected = m_mnstates.find_expected_payee();
        if (!expected) return std::nullopt;   // payee-unresolvable owns this
        const auto it = m_mnstates.entries().find(*expected);
        if (it == m_mnstates.entries().end()) return std::nullopt; // ditto
        if (it->second.payout_split_provable()) return std::nullopt;
        return *expected;
    }

    SuperblockDisposition resolve_superblock(uint32_t next_h) const {
        // Not a superblock height => nothing to do, arm serves normally.
        if (!m_is_superblock_fn || !m_is_superblock_fn(next_h))
            return SuperblockDisposition{true, {}, "not-superblock-height"};
        // It IS a superblock height. If the daemonless arm is not enabled,
        // refuse (route to the reward-safe dashd fallback) — old behaviour.
        if (!m_require_superblock_provider ||
            (!m_superblock_provider && !m_superblock_resolver))
            return SuperblockDisposition::refuse("superblock-arm-disabled");
        // R5 COMPLETENESS GATE (structural): a trigger-confident answer from a
        // PARTIAL governance view is the confidently-wrong-winner hazard, and
        // an "unfunded" answer from one is the missing-treasury hazard, so
        // BOTH verdicts additionally require the govsync-completeness
        // predicate to be PRESENT and TRUE. Default-absent => refuse.
        if (!m_superblock_sync_complete_fn || !m_superblock_sync_complete_fn())
            return SuperblockDisposition::refuse("govsync-incomplete");
        if (m_superblock_resolver) {
            auto r = m_superblock_resolver(next_h);
            switch (r.verdict) {
                case SuperblockVerdict::Triggered:
                    // A Triggered verdict always carries a non-empty schedule;
                    // an empty one is malformed => refuse.
                    if (r.payments.empty())
                        return SuperblockDisposition::refuse("trigger-invalid-best");
                    return SuperblockDisposition{true, std::move(r.payments), "triggered"};
                case SuperblockVerdict::NotTriggered:
                    // PROVEN unfunded (dashd payments.cpp:365-373): a normal
                    // coinbase is the valid block at this superblock height.
                    return SuperblockDisposition{true, {}, "not-triggered"};
                case SuperblockVerdict::Unknown:
                    break;
            }
            return SuperblockDisposition::refuse(r.reason.empty() ? std::string("unknown")
                                                                  : r.reason);
        }
        // Optional-vector provider: nullopt => Unknown => refuse; a value
        // (possibly empty = proven unfunded) => the arm may serve.
        auto sched = m_superblock_provider(next_h);
        if (!sched) return SuperblockDisposition::refuse("not-trigger-confident");
        const char* label = sched->empty() ? "not-triggered" : "triggered";
        return SuperblockDisposition{true, std::move(*sched), label};
    }

    // D2 root memo (2026-08-07/08 production freeze, remaining half of the class).
    // The epoch is bumped by every non-const accessor / setter whose target
    // feeds either committed root (sml()/qmgr()/mnstates()/set_tip()/
    // set_mn_min_confirmations()); the cached roots are valid only while
    // their captured epoch matches. Single-threaded ioc => plain uint64, no
    // lock (same discipline as every other member here). The cached values
    // are mutable because embedded_template_emit_ok() is const — same
    // pattern as m_emit_ok_calls below.
    void bump_root_memo_epoch() { ++m_root_memo_epoch; }
    uint64_t m_root_memo_epoch{0};
    mutable bool     m_sml_root_memo_valid{false};
    mutable uint64_t m_sml_root_memo_epoch{0};
    mutable uint256  m_sml_root_memo;         // projected-SML merkle root
    // Post-PoSe-ban projected root, keyed on (epoch, ban list) — see the
    // emit gate. Distinct slot: the no-ban memo above must stay the pre-ban
    // root that every non-banning evaluation reads.
    mutable bool                 m_ban_root_memo_valid{false};
    mutable uint64_t             m_ban_root_memo_epoch{0};
    mutable std::vector<uint256> m_ban_root_memo_bans;
    mutable uint256              m_ban_root_memo;
    // SUPERSET-arm (--embedded-include-mn-special-txs, P-2) FOLDED root,
    // keyed on (epoch incl. fold config, the tip it builds on, the v24 bit,
    // the exact ban list, the body's txids in order). A fold that read the
    // chain-coin view is never stored (see the emit gate). Only a CLEAN fold is
    // stored; a refused fold stays re-evaluated (fail-closed).
    mutable bool                 m_fold_root_memo_valid{false};
    mutable uint64_t             m_fold_root_memo_epoch{0};
    mutable uint256              m_fold_root_memo_prev;
    mutable bool                 m_fold_root_memo_v24{false};
    mutable std::vector<uint256> m_fold_root_memo_bans;
    mutable std::vector<uint256> m_fold_root_memo_body;
    // The chain-coin answers the memoized fold got; re-asked on every hit.
    mutable std::vector<Mempool::ChainCoinAnswer> m_fold_root_memo_coins;
    mutable uint256              m_fold_root_memo;
    mutable uint64_t             m_fold_root_computes{0};   // misses (test/diag)
    mutable bool     m_quorum_root_memo_valid{false};
    mutable uint64_t m_quorum_root_memo_epoch{0};
    mutable uint256  m_quorum_root_memo;      // plain active-set quorum root

    MnStateMachine m_mnstates;
    Mempool        m_mempool;
    vendor::CSimplifiedMNList m_sml;         // merkleRootMNList source (mnlistdiff-fed)
    QuorumManager  m_qmgr;                    // merkleRootQuorums source (quorum-tail-fed)
    int32_t  m_best_cl_height{0};             // best observed ChainLock height
    std::array<uint8_t, 96> m_best_cl_sig{};  // best observed ChainLock signature
    ClProvenance m_best_cl_prov{ClProvenance::Unknown};  // how it is justified (fail-closed default)
    // Block H-1's OWN committed ChainLock, off its coinbase CCbTx. This is the
    // term dashcore's CheckCbTxBestChainlock inequality is written against.
    int32_t  m_tip_cbtx_at_height{0};         // height of the block that supplied it (0 = never)
    int32_t  m_tip_cbtx_cl_height{-1};        // absolute CL height it committed (-1 = null/none)
    bool     m_tip_cbtx_cl_null{false};       // that coinbase committed a NULL bestCLSignature
    int64_t  m_credit_pool{0};                // DIP-0027 credit-pool balance (seeded from cbTx)
    bool     m_have_sml{false};               // a non-empty SML has been applied
    uint256  m_sml_current_hash;              // block hash the SML is current at (ZERO = cold/reorg)
    int64_t  m_sml_current_height{-1};        // DIAGNOSTIC ONLY, -1 = never reported; see set_sml_current_height
    bool     m_require_sml{false};            // gate viability on have_sml (embedded arm)
    // How many times embedded_template_emit_ok() was EVALUATED (incremented at
    // its top, before any early return). Test seam for the 2026-08-07/08 production
    // freeze regression gate: the serve gate re-derives the full SML merkle
    // root, so the count of evaluations per submit-path tip read must be ZERO
    // (test_dash_submit_gate_scaling.cpp). mutable because the gate is const.
    mutable uint64_t m_emit_ok_calls{0};
    std::function<bool()> m_utxo_ready_fn;   // optional UTXO maturity gate (E2b)
    // WINDOW-2 currency gate: optional predicate "is the UTXO view current at
    // this tip hash?" (UtxoLane::utxo_current_at). Unset => no Window-2 gate.
    std::function<bool(const uint256&)> m_utxo_current_fn;
    // Default REFUSES the immature window (p2pool semantics: an unsynced node
    // does not serve templates) -- byte-identical to the pre-policy behaviour.
    // ServeEmptyTxSet is the pure-daemonless opt-in (subsidy-only block beats
    // no block when there is no fallback). See set_utxo_immature_policy().
    UtxoImmaturePolicy m_utxo_immature_policy{UtxoImmaturePolicy::Refuse};
    // --embedded-serve-mempool-txs: DEFAULT OFF — coinbase-only serving; the
    // fee-carrying mempool-tx body path is an explicit operator opt-in (see
    // set_serve_mempool_txs).
    bool m_serve_mempool_txs{false};
    // #157 (--embedded-tx-inject): DEFAULT OFF — opt-in miner/user tx-injection.
    // The bounded inject ledger (DoS caps + expiry); template inclusion is via
    // m_mempool (Mempool::add_inject priority), not this structure.
    bool                         m_tx_inject_enabled{false};
    dash::coin::TxInjectPool     m_inject_pool;
    // #157 M3: LOCAL-operator inject rate limiter (count + bytes per window).
    // The local half of the origin-split node-wide budget.
    dash::coin::InjectRateLimiter m_inject_rate;
    // #157 M3: SEPARATE aggregate-PEER inject rate limiter. Same caps as the
    // local limiter but a distinct budget (Scope::Peers, distinct named causes),
    // so a peer flood exhausts only THIS budget and never starves a local
    // inject. The per-peer half remains dash::PeerInjectGuard (tx_inject_relay.hpp).
    dash::coin::InjectRateLimiter m_inject_rate_peer{
        dash::coin::InjectRateLimiter::Scope::Peers};
    // N3: the LOCAL budget of the dry run (validate_inject). Same caps and
    // the same local cause names as m_inject_rate, but its own window, so a
    // preflight loop is throttled without spending the operator's submit
    // budget (the split the peer budget already has).
    dash::coin::InjectRateLimiter m_inject_rate_validate;
    // #107 PHASE 2 (--embedded-accrue-asset-locks): DEFAULT OFF — accrue the
    // pending type-8 asset-lock term into the CbTx creditPoolBalance. See
    // set_accrue_pending_asset_locks. Consumed by make_embedded_work_inputs
    // (builder) and embedded_template_emit_ok (matching emit-gate re-derivation).
    bool m_accrue_pending_asset_locks{false};

    // SUPERSET arm (--embedded-include-mn-special-txs): include provider special
    // txs (types 1-4) in the served body and fold them into the committed
    // merkleRootMNList (sml_special_fold.hpp). Default OFF (canary phase).
    // Consumed by make_embedded_work_inputs (builder) and
    // embedded_template_emit_ok (matching folded-root emit-gate re-derivation).
    bool m_include_mn_special_txs{false};
    // --embedded-include-v24-provider-txs (set_include_v24_provider_txs).
    // Default ON. Consumed by make_embedded_work_inputs (builder) and
    // embedded_template_emit_ok (refuses a type 10-12 tx or a non-legacy ProTx
    // payload while OFF).
    bool m_include_v24_provider_txs{true};
    // GBT-xcheck label aid requested (set_xcheck_collateral_aid). Default OFF.
    bool m_xcheck_collateral_aid{false};
    MnFoldContext::OperatorSigFn m_protx_sig_verifier;   // B.9 (unset => refuse types 2/4)
    std::optional<ProTxCheckEnv> m_protx_check_env;      // Core CheckPro*Tx (unset => no provider tx rides)
    std::optional<MnhfCheckEnv>  m_mnhf_check_env;       // Core CheckMNHFTx (unset => no MNHF signal rides)
    // Pinned local tx (set_pinned_local_tx): held by value for the lifetime of
    // this state; the bundle exposes a pointer only when the flag is set.
    // MULTIPLE pins: the donation consolidation had to be SPLIT after
    // 152258 bytes was rejected as bad-txns-oversize and cost block
    // 2517855. Four quarter-sized transactions ride ONE template.
    std::vector<MutableTransaction> m_pinned_local_txs;
    bool               m_have_pinned_local_tx{false};
    std::function<bool()> m_chain_synced_fn; // optional ABSOLUTE header-sync gate (never serve a stale tip)
    std::function<bool(uint32_t)> m_is_superblock_fn;  // superblock-height predicate
    // E-SUPERBLOCK: daemonless governance-sourced superblock schedule provider
    // + opt-in gate. Default gate OFF => every superblock height refuses (old
    // reward-safe behaviour); ON => resolve_superblock consults the provider.
    std::function<std::optional<std::vector<SuperblockPayment>>(uint32_t)> m_superblock_provider;
    std::function<SuperblockResolution(uint32_t)> m_superblock_resolver;   // tri-state (preferred)
    bool m_require_superblock_provider{false};
    // R5 govsync-completeness gate: absent (default) or false => superblock
    // heights refuse the embedded arm even when the provider is confident.
    std::function<bool()> m_superblock_sync_complete_fn;
    std::function<bool(uint32_t)> m_commitment_window_fn;  // refuse embedded on DKG commitment heights
    // E1: serve DKG windows daemonlessly. The QcPlanGap out-param is how a
    // refusal learns WHICH quorum it lacked (see set_qc_plan_fn).
    std::function<std::optional<QcBlockPlan>(uint32_t, QcPlanGap*)> m_qc_plan_fn;
    // #1203: "ask, don't just wait". Invoked at a qc-plan-underivable refusal
    // with the named-quorum gap so a targeted re-request (getqrinfo for the
    // quorum the refusal named) can shorten the ~10-min inventory-only tail.
    // Fired only when the gap names a single quorum (slot_known); UNSET
    // (default) => the refusal simply waits for the next relay, byte-identical.
    std::function<void(const QcPlanGap&)> m_qc_pull_fn;
    // PoSe-pass inputs for REAL commitments (sml_pose_fold.hpp): member
    // proTxHash source + penalty oracle. Unset => fail closed (see
    // set_qc_pose_fold_inputs).
    QcMembersFn m_qc_pose_members_fn;
    PoSeOracle  m_qc_pose_oracle;
    bool     m_require_fresh_bestcl{false};  // refuse embedded on a stale/absent bestCL
    BestClPolicy m_bestcl_policy{BestClPolicy::Off};  // the node installs resolve_bestcl_policy() (default ConsensusExact)
    bool     m_require_fresh_credit_pool{false}; // refuse embedded on a lagged credit-pool seed
    bool     m_require_fresh_mn_payee{false};    // refuse embedded on a lagged payee queue (stale cursor)
    // #996: fail-CLOSED default -- reads only mnstates (always present), needs
    // no external freshness wiring, and guards a money path, so unlike the
    // freshness gates above it defaults ON.
    bool     m_require_resolvable_payee{true};   // refuse embedded when a due MN payee is unresolvable (#996)
    bool     m_require_provable_payout_split{true}; // refuse embedded when the scheduled MN's operator-reward split is unproven (h=2516595 bad-cb-payee)
    int      m_mn_rr_height{DASH_MN_RR_HEIGHT_MAINNET}; // network MN_RR activation height (platform-share gate)
    V24StateFn m_v24_state_fn;   // Dash Core v24 deployment state (unset => registry for m_v24_net)
    DashNetwork m_v24_net{DashNetwork::MAINNET};
    AssetUnlockAdmitFn m_asset_unlock_admit_fn;   // #143 credit-pool follower admission
    BitsAtTimeFn m_bits_at_time_fn;               // testnet min-difficulty bits (unset on mainnet)
    mutable std::atomic<uint64_t> m_v24_payout_list_declines{0};
    mutable std::atomic<uint32_t> m_v24_payout_list_last_h{0};
    mutable std::atomic<uint64_t> m_payee_uncertain_declines{0};
    mutable std::atomic<uint32_t> m_payee_uncertain_last_h{0};
    std::atomic<uint32_t>         m_payee_disputed_h{0};
    int      m_mn_min_confirmations{DASH_MN_MIN_CONFIRMATIONS_MAINNET}; // network nMasternodeMinimumConfirmations (rollover projection)
    uint256  m_credit_pool_current_hash;     // block hash the credit-pool seed is current at
    int32_t  m_credit_pool_height{-1};       // seed cbTx's OWN height (-1 = never seeded)
    bool     m_quorum_healthy{true};         // last diff's quorum tail parsed OK
    // Mirror of CoinStateMaintainer's payee-desync latch, published here purely
    // so classify_decline() can NAME it. Never consulted by any serve/reward
    // path — the latch itself lives (and gates) in the maintainer.
    bool     m_mn_needs_reseed{false};
    // Publish-precondition mirror (-1 = the maintainer has never reported).
    int8_t   m_have_tip_dbg{-1};
    int8_t   m_have_mn_dbg{-1};
    // Body-first serve tip: header tip known, block inputs not yet parsed
    // (set_tip_body_pending_dbg). Diagnostic only, never gates anything.
    bool     m_tip_body_pending_dbg{false};
    // Which promotion conjunct is unmet (set_tip_body_pending_axis). Always a
    // string literal — never an owning pointer. Diagnostic only.
    const char* m_tip_body_pending_axis{""};
    uint32_t m_prev_height{0};
    uint256  m_prev_hash;
    uint32_t m_bits_for_next{0};
    uint32_t m_mtp_at_tip{0};
    bool     m_mtp_window_complete{true};   // false => the template's mintime is 0
    uint8_t  m_address_version{0};
    uint8_t  m_address_p2sh_version{0};
    uint32_t m_curtime{0};
    uint32_t m_version{0};
    bool     m_populated{false};
};

// #157 M3 (Slice B): build the PEER-origin inject sink EXACTLY as main_dash's
// arm_tx_inject installs it -- a closure that routes an inbound peer tx through
// submit_inject charging the aggregate-PEER rate budget (InjectOrigin::Peer),
// never the operator's LOCAL budget (the M3 anti-starvation split: a peer flood
// exhausts only the peer budget and can NEVER starve the operator's own local
// inject). main_dash's arm AND the KAT both build the sink through THIS single
// helper, so a regression that drops the Peer origin arg (re-merging the two
// budgets into one) is caught by the KAT rather than sailing through green.
// Reward-safe: transport + a txid + submit_inject; no coinbase/subsidy/PPLNS/
// payee/won-block state is touched.
inline std::function<NodeCoinState::InjectSubmitResult(
        const MutableTransaction&, uint32_t, int32_t)>
make_peer_inject_sink(NodeCoinState& st) {
    return [&st](const MutableTransaction& tx, uint32_t flags,
                 int32_t expiry_height) {
        return st.submit_inject(tx, flags, expiry_height,
                                NodeCoinState::InjectOrigin::Peer);
    };
}

} // namespace coin
} // namespace dash
