// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include "block.hpp"
#include "transaction.hpp"
#include "mn_state_machine.hpp"
#include "vendor/smldiff.hpp"   // vendor::CSimplifiedMNListDiff (SML-axis reception feed)
#include "vendor/llmq_commitment.hpp"  // vendor::CFinalCommitment (qfcommit sourcing leg)

#include <core/uint256.hpp>
#include <core/events.hpp>

#include <array>
#include <cstdint>
#include <map>
#include <utility>
#include <vector>

namespace dash
{
namespace interfaces
{

/// Header/think path payload: the active chain tip advanced. Carries the exact
/// inputs build_embedded_workdata() needs that a bare best_block_hash cannot --
/// the height/hash to build the next block ON, the next-block work target
/// (bits), the tip median-time-past for time bounds, and the coin address
/// versions for coinbase-payee encoding. curtime/version default to 0 so the
/// shaper applies its own SAFE-ADDITIVE defaults.
struct TipAdvance
{
    uint32_t prev_height{0};
    uint256  prev_hash;
    uint32_t bits_for_next{0};
    uint32_t mtp_at_tip{0};
    uint8_t  address_version{0};
    uint8_t  address_p2sh_version{0};
    uint32_t curtime{0};
    uint32_t version{0};
    // mtp_at_tip is over the full 11-header window of the tip. When false
    // (e.g. right after a cold start) the template's mintime is 0: no submit
    // floor from an MTP over fewer headers, which can be later than the
    // network's. mtp_at_tip keeps its other uses (lock-time cutoff, MNHF).
    bool     mtp_window_complete{true};
};

/// Header/think path payload: a block was connected to the active chain. The
/// bare full_block carries the block body but NOT the height CoinStateMaintainer
/// ::on_block_connected needs to drive MnStateMachine::apply_block (the DIP3
/// special-tx height is a chain-position input apply_block cannot recover from
/// the block alone). block_connected pairs the two so the reception wire feeds
/// apply_block the exact (block, height) apply_block expects -- purely additive,
/// dash interface only (leg 2s new_tip added TipAdvance for the same reason a
/// bare best_block_hash was insufficient).
struct BlockConnected
{
    coin::BlockType block;
    uint32_t        height{0};
};

/// Reception path payload (mnlistdiff): the AUTHORITATIVE masternode-set
/// snapshot the embedded coinbase pays. dashd (protx diff / the qdata
/// mnlistdiff message) yields the full projected DMN set as
/// (proTxHash -> MNState) pairs; CoinStateMaintainer::on_mn_list_update()
/// takes exactly that vector. This is the bulk RESYNC feed -- distinct from
/// leg 3s block_connected, which folds per-block special txs INCREMENTALLY
/// between snapshots. An empty vector is a set-gap signal (see on_mn_list_
/// update): it cannot back a payee, so it demotes the bundle to the dashd
/// fallback rather than publishing a template with a phantom payment. Purely
/// additive, dash interface only -- carries dash::coin::MNState, so this
/// header now pulls mn_state_machine.hpp (dash-coin scoped, no cross-coin
/// reach), matching the codec weight it already takes from block.hpp.
struct MnListUpdate
{
    std::vector<std::pair<uint256, coin::MNState>> mnstates;

    // E2c: the chain height this snapshot is CURRENT AT (0 = unknown). A
    // payout-bearing snapshot (e.g. the RPC protx-list seed) already reflects
    // every registration/spend/payment up to this height, so the maintainer
    // must NOT re-fold blocks at height <= as_of_height into it: replaying a
    // historical coinbase payment on top of an already-current lastPaidHeight
    // set falsely re-bumps the front of the GetMNPayee queue (live-observed
    // on testnet where dozens of MNs share one payoutAddress) and projects
    // the WRONG payee. 0 preserves the pre-E2c behavior (no skip).
    uint32_t as_of_height{0};

    // WHICH LANE produced this snapshot, carried verbatim into the
    // maintainer's populate log line. Three exist and they are NOT
    // interchangeable: "dashd-seed" is an RPC call to a daemon (a run that
    // used it has NOT proven a daemonless serve), "mn-ckpt" is the
    // compiled-in trust anchor replayed forward, "replay-fold" is the
    // root-checked full-history DML fold. A refusal, a stale queue or a wrong
    // payee is diagnosed completely differently depending on which is in
    // force, and a bare "populated" cannot tell them apart. Empty = an
    // un-named caller (pre-existing behaviour, logged as "unnamed").
    std::string source;
};

struct Node
{
    Variable<uint256> best_block_hash;
    Event<uint256> new_block;
    Event<coin::Transaction> new_tx;
    Event<std::vector<coin::BlockHeaderType>> new_headers;
    Event<coin::BlockType> full_block;

    // Header/think path: fires when the active chain tip advances, carrying the
    // embedded-template params (see TipAdvance). The reception wire subscribes
    // CoinStateMaintainer::on_new_tip to this so the node-held bundle arms its
    // tip-readiness prerequisite without a direct poke.
    Event<TipAdvance> new_tip;

    // Header/think path: fires when a block is connected to the active chain,
    // carrying (block, height) (see BlockConnected). The reception wire
    // subscribes CoinStateMaintainer::on_block_connected to this so the DMN set
    // the embedded coinbase pays auto-maintains incrementally between full
    // mnlistdiff snapshots -- a block that empties the set demotes to the dashd
    // fallback rather than backing a template with a phantom payee.
    Event<BlockConnected> block_connected;

    // Reception path: fires when dashd delivers a full mnlistdiff snapshot,
    // carrying the authoritative projected DMN set (see MnListUpdate). The
    // reception wire subscribes CoinStateMaintainer::on_mn_list_update to this
    // so the masternode set the embedded coinbase pays is bulk-RESYNCED off the
    // real feed (block_connected only folds per-block deltas between snapshots);
    // an empty snapshot demotes the bundle to the dashd fallback.
    Event<MnListUpdate> mn_list_update;

    // Reception path (SML axis, daemonless): fires when the coin-P2P client
    // parses a `mnlistdiff` message, carrying the RAW deterministic-MN-list
    // diff (vendor::CSimplifiedMNListDiff) straight off the wire. Distinct from
    // mn_list_update above, which is the PAYEE feed (MnStateMachine, MNState
    // with scriptPayout + lastPaidHeight, seeded from dashd RPC `protx list`).
    // The SML axis feeds the CONSENSUS-COMMITMENT machinery instead: the diff's
    // mnList/deletedMNs advance the vendor::CSimplifiedMNList whose
    // CalcMerkleRoot() is the CCbTx merkleRootMNList, and its opaque quorum
    // tail advances the QuorumManager whose compute_merkle_root_quorums() is
    // the CCbTx merkleRootQuorums. The diff's embedded cbTx also carries the
    // authoritative bestCL* + creditPoolBalance as-of blockHash, which the
    // maintainer seeds forward. CoinStateMaintainer::on_mnlistdiff subscribes.
    Event<coin::vendor::CSimplifiedMNListDiff> new_mnlistdiff;

    // SPV A1 (parity audit): fires when a peer relays a ChainLock for a
    // block. Carries {block_hash, height} exactly as received: the signature
    // is NOT verified at this point, so a consumer must not keep per-message
    // state from it. There is deliberately no store of received ChainLocks
    // here: a peer can relay any number of distinct ones, so such a store
    // would grow without bound. The only state taken from a ChainLock is the
    // single best one the maintainer adopts AFTER its signature verifies
    // (new_chainlock_sig below -> on_new_chainlock).
    Event<std::pair<uint256, int32_t>> new_chainlock;

    // ChainLock reception WITH the recovered 96-byte threshold signature. The
    // clsig wire message carries {height, block_hash, sig(96B)}; new_chainlock
    // above intentionally drops the sig.
    // The daemonless CCbTx path needs the sig itself: bestCLSignature is a
    // committed field of the type-5 coinbase payload, so the maintainer adopts
    // the freshest observed ChainLock's height + sig via on_new_chainlock.
    struct ChainLockSigEvent {
        int32_t                  height{0};
        uint256                  block_hash;
        std::array<uint8_t, 96>  sig{};
    };
    Event<ChainLockSigEvent> new_chainlock_sig;

    // G4 feed: a deterministic InstantSend lock (isdlock, DIP-0022) parsed off
    // the coin-P2P wire. Carries everything the maintainer-side BLS gate needs:
    // the locked outpoints, the txid they are locked TO, the DKG cycle-start
    // block hash of the signing rotated quorum, and the 96-byte recovered
    // threshold signature. NO trust decision is made in the P2P layer — the
    // subscriber (CoinStateMaintainer::on_new_isdlock) is fail-closed: no
    // verifier registered, or BLS verify fails, means the lock is dropped and
    // Mempool::add_islock is never called. Only fired when
    // --embedded-ingest-isdlock armed the pull (flag OFF => handler
    // decode-and-discard => this event never fires).
    struct IsdLockEvent {
        uint8_t                                       version{0};
        std::vector<std::pair<uint256, uint32_t>>     inputs;      // (txid, vout)
        uint256                                       txid;
        uint256                                       cycle_hash;
        std::array<uint8_t, 96>                       sig{};
        uint256                                       inv_hash;    // SerializeHash(payload), diag only
        std::string                                   peer;        // the peer that delivered it ("" = unknown)
        // Asked for by the lock drain (CoinClient LOCK DRAIN): its tx is not
        // asked for (CoinStateMaintainer::on_new_isdlock `ask_for_tx`).
        bool                                          from_drain{false};
    };
    Event<IsdLockEvent> new_isdlock;

    // W5-B: a CoinJoin broadcast tx (dstx, MSG_DSTX=16) parsed off the
    // coin-P2P wire — dashd CCoinJoinBroadcastTx {tx, protxHash, vchSig,
    // sigTime}. Carries everything the maintainer-side BLS gate needs: the
    // full tx (a protocol-forced zero-fee denominated mixing tx), the mixing
    // masternode's proTxHash (operator-key lookup in the SML), the 96-byte
    // BLS operator signature over SerializeHash(tx‖protxHash‖sigTime), and
    // sigTime. NO trust decision is made in the P2P layer — the subscriber
    // (CoinStateMaintainer::on_new_dstx) is fail-closed: no verifier
    // registered, or BLS verify fails, means the tx is dropped and
    // Mempool::add_dstx is never called. Only fired when
    // --embedded-ingest-dstx armed the pull (flag OFF => no getdata is ever
    // sent AND the handler discards => this event never fires).
    struct DstxEvent {
        coin::MutableTransaction tx;
        uint256                  txid;         // dash_txid(tx), self-computed
        uint256                  protx_hash;
        std::array<uint8_t, 96>  sig{};
        int64_t                  sig_time{0};
    };
    Event<DstxEvent> new_dstx;

    // E1 Phase-L sourcing leg: a peer-relayed DKG final commitment off the
    // coin-P2P `qfcommit` stream (inv MSG_QUORUM_FINAL_COMMITMENT = 21) —
    // the exact stream dashd's own miner sources block-N's mandatory type-6
    // txs from. main_dash subscribes the MineableCommitmentCache
    // (dkg_commitments.hpp): structural admission now, BLS verification
    // (Phase L) before any template inclusion.
    Event<coin::vendor::CFinalCommitment> new_qfcommit;

    // G4 feed (conflict-tx-lock + IS mining-safety hold): fires when the
    // coin-P2P client parses an `isdlock` (DIP-0010 InstantSend lock,
    // inv MSG_ISDLOCK=31 → getdata). Carries the locked txid plus the locked
    // outpoints, exactly what Mempool::add_islock consumes (via
    // CoinStateMaintainer::on_islock — wire_islock_ingest subscribes). The
    // BLS signature is deliberately NOT carried: it is unverified in this
    // slice, so consumers are restricted to the fee-only-safe directions —
    // see the trust-posture note on message_isdlock (p2p_messages.hpp).
    struct IslockSeen {
        uint256                                       txid;
        std::vector<std::pair<uint256, uint32_t>>     inputs;   // locked outpoints
    };
    Event<IslockSeen> new_islock;

    // ── E-SUPERBLOCK: daemonless governance feed (govsync) ────────────────
    // Reception path: fires when the coin-P2P client parses a `govobj`
    // (MNGOVERNANCEOBJECT) message. Carries the object hash (dashcore
    // Governance::Object::GetHash preimage, computed by the handler via
    // govobject_hash), its type (2 == superblock trigger), and the raw
    // vchData payload — the PLAINTEXT JSON schedule bytes (dashcore's vchData
    // carries the JSON directly; RPC DataHex is hex OF these bytes; there is
    // no hex layer on the wire). CoinStateMaintainer::on_govobject
    // subscribes: for a trigger it parses the payment schedule into the
    // GovernanceStore. Distinct from the SML axis (mnlistdiff) — this is the
    // governance-object axis feeding daemonless superblock payee sourcing.
    // C3: the signer (collateral outpoint), its BLS vchSig and the signed
    // digest (govobject_signature_hash — CGovernanceObject::GetSignatureHash)
    // ride along so the maintainer can verify a TRIGGER's masternode
    // signature before storing it (dashcore IsValidLocally parity).
    struct GovObjectRecord {
        uint256              object_hash;
        int32_t              object_type{0};
        std::vector<uint8_t> vch_data;      // plaintext JSON bytes (trigger schedule)
        uint256              mn_outpoint_hash;
        uint32_t             mn_outpoint_index{0};
        std::vector<uint8_t> vch_sig;
        uint256              sig_hash;      // govobject_signature_hash
        std::string          peer_key;      // session that delivered it
        int64_t              time{0};       // nTime: creation time (trigger rate check)
    };
    Event<GovObjectRecord> new_govobject;

    // Reception path: fires when the coin-P2P client parses a `govobjvote`
    // (MNGOVERNANCEOBJECTVOTE) message. Carries everything the maintainer
    // needs to VERIFY and, once verified, TALLY the funding-signal vote in
    // the GovernanceStore. VERIFICATION SCHEME (dashcore CGovernanceVote::
    // IsValid): TRIGGER funding votes — the only votes the superblock tally
    // consults — are BLS-signed by the voting MN's OPERATOR key
    // (pubKeyOperator) over vote_hash; the ECDSA/keyIDVoting path applies
    // ONLY to PROPOSAL funding votes and must NOT be used here. Until BLS
    // vote-verify is pinned the maintainer leaves every vote UNCOUNTED (fail
    // closed). CoinStateMaintainer::on_govvote subscribes.
    struct GovVoteRecord {
        uint256              parent_hash;        // the object being voted on
        uint256              mn_outpoint_hash;   // voting masternode collateral txid
        uint32_t             mn_outpoint_index{0};
        std::string          mn_outpoint_key;    // "<txid>-<index>" (store key)
        int32_t              outcome{0};         // 1=yes 2=no 3=abstain
        int32_t              signal{0};          // 1=funding
        int64_t              time{0};
        std::vector<uint8_t> vch_sig;            // BLS operator-key sig (verify seam)
        uint256              vote_hash;          // govvote_signature_hash (signed digest)
        uint256              vote_id;            // govvote_identity_hash (== inv hash)
        std::string          peer_key;           // session that delivered it
    };
    Event<GovVoteRecord> new_govvote;

    std::map<uint256, coin::Transaction> known_txs;
};

} // namespace interfaces
} // namespace dash
