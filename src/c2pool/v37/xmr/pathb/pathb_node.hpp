// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_node.hpp
// PathbNode: the Path B modules bound into one node (slice S4w-a; unwired).
//
// One owner executor holds the carrier tree, the bin store, the journal, AR,
// the caches, the pending set and the deferred store; every event below runs
// on it. RandomX runs through the `verify` callback (the verify workers); a
// carrier's placement re-runs its cheap rows when the best chain changed while
// its RandomX ran (begin_carrier / complete_carrier); a body is hashed once
// (the verified-body memo). I/O and time are the caller's (callbacks and
// arguments); nothing here reads a clock.
//
//   on_hello          the Path B FB_HELLO (pathb_hello_receive); the peer's tail
//   on_carrier        FC_CARRIER: frame buffer, admit_frame_from (role Frame),
//                     place_admitted, a switch by the journal with the re-pend
//                     step, the deferred store, the requests a DEFER names
//   on_receipts       FB_RECEIPTS v3: admit_receipt_from; the pending set (P-09)
//   on_headers        FC_HEADERS (first_pos): the header path (cheap rows, then
//                     PoW at d; a variant enters the HeaderIndex only after its
//                     PoW, path_ok passed explicitly), then the side-branch
//                     decision; a fork below the journal base: the joiner path
//   on_buckets        FC_BUCKETS: one assembly per (peer, at); the abandon
//                     timer per frame; a refused or abandoned (peer, at)'s later
//                     frames DROP, 0 tokens
//   serve_*           FC_GETCARRIER (n <= 17), FC_GETHEADERS (a held from:
//                     serve_headers, at most min(max, P-01, a frame); from =
//                     the zero id: a join attempt's page ending at stop),
//                     FC_GETBUCKETS (serve_buckets with the requester's P-42
//                     bytes left, P-48); each names the request's token class
//                     (undecodable: STRIKE; above the buffer: DROP)
//   make_template     E2: hold, FORK-FUSE, catch-up P_r, the window at A_t, the
//                     reward inputs at P_r, the selection with the real coinbase
//                     size; R = Monero's reward for a child of P_r (no list)
//                     and, in the same hold, what its jobs need (TemplateWork)
//   carried_tick      E3: one carried-list build at (tip, h_c) (the honest
//                     default, the canonical order, the deep-tip boundary and
//                     the closure), compared with the current list by (tip,
//                     ids); a change makes it current with the next seq; a
//                     lower h_c than the last tick's, or carried_void(), leaves
//                     no list current (the seq moves on); carried_step: the
//                     tick at the best tip only, else the void
//   make_job          E3: side_data_v3, the template's carried list (copied,
//                     with its seq; no build), the canonical miner tx, the tree
//                     root; a function of the template and the session, called
//                     on any thread without the node lock
//   work_mark         an atomic that goes up when what the jobs of a template
//                     rest on can have changed: another epoch table, another
//                     tree, the held template's tip pruned. A template whose
//                     mark is another one gives no job (PathbJobSource)
//   on_own_share      E5: the node's own receipt with its own hash: a carrier
//                     on the best tip when its job's list is the current one
//                     (its seq) and the Monero inputs of the receipts in it are
//                     held, else pending
//   hold_state        E13
//   tick              the abandon timers
//   poison            a store write failure (3.3), or a placement in memory
//                     that did not hold together: the latch first in every
//                     event (NodeInternal; nothing judged, pended, parked or
//                     flooded), the status alarm, the poison mark the next
//                     load reports
//   join              the joiner (E15; 3.3, 3.3a): one Joiner, one
//                     PathbJoinLink per accepted HELLO peer (alive to the end
//                     of an attempt that uses it); A = the full node's own
//                     chain (FullNodeA) or the adopted state; candidates from
//                     a HELLO tail after a load failure, a HELLO tip a joined
//                     node does not hold, and a header or body switch that
//                     takes the joiner path (an empty store at position 0
//                     catches up headers first); attempt_join (the join
//                     worker: the E-72 re-ask's fetches, the next pair's
//                     attempt) and apply_join (the owner executor: the
//                     outcome, the adoption batch into a cleared store); a
//                     load failure (LoadFailed) keeps the failed store
//                     untouched until an adoption replaces it; a joined node
//                     serves its claimed prefix headers; a full node that
//                     pruned also offers a HELLO tip it does not hold
//   relay glue        offer_empty_store_tip (a store whose catch-up from
//                     position 0 got no header: the peer's HELLO tip a join
//                     candidate), take_parked (a parked frame run again),
//                     take_repended (the receipts a switch re-pended, to
//                     relay), set_join_step (the join worker's step callback),
//                     may_ask / take_rewalk_frames (the re-walk of parked
//                     frames), on_body_set (a walked carrier's bodies from a
//                     reply to the node's own FC_GETCARRIER),
//                     bind_walked_branch (a TipBodies DEFER's walked branch
//                     bound and placed); the references of a served bucket
//                     taken back are learned
//   prune             the retention prune step (P-51): the floors
//                     of the P-51 flags or join_serve_floors, the open holds
//                     and the node's own horizon; the tree re-rooted, bodies
//                     and records below the floors dropped, the headers below
//                     the bodies kept as prefix headers; one store batch
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>
#include <exception>
#include <limits>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "impl/xmr/coin/xmr_blob.hpp"         // tree_root, make_coinbase_branch
#include "impl/xmr/coin/xmr_check_hash.hpp"   // check_hash
#include "impl/xmr/pathb/pathb_admit.hpp"
#include "impl/xmr/pathb/pathb_block_reward.hpp"
#include "impl/xmr/pathb/pathb_bucket_wire.hpp"
#include "impl/xmr/pathb/pathb_catchup.hpp"
#include "impl/xmr/pathb/pathb_hello.hpp"
#include "impl/xmr/pathb/pathb_join.hpp"  // admit_receipt_from, the joiner
#include "impl/xmr/pathb/pathb_pool_identity.hpp"
#include "impl/xmr/pathb/pathb_relay_wire.hpp"
#include "impl/xmr/pathb/pathb_store.hpp"

#include "c2pool/v37/xmr/pathb/pathb_ask_meter.hpp"  // page_want
#include "c2pool/v37/xmr/pathb/pathb_join_link.hpp"
#include "c2pool/v37/xmr/pathb/pathb_launch.hpp"
#include "c2pool/v37/xmr/pathb/pathb_template_select.hpp"
#include "c2pool/v37/xmr/pathb/pathb_timers.hpp"

namespace c2pool::xmr::pathb {

// ---------------------------------------------------------------------------
// Configuration and I/O
// ---------------------------------------------------------------------------
inline constexpr std::string_view kPathbLaunchFlag = "--pathb-launch";
inline constexpr std::string_view kVoteFlag = "--vote";

struct PathbNodeConfig {
    PoolIdentity identity;            // network, chain_id, pool_id, H
    Hash32 genesis_prev{};            // P_0: the Monero block at H
    Hash32 rules_g{};                 // the compiled G (S_0 = genesis_ratchet_state(G))
    EpochTable T;
    LaneParams p = kRuledLaneParams;
    RatchetParams rp = kRuledRatchetParams;
    std::uint64_t journal_depth = 0;  // P-01 (floor J_0, journal_depth_refusal): the depth the node runs with
    // The --journal-depth asked, when the store carried less at the start (0, or at most journal_depth: nothing more):
    // own_body_horizon alone reads it, so that the prune leaves a later start what it needs to load at that depth; the
    // Monero rows follow what the prune leaves (monero_rows_floor). No journal, frame, request, template or verdict does.
    std::uint64_t prune_for_depth = 0;
    RelayBuffers buffers{};           // P-10, P-11
    std::uint64_t headers_frame_bytes = 0;  // P-14: one FC_HEADERS frame
    BucketWirePolicy bucket_policy{};       // P-39, P-41, P-42
    std::uint64_t bucket_serve_cap = UINT64_MAX;  // P-48 lower fixed cap (default: the P-42 bytes left)
    std::uint64_t abandon_timeout_s = kAbandonTimeoutDefault;  // P-53
    std::uint64_t pending_cap = 0;          // P-09 (0: relay_horizons(p).pending_cap)
    std::uint64_t waiting_cap = 0;          // P-47 (0: waiting_cap_default())
    // P-51: positions kept through the best tip (absent: the P-51 default, join_serve_floors); a value below the
    // node's own horizon is raised to it. None of them keeps a Monero row: a node that keeps every body of the pool has
    // the same Monero rows as one that prunes (monero_rows_floor)
    std::optional<std::uint64_t> body_keep;    // --pathb-body-keep: carrier bodies, tree nodes
    std::optional<std::uint64_t> header_keep;  // --pathb-header-keep: carrier headers
    // The two keep more than the node does by itself, never less: with less it cannot join the other side of a split (the
    // daemon: configure_keeps). False: as given (the tests, whose chains are short).
    bool keep_raises_only = false;
    std::optional<std::uint64_t> side_keep;    // --pathb-side-keep: side headers, side views
    XmrKeyRef author;                       // K16 author reference
    std::uint16_t give_author_bp = kDonationBp;
    std::uint16_t owner_fee_bp = 0;         // node-owner fee B (p)
    std::optional<XmrKeyRef> owner;         // present iff owner_fee_bp > 0
    bool launch = false;                    // --pathb-launch: the owner's order (for launch_order, launch_sign_needed)
    bool penalty_fill = false;              // --pathb-penalty-fill
    bool vote_no = false;                   // --vote no
    std::uint32_t record_chain = 0;         // the store's record chain id
    std::size_t key_cache_bytes = kKeyCacheBytesDefault;  // P-36 (--pathb-key-cache-mb): the node's own key cache
};

struct PathbNodeIo {
    const FollowerBranchView* monero = nullptr;
    std::function<PrInfo(const Hash32& p_r)> resolve_pr;
    // the seed of P_r's branch, and the median of the 60 times ending at P_r where the walk to the seed read them all
    std::function<std::optional<SeedAnswer>(const Hash32& p_r)> seed_of;
    // RandomX of a hashing blob at d with the seed (the verify workers): false = the hash computed does not meet d;
    // a hash not computed throws (RandomxFailure: verify_rx_at_d)
    std::function<bool(const HashingBlob&, std::uint64_t d, const Hash32& seed)> verify;
    // the follower's main chain: its tip height and the block at a height
    std::function<std::optional<std::uint64_t>()> monero_tip;
    std::function<std::optional<Hash32>(std::uint64_t height)> monero_block_at;
    // the height of the oldest main-chain row it holds (unset: not known); older rows are trimmed
    std::function<std::optional<std::uint64_t>()> monero_oldest_row;
    // the template's candidate transactions, in the source's priority order
    std::function<std::vector<TemplateTx>()> tx_source;
    // a frame to one peer; a frame to every peer but `except` (relay policy)
    std::function<void(std::uint64_t peer, const std::vector<std::uint8_t>& frame)> send;
    std::function<void(const std::vector<std::uint8_t>& frame, std::optional<std::uint64_t> except)> flood;
    // FB_GETCTX of a Monero block from any peer into the follower within the timeout (a join attempt's context)
    std::function<bool(const Hash32& id, std::uint64_t timeout_s)> fetch_context;
    // the asks `peer` may take now: the relay's asked record of this node's own asks (unset: no bound)
    std::function<std::size_t(std::uint64_t peer)> ask_room;
    // the relay's record of what `peer` was given again at Monero block h or at a later one: this waiting receipt; as much
    // as a link gets in one block (unset: nothing was). Read by omissions_of
    std::function<bool(std::uint64_t peer, const Hash32& id, std::uint64_t h)> given_again;
    std::function<bool(std::uint64_t peer, std::uint64_t h)> given_enough;
    // the Monero view synced: the native index's sync state (unset: synced). Read by the launch order at every template at
    // the first position, and by join_waits_for_monero
    std::function<bool()> monero_synced;
    // the launch order's other inputs, read there too: the timestamp of the view's newest block and the node's clock, Unix
    // seconds (one of them unset: the age is not judged); what the node's own directory says of a chain it held before
    // (unset: nothing)
    std::function<std::optional<std::uint64_t>()> monero_tip_time;
    std::function<std::uint64_t()> unix_now;
    std::function<LaunchSign()> launch_sign;
    // writes into the node's own directory that it holds a chain of this pool (the launch sign), durable when it returns
    // true: called when the store holds a carrier above the first position, before a frame of that chain leaves the
    // node, until it returned true once in the session; false: refused (sign_refused, sign_owed). Unset: no sign is kept
    std::function<bool()> sign_chain;
};

// RandomX through a hash function `hash(bytes, seed, pow, why)`: true with the hash in `pow`, or false with `why`
// when it computed no hash (the verifier not ready, a seed whose cache cannot be keyed, a VM error). No hash computed
// is node-internal: it leaves as RandomxFailure with its reason, never as a PoW verdict.
template <class HashFn>
void rx_hash_or_fail(HashFn&& hash, const std::vector<std::uint8_t>& bytes, const Hash32& seed, Hash32& pow) {
    std::string why;
    if (!hash(bytes, seed, pow, why))
        throw RandomxFailure("RandomX computed no hash: " + (why.empty() ? std::string("no reason given") : why));
}
// PathbNodeIo::verify over such a hash function: the hash computed is judged at d (false: it does not meet d).
template <class HashFn>
bool verify_rx_at_d(HashFn&& hash, const HashingBlob& b, std::uint64_t d, const Hash32& seed) {
    std::vector<std::uint8_t> bytes;
    encode_hashing_blob(b, bytes);
    Hash32 pow{};
    rx_hash_or_fail(hash, bytes, seed, pow);
    unsigned char h[32];
    std::copy(pow.begin(), pow.end(), h);
    return ::xmr::coin::check_hash(h, d);
}

// ---------------------------------------------------------------------------
// Outcomes
// ---------------------------------------------------------------------------
enum class NodeAction : std::uint8_t {
    None,
    Placed,          // a carrier extended the best chain
    SideBranch,      // placed off the best chain
    Switched,        // a switch by the journal (re-pend done)
    JoinerPath,      // a fork below the journal base (or below AR's joiner seed): the joiner path
    Parked,          // DEFERred into the deferred store
    Pending,         // a receipt into the pending set
    Verdict,         // STRIKE / BAN / REFUSE / DUPLICATE / DROP (the relay node's tokens)
    NodeInternal,    // the store poisoned
};

struct NodeEventResult {
    NodeAction action = NodeAction::None;
    AdmitResult admit;
    std::optional<WriteOutcome> write;
    std::uint64_t repended = 0;  // the re-pend count of a switch
    std::uint64_t lost = 0;      // abandoned placements whose bin is sealed on the new branch
    std::uint64_t no_body = 0;   // abandoned carriers whose body is not held: nothing of them is put back
    std::uint64_t waits = 0;     // abandoned receipts whose P_r is not held now: they go to the receipt park (take_unheld)
    std::uint64_t omitted = 0;   // a peer's placed carrier with room: the receipts this node holds pending in bins open
                                 // at its parent that it did not carry (relay policy, never a verdict)
    // a peer's placed carrier that this node did not ask for: the receipts held here that it shows missing there, to give
    // to that peer again (omissions_of; relay policy, never a verdict), and the carrier's own Monero block
    std::vector<Hash32> gap;
    std::uint64_t gap_h = 0;
    Hash32 object{};             // a STRIKE, REFUSE or BAN: the id of the body it names (zero: not decoded; logs only)
    // The node's own share (on_own_share): its check met the own id under a seed other than its job's (the own hash not
    // used; the node hashed it), or under its job's seed (the own hash used).
    bool own_seed_differs = false;
    bool own_seed_matched = false;
    // ... its receipt id and its caller's tag; why it does not count (empty: it counts or waits); and when it waits for an
    // input (Parked) how it waits: as a carrier in the deferred store under this digest, or as a receipt, this its
    // one-body FB_RECEIPTS frame, for the caller's receipt park.
    Hash32 own_id{};
    std::uint64_t own_tag = 0;
    std::string own_refused;
    std::optional<Hash32> own_parked;
    std::vector<std::uint8_t> own_receipt;
};

// A family C frame's token class for the relay node (it applies the token):
// None = handled; Drop = a frame above its buffer, unsolicited, or over the
// serve budget (no verdict, no token); Strike = refuse + 1 strike (a frame
// that does not decode).
enum class FrameToken : std::uint8_t { None, Drop, Strike };

// What a serve handler answers: the reply frames, and the token class of the
// request frame.
struct ServeResult {
    FrameToken token = FrameToken::None;
    std::vector<std::vector<std::uint8_t>> frames;
    std::uint64_t bins = 0;  // the sealed bins that the frames hold
};

// An FC_BUCKETS frame at this node: NodeInternal (the store poisoned: nothing
// judged) or the assembly's outcome.
struct BucketsEventResult {
    NodeAction action = NodeAction::Verdict;
    FrameOutcome frame;
    Hash32 at{};  // the carrier of the request that the frame answers (zero: of none)
};

// The free room that the change to another chain needs in the store's file system. The old shares that the node keeps are
// written a second time before the store before them is cleared.
struct StoreRoom {
    std::uint64_t needs = 0;  // the bytes of these rows
    std::uint64_t free = 0;   // the bytes that are free there
    std::string path;         // the store's; empty: what is free is not known
    bool failed = false;      // a write of these rows failed: the node stands until its next start
};
// The owner's line, for the log and for the status.
inline std::string store_room_line(const StoreRoom& r) {
    const std::string needs = "the old shares that this node keeps need " + std::to_string(r.needs) + " bytes more";
    const std::string has = r.path.empty() ? std::string() : ", and " + std::to_string(r.free) + " bytes are free in " + r.path;
    if (r.failed)
        return "store: a write failed when this node took over another chain of the pool: " + needs + has +
               ". No old share was deleted. Make that room if it is not there, then stop the node and start it again: it gives no "
               "work until then";
    return "store: too little free room to take over the pool's chain: " + needs + has +
           ". Nothing was written and nothing was deleted, and the miners of this node get no work. Make room: it goes on by "
           "itself, without a restart";
}

// Why there is no template meanwhile, the same words for as long as it lasts.
inline std::string store_room_reason(const StoreRoom& r) {
    return std::to_string(r.needs) + " bytes free in " + r.path + " are needed";
}

// One step of the joiner (PathbNode::run_join): the attempt's report, the
// switch it made (adopted / replaced, the lost count) and whether the node
// now runs on the adopted state.
struct JoinStep {
    std::optional<AttemptReport> report;
    SwitchReport sw;
    bool switched = false;       // the node's state is the adopted one from now on
    bool batch_written = false;  // the adoption batch committed into an empty store
    std::uint64_t reasked = 0;   // E-72: claimed leaves, from the first leaf on, asked again at a carrier of the heavier chain
    bool reask_joiner = false;   // E-72: a re-asked leaf differed: the joiner path
    bool caught_up = false;      // a completed attempt that rule (4) did not take: caught up (the store got K_CAUGHT)
    bool adopt_caught_up = false;  // the adoption, its drain done: caught up (the store got K_CAUGHT)
    std::uint64_t still_wait = 0;  // the adoption: the receipts that waited here and go on waiting on the adopted chain
    std::uint64_t put_back = 0;    // ... and those the chain given up had placed, pending again there
    std::uint64_t wait_over = 0;   // ... and those that waited here and go: they count on the chain given up alone
    std::uint64_t old_kept = 0;    // the adoption: bins of the store before it, older than the adopted chain's first leaf, kept
    std::uint64_t old_left = 0;    // ... and those that chain does not prove: on the disk too, not in use
    std::optional<StoreRoom> room;  // the old shares found too little free room, or their write failed: said once
    bool comparing = false;      // after the step a node without a chain still compares its servers' chains
    std::uint64_t pause_ms = 0;  // ... and no server can be asked before this time passed (Joiner::pause_ms)
    // The end of a comparison (SwitchReport::compared): the tips linked peers name now and this node does not hold. The
    // caller's catch-up goes on toward them, and its end is the store's (K_CAUGHT).
    std::vector<std::pair<std::uint64_t, Hash32>> named;
};

// The join worker's half of a step (PathbNode::attempt_join): the E-72
// re-ask's served leaves and the next pair's attempt; apply_join applies them
// on the owner executor.
struct JoinAttempted {
    struct Reasked {
        std::uint64_t bin = 0;
        AtHeader at{};
        Hash32 leaf{};
        std::uint64_t server = 0;
    };
    std::vector<Reasked> reask;
    std::optional<Joiner::Attempted> attempt;
};

// A frame's arrival at the caller's link, in link order: the caller's clock (ms) and its node lock's busy total then
// (ms). Unstamped: a frame run again, or one given to the node directly; it is no arrival (the template gate, E-194).
struct PathbArrival {
    std::uint64_t ms = 0;
    std::uint64_t busy_ms = 0;
    bool stamped = false;
};

enum class TemplateStatus : std::uint8_t {
    Ok,
    NoPathbPeer,  // a store not caught up above the first position, with no Path B peer
    CatchingUp,   // a store not caught up, its tip behind: its one wait for the pool nodes (P-53 at most)
    Poisoned,     // the store failed a write: no template until the joiner path at the next start
    RestsOnClaims,  // no adopted state (a load failure), or the adopted state still replayed to its L
    Hold,         // E13
    LateWait,     // the pool this node found went past a passed vote with the old rules: no job until another one is found
    LateCheck,    // at that position: a comparison that shows the old rules there goes on
    Outdated,     // the pool voted in rules this program does not know, and its chain is under them from here on (outdated)
    ForkFuse,     // hf >= 17 (O-01)
    Defer,        // a Monero input, a weight input or a bucket is missing (fetch)
    NoTemplate,   // no selection fits (keep the previous template; a status alarm)
    WaitingForChain,  // the first position and no launch order that counts: the pool's chain is another node's to begin
    NoRoom,           // the pool's chain is not taken over: too little free disk for the old shares kept (store_room)
    SignRefused,      // the launch sign was not written (sign_refused): nothing more is built or sent, the program ends
};

// One carried list (E3) at `tip` for a carrier of Monero height h_c: at most R_MAX of the eligible pending receipts, those
// that carried_build takes, in the ruled order, their ids, the receipts root over them (none: no job), and the list's
// sequence number (the node's carried_seq at the tick that made it current).
struct CarriedSet {
    Hash32 tip{};
    std::uint64_t h_c = 0;
    std::vector<ReceiptBodyV3> bodies;
    std::vector<Hash32> ids;
    std::optional<Hash32> receipts_root;
    std::uint64_t seq = 0;
};

// What the jobs of a template need of the node besides the template's own fields, taken in the hold of the node lock
// that made the template. One object for all of them, never written again but for the output keys, which are derived
// outside that hold and have a lock of their own (WindowKeys).
struct TemplateWork {
    std::uint16_t epoch = 0;             // the rules epoch at the template's position
    BallotGround ballot;                 // what a ballot there depends on besides the miner's own vote
    Hash32 pool_id{};
    std::uint16_t owner_fee_bp = 0;
    std::optional<XmrKeyRef> owner;      // with a fee only
    std::uint16_t give_author_bp = 0;
    XmrKeyRef author;
    std::unique_ptr<WindowKeys> keys;    // none: a window without payees

    void derive() const { if (keys) keys->derive(); }
};

struct PathbTemplate {
    TemplateStatus status = TemplateStatus::NoTemplate;
    Hash32 tip{};
    std::uint64_t x = 0;           // pos(tip) + 1
    Hash32 p_r{};
    std::uint64_t h = 0;           // height(P_r) + 1
    std::uint8_t hf = 0;
    std::uint64_t timestamp = 0;
    std::uint64_t d = 0;           // d_at(best chain, x)
    std::uint64_t base = 0;        // B(P_r)
    std::uint64_t median = 0;      // Z(P_r)
    std::uint64_t reward = 0;      // R
    std::uint64_t fees = 0;        // F
    std::uint64_t tx_weight = 0;   // T
    std::uint64_t coinbase = 0;    // c (the coinbase size at R)
    std::vector<TemplateTx> txs;
    TipWindow window;
    Hash32 fetch{};                // Defer: what to fetch (a Monero block; of a missing bucket: the carrier to ask it at)
    std::uint64_t bins_first = 0;  // Defer on a missing bucket: the first bin this need missed, and those received since
    std::uint64_t bins_got = 0;
    LaunchReason launch = LaunchReason::Counts;  // WaitingForChain: why the launch order does not count
    std::shared_ptr<const CarriedSet> carried;  // the list its jobs carry (the serve pass's tick at tip); none: no job
    std::shared_ptr<const TemplateWork> work;   // Ok: what its jobs need of the node; none: no job
    std::uint64_t mark = 0;                     // Ok: the node's work mark in the hold that made it
};

// A stratum session (or the in-process miner's): its payee and stated vote.
struct PathbSession {
    XmrKeyRef payee;
    std::optional<std::uint32_t> stated_vote;
    std::array<std::uint8_t, kExtraNonceBytes> extra_nonce{};
};

struct PathbJob {
    ReceiptBodyV3 body;                  // blob.nonce 0
    std::vector<ReceiptBodyV3> carried;  // canonical order
    std::uint64_t d = 0;
    std::uint64_t h = 0;
    Hash32 tip{};
    std::optional<Hash32> seed;          // the RandomX seed its issued job was given (the miner hashes under it)
    MinerTx miner_tx;
    BallotChoice ballot;
    std::uint64_t carried_seq = 0;       // the seq of its template's list
    // Only of a template whose output keys the node's cache has not got yet (WindowKeys::in_node): its share brings them. One
    // object for all jobs of the template.
    std::shared_ptr<const TemplateWork> work;
};

// ---------------------------------------------------------------------------
// The pending set (E8; P-09): admitted receipts not yet placed on the best chain.
// ---------------------------------------------------------------------------
// A Monero input that a DEFER names: the cause and the block (PathbNode::monero_input_held).
struct MoneroInput {
    Missing cause = Missing::MoneroBlock;
    Hash32 id{};
};

struct PendingReceipt {
    Hash32 id{};
    ReceiptBodyV3 body;
    std::uint64_t h = 0;          // h(r), the origin bin
    std::uint64_t tip_pos = 0;    // pos(t) at admission
    std::uint64_t seq = 0;
    // This node's own miners' work: outside the cap, never evicted. Each one cost this node a hash before it came here,
    // and it leaves with its bin: at most the hashes this node can make while a bin is open (open_bins Monero blocks).
    // The miners' submit budget is no bound: a proven share takes nothing of it.
    bool own = false;
    // The link that gave it, the last one that did: a peer that comes back on a new link gives again what it holds (add).
    // None: this node's own, or put back by a switch and not given since.
    std::uint64_t from = UINT64_MAX;
    // The Monero input that a carrier of this node waited for because this receipt was in its list (rows 19, 23, 26, 29
    // of the admission): the last one. While it is not held this node's lists leave the receipt out (carried_build). It
    // is kept with the receipt and goes with it, so there are never more of these than receipts pending.
    std::optional<MoneroInput> need{};
};

class PendingSet {
public:
    // `evicted`: the count of the set it takes the place of (an adoption).
    explicit PendingSet(std::uint64_t cap, std::uint64_t evicted = 0) : cap_(cap), evicted_(evicted) {}
    std::size_t size() const noexcept { return by_id_.size(); }
    std::uint64_t cap() const noexcept { return cap_; }
    std::size_t own() const noexcept { return own_order_.size(); }
    std::size_t others() const noexcept { return order_.size(); }
    // The receipts of others that went over the cap (logs only).
    std::uint64_t evicted() const noexcept { return evicted_; }
    // The oldest origin bin that a receipt waits here in; none: no receipt waits.
    std::optional<std::uint64_t> oldest_bin() const {
        std::optional<std::uint64_t> out;
        for (const std::set<Key>* s : {&order_, &own_order_})
            if (!s->empty() && (!out || std::get<0>(*s->begin()) < *out)) out = std::get<0>(*s->begin());
        return out;
    }
    bool holds(const Hash32& id) const { return by_id_.count(id) != 0; }
    const PendingReceipt* get(const Hash32& id) const {
        const auto it = by_id_.find(id);
        return it == by_id_.end() ? nullptr : &it->second;
    }
    // Adds r; over the cap, which counts the receipts of others only, the oldest origin bin of theirs goes first, then
    // the lowest tip position (then the lowest id). False: r was held already, or r itself went.
    bool add(PendingReceipt r) {
        if (const auto had = by_id_.find(r.id); had != by_id_.end()) {
            if (!had->second.own) had->second.from = r.from;
            return false;
        }
        r.seq = ++seq_;
        const Hash32 id = r.id;
        const bool own = r.own;
        order_of(own).insert(Key{r.h, r.tip_pos, id});
        by_id_.emplace(id, std::move(r));
        bool kept = true;
        while (order_.size() > cap_) {
            const Key v = *order_.begin();
            order_.erase(order_.begin());
            by_id_.erase(std::get<2>(v));
            ++evicted_;
            if (!own && std::get<2>(v) == id) kept = false;
        }
        return kept;
    }
    // An own carrier waited for `need` because of this receipt.
    void needs(const Hash32& id, const MoneroInput& need) {
        if (const auto it = by_id_.find(id); it != by_id_.end()) it->second.need = need;
    }
    void erase(const Hash32& id) {
        const auto it = by_id_.find(id);
        if (it == by_id_.end()) return;
        order_of(it->second.own).erase(Key{it->second.h, it->second.tip_pos, id});
        by_id_.erase(it);
    }
    template <class Pred>
    void erase_if(Pred&& pred) {
        for (auto it = by_id_.begin(); it != by_id_.end();) {
            if (pred(it->second)) {
                order_of(it->second.own).erase(Key{it->second.h, it->second.tip_pos, it->first});
                it = by_id_.erase(it);
            } else {
                ++it;
            }
        }
    }
    std::vector<const PendingReceipt*> all() const {
        std::vector<const PendingReceipt*> out;
        for (const auto& [id, r] : by_id_) out.push_back(&r);
        return out;
    }
    // f(receipt) for the receipts of the origin bins below `bin`, the oldest first, until it answers false. O(1) amortised a
    // receipt beside its look-up.
    template <class F>
    void each_below(std::uint64_t bin, F&& f) const {
        auto a = order_.begin(), b = own_order_.begin();
        while (a != order_.end() || b != own_order_.end()) {
            const bool own = a == order_.end() || (b != own_order_.end() && *b < *a);
            const Key& k = own ? *b : *a;
            if (std::get<0>(k) >= bin || !f(by_id_.at(std::get<2>(k)))) return;
            if (own)
                ++b;
            else
                ++a;
        }
    }

private:
    using Key = std::tuple<std::uint64_t, std::uint64_t, Hash32>;  // (h, tip_pos, id): the eviction order
    std::set<Key>& order_of(bool own) { return own ? own_order_ : order_; }

    std::uint64_t cap_;
    std::uint64_t seq_ = 0;
    std::uint64_t evicted_ = 0;
    std::map<Hash32, PendingReceipt> by_id_;
    std::set<Key> order_;      // the receipts of others
    std::set<Key> own_order_;  // ... and this node's own
};

// ---------------------------------------------------------------------------
// Store write seam: the BinStore through which place_admitted writes (a test
// may fail one of its writes; the node treats any failure as node-internal).
// ---------------------------------------------------------------------------
struct StoreFaults {
    bool fail_seal = false;
    bool fail_switch = false;
};

struct NodeStore {
    BinStore& s;
    StoreFaults& f;
    AddVerdict add_carrier(const Hash32& id, const Hash32& parent, std::uint64_t h) { return s.add_carrier(id, parent, h); }
    std::optional<Ingest> ingest(const Hash32& c, Placement r) { return s.ingest(c, std::move(r)); }
    std::optional<std::uint64_t> seal(const Hash32& c) {
        if (f.fail_seal) {
            f.fail_seal = false;
            return std::nullopt;
        }
        return s.seal(c);
    }
    const LaneDelta* delta(const Hash32& id) const { return s.delta(id); }
    const Hash32& best_tip() const { return s.best_tip(); }
    SwitchVerdict switch_best(const Hash32& t, LaneBatch* b) {
        if (f.fail_switch) {
            f.fail_switch = false;
            return SwitchVerdict::NotSealed;
        }
        return s.switch_best(t, b);
    }
    bool drop_side(const Hash32& id) { return s.drop_side(id); }
};

// ---------------------------------------------------------------------------
// PathbNode
// ---------------------------------------------------------------------------
class PathbNode {
public:
    // An empty store: position 0 = (pool_id, H + 1); the store written from
    // its genesis batch when `kv` is given.
    PathbNode(const PathbNodeConfig& cfg, PathbNodeIo io, PathbKv* kv = nullptr) : PathbNode(cfg, std::move(io), kv, true) {}

    // A start after a load failure (E-38, the joiner path): the node starts at
    // position 0 in memory and rests on claims (no template, nothing relayed)
    // until an attempt is adopted; every Path B HELLO tail is a candidate. The
    // failed store is kept as it is (nothing written) until the adoption batch
    // replaces it, so a restart before that is a load failure again.
    struct LoadFailed {};
    PathbNode(const PathbNodeConfig& cfg, PathbNodeIo io, PathbKv* kv, LoadFailed) : PathbNode(cfg, std::move(io), kv, false) {
        load_failed_ = true;
        refresh_own_chain();
    }

private:
    PathbNode(const PathbNodeConfig& cfg, PathbNodeIo io, PathbKv* kv, bool write_genesis)
        : cfg_(cfg),
          io_(std::move(io)),
          own_tree_(std::in_place, cfg.p, cfg.identity.pool_id, cfg.identity.height + 1, cfg.T,
                    std::span<const RetargetEntry>{}, cfg.rp, cfg.rules_g),
          own_store_(std::in_place, cfg.p, cfg.journal_depth, cfg.identity.pool_id, cfg.identity.height + 1,
                     cfg.record_chain),
          pending_(cfg.pending_cap ? cfg.pending_cap : relay_horizons(cfg.p).pending_cap),
          deferred_(cfg.waiting_cap ? cfg.waiting_cap : waiting_cap_default()),
          timers_(cfg.abandon_timeout_s),
          window_(cfg.bucket_policy),
          budget_(cfg.bucket_policy),
          kv_(kv) {
        point_own();
        head_ = head_of(cfg);
        if (kv_ != nullptr && write_genesis) {
            // into an empty store: every key of the store's prefixes deleted in the same batch
            LaneBatch b;
            const bool cleared = clear_store_batch(*kv_, cfg_.record_chain, b);
            const LaneBatch g = genesis_batch(cfg_.record_chain, head_, *tree_, *store_);
            b.ops.insert(b.ops.end(), g.ops.begin(), g.ops.end());
            if (!cleared || !commit_lane_batch(*kv_, b)) poison(tree_->genesis().id);
            // a store that starts empty has not caught up: it holds no K_CAUGHT, with --pathb-launch or without it
            not_caught_up_ = true;
            first_round_ = true;
        }
        init_join();
    }

public:
    // A node from its loaded store (pathb_load); a load failure is the caller's
    // joiner path.
    PathbNode(const PathbNodeConfig& cfg, PathbNodeIo io, LoadedState loaded, PathbKv* kv)
        : cfg_(cfg),
          io_(std::move(io)),
          own_tree_(std::move(loaded.tree)),
          own_store_(std::move(loaded.store)),
          own_ar_(std::move(loaded.ar)),
          own_bodies_(std::move(loaded.bodies)),
          pending_(cfg.pending_cap ? cfg.pending_cap : relay_horizons(cfg.p).pending_cap),
          deferred_(cfg.waiting_cap ? cfg.waiting_cap : waiting_cap_default()),
          timers_(cfg.abandon_timeout_s),
          window_(cfg.bucket_policy),
          budget_(cfg.bucket_policy),
          kv_(kv) {
        point_own();
        head_ = loaded.head;
        *refs_ = std::move(loaded.refs);
        own_prefix_ = std::move(loaded.prefix_headers);
        own_chain_.seed_below(std::move(loaded.bound_below), loaded.bound_lo);
        if (loaded.bound_lo > 0) {  // a joined store: its claim view after L, from x1 = K_BLO - 1, its claimed leaves
            resumed_x1_ = loaded.bound_lo - 1;
            for (const auto& [bin, c] : loaded.claimed) resumed_claimed_[bin] = AtHeader{c.at_id, c.at_digest};
            resumed_.set_x1(loaded.bound_lo - 1);
            claims_ = &resumed_;
        }
        // no K_CAUGHT in the store: not caught up after the restart either; never caught up at the first position
        not_caught_up_ = !loaded.caught_up || at_first_position();
        first_round_ = not_caught_up_;
        init_join();
        sign_chain();  // a store with a chain: the sign before anything else of this start
    }

    PathbNode(const PathbNode&) = delete;
    PathbNode& operator=(const PathbNode&) = delete;

    // ---- state ----
    const CarrierTree& tree() const noexcept { return *tree_; }
    const BinStore& store() const noexcept { return *store_; }
    const ActivationRecord& ar() const noexcept { return *ar_; }
    const CarrierBodies& bodies() const noexcept { return *bodies_; }
    const HeaderIndex& headers() const noexcept { return *headers_; }
    const PendingSet& pending() const noexcept { return pending_; }
    std::uint64_t pending_cap() const noexcept { return pending_.cap(); }  // P-09
    const DeferredCarriers& deferred() const noexcept { return deferred_; }
    const AlarmSink& alarms() const noexcept { return alarm_; }
    // A's bound-work profile (rule (4)): the joined state's in its session, else the node's own chain's.
    std::shared_ptr<const BoundWork> bound_work_a() const {
        return joined_ != nullptr ? joined_->bound_work() : own_chain_.bound_work();
    }
    const PathbNodeConfig& config() const noexcept { return cfg_; }
    // A receipt's origin height h(r) = height(P_r) + 1 when the follower holds its P_r.
    std::optional<std::uint64_t> receipt_origin(const ReceiptBodyV3& r) const {
        const PrInfo pr = io_.resolve_pr ? io_.resolve_pr(r.blob.prev_id) : PrInfo{};
        if (pr.status != PrInfo::Status::Held) return std::nullopt;
        return pr.height + 1;
    }
    // H(L) of the best chain (the record at its tip), when its view is held.
    std::optional<std::uint64_t> best_record() const {
        const LaneView v = store_->view_at(store_->best_tip());
        if (!v.ok()) return std::nullopt;
        return v.record(v.pos());
    }
    // The lowest Monero height the frame role admits on the best chain: H(base_pos) - (F - 1). None: no view held, or
    // base_pos below the store's first record (the open heights alone).
    std::optional<std::uint64_t> lane_floor_height() const {
        const LaneView v = store_->view_at(store_->best_tip());
        if (!v.ok()) return std::nullopt;
        const std::uint64_t base = std::min(store_->base_pos(), v.pos());
        std::uint64_t h = 0;
        try {
            h = v.record(base);
        } catch (const std::out_of_range&) {
            return std::nullopt;
        }
        const std::uint64_t f1 = cfg_.p.open_bins > 0 ? cfg_.p.open_bins - 1 : 0;
        return h > f1 ? h - f1 : 0;
    }
    // The lowest Monero height whose row this node keeps for its pool: the rows go as deep as the pool's blocks it holds.
    //   The windows. A window is read at a tip whose body is held, and reads the DIFFICULTY_BLOCKS_COUNT rows under it.
    //   The lowest body held is the root's, the tree's lowest node: L - J - J_0 or below in a store that was pruned, x0 - 1
    //   in a joined one, position 0 in a young one. So this holds the rows of the oldest carrier still judged, of the
    //   receipts it carries, of the side branches they were made on (CarrierRole::Closure), of a page of headers from the
    //   root up, and of the span of a join at L.
    //   The headers of a join. It resolves the Monero block of every header down to the record under its prefix start
    //   (pre_start's read_lo): that block's own row, no window. The store's first record lies at or below read_lo in a
    //   store that was pruned (prune_floors) and at most one position above it in a joined one; the header below stands up
    //   to Fresh blocks lower. A header of record H stands on block H - 1. In a pool that climbed two blocks a share this
    //   is the lower of the two, and without it the node could not join another branch for hours after the climb.
    // --pathb-body-keep and --pathb-header-keep keep no row: with one of them it is the floor the prune would have left
    // without them (rows_floor_no_flags_).
    // It stands while the pool makes no share, and rises where the prune raises the root, so the rows it asks for are as
    // many as the pool is behind Monero, and more; a join served from here holds the root, and them, while it lasts
    // (JoinServeHold). None: no view of the best tip held.
    //   Node policy: the caller keeps the Monero rows by it, and no frame, template or verdict reads it. A row held too
    // long costs memory; a row let go too early leaves its frames deferred, or a heavier branch out of reach.
    //   THE FIRST JOIN. A node without a chain takes the one its peers show it. In a split that can be the lighter side, and
    // the headers of the heavier one stand on Monero blocks below this side's own floor: a row let go does not come back.
    // So the floor of before the join stays in force for J_0 (1,152) shares above the tip it took (first_rows_): the lower
    // of the two is given. It ends by itself as the chain grows, and with the process.
    std::optional<std::uint64_t> monero_rows_floor() const {
        const std::optional<std::uint64_t> own = chain_rows_floor();
        if (!own || !first_rows_ || tree_->best().pos >= first_rows_->until) return own;
        return std::min(*own, first_rows_->floor);
    }
    // ... and what the chain held here asks for by itself.
    std::optional<std::uint64_t> chain_rows_floor() const {
        if (rows_floor_no_flags_) return rows_floor_no_flags_;
        return rows_floor_of(tree_->genesis().pos, store_->first_record_pos());
    }
    // The Monero block the pool's newest share here was made on (P_t of the best tip); none: its body is not held. The
    // keeper of the rows reads it: that block can have lost its race since, and then no main-chain row stands for it.
    std::optional<Hash32> best_monero_parent() const { return prev_of(tree_->best().id); }
    bool poisoned() const noexcept { return poisoned_; }
    // The store holds a carrier above the first position and the launch sign could not say so (PathbNodeIo::sign_chain)
    // while a launch order can count on this node (launch_sign_needed).
    // The store is good and is not marked; the node judges, builds, serves and floods nothing more, and its caller ends
    // the program: the next start loads the same store and writes the sign first.
    bool sign_refused() const noexcept { return sign_refused_; }
    // The same on a node where no launch order can count: it goes on, and the write is tried again (sign_chain).
    bool sign_owed() const noexcept { return sign_owed_; }
    std::uint64_t verify_calls() const noexcept { return verify_calls_; }
    // The shares and headers whose time was judged after the PoW, with the median that came with the seed: their header row
    // had none.
    std::uint64_t late_medians() const noexcept { return late_medians_; }
    // The switches by the journal: their count, the re-pend and lost counts of the last one, and the totals; of the
    // re-pended receipts, those later carried on the best chain, those whose bin sealed while they were pending and
    // those the pending set evicted (P-09) while watched; the joiner-path switches (rule (4) replaced the running
    // state) and the placements they lost, less what they put back (counted as re-pended too); the adoptions with no
    // state before (a fresh start, a load failure). Of the
    // carried ones: H(q) - H_s by bucket 0 / 1 / 2 / 3 and above, and its maximum (q the placing position, H_s the
    // record at the new tip at the switch); the abandoned placements the re-pend step did not re-pend (P_r not held,
    // or evicted at once by the pending set) (logs only). weighed: what decided the last time a whole chain of a peer was
    // weighed against this node's.
    struct SwitchCounts {
        std::uint64_t switches = 0;
        std::uint64_t last_repended = 0;
        std::uint64_t last_lost = 0;
        std::uint64_t repended = 0;
        std::uint64_t lost = 0;
        std::uint64_t carried = 0;
        std::uint64_t sealed_pending = 0;
        std::uint64_t evicted = 0;
        std::uint64_t joiner_switches = 0;
        std::uint64_t joiner_lost = 0;
        std::uint64_t joiner_adopted = 0;
        std::array<std::uint64_t, 4> carry_bins{};
        std::uint64_t carry_bins_max = 0;
        std::uint64_t repend_skipped = 0;  // evicted at once by the full pending set
        std::uint64_t repend_waits = 0;    // P_r not held at the switch: to the receipt park
        std::uint64_t no_body = 0;         // undone carriers whose body is not held
        WeighedBy weighed = WeighedBy::None;
    };
    const SwitchCounts& switch_counts() const noexcept { return switches_; }
    // The windows evaluated since start (each once, the cache) and how many had the N rule drop bins, cut the oldest bin
    // left by position, were shortened because a block does not hold their outputs, or merged an owner or the author back
    // (logs only).
    struct WindowFlagCounts {
        std::uint64_t evaluated = 0;
        std::uint64_t n_dropped_bins = 0;
        std::uint64_t n_cut_position = 0;
        std::uint64_t outs_shortened = 0;
        std::uint64_t merged_back = 0;
    };
    const WindowFlagCounts& window_flags() const noexcept { return win_flags_; }
    // The re-pended receipts still pending (at most the pending cap): each leaves at its placement, its seal, its
    // eviction or an adoption (the joiner path) on whose chain it does not count.
    std::size_t repend_watch_size() const noexcept { return repend_watch_.size(); }
    // The own shares on a job of the best tip with h >= H whose list was no longer the current one (its seq), or had a
    // receipt with a Monero input that is not held any more: each went in as a receipt (own). Of those admitted pending,
    // each is watched until it leaves the pending set: placed on the best chain live or dead, or its origin bin sealed
    // while pending; an adoption on whose chain it does not count ends the watch (logs only). evicted: one that left in no
    // such way. Own receipts are outside the pending cap, so it reads 0; above 0 an own share was dropped.
    struct DemotedCounts {
        std::uint64_t own = 0;
        std::uint64_t live = 0;
        std::uint64_t dead = 0;
        std::uint64_t sealed = 0;
        std::uint64_t evicted = 0;
    };
    const DemotedCounts& demoted_counts() const noexcept { return demoted_; }
    std::size_t demoted_watch_size() const noexcept { return demoted_watch_.size(); }
    // The admitted receipt bodies by (tip, P_r) while their origin bin is open at the best tip: the keys held, the keys
    // that saw two distinct R, the least and greatest R seen; the carried bodies whose payee is not their carrier's
    // payee, counted at the carrier's first placement (logs only; none noted while the state rests on claims).
    struct AmountCounts {
        std::uint64_t keys = 0;
        std::uint64_t multi_fee = 0;
        std::uint64_t r_min = 0;
        std::uint64_t r_max = 0;
        std::uint64_t foreign_carried = 0;
    };
    AmountCounts amount_counts() const noexcept {
        AmountCounts c = amount_counts_;
        c.keys = amounts_.size();
        return c;
    }
    // Own carriers placed on the best chain since start, and those orphaned (no longer best at their position). Each
    // is watched until it is below the journal base (confirmed) or orphaned, a joiner switch included: at most J
    // positions; the watch starts empty at every start.
    std::uint64_t own_carriers() const noexcept { return own_carriers_; }
    std::uint64_t own_orphaned() const noexcept { return own_orphaned_; }
    std::size_t own_watch_size() const noexcept { return own_watch_.size(); }
    // The open state at the best tip (S4.7): every placement held for the open bins, live and dead, and the v3 wire
    // bytes of their receipt bodies (each placing carrier's bodies encoded once).
    struct OpenState {
        std::uint64_t placements = 0;
        std::uint64_t bytes = 0;
    };
    // The liveness line at the best tip: the placements of the open bins, live and dead, and sha256d over (id, live)
    // in bin and id order (equal on nodes at the same tip).
    struct Liveness {
        std::uint64_t live = 0;
        std::uint64_t dead = 0;
        Hash32 hash{};
    };
    Liveness liveness() const {
        Liveness o;
        const LaneView v = store_->view_at(store_->best_tip());
        if (!v.ok()) return o;
        const std::uint64_t H = v.record(v.pos());
        const std::uint64_t F = cfg_.p.open_bins;
        std::vector<std::uint8_t> pre;
        for (std::uint64_t b = H > F ? H - F + 1 : store_->b0(); b <= H + cfg_.p.fresh_max; ++b) {
            std::vector<const Placement*> es = v.entries(b, v.pos());
            std::sort(es.begin(), es.end(), [](const Placement* x, const Placement* y) { return x->id < y->id; });
            for (const Placement* e : es) {
                ++(e->live ? o.live : o.dead);
                pre.insert(pre.end(), e->id.begin(), e->id.end());
                pre.push_back(e->live ? 1 : 0);
            }
        }
        o.hash = ::v37::sha256d(pre);
        return o;
    }
    OpenState open_state() const {
        ++open_state_calls_;
        OpenState o;
        const LaneView v = store_->view_at(store_->best_tip());
        if (!v.ok()) return o;
        const std::uint64_t H = v.record(v.pos());
        const std::uint64_t F = cfg_.p.open_bins;
        std::map<Hash32, std::set<Hash32>> placed_by;  // placing carrier -> the receipt ids it placed in the open bins
        for (std::uint64_t b = H > F ? H - F + 1 : store_->b0(); b <= H + cfg_.p.fresh_max; ++b)
            for (const Placement* e : v.entries(b, v.pos())) {
                ++o.placements;
                placed_by[e->carrier].insert(e->id);
            }
        std::vector<std::uint8_t> buf;
        for (const auto& [carrier, ids] : placed_by) {
            const CarrierBodyV3* c = bodies_->get(carrier);
            if (c == nullptr) continue;
            const auto add = [&](const ReceiptBodyV3& r) {
                if (ids.count(receipt_id(r)) == 0) return;
                buf.clear();
                if (encode_receipt_body_v3(r, buf) == WireError::None) o.bytes += buf.size();
            };
            add(c->own);
            for (const ReceiptBodyV3& r : c->carried) add(r);
        }
        return o;
    }
    // open_state() evaluations since start.
    std::uint64_t open_state_calls() const noexcept { return open_state_calls_; }
    // The carried lists built since start (E3: one per carried_build call), the receipts keyed for them (one tiebreak
    // per eligible receipt per build), the walked ids copied out of the walks of carried_build and omissions_of
    // (0: those two walks read the verdict only), and the placements of side paths omissions_of read (each path once
    // per call, however many receipts are pending).
    struct CarriedStats {
        std::uint64_t builds = 0;
        std::uint64_t keyed = 0;
        std::uint64_t walked_copied = 0;
        std::uint64_t side_read = 0;
    };
    const CarriedStats& carried_stats() const noexcept { return carried_stats_; }

    // ---- E3: the current carried list (the serve pass's tick, under the node lock) ----
    // carried_tick: one build at (tip, h_c). An h_c below the last tick's leaves no list current first (the void).
    // changed: no list current, or its tip or its ids (in order) differ; then the set built is current with the next
    // seq. Not changed: the current set itself (the same object, the same seq).
    struct CarriedTick {
        std::shared_ptr<const CarriedSet> set;
        bool changed = false;
    };
    CarriedTick carried_tick(const Hash32& tip, std::uint64_t h_c) {
        std::shared_ptr<CarriedSet> s = carried_build(tip, h_c);
        if (carried_cur_ && h_c < carried_h_) carried_void();
        carried_h_ = h_c;
        const bool changed = !carried_cur_ || carried_cur_->tip != tip || carried_cur_->ids != s->ids;
        if (!changed) return CarriedTick{carried_cur_, false};
        s->seq = ++carried_seq_;
        carried_cur_ = std::move(s);
        return CarriedTick{carried_cur_, true};
    }
    // No list current: every issued job's seq is behind (its own shares go in as receipts) until the next tick.
    void carried_void() {
        carried_cur_.reset();
        ++carried_seq_;
    }
    // The tick of one serve pass (one node-lock hold): at `tip` only when it is the best tip; else the void, no build.
    struct CarriedStep {
        bool tip_is_best = false;
        bool changed = false;
        std::shared_ptr<const CarriedSet> set;
        bool keys_whole = false;  // tick_step: this hold filled the last hole of the template's keys (hold_keys)
    };
    CarriedStep carried_step(const Hash32& tip, std::uint64_t h_c) {
        CarriedStep st;
        st.tip_is_best = tip == tree_->best().id;
        if (!st.tip_is_best) {
            carried_void();
            return st;
        }
        CarriedTick t = carried_tick(tip, h_c);
        st.changed = t.changed;
        st.set = std::move(t.set);
        return st;
    }
    std::uint64_t carried_seq() const noexcept { return carried_seq_; }
    const std::shared_ptr<const CarriedSet>& carried_current() const noexcept { return carried_cur_; }
    // The open state and the liveness line of the daemon's status line, computed once per status period: a call
    // less than period_s after the last computation returns the kept values (period_s 0: no status line, none).
    struct StatusSample {
        OpenState open;
        Liveness liveness;
    };
    const StatusSample& status_sample(std::uint64_t now_s, std::uint64_t period_s) {
        if (period_s != 0 && (!sample_s_ || now_s >= *sample_s_ + period_s)) {
            sample_ = StatusSample{open_state(), liveness()};
            sample_s_ = now_s;
        }
        return sample_;
    }
    std::uint64_t best_changes() const noexcept { return generation_; }
    StoreFaults& faults() noexcept { return faults_; }
    WindowCache& windows() noexcept { return *windows_; }
    const KeyCache& keys() const noexcept { return *keys_; }
    // The output keys of a template's window given to the node's own cache: the first share judged on its tip then does
    // not derive them again. A payee whose key is still missing is looked up among the references held now: one learned
    // since the template was made gives every session its job. Nothing while the keys are not derived, or one is still
    // missing. True: this call filled the last hole, once for a set at the most; the sessions that asked before have no
    // job of that template.
    bool hold_keys(const TemplateWork& w) { return w.keys && w.keys->into(*keys_, ref_lookup()); }
    // How often the keys of its templates' windows were derived, by whom, and the longest time (the status block).
    KeySets key_sets() const noexcept { return key_sets_->now(); }
    // The clock (ms) of that time, from the caller, before its first template.
    void set_key_clock(std::function<std::uint64_t()> ms) { key_sets_->set_clock(std::move(ms)); }
    // The work mark: the jobs of a template rest on the epoch table, on the tree and on the template's tip in it. It goes
    // up when the table becomes another one (follow_table), when an adoption replaces the tree, and when a prune lets the
    // tip of the held template go; a new best tip alone leaves it. A template made before gives no job then, and a new
    // one is due. Written under the node lock, read on any thread.
    std::uint64_t work_mark() const noexcept { return work_mark_.load(); }

    // ---- the joiner (E15; 3.3a) ----
    // The transport of the join attempts' requests (the relay node's, on the join worker).
    void set_join_transport(JoinTransport* t) { transport_ = t; }
    const Joiner& joiner() const noexcept { return *joiner_; }
    const JoinedState* joined() const noexcept { return joined_; }
    const PathbJoinLink* join_link(std::uint64_t peer) const {
        const auto it = links_.find(peer);
        return it == links_.end() ? nullptr : it->second.get();
    }
    // An attempt runs (3.3a: A keeps building templates, relaying and judging meanwhile).
    bool attempting() const noexcept { return attempting_; }
    // The caller starts no attempt now: the node's own chain is on the old side of a passed vote and its Monero view is not
    // level yet. An attempt that ends on a Monero block it does not hold would spend its server's first turn by claim
    // (Joiner::attempt_next). No other node waits.
    bool join_waits_for_monero() const {
        const std::optional<VoteSide> v = own_vote();
        return v && v->older && io_.monero_synced && !io_.monero_synced();
    }
    // The x1 deep_switch reads: a joined node's (not young), or a restarted joined store's; nullopt: none.
    std::optional<std::uint64_t> switch_x1() const {
        if (joined_ != nullptr) return joined_->young ? std::nullopt : std::optional<std::uint64_t>(joined_->x1);
        return own_chain_.joined_x1();
    }
    // The lowest fork position this node's own switch rewinds to by its journal (deep_switch): the journal base; at a
    // joined node the position above its x1 where that one is higher.
    std::uint64_t rewind_base() const {
        const std::optional<std::uint64_t> x1 = switch_x1();
        return std::max(store_->base_pos(), x1 ? *x1 + 1 : 0);
    }
    // The pair of the attempt taken from the queue and not yet applied; nullopt: none.
    const std::optional<AttemptQueue::Pair>& open_attempt() const noexcept { return joiner_->running(); }
    // E-72: the claimed leaves, from the first leaf on, wait to be asked again after a switch by the journal (a joined
    // store, in its session or after a restart).
    bool reask_pending() const noexcept { return reask_pending_; }
    // 3.3a (2): the state rests on claims: no adopted state after a load failure, or the adopted state still
    // replayed to its L (no template, nothing relayed).
    bool rests_on_claims() const noexcept {
        if (joined_ != nullptr) return joined_->claims().rests_on_claims();
        return load_failed_;
    }
    // The node judges an own share by the rules now: its store took every write and its launch sign was not refused
    // (stopped), and its state does not rest on claims: there a share whose tip the adopted chain does not hold would
    // be deferred. A missing input is no "no": the share waits for it.
    bool can_judge_own() const noexcept { return !stopped() && !rests_on_claims(); }

    // ---- a node without a chain compares before it takes one (Joiner) ----
    // The caller names the server behind a link that passed HELLO: its address (empty: none known), whether that address
    // is on the owner's or the bootstrap list, and who dialled. A caller that names nobody (the KATs) compares nothing.
    void join_server(std::uint64_t peer, const std::string& addr, bool listed, bool dialled) {
        if (peers_.count(peer) == 0) return;
        joiner_->server_up(peer, addr, listed, dialled);
        if (comparing()) offer_servers();
    }
    // The server behind `peer` is the one at the listed address `addr`, which its own link does not show (a name, say): the
    // link is that server's. One that is listed already keeps its address.
    void join_server_is(std::uint64_t peer, const std::string& addr) {
        const JoinServers::Server* s = joiner_->servers().of(peer);
        if (s == nullptr || s->listed || s->member) return;
        const bool dialled = s->dialled;
        join_server(peer, addr, true, dialled);
    }
    // Each listed address was tried once.
    void join_listed_tried(bool all) {
        joiner_->listed_tried(all);
        if (comparing()) offer_servers();
    }
    // A step can begin the comparison (attempt_join does it too): true where this call began it.
    bool begin_comparison() {
        const bool begun = joiner_->servers().begun();
        if (joiner_->begin()) offer_servers();
        return !begun && joiner_->servers().begun();
    }
    // The comparison goes on: nothing of a server's chain is taken, a node without a chain gives no job (gate_holds), no
    // launch order counts. A node whose own chain rose meanwhile gives jobs on it beside the comparison.
    bool comparing() const { return joiner_->waits(); }
    Joiner::WaitState comparison() const { return joiner_->wait_state(); }

    // One step of the joiner, in two halves (C-10). attempt_join runs on the
    // join worker: the E-72 re-ask's FC_GETBUCKETS after a switch by the
    // journal (no bin below the first leaf), then the next queued (candidate, server) pair's attempt, with
    // the JoinLink waits; it reads A (the scope, A's profile in the step that
    // records L) and changes nothing of the node. apply_join runs on the owner
    // executor: the re-asked leaves rebound or the joiner path, the attempt's
    // outcome (the queue; an adoption or a replacement makes the attempt's
    // state the node's, written into the store in one batch). The links an
    // attempt uses stay alive to its end; a server that disconnected meanwhile
    // answers nothing and its pairs go when the attempt is applied.
    // While a node without a chain compares, a step is a turn of that comparison, or its end: then the best chain is
    // adopted (apply_join), weighed against a chain of the node's own if one rose meanwhile (Joiner::hand_over).
    // attempt: the queued pair's attempt runs (false: the re-ask only; P-40 not met).
    // proven: P-40 is not met but for a pair that this node's own comparison by headers proved: such a one alone.
    JoinAttempted attempt_join(bool attempt = true, bool proven = false) {
        JoinAttempted out;
        if (stopped()) return out;
        std::vector<std::shared_ptr<PathbJoinLink>> held;  // kept alive to the end of this call
        for (const auto& [peer, l] : links_) held.push_back(l);
        attempting_ = true;
        if (reask_pending_ && joined_store()) reask_fetch(out);
        if (attempt && !lacks_room()) {
            (void)begin_comparison();
            out.attempt = joiner_->attempt_next(proven);
        }
        attempting_ = false;
        for (const std::shared_ptr<PathbJoinLink>& l : held) l->reset();  // what an attempt received is its own
        for (const auto& [peer, l] : links_) l->reset();                  // a comparison asks links that came since, too
        for (const std::shared_ptr<PathbJoinLink>& l : parted_) l->reset();
        parted_.clear();
        return out;
    }
    JoinStep apply_join(JoinAttempted&& t) {
        JoinStep out;
        if (stopped()) {
            joiner_->drop_running();  // not applied: its pair is no longer open
            return out;
        }
        reask_apply(t, out);
        if (t.attempt) {
            out.report = joiner_->apply(std::move(*t.attempt));
            out.sw = joiner_->last_switch();
            // the link's one pair without a proof was not weighed, or took the chain over: the link may offer another one
            const AttemptReport& r = *out.report;
            if (r.end == AttemptEnd::Known || (r.end == AttemptEnd::OutOfScope && !r.by_work) || out.sw.adopted || out.sw.replaced) {
                if (const auto l = looks_.find(r.server); l != looks_.end() && l->second.unproven == r.candidate)
                    l->second.unproven.reset();
            } else if (r.by_work || out.sw.kept) {  // it was weighed: the own chain counts more
                if (const auto l = looks_.find(r.server); l != looks_.end()) l->second.counted(false);
            }
        }
        for (const std::uint64_t peer : left_) joiner_->disconnect(peer);  // re-queued pairs of a gone server
        left_.clear();
        own_vote_end();  // before the hand-over, which forgets that end; an adoption ends the wait
        if (joiner_->hand_over()) out.sw = joiner_->last_switch();
        if (out.sw.weighed.by != WeighedBy::None) switches_.weighed = out.sw.weighed.by;
        const bool ncu_before = not_caught_up_;
        if (out.sw.adopted || out.sw.replaced) out.switched = adopt(out, out.sw.compared);
        if (out.sw.compared) out.named = named_tips();
        out.adopt_caught_up = out.switched && ncu_before && !not_caught_up_;
        if (out.switched) {
            if (out.sw.replaced) {
                ++switches_.joiner_switches;
                switches_.joiner_lost += out.sw.lost - std::min(out.sw.lost, out.put_back);
            } else {
                ++switches_.joiner_adopted;
            }
            watch_own_carriers();
        }
        if (!comparing()) named_.clear();
        // the attempt ended where its candidate states the old epoch at a passed vote's activation position: does a node
        // below it wait? A comparison asks that at its end, where no chain was taken (at once with a chain of its own: above)
        if (!out.switched && !comparing()) {
            if (const std::optional<Joiner::VoteEnd> v = joiner_->take_vote_end())
                late_hold(v->at, v->h);
            else if (out.report && out.report->end == AttemptEnd::NotServed)
                late_hold(out.report->vote_at, out.report->vote_h);
        }
        // a completed attempt whose candidate rule (4) did not take: the node keeps its own chain, and a store not
        // caught up (K_NCU) is caught up (the store gets K_CAUGHT) once its drain is done (E-193; else the
        // caller's finish_kept); at the end of a comparison with a peer's tip not held here the catch-ups end it instead
        if (out.sw.kept && out.named.empty() && not_caught_up_) {
            ncu_due_ = NcuDue::Kept;
            out.caught_up = finish_kept();
        }
        out.comparing = comparing();
        if (out.comparing) out.pause_ms = joiner_->pause_ms();
        if (std::exchange(room_said_due_, false)) out.room = store_room_;
        return out;
    }
    // The change to another chain waits for free room (has_room), or its write failed; none: neither.
    const std::optional<StoreRoom>& store_room() const noexcept { return store_room_; }
    // It still waits. Read anew at each call: the wait ends with the room, and with the last chain that can be taken now (a
    // pair that waits for an input or a new offer cannot: a change it leads to finds the room short again, and waits then).
    bool lacks_room() {
        if (!store_room_ || store_room_->failed) return false;
        const std::optional<PathbKv::Room> r = kv_->room();
        if (r && r->free < store_room_->needs && (comparing() || joiner_->queue().ready() != 0)) {
            store_room_->free = r->free;
            return true;
        }
        store_room_.reset();
        return false;
    }
    // Both halves in one call (the KATs' single-threaded form).
    JoinStep run_join() { return apply_join(attempt_join()); }

    // ---- HELLO (E10) ----
    // After a refused launch sign it names the tree's root, not the chain that this node does not send: a name that
    // nobody serves holds back the launch order of the peers.
    PathbHello our_hello(std::uint64_t node_nonce, std::uint16_t listen_port) const {
        PathbHello h;
        h.network = static_cast<std::uint8_t>(cfg_.identity.network);
        h.chain_id = cfg_.identity.chain_id;
        h.pool_id = cfg_.identity.pool_id;
        h.node_nonce = node_nonce;
        h.listen_port = listen_port;
        const CarrierNode& b = sign_refused_ ? tree_->genesis() : tree_->best();
        const LaneView v = store_->view_at(b.id);
        // the rules list of the node's epoch_cur (the compiled table's; epoch 0: the network's list)
        PathbLaneRules rules = epoch0_lane_rules(cfg_.identity.network);
        for (const CompiledEpoch& c : table().compiled)
            if (c.epoch_no == b.rs.epoch_cur && c.rules) rules = *c.rules;
        h.tail = make_hello_tail(rules, b.cum_work, b.id, b.h, v.ok() ? v.leaf_count() : 0);
        h.trailer = hello_trailer(cfg_.rp, b.rs, b.pos + 1, table());
        return h;
    }

    // The caller (the relay node, S4w-bc) runs what follows an accepted HELLO:
    // headers first when the peer's HELLO tip is not held here, the pending re-offer.
    // `again`: the link's HELLO was accepted before. This one is judged as any, and the tail stays the first one's: a link
    // names one tip by its greeting, so its catch-up, its hand-over to the joiner and its pair keep that name. A look
    // (next_look) goes to a tip of its own, a share that the link sent later.
    HelloCheck on_hello(std::uint64_t peer, std::span<const std::uint8_t> frame, const PathbHello& ours,
                        bool again = false) {
        PathbHello theirs;
        const HelloCheck c = pathb_hello_receive(
                ours, frame,
                [this](const Hash32& tip) -> std::optional<std::uint64_t> {
                    // a best tip bound at this node: a carrier it placed (its own #9 matched); at a joined node never a
                    // claimed one (a prefix node, a span carrier at or below x1: its #9 not computed here)
                    const CarrierNode* n = tree_->find(tip);
                    if (n == nullptr) return std::nullopt;
                    if (claims_ != nullptr) {
                        const CarrierBodyV3* b = bodies_->get(tip);
                        const std::optional<Hash32> dg = b ? header_digest(header_of(*b)) : std::nullopt;
                        if (!dg || claims_->header_binding(tip, *dg) != Basis::Computed) return std::nullopt;
                    }
                    return n->H;
                },
                store_->b0(), cfg_.p.open_bins, &theirs);
        if (c.verdict == HelloVerdict::Accept && !(again && peers_.count(peer) != 0)) {
            const bool fresh = peers_.count(peer) == 0;
            peers_[peer] = theirs.tail;
            if (fresh) hf_round_.insert(peer);  // a new link: its next catch-up request is a round's first
            if (fresh) joiner_->release_waits(std::nullopt);  // a new Path B peer: the pairs waiting on a P_r are tried
            // the first catch-up round after the start opens at the first tail whose tip is not held here (the template
            // gate); the tail's best_cum_work is not read
            if (gate_applies() && first_round_ && !first_round_open_ && !holds_tip(theirs.tail.best_tip))
                first_round_open_ = true;
            begin_wait();
            if (transport_ != nullptr && links_.count(peer) == 0)
                links_[peer] = std::make_shared<PathbJoinLink>(peer, *transport_, cfg_.identity.chain_id, cfg_.p,
                                                               cfg_.buffers, frame_bytes_headers(), window_);
            // the candidates of a trigger: after a load failure (no A) every tail; with a joined A a tip it does not
            // hold (its fork may lie below what the node holds; the attempt's scope at the reply's L decides, 3.3a
            // (4), ruling 46 S4wa-1 (b)). An empty store at position 0 offers none: it catches up headers first
            // (ruling 39 P-S4w-6; the joiner path for a tip beyond what peers retain is S4w-bc's, with the prune step)
            // A pruned full node (no joined x1) offers none at HELLO: its catch-up's empty reply from its root offers
            // the peer's tip as a root-evidence pair. A restarted joined store (its x1 from its store) offers as a
            // joined node does.
            const bool after_failure = load_failed_ && joiner_->a() == nullptr;
            const bool unheld = tree_->find(theirs.tail.best_tip) == nullptr;
            const bool restarted_joined = joined_ == nullptr && !load_failed_ && tree_->genesis().pos > 0
                                          && own_chain_.joined_x1().has_value();
            if (theirs.tail.best_tip != cfg_.identity.pool_id
                && (after_failure || ((joined_ != nullptr || restarted_joined) && unheld))) {
                offer(theirs.tail.best_tip, peer, theirs.tail.best_cum_work);
                if (pair_lives(theirs.tail.best_tip, peer)) looks_[peer].unproven = theirs.tail.best_tip;
            }
        }
        return c;
    }
    bool has_pathb_peer() const noexcept { return !peers_.empty(); }
    // A HELLO tip this node holds: position 0 (the pool identity) or a carrier placed in its tree. The catch-up
    // trigger, its done test and the template gate read this, never a tail's best_cum_work.
    bool holds_tip(const Hash32& tip) const { return tip == cfg_.identity.pool_id || tree_->find(tip) != nullptr; }

    // ---- the relay node's glue (pathb_relay_node.hpp) ----
    // The caller's headers-first catch-up to `peer` got a reply with no header to a request from position 0 (the peer
    // serves none of this node's chain), or (a store not caught up, the caller's test) a catch-up step stayed deferred
    // on a P_r past its context's time. The peer's HELLO tip becomes a join candidate with that peer as its server (no
    // load failure, no adopted state, not poisoned; K_NCU not read) when the tip is not position 0 and not held here;
    // one pair per (tip, server) (P-52); rule (4) of the attempt decides whether it replaces the node's own chain.
    // True: the pair was queued. `root_evidence`: a root-evidence pair (a pruned full node; its attempt checks E-78's
    // condition at a fork at or above its root and below its base); a marked offer marks the pair if queued.
    bool offer_empty_store_tip(std::uint64_t peer, bool root_evidence = false) {
        if (stopped() || load_failed_ || joined_ != nullptr) return false;
        const auto it = peers_.find(peer);
        if (it == peers_.end()) return false;
        const HelloTail& t = it->second;
        if (holds_tip(t.best_tip)) return false;
        const std::size_t before = joiner_->queue().size();
        offer(t.best_tip, peer, t.best_cum_work, root_evidence);
        if (joiner_->queue().size() <= before) return false;
        looks_[peer].unproven = t.best_tip;
        return true;
    }
    // A full node that pruned: its tree's root above position 0, no joined x1 (a restarted joined store has one).
    bool pruned_full_node() const {
        return joined_ == nullptr && !load_failed_ && tree_->genesis().pos > 0 && !own_chain_.joined_x1();
    }
    // The peer's HELLO tip (none: no HELLO from it).
    std::optional<Hash32> hello_tip(std::uint64_t peer) const {
        const auto it = peers_.find(peer);
        if (it == peers_.end()) return std::nullopt;
        return it->second.best_tip;
    }
    // P-52: the (tip, server) pair lives: queued, or the open attempt's (taken from the queue, not yet applied). The
    // caller's hand-over to the joiner is recorded, and holds, only while its pair lives (E-193).
    bool pair_lives(const Hash32& tip, std::uint64_t server) const {
        for (const AttemptQueue::Pair& q : joiner_->queue().pairs())
            if (q.candidate == tip && q.server == server) return true;
        const std::optional<AttemptQueue::Pair>& r = open_attempt();
        return r && r->candidate == tip && r->server == server;
    }
    // An attempt open with a server that left: K_NCU's end is not evaluated before the attempt's own end (E-193).
    bool attempt_server_gone() const {
        const std::optional<AttemptQueue::Pair>& r = open_attempt();
        return r && peers_.count(r->server) == 0;
    }
    // The best tip is the first position: the node holds no chain of this pool yet.
    bool at_first_position() const { return tree_->best().pos == 0; }
    // Caught up (node policy; the state's end is K_NCU's end in these comments, its record K_CAUGHT): a store without
    // K_CAUGHT is not caught up until the node's own carrier extends the first position, every catch-up the caller
    // started from a HELLO ended (its tip held, or its reply's own decision), a join adopts, or a join attempt
    // completes and rule (4) keeps the node's chain; each but the first also waits until the best tip is above the
    // first position and, while that tip is too old for work at the current Monero height, until the node holds no frame
    // it received and has not judged and no parked frame whose parent it holds, or has waited its time for them (E-193:
    // drain_done).
    bool caught_up() const noexcept { return !not_caught_up_; }
    // The first catch-up round after the start is in flight (the template gate's first clause).
    bool first_round_open() const noexcept { return first_round_open_; }
    // The caller's catch-ups ended, or an adoption's drain is done: the store gets K_CAUGHT (one batch). Nothing at the
    // first position.
    void note_caught_up() {
        if (at_first_position() || (!not_caught_up_ && ncu_due_ == NcuDue::None)) return;
        end_not_caught_up();
        if (kv_ == nullptr || poisoned_) return;
        LaneBatch b;
        put_caught_up(b);
        if (!commit_lane_batch(*kv_, b)) poison(tree_->best().id);
    }
    // The node holds no frame it received and has not judged (the caller's inbound frames, the released carriers not
    // run yet, a RandomX failure's re-run) and no parked frame whose parent it holds.
    bool nothing_in_hand() const {
        if (!release_q_.empty() || !rx_failed_.empty()) return false;
        for (const auto& [parent, peers] : deferred_.waiting_parents())
            if (const CarrierNode* pn = tree_->find(parent); pn != nullptr && pn->verified) return false;
        return !inbound_idle_ || inbound_idle_();
    }
    // E-193's second half: no wait for frames in hand (hand_waits), and the best tip above the first position. A due end
    // of a catch-up at the first position stays due: the caller tries it again after each judged frame, so that the
    // first carrier of the pool's chain a waiting node receives ends it.
    // While the node compares its servers' chains no catch-up ends: a chain of its own that rose meanwhile is not taken yet.
    bool drain_done() const { return !at_first_position() && !comparing() && !hand_waits(); }
    // The caller's inbound frames: true when it holds none it received and has not given to the node (unset: none).
    void set_inbound_idle(std::function<bool()> f) { inbound_idle_ = std::move(f); }
    // The caller's catch-ups: one not ended toward a tip this node does not hold (the template gate's claim case).
    void set_catchup_claim(std::function<bool()> f) { catchup_claim_ = std::move(f); }
    // The template gate's final state (the KATs).
    bool gate_held() const { return gate_holds(); }
    // Above the first position no job is given now, for want of a peer or by the template gate (make_template's
    // NoPathbPeer and CatchingUp).
    bool gate_shut() const { return !at_first_position() && ((not_caught_up_ && peers_.empty()) || gate_holds()); }
    // A completed join attempt that rule (4) did not take at a store not caught up, or an adoption (its batch cleared
    // the store): the store gets K_CAUGHT when the drain is done (finish_kept, finish_adopted).
    bool kept_due() const noexcept { return ncu_due_ == NcuDue::Kept && not_caught_up_; }
    bool adopt_due() const noexcept { return ncu_due_ == NcuDue::Adopted; }
    bool finish_kept() {
        if (!kept_due() || !drain_done()) return false;
        note_caught_up();
        return true;
    }
    // True: a store not caught up is caught up now. A node caught up before its adoption only gets its mark again.
    bool finish_adopted() {
        if (!adopt_due() || !drain_done()) return false;
        const bool ends = not_caught_up_;
        note_caught_up();
        return ends;
    }
    // Not caught up, templates built: the gate open (gate_holds) with a HELLO tail's tip not held here (the caller logs
    // it). Not at the first position: there a tip not held builds no template.
    bool unverified_claims() const {
        if (at_first_position() || !gate_applies() || gate_holds()) return false;
        for (const auto& [peer, t] : peers_)
            if (!holds_tip(t.best_tip)) return true;
        return false;
    }
    // The P_r ids queued join pairs wait on (a NotServed on an unresolved P_r), and their release: the id resolved,
    // or (nullopt) every id.
    std::vector<std::pair<Missing, Hash32>> join_waits() const { return joiner_->queue().waits(); }
    std::size_t release_join_waits(const std::optional<Hash32>& id, const std::optional<Missing>& cause = std::nullopt) {
        return joiner_->release_waits(id, cause);
    }
    // The join pairs asleep behind a chain under rules that this program has not, asked again where that can change something.
    void wake_join_pairs() { joiner_->wake_sleepers(); }

    // ---- the node's own shares: its miners' and its CPU miner's ----
    // What is remembered of each while its bin is open: the bin, the sequence of its job's carried list, the caller's
    // tag (the miner's connection), and whether it counts now: placed on this node's chain or pending for it (one that
    // waits for an input does not yet). In memory: a restart forgets it.
    struct OwnNote {
        std::uint64_t h = 0;
        std::uint64_t carried_seq = 0;
        std::uint64_t tag = 0;
        bool counts = false;
    };
    std::optional<OwnNote> own_note(const Hash32& id) const {
        const auto it = own_ids_.find(id);
        return it == own_ids_.end() ? std::nullopt : std::optional<OwnNote>(it->second);
    }
    // An own share whose end came after its submit: `why` it does not count; empty: it counts now.
    struct OwnEnd {
        Hash32 id{};
        std::uint64_t tag = 0;
        std::string why;
    };
    std::vector<OwnEnd> take_own_ends() { return std::exchange(own_ends_, {}); }
    void own_ended(const Hash32& id, const std::string& why) {
        const auto it = own_ids_.find(id);
        if (it == own_ids_.end()) return;  // not an own share, or its end is known
        own_ends_.push_back(OwnEnd{id, it->second.tag, why});
        if (why.empty())
            it->second.counts = true;
        else
            own_ids_.erase(it);
    }
    // A share that is this node's own, from before its judgement: one that waited when the node stopped last, before the first
    // link comes up, or one that the node could not judge. A peer's copy that comes first is this node's own then.
    void note_own(const Hash32& id, std::uint64_t h, std::uint64_t tag = 0) {
        if (own_ids_.try_emplace(id, OwnNote{h, 0, tag}).second) own_bins_[h].push_back(id);
    }
    void own_counts(const Hash32& id, bool now) {
        if (const auto it = own_ids_.find(id); it != own_ids_.end()) it->second.counts = now;
    }
    static constexpr const char* kOwnSealed = "its block height is closed in the pool's chain";
    // Why the node cannot judge an own share now, from its own flags.
    const char* cannot_judge() const noexcept {
        if (poisoned_) return "this node's data is broken";
        if (sign_refused_) return "this node stops";
        if (rests_on_claims()) return "this node is still taking over the pool's chain";
        return "this node could not judge it";
    }
    // Why an own share with this result does not count; empty: it counts (placed, pending, or a copy of one that does),
    // or it waits (Parked).
    std::string own_refusal(const NodeEventResult& r) const {
        if (r.action == NodeAction::NodeInternal) return cannot_judge();
        if (r.action != NodeAction::Verdict || r.admit.verdict == AdmitVerdict::Duplicate) return {};
        if (r.admit.row == RowId::R20) return "too old for its place in the pool's chain";
        if (r.admit.row == RowId::R21) return kOwnSealed;
        return "refused by the pool's rules (row R" + std::to_string(static_cast<int>(r.admit.row)) + ")";
    }
    // The own carriers that wait in the deferred store.
    std::size_t own_deferred() const noexcept { return own_deferred_.size(); }
    // The receipts a switch could not put back because their Monero parent is not held: for the caller's receipt park. Each
    // with the origin bin it had on the branch the node left (0: not known).
    struct Unheld {
        ReceiptBodyV3 body;
        std::uint64_t h = 0;
    };
    std::vector<Unheld> take_unheld() { return std::exchange(unheld_out_, {}); }
    // This node's own shares that wait here for a place on the pool's chain, each with its origin bin: the pending ones, the
    // carriers in the deferred store, and what a switch put out and the caller has not taken yet (take_unheld).
    std::vector<Unheld> own_unplaced() const {
        std::vector<Unheld> out;
        for (const PendingReceipt* r : pending_.all())
            if (r->own) out.push_back(Unheld{r->body, r->h});
        for (const Hash32& d : own_deferred_.digests()) {
            const ParkedFrame& f = *own_deferred_.get(d);
            const std::optional<OwnNote> n = own_note(f.id);
            CarrierBodyV3 c;
            if (n && decode_carrier_body_v3(f.frame.data() + kFrameHeaderBytes, f.frame.size() - kFrameHeaderBytes,
                                            CarrierLimits{cfg_.buffers.receipt, cfg_.p.r_max}, c) == WireError::None)
                out.push_back(Unheld{c.own, n->h});
        }
        for (const Unheld& u : unheld_out_)
            if (const std::optional<OwnNote> n = own_note(receipt_id(u.body))) out.push_back(Unheld{u.body, n->h});
        return out;
    }

    // A frame this node parked, by its digest, taken out of the deferred store to be run again; nullopt: not held.
    std::optional<ParkedFrame> take_parked(const Hash32& digest) {
        if (stopped()) return std::nullopt;
        if (std::optional<ParkedFrame> f = deferred_.take(*tree_, digest)) return f;
        return own_deferred_.take(*tree_, digest);
    }
    // The causes of a DEFER that name a Monero input.
    static bool monero_input(Missing m) {
        return m == Missing::MoneroBlock || m == Missing::MissingBlock || m == Missing::MissingWeights || m == Missing::Seed;
    }
    // The relay's re-run gate (node-local; no verdict reads it): the Monero input a DEFER names is held now:
    // MoneroBlock its P_r resolved, Seed its seed, MissingBlock the block, MissingWeights its weight inputs.
    bool monero_input_held(Missing m, const Hash32& id) const {
        switch (m) {
            case Missing::MoneroBlock: return io_.resolve_pr && io_.resolve_pr(id).status == PrInfo::Status::Held;
            case Missing::Seed: return io_.seed_of && io_.seed_of(id).has_value();
            case Missing::MissingBlock: return io_.monero != nullptr && io_.monero->block(id).has_value();
            case Missing::MissingWeights: return io_.monero != nullptr && io_.monero->weights_at(id).has_value();
            default: return false;
        }
    }
    // The follower holds the Monero block (with or without its weights).
    bool monero_block_held(const Hash32& id) const { return io_.monero != nullptr && io_.monero->block(id).has_value(); }
    // A Monero input that is not held (monero_input_held) can come from a peer that has its block. Not so the weights or
    // the seed of a block that is held: only the node's own Monero view records those.
    bool peer_gives(const MoneroInput& n) const {
        return n.id != Hash32{} &&
               !((n.cause == Missing::MissingWeights || n.cause == Missing::Seed) && monero_block_held(n.id));
    }
    // An object's origin height h = height(P_r) + 1 by its own P_r held with or without its weights (the seal sweep of
    // parked objects); nullopt: P_r not held.
    std::optional<std::uint64_t> held_origin(const Hash32& p_r) const {
        const PrInfo pr = io_.resolve_pr ? io_.resolve_pr(p_r) : PrInfo{};
        if (pr.status == PrInfo::Status::Held) return pr.height + 1;
        if (io_.monero != nullptr)
            if (const std::optional<BranchBlock> b = io_.monero->block(p_r)) return b->height + 1;
        return std::nullopt;
    }
    // The deferred store holds a frame of this digest; its cap (J_0).
    bool parked_held(const Hash32& digest) const { return deferred_.holds(digest) || own_deferred_.holds(digest); }
    // KATs: the source recorded with a parked frame (none: not parked).
    std::optional<std::uint64_t> parked_src(const Hash32& digest) const {
        const ParkedFrame* f = deferred_.get(digest);
        return f != nullptr ? std::optional<std::uint64_t>(f->src) : std::nullopt;
    }
    std::uint64_t deferred_cap() const noexcept { return deferred_.cap(); }
    // The digests of every frame of others the deferred store holds (the seal sweep of parked frames).
    std::vector<Hash32> parked_digests() const { return deferred_.digests(); }
    // The FC_GETCARRIER(parent) asks of ParentUnknown DEFERs sent since the start.
    std::uint64_t parent_asks() const noexcept { return parent_asks_; }
    // ... of them sent by reask_parents.
    std::uint64_t parent_reasks() const noexcept { return parent_reasks_; }
    // The latest time given to tick or on_headers (s); the ids the header pages asked, not placed yet.
    std::uint64_t clock_now_s() const noexcept { return clock_s_; }
    std::size_t bodies_asked_count() const noexcept { return bodies_asked_.size(); }
    // The relay's maintenance tick, after tick(now_s): the lowest frame of a parked chain (its parent neither held nor
    // parked) has FC_GETCARRIER(parent) sent while that parent is missing, once it was not asked within P-53 (an ask
    // lost or not served, an ancestor the deferred store evicted), whether or not the best tip moves, while headers first
    // is not live (headers_first_live); at most one ask
    // per parent id per P-53, none for a parent the header path asked within P-53. The first ask goes to the sender of
    // the chain's oldest frame while it is connected, else to another connected Path B peer (one that sent frames of that
    // chain first); each repeat goes to the next connected peer in turn. `room(peer)`: the asks that peer may take now
    // (the relay's asked-carrier record per peer); a peer without room is passed over, and with none left the ask waits
    // for a later pass. Bound: at most P-47 asks per P-53 per node (the waiting keys; about 105 per second at the
    // defaults), each a one-id FC_GETCARRIER to one peer.
    void reask_parents(const std::function<std::size_t(std::uint64_t peer)>& room = nullptr) {
        if (stopped() || deferred_.waiting_keys() == 0 || headers_first_live()) return;
        const std::set<Hash32> parked = deferred_.ids();
        std::set<Hash32> missing;
        for (const auto& [parent, senders] : deferred_.waiting_parents()) {
            if (tree_->find(parent) != nullptr || tree_->is_waiting(parent) || parked.count(parent) != 0) continue;
            missing.insert(parent);
            if (const auto a = parent_asked_.find(parent);
                a != parent_asked_.end() && clock_s_ < a->second + cfg_.abandon_timeout_s)
                continue;
            if (const auto b = bodies_asked_.find(parent);
                b != bodies_asked_.end() && clock_s_ < b->second + cfg_.abandon_timeout_s)
                continue;  // asked by a header page within P-53
            const std::optional<std::uint64_t> to = reask_target(parent, senders, room);
            if (!to) continue;
            parent_asked_[parent] = clock_s_;
            GetCarrier q;
            q.chain_id = cfg_.identity.chain_id;
            q.ids = {parent};
            q.want_bodies = true;
            ++parent_asks_;
            ++parent_reasks_;
            send(*to, *encode_fc_getcarrier(q, cfg_.p));
        }
        for (auto it = reask_round_.begin(); it != reask_round_.end();)  // the rounds of parents no longer missing go
            it = missing.count(it->first) == 0 ? reask_round_.erase(it) : std::next(it);
    }
    // A parked carrier frame's own P_r (its own receipt's), by digest; nullopt: no such frame held.
    std::optional<Hash32> parked_own_pr(const Hash32& digest) const {
        const ParkedFrame* f = deferred_.get(digest);
        if (f == nullptr || f->frame.size() <= kFrameHeaderBytes) return std::nullopt;
        CarrierBodyV3 c;
        if (decode_carrier_body_v3(f->frame.data() + kFrameHeaderBytes, f->frame.size() - kFrameHeaderBytes,
                                   CarrierLimits{cfg_.buffers.receipt, cfg_.p.r_max}, c) != WireError::None)
            return std::nullopt;
        return c.own.blob.prev_id;
    }
    // Called between the replay steps of a join attempt (on the join worker).
    void set_join_step(std::function<void()> f) {
        if (!f) {
            joiner_->set_on_step({});
            return;
        }
        joiner_->set_on_step([f = std::move(f)](JoinedState&, std::uint64_t) { f(); });
    }
    // A parked frame's walked headers or bodies are asked of `peer` at most once while that peer holds its variants.
    bool may_ask(const Hash32& digest, std::uint64_t peer) {
        return own_deferred_.holds(digest) ? own_deferred_.may_ask(digest, peer) : deferred_.may_ask(digest, peer);
    }
    // The parked frames marked for a re-walk (data they walked arrived), taken out of the deferred store.
    // The released carriers whose admission failed with a RandomX failure (drain_released): the caller runs them
    // again.
    std::vector<ParkedFrame> take_rx_failed() {
        rx_failed_nk_.clear();
        return std::exchange(rx_failed_, {});
    }
    // ... each with the seed not keyed when that was the failure.
    std::vector<std::pair<ParkedFrame, std::optional<Hash32>>> take_rx_failed_seeded() {
        std::vector<std::pair<ParkedFrame, std::optional<Hash32>>> out;
        for (std::size_t i = 0; i < rx_failed_.size(); ++i)
            out.emplace_back(std::move(rx_failed_[i]), i < rx_failed_nk_.size() ? rx_failed_nk_[i] : std::nullopt);
        rx_failed_.clear();
        rx_failed_nk_.clear();
        return out;
    }
    // The unsolicited released carriers placed by a drain (their first placement): the sender and the objects to
    // count in P-15 (the carrier and its carried bodies not pending here).
    struct PlacedRelease {
        std::uint64_t peer = 0;
        std::uint64_t objects = 0;
    };
    std::vector<PlacedRelease> take_placed_released() { return std::exchange(placed_released_, {}); }
    // The outcomes of the carriers the node placed on its own, since the last call: the released carriers a drain ran
    // (drain_released; at most the release queue's length per drain) and the walked carriers a bind placed
    // (bind_walked_branch; at most the walked ids). The sender, the action, the row and verdict, the omissions and the
    // switch counts, for the relay's accounting of a received frame (the verdict by row, the omission log, the switch
    // line), and the strike tokens and the frame's id, for the relay's tokens and bans of a received frame.
    struct DrainedResult {
        std::uint64_t peer = 0;
        NodeAction action = NodeAction::None;
        RowId row = RowId::None;
        AdmitVerdict verdict = AdmitVerdict::Defer;
        std::uint64_t omitted = 0;
        std::uint64_t repended = 0;
        std::uint64_t lost = 0;
        std::uint32_t strike = 0;  // a STRIKE: its tokens
        Hash32 id{};               // the frame's id (a STRIKE or BAN line names it)
        Hash32 object{};  // a STRIKE or REFUSE: the id of the body it names (logs only)
        std::uint64_t src = 0;  // the sender's source key recorded with the frame (0: none recorded)
        std::uint64_t no_body = 0;
        std::vector<Hash32> gap{};  // NodeEventResult::gap, gap_h
        std::uint64_t gap_h = 0;
        // A released carrier that waits again: its cause, and the digest it stands under in the deferred store. The caller
        // may take it out in the hold in which it takes this result, and run it as a frame of its sender.
        std::optional<Missing> cause{};
        Hash32 digest{};
    };
    std::vector<DrainedResult> take_drained() { return std::exchange(drained_, {}); }
    // The receipts the switches by the journal and the adoptions put back into the pending set, in that order, since the last
    // call: the caller relays them as FB_RECEIPTS v3 (a receipt no longer pending then is skipped there).
    std::vector<Hash32> take_repended() { return std::exchange(repended_out_, {}); }
    std::vector<ParkedFrame> take_rewalk_frames() {
        std::vector<ParkedFrame> out;
        if (stopped()) return out;
        for (DeferredCarriers* s : {&deferred_, &own_deferred_})
            for (const Hash32& d : s->take_rewalks())
                if (std::optional<ParkedFrame> f = s->take(*tree_, d)) out.push_back(std::move(*f));
        return out;
    }
    // FC_CARRIER from `peer` in reply to this node's FC_GETCARRIER (want_bodies 1) for a walked carrier: its carried
    // bodies as that peer's body set of the carrier. False: the frame does not decode.
    bool on_body_set(std::uint64_t peer, std::span<const std::uint8_t> frame) {
        if (stopped() || !check_fc_carrier(frame, cfg_.identity.chain_id, cfg_.buffers).ok()) return false;
        CarrierBodyV3 c;
        if (decode_carrier_body_v3(frame.data() + kFrameHeaderBytes, frame.size() - kFrameHeaderBytes,
                                   CarrierLimits{cfg_.buffers.receipt, cfg_.p.r_max}, c)
            != WireError::None)
            return false;
        const Hash32 id = receipt_id(c.own);
        const IndexAdd a = headers_->add_body_set(peer, id, c.carried, header_digest(header_of(c)));
        if (a == IndexAdd::Added || a == IndexAdd::Replaced) touch_deferred({id});
        return true;
    }
    // The walked branch a TipBodies DEFER names, fork upward: every held variant whose claimed parent is placed runs
    // bind_header; a Match binds it, a computed Mismatch refutes it (its servers BANned or
    // struck); a bound carrier with a body set (none needed when it carries nothing) is admitted in the role Closure
    // and placed through this node's placement (the store batch, a switch, the waiting carriers released).
    // A carrier whose fork has left the view horizon since the walk was asked is left out: it is bound and not placed.
    struct WalkBind {
        std::vector<Hash32> placed;
        std::vector<std::uint64_t> banned;
        std::vector<std::string> banned_why;  // one per entry of banned
        std::vector<std::uint64_t> struck;
        std::vector<Hash32> need_bodies;  // bound, carrying bodies, no body set held
        bool rx_failed = false;           // a Closure admission failed with RandomxFailure: the walk stopped there
        std::optional<Hash32> rx_not_keyed;  // ... on a seed not keyed: the seed
    };
    WalkBind bind_walked_branch(const std::vector<Hash32>& ids) {
        WalkBind out;
        if (stopped()) return out;
        for (bool progress = true; progress && !stopped() && !out.rx_failed;) {
            progress = false;
            out.need_bodies.clear();
            for (const Hash32& id : ids) {
                if (out.rx_failed) break;
                if (tree_->find(id) != nullptr) continue;
                if (!headers_->bound_digest(id)) {
                    std::vector<Hash32> digests;
                    for (const HeaderVariant* y : headers_->variants(id)) digests.push_back(y->digest);
                    for (const Hash32& dg : digests) {
                        const HeaderVariant* y = headers_->variant(id, dg);
                        if (y == nullptr || y->bound || tree_->find(y->header.own.side.tip) == nullptr) continue;
                        const HeaderBindResult hb = bind_header(env(), *y);
                        if (hb.bind == HeaderBind::Match) {
                            headers_->bind(id, dg);
                            progress = true;
                            break;
                        }
                        if (hb.bind == HeaderBind::Mismatch) {
                            std::vector<std::uint64_t>& to = hb.word == AdmitVerdict::Ban ? out.banned : out.struck;
                            to.insert(to.end(), y->peers.begin(), y->peers.end());
                            if (hb.word == AdmitVerdict::Ban)
                                out.banned_why.resize(out.banned.size(), "walked header " + hex32(id).substr(0, 16) +
                                                                                 ": bind mismatch at row R" +
                                                                                 std::to_string(static_cast<int>(hb.row)));
                            headers_->refute(id, dg);
                            progress = true;
                        }
                    }
                }
                const std::optional<Hash32> bd = headers_->bound_digest(id);
                if (!bd) continue;
                const HeaderVariant* y = headers_->variant(id, *bd);
                if (y == nullptr || tree_->find(y->header.own.side.tip) == nullptr) continue;
                std::vector<std::vector<ReceiptBodyV3>> sets;
                std::vector<std::uint64_t> servers;
                for (const BodySet* bs : headers_->body_sets(id)) {
                    sets.push_back(bs->bodies);
                    servers.push_back(bs->peer);
                }
                if (y->header.n_carried == 0 && sets.empty()) {  // carries nothing: no body set (its header's server)
                    sets.emplace_back();
                    servers.push_back(y->peers.empty() ? kOwnPeer : *y->peers.begin());
                }
                if (sets.empty()) out.need_bodies.push_back(id);
                const ReceiptBodyV3 own = y->header.own;
                for (std::size_t k = 0; k < sets.size(); ++k) {
                    CarrierBodyV3 c;
                    c.own = own;
                    c.carried = sets[k];
                    const std::optional<std::vector<std::uint8_t>> frame = encode_fc_carrier(cfg_.identity.chain_id, c, cfg_.p.r_max);
                    if (!frame) continue;
                    AdmitResult r;
                    try {
                        r = admit_frame_from(env(), servers[k], *frame, CarrierRole::Closure);
                    } catch (const RandomxFailure& e) {  // node-internal: the walk stops; what it found so far stays
                        out.rx_failed = true;
                        if (const auto* nk = dynamic_cast<const RandomxNotKeyed*>(&e)) out.rx_not_keyed = nk->seed;
                        break;
                    }
                    if (r.verdict == AdmitVerdict::AdmitCarrier) {
                        // The walk was asked at an earlier tip, and a placing of this loop can move the tip too: a fork below
                        // the view horizon now has no place in the store (BinStore::add_carrier: Deep). The carrier is left
                        // out, the next id goes on; the frame that asked stays parked and is judged again on its own.
                        const LaneView pv = store_->view_at(r.announce.parent);
                        if (!pv.ok() || !store_->fork_in_view(pv.fork_pos())) break;
                        const NodeEventResult sr = settle_carrier(servers[k], *frame, r, false);
                        drained_.push_back(DrainedResult{servers[k], sr.action, sr.admit.row, sr.admit.verdict, sr.omitted,
                                                         sr.repended, sr.lost, sr.admit.strike, id, Hash32{}, 0, sr.no_body});
                        if (tree_->find(id) != nullptr) {
                            out.placed.push_back(id);
                            progress = true;
                        }
                        break;
                    }
                    if (!sets[k].empty() && (r.verdict == AdmitVerdict::Ban || r.verdict == AdmitVerdict::Strike)) {
                        (r.verdict == AdmitVerdict::Ban ? out.banned : out.struck).push_back(servers[k]);
                        if (r.verdict == AdmitVerdict::Ban)
                            out.banned_why.resize(out.banned.size(), "walked carrier " + hex32(id).substr(0, 16) +
                                                                             ": body set refuted at row R" +
                                                                             std::to_string(static_cast<int>(r.row)));
                        headers_->drop_body_set(servers[k], id);
                        progress = true;
                        break;
                    }
                }
            }
        }
        if (!out.placed.empty()) drain_released();
        return out;
    }

    void disconnect(std::uint64_t peer) {
        peers_.erase(peer);
        hf_round_.erase(peer);
        if (hp_win_ && hp_win_peer_ == peer) hp_win_.reset();  // its verified headers released below
        hp_body_.erase(peer);
        headers_->release_peer(peer);
        deferred_.forget_peer(peer);
        header_req_.erase(peer);
        drop_comparison(peer);
        looks_.erase(peer);
        moved_to_.erase(peer);
        named_.erase(peer);
        timers_.done(Req{peer, ReqKind::Headers, Hash32{}});
        for (auto it = assemblies_.begin(); it != assemblies_.end();) {
            if (it->first.first == peer) {
                timers_.done(Req{peer, ReqKind::Buckets, it->first.second});
                it = assemblies_.erase(it);
            } else {
                ++it;
            }
        }
        window_.forget(peer);
        budget_.forget(peer);
        hold_.close(peer);  // one hold per connection
        hold_conns_.erase(peer);
        joiner_->disconnect(peer);  // the peer's P-52 pairs
        own_deferred_.forget_peer(peer);
        if (const auto it = links_.find(peer); it != links_.end()) {
            it->second->close();  // an attempt or a re-ask using it holds it to its end; its requests have no reply
            if (attempting_) parted_.push_back(it->second);
            links_.erase(it);
        }
        if (attempting_) left_.insert(peer);  // its pairs dropped again once the attempt is applied
        for (auto* keys : {&closed_, &abandoned_})
            for (auto it = keys->begin(); it != keys->end();) {
                if (it->first.first == peer)
                    it = keys->erase(it);
                else
                    ++it;
            }
    }

    // ---- FC_CARRIER (E7) ----
    using Arrival = PathbArrival;
    // The cheap rows and RandomX (on the verify workers), then the placement.
    struct CarrierTicket {
        std::uint64_t peer = 0;
        std::vector<std::uint8_t> frame;
        AdmitResult admit;
        std::uint64_t generation = 0;
        bool relayed = true;
        bool solicited = false;  // a reply to this node's own request (kept if it parks)
        Arrival arrival;         // its arrival (the template gate's delivery clock)
        std::uint64_t src = 0;   // the sender's source key recorded at its enqueue (0: none; kept if it parks)
        std::uint8_t key_fails = 0;  // the job's count of tip events with its seed's keying failed (kept if it parks)
    };

    CarrierTicket begin_carrier(std::uint64_t peer, std::span<const std::uint8_t> frame, bool relayed = true,
                                bool solicited = false, Arrival arrival = {}, std::uint64_t src = 0,
                                std::uint8_t key_fails = 0) {
        CarrierTicket t;
        t.peer = peer;
        t.src = src;
        t.key_fails = key_fails;
        t.solicited = solicited;
        t.relayed = relayed;
        t.arrival = arrival;
        t.generation = generation_;
        if (stopped()) return t;  // the latch: nothing judged after the poison, or after a sign refused
        t.frame.assign(frame.begin(), frame.end());
        const FrameDecode fh = check_fc_carrier(frame, cfg_.identity.chain_id, cfg_.buffers);
        if (!fh.ok()) {
            t.admit = admit_detail::verdict(fh.error == FrameWireError::OverBuffer ? AdmitVerdict::Drop : AdmitVerdict::Strike,
                                            fh.error == FrameWireError::OverBuffer ? RowId::R1 : RowId::R2);
            return t;
        }
        t.admit = admit_frame_from(env(), peer, frame, CarrierRole::Frame);
        return t;
    }

    // KATs only (no production caller): the next complete_carrier, whoever calls it, throws RandomxNotKeyed(seed)
    // before any work. One-shot: cleared when it fires (it fires by throwing). Armed by a KAT under the node lock.
    void test_fail_next_complete(const Hash32& seed) { test_fail_next_complete_ = seed; }

    // The placement on the owner executor: when the best chain changed since
    // the ticket's admission, its cheap rows run again (RandomX from the memo);
    // a carrier found held then is looked up again (an adoption may drop it).
    NodeEventResult complete_carrier(CarrierTicket t) {
        if (test_fail_next_complete_) {  // test_fail_next_complete: cleared as it fires
            const Hash32 seed = *test_fail_next_complete_;
            test_fail_next_complete_.reset();
            throw RandomxNotKeyed("RandomX computed no hash: the seed is not keyed (test_fail_next_complete)", seed);
        }
        if (stopped()) return node_internal();
        note_body_arrival(t);
        if (t.generation != generation_ && (admitted(t.admit) || held_answer(t.admit)))
            t.admit = admit_frame_from(env(), t.peer, t.frame, CarrierRole::Frame);
        NodeEventResult out = settle_carrier(t.peer, t.frame, t.admit, t.relayed, t.solicited, t.src, t.key_fails);
        if (t.arrival.stamped && !t.solicited) note_sent(t, out.action == NodeAction::Parked);
        if (names_object(out.admit.verdict)) {  // the body the verdict names (logs only)
            CarrierBodyV3 c;
            if (out.admit.id != Hash32{})
                out.object = out.admit.id;
            else if (t.frame.size() > kFrameHeaderBytes
                     && decode_carrier_body_v3(t.frame.data() + kFrameHeaderBytes, t.frame.size() - kFrameHeaderBytes,
                                               CarrierLimits{cfg_.buffers.receipt, cfg_.p.r_max}, c)
                                == WireError::None)
                out.object = out.admit.body == 0 ? receipt_id(c.own)
                             : out.admit.body <= c.carried.size() ? receipt_id(c.carried[out.admit.body - 1])
                                                                  : Hash32{};
        }
        return out;
    }
    static bool names_object(AdmitVerdict v) noexcept {
        return v == AdmitVerdict::Strike || v == AdmitVerdict::Refuse || v == AdmitVerdict::Ban;
    }

    NodeEventResult on_carrier(std::uint64_t peer, std::span<const std::uint8_t> frame) {
        return complete_carrier(begin_carrier(peer, frame));
    }

    // ---- FB_RECEIPTS (E8) ----
    std::vector<NodeEventResult> on_receipts(std::uint64_t peer, std::span<const std::uint8_t> frame) {
        std::vector<NodeEventResult> out;
        if (stopped()) {
            out.push_back(node_internal());
            return out;
        }
        ReceiptsFrame rf;
        const FrameDecode d = decode_fb_receipts(frame, cfg_.identity.chain_id, cfg_.buffers, cfg_.p, rf);
        if (!d.ok()) {
            NodeEventResult r;
            r.action = NodeAction::Verdict;
            r.admit = admit_detail::verdict(d.error == FrameWireError::OverBuffer ? AdmitVerdict::Drop : AdmitVerdict::Strike,
                                            RowId::R14);
            out.push_back(r);
            return out;
        }
        for (const std::vector<std::uint8_t>& body : rf.bodies) out.push_back(on_receipt_body(peer, body));
        return out;
    }

    // ---- HOLD (E13) ----
    struct HoldState {
        bool hold = false;
        std::uint16_t epoch_cur = 0;
        std::uint64_t h_hold = 0;
        std::uint64_t x = 0;
        bool late = false;          // the node waits for a pool with the new rules (late_mark)
        std::uint64_t late_h = 0;   // ... below this activation position
        std::uint64_t late_s = 0;   // ... since so many seconds
        std::uint64_t late_from = 0;  // ... from this second of the node's clock: another one, another wait
        // the position where rules take effect that the pool voted in and this program does not know (its full table)
        std::optional<std::uint64_t> unknown_at;
        // the next position is that one or a later one, or a heavier chain under such rules was seen: no work here (outdated)
        bool outdated = false;
    };
    HoldState hold_state() const {
        const CarrierNode& b = tree_->best();
        HoldState s;
        s.x = b.pos + 1;
        s.epoch_cur = b.rs.epoch_cur;
        s.h_hold = h_hold(cfg_.rp, b.rs, s.x, table());
        s.hold = hold(cfg_.rp, b.rs, b.pos, table());
        s.unknown_at = unknown_at();
        s.outdated = outdated();
        if (late_) {
            s.late = true;
            s.late_h = late_->h_act;
            s.late_s = clock_s_ - late_->since_s;
            s.late_from = late_->since_s;
        }
        return s;
    }

    // ---- a program without the pool's new rules ----
    // The position where rules take effect that the pool's miners voted in and this program does not know, from the best
    // chain's own state and the full table: a program that lists the vote is not outdated, whatever its chain did there.
    std::optional<std::uint64_t> unknown_at() const {
        const CarrierNode& b = tree_->best();
        return unknown_vote_at(cfg_.rp, b.rs, b.pos + 1, cfg_.T);
    }
    // This node gives no work: a carrier of this program would state the old rules, and the pool goes on without it, so
    // nobody works for nothing. For one of two reasons, each read anew at every call:
    //   - the next position of the best chain is under those rules (the last job is the one for the position before);
    //   - a chain this node checked is under such rules and counts more than the best one (Joiner::OtherRules): the node was
    //     off when the pool changed over, its store is empty, or a lighter chain took the place of the one it stopped on.
    // It ends when the best chain shows no such vote and counts more than each such chain seen. Everything else goes on: this
    // node judges and relays by the rules it has, keeps its store, and takes a share on a job of before.
    bool outdated() const {
        const std::optional<std::uint64_t> at = unknown_at();
        return (at && tree_->best().pos + 1 >= *at) || joiner_->other_rules_lead();
    }

    // ---- the launch order ----
    // Does the owner's launch order count at this moment (launch_order), or why not. Everything it reads is read here,
    // at every call; nothing is kept between two calls. Without the order, and above the first position, the other inputs
    // decide nothing and are not asked.
    LaunchReason launch_reason() const {
        LaunchInputs in;
        in.given = cfg_.launch;
        in.first_position = at_first_position();
        if (!in.given || !in.first_position) return launch_order(in);
        in.sign = io_.launch_sign ? io_.launch_sign() : LaunchSign::None;
        in.synced = !io_.monero_synced || io_.monero_synced();
        in.tip_recent = monero_tip_recent();
        in.derived = cfg_.identity.form == GenesisForm::Derived;
        in.first_least = first_least();
        if (in.derived)
            in.depth = starting_depth();
        else if (const std::optional<std::uint64_t> m = io_.monero_tip ? io_.monero_tip() : std::nullopt)
            in.depth = starting_block_depth(*m, cfg_.identity.height);
        in.peer_tip = hello_unheld() || comparing();  // a chain was shown to this node, its servers linked or not
        return launch_order(in);
    }

    // The table the node's own chain is read with: the full one (the config's), or, while that chain is past the
    // activation position of a passed vote without its rules, the older one. One place, the tree's; follow_table
    // writes it.
    const EpochTable& table() const noexcept { return tree_->epoch_table(); }

    // ---- the template (E2) ----
    PathbTemplate make_template(std::uint64_t now_ts) {
        PathbTemplate t;
        template_lacks_.reset();
        if (poisoned_) return status(t, TemplateStatus::Poisoned);
        if (sign_refused_) return status(t, TemplateStatus::SignRefused);
        if (lacks_room()) return status(t, TemplateStatus::NoRoom);
        if (rests_on_claims()) return status(t, TemplateStatus::RestsOnClaims);
        // the pool's new rules are not in this program: no job, with peers or without; none for a launch order either, where
        // this node saw the pool's chain past the change: that pool has begun
        if (outdated()) return status(t, TemplateStatus::Outdated);
        if (at_first_position()) {
            // a node that found only a pool with the old rules waits for one with the new rules, with a launch order too:
            // that pool's chain has begun
            if (late_) return status(t, TemplateStatus::LateWait);
            // the pool's chain begins once: a template here only while the launch order counts
            t.launch = launch_reason();
            if (t.launch != LaunchReason::Counts) return status(t, TemplateStatus::WaitingForChain);
        } else {
            // above the first position the launch order does nothing
            if (not_caught_up_ && peers_.empty()) return status(t, TemplateStatus::NoPathbPeer);
            // not caught up (K_NCU): the template gate (gate_holds)
            if (gate_holds()) return status(t, TemplateStatus::CatchingUp);
        }
        const CarrierNode& tip = tree_->best();
        t.tip = tip.id;
        t.x = tip.pos + 1;
        if (hold(cfg_.rp, tip.rs, tip.pos, table())) return status(t, TemplateStatus::Hold);
        // at the activation position of a passed vote: is there a pool that went past it with the old rules? Every job
        // comes from an Ok template, so it is asked here for all of them
        own_vote_end();
        late_question();
        if (late_) return status(t, TemplateStatus::LateWait);
        if (late_checking()) return status(t, TemplateStatus::LateCheck);
        const std::optional<std::uint64_t> m = io_.monero_tip ? io_.monero_tip() : std::nullopt;
        if (!m) return status(t, TemplateStatus::Defer);
        const FreshRange range = fresh_range(tip.pos, cfg_.p, first_least());
        const CatchupDecision cd = catchup_template(tip.h, *m, range);
        // the Monero tip fell after the order had counted: no block for the pool's first share
        if (cd.template_height < tip.h + range.least) return status(t, TemplateStatus::Defer);
        const std::optional<Hash32> p_t = prev_of(tip.id);
        if (!p_t) return status(t, TemplateStatus::Defer);
        const std::optional<Hash32> p_r =
                cd.parent == TemplateParent::TipParent ? p_t : (io_.monero_block_at ? io_.monero_block_at(cd.parent_height) : std::nullopt);
        if (!p_r) return status(t, TemplateStatus::Defer);
        t.p_r = *p_r;
        t.h = cd.template_height;
        const PrInfo pr = io_.resolve_pr ? io_.resolve_pr(*p_r) : PrInfo{};
        if (pr.status != PrInfo::Status::Held || pr.height + 1 != t.h) return lacks(t, Missing::MoneroBlock, *p_r);
        t.hf = pr.in.hf;
        if (amount_fork_fused(t.hf)) return status(t, TemplateStatus::ForkFuse);
        // the least time a share on P_r may have: the median of P_r's 60 times, and where its rows do not give it the one
        // that comes with the seed, by which the share is judged then
        std::optional<std::uint64_t> median = pr.in.median60;
        if (!median) {
            const std::optional<SeedAnswer> s = io_.seed_of ? io_.seed_of(*p_r) : std::nullopt;
            if (s) median = s->median60;
        }
        t.timestamp = std::max(now_ts, median.value_or(0));
        const std::optional<std::uint64_t> d = tree_->next_difficulty(tip.id);
        if (!d) return status(t, TemplateStatus::NoTemplate);
        t.d = *d;
        // the window inputs at A_t (window only)
        t.window = window_of(tip.id, *p_t, t.hf);
        if (t.window.defer == WindowDefer::MissingBucket && !t.window.pending) return lacks_bins(t, *p_t);
        template_bins_.reset();
        if (!t.window.ok())
            return lacks(t, t.window.defer == WindowDefer::MissingWeights ? Missing::MissingWeights : Missing::MissingBlock,
                         t.window.missing_id);
        // the reward inputs at P_r
        const std::optional<WeightInputs> wi = io_.monero ? io_.monero->weights_at(*p_r) : std::nullopt;
        if (!wi) return lacks(t, Missing::MissingWeights, *p_r);
        t.base = wi->base_reward;
        t.median = wi->zone;
        // the selection with the real coinbase size
        const std::vector<TemplateTx> cands = io_.tx_source ? io_.tx_source() : std::vector<TemplateTx>{};
        const TxSelection sel =
                select_template(cands, t.base, t.median, t.hf, t.h, t.window.window.get(), cfg_.penalty_fill);
        if (!sel.ok) {
            alarm_.raise(RowId::None, Basis::Computed, tip.id, Missing::NodeInternal);
            return status(t, TemplateStatus::NoTemplate);
        }
        for (std::size_t i : sel.picked) t.txs.push_back(cands[i]);
        t.reward = sel.reward;
        t.fees = sel.F;
        t.tx_weight = sel.T;
        t.coinbase = sel.coinbase;
        t.work = work_of(t, tip);
        t.mark = work_mark();
        t.status = TemplateStatus::Ok;
        return t;
    }
    // What the jobs of template `t` on `tip` need of this node, read in the hold that makes it. The references of the
    // window's payees are copied, in vout order (identity order, whatever the reward); no key is derived here.
    std::shared_ptr<const TemplateWork> work_of(const PathbTemplate& t, const CarrierNode& tip) {
        TemplateWork w;
        w.epoch = epoch_at(cfg_.rp, table(), std::optional<RatchetState>(tip.rs), *ar_, tip.pos, tip.rs, tip.pos, t.x).epoch;
        w.ballot = ballot_ground(cfg_.rp, tip.rs, t.x, table(), cfg_.vote_no);
        w.pool_id = cfg_.identity.pool_id;
        w.owner_fee_bp = cfg_.owner_fee_bp;
        if (cfg_.owner_fee_bp > 0) w.owner = cfg_.owner;
        w.give_author_bp = cfg_.give_author_bp;
        w.author = cfg_.author;
        w.keys = window_keys(t);
        return std::make_shared<const TemplateWork>(std::move(w));
    }
    // The keys of a template before it on the same tip and Monero parent are taken from the node's cache as they are.
    std::unique_ptr<WindowKeys> window_keys(const PathbTemplate& t) {
        const Window* win = t.window.window.get();
        if (win == nullptr || win->weight.empty()) return nullptr;
        const Hash32& pool = cfg_.identity.pool_id;
        std::vector<Hash32> ids;
        ids.reserve(win->weight.size());
        for (const auto& kv : win->weight) ids.push_back(kv.first);
        const Hash32 digest = KeyCache::payee_digest(ids);
        if (std::shared_ptr<const OutputKeys> k = keys_->held(pool, t.tip, t.p_r, t.h, digest))
            return std::make_unique<WindowKeys>(pool, t.tip, t.p_r, t.h, digest, std::move(k));
        const Hash32 author = key_ref_identity(cfg_.author);
        const RefLookup held = ref_lookup();
        std::vector<WindowKeys::Payee> payees;
        payees.reserve(ids.size());
        for (const Hash32& id : ids) {
            WindowKeys::Payee p;
            p.id = id;
            p.ref = id == author ? std::optional<XmrKeyRef>(cfg_.author) : held(id);
            payees.push_back(std::move(p));
        }
        return std::make_unique<WindowKeys>(pool, t.tip, t.p_r, t.h, digest, std::move(payees), key_sets_);
    }
    // The Monero block that the last template waited for (its `fetch`), while this node does without it: the best tip is
    // still the one that template was for, and the input is not held. None for a block held without its weights: only the
    // node's own Monero view records those. The relay asks its peers for it; the template itself asks nobody.
    std::optional<Hash32> template_lacks() const {
        if (stopped() || !template_lacks_ || template_lacks_->tip != tree_->best().id) return std::nullopt;
        const MoneroInput& n = template_lacks_->need;
        if (monero_input_held(n.cause, n.id) || !peer_gives(n)) return std::nullopt;
        return n.id;
    }
    // The Monero block of the oldest receipt (by its bin) that this node's last list left out for a block that a peer can
    // give, while that receipt is pending and the block is not held. The relay asks for it when the template lacks none.
    std::optional<Hash32> list_lacks() const {
        if (stopped() || !list_lacks_ || !pending_.holds(list_lacks_->receipt)) return std::nullopt;
        const MoneroInput& n = list_lacks_->need;
        if (monero_input_held(n.cause, n.id) || !peer_gives(n)) return std::nullopt;
        return n.id;
    }

    // ---- the job (E3) ----
    // The list is the template's (its tick's set, at t.tip): copied with its seq, never built here. No set, or a set
    // at another tip: no job.
    // A function of the template and the session: it reads no node, so it runs on any thread without the node lock.
    // Whether the template still stands is the caller's to ask (work_mark).
    static std::optional<PathbJob> make_job(const PathbTemplate& t, const PathbSession& s) {
        if (t.status != TemplateStatus::Ok) return std::nullopt;
        if (!t.carried || t.carried->tip != t.tip) return std::nullopt;
        if (!t.work) return std::nullopt;
        const TemplateWork& w = *t.work;
        PathbJob job;
        job.tip = t.tip;
        job.d = t.d;
        job.h = t.h;
        ReceiptBodyV3& r = job.body;
        r.blob.major = t.hf;
        r.blob.minor = kHf16;
        r.blob.timestamp = t.timestamp;
        r.blob.prev_id = t.p_r;
        r.blob.nonce = 0;
        r.extra_nonce = s.extra_nonce;
        r.payee = s.payee;
        r.side.pool_id = w.pool_id;
        r.side.rules_epoch = w.epoch;
        job.ballot = ballot_to_write(w.ballot, s.stated_vote);
        r.side.ballot = job.ballot.ballot;
        r.side.payee = key_ref_identity(s.payee);
        r.side.t_origin = t.d;
        r.side.tip = t.tip;
        job.carried = t.carried->bodies;
        job.carried_seq = t.carried->seq;
        if (!t.carried->receipts_root) return std::nullopt;
        r.side.receipts_root = *t.carried->receipts_root;
        r.side.window_root = t.window.window_root;
        r.side.mmr_root = t.window.mmr_root;
        r.side.fee_rate_bp = w.owner_fee_bp;
        if (w.owner) {
            r.side.owner = key_ref_identity(*w.owner);
            r.owner = w.owner;
        }
        r.side.give_author_bp = w.give_author_bp;
        r.reward_total = t.reward;
        // the canonical miner tx of the receipt (the function every node checks it with), from the template's keys: a
        // payee of the window whose reference this node does not hold is filled by that payee's own session. A login
        // stores nothing in the node: the payee's keys are for this template alone until a share of it is taken in
        // (learn_refs)
        KeyCache keys(SIZE_MAX);  // this job's own
        if (w.keys && !w.keys->give(r.side.payee, s.payee, keys)) return std::nullopt;
        if (w.keys && !w.keys->in_node()) job.work = t.work;
        const RefLookup none = [](const Hash32&) { return std::optional<XmrKeyRef>(); };
        const CanonicalTx ct = canonical_miner_tx(r, window_at(t.window), t.tip, t.p_r, t.h, t.hf, keys, none, w.author);
        if (ct.stop != CoinbaseCheck::Match || !ct.tx) return std::nullopt;
        job.miner_tx = *ct.tx;
        std::vector<::xmr::coin::Hash256> hashes;
        hashes.push_back(to_coin(ct.tx->tx_hash));
        for (const TemplateTx& x : t.txs) hashes.push_back(to_coin(x.hash));
        ::xmr::coin::TreeBranch br;
        if (!::xmr::coin::make_coinbase_branch(hashes, br)) return std::nullopt;
        for (const ::xmr::coin::Hash256& b : br.branch) r.branch.push_back(from_coin(b));
        r.blob.tx_count = hashes.size();
        r.blob.tree_root = tree_root_fold(ct.tx->tx_hash, std::span<const Hash32>(r.branch));
        return job;
    }

    // ---- the node's own share (E5) ----
    // `tag`: the caller's name for who found it (take_own_ends gives it back). A share that waits for an input is no
    // end: it is judged again when that input is held, as a peer's object is (own_id, own_parked, own_receipt).
    NodeEventResult on_own_share(const PathbJob& job, std::uint32_t nonce, const Hash32& pow_hash, std::uint64_t tag = 0) {
        ReceiptBodyV3 r = job.body;
        r.blob.nonce = nonce;
        const Hash32 own_id = receipt_id(r);
        own_pow_ = OwnPow{own_id, pow_hash, job.seed};
        struct OwnPowReset {
            std::optional<OwnPow>& p;
            ~OwnPowReset() { p.reset(); }
        } own_pow_reset{own_pow_};  // on every exit, a RandomxFailure among them
        // A payee's own session gave the last key of its template and no tick came since: the share brings the keys, so it
        // does not wait for that payee's reference. They are whole, as it has a job of them: nothing is derived here.
        if (job.work) (void)hold_keys(*job.work);
        if (own_ids_.try_emplace(own_id, OwnNote{job.h, job.carried_seq, tag}).second) own_bins_[job.h].push_back(own_id);
        CarrierBodyV3 c;
        c.own = r;
        c.carried = job.carried;
        NodeEventResult out = own_share_in(c, job.tip, own_id, job.h, job.carried_seq);
        out.own_refused = own_refusal(out);
        out.own_tag = tag;
        if (!out.own_refused.empty()) own_ids_.erase(own_id);
        if (own_pow_) {  // the two marks of this share's check, read before the reset
            out.own_seed_differs = own_pow_->differs;
            out.own_seed_matched = own_pow_->matched;
        }
        return out;
    }
    // The second run of an own share that waited as a carrier, by its frame: as a carrier while its tip is the best one,
    // its list the current one and the node does not wait, else as a receipt, by the rule of its first run. Its RandomX runs
    // here as any body's.
    NodeEventResult own_carrier_again(std::span<const std::uint8_t> frame) {
        CarrierBodyV3 c;
        if (stopped() || frame.size() <= kFrameHeaderBytes ||
            decode_carrier_body_v3(frame.data() + kFrameHeaderBytes, frame.size() - kFrameHeaderBytes,
                                   CarrierLimits{cfg_.buffers.receipt, cfg_.p.r_max}, c) != WireError::None)
            return node_internal();
        const Hash32 own_id = receipt_id(c.own);
        const OwnNote n = own_note(own_id).value_or(OwnNote{});
        return own_share_in(c, c.own.side.tip, own_id, n.h, n.carried_seq);
    }

    // ---- serving (E9) ----
    // A request frame above the frame buffer: DROP; one that does not decode:
    // refuse + 1 strike (the token is the relay node's).
    ServeResult serve_getcarrier(std::uint64_t peer, std::span<const std::uint8_t> frame, std::uint64_t now_s) {
        if (sign_refused_) return {};
        ServeResult out;
        if (frame.size() > cfg_.buffers.frame) return token(out, FrameToken::Drop);
        GetCarrier q;
        if (!decode_fc_getcarrier(frame, cfg_.identity.chain_id, cfg_.p, q).ok()) return token(out, FrameToken::Strike);
        for (const Hash32& id : q.ids) {  // n <= 17
            (void)join_request(peer, now_s, id);
            const std::optional<CarrierBodyV3> b = serve_carrier(*tree_, *bodies_, id, q.want_bodies);
            if (!b) continue;
            if (const std::optional<std::vector<std::uint8_t>> f = encode_fc_carrier(cfg_.identity.chain_id, *b, cfg_.p.r_max))
                out.frames.push_back(*f);
        }
        return out;
    }

    // FC_GETHEADERS. A held `from`: the headers after it (serve_headers), at most
    // min(max, P-01, a frame's worth). `from` = the zero id (a join attempt's
    // page, JoinLink::headers): the headers ending at stop (zero: the best tip),
    // n = min(max, pos(stop), what fits in one frame), chosen from stop down,
    // oldest first, first_pos the position of the first.
    ServeResult serve_getheaders(std::uint64_t peer, std::span<const std::uint8_t> frame, std::uint64_t now_s) {
        if (sign_refused_) return {};
        ServeResult out;
        if (frame.size() > cfg_.buffers.frame) return token(out, FrameToken::Drop);
        GetHeaders q;
        if (!decode_fc_getheaders(frame, cfg_.identity.chain_id, q).ok()) return token(out, FrameToken::Strike);
        HeadersReply r{cfg_.identity.chain_id, 0, {}};
        if (q.from == Hash32{}) {
            // its first request (stop zero) starts the peer's hold at the floors of this best tip; a later one
            // continues it
            if (q.stop == Hash32{}) {
                hold_.first(peer, now_s, store_->tip_pos(), serve_floors_now());
                hold_conns_.insert(peer);
            } else {
                (void)join_request(peer, now_s, q.stop);
            }
            r = joiner_page(q.stop, q.max);
        } else if (const CarrierNode* from = tree_->find(q.from)) {
            r.first_pos = from->pos + 1;
            const std::uint64_t cap = std::min<std::uint64_t>({q.max, cfg_.journal_depth, headers_frame_fit()});
            r.headers = serve_headers(*tree_, *store_, *bodies_, *headers_, q.from, q.stop, cap);
        }
        if (const std::optional<std::vector<std::uint8_t>> f = encode_fc_headers(r, frame_bytes_headers()))
            out.frames.push_back(*f);
        return out;
    }

    // FC_GETBUCKETS: the per-peer budget (P-41, P-42), max_bytes = the
    // requester's P-42 bytes left (P-48); serve_buckets packs while it collects.
    ServeResult serve_getbuckets(std::uint64_t peer, std::span<const std::uint8_t> frame, std::uint64_t now_s) {
        if (sign_refused_) return {};
        ServeResult out;
        if (frame.size() > cfg_.buffers.frame) return token(out, FrameToken::Drop);
        GetBuckets q;
        if (decode_getbuckets(frame, cfg_.identity.chain_id, q) != BucketsWireError::None)
            return token(out, FrameToken::Strike);
        if (!budget_.admit(peer, now_s)) return token(out, FrameToken::Drop);  // no verdict
        (void)join_request(peer, now_s, q.at);
        const std::uint64_t max_bytes = std::min(budget_.remaining(peer, now_s), cfg_.bucket_serve_cap);
        std::optional<RatchetStateBytes> s_parent;
        // above the tree's lowest node (position 0, or a joined or pruned tree's root, its parent not held)
        if (const CarrierNode* at = tree_->find(q.at); at != nullptr && at->pos > tree_->genesis().pos)
            if (const CarrierNode* par = tree_->find(at->parent)) s_parent = encode_ratchet_state(par->rs);
        out.frames = serve_buckets(*store_, q, s_parent, cfg_.bucket_policy.frame_bytes, max_bytes, nullptr, Hash32{}, &out.bins);
        std::uint64_t bytes = 0;
        for (const std::vector<std::uint8_t>& f : out.frames) bytes += f.size();
        budget_.sent(peer, bytes, now_s);
        budget_.done(peer);
        return out;
    }

    // ---- the serving side of a join (P-51 as corrected; join_serve_floors, JoinServeHold) ----
    // The floors at the best tip ({0, 0} while the span at the tip is the young chain); H from the best chain's
    // records the store holds.
    JoinServeFloors serve_floors_now() const {
        const LaneView v = store_->view_at(store_->best_tip());
        const std::uint64_t lo = store_->first_record_pos();
        const auto rec = [&](std::uint64_t x) -> std::optional<std::uint64_t> {
            if (!v.ok() || x < lo || x > v.pos()) return std::nullopt;
            return v.record(x);
        };
        return join_serve_floors(cfg_.p, store_->tip_pos(), rec, store_->b0());
    }
    // The floors that apply to a request of `peer` for `item` (an open hold's while its attempt continues); an item
    // the tree does not hold is placed by the store's best chain records (a prefix header).
    JoinServeFloors join_request(std::uint64_t peer, std::uint64_t now_s, const Hash32& item) {
        const CarrierNode* n = tree_->find(item);
        std::uint64_t pos = n ? n->pos : UINT64_MAX;
        if (n == nullptr && item != Hash32{})
            if (const LaneView v = store_->view_at(item); v.ok() && v.fork_pos() == v.pos()) pos = v.pos();
        const JoinServeFloors f = hold_.request(peer, now_s, item, pos, serve_floors_now(), cfg_.abandon_timeout_s);
        if (!hold_.holding(peer)) hold_conns_.erase(peer);
        return f;
    }
    bool join_holding(std::uint64_t peer) const { return hold_.holding(peer); }
    // The lowest floors the best tip and the open holds keep (P-51's formula; the prune step applies the flags and
    // the node's own horizon, prune_floors).
    JoinServeFloors retention_floors(std::uint64_t now_s) {
        JoinServeFloors out = serve_floors_now();
        if (const std::optional<JoinServeFloors> h = held_floors(now_s)) {
            out.bodies = std::min(out.bodies, h->bodies);
            out.headers = std::min(out.headers, h->headers);
        }
        return out;
    }

    // ---- retention (P-51, P-37, P-38): the prune step ----
    // The floors the prune keeps from at the best tip L: the P-51 flags, else
    // join_serve_floors at L (the bodies' floor also for side headers and
    // views; {0, 0}: everything from position 1 while no bin is sealed at or
    // before the body floor); lowered to the floors of the open join holds and
    // to the node's own horizon: bodies and tree nodes to min(s(L), L - P-04 +
    // 1) and to the view horizon base_pos - J_0, side headers and views to the
    // view horizon, carrier records (headers) to the bodies' floor and to the
    // retarget window of the tree's root (the N_rt positions through it).
    struct PruneFloors {
        std::uint64_t bodies = 0;   // carrier bodies, tree nodes (S, records)
        std::uint64_t records = 0;  // carrier records (headers)
        std::uint64_t sides = 0;    // side headers, side views
    };
    PruneFloors prune_floors(std::uint64_t now_s) {
        return prune_floors(now_s, cfg_.body_keep, cfg_.header_keep, cfg_.side_keep);
    }
    // The same with the three flags as given here.
    PruneFloors prune_floors(std::uint64_t now_s, const std::optional<std::uint64_t>& body_keep,
                             const std::optional<std::uint64_t>& header_keep,
                             const std::optional<std::uint64_t>& side_keep) {
        PruneFloors f;
        const std::uint64_t tip = store_->tip_pos();
        const JoinServeFloors p51 = serve_floors_now();
        const auto kept = [tip](const std::optional<std::uint64_t>& n, std::uint64_t dflt, bool raise) -> std::uint64_t {
            if (!n) return dflt;
            const std::uint64_t at = tip + 1 > *n ? tip + 1 - *n : 0;
            return raise ? std::min(at, dflt) : at;
        };
        f.bodies = kept(body_keep, p51.bodies, cfg_.keep_raises_only);
        f.records = kept(header_keep, p51.headers, cfg_.keep_raises_only);
        f.sides = kept(side_keep, p51.bodies, false);
        if (const std::optional<JoinServeFloors> h = held_floors(now_s)) {
            f.bodies = std::min(f.bodies, h->bodies);
            f.records = std::min(f.records, h->headers);
            f.sides = std::min(f.sides, h->bodies);
        }
        const std::uint64_t base = store_->base_pos();
        const std::uint64_t j0 = store_->view_horizon_depth();
        const std::uint64_t view = base > j0 ? base - j0 : 0;
        f.bodies = std::min({f.bodies, own_body_horizon(), view});
        f.sides = std::min(f.sides, view);
        const std::uint64_t nrt = cfg_.p.retarget_span;
        f.records = std::min({f.records, f.bodies, f.bodies + 1 > nrt ? f.bodies + 1 - nrt : 0});
        return f;
    }

    // The prune step (the daemon's serve loop runs it): carrier bodies and
    // tree nodes kept from floors.bodies (the tree re-rooted there), carrier
    // records from floors.records (those below the bodies as header records,
    // served from the prefix headers), side branches forking at or above
    // floors.sides; one store batch (prune_batch; a failed commit poisons the
    // store). The MMR, K_BLHASH, K_BLEAF and K_AR are kept; A's bound-work
    // profile keeps the work it counted (its work below the floor in the same
    // batch, K_BWORK, loaded at a restart: a full node's, and a joined node's
    // from x1 + 1). Whether or not the root moves, the placements of the bins
    // that no judgement reaches any more leave the memory, and the memory only
    // (BinStore::prune_entries at its highest floor; their sealed buckets stay).
    // Nothing while poisoned, after a load failure, or while a join attempt runs
    // (it reads A).
    struct PruneReport {
        PruneFloors floors;
        bool floors_set = false;   // the floors computed (none while poisoned, after a load failure, during an attempt)
        std::uint64_t root = 0;    // the tree's lowest position after the step
        std::uint64_t first = 0;   // the store's first record after the step
        bool written = false;      // the prune batch committed
    };
    // A joined node's prune: the work its computed #9 bound (positions x1 + 1 .. ; 1 .. on a young chain) at the
    // best chain's positions below `root` that no earlier prune moved, added by Monero height; the heights the store
    // does not hold yet returned (K_BWORK).
    std::map<std::uint64_t, U128> joined_below(std::uint64_t root) {
        const JoinedState& js = *joined_;
        const std::uint64_t lo = std::max<std::uint64_t>({js.young ? 1 : js.x1 + 1, tree_->genesis().pos, jbelow_done_});
        for (std::uint64_t x = lo; x < root; ++x) {
            const std::optional<Hash32> id = store_->best_at(x);
            const CarrierNode* c = id ? tree_->find(*id) : nullptr;
            if (c == nullptr) break;
            jbelow_[c->h] = ::c2pool::xmr::native::u128_add(jbelow_[c->h], U128{c->d, 0});
            jbelow_unwritten_.insert(c->h);
        }
        jbelow_done_ = std::max(jbelow_done_, root);
        std::map<std::uint64_t, U128> out;
        for (const std::uint64_t h : jbelow_unwritten_) out[h] = jbelow_.at(h);
        return out;
    }
    // `held_tip`: the tip of the template that the caller holds for its miners (none: it holds none). The work mark goes
    // up when this prune lets that tip go; one that drops other side branches changes nothing for a job.
    PruneReport prune(std::uint64_t now_s, const std::optional<Hash32>& held_tip = std::nullopt) {
        PruneReport out;
        out.root = tree_->genesis().pos;
        out.first = store_->first_record_pos();
        if (stopped() || load_failed_ || attempting_) return out;
        store_->prune_entries(UINT64_MAX);  // lowered there to entry_floor_limit()
        out.floors = prune_floors(now_s);
        out.floors_set = true;
        if (cfg_.body_keep || cfg_.header_keep) {  // the Monero rows as if neither were given (monero_rows_floor)
            const PruneFloors d = prune_floors(now_s, std::nullopt, std::nullopt, std::nullopt);
            const std::uint64_t at = std::max(d.records, out.first);
            rows_floor_no_flags_ = rows_floor_of(std::max({d.bodies, out.root, at}), at);
        }
        const std::uint64_t held_first = std::max(out.first, head_.first_pos);
        const std::uint64_t root = std::max(out.floors.bodies, out.root);
        const std::uint64_t first = std::min(std::max(out.floors.records, held_first), root);
        if (root == out.root && first == held_first) return out;
        // A's bound work counted before its positions leave the tree
        if (joined_ != nullptr)
            (void)joined_->bound_work();
        else
            own_chain_.forget_below(root);
        StoreHead head = head_;
        std::map<std::uint64_t, CarrierHeader>* pre = joined_ != nullptr ? &joined_->prefix_headers : &own_prefix_;
        const std::map<std::uint64_t, U128> below = joined_ == nullptr ? own_chain_.below_unwritten() : joined_below(root);
        const std::optional<LaneBatch> b =
                prune_batch(cfg_.record_chain, head, *tree_, *store_, *bodies_, first, root, pre, &below);
        if (!b) return out;
        if (PathbKv* kv = store_kv()) {
            if (!commit_lane_batch(*kv, *b)) {
                poison(store_->best_tip());
                return out;
            }
            out.written = true;
        }
        if (joined_ == nullptr)
            own_chain_.below_written();
        else
            jbelow_unwritten_.clear();
        head_ = head;
        // the headers of the positions whose bodies go, served from the prefix headers
        for (std::uint64_t x = std::max(first, out.root); x < root; ++x)
            if (const std::optional<Hash32> id = store_->best_at(x))
                if (const CarrierBodyV3* body = bodies_->get(*id)) (*pre)[x] = header_of(*body);
        pre->erase(pre->begin(), pre->lower_bound(first));
        std::set<Hash32> side_gone;  // K_PSIDE rows of the carriers the re-root drops
        if (root > out.root)
            if (const std::optional<std::vector<Hash32>> gone = tree_->reroot(root, out.floors.sides))
                for (const Hash32& id : *gone) {
                    bodies_->erase(id);
                    side_gone.insert(id);
                }
        if (held_tip && tree_->find(*held_tip) == nullptr) raise_mark();
        if (PathbKv* kv = store_kv()) {  // K_PSIDE at floors.sides (a failed scan: none this step)
            LaneBatch sb;
            if (side_prune_batch(*kv, cfg_.record_chain, out.floors.sides, side_gone, sb) && !sb.ops.empty() &&
                !commit_lane_batch(*kv, sb)) {
                poison(store_->best_tip());
                return out;
            }
        }
        out.first = store_->drop_records_below(first);
        out.root = tree_->genesis().pos;
        if (const std::optional<Hash32> s = store_->best_at(std::max(out.floors.sides, out.first)))
            if (const CarrierNode* n = tree_->find(*s)) headers_->drop_below(n->H);
        return out;
    }

    // ---- headers first (E11; the header path) ----
    // The owner of a header request: the catch-up of the peer, or a tip-header want; a context re-ask and a
    // continuation page keep the owner of the request they continue. Only the owner acts on its outcome.
    enum class HeaderOwner : std::uint8_t { None, CatchUp, Tip };
    // A request FC_GETHEADERS(from, stop, max) to `peer`. One is in flight per peer, from its send until a frame of
    // its reply arrives or the link drops; one without a frame within P-53 is retired and still in flight (no new
    // request to the peer until its reply arrives, which then DROPs). Its continuations go to the same peer. `from`
    // is held: the fork.
    // A catch-up request to a peer whose comparison is paused resumes it: from its last checked header, to its
    // `stop`, with its max (the arguments are not read). `look`: the request of a look, which goes on from the place that
    // the last look of the link kept, to its own `stop`.
    bool request_headers(std::uint64_t peer, const Hash32& from, const Hash32& stop, std::uint16_t max,
                         std::uint64_t now_s, HeaderOwner owner = HeaderOwner::CatchUp, bool look = false) {
        if (stopped() || header_req_.count(peer) != 0) return false;
        HeaderRequest r;
        r.owner = owner;
        r.sent_s = now_s;
        r.look = look;
        if (const auto pz = owner == HeaderOwner::CatchUp ? paused_.find(peer) : paused_.end(); pz != paused_.end()) {
            r.fold = std::move(pz->second);
            paused_.erase(pz);
            // a late node: the peer's chain moved on; the comparison goes on to its newest carrier
            if (const auto m = moved_to_.find(peer); m != moved_to_.end()) r.fold->stop = m->second;
            r.fork = r.fold->seed;
            r.from = r.fold->last;
            r.stop = r.fold->stop;
            r.max = r.fold->max;
        } else if (look && looks_[peer].place) {
            r.fold = std::exchange(looks_[peer].place, std::nullopt);
            r.fold->stop = stop;
            r.fork = r.fold->seed;
            r.from = r.fold->last;
            r.stop = stop;
            r.max = max;
        } else {
            const CarrierNode* seed = tree_->find(from);
            if (seed == nullptr) return false;
            r.fork = from;
            r.from = from;
            r.stop = stop;
            r.max = max;
            // a look opens no round: the parents' asks go on beside it
            r.first = owner == HeaderOwner::CatchUp && !look && hf_round_.erase(peer) != 0;
            r.fold = new_fold(*seed, stop, max, look && looks_[peer].from == from ? looks_[peer].fork : std::nullopt);
        }
        if (owner == HeaderOwner::CatchUp && one_header_.count(peer) != 0) r.max = 1;
        if (look) ++looks_[peer].asked;
        const GetHeaders q{cfg_.identity.chain_id, r.from, r.stop, r.max};
        header_req_[peer] = std::move(r);
        timers_.sent(Req{peer, ReqKind::Headers, Hash32{}}, now_s);
        send(peer, encode_fc_getheaders(q));
        return true;
    }
    // The caller's catch-up toward `peer` ended (its done test): its comparison ends; a page in flight is judged on
    // arrival, and no next page is asked.
    void end_comparison(std::uint64_t peer) {
        drop_comparison(peer);
        const auto it = header_req_.find(peer);
        if (it != header_req_.end() && it->second.owner == HeaderOwner::CatchUp && it->second.fold)
            it->second.fold->ended = true;
    }
    // The catch-up toward `peer` has a paused comparison (its next request resumes it).
    bool comparison_paused(std::uint64_t peer) const { return paused_.count(peer) != 0; }
    // A late node's peers that moved on: the newest carrier each sent whose parent this node does not hold. The caller
    // makes it the stop of the catch-up toward that peer. Empty while the node does not follow them (follows_peers).
    const std::map<std::uint64_t, Hash32>& moved_to() const noexcept { return moved_to_; }

    // ---- a look: the comparison of a greeting, opened again on a living link ----
    // A share of a linked peer that has no place here waits for its parents. Where the chain it stands on left the own one
    // within the journal, those parents come by the asks of every share. Where it left further down, or where nothing here
    // shows where, only a comparison by headers can tell which chain counts more, and a greeting opens one once in a link's
    // life. A look opens it again: toward the newest such share, from the newest share of its chain that is held here. It
    // asks for headers alone, in small pages, and moves nothing by itself: a chain that counts more and left below the
    // journal goes to the joiner, as at a greeting. The caller drives it (its catch-ups) and says when it is over (end_look).
    struct Look {
        std::uint64_t peer = 0;
        Hash32 tip{};   // its target
        Hash32 from{};  // the held share it starts at (none: the own tip, then further and further down)
    };
    // Who looks: a node that has caught up, with a chain of its own that it judged itself, and that compares or follows no
    // other one.
    bool may_look() const {
        return !stopped() && has_own_chain() && caught_up() && !comparing() && !rests_on_claims() && !follows_peers();
    }
    // The look that opens now. A link's sign stands when it has had such a share for the abandon timeout without a break.
    // Among the links that may be asked, the one whose last look ended longest ago comes first (none yet: since its sign).
    // At most one pass in the abandon timeout; a pass reads each waiting share once, and at most a journal's depth of held
    // ones. `enough`: the node has the links that a join attempt needs. `busy`: the caller has a catch-up open on that link.
    std::optional<Look> next_look(bool enough, const std::function<bool(std::uint64_t peer)>& busy) {
        if (looks_.empty() || clock_s_ < look_pass_s_ || !may_look()) return std::nullopt;
        std::vector<std::pair<std::uint64_t, std::uint64_t>> due;  // (since when it waits for its turn, the link)
        for (auto& [peer, l] : looks_) {
            if (l.tip == Hash32{}) continue;
            if (holds_tip(l.tip)) {
                l.together();
                continue;
            }
            if (clock_s_ < l.since_s + cfg_.abandon_timeout_s || clock_s_ < l.rest_s || (l.near && *l.near >= rewind_base())
                || header_req_.count(peer) != 0 || joins_now(peer, enough) || busy(peer))
                continue;
            due.emplace_back(l.ended_s.value_or(l.since_s), peer);
        }
        if (due.empty()) return std::nullopt;
        look_pass_s_ = clock_s_ + cfg_.abandon_timeout_s;
        std::sort(due.begin(), due.end());
        std::map<Hash32, Hash32> waiting;  // a waiting share -> the parent it states
        for (const Hash32& d : deferred_.digests()) {
            const ParkedFrame* f = deferred_.get(d);
            const auto [at, fresh] = waiting.emplace(f->id, f->parent);
            if (!fresh && at->second != f->parent) at->second = Hash32{};  // two copies state two parents: none is taken
        }
        std::uint64_t left = admit_j0(cfg_.p);
        for (const auto& [since, peer] : due) {
            LookLink& l = looks_.at(peer);
            Hash32 x = l.parent;
            std::vector<Hash32> path;
            // the parent of a waiting share is only what that share states: each one is passed once, and a chain that comes
            // back to a share it has passed leads nowhere (as one whose lowest share waits for a parent not seen)
            for (auto w = waiting.find(x); w != waiting.end(); w = waiting.find(x)) {
                path.push_back(x);
                x = std::exchange(w->second, Hash32{});
            }
            for (const Hash32& id : path) waiting[id] = x;  // read once: the next link goes from there to the end at once
            l.from = Hash32{};
            l.fork.reset();
            if (const CarrierNode* held = tree_->find(x)) {
                if (left == 0) continue;  // no step left in this pass: the link's walk keeps its place for the next one
                const std::optional<std::uint64_t> fork = fork_below(l, *held, left);
                if (!fork || *fork >= rewind_base()) continue;  // the rest with the next pass, or within the journal
                l.from = x;
                l.fork = fork;
            }
            l.split = !l.lighter;
            return Look{peer, l.tip, l.from};
        }
        return std::nullopt;
    }
    // A look is over, whatever ended it. Its place stays for the next one of the link; the link rests for the abandon
    // timeout times its requests that showed no more work above the fork than the link had shown before, once at least.
    void end_look(std::uint64_t peer) {
        const auto it = looks_.find(peer);
        if (it == looks_.end()) return;
        LookLink& l = it->second;
        if (const auto pz = paused_.find(peer); pz != paused_.end()) {
            l.place = std::move(pz->second);
            paused_.erase(pz);
        }
        one_header_.erase(peer);
        if (const auto r = header_req_.find(peer); r != header_req_.end() && r->second.look && r->second.fold)
            r->second.fold->ended = true;  // still in flight: no next page
        l.ended_s = clock_s_;
        l.rest_s = clock_s_ + std::max<std::uint64_t>(1, l.asked - std::min(l.asked, l.brought)) * cfg_.abandon_timeout_s;
        l.asked = l.brought = 0;
    }
    // A split as the looks know it, for the owner's line: a linked peer sends shares that have no place here, and no look has
    // shown that the own chain counts more. Of several links: one whose chain counts more, then one whose fork is known, and
    // last one that compares no more.
    struct Split {
        std::uint64_t peer = 0;
        std::optional<std::uint64_t> past;  // the own positions above the fork (none: not known yet)
        bool deep = false;                  // the journal does not reach that fork
        bool heavier = false;               // that chain counts more
        bool spent = false;                 // no header of it comes to a look, and the link's one pair without a proof is over
    };
    std::optional<Split> split() const {
        std::optional<Split> out;
        const auto rank = [](const Split& s) { return s.spent ? -1 : (s.heavier ? 2 : 0) + (s.past ? 1 : 0); };
        for (const auto& [peer, l] : looks_) {
            if (l.tip == Hash32{} || holds_tip(l.tip)) continue;
            Split s;
            s.spent = l.bare && l.unproven && !l.heavier && !pair_lives(*l.unproven, peer);
            if (!l.split && !s.spent) continue;
            s.peer = peer;
            s.heavier = l.heavier;
            if (l.left_at && !s.spent) {
                const std::uint64_t tip = tree_->best().pos;
                s.past = tip - std::min(tip, *l.left_at);
                s.deep = deep_switch(*l.left_at);
            }
            if (!out || rank(s) > rank(*out)) out = s;
        }
        return out;
    }
    // The last comparison with this link's chain showed that the own one counts more.
    bool counts_more_than(std::uint64_t peer) const {
        const auto l = looks_.find(peer);
        return l != looks_.end() && l->second.lighter;
    }
    // A look whose link answered each request with no header, down to the lowest share held here: its tip becomes a pair
    // without a proof by headers, as after a greeting. One in a link's life, unless its attempt weighed nothing or took the
    // chain over (apply_join), and none while another pair waits for its first attempt. True: the pair is queued.
    bool offer_look_tip(std::uint64_t peer, const Hash32& tip) {
        const auto it = looks_.find(peer);
        const std::deque<AttemptQueue::Pair>& q = joiner_->queue().pairs();
        if (it == looks_.end()) return false;
        it->second.bare = true;
        if (it->second.unproven || !may_look() || holds_tip(tip)
            || std::any_of(q.begin(), q.end(), [](const AttemptQueue::Pair& x) { return !x.attempted; }))
            return false;
        (void)offer(tip, peer, U128{}, pruned_full_node());
        if (!pair_lives(tip, peer)) return false;
        it->second.unproven = tip;
        return true;
    }
    // A join attempt of this link runs or can begin now, or its server is excluded: no look before that is over. A pair that
    // waits, for an input, for a new tip of its server or for more links, holds back no look: with too few links that is
    // every one but a proved one.
    bool joins_now(std::uint64_t peer, bool enough) const {
        const std::optional<AttemptQueue::Pair>& r = open_attempt();
        const AttemptQueue& q = joiner_->queue();
        return (r && r->server == peer) || q.excluded(peer) || q.ready_of(peer, !enough);
    }

    // The node's own next carrier takes new rules by a vote, and the comparison with `peer` shows the old epoch there:
    // bodies asked of that peer from this position on are not placed here.
    bool shows_other_side(std::uint64_t peer) const {
        const CarrierNode& b = tree_->best();
        const auto it = seen_.find(peer);
        return it != seen_.end() && vote_acts(cfg_.rp, b.rs, b.pos + 1, table()) && it->second.states(b.pos + 1, b.rs.epoch_cur);
    }
    // A comparison that shows the old epoch at the node's next position goes on, within its limit: no job meanwhile.
    bool late_checking() const {
        return late_open_ && late_clock_ && clock_s_ < late_clock_->since_s + late_check_limit_s();
    }
    // ... the limit counts pages as served: after the page that started the clock, as many further pages as open_bins
    // Monero heights need at the smallest page of whole headers (smallest_headers_page), each with the abandon timeout. The
    // heights hold positions_for_heights positions on average; where the own chain had more of them once (most_positions),
    // that many. The page that started the clock shows this position, so the count holds for a comparison that starts lower
    // than the node's own tip as well.
    std::uint64_t late_check_limit_s() const {
        const std::uint64_t positions = std::max(positions_for_heights(cfg_.p, cfg_.p.open_bins), most_positions());
        return ceil_div(positions, smallest_headers_page()) * cfg_.abandon_timeout_s;
    }
    // The most positions the own chain has within open_bins Monero heights, over the records the store holds in memory:
    // one pass, O(records held), at each template, tick and own share while a comparison at a passed vote's position is open.
    std::uint64_t most_positions() const {
        const LaneView v = store_->view_at(store_->best_tip());
        std::uint64_t most = 0, lo = std::max<std::uint64_t>(store_->first_record_pos(), 1);
        for (std::uint64_t x = lo; v.ok() && x <= v.pos(); ++x) {
            while (v.record(x) - v.record(lo) >= cfg_.p.open_bins) ++lo;
            most = std::max(most, x - lo + 1);
        }
        return most;
    }
    // The headers of the smallest page: the frame at Monero's least zone (transport_ceiling) over the largest whole
    // header there. encode_fc_headers packs whole headers, each behind its length; one is its version, the carrier's own
    // body, at most the receipt cap (a larger one fails its size row), the count of its carried and its work claim
    // (header_bytes). A greater zone makes the frame grow faster than the header. The journal depth, the other bound of a
    // page, is greater at every node: no node starts with less than the positions of open_bins heights
    // (journal_depth_refusal).
    static constexpr std::uint64_t smallest_headers_page() noexcept {
        constexpr std::uint64_t least_zone = ::c2pool::xmr::pathb::zone(kHf16);
        constexpr std::uint64_t header =
                kHeaderLengthBytes + kU8Bytes + receipt_cap(kHf16, least_zone).value() + kU8Bytes + 2 * kU64Bytes;
        constexpr std::uint64_t page = (transport_ceiling(kHf16, least_zone).value() - kHeadersFrameHeadBytes) / header;
        static_assert(page > 0, "a frame holds a whole header");
        return page;
    }
    // A frame answering this node's FC_GETHEADERS to `peer` arrived (the caller pairs by link order; its handling may
    // wait behind the node lock): the request is answered, its P-53 clock stops. A retired request stays retired.
    void headers_arrived(std::uint64_t peer) {
        const auto it = header_req_.find(peer);
        if (it == header_req_.end() || it->second.retired || it->second.arrived) return;
        it->second.arrived = true;
        timers_.done(Req{peer, ReqKind::Headers, Hash32{}});
    }
    // The header request in flight to `peer` (open or retired), if any.
    struct HeaderSlot {
        HeaderOwner owner = HeaderOwner::None;
        Hash32 from{};  // the request's fork
        Hash32 stop{};
        bool retired = false;
    };
    std::optional<HeaderSlot> header_slot(std::uint64_t peer) const {
        const auto it = header_req_.find(peer);
        if (it == header_req_.end()) return std::nullopt;
        return HeaderSlot{it->second.owner, it->second.fork, it->second.stop, it->second.retired};
    }

    struct HeadersOutcome {
        enum class Kind : std::uint8_t {
            Unsolicited,  // no request in flight, or a frame that does not start at the open request's from: DROP
            OverBuffer,   // above the FC_HEADERS frame buffer: DROP (no token; the request ends: one frame, one request)
            Undecodable,  // the frame does not decode: refuse + 1 strike (the request ends)
            NodeInternal, // the store poisoned: nothing judged
            Ban,          // a header failed its cheap rows or its PoW at d, or a P_r served bad: BAN the server
            Keep,         // indexed, not heavier
            Continue,     // a full page: the next page asked of the same server
            FetchBodies,  // heavier: FC_GETCARRIER of its bodies (same peer)
            JoinerPath,   // heavier, its fork below the journal base: the joiner path, no body fetched
            Defer,        // a P_r not resolved yet
            Strike,       // a header failed S1.3 #6, #7 or #8: refuse + 1 strike (the request ends)
            Retired,      // the reply to a request retired at P-53: DROP (no verdict, no token, nothing indexed)
            Paused,       // a continuation answered with no header, or a page that ended at rules this program has not
                          // before it decided: the catch-up goes on, its comparison paused (no verdict)
        } kind = Kind::Unsolicited;
        // the request this frame answered: its owner, fork and stop (None: no request consumed)
        HeaderOwner owner = HeaderOwner::None;
        std::size_t indexed = 0;
        std::uint64_t fork_pos = 0;
        bool offered = false;  // K::JoinerPath: the offer left a live pair (queued, or its attempt open)
        bool other_side = false;  // K::JoinerPath: the branch is on the other side of a vote the own chain holds
        std::vector<Hash32> ids;
        // Defer on a P_r the node does not hold: that Monero block, and the request (from its fork to stop) to ask
        // again once it resolves
        Hash32 fetch{};
        Missing cause = Missing::MoneroBlock;  // the input the request waits for (MissingWeights: the floor reading)
        Hash32 from{};
        Hash32 stop{};
        Hash32 fetch_last{};  // FetchBodies: the last body asked (none asked: the page's tip)
        std::string why;  // the deciding check, for the relay's log line
    };

    // ---- the hashes of a header page, made before the page is judged ----
    // One hash that on_headers will ask for: the caller makes them one at a time, without its lock between two of them, and
    // gives each result back; on_headers then finds them in the memo. The memo's key is all that a result depends on (the
    // id, the work, the seed), and on_headers judges the whole page by its own reading: what does not fit it is not found.
    struct PageHash {
        HashingBlob blob;
        std::uint64_t d = 0;
        Hash32 seed{};
        std::exception_ptr failed;  // no hash was computed: why (on_headers meets it at that header)
    };
    // Under the lock: the hashes that on_headers would make of this frame now, in its order. None, or none after a header,
    // where it would make none: no open request that this frame answers, a P_r not held, a header that fails its link, its
    // height, a row of header_rows or the time rule. Those the memo holds are left out. Changes nothing here; the seeds'
    // reader counts its own calls: a header whose seed comes without a median is counted now and at its judgement.
    std::deque<PageHash> page_hashes(std::uint64_t peer, std::span<const std::uint8_t> frame) const {
        std::deque<PageHash> out;
        const auto it = header_req_.find(peer);
        if (stopped() || it == header_req_.end() || it->second.retired || frame.size() > frame_bytes_headers()) return out;
        const HeaderRequest& req = it->second;
        HeadersReply rep;
        if (!req.fold || !req.fold->st || !page_decodes(frame, rep) || rep.headers.empty()
            || rep.headers.front().own.side.tip != req.from)
            return out;
        std::vector<CarrierAnnounce> ann;
        ann.reserve(rep.headers.size());
        for (const CarrierHeader& h : rep.headers) {
            const PrInfo pr = io_.resolve_pr ? io_.resolve_pr(h.own.blob.prev_id) : PrInfo{};
            if (pr.status != PrInfo::Status::Held) return out;
            ann.push_back(CarrierAnnounce{receipt_id(h.own), h.own.side.tip, pr.height + 1, h.own.side.receipts_root,
                                          h.own.side.ballot});
        }
        CarrierTree::SideFold st = *req.fold->st;
        std::size_t k = 0;
        (void)CarrierTree::step_side_headers(st, ann, [&](const CarrierAnnounce& a, std::uint64_t d) {
            const CarrierHeader& h = rep.headers[k++];
            const HeaderRows rows = header_rows(h, d);
            if (!rows.pass()) return false;
            if (stands_here(req, a.id, req.fold->seed_pos + req.fold->n + k)) return true;
            const auto m = memo_.find(MemoKey{a.id, d, rows.seed->id});
            if (m == memo_.end())
                out.push_back(PageHash{h.own.blob, d, rows.seed->id, nullptr});
            else if (!m->second)
                return false;
            return time_rule_after_hash(h.own.blob, rows.in, *rows.seed, nullptr) == HeaderFault::None;
        });
        return out;
    }
    // Without the lock (it reads the I/O alone): one of them. No hash computed: RandomxFailure.
    bool make_page_hash(const PageHash& a) const { return randomx(a.blob, a.d, a.seed); }
    // Under the lock: the result of the first of `todo`, kept as that of any body; it leaves `todo`. No further one is
    // needed after a hash that does not meet d, for on_headers ends the page there, and where the frame answers no request
    // any more: the link ended, or a chain was taken over.
    void keep_page_hash(std::uint64_t peer, std::deque<PageHash>& todo, bool ok) {
        ++verify_calls_;
        keep_hash(receipt_id(todo.front().blob), todo.front().d, todo.front().seed, ok);
        todo.pop_front();
        const auto it = header_req_.find(peer);
        if (!ok || stopped() || it == header_req_.end() || it->second.retired) todo.clear();
        while (!todo.empty()) {  // hashed meanwhile, for a body: not twice
            const auto m = memo_.find(MemoKey{receipt_id(todo.front().blob), todo.front().d, todo.front().seed});
            if (m == memo_.end()) break;
            if (m->second)
                todo.pop_front();
            else
                todo.clear();
        }
    }

    // `arrival`: the frame's arrival at the caller's link (the template gate's delivery clock; unstamped: none).
    // `unmade`: the hash of this page that the caller asked for ahead and that was not computed.
    HeadersOutcome on_headers(std::uint64_t peer, std::span<const std::uint8_t> frame, std::uint64_t now_s,
                              Arrival arrival = {}, const PageHash* unmade = nullptr) {
        HeadersOutcome out;
        clock_s_ = std::max(clock_s_, now_s);
        if (stopped()) {
            out.kind = HeadersOutcome::Kind::NodeInternal;
            return out;
        }
        const auto it = header_req_.find(peer);
        if (it == header_req_.end()) return out;
        // the next FC_HEADERS of a peer answers the request in flight to it (one frame, one request)
        if (it->second.retired) {  // its reply, whatever it holds: DROP, nothing judged; the slot frees
            out.kind = HeadersOutcome::Kind::Retired;
            out.owner = it->second.owner;
            out.from = it->second.fork;
            out.stop = it->second.stop;
            out.why = "FC_HEADERS reply to a retired request (from " + hex32(it->second.from).substr(0, 16) +
                      ", no frame within P-53)";
            header_req_.erase(it);
            return out;
        }
        if (frame.size() > frame_bytes_headers()) {
            out.kind = HeadersOutcome::Kind::OverBuffer;
            out.owner = it->second.owner;
            out.from = it->second.fork;
            out.stop = it->second.stop;
            if (it->second.owner == HeaderOwner::CatchUp) end_first_round();
            pause_fold(peer, it->second);
            header_req_.erase(it);
            timers_.done(Req{peer, ReqKind::Headers, Hash32{}});
            return out;
        }
        HeadersReply rep;
        const bool decoded = page_decodes(frame, rep);
        // a reply whose first header's parent is not the open request's `from` answers no request of this node: DROP
        // (no verdict, no token); the open request and its P-53 clock stay
        if (decoded && !rep.headers.empty() && rep.headers.front().own.side.tip != it->second.from) {
            out.kind = HeadersOutcome::Kind::Unsolicited;
            out.why = "FC_HEADERS reply to another request (first header's parent " +
                      hex32(rep.headers.front().own.side.tip).substr(0, 16) + ", open request from " +
                      hex32(it->second.from).substr(0, 16) + ")";
            if (it->second.arrived) {  // the frame counted as its reply's arrival did not answer it: the clock again
                it->second.arrived = false;
                timers_.sent(Req{peer, ReqKind::Headers, Hash32{}}, it->second.sent_s);
            }
            return out;
        }
        HeaderRequest req = std::move(it->second);
        header_req_.erase(it);
        timers_.done(Req{peer, ReqKind::Headers, Hash32{}});
        out.owner = req.owner;
        out.from = req.fork;
        out.stop = req.stop;
        if (req.owner == HeaderOwner::CatchUp) end_first_round();  // the catch-up's reply ends its first round
        if (!decoded) {
            out.kind = HeadersOutcome::Kind::Undecodable;
            headers_->release_peer(peer);
            drop_comparison(peer);  // a token ends the peer's paused comparison (its pages' variants released)
            return out;
        }
        // positions follow the hash links from the seed (first_pos is a claim the links decide); the fold carries the
        // seed's state from the request's send (the seed need not stay held)
        if (!req.fold || !req.fold->st) {
            out.kind = HeadersOutcome::Kind::Keep;
            return out;
        }
        HeaderFold& fo = *req.fold;
        const std::uint64_t pos0 = fo.seed_pos + fo.n;  // the position of the last checked header
        if (rep.headers.empty()) {
            out.fork_pos = fo.f_pos;
            // a continuation answered with no header decides nothing: the catch-up's comparison pauses
            if (fo.n > 0 && req.owner == HeaderOwner::CatchUp && !fo.ended) {
                out.kind = HeadersOutcome::Kind::Paused;
                // a look: over. Its place stays where its target is the last header read; else the peer left that chain
                if (req.look) {
                    if (fo.last == req.stop) looks_[peer].place = std::move(fo);
                    return out;
                }
                // a late node: nothing from the last checked header up to the moved stop: the peer went over to another
                // chain, and the caller's next request compares anew from the own tip
                if (follows_peers() && fo.last != req.stop) {
                    drop_comparison(peer);
                } else {
                    pause_fold(peer, req);
                }
                return out;
            }
            out.kind = HeadersOutcome::Kind::Keep;
            return out;
        }
        std::vector<std::uint64_t> heights;
        heights.reserve(rep.headers.size());
        for (const CarrierHeader& h : rep.headers) {
            const PrInfo pr = io_.resolve_pr ? io_.resolve_pr(h.own.blob.prev_id) : PrInfo{};
            if (pr.status == PrInfo::Status::Missing) {
                out.kind = HeadersOutcome::Kind::Defer;
                out.fetch = h.own.blob.prev_id;
                out.from = req.fork;
                out.stop = req.stop;
                pause_fold(peer, req);
                return out;
            }
            if (pr.status == PrInfo::Status::BadServed) {
                out.kind = HeadersOutcome::Kind::Ban;  // its earlier variants released as on every BAN
                out.why = "FC_HEADERS: S1.3 #4 P_r " + hex32(h.own.blob.prev_id).substr(0, 16) + " served failing its branch PoW";
                headers_->release_peer(peer);
                drop_comparison(peer);  // a token ends the peer's paused comparison
                return out;
            }
            heights.push_back(pr.height + 1);
        }
        // the header path over this page from the carried state: link, monotone H, then pow_ok: #8 t_origin == d,
        // #7 header fields, then the PoW at d (last; a header hashed once, the memo)
        std::vector<CarrierAnnounce> ann;
        for (std::size_t i = 0; i < rep.headers.size(); ++i) {
            const CarrierHeader& h = rep.headers[i];
            ann.push_back(CarrierAnnounce{receipt_id(h.own), h.own.side.tip, heights[i], h.own.side.receipts_root,
                                          h.own.side.ballot});
        }
        std::size_t k = 0;
        // #8 at a position whose window reads a claim (the node's claim view): a mismatch is ClaimLeaf (alarm +
        // DEFER), never a BAN
        std::optional<std::size_t> claim_fail;
        Basis claim_basis = Basis::Computed;
        // a size rule the floor reading leaves undecided (P_r without its weights): DEFER on that P_r, never a BAN
        std::optional<std::size_t> size_undecided;
        // S1.3 #11 SeedMissing: DEFER (no token) until the seed is held, never a BAN
        std::optional<std::size_t> seed_missing;
        std::string pow_why;  // the check pow_ok refused on
        int pow_row = 0;      // its S1.3 row (7, 8 or 11)
        const auto pow_ok = [&](const CarrierAnnounce& a, std::uint64_t d) {
            const std::size_t i = k++;
            const CarrierHeader& h = rep.headers[i];
            const HeaderRows rows = header_rows(h, d);
            if (!rows.origin) {
                const Basis b = basis_of(claims_, RowClass::Retarget, a.parent, pos0 + 1 + i);
                if (is_claim_basis(b) && !claim_fail) {
                    claim_fail = i;
                    claim_basis = b;
                }
                pow_why = "S1.3 #8 t_origin " + std::to_string(h.own.side.t_origin) + " != d " + std::to_string(d);
                pow_row = 8;
                return false;
            }
            const HeaderFault hf = rows.fault;
            if (hf == HeaderFault::SizeUndecided && !size_undecided) size_undecided = i;
            if (header_fields_verdict(hf)) {
                pow_why = "S1.3 #7 header fault " + std::to_string(static_cast<int>(hf));
                pow_row = 7;
                return false;
            }
            const std::optional<SeedAnswer>& seed = rows.seed;
            if (!seed) {
                if (!seed_missing) seed_missing = i;
                pow_why = "S1.3 #11 no seed for P_r " + hex32(h.own.blob.prev_id).substr(0, 16);
                pow_row = 11;
                return false;
            }
            if (!stands_here(req, a.id, pos0 + 1 + i) && !verify_memo(h.own.blob, d, seed->id, unmade)) {
                pow_why = "S1.3 #11 PoW below d " + std::to_string(d);
                pow_row = 11;
                return false;
            }
            // #7's time rule, where #7 had no median: with the one that came with the seed
            if (const HeaderFault late = time_rule_after_hash(h.own.blob, rows.in, *seed, &late_medians_);
                late != HeaderFault::None) {
                pow_why = "S1.3 #7 header fault " + std::to_string(static_cast<int>(late));
                pow_row = 7;
                return false;
            }
            return true;
        };
        CarrierTree::SideFold st = *fo.st;
        std::optional<CarrierTree::SideFold> at_stop;  // a look: the state below the header of its target
        const auto row_ok = [&](const CarrierAnnounce& a, std::uint64_t d) {
            if (req.look && a.id == req.stop) at_stop = st;
            return pow_ok(a, d);
        };
        std::vector<SideHeader> side;
        try {
            side = tree_->step_side_headers(st, ann, row_ok);
        } catch (const RandomxFailure&) {
            // node-internal (a local alarm, DEFER): the catch-up's comparison pauses, resumed from its last checked
            // header on the P-53 clock
            pause_fold(peer, req);
            throw;
        }
        bool cut = false;  // the page ended before a header under rules that this program has not
        for (std::size_t i = 0; i < side.size(); ++i) {
            const SideHeader& sh = side[i];
            if (sh.check != HeaderCheck::Passed) {
                // #6, #7 or #8 at a header that states such rules: they can set each in another way, so it is judged neither
                // good nor bad. The page ends before it, no token; what stands below is taken, so this node comes up to the
                // change. #6 fails before pow_ok runs on the header
                const bool low = k == i && ann[i].parent == (i == 0 ? fo.last : ann[i - 1].id);
                if ((low || (k == i + 1 && (pow_row == 7 || pow_row == 8)))
                    && !has_rules(rep.headers[i].own.side.rules_epoch)) {
                    cut = true;
                    rep.headers.erase(rep.headers.begin() + static_cast<std::ptrdiff_t>(i), rep.headers.end());
                    ann.erase(ann.begin() + static_cast<std::ptrdiff_t>(i), ann.end());
                    side.erase(side.begin() + static_cast<std::ptrdiff_t>(i), side.end());
                    break;
                }
                if (claim_fail && *claim_fail == i) {  // #8 on a claim: alarm + DEFER, no token, nothing indexed
                    alarm_.raise(RowId::R9, claim_basis, sh.id, Missing::ClaimAlarm);
                    out.kind = HeadersOutcome::Kind::Defer;
                    pause_fold(peer, req);
                    return out;
                }
                if (size_undecided && *size_undecided == i) {  // the floor reading: DEFER until P_r's weights, no token
                    out.kind = HeadersOutcome::Kind::Defer;
                    out.fetch = rep.headers[i].own.blob.prev_id;
                    out.cause = Missing::MissingWeights;
                    out.from = req.fork;
                    out.stop = req.stop;
                    pause_fold(peer, req);
                    return out;
                }
                if (seed_missing && *seed_missing == i) {  // S1.3 #11 SeedMissing: DEFER, no token; asked again when held
                    out.kind = HeadersOutcome::Kind::Defer;
                    out.fetch = rep.headers[i].own.blob.prev_id;
                    out.cause = Missing::Seed;
                    out.from = req.fork;
                    out.stop = req.stop;
                    pause_fold(peer, req);
                    return out;
                }
                const Hash32 prev = i == 0 ? fo.last : ann[i - 1].id;
                const bool checked = ann[i].parent == prev && k == i + 1;  // pow_ok ran on this header
                const bool monotone = ann[i].parent == prev && k == i;     // h below the record H
                if (monotone) {
                    // #6 below the seed's record H alone (no header of the comparison raised the record above h) where
                    // that record is a claim (a seed at x <= x1 of a joined store): alarm + DEFER, no token, nothing
                    // indexed (per operator ruling); every other #6 failure STRIKE
                    std::uint64_t own = fo.own_h;
                    for (std::size_t j = 0; j < i; ++j) own = std::max(own, ann[j].h);
                    const Basis hb = basis_of(claims_, RowClass::ForkRecord, req.fork, fo.seed_pos + 1);
                    if (ann[i].h >= own && is_claim_basis(hb)) {
                        alarm_.raise(RowId::R7, hb, sh.id, Missing::ClaimAlarm);
                        out.kind = HeadersOutcome::Kind::Defer;
                        pause_fold(peer, req);
                        return out;
                    }
                }
                // a link broken inside the reply (a header's parent not the id of the header before it): STRIKE (per
                // operator ruling); S1.3 #6 monotone h >= H: STRIKE (per operator ruling); #7 header fields (major ==
                // hf(h); timestamp >= median60(branch of P_r); the size verdict): "STRIKE"; #8 t_origin ==
                // d_at(chain, pos(tip) + 1): "STRIKE"; #11 RandomX meets d: "BAN"
                const bool link = ann[i].parent != prev;
                out.kind = link || monotone || (checked && (pow_row == 7 || pow_row == 8)) ? HeadersOutcome::Kind::Strike
                                                                                           : HeadersOutcome::Kind::Ban;
                const std::string cause = ann[i].parent != prev ? "link (parent " + hex32(ann[i].parent).substr(0, 16) + " != " +
                                                                          hex32(prev).substr(0, 16) + ")"
                                          : checked           ? pow_why
                                                              : "S1.3 #6 h " + std::to_string(ann[i].h) + " below H";
                out.why = "FC_HEADERS header " + std::to_string(i) + " (" + hex32(sh.id).substr(0, 16) + ", pos " +
                          std::to_string(pos0 + 1 + i) + "): " + cause;
                headers_->release_peer(peer);  // no variant of the reply indexed, the server's earlier ones released
                drop_comparison(peer);         // a token ends the peer's paused comparison
                return out;
            }
        }
        // nothing below that header is new: asked again on the P-53 clock, as a request with no reply
        const HeadersOutcome::Kind undecided =
                req.owner == HeaderOwner::CatchUp ? HeadersOutcome::Kind::Paused : HeadersOutcome::Kind::Keep;
        if (side.empty()) {
            out.kind = undecided;
            out.fork_pos = fo.f_pos;
            if (req.owner == HeaderOwner::CatchUp) one_header_.insert(peer);  // the next one alone says whether that changed
            pause_fold(peer, req);
            return out;
        }
        one_header_.erase(peer);
        // the page passed: the comparison carries it (its work, its record, F, the ids above F)
        fo.st = std::move(st);
        // the place that a look keeps: below its target, for that share can lose its place in the peer's chain
        std::optional<HeaderFold> place;
        for (std::size_t i = 0; i < side.size(); ++i) {
            const std::uint64_t pos = pos0 + 1 + i;
            const Hash32& id = side[i].id;
            if (at_stop && id == req.stop && fo.n + i > 0) {
                place = fo;
                place->st = std::move(at_stop);
                place->n = fo.n + i;
                place->last = i == 0 ? fo.last : side[i - 1].id;
            }
            fo.work = ::c2pool::xmr::native::u128_add(fo.work, U128{side[i].work, 0});
            fo.own_h = std::max(fo.own_h, ann[i].h);
            bool held = false;
            if (!fo.fixed) {
                const std::optional<Hash32> on_best = store_->best_at(pos);
                held = on_best && *on_best == id;
                if (held) {
                    fo.f = id;
                    fo.f_pos = pos;
                } else {
                    fo.fixed = true;
                    fo.above_from = fo.f_pos;
                    fo.keep_above = !deep_switch(fo.f_pos);  // ids above a deep F are not kept
                }
            }
            if (!held && fo.keep_above) fo.above.push_back(id);
            fo.epochs.add(pos, rep.headers[i].own.side.rules_epoch);
            out.ids.push_back(id);
        }
        fo.n += side.size();
        fo.last = side.back().id;
        // N-7: a variant enters the index only after the cheap rows and the PoW at d of the whole reply passed on this
        // path (path_ok passed explicitly)
        std::size_t fresh = 0;  // variants this frame brought (a re-asked page's known ones are no delivery)
        for (std::size_t i = 0; i < rep.headers.size(); ++i) {
            const IndexAdd a = headers_->add(peer, rep.headers[i], heights[i], /*path_ok=*/true);
            if (a == IndexAdd::Added || a == IndexAdd::Replaced) ++fresh;
            ++out.indexed;
        }
        touch_deferred(out.ids);
        // the decision over the comparison's work against the current best; F re-derived (read by deep_switch only)
        const CarrierNode& b = tree_->best();
        const bool wins = side_work_wins(b.cum_work, b.id, fo.work, fo.last);
        const std::uint64_t f_pos = fold_fork_pos(fo);
        out.fork_pos = f_pos;
        out.other_side = other_side(fo, f_pos);
        if (out.other_side) {  // deep: the ids above F are not kept
            fo.keep_above = false;
            fo.above.clear();
        }
        if (req.look) {  // what it shows is not asked before a job: a look holds none back
            LookLink& l = looks_[peer];
            l.bare = false;
            if (fo.fixed && !fo.ended && ::c2pool::xmr::native::u128_greater(fo.work, l.most)) {
                l.most = fo.work;
                ++l.brought;
            }
            if (fo.fixed) {
                l.left_at = f_pos;
                if (wins) l.counted(true);
            }
            if (fo.fixed && !out.other_side && !deep_switch(f_pos)) {  // the journal reaches that fork: nothing to do here
                l.near = f_pos;
                out.kind = HeadersOutcome::Kind::Paused;
                return out;
            }
            fo.keep_above = false;  // no body is asked
            fo.above.clear();
        }
        const auto keep_place = [&] {
            if (req.look) looks_[peer].place = fo.last == req.stop ? std::move(place) : std::optional<HeaderFold>(std::move(fo));
        };
        if (req.owner == HeaderOwner::CatchUp && !req.look) {  // what this comparison has shown, for the question before a job
            seen_[peer] = SeenChain{fo.epochs, fo.own_h, fo.last != req.stop && !fo.ended && !cut};
            late_question();
        }
        // it is under rules that this program has not: remembered with its work so far, for the question before a job
        const bool other = wins && takes_other_rules(fo);
        if (other) joiner_->note_other_rules(Joiner::OtherRules{fo.last, {}, fo.work});
        if (wins && gate_applies()) {
            // headers this node verified win against its best tip: a page or side-header delivery holds the template
            // gate toward their tip (E-194 (v)); a frame that brought no new header is no delivery
            hp_win_ = ChainTip{fo.work, fo.last};
            hp_win_peer_ = peer;
            if (fresh > 0) note_delivery(hp_page_, arrival);
        }
        // the next page from the last checked header, at the same server, with the same max (max bounds one request, not
        // the comparison)
        const auto next_page = [&] {
            out.kind = HeadersOutcome::Kind::Continue;
            if (req.look) ++looks_[peer].asked;
            req.from = fo.last;
            req.max = fo.max;
            req.sent_s = now_s;
            req.arrived = false;
            req.first = false;
            const GetHeaders q{cfg_.identity.chain_id, req.from, req.stop, req.max};
            header_req_[peer] = std::move(req);
            timers_.sent(Req{peer, ReqKind::Headers, Hash32{}}, now_s);
            send(peer, encode_fc_getheaders(q));
        };
        if (wins) {
            // one depth measure: the journal base at the fork point (never fork_depth against J); a joined node at or
            // below its x1; a branch on the other side of a vote the own chain holds, whatever its fork
            if (out.other_side || deep_switch(f_pos)) {
                // which side of that vote it took is not read yet: a look reads on to there, and the pair of any other
                // comparison, or of a look whose target lies below, goes without a proof
                const bool unread = vote_unread(fo, f_pos);
                if (unread && req.look && fo.last != req.stop && !fo.ended && !cut) {
                    next_page();
                    return out;
                }
                out.kind = HeadersOutcome::Kind::JoinerPath;
                seen_.erase(peer);
                const Hash32 cand = req.stop != Hash32{} ? req.stop : fo.last;  // the branch's tip with this server
                // proved by headers from a share held here, against a chain of the node's own; not across a passed vote
                const bool proved = has_own_chain() && !comparing() && !rests_on_claims() && !out.other_side && !unread;
                out.offered = offer(cand, peer, U128{}, false, proved ? std::optional<Hash32>(fo.last) : std::nullopt)
                              && pair_lives(cand, peer);  // a live pair after the offer
                keep_place();
                return out;
            }
            // every body this node can place is held: none is asked; the comparison goes on for the heights the branch
            // reaches, page by page, and pauses once the node waits (the caller's next request goes on from here). A branch
            // under other rules is read to its end, for its work, and followed from there
            if (other || stops_at_vote(fo)) {
                if (req.owner != HeaderOwner::CatchUp) {
                    out.kind = HeadersOutcome::Kind::Keep;
                } else if (late_ || fo.last == req.stop || fo.ended || cut) {
                    out.kind = HeadersOutcome::Kind::Paused;
                    if (late_ || other) pause_fold(peer, req);  // else the caller's next request compares anew from the own tip
                } else {
                    next_page();
                }
                return out;
            }
            out.kind = HeadersOutcome::Kind::FetchBodies;
            // the bodies this node neither holds nor has parked, at most the deferred store's free room (its cap less
            // the parked frames and the bodies asked within P-53: an asked body is on its way to the store) and at least
            // the first of them; the rest with a later page
            for (auto a = bodies_asked_.begin(); a != bodies_asked_.end();)
                a = tree_->find(a->first) != nullptr || now_s >= a->second + cfg_.abandon_timeout_s ? bodies_asked_.erase(a)
                                                                                                   : std::next(a);
            const std::uint64_t used = deferred_.size() + bodies_asked_.size();
            const std::uint64_t room = deferred_.cap() > used ? deferred_.cap() - used : 0;
            // the asked record's room for that server: a hard limit
            const std::uint64_t rec = io_.ask_room ? io_.ask_room(peer) : std::numeric_limits<std::uint64_t>::max();
            // F deep when fixed (the ids above it not kept) and not deep now (the base dropped): the win stands; the
            // last id is named, the catch-up's next round pages the rest
            const std::vector<Hash32> named = fo.keep_above ? std::vector<Hash32>{} : std::vector<Hash32>{fo.last};
            // a body under rules that this program has not is asked only where each one below it is placed: the state there
            // says whether a vote brought them in (takes_other_rules), and its form may be one this program cannot read
            const std::optional<Hash32> change = change_above(fo);
            bool lower = false, past = false;
            const PageWant pw = page_want(fo.keep_above ? fo.above : named, room, rec, [&](const Hash32& id) {
                const bool here = tree_->find(id) != nullptr;
                past = past || (change && id == *change);
                if (past && lower) return true;
                lower = lower || !here;
                return here || tree_->is_waiting(id);
            });
            const std::vector<Hash32>& want = pw.want;
            for (const Hash32& id : want) bodies_asked_[id] = now_s;  // only the ids sent
            // no record room: no id asked and no page in flight (the catch-up asks the headers again)
            out.fetch_last = !want.empty() ? want.back() : (pw.record_full ? Hash32{} : fo.last);
            const std::size_t per = static_cast<std::size_t>(max_receipts_per_frame(cfg_.p.r_max));
            for (std::size_t i = 0; i < want.size(); i += per) {
                GetCarrier q;
                q.chain_id = cfg_.identity.chain_id;
                q.want_bodies = true;
                for (std::size_t j = i; j < want.size() && q.ids.size() < per; ++j) q.ids.push_back(want[j]);
                if (const std::optional<std::vector<std::uint8_t>> f = encode_fc_getcarrier(q, cfg_.p)) send(peer, *f);
            }
            return out;
        }
        // no heavier up to rules that this program has not, and more of that chain above: nothing decided, no next page
        if (cut && !fo.ended) {
            out.kind = undecided;
            pause_fold(peer, req);
            return out;
        }
        // walked to `stop` without winning: the node's chain kept; the owner's end: no next page
        if (fo.last == req.stop || fo.ended) {
            if (req.owner == HeaderOwner::CatchUp) seen_.erase(peer);
            out.kind = HeadersOutcome::Kind::Keep;
            if (req.look && !fo.ended) looks_[peer].counted(false);  // read to its end
            keep_place();
            return out;
        }
        // a page that decides nothing and ends before `stop`
        next_page();
        return out;
    }

    // ---- FC_BUCKETS (E9 receive; 3.7a) ----
    // An FC_GETBUCKETS to `peer` for `at` (one assembly per (peer, at)); false:
    // the peer is closed for `at`, or its window has no frame left (FIX-1). A
    // peer that does not serve the bins, or does not answer in time, is closed
    // for one window of the bucket requests (kSecondsPerMinute): it may hold
    // them later, and none other may. One whose answer was wrong stays closed.
    bool request_buckets(std::uint64_t peer, const Hash32& at, std::uint64_t bin_lo, std::uint64_t bin_hi,
                         std::uint64_t now_s) {
        if (stopped()) return false;
        const std::pair<std::uint64_t, Hash32> key{peer, at};
        if (assemblies_.count(key) != 0) return false;
        if (const auto c = closed_.find(key); c != closed_.end()) {
            if (now_s < c->second) return false;
            closed_.erase(c);
        }
        if (!window_.may_request(peer, now_s)) return false;
        GetBuckets q{cfg_.identity.chain_id, at, bin_lo, bin_hi};
        const std::optional<std::vector<std::uint8_t>> f = encode_getbuckets(q);
        if (!f) return false;
        assemblies_.emplace(key, BucketsAssembly(q, store_->b0(), cfg_.p.open_bins, cfg_.bucket_policy.frame_bytes));
        timers_.sent(Req{peer, ReqKind::Buckets, at}, now_s);
        window_.requested(peer, now_s);
        send(peer, *f);
        return true;
    }

    // A request for `at` is on its way, to any peer.
    bool buckets_open(const Hash32& at) const {
        for (const auto& [key, a] : assemblies_)
            if (key.second == at) return true;
        return false;
    }
    // The peer may be asked again for `at` at once (its "not served" was of a longer run of bins).
    void reopen_buckets(std::uint64_t peer, const Hash32& at) {
        const auto it = closed_.find(std::make_pair(peer, at));
        if (it != closed_.end() && it->second != UINT64_MAX) closed_.erase(it);
    }
    // When request_buckets can take the peer for `at` again, a second from now at the earliest; UINT64_MAX: never.
    std::uint64_t buckets_ready_s(std::uint64_t peer, const Hash32& at, std::uint64_t now_s) {
        const std::pair<std::uint64_t, Hash32> key{peer, at};
        std::uint64_t t = now_s + 1;
        if (const auto c = closed_.find(key); c != closed_.end()) t = std::max(t, c->second);
        if (assemblies_.count(key) != 0) t = std::max(t, now_s + cfg_.abandon_timeout_s);
        if (!window_.may_request(peer, now_s)) t = std::max(t, window_.window_end(peer).value_or(now_s + kSecondsPerMinute));
        return t;
    }

    // ---- the sealed bins that the template waits for ----
    // The newest bin that the pay window of the best tip reads and this node does not hold, as the last template found it
    // or as the window stands now that this one is held, and the carrier to ask it at: one for the whole need, so that a
    // peer that does not serve it is not asked anew with every share. None: the last template lacked none, its tip is the
    // best one no more, or the window has all of them.
    struct BinsWanted {
        Hash32 at{};
        std::uint64_t bin = 0;
    };
    std::optional<BinsWanted> template_bins() {
        if (stopped() || !template_bins_ || template_bins_->tip != tree_->best().id) return std::nullopt;
        TemplateBins& n = *template_bins_;
        if (bin_held(n.bin)) {
            const TipWindow w = window_of(n.tip, n.p_t, n.hf);
            if (w.defer != WindowDefer::MissingBucket || w.pending) {
                template_bins_.reset();
                return std::nullopt;
            }
            n.bin = w.missing_bin;
        }
        return BinsWanted{n.at, n.bin};
    }
    // A template waited for such bins and none stood since.
    bool bins_missing() const noexcept { return template_bins_.has_value(); }
    // Nobody served the one bin asked at this carrier: the want goes on at the other one of the two that a peer can have it
    // at, the best tip or the deepest one above the journal's base: a peer's oldest carriers go with time, and its newest
    // can be of another branch. Neither of the two moves while the want stands: a share on this tip has the same window, so
    // it waits for the same bins. So a peer without the bins is asked once a window at each.
    Hash32 bins_elsewhere() {
        if (!template_bins_) return Hash32{};
        TemplateBins& n = *template_bins_;
        n.at = n.at == store_->best_tip() ? store_->bucket_at(n.bin) : store_->best_tip();
        return n.at;
    }
    // The run of bins to ask for that ends at the missing bin `hi`: its first one. At most `n` bins, none held, and no more
    // than one frame holds at the size of the largest one received (a reply of several frames can pass the minute's bytes).
    std::uint64_t bins_from(std::uint64_t hi, std::uint64_t n) const {
        if (bins_most_ > 0) n = std::min(n, cfg_.bucket_policy.frame_bytes / bins_most_);
        std::uint64_t lo = hi;
        while (hi - lo + 1 < n && lo > store_->b0() && !bin_held(lo - 1)) --lo;
        return lo;
    }

    // A frame above the bucket frame buffer (P-39): DROP. A frame that does not
    // decode: from a peer with an open request, refuse + 1 strike and its open
    // requests close; from a peer with none, DROP. Else the frame goes to the
    // assembly of its (peer, at); none: DROP (unsolicited, late).
    BucketsEventResult on_buckets(std::uint64_t peer, std::span<const std::uint8_t> frame, std::uint64_t now_s) {
        BucketsEventResult out;
        if (stopped()) {
            out.action = NodeAction::NodeInternal;
            out.frame = FrameOutcome{BucketsFrameVerdict::Drop, BucketsFault::Unsolicited};
            return out;
        }
        if (frame.size() > cfg_.bucket_policy.frame_bytes) {
            out.frame = FrameOutcome{BucketsFrameVerdict::Drop, BucketsFault::OverBuffer};
            return out;
        }
        BucketsFrameView v;
        const BucketsWireError we = decode_buckets_view(frame, cfg_.identity.chain_id, v);
        if (we != BucketsWireError::None) {
            bool open = false;
            for (auto it = assemblies_.begin(); it != assemblies_.end();) {
                if (it->first.first != peer) {
                    ++it;
                    continue;
                }
                open = true;
                timers_.done(Req{peer, ReqKind::Buckets, it->first.second});
                closed_[it->first] = UINT64_MAX;
                it = assemblies_.erase(it);
            }
            if (!open) {
                out.frame = FrameOutcome{BucketsFrameVerdict::Drop, BucketsFault::Unsolicited};
                return out;
            }
            out.frame.verdict = BucketsFrameVerdict::Refused;
            out.frame.fault = BucketsFault::Wire;
            out.frame.wire = we;
            out.frame.strike = 1;
            return out;
        }
        const Hash32 at = v.at;
        const auto it = assemblies_.find(std::make_pair(peer, at));
        if (it == assemblies_.end()) {
            out.frame = FrameOutcome{BucketsFrameVerdict::Drop, BucketsFault::Unsolicited};
            return out;
        }
        timers_.frame(Req{peer, ReqKind::Buckets, at}, now_s);
        window_.received(peer, frame.size(), now_s);
        out.at = at;
        out.frame = it->second.add_frame(peer, frame, anchor_of(at));
        // a peer whose earlier request for this carrier ran out may send that reply now: no fault of this request's
        if (out.frame.verdict == BucketsFrameVerdict::Refused && abandoned(peer, at))
            out.frame = FrameOutcome{BucketsFrameVerdict::NotServed};
        if (out.frame.verdict == BucketsFrameVerdict::Refused || out.frame.verdict == BucketsFrameVerdict::NotServed) {
            closed_[it->first] = out.frame.verdict == BucketsFrameVerdict::Refused ? UINT64_MAX : now_s + kSecondsPerMinute;
            timers_.done(Req{peer, ReqKind::Buckets, at});
            assemblies_.erase(it);
            return out;
        }
        const auto came = [this](const ServedBin& sb) {  // a bin this node did not hold
            if (template_bins_) ++template_bins_->got;
            bins_most_ = std::max<std::uint64_t>(bins_most_, bw_detail::entry_head_bytes(sb.path.size()) +
                                                                     sb.bucket.rows.size() * (kBucketRowBytes + 2 * kKeyRefBytes));
        };
        bool taken = true;
        LaneBatch rows;  // the bins of this frame below the first leaf, each with its claim: one batch
        for (const auto& [bin, sb] : it->second.bins()) {
            if (joined_store() && store_->below_first_leaf(bin)) {
                // below the joined MMR's start: adopted from the served bucket, a claim (3.7a; E-72), and kept on the disk
                if (store_->below(bin) != nullptr) continue;  // from an earlier frame, or another peer
                SealedBin a;
                a.bucket = sb.bucket;
                a.leaf = sb.leaf;
                a.refs = sb.refs;
                a.path = sb.path;
                if (store_->adopt_below(std::move(a))) {
                    put_claim(rows, bin, at_header(at));
                    store_->write_below(rows, bin);
                    learn_bucket_refs(sb.refs);
                    came(sb);
                } else {
                    taken = false;
                }
                continue;
            }
            if (bin_held(bin)) continue;
            if (!store_->restore_bucket(sb.bucket, sb.refs)) {
                taken = false;
                continue;
            }
            learn_bucket_refs(sb.refs);
            came(sb);
        }
        write_rows(rows);
        if (it->second.complete()) {
            timers_.done(Req{peer, ReqKind::Buckets, at});
            if (!taken) closed_[it->first] = now_s + kSecondsPerMinute;  // whole, and of no use here: not asked again at once
            assemblies_.erase(it);
        }
        return out;
    }
    std::size_t open_assemblies() const noexcept { return assemblies_.size(); }

    // ---- timers ----
    // The requests with no next frame within P-53: non-service (no alarm, no
    // token, no exclusion); a bucket request's server is abandoned for that at;
    // a header request is retired (still in flight until its reply arrives or
    // the link drops; the peer gets no new header request meanwhile).
    std::size_t tick(std::uint64_t now_s) {
        std::size_t n = 0;
        clock_s_ = std::max(clock_s_, now_s);
        for (auto a = parent_asked_.begin(); a != parent_asked_.end();)  // placed, or asked P-53 ago
            a = tree_->find(a->first) != nullptr || clock_s_ >= a->second + cfg_.abandon_timeout_s ? parent_asked_.erase(a)
                                                                                               : std::next(a);
        for (const Req& r : timers_.expired(now_s)) {
            ++n;
            if (r.kind == ReqKind::Headers) {
                const auto it = header_req_.find(r.peer);
                if (it == header_req_.end() || it->second.retired) continue;
                it->second.retired = true;
                pause_fold(r.peer, it->second);  // the catch-up's comparison resumes once the reply has arrived
                if (it->second.owner == HeaderOwner::CatchUp) end_first_round();  // its P-53 ends the first round
                continue;
            }
            const auto key = std::make_pair(r.peer, r.at);
            if (assemblies_.erase(key) != 0) abandoned_[key] = now_s;  // its later frames DROP (no assembly)
            closed_[key] = now_s + kSecondsPerMinute;
        }
        catchup_gate_tick(now_s);
        late_question();
        return n;
    }

    // The template gate's clock (E-194): the caller's time (ms) and its node lock's busy total (ms), given at each hold of
    // that lock.
    void gate_clock(std::uint64_t now_ms, std::uint64_t busy_ms) {
        gate_now_ms_ = std::max(gate_now_ms_, now_ms);
        gate_busy_ms_ = std::max(gate_busy_ms_, busy_ms);
    }
    // The template gate's hold after the first round: the header path delivers (E-194).
    bool delivering() const { return delivery_hold(); }

    bool abandoned(std::uint64_t peer, const Hash32& at) const { return abandoned_.count(std::make_pair(peer, at)) != 0; }

    // ---- digests (status line, KATs) ----
    std::string lane_digest() {
        std::string s;
        const CarrierNode& b = tree_->best();
        s += hex32(b.id) + ":" + std::to_string(b.pos) + ":" + std::to_string(b.d) + ":" + std::to_string(b.cum_work.lo) + ";";
        const RatchetStateBytes rs = encode_ratchet_state(b.rs);
        s += pid_detail::hex(rs.data(), rs.size()) + ";";
        for (const ActivationRow& a : ar_->rows()) s += std::to_string(a.epoch) + "@" + std::to_string(a.h_act) + ",";
        const BmmrHead h = store_->head();
        s += std::to_string(h.leaf_count) + ":" + hex32(h.root) + ";";
        const std::optional<Hash32> pt = prev_of(b.id);
        if (pt) {
            const TipWindow w = window_of(b.id, *pt, kHf16);
            s += w.ok() ? hex32(w.window_root) + ":" + hex32(w.mmr_root) : std::string("nowin");
        }
        return s;
    }

    // The FC_HEADERS frame bytes (P-14; the caller's).
    std::uint64_t frame_bytes_headers() const noexcept {
        return cfg_.headers_frame_bytes ? cfg_.headers_frame_bytes : cfg_.buffers.frame;
    }

    static constexpr std::uint64_t kOwnPeer = UINT64_MAX;

private:
    friend struct PathbNodeTestAccess;  // the KATs' view of the private state

    enum class ReqKind : std::uint8_t { Headers, Buckets };
    struct Req {
        std::uint64_t peer = 0;
        ReqKind kind = ReqKind::Headers;
        Hash32 at{};
        friend bool operator<(const Req& a, const Req& b) {
            return std::tie(a.peer, a.kind, a.at) < std::tie(b.peer, b.kind, b.at);
        }
    };
    // The epochs the checked headers of a comparison state, positions first .. last (0: none yet): the first one's, and
    // the lowest position that states another one (0: none) with that one.
    struct EpochRun {
        std::uint64_t first = 0;
        std::uint64_t last = 0;
        std::uint16_t epoch = 0;
        std::uint64_t turn = 0;
        std::uint16_t turn_epoch = 0;

        void add(std::uint64_t pos, std::uint16_t e) noexcept {
            if (first == 0) {
                first = pos;
                epoch = e;
            } else if (turn == 0 && e != epoch) {
                turn = pos;
                turn_epoch = e;
            }
            last = pos;
        }
        // the epoch stated at x; nullopt: no checked header there
        std::optional<std::uint16_t> at(std::uint64_t x) const noexcept {
            if (first == 0 || x < first || x > last) return std::nullopt;
            return turn != 0 && x >= turn ? turn_epoch : epoch;
        }
    };
    // A header comparison (headers first; E-197: max bounds one request, not the comparison): the verified state
    // carried from page to page, and across the catch-up's requests to one peer. Its seed is its first request's held
    // `from` (ruling 60's input).
    struct HeaderFold {
        Hash32 seed{};
        std::uint64_t seed_pos = 0;
        Hash32 stop{};
        std::uint16_t max = 0;
        std::optional<CarrierTree::SideFold> st;  // after the last checked header
        std::uint64_t n = 0;                      // headers checked
        Hash32 last{};                            // the last checked header (the seed before any)
        std::uint64_t own_h = 0;                  // the greatest h among the checked headers
        U128 work{};                              // cum_work(seed) + the d of every checked header
        // F: the last header of the prefix, from the seed up, held on the best chain at its position (a seed off the
        // best chain: the seed, read as its newest common ancestor with the best chain)
        Hash32 f{};
        std::uint64_t f_pos = 0;
        bool fixed = false;                       // a header not held there (or a seed off the best chain) fixed F
        bool keep_above = true;                   // the ids above F are kept (F not deep when fixed)
        std::uint64_t above_from = 0;             // the position below above[0]
        std::vector<Hash32> above;                // the checked ids above F
        EpochRun epochs;                          // the epochs the checked headers state
        bool ended = false;                       // the caller's catch-up ended: no next page
        // a look: where its seed's chain left the own one, below the reach of an own switch, so it does not move (next_look)
        std::optional<std::uint64_t> deep;
    };
    // What the catch-up's comparison with a peer has shown of a chain: its checked headers' epochs and greatest Monero
    // height, and whether pages are left. In memory only.
    struct SeenChain {
        EpochRun epochs;
        std::uint64_t h = 0;
        bool open = false;

        bool states(std::uint64_t x, std::uint16_t e) const noexcept { return epochs.at(x) == std::optional<std::uint16_t>(e); }
    };
    // A wait at the activation position h_act, from since_s (clock_s_).
    struct LateWait {
        std::uint64_t h_act = 0;
        std::uint64_t since_s = 0;
        std::uint64_t h = 0;  // the mark: the checked Monero height it was taken for (0: an empty store's, or the clock)
    };
    struct HeaderRequest {
        Hash32 fork{};  // the held carrier the branch forks from
        Hash32 from{};  // this page's from
        Hash32 stop{};
        std::uint16_t max = 0;
        HeaderOwner owner = HeaderOwner::CatchUp;
        std::uint64_t sent_s = 0;  // this page's send
        bool arrived = false;      // a frame of its reply arrived: its P-53 clock stopped
        bool retired = false;      // no frame within P-53: its reply DROPs when it arrives
        bool first = false;        // a catch-up round's first request (the first after a link's first HELLO)
        bool look = false;         // the request of a look
        std::optional<HeaderFold> fold;  // the comparison this request carries
    };
    // What is kept of a link for its looks, as long as the link lives.
    struct LookLink {
        Hash32 tip{};                         // the newest share it sent unasked, where that has no place here (none: no sign)
        Hash32 parent{};                      // ... the parent that this share states
        std::uint64_t at_ms = 0;              // ... when it came
        std::uint64_t since_s = 0;            // ... since when the link has had such a share without a break
        Hash32 walked{};                      // the last walk from a held share down to the own best chain began here
        Hash32 at{};                          // ... and came down to this one
        Hash32 from{};                        // the held share that the look starts at (none: the own tip)
        std::optional<std::uint64_t> fork;    // ... and the position where its chain left the own one
        std::optional<std::uint64_t> near;    // a look found the fork there, within the journal: the next one once it is below
        std::optional<HeaderFold> place;      // the comparison so far, for the next look
        U128 most{};                          // the greatest sum of work that the link has shown above a fork
        std::uint64_t asked = 0;              // the open look's requests
        std::uint64_t brought = 0;            // ... and those of them that raised `most`
        std::optional<std::uint64_t> ended_s; // the end of the link's last look
        std::uint64_t rest_s = 0;             // no look before this time
        std::optional<Hash32> unproven;       // its one pair without a proof by headers: queued, or weighed and lost
        // for the owner's line (split) alone
        bool split = false;                   // a look was opened, and none has shown since that the own chain counts more
        bool heavier = false;                 // the last comparison: the link's chain counts more
        bool lighter = false;                 // ... or the own one
        bool bare = false;                    // the last look got no header, down to the lowest share held here
        std::optional<std::uint64_t> left_at; // where the link's chain left the own one, once a look has seen it

        // A comparison's end: `more`: the link's chain counts more than the own one.
        void counted(bool more) {
            split = heavier = more;
            lighter = !more;
        }
        // Its newest share has a place here: no sign, and nothing is said of a split any more.
        void together() {
            tip = Hash32{};
            split = heavier = lighter = bare = false;
            left_at.reset();
        }
        // The own chain is another one above the position `at`: where the link's chain leaves it is found anew.
        void moved(std::uint64_t at) {
            walked = Hash32{};
            near.reset();
            if (left_at && *left_at > at) left_at.reset();
        }
        // A chain was taken over: what was seen against the one before it goes. The pair, the turn and the rest stay.
        void taken_over() {
            moved(0);
            together();
            from = Hash32{};
            fork.reset();
            place.reset();
            most = U128{};
        }
    };
    struct OwnPow {
        Hash32 id{};
        Hash32 pow_hash{};
        std::optional<Hash32> seed;  // the seed its job was issued with (the own hash was made under it)
        bool differs = false;        // the own id checked under another seed: hashed by the node
        bool matched = false;        // the own id checked under its job's seed: the own hash used
    };

    static std::string hex32(const Hash32& h) { return pid_detail::hex(h); }
    // The state pointers at the node's own state.
    void point_own() {
        tree_ = &*own_tree_;
        store_ = &*own_store_;
        ar_ = &own_ar_;
        bodies_ = &own_bodies_;
        headers_ = &own_headers_;
        windows_ = &own_windows_;
        keys_ = &own_keys_;
        refs_ = &own_refs_;
        claims_ = nullptr;
        prefix_ = &own_prefix_;
    }
    static ::xmr::coin::Hash256 to_coin(const Hash32& h) {
        ::xmr::coin::Hash256 o;
        std::memcpy(o.data(), h.data(), kHashBytes);
        return o;
    }
    static Hash32 from_coin(const ::xmr::coin::Hash256& h) {
        Hash32 o{};
        std::memcpy(o.data(), h.data(), kHashBytes);
        return o;
    }
    static PathbTemplate status(PathbTemplate t, TemplateStatus s) {
        t.status = s;
        return t;
    }
    // The deferral of a template that waits for the Monero input `cause` of the block `id` (zero: for no block).
    PathbTemplate lacks(PathbTemplate& t, Missing cause, const Hash32& id) {
        t.fetch = id;
        if (id != Hash32{}) template_lacks_ = TemplateLacks{t.tip, MoneroInput{cause, id}};
        return status(t, TemplateStatus::Defer);
    }
    // The deferral of a template whose window reads a sealed bin that this node does not hold: its `fetch` is the carrier
    // to ask that bin at (template_bins). No block is missing.
    PathbTemplate lacks_bins(PathbTemplate& t, const Hash32& p_t) {
        const std::uint64_t bin = t.window.missing_bin;
        TemplateBins n = template_bins_.value_or(TemplateBins{});
        const CarrierNode* a = tree_->find(n.at);
        const BucketsAnchor held = anchor_of(n.at);
        if (a == nullptr || store_->best_at(a->pos) != n.at || !held.header_held ||
            bin_leaf_count(held.tip_record, store_->b0(), cfg_.p.open_bins) <= bin - store_->b0())
            n.at = store_->bucket_at(bin);
        if (n.first == 0) n.first = bin;
        n.tip = t.tip;
        n.p_t = p_t;
        n.hf = t.hf;
        n.bin = bin;
        template_bins_ = n;
        t.fetch = n.at;
        t.bins_first = n.first;
        t.bins_got = n.got;
        return status(t, TemplateStatus::Defer);
    }
    // The bin's body is held on the best chain.
    bool bin_held(std::uint64_t bin) const {
        const LaneView v = store_->view_at(store_->best_tip());
        return v.ok() && v.bucket(bin) != nullptr;
    }

    static StoreHead head_of(const PathbNodeConfig& cfg) {
        StoreHead h;
        h.identity = cfg.identity;
        h.genesis_id = cfg.identity.pool_id;
        h.h0 = cfg.identity.height + 1;
        h.rules_g = cfg.rules_g;
        h.s_base = encode_ratchet_state(genesis_ratchet_state(cfg.rules_g));
        return h;
    }

    void send(std::uint64_t peer, const std::vector<std::uint8_t>& f) {
        if (io_.send) io_.send(peer, f);
    }
    // The store the node writes: none after a load failure until the adoption batch replaces the failed store.
    PathbKv* store_kv() const noexcept { return load_failed_ ? nullptr : kv_; }

    void flood(const std::vector<std::uint8_t>& f, std::optional<std::uint64_t> except) {
        if (io_.flood) io_.flood(f, except);
    }

    RefLookup ref_lookup() {
        return [this](const Hash32& id) -> std::optional<XmrKeyRef> {
            const auto it = refs_->find(id);
            if (it == refs_->end()) return std::nullopt;
            return it->second;
        };
    }

    // From a body whose work was checked, and no other: a receipt taken in, or the carrier being placed.
    void learn_refs(const ReceiptBodyV3& r) {
        (*refs_)[key_ref_identity(r.payee)] = r.payee;
        if (r.owner) (*refs_)[key_ref_identity(*r.owner)] = *r.owner;
    }
    // The key references of a served bucket taken back into the store (each bound to its rows by the store).
    void learn_bucket_refs(const std::vector<XmrKeyRef>& refs) {
        for (const XmrKeyRef& k : refs) (*refs_)[key_ref_identity(k)] = k;
    }

    // A header in another form than its own rules', which the table has, does not decode.
    bool page_decodes(std::span<const std::uint8_t> frame, HeadersReply& rep) const {
        return decode_fc_headers(frame, cfg_.identity.chain_id, frame_bytes_headers(), cfg_.p, rep).ok()
               && std::none_of(rep.headers.begin(), rep.headers.end(), [this](const CarrierHeader& h) {
                      return h.other_form && has_rules(h.own.side.rules_epoch);
                  });
    }
    // The rows of one header of a page that need no hash, in their order: S1.3 #8 (t_origin == d), #7's fields, #11's seed;
    // those after the first that fails are not read. One function for the look ahead of a page (page_hashes) and for its
    // judgement (on_headers).
    struct HeaderRows {
        bool origin = false;
        HeaderFault fault = HeaderFault::None;
        HeaderInputs in;
        std::optional<SeedAnswer> seed;
        bool pass() const { return origin && !header_fields_verdict(fault) && seed.has_value(); }
    };
    HeaderRows header_rows(const CarrierHeader& h, std::uint64_t d) const {
        HeaderRows r;
        r.origin = h.own.side.t_origin == d;
        if (!r.origin) return r;
        r.in = io_.resolve_pr(h.own.blob.prev_id).in;
        r.fault = header_fields(h.own, encoded_length(h.own), r.in);
        if (!header_fields_verdict(r.fault) && io_.seed_of) r.seed = io_.seed_of(h.own.blob.prev_id);
        return r;
    }

    // RandomX itself. An exception from io.verify leaves as RandomxFailure (node-internal).
    bool randomx(const HashingBlob& blob, std::uint64_t d, const Hash32& seed) const {
        try {
            return io_.verify && io_.verify(blob, d, seed);
        } catch (const RandomxFailure&) {
            throw;
        } catch (const std::exception& e) {
            throw RandomxFailure(e.what());
        } catch (...) {
            throw RandomxFailure("RandomX: unknown failure");
        }
    }
    void keep_hash(const Hash32& id, std::uint64_t d, const Hash32& seed, bool ok) {
        const MemoKey k{id, d, seed};
        if (!memo_.emplace(k, ok).second) return;  // kept by another judgement meanwhile
        memo_order_.push_back(k);
        while (memo_order_.size() > memo_cap()) {
            memo_.erase(memo_order_.front());
            memo_order_.pop_front();
        }
    }
    // RandomX through the verified-body memo (a body is hashed once); the
    // node's own share returns its own hash's result when its job's seed is
    // the seed asked, and is hashed as any body otherwise. `unmade` (a page's):
    // that hash was asked for ahead and not computed: not asked for again.
    bool verify_memo(const HashingBlob& blob, std::uint64_t d, const Hash32& seed, const PageHash* unmade = nullptr) {
        const Hash32 id = receipt_id(blob);
        if (own_pow_ && own_pow_->id == id) {
            if (own_pow_->seed && *own_pow_->seed == seed) {
                own_pow_->matched = true;
                unsigned char h[32];
                std::copy(own_pow_->pow_hash.begin(), own_pow_->pow_hash.end(), h);
                return ::xmr::coin::check_hash(h, d);
            }
            own_pow_->differs = true;  // its own hash was not made under `seed`: hashed below
        }
        const MemoKey k{id, d, seed};
        if (const auto it = memo_.find(k); it != memo_.end()) return it->second;
        ++verify_calls_;
        if (unmade != nullptr && unmade->failed && unmade->d == d && unmade->seed == seed && receipt_id(unmade->blob) == id)
            std::rethrow_exception(unmade->failed);
        const bool ok = randomx(blob, d, seed);
        keep_hash(id, d, seed, ok);
        return ok;
    }
    std::size_t memo_cap() const noexcept { return static_cast<std::size_t>(2 * relay_horizons(cfg_.p).pending_cap); }

    AdmitEnv env() {
        return AdmitEnv{*tree_,
                        *store_,
                        *headers_,
                        *bodies_,
                        *io_.monero,
                        *windows_,
                        *keys_,
                        ref_lookup(),
                        cfg_.author,
                        cfg_.p,
                        cfg_.rp,
                        table(),
                        *ar_,
                        cfg_.identity.pool_id,
                        admit_j0(cfg_.p),
                        cfg_.buffers,
                        root_prev(),
                        io_.resolve_pr,
                        io_.seed_of,
                        [this](const HashingBlob& b, std::uint64_t d, const Hash32& s) { return verify_memo(b, d, s); },
                        alarm_,
                        claims_,
                        &cfg_.T,
                        first_least(),
                        &late_medians_,
                        [this](const Hash32& id, std::span<const std::uint8_t> f) { return judged_copy(id, f); }};
    }
    // The least height a share on position 0 stands above it, on the pool's network.
    std::uint64_t first_least() const noexcept { return first_share_least(cfg_.identity.network); }

    // P_t of the tree's lowest node: P_0 at position 0; a pruned tree's root, its own body's.
    Hash32 root_prev() const {
        const CarrierNode& g = tree_->genesis();
        if (g.pos != 0)
            if (const CarrierBodyV3* b = bodies_->get(g.id)) return b->own.blob.prev_id;
        return cfg_.genesis_prev;
    }

    // The carried bodies of a carrier frame this node holds no pending copy of.
    std::uint64_t carried_not_pending(std::span<const std::uint8_t> f) const {
        if (f.size() < kFrameHeaderBytes) return 0;
        CarrierBodyV3 c;
        if (decode_carrier_body_v3(f.data() + kFrameHeaderBytes, f.size() - kFrameHeaderBytes,
                                   CarrierLimits{cfg_.buffers.receipt, cfg_.p.r_max}, c) != WireError::None)
            return 0;
        std::uint64_t n = 0;
        for (const ReceiptBodyV3& b : c.carried) n += pending_.holds(receipt_id(b)) ? 0 : 1;
        return n;
    }

    std::optional<Hash32> prev_of(const Hash32& tip) const {
        if (tip == tree_->genesis().id && tree_->genesis().pos == 0) return cfg_.genesis_prev;
        const CarrierBodyV3* b = bodies_->get(tip);
        if (b == nullptr) return std::nullopt;
        return b->own.blob.prev_id;
    }

    TipWindow window_of(const Hash32& tip, const Hash32& p_t, std::uint8_t v) {
        const Hash32 author_id = key_ref_identity(cfg_.author);
        return windows_->get(tip, v, [&] {
            TipWindow w = evaluate_window_at(*store_, tip, p_t, *io_.monero, v, author_id);
            if (w.ok()) {  // each window evaluated once (the cache): what fired
                ++win_flags_.evaluated;
                win_flags_.n_dropped_bins += w.n_dropped_bins ? 1 : 0;
                win_flags_.n_cut_position += w.n_cut_position ? 1 : 0;
                win_flags_.outs_shortened += w.outs_dropped_bins || w.outs_cut_position ? 1 : 0;
                win_flags_.merged_back += w.merged_back ? 1 : 0;
            }
            return w;
        });
    }

    BucketsAnchor anchor_of(const Hash32& at) const {
        BucketsAnchor a;
        const CarrierNode* n = tree_->find(at);
        const CarrierBodyV3* b = bodies_->get(at);
        if (n == nullptr || b == nullptr || n->pos <= tree_->genesis().pos) return a;  // the tree's root: no parent
        const CarrierNode* par = tree_->find(n->parent);
        if (par == nullptr) return a;
        a.header_held = true;
        a.s_at = StateAt{cfg_.rp, cfg_.p.r_max, par->pos};
        a.tip_record = par->H;
        a.mmr_root = b->own.side.mmr_root;
        a.receipts_root = b->own.side.receipts_root;
        std::vector<Hash32> ids;
        for (const ReceiptBodyV3& r : b->carried) ids.push_back(receipt_id(r));
        a.carried_ids = ids;
        return a;
    }

    // The lowest floors of the open join holds (an item above every L, the zero id, reads a hold and never continues
    // it); nullopt: none open.
    std::optional<JoinServeFloors> held_floors(std::uint64_t now_s) {
        std::optional<JoinServeFloors> out;
        const JoinServeFloors none{UINT64_MAX, UINT64_MAX};
        for (auto it = hold_conns_.begin(); it != hold_conns_.end();) {
            const JoinServeFloors f = hold_.request(*it, now_s, Hash32{}, UINT64_MAX, none, cfg_.abandon_timeout_s);
            if (!hold_.holding(*it)) {
                it = hold_conns_.erase(it);
                continue;
            }
            if (!out) out = f;
            out->bodies = std::min(out->bodies, f.bodies);
            out->headers = std::min(out->headers, f.headers);
            ++it;
        }
        return out;
    }

    // monero_rows_floor for a tree whose lowest node is at `root` and a store whose first record is at `first` (at or
    // above the first one held). rows_floor's second record is the best tip's, for the receipts of the bins open there. It
    // decides only in a chain that spans fewer blocks than the open bins: from the first floor of a start
    // (first_rows_floor) the floor comes up to position 0's own window with it.
    std::optional<std::uint64_t> rows_floor_of(std::uint64_t root, std::uint64_t first) const {
        const LaneView v = store_->view_at(store_->best_tip());
        if (!v.ok()) return std::nullopt;
        const std::uint64_t tip = v.pos(), fin = seal_depth(cfg_.p), fresh = cfg_.p.fresh_max;
        const std::uint64_t windows =
                rows_floor(cfg_.p, v.record(root), v.record(std::max(tip > fin ? tip - fin : 0, first)));
        const std::uint64_t h_first = v.record(first);
        const std::uint64_t headers = h_first > fresh + 1 ? h_first - fresh - 1 : 0;
        return std::min(windows, headers);
    }

    // The node's own body horizon at the best tip L: min(s(L), L - P-04 + 1), s(L) = one position below the first
    // position x with H(x) >= f(L) - Fresh, f(L) the P-37 floor at the anchor (max(b0, H(anchor - J - J_0) -
    // 2 x (F + Fresh) + 1)), the anchor base_pos + 1 (the lowest best tip a switch of this session reaches), x searched
    // in [the first record above genesis, q0 - 1], q0 = max(base_pos + 1, L - J + 1) (the store head's base);
    // P-04 = max(the backfill formula, J). J: the larger of the depth the node runs with and prune_for_depth (the
    // anchor stays this session's).
    std::uint64_t own_body_horizon() const {
        const std::uint64_t tip = store_->tip_pos();
        const std::uint64_t J = std::max(store_->journal_depth(), cfg_.prune_for_depth);
        const std::uint64_t p04 = std::max(relay_horizons(cfg_.p).backfill, J);
        const std::uint64_t back = tip + 1 > p04 ? tip + 1 - p04 : 0;
        const std::uint64_t q0 = std::max(head_.base_pos + 1, tip + 1 > J ? tip + 1 - J : 0);
        const LaneView v = store_->view_at(store_->best_tip());
        const std::uint64_t lo = std::max(tree_->genesis().pos + 1, store_->first_record_pos());
        if (!v.ok() || q0 == 0 || q0 - 1 > tip || q0 - 1 < lo) return std::min(back, q0 > 0 ? q0 - 1 : 0);
        const std::uint64_t anchor = store_->base_pos() + 1;
        const std::uint64_t j0 = admit_j0(cfg_.p);
        const std::uint64_t dj = J > UINT64_MAX - j0 ? UINT64_MAX : J + j0;
        const std::uint64_t at = anchor > dj ? anchor - dj : 0;
        const std::uint64_t ha = v.record(std::max(at, lo));
        const std::uint64_t span2 = 2 * (cfg_.p.open_bins + cfg_.p.fresh_max);
        const std::uint64_t f = std::max(store_->b0(), (ha > span2 ? ha - span2 : 0) + 1);
        const std::uint64_t floor_h = f > cfg_.p.fresh_max + 1 ? f - cfg_.p.fresh_max - 1 : 0;
        // H is monotone along the chain: the first x in [lo, q0 - 1] with H(x) > floor_h
        std::uint64_t a = lo, b = q0 - 1;
        while (a < b) {
            const std::uint64_t m = a + (b - a) / 2;
            if (v.record(m) > floor_h)
                b = m;
            else
                a = m + 1;
        }
        return std::min(a > 0 ? a - 1 : 0, back);
    }

    static ServeResult token(ServeResult r, FrameToken t) {
        r.token = t;
        return r;
    }
    static NodeEventResult node_internal() {
        NodeEventResult r;
        r.action = NodeAction::NodeInternal;
        return r;
    }

    // A store write failed, or the launch sign was refused: nothing is judged after either.
    bool stopped() const noexcept { return poisoned_ || sign_refused_; }

    // The store holds a carrier above the first position: the launch sign says so before a frame of that chain leaves
    // the node. Written once per session. Refused while a launch order can count here (launch_sign_needed): the node
    // stops (stopped); the store's batch is good, so no poison mark. Refused on any other node: it goes on, and the next
    // carrier that extends the best chain, or the next adoption, tries again: there the store's batch was just written
    // to the same disk. A node that went on once does not stop for the sign later: its frames are out.
    void sign_chain() {
        if (signed_ || sign_refused_ || at_first_position() || store_kv() == nullptr || !io_.sign_chain) return;
        if (io_.sign_chain()) {
            signed_ = true;
            sign_owed_ = false;
        } else if (sign_owed_ ||
                   !launch_sign_needed(cfg_.launch, cfg_.identity.form == GenesisForm::Derived, starting_depth())) {
            sign_owed_ = true;
        } else {
            sign_refused_ = true;
        }
    }

    // A store write failed (3.3): the latch (nothing is judged after it), the
    // status alarm, and the poison mark (the next load is a load failure).
    void poison(const Hash32& at) {
        if (poisoned_) return;
        poisoned_ = true;
        alarm_.raise(RowId::None, Basis::Computed, at, Missing::NodeInternal);
        if (PathbKv* kv = store_kv()) (void)commit_lane_batch(*kv, poison_batch(cfg_.record_chain));
    }

    // An upper bound of the headers one FC_HEADERS frame holds (each header holds
    // at least its hashing blob).
    std::uint64_t headers_frame_fit() const {
        const std::uint64_t fb = frame_bytes_headers();
        return fb > kHeadersFrameHeadBytes ? (fb - kHeadersFrameHeadBytes) / kHashingBlobMinBytes : 0;
    }

    // A join attempt's page: the headers ending at x = stop (zero: the best
    // tip), chosen from x down while they are bound here and fit one frame, at
    // most max, never position 0; first_pos = pos(x) - n + 1 (n = 0: 0).
    // The prefix headers ending at position p (linked down by their tips), at most max and one frame.
    HeadersReply prefix_page(std::uint64_t p, std::uint64_t max) const {
        HeadersReply r{cfg_.identity.chain_id, 0, {}};
        const std::uint64_t fb = frame_bytes_headers();
        const std::uint64_t room = fb > kHeadersFrameHeadBytes ? fb - kHeadersFrameHeadBytes : 0;
        std::uint64_t bytes = 0;
        std::vector<CarrierHeader> page;  // newest first
        Hash32 want{};
        for (std::uint64_t x = p; x >= 1 && page.size() < max; --x) {
            const auto it = prefix_->find(x);
            if (it == prefix_->end() || (!page.empty() && receipt_id(it->second.own) != want)) break;
            const std::optional<std::uint64_t> hb = framed_header_bytes(it->second);
            if (!hb || bytes + *hb > room) break;
            bytes += *hb;
            page.push_back(it->second);
            want = it->second.own.side.tip;
        }
        if (page.empty()) return r;
        r.first_pos = p - page.size() + 1;
        r.headers.assign(page.rbegin(), page.rend());
        return r;
    }

    HeadersReply joiner_page(const Hash32& stop, std::uint64_t max) const {
        HeadersReply r{cfg_.identity.chain_id, 0, {}};
        const Hash32 x = stop == Hash32{} ? tree_->best().id : stop;
        // a stop below the joined tree's lowest node: the prefix headers from it down
        if (tree_->find(x) == nullptr && prefix_ != nullptr)
            for (auto it = prefix_->rbegin(); it != prefix_->rend(); ++it)
                if (receipt_id(it->second.own) == x) return prefix_page(it->first, max);
        std::vector<CarrierHeader> above;  // x's bound variants above the placed carriers, newest first
        Hash32 y = x;
        for (std::size_t guard = 0; tree_->find(y) == nullptr; ++guard) {
            const std::optional<Hash32> bd = headers_->bound_digest(y);
            const HeaderVariant* v = bd ? headers_->variant(y, *bd) : nullptr;
            if (v == nullptr || guard > headers_->size()) return r;  // x is not bound at this node
            above.push_back(v->header);
            y = v->header.own.side.tip;
        }
        const CarrierNode* n = tree_->find(y);
        const std::uint64_t top = n->pos + above.size();  // pos(x)
        const std::uint64_t fb = frame_bytes_headers();
        const std::uint64_t room = fb > kHeadersFrameHeadBytes ? fb - kHeadersFrameHeadBytes : 0;
        std::uint64_t bytes = 0;
        std::vector<CarrierHeader> page;  // newest first
        const auto take = [&](const CarrierHeader& h) {
            if (page.size() >= max) return false;
            const std::optional<std::uint64_t> hb = framed_header_bytes(h);
            if (!hb || bytes + *hb > room) return false;
            bytes += *hb;
            page.push_back(h);
            return true;
        };
        bool more = true;
        for (const CarrierHeader& h : above)
            if (!take(h)) {
                more = false;
                break;
            }
        // down the placed chain: a carrier's header from its body, a claimed prefix node's from the prefix headers
        // (a joined node), then the prefix headers below its lowest node (E-102's header floor)
        Hash32 want{};
        std::uint64_t pos = 0;
        for (const CarrierNode* c = n; more && c != nullptr && c->pos > 0;) {
            const CarrierBodyV3* b = bodies_->get(c->id);
            const CarrierHeader* ph = nullptr;
            if (b == nullptr && prefix_ != nullptr)
                if (const auto it = prefix_->find(c->pos); it != prefix_->end() && receipt_id(it->second.own) == c->id)
                    ph = &it->second;
            if (b == nullptr && ph == nullptr) {
                more = false;  // not held here
                break;
            }
            const CarrierHeader hdr = b != nullptr ? header_of(*b) : *ph;
            if (!take(hdr)) {
                more = false;  // the frame is full
                break;
            }
            want = hdr.own.side.tip;  // the header's own parent link
            pos = c->pos;
            const CarrierNode* below = tree_->find(want);
            c = below != nullptr && below->pos + 1 == pos ? below : nullptr;  // a joined tree's root has no node below
        }
        for (; more && prefix_ != nullptr && pos > 1; --pos) {
            const auto it = prefix_->find(pos - 1);
            if (it == prefix_->end() || receipt_id(it->second.own) != want || !take(it->second)) break;
            want = it->second.own.side.tip;
        }
        if (page.empty()) return r;
        r.first_pos = top - page.size() + 1;
        r.headers.assign(page.rbegin(), page.rend());
        return r;
    }

    // ---- the joiner's hookup ----
    // The full node's own chain as A (a deep switch; ruling 47 JC-6 (a)):
    // on_chain = A's best chain, never "held"; no x1; the journal base; the
    // bound work of positions 1 .. tip kept along the best chain (each position
    // counted once, a switch recounting above its fork; an unchanged chain the
    // same instance; a prune keeps the work counted below its floor, stored
    // in the prune batch; a tree loaded from a pruned store counts from its
    // root, the stored work below it loaded); the open-bin placements of the
    // best chain.
    class FullNodeA final : public AdoptedChain {
    public:
        explicit FullNodeA(const PathbNode& n) : n_(&n) {}
        bool holds(const Hash32& id) const override { return n_->tree_->find(id) != nullptr; }
        bool on_chain(const Hash32& id) const override {
            const CarrierNode* c = n_->tree_->find(id);
            return c != nullptr && n_->store_->best_at(c->pos) == id;
        }
        std::optional<std::uint64_t> pos_of(const Hash32& id) const override {
            const CarrierNode* c = n_->tree_->find(id);
            if (c == nullptr) return std::nullopt;
            return c->pos;
        }
        // a joined store restarted: its x1 (K_BLO - 1); a full node's own chain: none
        std::optional<std::uint64_t> joined_x1() const override {
            return lo_edge_ > 0 ? std::optional<std::uint64_t>(lo_edge_ - 1) : std::nullopt;
        }
        std::uint64_t store_base() const override { return n_->store_->base_pos(); }
        Hash32 tip() const override { return n_->store_->best_tip(); }
        std::uint64_t open_placements() const override { return open_bin_placements(*n_->store_); }
        std::optional<WorkSeed> seed_at(const Hash32& id) const override {
            const CarrierNode* c = n_->tree_->find(id);
            std::optional<CarrierTree::SideFold> f = c ? n_->tree_->side_fold_at(id) : std::nullopt;
            if (!f) return std::nullopt;
            return WorkSeed{std::move(*f), c->cum_work};
        }
        std::optional<ChainTip> best() const override {
            const CarrierNode& b = n_->tree_->best();
            return ChainTip{b.cum_work, b.id};
        }
        std::optional<U128> work_at(const Hash32& id) const override { return tree_work_at(*n_->tree_, id); }
        std::shared_ptr<const BoundWork> bound_work() const override {
            sync();
            return profile_;
        }
        std::optional<VoteSide> vote() const override { return n_->own_vote(); }
        void reset() {
            counted_.clear();
            counted_at_.clear();
            below_.clear();
            unwritten_.clear();
            lo_edge_ = 0;
            profile_ = whole();
        }
        // A loaded store: the bound work stored below its floor (K_BWORK), by height, and the lower edge of the
        // count (K_BLO: x1 + 1 of a joined store; 0: none, from the tree's root).
        void seed_below(std::map<std::uint64_t, U128> below, std::uint64_t lo_edge = 0) {
            reset();
            below_ = std::move(below);
            lo_edge_ = lo_edge;
            profile_->at = below_;
            profile_->from_start = lo_edge == 0;  // a prune keeps the work below the floor; a joined store has none there
        }
        // A prune: the positions below `pos` leave the count's bookkeeping (counted first); their work stays in the
        // profile, held as the work below the floor (written with the prune batch).
        void forget_below(std::uint64_t pos) {
            sync();
            if (pos <= lo_) return;
            const std::size_t k = static_cast<std::size_t>(std::min<std::uint64_t>(counted_.size(), pos - lo_));
            for (std::size_t i = 0; i < k; ++i) {
                const Counted& c = counted_[i];
                below_[c.h] = ::c2pool::xmr::native::u128_add(below_[c.h], U128{c.d, 0});
                unwritten_.insert(c.h);
                if (const auto it = counted_at_.find(c.h); it != counted_at_.end() && --it->second == 0)
                    counted_at_.erase(it);
            }
            counted_.erase(counted_.begin(), counted_.begin() + static_cast<std::ptrdiff_t>(k));
            lo_ += k;
        }
        // The heights whose work below the floor the store does not hold yet.
        std::map<std::uint64_t, U128> below_unwritten() const {
            std::map<std::uint64_t, U128> out;
            for (const std::uint64_t h : unwritten_) out[h] = below_.at(h);
            return out;
        }
        void below_written() { unwritten_.clear(); }
        const std::map<std::uint64_t, U128>& below() const noexcept { return below_; }

    private:
        struct Counted {
            Hash32 id{};
            std::uint64_t h = 0;
            std::uint64_t d = 0;
        };
        // A count from position 1 on.
        static std::shared_ptr<BoundWork> whole() {
            auto w = std::make_shared<BoundWork>();
            w->from_start = true;
            return w;
        }
        BoundWork& for_write() const {
            if (profile_.use_count() > 1) profile_ = std::make_shared<BoundWork>(*profile_);
            return *profile_;
        }
        void sync() const {
            const BinStore& st = *n_->store_;
            // from position 1, or from the root of a tree loaded from a pruned store; a joined store's from its x1 + 1
            if (counted_.empty()) lo_ = std::max<std::uint64_t>({1, n_->tree_->genesis().pos, lo_edge_});
            const std::uint64_t lo = lo_;
            const std::uint64_t top = st.tip_pos();
            const std::size_t want = top >= lo ? static_cast<std::size_t>(top - lo + 1) : 0;
            std::size_t keep = std::min(counted_.size(), want);
            while (keep > 0 && st.best_at(lo + keep - 1) != counted_[keep - 1].id) --keep;
            if (keep == counted_.size() && keep == want) return;
            BoundWork& w = for_write();
            while (counted_.size() > keep) {
                const Counted c = counted_.back();
                counted_.pop_back();
                const auto it = counted_at_.find(c.h);
                if (it == counted_at_.end()) continue;
                if (--it->second == 0) {
                    counted_at_.erase(it);
                    // the work below the floor at this height stays
                    if (const auto bt = below_.find(c.h); bt != below_.end())
                        w.at[c.h] = bt->second;
                    else
                        w.at.erase(c.h);
                } else {
                    w.at[c.h] = bound_work_minus(w.at[c.h], U128{c.d, 0});
                }
            }
            for (std::uint64_t x = lo + counted_.size(); x <= top; ++x) {
                const std::optional<Hash32> id = st.best_at(x);
                const CarrierNode* c = id ? n_->tree_->find(*id) : nullptr;
                if (c == nullptr) break;
                w.add(c->h, c->d);
                ++counted_at_[c->h];
                counted_.push_back(Counted{*id, c->h, c->d});
            }
        }
        const PathbNode* n_;
        mutable std::uint64_t lo_ = 1;  // the position of counted_[0]
        mutable std::vector<Counted> counted_;
        mutable std::map<std::uint64_t, std::uint64_t> counted_at_;
        std::map<std::uint64_t, U128> below_;  // the work counted below the prune floor, by height
        std::uint64_t lo_edge_ = 0;            // the count's lower edge (K_BLO); 0: none
        std::set<std::uint64_t> unwritten_;    // its heights not yet in the store
        mutable std::shared_ptr<BoundWork> profile_ = whole();
    };

    void init_join() {
        tree_->watch_votes(cfg_.T);
        follow_table();
        join_in_.p = cfg_.p;
        join_in_.rp = cfg_.rp;
        join_in_.T = cfg_.T;
        join_in_.pool_id = cfg_.identity.pool_id;
        join_in_.b0 = cfg_.identity.height + 1;
        join_in_.first_least = first_least();
        join_in_.genesis_prev = cfg_.genesis_prev;
        join_in_.rules_g = cfg_.rules_g;
        join_in_.journal_depth = cfg_.journal_depth;
        join_in_.monero = io_.monero;
        join_in_.author = cfg_.author;
        join_in_.buffers = cfg_.buffers;
        join_in_.headers_frame_bytes = frame_bytes_headers();
        join_in_.bucket_frame_bytes = cfg_.bucket_policy.frame_bytes;
        join_in_.chain_id = cfg_.identity.chain_id;
        join_in_.key_cache_bytes = cfg_.key_cache_bytes;
        join_in_.resolve_pr = io_.resolve_pr;
        join_in_.seed_of = io_.seed_of;
        join_in_.randomx = [this](const HashingBlob& b, std::uint64_t d, const Hash32& seed) { return verify_memo(b, d, seed); };
        join_in_.late_medians = &late_medians_;
        join_in_.fetch_context = io_.fetch_context;
        join_in_.now_ms = [this] { return transport_ != nullptr ? transport_->now_ms() : 0; };
        join_in_.monero_level = [this] { return !io_.monero_synced || io_.monero_synced(); };
        joiner_.emplace(join_in_, cfg_.abandon_timeout_s);
        joiner_->set_on_take([this](JoinedState& s) { return has_room(s); });
        refresh_own_chain();
    }

    // The node's own chain is A while it is a full node holding a chain of its
    // own (an empty store at position 0 and a load failure have none).
    void refresh_own_chain() {
        if (!joiner_ || joined_ != nullptr) return;
        joiner_->set_own_chain(has_own_chain() ? &own_chain_ : nullptr);
    }
    // A chain of its own: the best tip above position 0, on the store's chain or on an adopted one; a load failure has
    // none. It is the joiner's A.
    bool has_own_chain() const noexcept { return !load_failed_ && tree_->best().pos > 0; }

    // A joined store, in its session (the adopted state) or after a restart (K_BLO).
    bool joined_store() const noexcept { return joined_ != nullptr || resumed_x1_.has_value(); }
    // Its x1 (nullopt: not a joined store, or a young chain).
    std::optional<std::uint64_t> joined_x1_now() const {
        if (joined_ != nullptr) return joined_->young ? std::nullopt : std::optional<std::uint64_t>(joined_->x1);
        return resumed_x1_;
    }
    // Its claimed leaves: bin -> the at header the leaf was proved against (3.7a, E-72).
    std::map<std::uint64_t, AtHeader>& claimed_map() { return joined_ != nullptr ? joined_->claimed : resumed_claimed_; }
    const std::map<std::uint64_t, AtHeader>& claimed_map() const {
        return joined_ != nullptr ? joined_->claimed : resumed_claimed_;
    }
    // A leaf adopted as a claim, kept in the store (K_BCLAIM) so that a restart judges with it.
    void claim_leaf(std::uint64_t bin, const AtHeader& at) {
        LaneBatch b;
        put_claim(b, bin, at);
        write_rows(b);
    }
    void put_claim(LaneBatch& b, std::uint64_t bin, const AtHeader& at) {
        claimed_map()[bin] = at;
        b.put(store_keys::bclaim(cfg_.record_chain, bin), encode_bclaim(BclaimRecord{bin, at.id, at.digest}));
    }
    // A batch of rows into the node's store, if it has one; one that fails poisons it, as any.
    void write_rows(const LaneBatch& b) {
        PathbKv* kv = store_kv();
        if (kv != nullptr && !b.ops.empty() && !commit_lane_batch(*kv, b)) poison(store_->best_tip());
    }
    // The window at a tip at hf 16 reads a claimed leaf (JoinedState::window_reads_claimed, from the node's state).
    bool window_reads_claimed_now(const Hash32& tip) {
        const std::map<std::uint64_t, AtHeader>& claimed = claimed_map();
        if (claimed.empty()) return false;
        const std::optional<Hash32> pt = prev_of(tip);
        if (!pt) return false;
        const TipWindow tw = window_of(tip, *pt, kHf16);
        return window_reads(tw, claimed.rbegin()->first);
    }

    // The claim view of a joined store after a restart (K_BLO): the joined state's view after L (JoinClaims, phase
    // AfterL) from what the store keeps: x1 = K_BLO - 1, the joined MMR's first leaf, the claimed leaves (K_BCLAIM).
    class ResumedClaims final : public ClaimView {
    public:
        explicit ResumedClaims(PathbNode& n) : n_(&n) {}
        void set_x1(std::uint64_t x1) { x1_ = x1; }
        Basis basis(RowClass k, const Hash32& tip, std::uint64_t x) const override {
            switch (k) {
                case RowClass::Retarget:  // a window that reads the claimed prefix or span
                    return x <= x1_ + n_->cfg_.p.retarget_span ? Basis::ClaimLeaf : Basis::Computed;
                case RowClass::ForkRecord:  // a fork node at x <= x1 (per operator ruling)
                    return x <= x1_ + 1 ? Basis::ClaimLeaf : Basis::Computed;
                case RowClass::Coinbase:
                    if (x <= x1_) return Basis::NotComputed;
                    return n_->window_reads_claimed_now(tip) ? Basis::ClaimLeaf : Basis::Computed;
                case RowClass::Roots:
                    if (x <= x1_) return Basis::NotComputed;
                    return n_->store_->first_leaf() > 0 ? Basis::ClaimLeaf : Basis::Computed;
                default: return Basis::Computed;
            }
        }
        Basis header_binding(const Hash32& id, const Hash32& header_digest) const override {
            if (const CarrierNode* c = n_->tree_->find(id); c != nullptr) return c->pos <= x1_ ? Basis::NotComputed : Basis::Computed;
            const HeaderVariant* y = n_->headers_->variant(id, header_digest);
            if (y == nullptr) return Basis::NotComputed;
            const CarrierNode* pn = n_->tree_->find(y->header.own.side.tip);
            return pn == nullptr || pn->pos < x1_ ? Basis::NotComputed : Basis::Computed;
        }
        bool judge_copy(std::uint64_t, const Hash32&) const override { return true; }
        bool leaf_servable(std::uint64_t bin) const override {
            const BinStore& st = *n_->store_;
            if (n_->resumed_claimed_.count(bin) != 0) return false;  // an adopted leaf (a claim)
            return !(bin >= st.b0() && bin - st.b0() < st.first_leaf());
        }
        bool at_servable(const Hash32& at_id, const Hash32& at_digest) const override {
            const CarrierNode* c = n_->tree_->find(at_id);
            if (c == nullptr || c->pos <= x1_) return false;
            const CarrierBodyV3* b = n_->bodies_->get(at_id);
            if (b == nullptr) return false;
            const std::optional<Hash32> dg = header_digest(header_of(*b));
            return dg && *dg == at_digest;
        }
        bool rests_on_claims() const override { return false; }

    private:
        PathbNode* n_;
        std::uint64_t x1_ = 0;
    };

    // The node's own switch at a fork position takes the joiner path: below the
    // journal base (one depth measure); a joined node also at or below its x1
    // (in its session, and after a restart from K_BLO).
    bool deep_switch(std::uint64_t fork) const {
        if (joined_ != nullptr) return own_switch_path(*joined_, fork) == SwitchPath::Joiner;
        if (const std::optional<std::uint64_t> x1 = own_chain_.joined_x1(); x1 && fork <= *x1) return true;
        return fork < store_->base_pos();
    }

    // The table follows the own chain: at a start, at an adoption and at every change of the best tip, both ways. The work
    // mark goes up when it becomes another table, not each time it is set.
    void follow_table() {
        const VoteSeen s = vote_from(*tree_, *store_, cfg_.p, cfg_.rp, cfg_.T);
        const EpochTable now = table_of_chain(cfg_.rp, s.rs, s.pos + 1, cfg_.T);
        if (!(now == tree_->epoch_table())) raise_mark();
        tree_->set_epoch_table(now);
    }
    // Under the node lock (work_mark).
    void raise_mark() noexcept { work_mark_.fetch_add(1); }
    // The own chain's side of a vote of the full table (its state and its activation record); nullopt: none.
    std::optional<VoteSide> own_vote() const {
        const VoteSeen s = vote_from(*tree_, *store_, cfg_.p, cfg_.rp, cfg_.T);
        return vote_side(cfg_.rp, s.rs, s.pos, *ar_, cfg_.T);
    }
    // A comparison forking at `fork` is on the other side of a vote the own chain holds the activation position of: it
    // forks below that position and states another epoch there. One tree holds one side of a vote, so such a fork is
    // deep. The journal base does not rise: a fork between two branches of one side stays with the journal.
    bool other_side(const HeaderFold& f, std::uint64_t fork) const {
        const std::optional<VoteSide> v = own_vote();
        if (!v || fork >= v->h_act) return false;
        const std::optional<std::uint16_t> e = f.epochs.at(v->h_act);
        return e && *e != v->epoch;
    }
    // ... and it forks below that position, but no checked header stands there or above yet: its side is not known.
    bool vote_unread(const HeaderFold& f, std::uint64_t fork) const {
        const std::optional<VoteSide> v = own_vote();
        return v && fork < v->h_act && f.epochs.last < v->h_act;
    }

    // ---- a late node of a passed vote ----
    // The question before a job at the activation position x of a passed vote: does a checked chain of a linked peer
    // state the old epoch at x and reach more than open_bins Monero heights beyond the node's own carrier at x - 1? Then
    // the pool went on without the new rules and this node waits (late_mark). Asked after a checked page, a change of
    // the best tip, at each tick, before a template and before an own share is placed. With no such chain in sight the
    // node takes the new rules.
    void late_question() {
        late_open_ = false;
        if (rests_on_claims()) return;
        const CarrierNode& b = tree_->best();
        // the wait is over when the best tip is at or past the marked position, or when the height a node with a chain was
        // marked for is no more than open_bins above that chain now: it is level, and the question decides as for any other
        if (late_ && (b.pos >= late_->h_act || (late_->h != 0 && late_->h <= b.H + cfg_.p.open_bins))) {
            late_.reset();
            paused_.clear();  // the comparisons were made against the tip below it
            moved_to_.clear();
        }
        if (!moved_to_.empty() && !follows_peers()) {  // the same for a node that gave no work for want of the new rules
            paused_.clear();
            moved_to_.clear();
        }
        const std::uint64_t x = b.pos + 1;
        if (late_ || !vote_acts(cfg_.rp, b.rs, x, table())) return;
        for (const auto& [peer, s] : seen_) {
            if (!s.states(x, b.rs.epoch_cur)) continue;
            if (s.h > b.H + cfg_.p.open_bins) {
                late_mark(x, s.h);
                return;
            }
            late_open_ = late_open_ || s.open;
        }
        // one clock for the node and this position: another page, a pause or another peer does not start it again
        if (late_open_ && (!late_clock_ || late_clock_->h_act != x)) late_clock_ = LateWait{x, clock_s_};
    }
    // The joiner's attempt ended at the hold: the server's chain went past the activation position vote_at of a passed
    // vote with the old rules. A node without a chain of its own waits at once. A node with one waits when that chain
    // reaches more than open_bins Monero heights beyond its own best tip, at the height the attempt checked (vote_h): it is
    // that far behind, and at work it could come to vote_at alone, whether its peers still serve it header pages or not.
    // Else it works on; at the position before vote_at late_question asks. The mark of a node with a chain carries that
    // height, so it ends when the node is level with it. A HELLO's height is a claim and stops no node.
    void late_hold(std::uint64_t vote_at, std::uint64_t vote_h) {
        if (has_own_chain() && vote_h <= tree_->best().H + cfg_.p.open_bins) return;
        late_mark(vote_at, has_own_chain() ? vote_h : 0);
    }
    // A turn of the comparison ended at a passed vote's hold, and the node has a chain of its own, on which it gives jobs
    // meanwhile (gate_holds): does it wait below that vote, as where nothing is compared? Asked in that turn's own step,
    // and before a job, where the chain rose after it.
    void own_vote_end() {
        if (!has_own_chain()) return;
        if (const std::optional<Joiner::VoteEnd> v = joiner_->take_vote_end()) late_hold(v->at, v->h);
    }
    // The mark: the node waits below h_act (0: no such position; a best tip at or past it: no wait). It goes when the
    // best tip reaches h_act, when the node is level with h, the checked height it was taken for (0: an empty store, never
    // asked again), or when a joined state is adopted; nothing of it is stored.
    void late_mark(std::uint64_t h_act, std::uint64_t h) {
        if (late_ || h_act == 0 || tree_->best().pos >= h_act) return;
        late_ = LateWait{h_act, clock_s_, h};
        late_open_ = false;
    }
    // Does this node follow the chains its linked peers move to, beyond what it can place: while it waits (late_mark), while
    // it gives no work for want of the new rules (outdated), and as long as it knows of a chain under such rules, which can
    // come to count more than its own again.
    bool follows_peers() const { return late_ || joiner_->other_rules().has_value() || outdated(); }
    // The last carrier of the checked branch that the tree holds, F or above it; nullptr: F is deep.
    const CarrierNode* last_held(const HeaderFold& f) const {
        if (!f.keep_above) return nullptr;
        const CarrierNode* n = tree_->find(f.f);
        for (const Hash32& id : f.above) {
            const CarrierNode* c = tree_->find(id);
            if (c == nullptr) break;
            n = c;
        }
        return n;
    }
    // The checked branch, followed as far as the tree holds it, ends where a vote takes effect: the state of its last
    // held carrier takes the new rules at the next position, and the branch's header there states the old epoch.
    bool stops_at_vote(const HeaderFold& f) const {
        const CarrierNode* n = last_held(f);
        if (n == nullptr || !vote_acts(cfg_.rp, n->rs, n->pos + 1, table())) return false;
        return f.epochs.at(n->pos + 1) == std::optional<std::uint16_t>(n->rs.epoch_cur);
    }
    // ... or where rules take effect that this program does not know: the state of that carrier, which this node judged,
    // shows the vote, and the branch's header at the next position states the next epoch.
    bool takes_other_rules(const HeaderFold& f) const {
        const CarrierNode* n = last_held(f);
        if (n == nullptr) return false;
        const std::optional<std::uint64_t> at = unknown_vote_at(cfg_.rp, n->rs, n->pos + 1, cfg_.T);
        return at && *at <= n->pos + 1
               && f.epochs.at(n->pos + 1) == std::optional<std::uint16_t>(static_cast<std::uint16_t>(n->rs.epoch_cur + 1));
    }
    // The full table has the rules of epoch `e`.
    bool has_rules(std::uint32_t e) const { return rules_of_table(cfg_.T, e).has_value(); }
    // The lowest carrier above F whose header states another epoch than those below it, where this program has not its rules.
    std::optional<Hash32> change_above(const HeaderFold& f) const {
        const std::uint64_t n = f.epochs.turn > f.above_from ? f.epochs.turn - f.above_from : 0;  // its place in f.above
        if (!f.keep_above || n == 0 || n > f.above.size() || has_rules(f.epochs.turn_epoch)) return std::nullopt;
        return f.above[n - 1];
    }
    // The comparison with `peer` is over: its paused state and what it has shown go.
    void drop_comparison(std::uint64_t peer) {
        paused_.erase(peer);
        seen_.erase(peer);
        one_header_.erase(peer);
        if (const auto l = looks_.find(peer); l != looks_.end()) l->second.place.reset();
    }

    // A (candidate, server) pair for the joiner (P-52; the server's link).
    // True: the pair was offered (the server's link held).
    bool offer(const Hash32& candidate, std::uint64_t peer, const U128& claimed, bool root_evidence = false,
               const std::optional<Hash32>& proved = std::nullopt) {
        const auto it = links_.find(peer);
        if (it == links_.end()) return false;
        U128 work = claimed;
        if (const auto pt = peers_.find(peer); pt != peers_.end() && pt->second.best_tip == candidate && work.lo == 0 && work.hi == 0)
            work = pt->second.best_cum_work;  // the server's claimed work for its HELLO tip
        joiner_->offer(candidate, *it->second, work, root_evidence, proved);
        return true;
    }
    // While the node compares: the HELLO tip of each server it waits for is a candidate, at an empty store too (its
    // catch-up from position 0 goes on beside it). A server that names no tip above what this node holds has nothing to
    // compare; one with its verdict is not offered again.
    void offer_servers() {
        for (const auto& [peer, t] : peers_) {
            const JoinServers::Server* s = joiner_->servers().of(peer);
            if (s != nullptr && s->member && !s->done && !holds_tip(t.best_tip)) (void)offer(t.best_tip, peer, t.best_cum_work);
        }
    }
    // The tip each linked peer names now, where this node does not hold it: the newest carrier it sent while the node
    // compared (named_), else its HELLO's.
    std::vector<std::pair<std::uint64_t, Hash32>> named_tips() const {
        std::vector<std::pair<std::uint64_t, Hash32>> v;
        for (const auto& [peer, t] : peers_) {
            const auto n = named_.find(peer);
            const Hash32& tip = n != named_.end() ? n->second : t.best_tip;
            if (!holds_tip(tip)) v.emplace_back(peer, tip);
        }
        return v;
    }

    // The at header (id and digest) of a carrier this node placed.
    AtHeader at_header(const Hash32& at) const {
        const CarrierBodyV3* b = bodies_->get(at);
        return AtHeader{at, b ? header_digest(header_of(*b)).value_or(Hash32{}) : Hash32{}};
    }

    // Before a completed chain is taken, and before anything is written or deleted for it: the old shares that stay
    // (read_old_bins) have the free room that their rows take. No: that chain waits (Joiner::set_on_take, lacks_room). Room
    // that is not known does not hold it back. What else the store writes then is not in the figure.
    bool has_room(JoinedState& s) {
        if (kv_ == nullptr) return true;
        if (lacks_room()) return false;
        carried_.emplace(read_old_bins(*kv_, cfg_.record_chain, *s.store));
        const std::optional<PathbKv::Room> r = kv_->room();
        if (!carried_->read || !r || r->free >= carried_->bytes) return true;
        store_room_ = StoreRoom{carried_->bytes, r->free, r->path};
        room_said_due_ = true;
        s.store->drop_below(carried_->bins);
        carried_.reset();
        return false;
    }

    // The adopted state becomes the node's (3.3, 3.3a): its tree, store, AR,
    // header index, bodies, references, caches and claim view; what waits here
    // and counts on the adopted chain too goes on waiting (keep_waiting), the
    // rest of the pending set, the peers' parked frames and the requests go;
    // the adoption batch into an EMPTY store (the poison mark cleared
    // with it). False: the batch was not committed (the store poisoned).
    // `compared`: the best chain of a comparison (Joiner::hand_over). It ends at the tip its server showed when its headers
    // were read, as old as the comparison. So the node catches up first, toward the tips its peers name now, as a node that
    // was behind does at its start: the first round is open (it holds a job back only at a tip that is behind, gate_holds),
    // and the store gets K_CAUGHT when those catch-ups end. Where no peer names a tip beyond, nothing is left to catch up.
    bool adopt(JoinStep& out, bool compared) {
        bool& written = out.batch_written;
        written = false;
        JoinedState* js = joiner_->adopted();
        if (js == nullptr || !js->tree || !js->store) return false;
        const bool ncu = not_caught_up_ || compared;
        const std::vector<ReceiptBodyV3> left = left_placed(*js);
        if (joined_ == nullptr && tree_->best().pos == 0)  // no chain here before: its first join (monero_rows_floor)
            if (const std::optional<std::uint64_t> floor = monero_rows_floor())
                first_rows_ = FirstRows{*floor, js->tree->best().pos + admit_j0(cfg_.p)};
        joiner_->drop_left();
        joined_ = js;
        prefix_ = &js->prefix_headers;
        tree_ = &*js->tree;
        raise_mark();
        store_ = &*js->store;
        ar_ = &js->ar;
        bodies_ = &js->bodies;
        headers_ = &js->headers;
        windows_ = &js->windows();
        keys_ = &js->keys();
        refs_ = &js->refs;
        claims_ = &js->claims();
        own_chain_.reset();
        tree_->watch_votes(cfg_.T);
        follow_table();
        // the node's own state before the adoption is gone (a replaced own chain, or the empty start)
        own_tree_.reset();
        own_store_.reset();
        own_ar_ = ActivationRecord{};
        own_bodies_ = CarrierBodies{};
        own_headers_ = HeaderIndex{};
        own_windows_ = WindowCache{};
        own_keys_ = KeyCache{cfg_.key_cache_bytes};
        own_refs_.clear();
        own_prefix_.clear();
        keep_waiting(out, left);
        carried_void();         // the current list was built on the replaced state
        amounts_.clear();
        deferred_ = DeferredCarriers(cfg_.waiting_cap ? cfg_.waiting_cap : waiting_cap_default());
        parent_asked_.clear();
        reask_round_.clear();
        hf_placed_s_ = 0;
        for (auto& [p, r] : header_req_) {  // still in flight: retired (their replies DROP; no new request before them)
            r.retired = true;
            r.fold.reset();  // a comparison restarts against the adopted chain
            timers_.done(Req{p, ReqKind::Headers, Hash32{}});
        }
        paused_.clear();
        seen_.clear();
        late_.reset();
        late_clock_.reset();
        late_open_ = false;
        moved_to_.clear();
        for (auto& [p, l] : looks_) l.taken_over();
        assemblies_.clear();
        abandoned_.clear();
        closed_.clear();
        template_bins_.reset();
        release_q_.clear();
        rx_failed_.clear();
        rx_failed_nk_.clear();
        placed_released_.clear();
        drained_.clear();
        resumed_x1_.reset();
        resumed_claimed_.clear();
        jbelow_.clear();
        jbelow_unwritten_.clear();
        jbelow_done_ = 0;
        load_failed_ = false;
        poisoned_ = false;
        store_room_.reset();
        reask_pending_ = false;
        // an adoption catches up once the drain is done (E-193); until then the adopted store holds no K_CAUGHT
        // (finish_adopted), at a node that was caught up before it too: its batch clears the mark with the store
        const std::vector<std::pair<std::uint64_t, Hash32>> ahead =
                compared ? named_tips() : std::vector<std::pair<std::uint64_t, Hash32>>{};
        const bool behind = !ahead.empty();
        begin_wait();  // the first chain of a node that started without one; before drain_done asks for it
        const bool drained = !behind && drain_done();
        not_caught_up_ = ncu && !drained;
        ncu_due_ = drained || behind ? NcuDue::None : NcuDue::Adopted;
        first_round_ = first_round_open_ = behind;
        first_round_s_ = 0;
        for (const auto& [peer, tip] : ahead) hf_round_.insert(peer);  // its next catch-up request is a round's first
        reset_delivery();
        ++generation_;
        if (kv_ == nullptr) return true;
        // what the store holds of the pool's past stays: no other node may have it
        CarriedBins old = carried_ ? std::move(*carried_) : read_old_bins(*kv_, cfg_.record_chain, *store_);
        carried_.reset();
        write_old_bins(*kv_, cfg_.record_chain, *store_, old, cfg_.bucket_policy.frame_bytes);
        const std::optional<Hash32> c_x0 = store_->best_at(js->x0);
        const std::optional<AtHeader> at_x0 = c_x0 ? std::optional<AtHeader>(at_header(*c_x0)) : std::nullopt;
        for (const std::uint64_t bin : old.bins) {
            learn_bucket_refs(store_->below(bin)->refs);
            // proved against that chain's claimed peaks, as a bin the join fetched: a claim at the same carrier, so that a
            // share whose window reads it is judged as it would be with the bin from a peer
            if (at_x0) js->claimed.emplace(bin, *at_x0);
        }
        out.old_kept = old.bins.size();
        out.old_left = old.left;
        if (!old.written) {
            if (old.read) {
                const PathbKv::Room r = kv_->room().value_or(PathbKv::Room{});
                store_room_ = StoreRoom{old.bytes, r.free, r.path, true};
                room_said_due_ = true;
            }
            poison(store_->best_tip());
            return true;
        }
        LaneBatch b;
        const bool cleared = clear_store_batch(*kv_, cfg_.record_chain, b, old.rows);
        const std::optional<LaneBatch> ab = adoption_batch(cfg_.record_chain, head_, *tree_, *store_, *bodies_, *ar_,
                                                           js->young ? 0 : js->x0 - 1, &js->prefix_headers, old.rows);
        if (ab) b.ops.insert(b.ops.end(), ab->ops.begin(), ab->ops.end());
        put_sides(b, cfg_.record_chain, *tree_, *store_, *bodies_);  // the adopted tree's side carriers (K_PSIDE)
        // the lower edge of A's bound work (x1 + 1), read at a restart (K_BLO)
        if (!js->young) b.put(store_keys::blo(cfg_.record_chain), encode_blo(js->x1 + 1));
        if (drained) put_caught_up(b);  // K_CAUGHT: here, or at the drain's end
        for (const auto& [bin, at] : js->claimed)  // the leaves adopted as claims (K_BCLAIM)
            b.put(store_keys::bclaim(cfg_.record_chain, bin), encode_bclaim(BclaimRecord{bin, at.id, at.digest}));
        if (!cleared || !ab || !commit_lane_batch(*kv_, b)) {
            poison(store_->best_tip());
            return true;
        }
        sign_chain();  // after the adoption batch, before anything of the adopted chain goes out
        written = true;
        return true;
    }

    // E-72 (addendum 3.4): after a switch by the journal at a joined node, the
    // claimed leaves whose at header is not a bound carrier of the new chain
    // are asked again at a carrier of that chain whose leaf_count(tip(at))
    // covers the bin (JoinBuckets::reask_scope, fetch_any over the peers'
    // links); a leaf proved against that carrier's own header equal to the
    // claimed one is kept, its claim now at that carrier; a different leaf:
    // the replay from the position before the bin's seal lies at or below x1,
    // so the joiner path (own_switch_path; reask_replay).
    // No bin below the first leaf is asked again: every branch that a switch by
    // the journal can take has the store's own peaks there, and a bin held
    // there is proved against them (BinStore::adopt_below). One that is not
    // held is asked for when a window reads it.
    void reask_fetch(JoinAttempted& t) {
        reask_pending_ = false;
        std::map<std::uint64_t, AtHeader> claimed;
        for (const auto& [bin, at] : claimed_map())
            if (!store_->below_first_leaf(bin)) claimed.emplace(bin, at);
        const std::optional<std::uint64_t> x1 = joined_x1_now();
        if (!x1 || claimed.empty()) return;  // a young chain: no claim
        std::vector<AtHeader> bound;
        std::vector<std::pair<Hash32, std::uint64_t>> heavier;
        for (std::uint64_t x = *x1 + 1; x <= store_->tip_pos(); ++x) {
            const std::optional<Hash32> id = store_->best_at(x);
            if (!id) continue;
            const CarrierNode* n = tree_->find(*id);
            if (n == nullptr) continue;
            bound.push_back(at_header(*id));
            const LaneView pv = store_->view_at(n->parent);
            if (pv.ok()) heavier.emplace_back(*id, pv.leaf_count());
        }
        const std::vector<JoinBuckets::Reask> rs =
                JoinBuckets::reask_scope(claimed, bound, mismatched_, heavier, store_->b0());
        std::vector<std::shared_ptr<PathbJoinLink>> held;  // alive to the end of the re-ask
        std::vector<JoinLink*> peers;
        for (const auto& [peer, l] : links_) {
            held.push_back(l);
            peers.push_back(l.get());
        }
        for (const JoinBuckets::Reask& r : rs) {
            const AtHeader at = at_header(r.at);
            std::optional<std::uint64_t> served_by;
            const BucketsFetch f = reask_jb_.fetch_any(peers, anchor_of(r.at), at, r.bin, r.bin, cfg_.abandon_timeout_s,
                                                       &served_by);
            if (f.end != BucketsEnd::Complete || !served_by) continue;
            const auto it = f.bins.find(r.bin);
            if (it == f.bins.end()) continue;
            t.reask.push_back(JoinAttempted::Reasked{r.bin, at, it->second.leaf, *served_by});
        }
    }
    void reask_apply(const JoinAttempted& t, JoinStep& out) {
        if (!joined_store()) return;
        for (const JoinAttempted::Reasked& r : t.reask) {
            ++out.reasked;
            // the at carrier still bound on the best chain (else the next switch asks again)
            const CarrierNode* an = tree_->find(r.at.id);
            if (an == nullptr || store_->best_at(an->pos) != r.at.id) {
                reask_pending_ = true;
                continue;
            }
            const std::optional<Hash32> held = store_->best_mmr().leaf(r.bin - store_->b0());
            if (held && *held == r.leaf) {
                claim_leaf(r.bin, r.at);  // the same leaf, now proved against a carrier of this chain
                mismatched_.erase(r.bin);
                continue;
            }
            // a different leaf: replay from the position before the bin's seal (at or below x1): the joiner path,
            // the server's best tip with it a candidate
            const ReaskReplay rr = reask_replay(seal_pos_of(r.bin), store_->base_pos());
            if (rr.joiner_path || deep_switch(rr.from)) {
                out.reask_joiner = true;
                const auto pt = peers_.find(r.server);
                if (pt != peers_.end()) offer(pt->second.best_tip, r.server, pt->second.best_cum_work);
            }
        }
    }

    // The position where a bin sealed on the best chain (the first x with lc(H(x)) > bin - b0).
    std::uint64_t seal_pos_of(std::uint64_t bin) const {
        const std::uint64_t want = bin - store_->b0() + 1;
        for (std::uint64_t x = store_->first_record_pos(); x <= store_->tip_pos(); ++x) {
            const std::optional<Hash32> id = store_->best_at(x);
            if (!id) continue;
            const LaneView v = store_->view_at(*id);
            if (v.ok() && v.leaf_count() >= want) return x;
        }
        return store_->tip_pos();
    }

    // Whether the Monero inputs of receipts are held now, as the relay asks before it runs a parked object again
    // (monero_input_held). One question an input: whatever comes or goes meanwhile, a list gets one answer for all its
    // receipts.
    class InputsHeld {
    public:
        explicit InputsHeld(const PathbNode& n) : n_(n) {}
        // The input that keeps r out of a list of this node now: its own Monero block, else the one that a carrier of
        // this node waited for because of it; none: r can be in the list.
        std::optional<MoneroInput> lacks(const PendingReceipt& r) {
            const MoneroInput block{Missing::MoneroBlock, r.body.blob.prev_id};
            if (!held(block)) return block;
            if (r.need && !held(*r.need)) return r.need;
            return std::nullopt;
        }

    private:
        bool held(const MoneroInput& n) {
            const auto [it, fresh] = held_.try_emplace(std::make_pair(n.cause, n.id), false);
            if (fresh) it->second = n_.monero_input_held(n.cause, n.id);
            return it->second;
        }
        const PathbNode& n_;
        std::map<std::pair<Missing, Hash32>, bool> held_;
    };

    // ---- E3: the carried list ----
    // The pending receipts that a carrier on `tip` may carry and that this node can judge now: the origin bin open on
    // the chain at tip, h(r) <= h(c) + Fresh, not placed on that chain, the tip's branch judged by the S3b-4a walk from
    // tip (the ruling-40 boundary and the closure leave it out), the receipt's own Monero block held, and the Monero
    // input held that a carrier of this node waited for because of it (PendingReceipt::need). A receipt that lacks one
    // stays pending, and the first list after the input is back takes it: with it in the list this node could not place
    // its own carrier (rows 19, 23, 26, 29). An input that never comes keeps it out until its bin closes. Which receipts
    // a carrier takes is its maker's choice, never a reason to refuse it (C36). Of these the first R_MAX in the canonical
    // order, but for the one case below. The oldest one left out for a block that a peer can give is kept for list_lacks.
    //   WHO GOES FIRST when more wait than a list takes: those that lose their weight or their place when this list leaves
    // them out. That is known now, by the parent's record H and this carrier's own Monero height h_c: the next parent's
    // record is the higher of the two. The weight is lost when the receipt was found on the best tip below h_c
    // (weight_ends): one on an older share has its weight settled, whatever comes later. The place is lost when its bin
    // closes at h_c, and when its tip lies on a side branch that forks J_0 below this tip, or whose own carried lists enter
    // one that does (branch_lists 0), however young its bin is; one that weighs nothing on this chain has no more to lose. A
    // receipt whose weight or place ends takes the place of one that loses neither, the last of the list first; what closes
    // at h_c is of the oldest bins, which the canonical order puts first anyway, and keeps its place. One found above this
    // tip's place, on a branch longer than this chain, is not put back: its weight hangs on the records still to come here.
    //   What is put back is placed one share later, and a Monero block that the pool finds in that time does not pay it. The
    // next carrier takes it, its bin open there by the parent's record, when what was put back and what comes in meanwhile
    // of the same or older bins, or found on the newest share before yet another Monero block, is at most R_MAX together.
    // Else it can be put back again, once for each list on yet another Monero block or for the last one of a side branch, or
    // stands behind older ones.
    //   NONE IS HELD BACK UNTIL ITS PLACE IS LOST. A receipt is put back only while all that waits here, carriable or not,
    // fits into this list and those that are sure to come before its bin closes and before the side branch with the least
    // time has its last one. Sure is one list for each fresh_max heights that its bin is still open after this carrier:
    // no later carrier stands more than that above its parent (S1.3 #5). So what is left after this list has a place in
    // time, in the canonical order alone; once younger ones that come in are too many for this, nothing of that bin or an
    // older one is put back, and at each list R_MAX of these go or all of them.
    //   The walk of one that waits can need what this node does not hold: its last list is not known then, and is taken to
    // be the next one. One put back is of a younger bin, so that it does not stand before that one in any list, or all that
    // waits fits into this list and the next.
    //   What one put back can still lose its place to is more of the same or older bins than there is room for, that this
    // node did not hold when it made the list, carriers of nodes that lack it, or a set that fills up meanwhile. One that
    // stands behind it, there already or come in later, can lose its place or its weight to it when more come in once more.
    // A share on a job with the list of before comes in as a receipt, as with every change of the list. At the ruled values
    // nothing is put back above 16 x (1 + 49) = 800 waiting, far below the least cap of the set (P-09); in a set that is
    // full, whose next receipt pushes the oldest one out, nothing at all. Own receipts and others' alike. The list itself is
    // in the canonical order in every case (row 28).
    // Each eligible receipt is keyed once, (h(r), carried_tiebreak(id, tip)): the relation of carried_key_less.
    // The first m = min(n, R_MAX) are selected in that order by std::partial_sort; the ids are distinct, so the
    // relation is a strict total order and the m selected, in order, are the first m of a full sort. The case above adds
    // tests of a few numbers a receipt, one record looked up for each off the chain; when something can be put back, one pass
    // over the others, the first R_MAX of those that end selected from them, and the list sorted again.
    // The set: the bodies, their ids and receipts_root = next_receipts_root(tip, ids) (a view at tip that is not ok:
    // the empty list).
    std::shared_ptr<CarriedSet> carried_build(const Hash32& tip, std::uint64_t h_c) {
        std::shared_ptr<CarriedSet> out = std::make_shared<CarriedSet>();
        out->tip = tip;
        out->h_c = h_c;
        ++carried_stats_.builds;
        list_lacks_.reset();
        const LaneView bv = store_->view_at(tip);
        if (bv.ok()) {
            const std::uint64_t H_parent = bv.record(bv.pos());
            const AdmitEnv e = env();
            const OwnChain chain(e, tip);
            ClosureWalk walk(e, chain);
            InputsHeld held(*this);
            struct Keyed {
                std::uint64_t bin = 0;  // h(r)
                Hash32 tb{};            // carried_tiebreak(id, tip)
                const PendingReceipt* r = nullptr;
                bool ends = false;      // left out of this list it weighs nothing (weight_ends) or has no place (branch_lists)
                bool settled = false;   // found at or below this tip's place: else its weight can end in any later list
            };
            std::vector<Keyed> ok;
            std::uint64_t side = std::numeric_limits<std::uint64_t>::max();  // the least branch_lists of those that have one
            std::uint64_t unread = 0;  // the youngest bin of those whose walk needs what is not held
            for (const PendingReceipt* r : pending_.all()) {
                if (!open_at(H_parent, r->h, cfg_.p.open_bins) || !carried_upper_ok(r->h, h_c, cfg_.p.fresh_max)) continue;
                if (bv.placed_open(r->id)) continue;
                const WalkResult w = walk.walk_tip(r->body.side.tip, false);
                carried_stats_.walked_copied += w.walked.size();
                if (w.v != WalkVerdict::OnChain && w.v != WalkVerdict::Placed) {
                    // Boundary, Closure: out for good on this chain
                    if (w.v != WalkVerdict::Boundary && w.v != WalkVerdict::Closure) unread = std::max(unread, r->h);
                    continue;
                }
                const std::uint64_t lists = branch_lists(bv, w, r->h, e.j0);
                if (lists != 0) side = std::min(side, lists);
                if (const std::optional<MoneroInput> n = held.lacks(*r)) {
                    if ((!list_lacks_ || r->h < list_lacks_->h) && peer_gives(*n)) list_lacks_ = ListLacks{r->id, r->h, *n};
                    continue;
                }
                ok.push_back(Keyed{r->h, key_tiebreak(r->id, tip), r,
                                   weight_ends(r->h, w.pos_t + 1, bv.pos(), H_parent, h_c) || lists == 0, w.pos_t <= bv.pos()});
            }
            const std::size_t m = static_cast<std::size_t>(std::min<std::uint64_t>(ok.size(), cfg_.p.r_max));
            const auto before = [](const Keyed& a, const Keyed& b) { return a.bin != b.bin ? a.bin < b.bin : a.tb < b.tb; };
            std::partial_sort(ok.begin(), ok.begin() + static_cast<std::ptrdiff_t>(m), ok.end(), before);
            // all that waits here has a list before `bin` closes and before a side branch ends, one put back of `bin` too
            const std::uint64_t H_next = std::max(H_parent, h_c);
            const auto time_for_all = [&](std::uint64_t bin) {
                const std::uint64_t branch = bin > unread ? side : std::min<std::uint64_t>(side, 1);  // unread: the next one
                return open_at(H_next, bin, cfg_.p.open_bins) &&
                       pending_.size() <= m * (1 + std::min(ceil_div(bin + cfg_.p.open_bins - H_next, cfg_.p.fresh_max), branch));
            };
            if (ok.size() > m && pending_.others() < pending_.cap() && time_for_all(ok[m - 1].bin)) {
                const auto rest = ok.begin() + static_cast<std::ptrdiff_t>(m);
                const auto left = std::partition(rest, ok.end(), [](const Keyed& k) { return k.ends; });
                std::partial_sort(rest, rest + std::min<std::ptrdiff_t>(left - rest, static_cast<std::ptrdiff_t>(m)), left, before);
                auto in = rest;
                for (std::size_t k = m; k-- > 0 && in != left && time_for_all(ok[k].bin);)
                    if (!ok[k].ends && ok[k].settled) std::swap(ok[k], *in++);
                std::sort(ok.begin(), rest, before);
            }
            out->bodies.reserve(m);
            for (std::size_t i = 0; i < m; ++i) out->bodies.push_back(ok[i].r->body);
        }
        out->ids.reserve(out->bodies.size());
        for (const ReceiptBodyV3& c : out->bodies) out->ids.push_back(receipt_id(c));
        out->receipts_root = tree_->next_receipts_root(tip, out->ids);
        return out;
    }

    // A receipt of origin bin h that competes for position p_own, waiting on a chain whose tip stands at `pos` with the
    // record H, weighs in full in a carrier on that tip and nothing in the one after it, when that carrier stands on the
    // Monero height h_c. Exact by live(): its height is read against the record at min(q - 1, p_own), at q = pos + 1 the
    // tip's, and for p_own > pos one share later that carrier's; for p_own <= pos the same record at every q.
    static constexpr bool weight_ends(std::uint64_t h, std::uint64_t p_own, std::uint64_t pos, std::uint64_t H,
                                      std::uint64_t h_c) noexcept {
        return p_own > pos && h >= H && h < h_c;
    }
    // The lists after the one on v's tip that can take a receipt of origin bin h whose tip lies off v's chain (`w`: its walk
    // from there): one a share, until the walk ends in Boundary (ruling 40) or in Closure (ruling 41). 0: that one is the
    // last. Both ask the same of each branch they read, that it forks at most J_0 below; so the least fork of them all
    // (f_least) is the first to end the walk. No bound on the chain itself, nor for one that weighs nothing there, by the
    // rule that weighs it: it has no more to lose.
    static std::uint64_t branch_lists(const LaneView& v, const WalkResult& w, std::uint64_t h, std::uint64_t j0) {
        const auto record = [&](std::uint64_t x) { return v.record(x); };
        if (w.v == WalkVerdict::OnChain || !live(h, v.pos() + 1, own_pos(w.pos_t), record))
            return std::numeric_limits<std::uint64_t>::max();
        return deep_tip_deferred(v.pos() + 1, w.f_least, j0) ? 0 : w.f_least + j0 - v.pos();
    }

    // The carried-list tiebreak of one eligible receipt (one per receipt per build).
    Hash32 key_tiebreak(const Hash32& id, const Hash32& parent_id) {
        ++carried_stats_.keyed;
        return carried_tiebreak(id, parent_id);
    }

    // ---- E8: one receipt body ----
    NodeEventResult on_receipt_body(std::uint64_t peer, const std::vector<std::uint8_t>& body) {
        if (stopped()) return node_internal();
        NodeEventResult out;
        out.admit = admit_receipt_from(env(), peer, body);
        if (out.admit.verdict == AdmitVerdict::AdmitPending) {
            ReceiptBodyV3 r;
            decode_receipt_body_v3(body.data(), body.size(), ReceiptLimits{cfg_.buffers.receipt}, r);
            learn_refs(r);
            const CarrierNode* t = tree_->find(r.side.tip);
            PendingReceipt pr{out.admit.id, r, out.admit.store_placements.empty() ? 0 : out.admit.store_placements[0].bin,
                              t ? t->pos : 0, 0, own_ids_.count(out.admit.id) != 0, peer};
            note_amount(r, pr.h);
            if (!pending_.add(std::move(pr))) {  // evicted at once (P-09): not held, not relayed
                out.action = NodeAction::None;
                return out;
            }
            own_counts(out.admit.id, true);
            out.action = NodeAction::Pending;
            std::vector<ReceiptBodyV3> one{r};
            if (!rests_on_claims())
                if (const std::optional<std::vector<std::uint8_t>> f = encode_fb_receipts(cfg_.identity.chain_id, one, cfg_.p))
                    flood(*f, peer == kOwnPeer ? std::nullopt : std::optional<std::uint64_t>(peer));
            return out;
        }
        out.action = out.admit.verdict == AdmitVerdict::Defer ? NodeAction::Parked : NodeAction::Verdict;
        if (names_object(out.admit.verdict)) {  // the body the verdict names (logs only)
            ReceiptBodyV3 r;
            if (out.admit.id != Hash32{})
                out.object = out.admit.id;
            else if (decode_receipt_body_v3(body.data(), body.size(), ReceiptLimits{cfg_.buffers.receipt}, r) == WireError::None)
                out.object = receipt_id(r);
        }
        return out;
    }

    // An admitted receipt body's R under its (tip, P_r) while its origin bin h is open (logs only).
    void note_amount(const ReceiptBodyV3& r, std::uint64_t h) {
        if (rests_on_claims()) return;
        const std::uint64_t R = r.reward_total;
        const auto [it, fresh] = amounts_.try_emplace(std::make_pair(r.side.tip, r.blob.prev_id), AmountKey{h, R, false});
        if (!fresh && !it->second.multi && it->second.first != R) {
            it->second.multi = true;
            ++amount_counts_.multi_fee;
        }
        amount_counts_.r_min = amount_seen_ ? std::min(amount_counts_.r_min, R) : R;
        amount_counts_.r_max = amount_seen_ ? std::max(amount_counts_.r_max, R) : R;
        amount_seen_ = true;
    }

    // ---- E7: the placement and what follows it ----
    NodeEventResult settle_carrier(std::uint64_t peer, const std::vector<std::uint8_t>& frame, const AdmitResult& r,
                                   bool relayed, bool solicited = false, std::uint64_t src = 0,
                                   std::uint8_t key_fails = 0) {
        ++settle_depth_;
        max_settle_depth_ = std::max(max_settle_depth_, settle_depth_);
        NodeEventResult out;
        try {
            out = settle_once(peer, frame, r, relayed, solicited, src, key_fails);
        } catch (...) {
            --settle_depth_;
            throw;
        }
        --settle_depth_;
        drain_released();
        return out;
    }

    // The carriers released by a placement wait in a queue the outermost event
    // drains (one level of placement at a time, whatever the parked chain's length).
    // A released carrier whose admission fails with a RandomX failure keeps its
    // parked state in rx_failed_ (take_rx_failed); the rest continue.
    void drain_released() {
        if (draining_ || settle_depth_ != 0) return;
        draining_ = true;
        try {
            while (!release_q_.empty() && !stopped()) {
                ParkedFrame f = std::move(release_q_.front());
                release_q_.pop_front();
                try {
                    const std::uint64_t fresh = f.solicited ? 0 : carried_not_pending(f.frame);
                    const NodeEventResult r =
                            complete_carrier(begin_carrier(f.peer, f.frame, true, f.solicited, {}, f.src, f.key_fails));
                    drained_.push_back(DrainedResult{f.peer, r.action, r.admit.row, r.admit.verdict, r.omitted, r.repended,
                                                     r.lost, r.admit.strike, f.id, r.object, f.src, r.no_body, r.gap,
                                                     r.gap_h});
                    if (r.action == NodeAction::Parked) {
                        drained_.back().cause = r.admit.missing;
                        drained_.back().digest = f.digest;
                    }
                    if (!f.solicited && (r.action == NodeAction::Placed || r.action == NodeAction::SideBranch ||
                                         r.action == NodeAction::Switched || r.action == NodeAction::JoinerPath))
                        placed_released_.push_back(PlacedRelease{f.peer, 1 + fresh});  // its first placement (P-15)
                } catch (const RandomxFailure& e) {
                    const auto* nk = dynamic_cast<const RandomxNotKeyed*>(&e);
                    rx_failed_nk_.resize(rx_failed_.size());
                    rx_failed_nk_.push_back(nk ? std::optional<Hash32>(nk->seed) : std::nullopt);
                    rx_failed_.push_back(std::move(f));
                }
            }
        } catch (...) {
            release_q_.clear();
            draining_ = false;
            throw;
        }
        release_q_.clear();
        draining_ = false;
    }

    NodeEventResult settle_once(std::uint64_t peer, const std::vector<std::uint8_t>& frame, const AdmitResult& r,
                                bool relayed, bool solicited = false, std::uint64_t src = 0, std::uint8_t key_fails = 0) {
        NodeEventResult out;
        out.admit = r;
        if (r.verdict == AdmitVerdict::Defer) {
            out.action = NodeAction::Parked;
            park(peer, frame, r, solicited, src, key_fails);
            return out;
        }
        const bool held = held_answer(r);  // a carrier held and judged here: the key references of its bodies alone
        if (r.verdict != AdmitVerdict::AdmitCarrier && !held) {
            out.action = r.verdict == AdmitVerdict::AdmitPending ? NodeAction::Pending : NodeAction::Verdict;
            return out;
        }
        for (const ReceiptBodyV3& b : r.carrier->carried) learn_refs(b);
        learn_refs(r.carrier->own);
        if (held) {
            out.action = NodeAction::Verdict;
            return out;
        }
        if (r.store_placements.size() == r.carrier->carried.size() + 1) {  // the carried list, then the own body
            for (std::size_t k = 0; k < r.carrier->carried.size(); ++k)
                note_amount(r.carrier->carried[k], r.store_placements[k].bin);
            note_amount(r.carrier->own, r.store_placements.back().bin);
        }
        // a peer's carrier's omissions at its parent, counted at its first placement (a copy of a placed carrier: none);
        // what they show missing is given again to a peer that sent it unasked
        const bool unasked = relayed && !solicited;
        const Omissions om = peer != kOwnPeer && tree_->find(r.id) == nullptr ? omissions_of(r, unasked, peer) : Omissions{};
        NodeStore ns{*store_, faults_};
        WriteResult w = place_admitted(*tree_, ns, *ar_, *bodies_, r, &alarm_);
        out.write = w.outcome;
        if (w.outcome != WriteOutcome::NodeInternal) out.omitted = om.count;
        switch (w.outcome) {
            case WriteOutcome::NodeInternal:
                // place_admitted: the placement in memory did not hold together (the tree or the store refused the carrier,
                // a placement of its bodies or the new best tip) and was undone there. Nothing is written yet: the batches of
                // the cases below are the writes. A state in memory that is not understood is not gone on with (3.3): the
                // store poisoned, templates stop, the joiner path at the next start
                poison(r.id);
                out.action = NodeAction::NodeInternal;
                return out;
            case WriteOutcome::Duplicate: out.action = NodeAction::Verdict; return out;
            case WriteOutcome::SideBranch: {
                out.action = NodeAction::SideBranch;
                if (PathbKv* kv = store_kv()) {  // K_PSIDE: the side carrier kept across a restart
                    LaneBatch b;
                    if (put_side(b, cfg_.record_chain, *tree_, *store_, *bodies_, r.id) && !commit_lane_batch(*kv, b)) {
                        poison(r.id);
                        out.action = NodeAction::NodeInternal;
                        return out;
                    }
                }
                break;
            }
            case WriteOutcome::Extended: {
                out.action = NodeAction::Placed;
                ++generation_;
                // the node's own carrier extends the first position: it begins the pool's chain here, and the store
                // gets K_CAUGHT in the same batch
                const bool begins = peer == kOwnPeer && tree_->best().pos == 1;
                if (PathbKv* kv = store_kv()) {
                    LaneBatch b = extension_batch(cfg_.record_chain, head_, *tree_, *store_, *bodies_, r.id,
                                                  std::move(w.batch), w.ar_row);
                    if (begins) put_caught_up(b);
                    if (!commit_lane_batch(*kv, b)) {
                        poison(r.id);
                        out.action = NodeAction::NodeInternal;
                        return out;
                    }
                }
                if (begins) end_not_caught_up();
                sign_chain();  // the chain's first carrier here: after its batch, before its frame goes out
                after_best_change();
                break;
            }
            case WriteOutcome::SwitchToCaller: {
                const SwitchResult sr = switch_to_best(peer);
                if (!sr.joiner && !sr.internal) {
                    ++switches_.switches;
                    switches_.last_repended = sr.repended;
                    switches_.last_lost = sr.lost;
                    switches_.repended += sr.repended;
                    switches_.lost += sr.lost;
                    switches_.repend_skipped += sr.skipped;
                    switches_.repend_waits += sr.waits;
                    switches_.no_body += sr.no_body;
                    for (auto& [p, l] : looks_) l.moved(sr.fork);
                }
                out.action = sr.joiner ? NodeAction::JoinerPath
                                       : (sr.internal ? NodeAction::NodeInternal : NodeAction::Switched);
                out.repended = sr.repended;
                out.lost = sr.lost;
                out.waits = sr.waits;
                out.no_body = sr.no_body;
                if (sr.internal || poisoned_) return out;  // nothing flooded or released after the poison
                break;
            }
        }
        if (!rests_on_claims())  // the carried bodies of other payees, at the carrier's first placement (logs only)
            for (const ReceiptBodyV3& b : r.carrier->carried)
                if (b.side.payee != r.carrier->own.side.payee) ++amount_counts_.foreign_carried;
        headers_->placed(r.id);
        if (const auto l = looks_.find(peer); l != looks_.end()) l->second.near.reset();  // the link's chain has a share here
        deferred_.purge(r.id);
        own_deferred_.purge(r.id);
        parent_asked_.erase(r.id);
        if (bodies_asked_.count(r.id) != 0) hf_placed_s_ = clock_s_;
        if (!rests_on_claims() && !sign_refused_) {  // as for the flood below
            out.gap = om.gap;
            out.gap_h = om.h;
        }
        if ((relayed || peer == kOwnPeer) && !rests_on_claims() && !sign_refused_)
            flood(frame, peer == kOwnPeer ? std::nullopt : std::optional<std::uint64_t>(peer));
        // the carriers that waited on this one (placed by the outermost event, drain_released)
        for (ParkedFrame& f : deferred_.release(r.id, w.place.released)) release_q_.push_back(std::move(f));
        return out;
    }

    // ---- the looks' share of the node's state (next_look) ----
    // A share that a linked peer sent now and unasked: the newest one is the link's word on where its chain stands. One that
    // waits here, whatever for, whether the store of waiting shares keeps it or not, becomes the link's sign. One that has a
    // place here, now or from before, ends the sign: the share kept until then is not where that chain goes on, and one that
    // never gets a place does not hold the sign up. This record alone is written here: no greeting's tip is changed by it,
    // and nothing that says whether the node is behind reads it.
    void note_sent(const CarrierTicket& t, bool waits) {
        const auto at = looks_.find(t.peer);
        const bool sign = at != looks_.end() && at->second.tip != Hash32{};
        CarrierBodyV3 c;
        if ((!waits && !sign) || peers_.count(t.peer) == 0 || t.frame.size() <= kFrameHeaderBytes
            || (sign && t.arrival.ms < at->second.at_ms)
            || decode_carrier_body_v3(t.frame.data() + kFrameHeaderBytes, t.frame.size() - kFrameHeaderBytes,
                                      CarrierLimits{cfg_.buffers.receipt, cfg_.p.r_max}, c)
                       != WireError::None)
            return;
        const Hash32 id = receipt_id(c.own);
        if (holds_tip(id) && sign) at->second.together();
        if (holds_tip(id) || !waits) return;
        LookLink& l = looks_[t.peer];
        // the node's clock has no time before its first tick: then that of the share's arrival, by the relay's same clock
        if (l.tip == Hash32{} || holds_tip(l.tip)) l.since_s = std::max(clock_s_, t.arrival.ms / 1000);
        l.tip = id;
        l.parent = c.own.side.tip;
        l.at_ms = t.arrival.ms;
    }
    // The position where the chain of the held share `from` left the own best chain, read down its parents: `left` of them
    // at most, the rest with the next call (nullopt). A share walked before leads to where that walk came to. A held share's
    // parent is held one position below it, so this way down has an end.
    std::optional<std::uint64_t> fork_below(LookLink& l, const CarrierNode& from, std::uint64_t& left) const {
        const Hash32 top = std::exchange(l.walked, from.id), at = l.at;
        for (const CarrierNode* n = &from; n != nullptr; n = tree_->find(n->parent)) {
            if (const CarrierNode* m = n->id == top ? tree_->find(at) : nullptr) n = m;
            l.at = n->id;
            const std::optional<Hash32> best = store_->best_at(n->pos);
            if (best && *best == n->id) return n->pos;
            if (left == 0) break;
            --left;
        }
        return std::nullopt;
    }
    // A header of a look that is the own best chain's at its place: its hash is not made again.
    bool stands_here(const HeaderRequest& req, const Hash32& id, std::uint64_t pos) const {
        const std::optional<Hash32> best = req.look ? store_->best_at(pos) : std::nullopt;
        return best && *best == id;
    }

    void park(std::uint64_t peer, const std::vector<std::uint8_t>& frame, const AdmitResult& r, bool solicited = false,
              std::uint64_t src = 0, std::uint8_t key_fails = 0) {
        if (!r.missing || *r.missing == Missing::CopyDeferred) return;
        ParkedFrame f;
        f.digest = r.digest == Hash32{} ? ::v37::sha256d(frame) : r.digest;
        f.peer = peer;
        f.src = src;
        f.key_fails = key_fails;
        f.frame = frame;
        f.solicited = solicited;
        f.cause = *r.missing;
        f.claim_based = r.claim_based;
        f.walked = r.walked;
        std::optional<std::uint32_t> epoch;  // the one the carrier states
        if (r.carrier) {
            f.id = receipt_id(r.carrier->own);
            f.parent = r.carrier->own.side.tip;
            epoch = r.carrier->own.side.rules_epoch;
        } else {
            CarrierBodyV3 c;
            if (frame.size() > kFrameHeaderBytes
                && decode_carrier_body_v3(frame.data() + kFrameHeaderBytes, frame.size() - kFrameHeaderBytes,
                                          CarrierLimits{cfg_.buffers.receipt, cfg_.p.r_max}, c)
                           == WireError::None) {
                f.id = receipt_id(c.own);
                f.parent = c.own.side.tip;
                epoch = c.own.side.rules_epoch;
            }
        }
        if (placed_copy(f.id, frame)) return;  // a byte-identical copy of a placed carrier: not parked
        if (*r.missing == Missing::ParentUnknown) {
            // its parent was placed after this frame's admission: admitted again (drain_released), never dropped
            if (const CarrierNode* pn = tree_->find(f.parent); pn != nullptr && pn->verified) {
                release_q_.push_back(std::move(f));
                return;
            }
        }
        // this node's own frame of an own share: outside the store's cap, never evicted. A peer's frame under the id of
        // an own share (another carried list) is that peer's: into the store with the cap, whoever's share it names
        if (peer == kOwnPeer && own_ids_.count(f.id) != 0) {
            (void)own_deferred_.park(*tree_, std::move(f));
            return;
        }
        const Hash32 id = f.id;
        const bool stored = deferred_.park(*tree_, std::move(f));
        // a node that follows its peers: the chain a linked peer is on now (a carrier asked as a parent is an older one of
        // the same chain)
        if (*r.missing == Missing::ParentUnknown && stored && id != Hash32{} && peers_.count(peer) != 0
            && parent_asked_.count(id) == 0 && follows_peers()) {
            moved_to_[peer] = id;
            // on rules that this program has: its join pair, asleep behind a chain without them, is asked again
            if (epoch && has_rules(*epoch)) joiner_->server_moved(peer);
        }
        // a node that compares: the same, for the catch-up that follows (named_tips)
        if (*r.missing == Missing::ParentUnknown && stored && id != Hash32{} && peers_.count(peer) != 0
            && parent_asked_.count(id) == 0 && comparing())
            named_[peer] = id;
        // FC_GETCARRIER(parent) for a frame parked now (a copy held already asks nothing), whose parent is neither held,
        // nor parked, nor asked within P-53, while headers first is not live
        if (*r.missing == Missing::ParentUnknown && peer != kOwnPeer && stored && !headers_first_live()
            && (!io_.ask_room || io_.ask_room(peer) > 0) && parent_ask_due(r.fetch)) {  // the room before the record
            GetCarrier q;
            q.chain_id = cfg_.identity.chain_id;
            q.ids = {r.fetch};
            q.want_bodies = true;
            ++parent_asks_;
            send(peer, *encode_fc_getcarrier(q, cfg_.p));
        }
    }

    // reask_parents' target, in turn over the asks of one parent: the connected senders of the chain's frames (the
    // oldest frame's first; connected: a Path B peer past HELLO), then every other connected Path B peer; a peer
    // without room is passed over (none with room: no ask now).
    std::optional<std::uint64_t> reask_target(const Hash32& parent, const std::vector<std::uint64_t>& senders,
                                              const std::function<std::size_t(std::uint64_t)>& room) {
        std::vector<std::uint64_t> c;
        for (const std::uint64_t p : senders)
            if (peers_.count(p) != 0) c.push_back(p);
        for (const auto& [p, t] : peers_)
            if (std::find(c.begin(), c.end(), p) == c.end()) c.push_back(p);
        if (c.empty()) return std::nullopt;
        std::uint64_t& round = reask_round_[parent];
        for (std::size_t i = 0; i < c.size(); ++i) {
            const std::uint64_t p = c[(round + i) % c.size()];
            if (room && room(p) == 0) continue;
            round += i + 1;
            return p;
        }
        return std::nullopt;
    }

    // A copy of a carrier the tree holds whose body bytes are those of its stored body (a copy with other bytes, such as
    // another carried list, is parked and judged as any frame).
    bool placed_copy(const Hash32& id, std::span<const std::uint8_t> frame) const {
        if (frame.size() <= kFrameHeaderBytes || tree_->find(id) == nullptr) return false;
        const CarrierBodyV3* c = bodies_->get(id);
        if (c == nullptr) return false;
        const std::optional<std::vector<std::uint8_t>> held = carrier_frame(*c, cfg_.p.r_max);
        return held && held->size() == frame.size()
               && std::equal(frame.begin() + kFrameHeaderBytes, frame.end(), held->begin() + kFrameHeaderBytes);
    }
    // Such a copy of a carrier this node judged itself: on a joined store one above x1 (up to there the join's claims
    // stand). The tree's flags do not say it (set for claimed positions too), nor the hash memo (empty after a start).
    bool judged_copy(const Hash32& id, std::span<const std::uint8_t> frame) const {
        const CarrierNode* n = tree_->find(id);
        if (n == nullptr) return false;
        const std::optional<std::uint64_t> x1 = joined_x1_now();
        return (!x1 || n->pos > *x1) && placed_copy(id, frame);
    }

    // Headers first is live (no parent ask, first or repeated, goes out): (a) a catch-up round's first request is in
    // flight (sent, its reply not judged yet, not retired); or (b) while the deferred store is not full, a body a
    // header page asked is in flight within P-53, or one was placed within P-53.
    bool headers_first_live() const {
        for (const auto& [p, r] : header_req_)
            if (r.owner == HeaderOwner::CatchUp && r.first && !r.retired) return true;
        if (deferred_.size() >= deferred_.cap()) return false;
        if (hf_placed_s_ != 0 && clock_s_ < hf_placed_s_ + cfg_.abandon_timeout_s) return true;
        for (const auto& [id, t] : bodies_asked_)
            if (clock_s_ < t + cfg_.abandon_timeout_s && tree_->find(id) == nullptr) return true;
        return false;
    }

    // The parent ask of a ParentUnknown DEFER is due: `id` is not held, not parked (a frame of it waiting on its own
    // parent or DEFERred on another cause), and not asked as a parent within P-53; the ask is recorded.
    bool parent_ask_due(const Hash32& id) {
        if (tree_->find(id) != nullptr || tree_->is_waiting(id) || deferred_.holds_id(id)) return false;
        const auto [a, fresh] = parent_asked_.try_emplace(id, clock_s_);
        if (!fresh) {
            if (clock_s_ < a->second + cfg_.abandon_timeout_s) return false;
            a->second = clock_s_;
        }
        return true;
    }

    // After every change of the store's best tip: variants below H(base_pos -
    // J_0) go; the pending set loses what the best chain placed and what
    // sealed; the per-tip caches stay valid (a tip's window is its own).
    void after_best_change() {
        begin_wait();
        refresh_own_chain();
        follow_table();
        late_question();
        const std::uint64_t base = store_->base_pos();
        const std::uint64_t floor_pos = base > admit_j0(cfg_.p) ? base - admit_j0(cfg_.p) : 0;
        if (const std::optional<Hash32> f = store_->best_at(std::max(floor_pos, store_->first_record_pos())))
            if (const CarrierNode* n = tree_->find(*f)) headers_->drop_below(n->H);
        // the bucket requests closed or abandoned for an `at` the node holds no more, or below that floor
        for (auto* keys : {&closed_, &abandoned_})
            for (auto it = keys->begin(); it != keys->end();) {
                const CarrierNode* n = tree_->find(it->first.second);
                if (n == nullptr || n->pos < floor_pos)
                    it = keys->erase(it);
                else
                    ++it;
            }
        const LaneView v = store_->view_at(store_->best_tip());
        if (!v.ok()) return;
        const std::uint64_t H = v.record(v.pos());
        std::vector<Hash32> own_sealed;
        pending_.erase_if([&](const PendingReceipt& r) {
            const bool placed = v.placed_open(r.id);
            const bool gone = placed || !open_at(H, r.h, cfg_.p.open_bins);
            if (r.own && gone && !placed) own_sealed.push_back(r.id);
            if (const auto wt = gone ? repend_watch_.find(r.id) : repend_watch_.end(); wt != repend_watch_.end()) {
                ++(placed ? switches_.carried : switches_.sealed_pending);
                if (placed) count_carry_bins(v, r, wt->second);
                repend_watch_.erase(wt);
            }
            if (const auto dw = gone ? demoted_watch_.find(r.id) : demoted_watch_.end(); dw != demoted_watch_.end()) {
                if (placed)
                    ++(placed_live(v, r) ? demoted_.live : demoted_.dead);
                else
                    ++demoted_.sealed;
                demoted_watch_.erase(dw);
            }
            return gone;
        });
        close_own_bins(H, own_sealed);
        for (auto it = repend_watch_.begin(); it != repend_watch_.end();) {  // evicted from the pending set meanwhile
            if (pending_.holds(it->first)) {
                ++it;
                continue;
            }
            ++switches_.evicted;
            it = repend_watch_.erase(it);
        }
        for (auto it = demoted_watch_.begin(); it != demoted_watch_.end();) {  // evicted from the pending set meanwhile
            if (pending_.holds(*it)) {
                ++it;
                continue;
            }
            ++demoted_.evicted;
            it = demoted_watch_.erase(it);
        }
        for (auto it = amounts_.begin(); it != amounts_.end();)  // the keys whose origin bin sealed at the best tip
            it = open_at(H, it->second.bin, cfg_.p.open_bins) ? std::next(it) : amounts_.erase(it);
        watch_own_carriers();
    }

    // Before an adoption, the chain given up still the node's: the receipts it placed above the fork whose tip the taken
    // chain `js` holds, the oldest position first. The others stand on the chain given up alone. The walk goes from its tip
    // down and ends at the fork, or where no bin that a carrier there can fill is open on the taken chain (h(r) <= h(c) +
    // Fresh): under the node's lock at most the carriers of open_bins + fresh_max Monero heights, 1 + R_MAX receipts each
    // and one look-up a receipt. No hash.
    std::vector<ReceiptBodyV3> left_placed(const JoinedState& js) const {
        std::vector<ReceiptBodyV3> out;
        const LaneView v = js.store->view_at(js.store->best_tip());
        const CarrierNode* n = v.ok() ? tree_->find(store_->best_tip()) : nullptr;
        for (; n != nullptr && !js.on_chain(n->id) && open_at(v.record(v.pos()), n->H + cfg_.p.fresh_max, cfg_.p.open_bins);
             n = tree_->find(n->parent)) {
            const CarrierBodyV3* b = bodies_->get(n->id);
            if (b == nullptr) continue;
            if (js.holds(b->own.side.tip)) out.push_back(b->own);
            for (auto r = b->carried.rbegin(); r != b->carried.rend(); ++r)
                if (js.holds(r->side.tip)) out.push_back(*r);
        }
        std::reverse(out.begin(), out.end());
        return out;
    }

    // An adoption, its chain in place and what waited on the old one still here. A receipt that the adopted chain can still
    // take (receipt_stands) stays where it is, this node's own and the others', with its place in the order and its count:
    // it was judged, and the next list on the new tip has it. So does an own carrier that waits for an input, while its
    // receipt stands: its second run is a receipt's. The rest go: a receipt whose tip the adopted tree does not hold counts
    // on the chain given up alone. Under the node's lock, once for each that waits (at most the pending cap, and this
    // node's own) what a carried list asks of it (carried_build): no RandomX, no window, no request.
    // `left`, the receipts the chain given up had placed (left_placed): each that stands is pending again, as after a
    // switch by the journal, its body verified before, and is relayed (take_repended). One whose Monero block is not held
    // is out: its bin is not known. Of the others' at most the pending cap stay, as ever.
    // Then the own shares that are left without a place get their end: those that went, and those that counted on the
    // chain given up, each unless the adopted chain holds it (placed_open, the rules' own duplicate test). It answers for
    // the bins open there only: for a placed one whose bin that chain has closed no word is said. One that waits in the
    // caller's park keeps its note: it is judged on the adopted chain.
    void keep_waiting(JoinStep& out, const std::vector<ReceiptBodyV3>& left) {
        const LaneView v = store_->view_at(store_->best_tip());
        const AdmitEnv e = env();
        const OwnChain chain(e, store_->best_tip());
        ClosureWalk walk(e, chain);
        const auto stands = [&](const ReceiptBodyV3& r, const Hash32& id, std::uint64_t h) {
            return v.ok() && receipt_stands(e, walk, v, r, id, h);
        };
        std::set<Hash32> gone;
        const std::size_t waited_here = pending_.size() + own_deferred_.digests().size();
        pending_.erase_if([&](const PendingReceipt& r) {
            if (stands(r.body, r.id, r.h)) return false;
            if (r.own) gone.insert(r.id);
            return true;
        });
        out.still_wait = pending_.size();
        const DeferredCarriers waited = std::exchange(own_deferred_, DeferredCarriers(UINT64_MAX));
        for (const Hash32& d : waited.digests()) {
            const ParkedFrame& f = *waited.get(d);
            const std::optional<OwnNote> n = own_note(f.id);
            CarrierBodyV3 c;
            if (n && decode_carrier_body_v3(f.frame.data() + kFrameHeaderBytes, f.frame.size() - kFrameHeaderBytes,
                                            CarrierLimits{cfg_.buffers.receipt, cfg_.p.r_max}, c) == WireError::None
                && stands(c.own, f.id, n->h) && own_deferred_.park(*tree_, f))
                ++out.still_wait;
            else
                gone.insert(f.id);
        }
        out.wait_over = waited_here - out.still_wait;
        for (const ReceiptBodyV3& r : left) {
            const Hash32 id = receipt_id(r);
            const std::optional<std::uint64_t> h = held_origin(r.blob.prev_id);
            if (!h || pending_.holds(id) || !stands(r, id, *h)) continue;
            if (!pending_.add(PendingReceipt{id, r, *h, tree_->find(r.side.tip)->pos, 0, own_ids_.count(id) != 0})) continue;
            ++out.put_back;
            ++switches_.repended;
            repended_out_.push_back(id);
            repend_watch_[id] = v.record(v.pos());
        }
        std::erase_if(repend_watch_, [&](const auto& w) { return !pending_.holds(w.first); });
        std::erase_if(demoted_watch_, [&](const Hash32& id) { return !pending_.holds(id); });
        if (v.ok())
            for (const auto& [id, n] : own_ids_)
                if (n.counts && !pending_.holds(id) && open_at(v.record(v.pos()), n.h, cfg_.p.open_bins)) gone.insert(id);
        for (const Hash32& id : gone)
            if (!v.ok() || !v.placed_open(id)) own_ended(id, "this node took over another chain of the pool");
    }
    // The best chain's record is H: the own shares of a bin it closed. `sealed`: those that were pending. One that waited
    // as a carrier leaves with its bin; then the notes of the closed bins go.
    void close_own_bins(std::uint64_t H, const std::vector<Hash32>& sealed) {
        for (const Hash32& id : sealed) own_ended(id, kOwnSealed);
        if (own_deferred_.size() != 0)
            for (const Hash32& d : own_deferred_.digests()) {
                const Hash32 id = own_deferred_.get(d)->id;
                const std::optional<OwnNote> n = own_note(id);
                if (n && open_at(H, n->h, cfg_.p.open_bins)) continue;
                (void)own_deferred_.take(*tree_, d);
                own_ended(id, kOwnSealed);
            }
        while (!own_bins_.empty() && !open_at(H, own_bins_.begin()->first, cfg_.p.open_bins)) {
            for (const Hash32& id : own_bins_.begin()->second) own_ids_.erase(id);
            own_bins_.erase(own_bins_.begin());
        }
    }
    // C-6 for both deferred stores.
    void touch_deferred(const std::vector<Hash32>& ids) {
        deferred_.touch(ids);
        own_deferred_.touch(ids);
    }

    // A watched re-pended receipt carried on the best chain: H(q) - H_s, q its placing position (the tip's position if
    // its placement is not found: an upper bound), H_s the record at the new tip at its switch (logs only).
    void count_carry_bins(const LaneView& v, const PendingReceipt& r, std::uint64_t H_s) {
        std::uint64_t q = v.pos();
        for (const Placement* e : v.entries(r.h, v.pos()))
            if (e->id == r.id) {
                q = e->q;
                break;
            }
        if (q < store_->first_record_pos()) q = v.pos();  // a record the store holds (the view throws below it)
        const std::uint64_t Hq = v.record(q);
        const std::uint64_t bins = Hq > H_s ? Hq - H_s : 0;
        const std::size_t last = switches_.carry_bins.size() - 1;
        ++switches_.carry_bins[bins < last ? static_cast<std::size_t>(bins) : last];
        switches_.carry_bins_max = std::max(switches_.carry_bins_max, bins);
    }

    // A pending receipt placed on the best chain: its placement's #17 at placement (live); a placement not found: dead.
    static bool placed_live(const LaneView& v, const PendingReceipt& r) {
        for (const Placement* e : v.entries(r.h, v.pos()))
            if (e->id == r.id) return e->live;
        return false;
    }

    // Each watched own carrier: orphaned when the best chain no longer holds it at its position; confirmed (no longer
    // watched) once it is below the journal base.
    void watch_own_carriers() {
        const std::uint64_t base = store_->base_pos();
        for (auto it = own_watch_.begin(); it != own_watch_.end();) {
            const std::optional<Hash32> at = store_->best_at(it->second);
            if (!at || *at != it->first) {
                ++own_orphaned_;
                it = own_watch_.erase(it);
            } else if (it->second < base) {
                it = own_watch_.erase(it);
            } else {
                ++it;
            }
        }
    }

    // The receipts this node holds pending that a carrier with room for more (fewer than R_MAX carried) did not carry
    // although the honest carried list at its parent holds them (E3, carried_build's predicate at the carrier's parent):
    // the origin bin open there, h(r) <= h(c) + Fresh, not placed on the parent's chain, the tip's branch passing the
    // S3b-4a walk from it (on the chain, or placed within J_0), the receipt's Monero inputs held here (InputsHeld: this
    // node's list leaves out one that lacks one); never a receipt whose tip is the carrier's parent: it competes for the
    // carrier's own position, so the carrier could not carry it; never the carrier's own receipt, also when a copy with
    // its id holds another tip (a joined node does not run #12 for a tip below x1, D35)
    // (carried_omissions; S2.3 #14). O((n + s) log s) for n receipts pending and s placements on the parent's side path
    // (0 on the best chain), the walks, and one question a Monero input for the receipts left out.
    // THE GAP (`gap` asked for): those of them that the carrier's maker can be missing for good, also one whose Monero
    // block is not held here any more (the maker can hold it and carry the receipt), the oldest bins first,
    // at most one FB_RECEIPTS frame of them: of a Monero block below the carrier's own (a newer one may be on its way),
    // and not given to `peer` at that block already: so receipts that the peer cannot take stand before no younger one. A
    // FULL list shows a gap too, and counts no omission: E3's order takes the oldest bins first and those of one bin by a
    // tiebreak at the parent, so a list in that order leaves out no receipt that stands before its last one (those that
    // go first for their weight or their place, carried_build, are no measure: its last one is the last of the others).
    // What the maker lacks and what stands behind that one is not shown now: its next carrier shows it, however many wait
    // there. A receipt of its newest bin that stands before that one is missing there. Then, or when this link was given
    // one of that bin before, the maker is short of that bin, which may be the only one in its list: the frame's rest
    // goes to others of it, whether the maker has them or not, but for those that came here from `peer`. These would take
    // the places of what else this node brings there. A maker that holds what this node holds shows none and gets none.
    // The walk starts at the oldest bin held and ends with the newest bin of the list or with the frame full: at the most
    // one step and one hash for each receipt held of those bins, as the node's own list at that parent takes. Once the
    // link got as much as it gets in one block nothing more is looked for till the next one.
    struct Omissions {
        std::uint64_t count = 0;  // the omission log's
        std::vector<Hash32> gap;
        std::uint64_t h = 0;      // the carrier's own Monero block
    };
    Omissions omissions_of(const AdmitResult& a, bool gap = true, std::uint64_t peer = 0) {
        Omissions out;
        const CarrierBodyV3& c = *a.carrier;
        const bool full = c.carried.size() >= cfg_.p.r_max;
        if (a.store_placements.empty()) return out;
        // a full list's bins: the placements of the carried ones, then the own
        if (full && (!gap || a.store_placements.size() != c.carried.size() + 1)) return out;
        const Hash32& parent = c.own.side.tip;
        const LaneView pv = store_->view_at(parent);
        if (!pv.ok()) return out;
        const std::uint64_t H = pv.record(pv.pos());
        const std::uint64_t h_c = a.store_placements.back().bin;  // the own body's origin bin
        const Hash32 own = receipt_id(c.own);
        std::vector<Hash32> carried;
        for (const ReceiptBodyV3& b : c.carried) carried.push_back(receipt_id(b));
        const AdmitEnv e = env();
        std::optional<OwnChain> chain;  // the walk from the parent, built at the first receipt that needs it
        std::optional<ClosureWalk> walk;
        const auto walk_of = [&](const Hash32& tip) {
            if (!walk) {
                chain.emplace(e, parent);
                walk.emplace(e, *chain);
            }
            WalkResult w = walk->walk_tip(tip, false);
            carried_stats_.walked_copied += w.walked.size();
            return w;
        };
        // the k-th carried one can have gone before an older one, for its weight or its place (carried_build): it shows nothing
        const auto went_first = [&](std::size_t k) {
            const Placement& x = a.store_placements[k];
            return weight_ends(x.bin, x.p_own, pv.pos(), H, h_c) ||
                   branch_lists(pv, walk_of(c.carried[k].side.tip), x.bin, e.j0) == 0;
        };
        std::uint64_t newest = 0;  // the newest bin in the list, of the others
        if (full)
            for (std::size_t k = 0; k < c.carried.size(); ++k)
                if (!went_first(k)) newest = std::max(newest, a.store_placements[k].bin);
        const std::set<Hash32> listed(carried.begin(), carried.end());
        const std::uint64_t below = full ? std::min(h_c, newest + 1) : h_c;
        const bool enough = !gap || (io_.given_enough && io_.given_enough(peer, h_c));
        if (full && enough) return out;
        const std::size_t most = enough ? 0 : static_cast<std::size_t>(fc_ids_max(cfg_.p));
        Hash32 last{};  // the tiebreak of a full list's last one, the greatest of its newest bin
        for (std::size_t k = 0; full && k < carried.size(); ++k)
            if (a.store_placements[k].bin == newest && !went_first(k))
                last = std::max(last, carried_tiebreak(carried[k], parent));
        std::vector<Hash32> rest;   // of that bin those that stand behind it: not shown missing by themselves
        bool newest_short = false;  // the maker is short of that bin
        std::optional<LaneView::SidePlaced> side;  // the parent's side path, read at the first receipt that needs it
        std::vector<Hash32> known;
        InputsHeld held(*this);
        pending_.each_below(full ? below : std::numeric_limits<std::uint64_t>::max(), [&](const PendingReceipt& p) {
            if (p.body.side.tip == parent) return true;  // competes for the carrier's own position
            if (p.id == own) return true;
            if (!open_at(H, p.h, cfg_.p.open_bins)) return true;
            if (!carried_upper_ok(p.h, h_c, cfg_.p.fresh_max)) return true;
            const bool in_newest = full && p.h == newest;
            const bool behind = in_newest && !(carried_tiebreak(p.id, parent) < last);
            if (in_newest && !newest_short) newest_short = io_.given_again && io_.given_again(peer, p.id, 0);
            if (behind && (p.from == peer || rest.size() >= most)) return true;
            if (!side) {
                side.emplace(pv.side_placed());
                carried_stats_.side_read += side->size();
            }
            if (pv.placed_open(p.id, *side)) return true;
            const WalkResult w = walk_of(p.body.side.tip);
            if (w.v != WalkVerdict::OnChain && w.v != WalkVerdict::Placed) return true;  // Boundary, Closure, not held
            const bool left_out = listed.count(p.id) == 0;
            if (!full && left_out && !held.lacks(p)) known.push_back(p.id);
            if (out.gap.size() < most && p.h < below && left_out &&
                !(io_.given_again && io_.given_again(peer, p.id, h_c))) {
                (behind ? rest : out.gap).push_back(p.id);
                newest_short = newest_short || (in_newest && !behind);
            }
            return !full || out.gap.size() < most;
        });
        for (std::size_t k = 0; newest_short && k < rest.size() && out.gap.size() < most; ++k) out.gap.push_back(rest[k]);
        out.count = carried_omissions(carried, known);
        out.h = h_c;
        return out;
    }

    // An own share into the admission: its job on the best tip with the current carried list, the Monero inputs of that
    // list held, and the node does not wait for another pool: a carrier; else a receipt (on the best tip: watched while
    // pending). Parked: how it waits (own_parked, own_receipt). Its first run, and each later one of a share that was kept
    // or waited for an input.
    NodeEventResult own_share_in(const CarrierBodyV3& c, const Hash32& job_tip, const Hash32& own_id, std::uint64_t h,
                                 std::uint64_t seq) {
        NodeEventResult out;
        const CarrierNode* tip = tree_->find(job_tip);
        const bool on_best = tip != nullptr && job_tip == tree_->best().id && h >= tip->H;
        // a job handed out before the template's question was answered: the same question again; the share stays a
        // receipt, and no carrier of its own is placed at that position
        late_question();
        const bool waits = late_ || late_checking();
        std::optional<std::vector<std::uint8_t>> f;
        if (on_best && !waits && seq == carried_seq_) f = encode_fc_carrier(cfg_.identity.chain_id, c, cfg_.p.r_max);
        if (f) {
            out = complete_carrier(begin_carrier(kOwnPeer, *f, false));
            if (out.action == NodeAction::Placed || out.action == NodeAction::Switched)
                if (const CarrierNode* n = tree_->find(own_id); n != nullptr && store_->best_at(n->pos) == own_id) {
                    own_watch_[own_id] = n->pos;
                    ++own_carriers_;
                }
            if (out.action == NodeAction::Parked) {
                out.own_parked = out.admit.digest != Hash32{} ? out.admit.digest : ::v37::sha256d(*f);
                // the Monero input that is not held is one of a receipt in its list, not its own: the receipt keeps the
                // cause, and the next tick's list leaves it out (carried_build). The share does not wait: a receipt, as
                // one on an older list. Until that tick a next share on this job goes the same way
                if (out.admit.body > 0 && out.admit.body <= c.carried.size() && out.admit.missing &&
                    monero_input(*out.admit.missing)) {
                    pending_.needs(receipt_id(c.carried[out.admit.body - 1]),
                                   MoneroInput{*out.admit.missing, out.admit.fetch});
                    (void)take_parked(*out.own_parked);
                    out = NodeEventResult{};
                    f.reset();
                }
            }
        }
        if (!f) {
            std::vector<std::uint8_t> body;
            encode_receipt_body_v3(c.own, body);
            out = on_receipt_body(kOwnPeer, body);
            if (on_best) {  // its list is not the current one, or the node waits: a receipt (watched while pending)
                ++demoted_.own;
                if (out.action == NodeAction::Pending) demoted_watch_.insert(own_id);
            }
            if (out.action == NodeAction::Parked)
                if (const std::optional<std::vector<std::uint8_t>> one = encode_fb_receipts(
                            cfg_.identity.chain_id, std::vector<ReceiptBodyV3>{c.own}, cfg_.p))
                    out.own_receipt = *one;
        }
        if (out.action == NodeAction::Placed || out.action == NodeAction::Switched ||
            (out.action == NodeAction::Verdict && out.admit.verdict == AdmitVerdict::Duplicate))
            own_counts(own_id, true);
        out.own_id = own_id;
        return out;
    }

    // ---- E11: a switch by the journal, with the re-pend step ----
    struct SwitchResult {
        bool joiner = false;
        bool internal = false;  // a store write failed: poisoned
        std::uint64_t fork = 0;  // the last position that the chain before it and the new one have in common
        std::uint64_t repended = 0;
        std::uint64_t lost = 0;
        std::uint64_t skipped = 0;  // not re-pended: evicted at once by the full pending set (logs only)
        std::uint64_t waits = 0;    // not re-pended now: P_r not held (take_unheld)
        std::uint64_t no_body = 0;  // undone carriers whose body is not held
    };

    SwitchResult switch_to_best(std::uint64_t peer) {
        SwitchResult out;
        const Hash32 new_tip = tree_->best().id;
        const Hash32 old_tip = store_->best_tip();
        const std::optional<Hash32> fork_id = tree_->fork_point(old_tip, new_tip);
        if (!fork_id) return out;
        const std::uint64_t fork = tree_->find(*fork_id)->pos;
        out.fork = fork;
        // one depth measure: the journal base; a joined node at or below its x1 (own_switch_path)
        if (deep_switch(fork)) {
            out.joiner = true;
            if (peer != kOwnPeer) offer(new_tip, peer, U128{});
            return out;
        }
        // the undone positions (the losing branch), oldest first
        std::vector<Hash32> undone;
        for (const CarrierNode* n = tree_->find(old_tip); n != nullptr && n->pos > fork; n = tree_->find(n->parent))
            undone.push_back(n->id);
        std::reverse(undone.begin(), undone.end());
        const std::uint64_t old_pos = store_->tip_pos();
        const ActivationRecord ar_before = *ar_;
        LaneBatch lane;
        NodeStore ns{*store_, faults_};
        if (ns.switch_best(new_tip, &lane) != SwitchVerdict::Switched) {
            poison(new_tip);
            out.internal = true;
            return out;
        }
        if (ar_->rewind(fork) == ArRewind::BelowJoinerSeed) {
            out.joiner = true;  // fail closed: no restore below the joiner's seed
            poison(new_tip);
            return out;
        }
        std::vector<Hash32> added_ids;  // the new branch (K_PSIDE rows leave with the switch)
        {
            std::vector<const CarrierNode*> added;
            for (const CarrierNode* n = tree_->find(new_tip); n != nullptr && n->pos > fork; n = tree_->find(n->parent))
                added.push_back(n);
            for (const CarrierNode* a : added) added_ids.push_back(a->id);
            for (auto it = added.rbegin(); it != added.rend(); ++it)
                if ((*it)->activation && !ar_->append(*(*it)->activation)) {
                    poison(new_tip);  // nothing committed
                    out.internal = true;
                    return out;
                }
        }
        if (PathbKv* kv = store_kv()) {
            LaneBatch b = switch_batch(cfg_.record_chain, head_, *tree_, *store_, *bodies_, fork, old_pos, ar_before, *ar_,
                                       std::move(lane));
            side_moves(b, cfg_.record_chain, *tree_, *store_, *bodies_, undone, added_ids);  // the abandoned branch kept
            if (!commit_lane_batch(*kv, b)) {
                poison(new_tip);
                out.internal = true;
                return out;
            }
        }
        ++generation_;
        // the re-pend step: each undone position ascending, its carried list then its own receipt
        const LaneView nv = store_->view_at(new_tip);
        const std::uint64_t H_new = nv.record(nv.pos());
        for (const Hash32& id : undone) {
            const CarrierBodyV3* b = bodies_->get(id);
            if (b == nullptr) {
                ++out.no_body;
                own_ended(id, "the chain switched and its body is not held");
                continue;
            }
            std::vector<const ReceiptBodyV3*> rs;
            for (const ReceiptBodyV3& r : b->carried) rs.push_back(&r);
            rs.push_back(&b->own);
            for (std::size_t k = 0; k < rs.size(); ++k) {
                const ReceiptBodyV3& r = *rs[k];
                const Hash32 rid = receipt_id(r);
                if (nv.placed_open(rid) || pending_.holds(rid)) continue;
                const PrInfo pr = io_.resolve_pr ? io_.resolve_pr(r.blob.prev_id) : PrInfo{};
                if (pr.status != PrInfo::Status::Held) {
                    ++out.waits;
                    std::uint64_t h = 0;
                    if (const LaneDelta* d = store_->delta(id))
                        for (const Placement& p : d->placed)
                            if (p.id == rid) h = p.bin;
                    unheld_out_.push_back(Unheld{r, h});
                    own_counts(rid, false);
                    continue;
                }
                const std::uint64_t h_r = pr.height + 1;
                if (!open_at(H_new, h_r, cfg_.p.open_bins)) {
                    ++out.lost;  // its origin bin is sealed on the new branch: lost
                    own_ended(rid, kOwnSealed);
                    continue;
                }
                const CarrierNode* t = tree_->find(r.side.tip);
                // the verified body: no second RandomX; one the pending set evicts at once is not counted
                if (pending_.add(PendingReceipt{rid, r, h_r, t ? t->pos : 0, 0, own_ids_.count(rid) != 0})) {
                    ++out.repended;
                    repended_out_.push_back(rid);  // relayed as FB_RECEIPTS v3 (take_repended)
                    repend_watch_[rid] = H_new;
                } else {
                    ++out.skipped;
                }
            }
        }
        if (joined_store()) reask_pending_ = true;  // E-72: the claimed leaves, from the first leaf on, asked again there
        after_best_change();
        return out;
    }

    PathbNodeConfig cfg_;
    PathbNodeIo io_;
    // The node's state: its own (a full node: launched here or loaded) or, after a join, the adopted state's.
    std::optional<CarrierTree> own_tree_;
    std::optional<BinStore> own_store_;
    ActivationRecord own_ar_;
    CarrierBodies own_bodies_;
    HeaderIndex own_headers_;
    WindowCache own_windows_;
    KeyCache own_keys_{cfg_.key_cache_bytes};
    SwitchCounts switches_;
    std::map<Hash32, XmrKeyRef> own_refs_;
    std::map<std::uint64_t, CarrierHeader> own_prefix_;  // the headers below the tree's root (joined, pruned)
    CarrierTree* tree_ = nullptr;
    std::atomic<std::uint64_t> work_mark_{0};  // work_mark(); written under the node lock
    const std::shared_ptr<KeySetCounts> key_sets_ = std::make_shared<KeySetCounts>();  // key_sets(); the templates share it
    BinStore* store_ = nullptr;
    ActivationRecord* ar_ = nullptr;
    CarrierBodies* bodies_ = nullptr;
    HeaderIndex* headers_ = nullptr;
    WindowCache* windows_ = nullptr;
    KeyCache* keys_ = nullptr;
    std::map<Hash32, XmrKeyRef>* refs_ = nullptr;
    const ClaimView* claims_ = nullptr;  // the adopted state's claim view (nullptr: a full node)
    const std::map<std::uint64_t, CarrierHeader>* prefix_ = nullptr;  // the claimed prefix headers served
    AlarmSink alarm_;
    // What the last template waited for: the best tip it was for, the Monero input and its block (template_lacks).
    struct TemplateLacks {
        Hash32 tip{};
        MoneroInput need{};
    };
    std::optional<TemplateLacks> template_lacks_;
    // The sealed bins that the last template waited for (template_bins).
    struct TemplateBins {
        Hash32 tip{};
        Hash32 p_t{};             // the tip's Monero parent, and the hard fork of the window: its key
        std::uint8_t hf = 0;
        Hash32 at{};              // the carrier to ask them at
        std::uint64_t bin = 0;    // the newest one missing
        std::uint64_t first = 0;  // that of the need's beginning
        std::uint64_t got = 0;    // the bins received since
    };
    std::optional<TemplateBins> template_bins_;
    std::optional<CarriedBins> carried_;     // read for the adoption that follows at once (has_room)
    std::optional<StoreRoom> store_room_;    // the change to another chain waits for room, or its write failed
    bool room_said_due_ = false;             // ... and the step says so
    std::uint64_t bins_most_ = 0;  // the most bytes that a bin received so far takes in a frame
    // The oldest receipt that the last list left out for a block that a peer can give, its bin, that input (list_lacks).
    struct ListLacks {
        Hash32 receipt{};
        std::uint64_t h = 0;
        MoneroInput need{};
    };
    std::optional<ListLacks> list_lacks_;
    PendingSet pending_;
    DeferredCarriers deferred_;
    DeferredCarriers own_deferred_{UINT64_MAX};  // the own shares' carriers that wait: outside the cap P-47
    AbandonTimers<Req> timers_;
    BucketWindow window_;
    BucketServeBudget budget_;
    PathbKv* kv_ = nullptr;
    StoreHead head_;
    // With --pathb-body-keep or --pathb-header-keep: the Monero rows' floor the last prune step would have left without
    // them. It outlives a switch of the chain: the floor in force at the caller has it already and never falls.
    std::optional<std::uint64_t> rows_floor_no_flags_;
    // The Monero rows' floor of before the first join, and the best position from which on it is not asked for any more.
    struct FirstRows {
        std::uint64_t floor = 0;
        std::uint64_t until = 0;
    };
    std::optional<FirstRows> first_rows_;
    // The store's mark that it caught up (K_CAUGHT), into the caller's batch. Never while the best tip is the first
    // position.
    void put_caught_up(LaneBatch& b) const { b.put(store_keys::caught(cfg_.record_chain), encode_caught()); }
    // The not-caught-up state ends in memory.
    void end_not_caught_up() {
        not_caught_up_ = false;
        first_round_ = first_round_open_ = false;
        ncu_due_ = NcuDue::None;
        reset_delivery();
    }
    // The template gate's state: not caught up (K_NCU).
    bool gate_applies() const noexcept { return not_caught_up_; }
    // The age of the newest Monero block, for the launch order alone. No tip: its own reason says so.
    bool monero_tip_recent() const {
        if (!io_.monero_tip_time || !io_.unix_now) return true;
        const std::optional<std::uint64_t> t = io_.monero_tip_time();
        return !t || launch_tip_recent(*t, io_.unix_now());
    }
    // The depth of the pool's starting block on the node's Monero chain now; none: no tip, or that chain holds another
    // block at its height, or none. A block below the oldest row held is one whose row was trimmed: its depth is known by
    // its height alone, and it is given only past the launch day. So the arithmetic can end a launch order and never makes
    // one count: 60 to 62 blocks deep is read from a held row with the right id.
    std::optional<std::uint64_t> starting_depth() const {
        const std::optional<std::uint64_t> tip = io_.monero_tip ? io_.monero_tip() : std::nullopt;
        if (!tip || !io_.monero_block_at) return std::nullopt;
        const std::uint64_t height = cfg_.identity.height;
        const std::uint64_t depth = starting_block_depth(*tip, height);
        const std::optional<Hash32> at = io_.monero_block_at(height);
        if (!at) {
            const std::optional<std::uint64_t> oldest = io_.monero_oldest_row ? io_.monero_oldest_row() : std::nullopt;
            const bool trimmed = oldest && height < *oldest;
            if (!trimmed || depth <= kLaunchDepthLast) return std::nullopt;
            return depth;
        }
        if (*at != cfg_.genesis_prev) return std::nullopt;
        return depth;
    }
    // The first round ends at its reply or at its request's P-53.
    void end_first_round() {
        if (!first_round_open_) return;
        first_round_open_ = false;
        first_round_ = false;
    }
    // A comparison seeded at the held `seed`: its state after the seed; F at the seed. A seed off the best chain fixes F
    // at once (read as its newest common ancestor with the best chain); its checked ids are kept while F is not deep.
    // `deep`: where the seed's chain left the own one, as a look's walk found it below the reach of an own switch.
    HeaderFold new_fold(const CarrierNode& seed, const Hash32& stop, std::uint16_t max,
                        const std::optional<std::uint64_t>& deep = std::nullopt) const {
        HeaderFold f;
        f.seed = seed.id;
        f.seed_pos = seed.pos;
        f.stop = stop;
        f.max = max;
        f.deep = deep;
        f.st = tree_->side_fold_at(seed.id);
        f.last = seed.id;
        f.work = seed.cum_work;
        f.f = seed.id;
        f.f_pos = seed.pos;
        const std::optional<Hash32> on_best = store_->best_at(seed.pos);
        if (!on_best || *on_best != seed.id) {
            f.fixed = true;
            f.above_from = seed.pos;
            f.keep_above = !deep_switch(fold_fork_pos(f));  // ids above a deep F are not kept
        }
        return f;
    }
    // A request of the catch-up that ended without a decision: its comparison (one header checked or more) pauses for
    // the catch-up's next request to that peer; any other request's comparison goes.
    void pause_fold(std::uint64_t peer, HeaderRequest& r) {
        if (r.owner == HeaderOwner::CatchUp && r.fold && r.fold->n > 0 && !r.fold->ended) paused_[peer] = std::move(*r.fold);
        r.fold.reset();
    }
    // F re-derived against the current best chain: from F up, the kept ids while each is held on the best chain at its
    // position; F off the best chain: its newest common ancestor with the best tip.
    std::uint64_t fold_fork_pos(const HeaderFold& f) const {
        if (f.deep) return *f.deep;
        Hash32 F = f.f;
        std::uint64_t pos = f.f_pos;
        const std::optional<Hash32> on_best = store_->best_at(pos);
        if (on_best && *on_best == F) {
            for (std::size_t i = 0; i < f.above.size() && pos == f.above_from + i; ++i) {
                const std::optional<Hash32> next = store_->best_at(pos + 1);
                if (!next || *next != f.above[i]) break;
                F = f.above[i];
                ++pos;
            }
        } else if (const std::optional<Hash32> fp = tree_->fork_point(F, tree_->best().id)) {
            if (const CarrierNode* n = tree_->find(*fp)) pos = n->pos;
        }
        return pos;
    }
    // The template gate after the first round (E-194): the header path delivers toward a tip this node does not
    // hold. A delivery is a frame answering one of the node's own requests that arrived within P-53: a body it asked
    // by FetchBodies (toward any unheld tip: its headers were verified and won when it was asked), or a page or a
    // side header whose verified headers win against the best tip and that brought a header the index did not hold
    // (toward that tip only). P-53 is non-service as E-150 reads it: time counts from the frame's arrival in link order
    // and leaves out the node's own processing (the node lock held, the caller's busy total); a re-ask is no delivery.
    // It holds only while the wait for the neighbours has time left (wait_left): never at a fresh tip, and no later page
    // or body gives it more.
    struct Delivery {
        Arrival at;
        bool live = false;  // within P-53 of `at`, by the last gate clock
    };
    bool delivery_hold() const {
        if (!gate_applies() || !wait_left()) return false;
        const bool win = win_open();
        if (hp_page_.live && win) return true;
        for (const auto& [peer, d] : hp_body_)  // a body delivery: toward its server's HELLO tip, or the verified win
            if (d.live && (win || peer_tip_unheld(peer))) return true;
        return false;
    }
    bool peer_tip_unheld(std::uint64_t peer) const {
        const auto it = peers_.find(peer);
        return it != peers_.end() && !holds_tip(it->second.best_tip);
    }
    // Would a template now be for an old Monero height: the best tip more than Fresh behind Monero's (catchup_template,
    // the template's own rule above the first position), or no Monero tip known. Such work finds no Monero block, yet its
    // shares count. The first position has a wider range (fresh_range); neither a job nor the end of a catch-up asks this
    // there.
    bool tip_behind() const {
        const std::optional<std::uint64_t> m = io_.monero_tip ? io_.monero_tip() : std::nullopt;
        return !m || catchup_template(tree_->best().h, *m, cfg_.p).parent == TemplateParent::MainChainAt;
    }
    // The node's one wait for its neighbours, for all it waits for together: the first catch-up round, a delivery, frames in
    // hand and its own checks of them. Only while its tip is behind, for only then can they change the Monero height it
    // works for, and until P-53 by the gate's clock after the wait began (begin_wait), whatever comes meanwhile.
    bool wait_left() const {
        return tip_behind() && (!wait_from_ms_ || gate_now_ms_ < *wait_from_ms_ + cfg_.abandon_timeout_s * 1000);
    }
    // The wait begins once after a start, where the node first has both a chain and a pool node linked (a HELLO, the first
    // carrier above the first position, or the adoption at a node that started without a chain): without one of the two no
    // job goes out for that reason alone (make_template). After a failed load what the node places meanwhile is no chain of
    // its own (has_own_chain): it gives no job on it, and the wait begins at the adoption. Nothing begins it again: no
    // frame, no page, no other chain, and no adoption at a node that has a chain. So no neighbour can make it longer.
    void begin_wait() {
        if (!wait_from_ms_ && has_own_chain() && !peers_.empty()) wait_from_ms_ = gate_now_ms_;
    }
    // That wait has time left and frames are in hand: they hold the gate, and the end of a catch-up too (drain_done).
    bool hand_waits() const { return wait_left() && !nothing_in_hand(); }
    // The template gate at a store not caught up (F-D2 as amended; E-194 (v), (vi); E-196). At a fresh tip nothing holds,
    // and at an old one nothing holds longer than the one wait (wait_left). Inside it: the first round, the header path
    // while it delivers (delivery_hold), R-CU-1's drain clause while frames are in hand, and, once R-CU-1's first conjunct
    // is met (every HELLO catch-up ended by its done test or its reply's own decision, a completed attempt kept, or an
    // adoption), what is left until K_NCU ends. Else it opens before K_NCU ends only where a claim alone opens it: a HELLO
    // catch-up still open toward a tip the node does not hold. A join attempt holds nothing (E-194 (vii)): its pair is such
    // a claim until it ends, and the node's miners work on meanwhile, as at a node that has caught up. If the attempt's
    // chain is adopted, the node's own shares since the fork are lost with the chain they stand on.
    // While a node without a chain compares its servers' chains the gate holds whatever else says. A chain of its own that
    // rose meanwhile has the rules below, as where nothing is compared, also where a server showed more: the comparison
    // goes on beside the jobs, and the two are weighed at its end (Joiner::hand_over). K_NCU, which ends no sooner than
    // the comparison (drain_done), then holds nothing by itself.
    bool gate_holds() const {
        if (comparing() && !has_own_chain()) return true;
        if (!gate_applies() || !wait_left()) return false;
        if (first_round_open_ || delivery_hold() || !nothing_in_hand()) return true;
        if (ncu_due_ != NcuDue::None) return true;  // a kept attempt or an adoption, until K_NCU ends
        // until K_NCU ends, but for a catch-up open by its claim alone, and for an attempt whose server left (its catch-up
        // is gone, and K_NCU's end waits for the attempt's own: attempt_server_gone)
        return !claim_open() && !comparing() && !open_attempt();
    }
    // A HELLO catch-up not ended (open, or handed to the joiner) toward a tip the node does not hold: the caller's
    // catch-ups (unset: a HELLO tail's tip not held).
    bool claim_open() const { return catchup_claim_ ? catchup_claim_() : hello_unheld(); }
    // The verified winning headers' tip: not held, still winning against the best tip.
    bool win_open() const {
        if (!hp_win_) return false;
        const CarrierNode& b = tree_->best();
        return tree_->find(hp_win_->id) == nullptr && fork_choice_prefers(*hp_win_, ChainTip{b.cum_work, b.id});
    }
    bool hello_unheld() const {
        for (const auto& [peer, t] : peers_)
            if (!holds_tip(t.best_tip)) return true;
        return false;
    }
    void note_delivery(Delivery& d, const Arrival& a) {
        if (!a.stamped || !gate_applies()) return;
        if (!d.live || a.ms >= d.at.ms) d.at = a;
        d.live = true;
        expire(d);
    }
    // A body this node asked by FetchBodies arrived in reply (solicited, not held, not refuted at its cheap rows).
    void note_body_arrival(const CarrierTicket& t) {
        if (!t.solicited || !t.arrival.stamped || !gate_applies() || bodies_asked_.empty()) return;
        if (t.admit.verdict == AdmitVerdict::Strike || t.admit.verdict == AdmitVerdict::Ban
            || t.admit.verdict == AdmitVerdict::Drop)
            return;
        Hash32 id = t.admit.id;
        if (id == Hash32{}) {
            CarrierBodyV3 c;
            if (t.frame.size() <= kFrameHeaderBytes
                || decode_carrier_body_v3(t.frame.data() + kFrameHeaderBytes, t.frame.size() - kFrameHeaderBytes,
                                          CarrierLimits{cfg_.buffers.receipt, cfg_.p.r_max}, c)
                           != WireError::None)
                return;
            id = receipt_id(c.own);
        }
        if (bodies_asked_.count(id) != 0 && tree_->find(id) == nullptr) note_delivery(hp_body_[t.peer], t.arrival);
    }
    // P-53 on the server's time: the time since the arrival less the node lock's busy time since then.
    void expire(Delivery& d) const {
        if (!d.live) return;
        const std::uint64_t elapsed = gate_now_ms_ > d.at.ms ? gate_now_ms_ - d.at.ms : 0;
        const std::uint64_t busy = gate_busy_ms_ > d.at.busy_ms ? gate_busy_ms_ - d.at.busy_ms : 0;
        if (elapsed > busy && elapsed - busy >= cfg_.abandon_timeout_s * 1000) d.live = false;
    }
    void reset_delivery() {
        hp_page_ = Delivery{};
        hp_body_.clear();
        hp_win_.reset();
    }
    // An open catch-up request (not retired) to any peer.
    bool catchup_request_open() const {
        for (const auto& [p, r] : header_req_)
            if (r.owner == HeaderOwner::CatchUp && !r.retired) return true;
        return false;
    }
    // The template gate's timers (P-53): an open first round with no catch-up request in flight ends; a delivery's
    // hold ends at P-53 on the server's time.
    void catchup_gate_tick(std::uint64_t now_s) {
        if (first_round_open_ && !catchup_request_open()) {
            if (first_round_s_ == 0) first_round_s_ = now_s;
            if (now_s >= first_round_s_ + cfg_.abandon_timeout_s) end_first_round();
        } else {
            first_round_s_ = 0;
        }
        gate_now_ms_ = std::max(gate_now_ms_, now_s * 1000);
        expire(hp_page_);
        for (auto it = hp_body_.begin(); it != hp_body_.end();) {
            expire(it->second);
            it = it->second.live ? std::next(it) : hp_body_.erase(it);
        }
        if (hp_win_ && !win_open()) hp_win_.reset();
    }

    bool not_caught_up_ = false;          // K_NCU: in memory; in the store the absence of K_CAUGHT
    bool first_round_ = false;            // the first catch-up round after the start not run yet
    bool first_round_open_ = false;       // ... and in flight (opened by a HELLO tail whose tip is not held)
    std::uint64_t first_round_s_ = 0;     // since when it is open with no request in flight
    enum class NcuDue : std::uint8_t { None, Kept, Adopted };
    NcuDue ncu_due_ = NcuDue::None;       // a kept attempt or an adoption; K_NCU ends at its drain (E-193)
    std::function<bool()> inbound_idle_;  // the caller's inbound frames all judged (E-193)
    std::function<bool()> catchup_claim_;  // the caller's catch-ups: one not ended toward an unheld tip
    std::optional<ChainTip> hp_win_;      // headers this node verified that win (their tip and work)
    std::uint64_t hp_win_peer_ = 0;
    Delivery hp_page_;                    // the last page or side-header delivery (E-194 (v))
    std::map<std::uint64_t, Delivery> hp_body_;  // the last delivery of a body asked by FetchBodies, per server
    std::uint64_t gate_now_ms_ = 0;       // the gate clock: the caller's time (ms)
    std::uint64_t gate_busy_ms_ = 0;      // ... and the node lock's busy total then (ms)
    std::optional<std::uint64_t> wait_from_ms_;  // where on it the wait for the neighbours began (begin_wait)
    bool poisoned_ = false;
    bool signed_ = false;        // the launch sign written in this session (sign_chain)
    bool sign_refused_ = false;  // ... or refused, and the node stopped
    bool sign_owed_ = false;     // ... or refused, and the node goes on: tried again
    StoreFaults faults_;
    std::uint64_t generation_ = 0;
    std::uint64_t verify_calls_ = 0;
    std::uint64_t late_medians_ = 0;  // late_medians()
    std::map<std::uint64_t, HelloTail> peers_;
    std::map<std::uint64_t, HeaderRequest> header_req_;
    std::map<std::uint64_t, HeaderFold> paused_;  // the catch-up's paused comparison, by peer
    std::map<std::uint64_t, SeenChain> seen_;     // what that comparison has shown, by peer
    std::optional<LateWait> late_;                // the node waits below this activation position (memory only)
    std::optional<LateWait> late_clock_;          // the one clock of the question's open comparisons
    bool late_open_ = false;                      // such a comparison was open at the last question
    std::set<std::uint64_t> one_header_;          // peers whose next header is under rules this program has not: asked alone
    std::map<std::uint64_t, Hash32> moved_to_;    // follows_peers: its peers' newest carrier with no held parent, by peer
    std::map<std::uint64_t, Hash32> named_;       // a node that compares: the same (named_tips)
    std::map<std::uint64_t, LookLink> looks_;     // what is kept for the looks, by linked peer (next_look)
    std::uint64_t look_pass_s_ = 0;               // no pass for a look before this time
    std::map<Hash32, std::uint64_t> bodies_asked_;  // FetchBodies ids not placed yet: their last ask time (s)
    std::map<Hash32, std::uint64_t> parent_asked_;  // parent asks of ParentUnknown DEFERs: their last ask time (s)
    std::uint64_t parent_asks_ = 0;                 // parent asks sent
    std::uint64_t parent_reasks_ = 0;               // ... of them by reask_parents
    std::map<Hash32, std::uint64_t> reask_round_;   // reask_parents: asks of a missing parent sent past its sender
    std::uint64_t clock_s_ = 0;                     // the latest time given to tick or on_headers (s)
    std::set<std::uint64_t> hf_round_;              // links whose next catch-up request opens a round (first HELLO)
    std::uint64_t hf_placed_s_ = 0;                 // the last placement of a body a header page asked (s)
    std::map<std::pair<std::uint64_t, Hash32>, BucketsAssembly> assemblies_;
    std::map<std::pair<std::uint64_t, Hash32>, std::uint64_t> abandoned_;  // since when
    std::map<std::pair<std::uint64_t, Hash32>, std::uint64_t> closed_;     // until when (request_buckets)
    JoinServeHold hold_;
    std::set<std::uint64_t> hold_conns_;
    std::deque<ParkedFrame> release_q_;
    std::vector<ParkedFrame> rx_failed_;  // released carriers whose admission failed with a RandomX failure
    std::vector<std::optional<Hash32>> rx_failed_nk_;  // ... the seed not keyed of each (when that was the failure)
    std::optional<Hash32> test_fail_next_complete_;    // test_fail_next_complete (KATs only; one-shot)
    std::vector<PlacedRelease> placed_released_;  // unsolicited released carriers placed by a drain (P-15)
    std::vector<DrainedResult> drained_;          // the outcomes of the drained and walk-bound carriers (take_drained)
    std::vector<Hash32> repended_out_;  // re-pended by a switch, not yet taken for the relay (take_repended)
    std::map<Hash32, std::uint64_t> repend_watch_;  // re-pended by a switch and still pending (at most the pending cap)
                                                    // -> the record at the new tip at that switch
    std::set<Hash32> demoted_watch_;  // own receipts of a job whose list was not current, still pending
    DemotedCounts demoted_;
    std::shared_ptr<const CarriedSet> carried_cur_;  // the current carried list (none: void)
    std::uint64_t carried_seq_ = 0;                  // the seq of the current list; moved on by each change and void
    std::uint64_t carried_h_ = 0;                    // h_c of the last tick
    struct AmountKey {
        std::uint64_t bin = 0;  // the origin bin
        std::uint64_t first = 0;
        bool multi = false;     // a second distinct R seen
    };
    std::map<std::pair<Hash32, Hash32>, AmountKey> amounts_;  // (tip, P_r) -> its admitted R (logs only)
    AmountCounts amount_counts_;
    bool amount_seen_ = false;
    std::map<Hash32, std::uint64_t> own_watch_;  // own carriers on the best chain at or above the journal base -> pos
    std::uint64_t own_carriers_ = 0;
    std::uint64_t own_orphaned_ = 0;
    std::map<Hash32, OwnNote> own_ids_;                      // the own shares whose bin is open
    std::map<std::uint64_t, std::vector<Hash32>> own_bins_;  // ... by bin: the notes go with it
    std::vector<OwnEnd> own_ends_;                           // not taken yet (take_own_ends)
    std::vector<Unheld> unheld_out_;                         // not taken yet (take_unheld)
    WindowFlagCounts win_flags_;
    mutable std::uint64_t open_state_calls_ = 0;
    CarriedStats carried_stats_;
    StatusSample sample_;                    // the status line's open state and liveness (status_sample)
    std::optional<std::uint64_t> sample_s_;  // when they were computed
    std::map<std::uint64_t, U128> jbelow_;      // a joined node: the bound work its prunes moved below the floor
    std::set<std::uint64_t> jbelow_unwritten_;  // its heights not yet in the store
    std::uint64_t jbelow_done_ = 0;             // the positions below this one are in jbelow_
    // the joiner (E15): its inputs, the queue and the adopted state, the full node's own chain as A, one link per
    // Path B peer over the relay's transport, the E-72 re-ask's buckets
    JoinInputs join_in_;
    std::optional<Joiner> joiner_;
    FullNodeA own_chain_{*this};
    ResumedClaims resumed_{*this};
    std::optional<std::uint64_t> resumed_x1_;           // a joined store after a restart: its x1 (K_BLO - 1)
    std::map<std::uint64_t, AtHeader> resumed_claimed_;  // and its claimed leaves (K_BCLAIM)
    JoinTransport* transport_ = nullptr;
    std::map<std::uint64_t, std::shared_ptr<PathbJoinLink>> links_;
    std::vector<std::shared_ptr<PathbJoinLink>> parted_;  // links that ended while an attempt ran: kept to its end
    std::set<std::uint64_t> left_;  // servers that disconnected while an attempt ran
    JoinedState* joined_ = nullptr;
    bool load_failed_ = false;
    bool reask_pending_ = false;
    bool attempting_ = false;
    std::set<std::uint64_t> mismatched_;  // claimed bins a claim-leaf mismatch entered (E-72)
    JoinBuckets reask_jb_{cfg_.identity.height + 1, cfg_.p.open_bins, cfg_.bucket_policy.frame_bytes,
                          cfg_.identity.chain_id};
    bool draining_ = false;
    std::uint64_t settle_depth_ = 0;
    std::uint64_t max_settle_depth_ = 0;
    struct MemoKey {
        Hash32 id{};
        std::uint64_t d = 0;
        Hash32 seed{};
        friend bool operator<(const MemoKey& a, const MemoKey& b) { return std::tie(a.id, a.d, a.seed) < std::tie(b.id, b.d, b.seed); }
    };
    std::map<MemoKey, bool> memo_;
    std::deque<MemoKey> memo_order_;
    std::optional<OwnPow> own_pow_;
};

}  // namespace c2pool::xmr::pathb
