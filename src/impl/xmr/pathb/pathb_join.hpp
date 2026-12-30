// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/pathb_join.hpp
// Path B, slice S3b-4b: the joiner (S3.1a; C43; INV-31, INV-32).
//
//   A join attempt is one (candidate, server) pair: every request goes to the
//   attempt's server (JoinLink; the transport times each request by the
//   abandon timeout, P-53, given to the Joiner, no default here).
//     L          the server's best tip in its reply to the attempt's first
//                FC_GETHEADERS (with the claimed position of its first
//                header); A's bound-work profile is read in the same step.
//     scope      at a node with an adopted state A: the fork of L with A from
//                the header hash links before any body; L held by A, or a
//                fork above A's x1 and at or above A's base: the attempt ends,
//                the pair dropped.
//     span       span_bounds (pathb_joiner.hpp): x0, x1 at L'; the young
//                chain [1, L] from the genesis state, no claim.
//     fetch A    at = c_x0: the peaks at lc(H(x0 - 1)) and S_{x0-1}
//                (S_parent(c_x0), folded with c_x0's receipts_root); on demand
//                the buckets of bins below lc(H(x0 - 1)).
//     fetch B    at = c_L: the bins H(x0 - 1) - F < b <= min(H(L - 1) - F,
//                H(x0 - 1) + Fresh); no fetch at a child of L.
//     prefix     the claimed retarget prefix [x_pre, x0 - 1] (ruling 53,
//                E-99): x_pre = pre_start(x0) (pathb_joiner.hpp); its headers
//                hash-linked, no PoW; below x0 - N_rt asked one record at a time
//                (the record the formula reads next).
//     replay     x0 .. L through admit_carrier with the attempt's JoinClaims
//                (CarrierTree::joined at x0 - 1 with the retarget prefix as its
//                window and its nodes [x_pre, x0 - 2], BinStore::joined with the
//                adopt bound, AR seeded by the joiner row (S_{x0-1}.epoch_cur,
//                x0 - 1, S_{x0-1}.rules_cur)); every mmr_root of [x0, x1]
//                compared with the joined MMR. A walked branch forking at a
//                prefix node f (r's tip branch and the closure's) takes S(f)
//                and the claimed view at f from one FC_GETBUCKETS at its first
//                carrier (ruling 47, E-83; ruling 53, E-100); a bin sealed on
//                such a branch from a served bucket at its next carrier.
//   The attempt ends on: completion at L; an alarm on a claim (the server
//   excluded); the server not serving (a not-served reply, no reply within the
//   timeout, a short FC_HEADERS / FC_GETCARRIER reply; the pair to the end of
//   the queue); the server contradicting itself (excluded); a span carrier
//   that cannot be placed with nothing left to fetch (excluded).
//   Candidates (E-77 as ruling 45 amends it): a node without a chain compares
//   the chains of its servers before it takes one (Joiner, pathb_join_wait.hpp):
//   the best completed one is kept in memory and adopted once, when no server
//   it waits for is left (a caller that names no server: the first completed
//   attempt is adopted);
//   a completed candidate replaces the adopted chain when it has more work
//   (equal: the lower tip id), as the tree weighs two branches it holds
//   (weigh_completed): both counted from position 1: the whole sums; a share
//   of both chains held by both trees: the work above it; else the work
//   bound by computed S1.3 #9 at the Monero heights from h_f up, h_f = the
//   greater of the two bound parts' lowest heights. The attempt order is a
//   queue of (candidate, server) pairs in the order of first offer (P-52).
//   Two states: the adopted state A and the state of the running attempt,
//   each with its own tree, store, AR, header index, window and key caches; an
//   attempt never changes A; an ended attempt leaves nothing.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "impl/xmr/native/contracts/types.hpp"  // U128, u128_add, u128_less, u128_greater

#include "pathb_admit.hpp"
#include "pathb_bucket_wire.hpp"
#include "pathb_emission.hpp"  // kHf16
#include "pathb_headers_first.hpp"  // side_work_wins
#include "pathb_join_wait.hpp"
#include "pathb_joiner.hpp"

namespace c2pool::xmr::pathb {

using ::c2pool::xmr::native::U128;

// A RandomX failure on a seed the node's verifier has not keyed: node-internal, with the seed (its keying request is
// posted; the work waiting on it is released when it is keyed).
struct RandomxNotKeyed : RandomxFailure {
    Hash32 seed{};
    RandomxNotKeyed(const std::string& what, const Hash32& s) : RandomxFailure(what), seed(s) {}
};

// ---------------------------------------------------------------------------
// Bound work (E-77 as ruling 45 amends it): Monero height h(c) -> the sum of
// d of the carriers there whose S1.3 #9 this node computed (receipts never
// count). A sum of at most 2^64 - 1 terms of at most 2^64 - 1 each is below
// 2^128: no wrap.
// ---------------------------------------------------------------------------
static_assert(sizeof(std::uint64_t) * 2 == sizeof(U128::lo) + sizeof(U128::hi),
              "bound work: u64 terms summed in 128 bits");

struct BoundWork {
    std::map<std::uint64_t, U128> at;
    // Counted from position 1: below its lowest height this chain has no work, and the node knows it.
    bool from_start = false;

    void add(std::uint64_t h, std::uint64_t d) { at[h] = ::c2pool::xmr::native::u128_add(at[h], U128{d, 0}); }
    std::optional<std::uint64_t> lowest() const {
        if (at.empty()) return std::nullopt;
        return at.begin()->first;
    }
    std::optional<std::uint64_t> highest() const {
        if (at.empty()) return std::nullopt;
        return at.rbegin()->first;
    }
    // The work at the heights from h_f up.
    U128 from(std::uint64_t h_f) const {
        U128 w{};
        for (auto it = at.lower_bound(h_f); it != at.end(); ++it) w = ::c2pool::xmr::native::u128_add(w, it->second);
        return w;
    }
};

// a - b where b is a part of the sum a (a term this profile added earlier): no borrow out of 128 bits.
inline constexpr U128 bound_work_minus(const U128& a, const U128& b) noexcept {
    return U128{a.lo - b.lo, a.hi - b.hi - (a.lo < b.lo ? std::uint64_t{1} : std::uint64_t{0})};
}

// What decided between a candidate C and the adopted chain A.
enum class WeighedBy : std::uint8_t {
    None,    // nothing weighed
    Start,   // both counted from position 1: the whole sums
    Fork,    // a share of both chains, held by both trees: the work above it (both sums in the measure of A's tree)
    Height,  // rule (4): the work from the greater of the two lowest heights up
};
inline constexpr const char* weighed_by_name(WeighedBy w) noexcept {
    switch (w) {
        case WeighedBy::Start: return "start";
        case WeighedBy::Fork: return "fork";
        case WeighedBy::Height: return "height";
        case WeighedBy::None: break;
    }
    return "-";
}
struct Weighed {
    WeighedBy by = WeighedBy::None;
    U128 theirs{};       // C's sum
    U128 ours{};         // A's
    bool takes = false;  // C replaces A
};

// Two bound parts. Both counted from position 1: the whole sums, as the tree of a node that holds both chains weighs them.
// Else rule (4) of ruling 44 as ruling 45 reads it: the bound work from h_f up on each side, h_f = the greater of the two
// bound parts' lowest heights; a bound part wholly below h_f has 0. The greater sum; equal: the lower tip id.
inline Weighed weigh(const BoundWork& c, const Hash32& c_tip, const BoundWork& a, const Hash32& a_tip) {
    Weighed w;
    const std::optional<std::uint64_t> lc = c.lowest(), la = a.lowest();
    const bool whole = c.from_start && a.from_start;
    w.by = whole ? WeighedBy::Start : WeighedBy::Height;
    const std::uint64_t h_f = whole ? 0 : std::max(lc.value_or(0), la.value_or(0));
    w.theirs = c.from(h_f);
    w.ours = a.from(h_f);
    w.takes = lc && (!la || fork_choice_prefers(ChainTip{w.theirs, c_tip}, ChainTip{w.ours, a_tip}));
    return w;
}
// A completed candidate C replaces the adopted chain A, by their bound parts alone.
inline bool candidate_replaces(const BoundWork& c, const Hash32& c_tip, const BoundWork& a, const Hash32& a_tip) {
    return weigh(c, c_tip, a, a_tip).takes;
}

// ---------------------------------------------------------------------------
// The attempt's link to its server (S4w-a binds it to the family-C frames).
// Every request carries the abandon timeout; the transport ends a reply when
// no frame of it arrives within that time (the timer restarted per frame).
// ---------------------------------------------------------------------------
enum class LinkStatus : std::uint8_t {
    Served,     // the reply's frames
    NotServed,  // a not-served answer
    NoReply,    // no frame within the abandon timeout
};

// FC_HEADERS: the server's chain ending at the request's stop, oldest first,
// and the position of its first header as the server claims it.
struct ChainHeaders {
    LinkStatus status = LinkStatus::NoReply;
    std::uint64_t first_pos = 0;
    std::vector<CarrierHeader> headers;
};

// FC_CARRIER frames answering FC_GETCARRIER.
struct CarrierFrames {
    LinkStatus status = LinkStatus::NoReply;
    std::vector<CarrierBodyV3> bodies;
};

// FC_BUCKETS frames answering one FC_GETBUCKETS, in arrival order.
struct BucketFrames {
    LinkStatus status = LinkStatus::NoReply;
    std::vector<std::vector<std::uint8_t>> frames;
};

class JoinLink {
public:
    virtual ~JoinLink() = default;
    // The server (its peer id).
    virtual std::uint64_t peer() const = 0;
    // FC_GETHEADERS: the at most `max` headers of the server's chain ending at
    // `stop` (zero: the server's best tip).
    virtual ChainHeaders headers(const Hash32& stop, std::uint64_t max, std::uint64_t timeout_s) = 0;
    // FC_GETCARRIER: n <= 1 + R_MAX ids.
    virtual CarrierFrames carriers(const std::vector<Hash32>& ids, bool want_bodies, std::uint64_t timeout_s) = 0;
    // FC_GETBUCKETS.
    virtual BucketFrames buckets(const GetBuckets& q, std::uint64_t timeout_s) = 0;
    // The attempt's next request, named before it checks the reply it holds
    // (VER m-15: one request outstanding while it verifies); the next
    // headers() / carriers() call with the same arguments takes its reply.
    // A link that sends only on headers() / carriers() ignores them.
    virtual void next_headers(const Hash32& stop, std::uint64_t max, std::uint64_t timeout_s) {
        (void)stop;
        (void)max;
        (void)timeout_s;
    }
    virtual void next_carriers(const std::vector<Hash32>& ids, bool want_bodies, std::uint64_t timeout_s) {
        (void)ids;
        (void)want_bodies;
        (void)timeout_s;
    }
    // The time this link's server took since the last call, in ms (ServerClock): its requests, each from the send to the
    // reply, or to the abandon timeout's end where none came, and the waits for its bucket window. 0: not measured.
    virtual std::uint64_t take_spent_ms() { return 0; }
    // What this link's server has left on its clock, in ms, for the requests that follow (nullopt: it has no clock). It runs
    // from a request's send while the reply comes, and where it ends no other request is sent. A header or body reply that
    // is open there is heard to its end: one frame, or at most one an id asked, each within the abandon timeout of the one
    // before. A bucket reply has no last frame: it ends there, with the frames that came. A link that measures no time
    // ignores it.
    virtual void set_left_ms(std::optional<std::uint64_t> left) { (void)left; }
};

// What `ask` asks of the link, its time on its server's clock (none: no limit), a request still open included.
template <class Ask>
auto on_clock(JoinLink& link, ServerClock* clock, std::uint64_t timeout_s, Ask&& ask) {
    if (clock == nullptr) return ask(link);
    link.set_left_ms(clock->left_ms(timeout_s));
    auto r = ask(link);
    link.set_left_ms(std::nullopt);
    clock->spent_ms += link.take_spent_ms();
    return r;
}

// ---------------------------------------------------------------------------
// The serving side of a join (P-51, policy, the flags of S4w-a): what a
// server keeps for joins at its best tip L, and the floor it holds for an
// open join attempt.
// ---------------------------------------------------------------------------
struct JoinServeFloors {
    std::uint64_t bodies = 0;   // bodies, tree nodes, side headers and views from x0(L') - J_0 - 1
    std::uint64_t headers = 0;  // carrier headers from the claimed prefix start x_pre(L') (ruling 53, E-102), with the
                                // record that fixes it (pre_start's read_lo)
};

// The floors at the server's best tip L (rec: H on its best chain).
// b0 enables the serving note of ruling 47's record (P-51): while no bin is
// sealed at or before the body floor (lc(H(x0(L') - J_0 - 1)) = 0) the node
// keeps bodies and headers from position 1 (floors {0, 0}). That covers the
// young chain (lc(H(x0 - 1)) = 0, E-79) and the young path of a side branch
// with no sealed bin (E-83), so both are servable at the default retention.
// The header floor (ruling 53, E-102): the claimed prefix start x_pre(L')
// and the record below it that fixes it (pre_start's read_lo); 0 (position 1
// on) where x0 <= N_rt.
template <class Rec>
inline JoinServeFloors join_serve_floors(const LaneParams& p, std::uint64_t L, Rec&& rec, std::uint64_t b0 = 0) {
    const SpanResult s = span_bounds(p, L, rec, b0);
    if (s.status != SpanStatus::Ok || s.bounds.young) return JoinServeFloors{0, 0};
    const std::uint64_t j0 = journal_j0(p, kSealDepth);
    const std::uint64_t x0 = s.bounds.x0;
    const std::uint64_t nrt = join_n_rt(p);
    const std::uint64_t body = x0 > j0 + 1 ? x0 - j0 - 1 : 0;
    if (b0 != 0) {  // no bin sealed at or before the body floor: everything from position 1
        const std::optional<std::uint64_t> hf = rec(body);
        if (hf && bin_leaf_count(*hf, b0, p.open_bins) == 0) return JoinServeFloors{0, 0};
    }
    if (x0 <= nrt) return JoinServeFloors{body, 0};
    const PreStart ps = pre_start(p, x0, rec);
    return JoinServeFloors{body, ps.status == SpanStatus::Ok ? ps.read_lo : x0 - nrt};
}

// The hold of a serving node (P-51 as corrected): the floor taken at its best
// tip when it answered an attempt's first request is held while that
// attempt's requests continue; no request within the abandon timeout ends
// the hold; a request for an item the attempt was already served, or for one
// above the attempt's L, does not continue it; one hold per connection (its
// newest attempt's).
class JoinServeHold {
public:
    // The attempt's first request (FC_GETHEADERS of the server's best tip):
    // the hold starts with the floors at that tip.
    void first(std::uint64_t conn, std::uint64_t now_s, std::uint64_t L, const JoinServeFloors& f) {
        Hold h;
        h.floors = f;
        h.L = L;
        h.last_s = now_s;
        holds_[conn] = std::move(h);
    }

    // A later request of the attempt on `conn` for the item `item` at
    // position `pos`: the floors that apply (`current` when no hold is open).
    JoinServeFloors request(std::uint64_t conn, std::uint64_t now_s, const Hash32& item, std::uint64_t pos,
                            const JoinServeFloors& current, std::uint64_t timeout_s) {
        const auto it = holds_.find(conn);
        if (it == holds_.end()) return current;
        Hold& h = it->second;
        if (now_s > h.last_s && now_s - h.last_s > timeout_s) {  // no request within the timeout: the hold ended
            holds_.erase(it);
            return current;
        }
        const bool repeated = !h.served.insert(item).second;
        if (!repeated && pos <= h.L) h.last_s = now_s;  // continues the hold
        return h.floors;
    }

    bool holding(std::uint64_t conn) const { return holds_.count(conn) != 0; }
    void close(std::uint64_t conn) { holds_.erase(conn); }

private:
    struct Hold {
        JoinServeFloors floors;
        std::uint64_t L = 0;
        std::uint64_t last_s = 0;
        std::set<Hash32> served;
    };
    std::map<std::uint64_t, Hold> holds_;
};

// ---------------------------------------------------------------------------
// The inputs of every attempt: the pool identity, the tables and parameters,
// the follower view and the node's functors (S4w-a's). Nothing of the node's
// old store, pending set or tree.
// ---------------------------------------------------------------------------
struct JoinInputs {
    LaneParams p = kRuledLaneParams;
    RatchetParams rp = kRuledRatchetParams;
    EpochTable T;                            // the node's full table
    Hash32 pool_id{};
    std::uint64_t b0 = 0;                    // H(0) = b0
    Hash32 genesis_prev{};                   // P_0: the pool identity's Monero block
    Hash32 rules_g{};                        // G: S_0 = genesis_ratchet_state(G)
    std::uint64_t journal_depth = 0;         // P-01 of the joined store; the max of one FC_GETHEADERS
    const FollowerBranchView* monero = nullptr;
    XmrKeyRef author;
    RelayBuffers buffers{};                  // P-10, P-11
    std::uint64_t headers_frame_bytes = 0;   // what one FC_HEADERS frame holds (P-14, the caller's)
    std::uint64_t bucket_frame_bytes = 0;    // P-39
    std::uint32_t chain_id = 0;
    std::uint64_t first_least = kGenesisMinDepth;  // first_share_least of the pool's network
    std::size_t key_cache_bytes = kKeyCacheBytesDefault;  // P-36: the key cache of a joined state
    std::function<PrInfo(const Hash32& p_r)> resolve_pr;
    std::function<std::optional<SeedAnswer>(const Hash32& p_r)> seed_of;  // the seed, and the median read with it
    std::function<bool(const HashingBlob&, std::uint64_t d, const Hash32& seed)> randomx;
    // FB_GETCTX of a Monero block from any peer into the follower within the
    // timeout (data any peer may serve); true: now held.
    std::function<bool(const Hash32& id, std::uint64_t timeout_s)> fetch_context;
    // A comparison before the first adoption (JoinServers) reads these: the time in ms (unset: it stands still), and
    // whether the node's Monero view is level (unset: it is). A block that view does not have yet is the node's own
    // lack: what it costs is on no server's clock.
    std::function<std::uint64_t()> now_ms;
    std::function<bool()> monero_level;
    std::uint64_t* late_medians = nullptr;  // counts the headers and bodies whose time was judged after the PoW
};

// ---------------------------------------------------------------------------
// The open-bin placements of a store's best chain at its tip (the lost count
// of a switch by the joiner path: the abandoned chain's placements whose
// origin bin is open, none of them re-pended).
// ---------------------------------------------------------------------------
inline std::uint64_t open_bin_placements(const BinStore& store) {
    const LaneView v = store.view_at(store.best_tip());
    if (!v.ok()) return 0;
    std::uint64_t n = 0;
    const std::uint64_t H = v.record(v.pos());
    const std::uint64_t F = store.params().open_bins;
    for (std::uint64_t b = H > F ? H - F + 1 : store.b0(); b <= H + store.params().fresh_max; ++b)
        n += v.live_entries(b, v.pos()).size();
    return n;
}

// ---------------------------------------------------------------------------
// The state a node's own chain is read from for a passed vote (its table, its side of the vote). The best tip's while it
// shows the vote, or where nothing below it matters any more; else that of the highest carrier of the tree that shows it
// (vote_seen), as long as a receipt found on such a carrier can still be carried by a carrier judged here. With the full
// table that receipt would be held back for the vote, and with it every carrier that carries it.
// A carrier judged here stands on the best chain or on a branch that forks at the journal base or above. A receipt's bin
// is at most fresh_max heights above its tip; it is open until the record of the carrier's parent is open_bins above it.
// So the last such receipt is gone when the record at the journal base is fresh_max + open_bins above that carrier; the
// states at and above the base show the vote no more by then.
// Only a best tip that forgot the vote is read by that carrier. One below the vote's activation position is read by its own
// state, as before the vote; and so is one whose chain took the rules there: the tree can still hold an old-side carrier of
// before. Its epoch tells it apart: a chain's epoch moves at an activation and nowhere else, so a chain that went past the
// vote without the rules has the carrier's own epoch for as long as the vote counts, and one that took them a later one. No
// other activation comes between: under the older table no later attempt is left, and one can start only after the vote was
// forgotten (its timeout and grace are longer than the windows a state remembers).
// ---------------------------------------------------------------------------
inline VoteSeen vote_from(const CarrierTree& tree, const BinStore& store, const LaneParams& p, const RatchetParams& rp,
                          const EpochTable& T) {
    const CarrierNode& b = tree.best();
    const VoteSeen own{b.pos, b.H, b.rs};
    const std::optional<VoteSeen>& v = tree.vote_seen();
    if (!v || passed_h_act(rp, b.rs, b.pos + 1, T)) return own;
    const std::optional<std::uint64_t> y = passed_h_act(rp, v->rs, v->pos + 1, T);
    if (!y || b.pos < *y || b.rs.epoch_cur != v->rs.epoch_cur) return own;
    const std::optional<Hash32> id = store.best_at(store.base_pos());
    const CarrierNode* low = id ? tree.find(*id) : nullptr;
    const std::uint64_t record = low != nullptr ? low->H : tree.genesis().H;  // not held: the tree's root is the lowest
    return open_at(record, v->H + p.fresh_max, p.open_bins) ? *v : own;
}

// ---------------------------------------------------------------------------
// The adopted state A as an attempt sees it (3.3a (4), (6)).
// ---------------------------------------------------------------------------
// The work state of A at a held id (E-78's condition): the header path's fold state there and its cum_work.
struct WorkSeed {
    CarrierTree::SideFold fold;
    U128 cum_work{};
};

// The sum a tree holds at a share (cum_work, from the tree's lowest position up). nullopt: the share is not held, or it is a
// header below the tree's root, which has none.
inline std::optional<U128> tree_work_at(const CarrierTree& t, const Hash32& id) {
    const CarrierNode* n = t.find(id);
    if (n == nullptr || n->below_root) return std::nullopt;
    return n->cum_work;
}

class AdoptedChain {
public:
    virtual ~AdoptedChain() = default;
    // id is a node of A's tree (its best chain or a side branch)
    virtual bool holds(const Hash32& id) const = 0;
    // id lies on A's best chain (the fork of a candidate with A is its newest header there)
    virtual bool on_chain(const Hash32& id) const = 0;
    virtual std::optional<std::uint64_t> pos_of(const Hash32& id) const = 0;
    virtual std::optional<std::uint64_t> joined_x1() const = 0;  // a joined chain's x1; nullopt: a full node's own
    virtual std::uint64_t store_base() const = 0;                // the one depth measure (Part A 1.4)
    // A's bound-work profile; the instance is shared with its readers and never
    // changes after it is returned (A's later placements make a new one).
    virtual std::shared_ptr<const BoundWork> bound_work() const = 0;
    virtual Hash32 tip() const = 0;
    // the open-bin placements of A's best chain (the lost count when A is replaced)
    virtual std::uint64_t open_placements() const = 0;
    // E-78's condition from A's own records (a root-evidence pair at a full node): the state after `id` (its retarget
    // window, record and id) and its cum_work, by value; nullopt: A does not compute it (a joined A).
    virtual std::optional<WorkSeed> seed_at(const Hash32&) const { return std::nullopt; }
    // A's best tip (cum_work, id); nullopt: not given.
    virtual std::optional<ChainTip> best() const { return std::nullopt; }
    // The sum of A's tree at a share it holds, in the measure of best(); nullopt: it has none (tree_work_at).
    virtual std::optional<U128> work_at(const Hash32&) const { return std::nullopt; }
    // A's side of a vote, from A's own state and record under the node's full table; nullopt: none.
    virtual std::optional<VoteSide> vote() const { return std::nullopt; }
};

class JoinedState;

// ---------------------------------------------------------------------------
// JoinClaims: the claim view of a joined state (the extension point of
// pathb_claim_view.hpp, answered for a join).
//   during the replay of [x0, L]:
//     Epoch, Fold, OriginBin, Dedup, Live  ClaimSpan for x <= x1 + 1 (the
//              span state, the AR row of S_{x0-1}, the records and placements
//              of the span carriers at x <= x1, bound by the first computed #9)
//     Retarget ClaimSpan for x <= x1 + N_rt (a d_at window holding the
//              retarget prefix or a span carrier at x <= x1)
//     ForkRecord ClaimSpan for x <= x1 + 1 (the record H of a fork node at
//              x <= x1)
//     Coinbase NotComputed for tips below x1; ClaimSpan at x1 and where the
//              window reads a leaf adopted at an at header (c_x0; c_L before L)
//     Roots    NotComputed for tips below x1; else ClaimSpan (c_x0's peaks)
//     Walk     Computed: a Boundary / Closure decided on the server's
//              variants ends the attempt as an unplaceable span carrier
//     a tip on a side branch forking at a prefix node below the root (ruling
//              53, E-100, E-101): ClaimSpan; Coinbase and Roots NotComputed
//              where the window at the tip reads a bin open at f (H(t) <
//              H(f) + F + Fresh) or a bin sealed at the tip that no carrier of
//              the branch serves (placements below x0 are claims, none held)
//   after L: Retarget ClaimLeaf for x <= x1 + N_rt, ForkRecord ClaimLeaf for
//     x <= x1 + 1, Coinbase ClaimLeaf where the window reads an adopted leaf,
//     Roots ClaimLeaf (the mmr_root commits the adopted leaves), Computed
//     otherwise.
//   The young chain: Computed everywhere.
//   judge_copy: during the replay the attempt's server only; after L every
//   peer. leaf_servable: no adopted leaf, nothing before the first computed
//   #9. at_servable: a carrier whose own #9 this node computed (above x1).
// ---------------------------------------------------------------------------
class JoinClaims final : public ClaimView {
public:
    enum class Phase : std::uint8_t { Replay, AfterL };

    explicit JoinClaims(JoinedState& st) : st_(&st) {}

    void set_phase(Phase p) noexcept { phase_ = p; }
    Phase phase() const noexcept { return phase_; }

    Basis basis(RowClass k, const Hash32& tip, std::uint64_t x) const override;
    Basis base_basis(RowClass k, const Hash32& tip, std::uint64_t x) const;
    Basis header_binding(const Hash32& id, const Hash32& header_digest) const override;
    bool judge_copy(std::uint64_t peer, const Hash32& object_digest) const override;
    bool leaf_servable(std::uint64_t bin) const override;
    bool at_servable(const Hash32& at_id, const Hash32& at_digest) const override;
    bool rests_on_claims() const override { return phase_ == Phase::Replay; }

private:
    JoinedState* st_;
    Phase phase_ = Phase::Replay;
};

// The at header a leaf was proved against (3.4: kept by id and digest).
struct AtHeader {
    Hash32 id{};
    Hash32 digest{};
    friend bool operator==(const AtHeader&, const AtHeader&) = default;
};

// ---------------------------------------------------------------------------
// JoinedState: the state of one attempt, and after its completion the
// adopted state A (3.3a). Each owns its tree, store, AR, header index, bodies,
// references and its own window and key cache instances.
// ---------------------------------------------------------------------------
class JoinedState final : public AdoptedChain {
public:
    JoinedState(const JoinInputs& in, std::uint64_t server)
        : in_(&in), server_(server), claims_(*this), own_keys_(in.key_cache_bytes) {
        windows_ = &own_windows_;
        keys_ = &own_keys_;
    }
    JoinedState(const JoinedState&) = delete;
    JoinedState& operator=(const JoinedState&) = delete;

    // ---- the span ----
    bool young = false;
    std::uint64_t x0 = 1;
    std::uint64_t x1 = 1;
    std::uint64_t L = 0;
    Hash32 root_prev{};  // P_t of the root (the genesis node: P_0)

    std::optional<CarrierTree> tree;
    std::optional<BinStore> store;
    ActivationRecord ar;
    HeaderIndex headers;
    CarrierBodies bodies;
    std::map<Hash32, XmrKeyRef> refs;          // served references and the span bodies' references
    AlarmSink alarm;
    std::map<std::uint64_t, AtHeader> claimed;  // adopted (claimed) leaves: bin -> the at header it was proved against
    // the headers of the claimed prefix [x_pre, x0 - 1] and the records below it the attempt read (pre_start's
    // read_lo), by position: served to later joiners (E-102's header floor)
    std::map<std::uint64_t, CarrierHeader> prefix_headers;

    // counters (JoinResult)
    std::uint64_t full_bodies = 0;   // bodies whose every row ran (tips at or above x1)
    std::uint64_t span_claims = 0;   // bodies with a tip below x1 (D35)
    // The pending set of the result: EMPTY (the attempt holds no abandoned
    // placement; what the taken chain can still place of them the node itself
    // puts back at the adoption).
    std::vector<Placement> pending;

    std::uint64_t server() const noexcept { return server_; }
    const JoinInputs& inputs() const noexcept { return *in_; }
    JoinClaims& claims() noexcept { return claims_; }
    const JoinClaims& claims() const noexcept { return claims_; }
    WindowCache& windows() noexcept { return *windows_; }
    KeyCache& keys() noexcept { return *keys_; }
    const KeyCache& keys() const noexcept { return *keys_; }
    // The cache instances this state uses (its own unless set otherwise).
    void use_caches(WindowCache& w, KeyCache& k) noexcept {
        windows_ = &w;
        keys_ = &k;
    }

    // P_t of a placed tip.
    std::optional<Hash32> prev_of(const Hash32& tip) const {
        if (tree && tip == tree->genesis().id) return root_prev;
        const CarrierBodyV3* b = bodies.get(tip);
        if (b == nullptr) return std::nullopt;
        return b->own.blob.prev_id;
    }

    AdmitEnv env() {
        return AdmitEnv{*tree,
                        *store,
                        headers,
                        bodies,
                        *in_->monero,
                        *windows_,
                        *keys_,
                        [this](const Hash32& id) -> std::optional<XmrKeyRef> {
                            const auto it = refs.find(id);
                            if (it == refs.end()) return std::nullopt;
                            return it->second;
                        },
                        in_->author,
                        in_->p,
                        in_->rp,
                        tree->epoch_table(),
                        ar,
                        in_->pool_id,
                        admit_j0(in_->p),
                        in_->buffers,
                        root_prev,
                        in_->resolve_pr,
                        in_->seed_of,
                        in_->randomx,
                        alarm,
                        &claims_,
                        &in_->T,
                        in_->first_least,
                        in_->late_medians};
    }

    // The references a body brings (its payee and owner keys).
    void learn_refs(const ReceiptBodyV3& r) {
        refs.emplace(key_ref_identity(r.payee), r.payee);
        if (r.owner && !(r.side.owner == kZeroHash)) refs.emplace(key_ref_identity(*r.owner), *r.owner);
    }

    // The window at a tip at hf 16 reads a leaf adopted from a served bucket.
    bool window_reads_claimed(const Hash32& tip) {
        if (!store || !tree || claimed.empty()) return false;
        const std::optional<Hash32> pt = prev_of(tip);
        if (!pt) return false;
        const Hash32 author_id = key_ref_identity(in_->author);
        const TipWindow tw = windows_->get(
                tip, kHf16, [&] { return evaluate_window_at(*store, tip, *pt, *in_->monero, kHf16, author_id); });
        return window_reads(tw, claimed.rbegin()->first);
    }
    bool has_claimed_leaves() const noexcept { return !claimed.empty() || (store && store->first_leaf() > 0); }

    // ---- AdoptedChain ----
    bool holds(const Hash32& id) const override { return tree && tree->find(id) != nullptr; }
    bool on_chain(const Hash32& id) const override {
        const std::optional<std::uint64_t> p = pos_of(id);
        return p && store && store->best_at(*p) == id;
    }
    std::optional<std::uint64_t> pos_of(const Hash32& id) const override {
        if (!tree) return std::nullopt;
        const CarrierNode* n = tree->find(id);
        if (n == nullptr) return std::nullopt;
        return n->pos;
    }
    std::optional<std::uint64_t> joined_x1() const override { return young ? std::uint64_t{0} : x1; }
    std::uint64_t store_base() const override { return store ? store->base_pos() : 0; }
    Hash32 tip() const override { return store ? store->best_tip() : Hash32{}; }
    // The carriers whose S1.3 #9 this node computed: x1 + 1 .. its best tip
    // ([1, tip] on a young chain), each its d at h(c). Kept along the best
    // chain: a position is counted once, a switch recounts only the positions
    // above its fork, and an unchanged chain returns the same instance (a read
    // walks no part of the chain).
    std::shared_ptr<const BoundWork> bound_work() const override {
        sync_profile();
        return profile_;
    }

    std::optional<ChainTip> best() const override {
        if (!tree) return std::nullopt;
        const CarrierNode& b = tree->best();
        return ChainTip{b.cum_work, b.id};
    }
    std::optional<U128> work_at(const Hash32& id) const override {
        return tree ? tree_work_at(*tree, id) : std::nullopt;
    }

    // The open-bin placements of the best chain (the lost count of a switch by the joiner path).
    std::uint64_t open_placements() const override { return store ? open_bin_placements(*store) : 0; }
    std::optional<VoteSide> vote() const override {
        if (!tree || !store) return std::nullopt;
        const VoteSeen s = vote_from(*tree, *store, in_->p, in_->rp, in_->T);
        return vote_side(in_->rp, s.rs, s.pos, ar, in_->T);
    }

private:
    struct Counted {
        Hash32 id{};
        std::uint64_t h = 0;
        std::uint64_t d = 0;
    };
    // The profile instance to change (a new one while a reader holds it).
    BoundWork& profile_for_write() const {
        if (profile_.use_count() > 1) profile_ = std::make_shared<BoundWork>(*profile_);
        return *profile_;
    }
    void sync_profile() const {
        if (!tree || !store) return;
        const std::uint64_t lo = young ? 1 : x1 + 1;
        const std::uint64_t top = store->tip_pos();
        const std::size_t want = top >= lo ? static_cast<std::size_t>(top - lo + 1) : 0;
        // the counted positions still on the best chain (ids link: the newest match keeps every lower one)
        std::size_t keep = std::min(counted_.size(), want);
        while (keep > 0 && store->best_at(lo + keep - 1) != counted_[keep - 1].id) --keep;
        if (keep == counted_.size() && keep == want) return;
        BoundWork& w = profile_for_write();
        w.from_start = young;
        while (counted_.size() > keep) {
            const Counted c = counted_.back();
            counted_.pop_back();
            const auto n = counted_at_.find(c.h);
            if (n == counted_at_.end()) continue;
            if (--n->second == 0) {
                counted_at_.erase(n);
                w.at.erase(c.h);
            } else {
                w.at[c.h] = bound_work_minus(w.at[c.h], U128{c.d, 0});
            }
        }
        for (std::uint64_t x = lo + counted_.size(); x <= top; ++x) {
            const std::optional<Hash32> id = store->best_at(x);
            const CarrierNode* n = id ? tree->find(*id) : nullptr;
            if (n == nullptr) break;
            w.add(n->h, n->d);
            ++counted_at_[n->h];
            counted_.push_back(Counted{*id, n->h, n->d});
        }
    }

    const JoinInputs* in_;
    std::uint64_t server_;
    JoinClaims claims_;
    WindowCache own_windows_;
    KeyCache own_keys_;
    WindowCache* windows_ = nullptr;
    KeyCache* keys_ = nullptr;
    mutable std::vector<Counted> counted_;                       // the best chain's positions lo .. counted so far
    mutable std::map<std::uint64_t, std::uint64_t> counted_at_;  // carriers counted per Monero height
    mutable std::shared_ptr<BoundWork> profile_ = std::make_shared<BoundWork>();
};

inline Basis JoinClaims::basis(RowClass k, const Hash32& tip, std::uint64_t x) const {
    const JoinedState& s = *st_;
    if (s.young) return Basis::Computed;  // the young chain: no claim
    const bool replay = phase_ == Phase::Replay;
    // ruling 53 (E-100, E-101): a tip on a side branch forking at a prefix node below the root reads the claimed
    // view at f during the replay (a claim); its rows that read placements below x0 are not computed
    const CarrierNode* tn = replay && s.tree ? s.tree->find(tip) : nullptr;
    if (tn != nullptr && tn->below_root && !(s.store && s.store->best_at(tn->pos) == tip)) {
        const Basis b = base_basis(k, tip, x);
        if (b == Basis::NotComputed) return b;
        if (k == RowClass::Coinbase || k == RowClass::Roots) {
            const LaneParams& p = s.inputs().p;
            if (tn->H < tn->pre_fork_H + p.open_bins + p.fresh_max) return Basis::NotComputed;  // a bin open at f
            if (s.store && s.store->view_at(tip).pending_bin()) return Basis::NotComputed;     // a bin no carrier serves
        }
        return Basis::ClaimSpan;
    }
    return base_basis(k, tip, x);
}

inline Basis JoinClaims::base_basis(RowClass k, const Hash32& tip, std::uint64_t x) const {
    const JoinedState& s = *st_;
    const bool replay = phase_ == Phase::Replay;
    const std::uint64_t x1 = s.x1;
    switch (k) {
        case RowClass::Walk: return Basis::Computed;
        case RowClass::Epoch:
            // a tip below the root x0 - 1 is a claimed PRE node whose ratchet state the joiner does not hold (ruling 47,
            // E-84): its epoch / H_hold is a claim it does not compute
            if (replay && s.x0 > 1 && x <= s.x0 - 1) return Basis::NotComputed;
            return replay && x <= x1 + 1 ? Basis::ClaimSpan : Basis::Computed;
        case RowClass::Fold:
        case RowClass::OriginBin:
        case RowClass::Dedup:
        case RowClass::Live: return replay && x <= x1 + 1 ? Basis::ClaimSpan : Basis::Computed;
        case RowClass::Retarget:
            // a carried receipt whose tip lies below the root x0 - 1 (ruling 47, E-84): its d_at window lies below the
            // PRE the joiner holds, a claim it does not compute
            if (replay && s.x0 > 1 && x <= s.x0 - 1) return Basis::NotComputed;
            // a window that reads the claimed prefix or span: a claim (after L, a mismatch is ClaimLeaf, never a BAN)
            if (x <= x1 + s.inputs().p.retarget_span) return replay ? Basis::ClaimSpan : Basis::ClaimLeaf;
            return Basis::Computed;
        case RowClass::ForkRecord:  // a fork node at x <= x1: its record H rests on the span (per operator ruling)
            if (x <= x1 + 1) return replay ? Basis::ClaimSpan : Basis::ClaimLeaf;
            return Basis::Computed;
        case RowClass::Coinbase:
            if (x <= x1) return Basis::NotComputed;  // a tip below x1 (D35)
            if (replay) return x == x1 + 1 || st_->window_reads_claimed(tip) ? Basis::ClaimSpan : Basis::Computed;
            return st_->window_reads_claimed(tip) ? Basis::ClaimLeaf : Basis::Computed;
        case RowClass::Roots:
            if (x <= x1) return Basis::NotComputed;
            if (replay) return Basis::ClaimSpan;
            return s.has_claimed_leaves() ? Basis::ClaimLeaf : Basis::Computed;
    }
    return Basis::Computed;
}

inline Basis JoinClaims::header_binding(const Hash32& id, const Hash32& header_digest) const {
    const JoinedState& s = *st_;
    if (s.young || !s.tree) return Basis::Computed;
    if (const CarrierNode* n = s.tree->find(id); n != nullptr) return n->pos <= s.x1 ? Basis::NotComputed : Basis::Computed;
    const HeaderVariant* y = s.headers.variant(id, header_digest);
    if (y == nullptr) return Basis::NotComputed;
    const CarrierNode* pn = s.tree->find(y->header.own.side.tip);
    return pn == nullptr || pn->pos < s.x1 ? Basis::NotComputed : Basis::Computed;  // a parent below x1 (or below x0 - 1)
}

inline bool JoinClaims::judge_copy(std::uint64_t peer, const Hash32&) const {
    if (phase_ == Phase::AfterL || st_->young) return true;
    return peer == st_->server();
}

inline bool JoinClaims::leaf_servable(std::uint64_t bin) const {
    const JoinedState& s = *st_;
    if (phase_ == Phase::Replay && !s.young) return false;  // nothing before the replay reached L
    if (s.claimed.count(bin) != 0) return false;            // an adopted leaf (a claim)
    if (s.store && bin >= s.store->b0() && bin - s.store->b0() < s.store->first_leaf()) return false;
    return true;
}

inline bool JoinClaims::at_servable(const Hash32& at_id, const Hash32& at_digest) const {
    const JoinedState& s = *st_;
    if (phase_ == Phase::Replay && !s.young) return false;
    if (!s.tree) return false;
    const CarrierNode* n = s.tree->find(at_id);
    if (n == nullptr || (!s.young && n->pos <= s.x1)) return false;  // its own #9 computed here: above x1
    const CarrierBodyV3* b = s.bodies.get(at_id);
    if (b == nullptr) return false;
    const std::optional<Hash32> dg = header_digest(header_of(*b));
    return dg && *dg == at_digest;
}

// ---------------------------------------------------------------------------
// JoinBuckets: the bucket fetches of a join (3.4). One BucketsAssembly per
// (peer, at); inside an attempt every fetch goes to the attempt's server and a
// prefix is continued there from the next bin. BW's refusals that compare a
// reply with a claimed at header (leaf_count, peaks, the MMR proof,
// S_parent: its fold, and whether a node takes that state at at's parent) are
// an alarm and end the attempt, no strike; the refusals of
// the server's own bytes keep their strike.
// ---------------------------------------------------------------------------
enum class BucketsEnd : std::uint8_t {
    Complete,   // every bin of the range received
    NotServed,  // a not-served answer, no reply, or a reply that brought nothing new
    AtClaim,    // a refusal against the claimed at header: alarm, the attempt ends, no strike
    Struck,     // a refusal of the server's own bytes: one strike
};

inline constexpr bool at_header_fault(BucketsFault f) noexcept {
    return f == BucketsFault::LeafCount || f == BucketsFault::Peaks || f == BucketsFault::Proof ||
           f == BucketsFault::SParent;
}

struct BucketsFetch {
    BucketsEnd end = BucketsEnd::NotServed;
    BucketsFault fault = BucketsFault::None;
    std::uint32_t strike = 0;
    std::map<std::uint64_t, ServedBin> bins;
    std::map<Hash32, XmrKeyRef> refs;
    std::optional<std::vector<Hash32>> peaks;  // the peaks of the first accepted frame
    std::uint64_t leaf_count = 0;
    std::optional<RatchetState> s_parent;      // S_parent(at), folded with at's receipts_root and takeable
};

class JoinBuckets {
public:
    JoinBuckets(std::uint64_t b0, std::uint64_t F, std::uint64_t frame_bytes, std::uint32_t chain_id)
        : b0_(b0), f_(F), frame_bytes_(frame_bytes), chain_id_(chain_id) {}

    // The bins [bin_lo, bin_hi] at `at` from the link's server.
    BucketsFetch fetch(JoinLink& link, const BucketsAnchor& anchor, const AtHeader& at, std::uint64_t bin_lo,
                       std::uint64_t bin_hi, std::uint64_t timeout_s) {
        BucketsFetch out;
        const std::uint64_t peer = link.peer();
        const Key key{peer, at.id};
        if (closed_.count(key) != 0) return out;  // a refused (peer, at): closed for the join
        std::uint64_t lo = bin_lo;
        while (lo <= bin_hi) {
            const GetBuckets q{chain_id_, at.id, lo, bin_hi};
            auto [it, fresh] = asm_.insert_or_assign(key, BucketsAssembly(q, b0_, f_, frame_bytes_));
            (void)fresh;
            BucketsAssembly& a = it->second;
            const BucketFrames r = link.buckets(q, timeout_s);
            if (r.status == LinkStatus::NotServed || r.frames.empty()) return out;
            bool accepted = false;
            for (const std::vector<std::uint8_t>& f : r.frames) {
                const FrameOutcome o = a.add_frame(peer, f, anchor);
                if (o.verdict == BucketsFrameVerdict::NotServed) return out;
                if (o.verdict == BucketsFrameVerdict::Drop) continue;
                if (o.verdict == BucketsFrameVerdict::Defer) return out;
                if (o.verdict == BucketsFrameVerdict::Refused) {
                    closed_.insert(key);
                    out.fault = o.fault;
                    if (at_header_fault(o.fault)) {
                        out.end = BucketsEnd::AtClaim;
                    } else {
                        out.end = BucketsEnd::Struck;
                        out.strike = o.strike;
                    }
                    return out;
                }
                if (!accepted && !out.peaks) {
                    BucketsFrameView v;
                    if (decode_buckets_view(f, chain_id_, v) == BucketsWireError::None) {
                        out.peaks = v.peaks;
                        out.leaf_count = v.leaf_count;
                    }
                }
                accepted = true;
            }
            if (!accepted) return out;
            const SResolution sr = a.resolve_s(anchor);
            if (!sr.struck.empty()) {  // S_parent against the claimed at header: no fold, or a state no node takes
                closed_.insert(key);
                out.end = BucketsEnd::AtClaim;
                out.fault = BucketsFault::SParent;
                return out;
            }
            if (sr.adopted && !out.s_parent) out.s_parent = sr.adopted;
            for (const auto& [bin, sb] : a.bins()) out.bins.emplace(bin, sb);
            for (const auto& [id, k] : a.refs()) out.refs.emplace(id, k);
            const std::uint64_t got = a.complete_through();
            if (got == lo) return out;  // nothing new: not served
            lo = got;                   // a prefix: continued at the same server from the next bin
        }
        out.end = BucketsEnd::Complete;
        return out;
    }

    // Outside an attempt (a full node's MissingBucket, Part A 3.7a; the E-72
    // re-ask after a join): the peers in turn; NotServed or an ended prefix ->
    // the next peer (the earlier (peer, at) abandoned: its later frames DROP);
    // a refused (peer, at) stays closed. `served_by`: the peer whose reply
    // completed the range.
    BucketsFetch fetch_any(const std::vector<JoinLink*>& peers, const BucketsAnchor& anchor, const AtHeader& at,
                           std::uint64_t bin_lo, std::uint64_t bin_hi, std::uint64_t timeout_s,
                           std::optional<std::uint64_t>* served_by = nullptr) {
        BucketsFetch last;
        for (JoinLink* l : peers) {
            if (l == nullptr || closed(l->peer(), at.id)) continue;
            BucketsFetch f = fetch(*l, anchor, at, bin_lo, bin_hi, timeout_s);
            if (f.end == BucketsEnd::Complete) {
                if (served_by != nullptr) *served_by = l->peer();
                return f;
            }
            abandon(l->peer(), at.id);
            last = std::move(f);
        }
        return last;
    }

    // A late frame of `peer` for `at` (after its request ended): judged by the
    // (peer, at) assembly; a closed or abandoned one DROPs it.
    FrameOutcome late_frame(std::uint64_t peer, const Hash32& at, std::span<const std::uint8_t> frame,
                            const BucketsAnchor& anchor) {
        const auto it = asm_.find(Key{peer, at});
        if (it == asm_.end()) return FrameOutcome{BucketsFrameVerdict::Drop, BucketsFault::Unsolicited};
        return it->second.add_frame(peer, frame, anchor);
    }
    // A request whose reply ended: its later frames DROP.
    void abandon(std::uint64_t peer, const Hash32& at) {
        const auto it = asm_.find(Key{peer, at});
        if (it != asm_.end()) it->second.abandon(peer);
    }
    bool closed(std::uint64_t peer, const Hash32& at) const { return closed_.count(Key{peer, at}) != 0; }

    // ---- the claimed leaves (E-72) and the re-ask (3.4) ----
    // 'Those bins': the claimed leaves, from the first leaf on (one below it
    // is right on every chain the node can switch to), whose at header (id and
    // digest) is not a bound carrier of the heavier chain, and those a
    // claim-leaf mismatch entered; each asked at a carrier of that chain whose leaf_count(tip(at))
    // covers the bin (the first such carrier, by position).
    struct Reask {
        std::uint64_t bin = 0;
        Hash32 at{};
    };
    // claimed: bin -> the at header it was proved against; heavier_bound: the
    // carriers of the heavier chain this node has bound (id and digest);
    // heavier: that chain's carriers by position with leaf_count(tip(at)).
    static std::vector<Reask> reask_scope(const std::map<std::uint64_t, AtHeader>& claimed,
                                          const std::vector<AtHeader>& heavier_bound,
                                          const std::set<std::uint64_t>& mismatched,
                                          const std::vector<std::pair<Hash32, std::uint64_t>>& heavier, std::uint64_t b0) {
        std::vector<Reask> out;
        for (const auto& [bin, at] : claimed) {
            const bool bound = std::find(heavier_bound.begin(), heavier_bound.end(), at) != heavier_bound.end();
            if (bound && mismatched.count(bin) == 0) continue;
            for (const auto& [id, lc] : heavier)
                if (lc > bin - b0) {  // leaf_count(tip(at)) covers the bin
                    out.push_back(Reask{bin, id});
                    break;
                }
        }
        return out;
    }

private:
    using Key = std::pair<std::uint64_t, Hash32>;
    std::uint64_t b0_;
    std::uint64_t f_;
    std::uint64_t frame_bytes_;
    std::uint32_t chain_id_;
    std::map<Key, BucketsAssembly> asm_;
    std::set<Key> closed_;
};

// The replay of a claimed leaf's re-ask: the position before the bin's seal,
// and whether it lies below the journal base (then the joiner path).
struct ReaskReplay {
    std::uint64_t from = 0;
    bool joiner_path = false;
};
inline ReaskReplay reask_replay(std::uint64_t seal_pos, std::uint64_t base_pos) {
    const std::uint64_t from = seal_pos > 0 ? seal_pos - 1 : 0;
    return ReaskReplay{from, from < base_pos};
}

// ---------------------------------------------------------------------------
// P-52: the queue of (candidate, server) pairs, in the order of first offer.
// Each pair is attempted once; a non-service re-queues it at the end; an
// alarm, a contradiction or an unplaceable span carrier excludes the server
// with all its pairs in this join; a pair and an exclusion live while the
// server is connected. Neither claimed work nor the tip id orders. A pair whose attempt
// ended NotServed on a Monero input it could not resolve (a P_r, or the
// weights of a held block) waits, queued, until that input moves
// (release_waits: the id and its cause, or every id at a new peer). A pair
// whose attempt ended NotServed on a side-headers reply with no header waits,
// queued, until its server offers a new candidate (then it is queued after
// that candidate's pair).
// ---------------------------------------------------------------------------
class AttemptQueue {
public:
    struct Pair {
        Hash32 candidate{};
        std::uint64_t server = 0;
        U128 claimed_work{};  // the HELLO claim (orders the first turns of next(turns), nothing else)
        std::uint64_t seq = 0;
        bool young = false;   // the pair runs the young path (the ruling-47 fallback; not attempt state)
        std::optional<Hash32> waits_on;  // a Monero input the pair's last attempt could not resolve (NotServed)
        Missing waits_cause = Missing::MoneroBlock;  // its cause: MoneroBlock (a P_r), MissingWeights (a held block's)
        bool waits_offer = false;  // its last attempt: no side header served; it waits for a new candidate of its server
        bool root_evidence = false;  // a root-evidence pair: its attempt checks E-78's condition (W); never cleared
        bool attempted = false;      // an attempt of this pair ran (re-queued after it)
        std::optional<Hash32> sleeps;  // its last attempt met rules this program has not: A's tip then (Joiner::wake_sleepers)
        // the last share of its server's chain that the node's own comparison by headers proved, at a chain that counts more
        // than its own: such a pair is tried with fewer links than others need (next, `proven`)
        std::optional<Hash32> proved;
    };

    // `root_evidence`: a marked offer; one that finds its pair queued and not yet attempted marks it.
    // `proved`: the same mark for a pair proved by headers; one that finds its pair queued marks it.
    void offer(const Hash32& candidate, std::uint64_t server, const U128& claimed_work = {}, bool root_evidence = false,
               const std::optional<Hash32>& proved = std::nullopt) {
        if (excluded_.count(server) != 0) return;
        const Key k{candidate, server};
        if (known_.count(k) != 0) {  // queued, or attempted once
            for (Pair& q : q_) {
                if (q.candidate != candidate || q.server != server) continue;
                if (root_evidence && !q.attempted) q.root_evidence = true;
                if (proved) q.proved = proved;
            }
            return;
        }
        known_.insert(k);
        Pair np{candidate, server, claimed_work, ++seq_};
        np.root_evidence = root_evidence;
        np.proved = proved;
        q_.push_back(np);
        // the server's pairs waiting for a new candidate: queued again, after it
        std::vector<Pair> moved;
        for (auto it = q_.begin(); it != q_.end();) {
            if (it->server == server && it->waits_offer) {
                moved.push_back(*it);
                moved.back().waits_offer = false;
                it = q_.erase(it);
            } else {
                ++it;
            }
        }
        q_.insert(q_.end(), moved.begin(), moved.end());
    }

    static bool ready_now(const Pair& p, bool proven) {
        return !p.waits_on && !p.waits_offer && !p.sleeps && (!proven || p.proved);
    }
    // The next pair not waiting on a P_r or a new candidate, nor asleep (removed from the queue): the first in the queue.
    // `turns`: the servers with a first turn come before, by their claimed work, the greatest first; the one taken has spent
    // it.
    // `proven`: of the pairs proved by headers alone.
    std::optional<Pair> next(std::set<std::uint64_t>* turns = nullptr, bool proven = false) {
        const auto ready = [proven](const Pair& p) { return ready_now(p, proven); };
        auto pick = std::find_if(q_.begin(), q_.end(), ready);
        if (pick == q_.end()) return std::nullopt;
        for (auto it = pick; turns != nullptr && it != q_.end(); ++it)
            if (ready(*it) && turns->count(it->server) != 0 && (turns->count(pick->server) == 0
                    || ::c2pool::xmr::native::u128_greater(it->claimed_work, pick->claimed_work)))
                pick = it;
        Pair p = *pick;
        q_.erase(pick);
        if (turns != nullptr) turns->erase(p.server);
        return p;
    }
    // The pairs that may be attempted now (not waiting on a P_r or a new candidate, not asleep).
    std::size_t ready(bool proven = false) const {
        return static_cast<std::size_t>(
                std::count_if(q_.begin(), q_.end(), [proven](const Pair& p) { return ready_now(p, proven); }));
    }
    // A pair of `server` may be attempted now.
    bool ready_of(std::uint64_t server, bool proven) const {
        return std::any_of(q_.begin(), q_.end(),
                           [&](const Pair& p) { return p.server == server && ready_now(p, proven); });
    }
    // The pairs asleep since another tip than `tip` wake (nullopt: all of them).
    void wake(const std::optional<Hash32>& tip) {
        for (Pair& p : q_)
            if (p.sleeps && (!tip || *p.sleeps != *tip)) p.sleeps.reset();
    }
    // The pairs of `server` asleep wake.
    void wake_server(std::uint64_t server) {
        for (Pair& p : q_)
            if (p.server == server) p.sleeps.reset();
    }
    // The (cause, id) inputs pairs wait on.
    std::vector<std::pair<Missing, Hash32>> waits() const {
        std::vector<std::pair<Missing, Hash32>> v;
        for (const Pair& p : q_) {
            if (!p.waits_on) continue;
            const std::pair<Missing, Hash32> k{p.waits_cause, *p.waits_on};
            if (std::find(v.begin(), v.end(), k) == v.end()) v.push_back(k);
        }
        return v;
    }
    // The pairs waiting on `id` (nullopt: on any id) for `cause` (nullopt: any) may be attempted again; their count.
    std::size_t release_waits(const std::optional<Hash32>& id, const std::optional<Missing>& cause = std::nullopt) {
        std::size_t n = 0;
        for (Pair& p : q_)
            if (p.waits_on && (!id || *p.waits_on == *id) && (!cause || p.waits_cause == *cause)) {
                p.waits_on.reset();
                ++n;
            }
        return n;
    }

    void requeue(const Pair& p) {
        if (excluded_.count(p.server) != 0) return;
        q_.push_back(p);
    }
    void exclude(std::uint64_t server) {
        excluded_.insert(server);
        drop_server(server);
    }
    void disconnect(std::uint64_t server) {
        drop_server(server);
        excluded_.erase(server);  // the id of a link, which is not used again
        for (auto it = known_.begin(); it != known_.end();) it = it->second == server ? known_.erase(it) : std::next(it);
    }
    // A comparison before the first adoption leaves its pairs where they stand, so the order of offer stays:
    // the queued pair, its marks changed (a pair gone meanwhile stays gone); a pair put back, whose server is compared
    // again; a server's pairs, their verdict given, not offered again on this link.
    void update(const Pair& p) {
        for (Pair& q : q_)
            if (q.candidate == p.candidate && q.server == p.server) q = p;
    }
    void put_back(const Pair& p) {
        for (const Pair& q : q_)
            if (q.candidate == p.candidate && q.server == p.server) return;
        requeue(p);
    }
    void judged(std::uint64_t server) { drop_server(server); }
    bool excluded(std::uint64_t server) const { return excluded_.count(server) != 0; }
    std::size_t size() const noexcept { return q_.size(); }
    const std::deque<Pair>& pairs() const noexcept { return q_; }

private:
    using Key = std::pair<Hash32, std::uint64_t>;
    void drop_server(std::uint64_t server) {
        q_.erase(std::remove_if(q_.begin(), q_.end(), [&](const Pair& p) { return p.server == server; }), q_.end());
    }
    std::deque<Pair> q_;
    std::set<Key> known_;
    std::set<std::uint64_t> excluded_;
    std::uint64_t seq_ = 0;
};

// ---------------------------------------------------------------------------
// One attempt.
// ---------------------------------------------------------------------------
enum class AttemptEnd : std::uint8_t {
    Completed,      // (i) completion at L
    Alarm,          // (ii) an alarm on a claim: the server excluded
    NotServed,      // (iii) not serving / no reply / a short reply / data any peer may serve not resolved: re-queued
    Contradiction,  // (iv) the server contradicted itself: excluded
    Unplaceable,    // (v) a span carrier that cannot be placed with nothing left to fetch: excluded
    Header,         // the header phase (header checks (4), (5)): the end, the server excluded with all its pairs, no token
    OutOfScope,     // 3.3 step 2a: L held by A, or forking above A's x1 and at or above its base: dropped
    Known,          // 3.3a (5): a completed candidate that did not replace A: dropped
    NodeInternal,   // a RandomX failure inside the attempt (node-internal): the end, a local alarm, no token, re-queued
    Lesser,         // a comparison before the first adoption: its headers, or its completed chain, count no more than the
                    // best chain so far
};

inline constexpr const char* attempt_end_name(AttemptEnd e) noexcept {
    switch (e) {
        case AttemptEnd::Completed: return "Completed";
        case AttemptEnd::Alarm: return "Alarm";
        case AttemptEnd::NotServed: return "NotServed";
        case AttemptEnd::Contradiction: return "Contradiction";
        case AttemptEnd::Unplaceable: return "Unplaceable";
        case AttemptEnd::Header: return "Header";
        case AttemptEnd::OutOfScope: return "OutOfScope";
        case AttemptEnd::Known: return "Known";
        case AttemptEnd::NodeInternal: return "NodeInternal";
        case AttemptEnd::Lesser: return "Lesser";
    }
    return "?";
}

inline constexpr bool attempt_excludes(AttemptEnd e) noexcept {
    return e == AttemptEnd::Alarm || e == AttemptEnd::Contradiction || e == AttemptEnd::Unplaceable ||
           e == AttemptEnd::Header;
}

struct AttemptReport {
    AttemptEnd end = AttemptEnd::NotServed;
    std::uint64_t server = 0;
    Hash32 candidate{};
    std::uint64_t L = 0;
    Hash32 tip{};
    std::uint64_t at = 0;                  // the position of the frame the attempt ended on (0: none)
    RowId row = RowId::None;
    std::optional<Missing> missing;
    std::uint64_t vote_at = 0;             // NotServed at the hold: the activation position of the passed vote where the
                                           // candidate states the old epoch (0: none)
    std::uint64_t vote_h = 0;              // ... and the Monero height the candidate reaches: its newest header's, whose
                                           // P_r the follower holds (header check (3)) and whose RandomX hash meets the
                                           // difficulty it states (check (5)); never a height a peer claims
    std::optional<BoundWork> other_rules;  // NotServed at `at`: from there on the candidate runs rules that the node's
                                           // full table has not (under_other_rules); the work its headers show
    AdmitVerdict verdict = AdmitVerdict::Defer;
    std::uint32_t strike = 0;              // tokens of computed rows on the server's own bytes
    std::uint64_t alarms = 0;              // local alarms raised (claims, node-internal)
    std::string what;                      // a short reason
    std::optional<Hash32> not_keyed;       // NodeInternal on a seed not keyed: the seed
    SpanBounds span;
    std::shared_ptr<const BoundWork> a_profile;  // A's bound work, read when the attempt took its L
    bool a_profile_read = false;
    std::optional<ChainTip> a_best;              // ... and A's best tip then
    // The newest share of the candidate's list on A's best chain, with its sum in A's tree. None: the list met none, A's
    // tree has no sum there, or the two chains are the two sides of a vote (rule (4) stands between them).
    struct Common {
        Hash32 id{};
        U128 a_work{};
    };
    std::optional<Common> common;
    bool force_young = false;              // ruling 47: the next attempt of this pair runs the young path
    std::uint32_t side_needs = 0;          // side branches forking at a prefix node below the root whose state (S(f),
                                           // or bins sealed on the branch) the attempt took from the server
    std::optional<Hash32> unresolved_pr;   // NotServed on a Monero input not resolved: its id (the pair waits on it)
    Missing unresolved_cause = Missing::MoneroBlock;  // its cause: MoneroBlock (a P_r), MissingWeights (a held block's)
    bool side_unserved = false;            // NotServed on a side-headers reply with no header: the pair waits for a
                                           // new candidate of its server
    bool by_work = false;                  // OutOfScope by E-78's condition: the branch was weighed and does not win
    bool unproved = false;                 // NotServed: the server's chain has not the share that the pair's proof names
    bool clock_spent = false;              // NotServed: a server's clock is spent (ServerClock), nothing more was asked
    std::vector<std::uint64_t> at_fault;   // more than one server was asked: those whose own bytes failed; of an end that
                                           // excludes, the last one (none: `server`)
    std::unique_ptr<JoinedState> state;    // Completed: the attempt's state
};

// The FC_HEADERS 0x53 frame head at frame version 0x02 (ruling 48 JC-3L (a), E-86): FH (opcode, version, chain_id:
// 6 B) | u64 first_pos | u16 n, before the n headers, each behind its length (kHeaderLengthBytes).
inline constexpr std::uint64_t kJoinHeadersFrameHead = kFrameHeaderBytes + sizeof(std::uint64_t) + kU16Bytes;
static_assert(kJoinHeadersFrameHead == 6 + 8 + 2, "the FC_HEADERS v0x02 frame head: FH 6 + first_pos 8 + n 2");

namespace join_detail {

inline std::uint64_t height_of(const JoinInputs& in, const ReceiptBodyV3& r) {
    const PrInfo pr = in.resolve_pr ? in.resolve_pr(r.blob.prev_id) : PrInfo{};
    return pr.status == PrInfo::Status::Held ? pr.height + 1 : 0;
}

inline std::optional<Hash32> digest_of(const CarrierHeader& h) { return header_digest(h); }

// A header's own PoW at its claimed t_origin (the header path of a side variant).
inline bool header_path_ok(const JoinInputs& in, const CarrierHeader& h) {
    const std::optional<SeedAnswer> seed = in.seed_of ? in.seed_of(h.own.blob.prev_id) : std::nullopt;
    return seed && in.randomx && in.randomx(h.own.blob, h.own.side.t_origin, seed->id);
}

}  // namespace join_detail

// One FC_GETHEADERS page: at most N_rt headers, so no page asks below the server's P-51 header floor x0(L') - N_rt (every
// position the span scan needs lies at or above x0 - 1).
inline std::uint64_t join_header_page(const JoinInputs& in) {
    return std::min<std::uint64_t>(std::max<std::uint64_t>(1, in.journal_depth), join_n_rt(in.p));
}
// What one FC_HEADERS frame can carry of whole headers at their maximum size, each behind its length: its head at frame
// version 0x02 is FH | u64 first_pos | u16 n (E-86).
inline std::uint64_t join_frame_fit(const JoinInputs& in) {
    const std::uint64_t max_header = kHeaderLengthBytes + 1 + in.buffers.receipt + 1 + 2 * sizeof(std::uint64_t);
    const std::uint64_t room =
            in.headers_frame_bytes > kJoinHeadersFrameHead ? in.headers_frame_bytes - kJoinHeadersFrameHead : 0;
    return std::max<std::uint64_t>(1, room / max_header);
}
// The header requests of the smallest span, N_rt + join_span positions, at the least a page brings.
inline std::uint64_t join_first_requests(const JoinInputs& in) {
    return ceil_div(join_n_rt(in.p) + join_span(in.p, kSealDepth), std::min(join_header_page(in), join_frame_fit(in)));
}

class JoinAttempt {
public:
    // A server the attempt asks: its link, and its clock in a comparison before the first adoption (none: no limit).
    struct Source {
        JoinLink* link = nullptr;
        ServerClock* clock = nullptr;
        bool out = false;  // it missed a reply or sent bytes that failed: not asked again in this attempt
    };
    // The best chain of such a comparison: its counted work, its tip, its header list and its state (none: its work alone).
    // Or a chain that this node holds, without a list (Joiner::weigh_list).
    struct Best {
        const BoundWork* work = nullptr;
        Hash32 tip{};
        const JoinAttempt* list = nullptr;
        const AdoptedChain* state = nullptr;
    };

    JoinAttempt(const JoinInputs& in, JoinLink& link, std::uint64_t timeout_s, const AdoptedChain* adopted,
                std::function<void(JoinedState&, std::uint64_t)> on_step = {})
        : in_(in), src_{Source{&link}}, timeout_(timeout_s), a_(adopted), on_step_(std::move(on_step)),
          jb_(in.b0, in.p.open_bins, in.bucket_frame_bytes, in.chain_id) {}

    AttemptReport run(const Hash32& candidate) {
        if (std::optional<AttemptReport> ended = read_headers(candidate)) return std::move(*ended);
        if (past_known_rules()) return finish();
        return read_bodies();
    }

    // ---- a comparison before the first adoption: the attempt in two turns ----
    // The headers' turn, against the best chain so far (its work nullptr: none yet), on `clock`. nullopt: the list is held
    // (its prefix below x0 - N_rt perhaps not: prefix), each header of its span hashed and at its window's difficulty (up to
    // the first one under rules that the full table has not: proven), and it counts more than the best, or nothing can be
    // said of it from headers; it waits for its bodies' turn. Else the attempt's end; Lesser: no body was asked, and the list
    // stays for a later comparison (against, tip), its prefix perhaps not read.
    std::optional<AttemptReport> headers_turn(const Hash32& candidate, ServerClock& clock, const Best& best) {
        src_.front().clock = &clock;
        best_ = best;
        compares_ = true;
        std::optional<AttemptReport> ended = read_headers(candidate);
        if (!ended && (past_known_rules() || !proven())) ended = finish();
        if (!ended) clock.list(served_, rest_requests());
        if (!ended || ended->end == AttemptEnd::Lesser) {
            const AttemptReport& r = ended ? *ended : rep_;
            kept_ = Kept{candidate, r.L, r.tip, r.span, r.a_profile, r.a_profile_read};
        }
        st_.reset();
        best_ = Best{};  // the caller's: it can change before the next turn
        return ended;
    }
    // The bodies' turn of a held list, from `sources`: its own server first, then those that showed the same headers.
    AttemptReport bodies_turn(std::vector<Source> sources) {
        src_ = std::move(sources);
        cur_ = 0;
        side_ = 0;
        rep_ = AttemptReport{};
        rep_.server = link().peer();
        rep_.candidate = kept_.candidate;
        rep_.L = kept_.L;
        rep_.tip = kept_.tip;
        rep_.span = kept_.span;
        rep_.a_profile = kept_.a_profile;
        rep_.a_profile_read = kept_.a_profile_read;
        st_ = std::make_unique<JoinedState>(in_, rep_.server);
        jb_ = JoinBuckets(in_.b0, in_.p.open_bins, in_.bucket_frame_bytes, in_.chain_id);
        claimed_s_.clear();
        span_s_done_.clear();
        AttemptReport r = prefix() ? read_bodies() : finish();
        span_bodies_.clear();
        sent_by_.clear();
        st_.reset();
        return r;
    }
    // The work the finished attempt will count, from the headers alone: those above x1 (a young chain: all), each at its
    // Monero height with the difficulty it states. The replay takes a carrier at no other difficulty (row #8), so the sum of
    // the stated ones bounds the finished one from above before a hash is computed.
    BoundWork stated() const { return stated_work(kept_.span); }
    // This list against the best chain, or against a chain that this node holds (Joiner::weigh_list), by the rule that
    // weighs a completed candidate (Joiner::weigh_completed).
    Weighed against(const Best& o) const { return against(o, kept_.tip, kept_.span); }
    const Hash32& tip() const noexcept { return kept_.tip; }
    std::uint64_t top() const noexcept { return lo_pos_ + hdr_.size() - 1; }  // L, of a held list
    // The lowest position its attempt counts, and the lowest whose body it reads.
    std::uint64_t counted_from() const noexcept { return kept_.span.young ? 1 : kept_.span.x1 + 1; }
    std::uint64_t bodies_from() const noexcept { return kept_.span.young ? 1 : kept_.span.x0; }
    // This list shows the headers of `o` from the position `from` up to o's tip: the bytes a body is checked against, not
    // the ids alone (an id says nothing of the difficulty and the parent stated beside it).
    bool shows(const JoinAttempt& o, std::uint64_t from) const {
        if (hdr_.empty() || o.hdr_.empty() || from < lo_pos_ || from < o.lo_pos_ || from > o.top() || top() < o.top())
            return false;
        for (std::uint64_t x = o.top() + 1; x-- > from;) {
            const CarrierHeader *a = header_at(x), *b = o.header_at(x);
            if (!(a->own == b->own) || a->n_carried != b->n_carried) return false;
        }
        return true;
    }
    // This list is `o` further on: the same headers over what o counts, as far as both show it, and others above.
    bool goes_on_from(const JoinAttempt& o) const { return shows(o, std::max({lo_pos_, o.lo_pos_, o.counted_from()})); }
    // The stated work of this held list is what its attempt will count, or the attempt ends: it cannot turn to the young
    // path and count [1, L].
    bool decides() const { return kept_.span.young || fallback_closed(kept_.span.x0); }

    // The tips of completed candidates kept by tip id (3.3a (5)).
    void set_known(std::function<bool(const Hash32&)> f) { known_ = std::move(f); }
    // The pair's young mark (the ruling-47 fallback): the whole chain [1, L] in full, no claim.
    void set_force_young(bool y) noexcept { force_young_ = y; }
    // The pair's root-evidence mark: a fork at or above A's root and below its base needs E-78's condition (W).
    void set_root_evidence(bool r) noexcept { root_evidence_ = r; }
    // At a node with fewer links than an attempt needs: the attempt goes on only where the chain it reads holds this share,
    // the last one that the node's own comparison by headers proved. The server's chain of now may be another one, and then
    // one server's word is all there is for it. The same holds across a passed vote of the own chain, one that passed since
    // that comparison too.
    void set_proved(const std::optional<Hash32>& id) {
        proved_ = id;
        by_proof_ = id.has_value();
    }
    // The caller's A of the moment. An attempt waits for replies while the node goes on, and a node that had no chain
    // when the attempt began can hold one before the reply is here: A is asked again where L is recorded and before each
    // test that reads it.
    void set_chain(std::function<const AdoptedChain*()> f) { chain_ = std::move(f); }

private:
    // ---- the two halves ----
    // nullopt: the headers of the span and of its prefix are held (in a comparison the prefix from x0 - N_rt up: prefix).
    std::optional<AttemptReport> read_headers(const Hash32& candidate) {
        rep_.server = link().peer();
        rep_.candidate = candidate;
        st_ = std::make_unique<JoinedState>(in_, link().peer());  // its own tree, store, AR, index and caches
        if (!fetch_top()) return finish();
        if (compares_ && rep_.L == 0) return end(AttemptEnd::Lesser, "the server holds no chain");
        // 3.3 step 2a: L held by A ends the attempt before any further fetch (any node of A's tree)
        read_chain();
        if (a_ != nullptr && rep_.L != 0 && a_->holds(rep_.tip)) return end(AttemptEnd::OutOfScope, "L held by A");
        if (known_ && known_(rep_.tip)) return end(AttemptEnd::Known, "a completed candidate not attempted again");
        if (!scope_on_page()) return finish();  // the fork of L with A's best chain, from the first reply on
        if (!bounds()) return finish();  // pages headers to the retarget-prefix start x0(L') - N_rt (the retarget-prefix floor)
        read_chain();
        if (a_ != nullptr && !in_scope()) return finish();  // no candidate header on A's chain down to that floor
        return std::nullopt;
    }
    AttemptReport read_bodies() {
        if (!build()) return finish();
        if (!replay()) return finish();
        st_->claims().set_phase(JoinClaims::Phase::AfterL);
        rep_.end = AttemptEnd::Completed;
        rep_.what.clear();  // a reply missed at one server and made at another
        rep_.clock_spent = false;
        rep_.state = std::move(st_);
        return std::move(rep_);
    }

    // ---- the servers asked ----
    JoinLink& link() const { return *src_[cur_].link; }
    bool spent(const Source& s) const { return s.clock != nullptr && s.clock->over(timeout_); }
    // One request to the current source, its time on that server's clock; nothing is asked of one whose clock is spent.
    template <class Ask>
    auto ask(Ask&& f) {
        Source& s = src_[cur_];
        using Reply = decltype(f(*s.link));
        if (spent(s)) {
            rep_.clock_spent = true;
            return Reply{};
        }
        return on_clock(*s.link, s.clock, timeout_, f);
    }
    // After a missed reply: the next server that showed the same headers and has time left. False: none.
    bool next_source() {
        src_[cur_].out = true;
        for (std::size_t i = 0; i < src_.size(); ++i)
            if (!src_[i].out && !spent(src_[i])) {
                cur_ = i;
                rep_.clock_spent = false;
                return true;
            }
        return false;
    }
    // The current source's own bytes failed; one server alone: the end charges it as ever.
    void blame(std::uint64_t peer) {
        if (src_.size() > 1) rep_.at_fault.push_back(peer);
    }
    // A request the chain asks for beside the counted ones (a side branch, a bucket on demand): counted in this attempt, so
    // that the server's limit is what one attempt at its chain needs, however often one is made.
    void one_more() {
        ++side_;
        if (ServerClock* c = src_[cur_].clock) c->needs(rest_requests() + side_);
    }
    BucketsFetch fetch_buckets(const BucketsAnchor& anchor, const AtHeader& at, std::uint64_t lo, std::uint64_t hi) {
        for (;;) {
            BucketsFetch f = ask([&](JoinLink& l) { return jb_.fetch(l, anchor, at, lo, hi, timeout_); });
            if (f.end == BucketsEnd::AtClaim || f.end == BucketsEnd::Struck) blame(link().peer());
            if (f.end != BucketsEnd::NotServed || !next_source()) return f;
        }
    }
    // A Monero block the attempt names, from any peer into the follower. Its time is on the clock of the server whose
    // chain names it, but not while this node's own Monero view is not level.
    bool bring(const Hash32& id) {
        if (!in_.fetch_context) return false;
        const Source& s = src_[cur_];
        if (spent(s)) {
            rep_.clock_spent = true;
            return false;
        }
        const bool own_lack = in_.monero_level && !in_.monero_level();
        const std::uint64_t from = in_.now_ms ? in_.now_ms() : 0;
        const bool held = in_.fetch_context(id, timeout_);
        if (s.clock != nullptr && !own_lack && in_.now_ms) s.clock->spent_ms += in_.now_ms() - from;
        return held;
    }

    // ---- the verdict on headers ----
    BoundWork stated_work(const SpanBounds& b) const {
        BoundWork w;
        w.from_start = b.young && lo_pos_ <= 1;
        for (std::uint64_t x = std::max(lo_pos_, b.young ? 1 : b.x1 + 1); x < lo_pos_ + hdr_.size(); ++x)
            w.add(*rec(x), header_at(x)->own.side.t_origin);
        return w;
    }
    // Both counted from position 1: the whole sums. Else the work above the newest share of both, at x0 - 1 of this list or
    // above (a verdict on headers has that position held: verdict_readable), where the other's tree has a sum: this list's
    // stated work above it, in the measure of that tree. Else, and between the two sides of a vote, rule (4). What counts
    // here was hashed on arrival, and it is at its window's difficulty before a body is asked (proven), up to the first
    // header under rules that the full table has not; a list with such a header is never taken. An id says nothing
    // of the difficulty and the parent stated beside it (shows): where the other's list is at hand, a share is one of both
    // only if that list shows the same header there; it then carries the other's own difficulty, which this list's window
    // has to give as well where it stands at x0 or above (proven). Without such a list (Joiner::weigh_list) the id decides,
    // as at the end of an attempt. o.work can hold headers above the state's tip (Joiner::raise_best): they stand in the
    // best's sum.
    Weighed against(const Best& o, const Hash32& tip, const SpanBounds& b) const {
        const Weighed w = weigh(stated_work(b), tip, *o.work, o.tip);
        const std::uint64_t lo = std::max(lo_pos_, b.young ? 1 : b.x0 - 1);
        std::uint64_t x = w.by == WeighedBy::Start || o.state == nullptr ? 0 : top();
        U128 sum{};
        for (; x >= lo && !o.state->on_chain(receipt_id(header_at(x)->own)); --x)
            sum = ::c2pool::xmr::native::u128_add(sum, U128{header_at(x)->own.side.t_origin, 0});
        const CarrierHeader* const h = x < lo ? nullptr : header_at(x);
        const CarrierHeader* const m = h && o.list ? o.list->header_at(x) : nullptr;
        const bool common = h && (!o.list || (m && m->own == h->own)) && !other_side(*o.state, x);
        const std::optional<U128> at = common ? o.state->work_at(receipt_id(h->own)) : std::nullopt;
        if (!at) return w;
        const U128 all = ::c2pool::xmr::native::u128_add(o.state->best()->cum_work, o.work->from(0));
        const ChainTip c{::c2pool::xmr::native::u128_add(*at, sum), tip}, a{bound_work_minus(all, o.state->bound_work()->from(0)), o.tip};
        return Weighed{WeighedBy::Fork, c.cum_work, a.cum_work, fork_choice_prefers(c, a)};
    }
    bool sealed(std::uint64_t record) const { return bin_leaf_count(record, in_.b0, in_.p.open_bins) != 0; }
    // No side branch of the span forks below the first sealed bin: the attempt cannot turn to the young path and count
    // other positions than the span's. That is so where the record at the prefix start x_pre has a sealed bin. It is known
    // with x_pre, and before it where x_pre lies below x0 - N_rt: its record is then above H(x0 - 1 - J_0) - F - Fresh
    // (pre_start).
    bool fallback_closed(std::uint64_t x0) const {
        const PreStart ps = pre_start(in_.p, x0, [this](std::uint64_t x) { return rec(x); });
        if (ps.status == SpanStatus::Ok) {
            const std::optional<std::uint64_t> h = rec(ps.x_pre);
            return h && sealed(*h);
        }
        const std::uint64_t nrt = join_n_rt(in_.p), j0 = journal_j0(in_.p, kSealDepth), fr = in_.p.open_bins + in_.p.fresh_max;
        if (x0 <= nrt || !rec(x0 - nrt)) return false;
        const std::optional<std::uint64_t> hy = rec(x0 > j0 ? x0 - 1 - j0 : 0);
        return hy && *hy >= fr && sealed(*hy - fr + 1);
    }
    // The headers held are exactly those the finished attempt counts, or those and lower ones: one missing would change
    // the lowest height, and with it both sums (weigh).
    bool verdict_readable(const SpanBounds& b) const {
        if (b.young) return lo_pos_ <= 1;
        return lo_pos_ <= b.x1 + 1 && fallback_closed(b.x0);
    }
    // False: the attempt ended, its chain counts no more than the best so far. A list that is the best one further on
    // counts for the best: its new headers are the best's own.
    bool counts_more(const SpanBounds& b) {
        if (best_.work == nullptr || verdict_read_ || lo_pos_ > (b.young ? 1 : b.x1 + 1)) return true;
        if (best_.list != nullptr && goes_on_from(*best_.list))
            return fail(AttemptEnd::Lesser, "the best chain so far, further on");
        if (!verdict_readable(b)) return true;
        verdict_read_ = true;
        if (against(best_, rep_.tip, b).takes) return true;
        return fail(AttemptEnd::Lesser, "its headers count no more than the best chain so far");
    }
    // Row #8 over the header list: the difficulty each span header states is its window's next one. The hash was checked at
    // the stated difficulty, so only with this does the list prove its work. The windows below x0 read the prefix as the
    // server gives it, hash-linked and without its hashes, as the replay's do. From the first header on that states rules
    // the full table has not, the difficulty can be set in another way: the replay of the bodies says whether they stand
    // there, and such a chain is never taken.
    bool proven() {
        const std::uint64_t from = rep_.span.young ? 1 : rep_.span.x0;
        RetargetWindow w(in_.p);
        for (std::uint64_t x = rep_.span.young ? from : x_pre_; x < from; ++x)
            w.push(RetargetEntry{header_at(x)->own.side.t_origin, *rec(x)});
        for (std::uint64_t x = from, to = readable_to(from); x <= to; ++x) {
            const std::uint64_t d = w.next_difficulty();
            if (header_at(x)->own.side.t_origin != d) {
                rep_.at = x;
                rep_.row = RowId::R8;
                return fail(AttemptEnd::Header, "a header's difficulty is not its window's");
            }
            w.push(RetargetEntry{d, *rec(x)});
        }
        return true;
    }
    // The requests that follow the list: the bodies, 1 + R_MAX a request; where the span rests on claims, the bodies of x0
    // and L alone (build) and the two bucket fetches, A at c_x0 and B at c_L.
    std::uint64_t rest_requests() const {
        const std::uint64_t from = rep_.span.young ? 1 : rep_.span.x0;
        const std::uint64_t bodies = ceil_div(rep_.L + 1 - from, 1 + in_.p.r_max);
        return rep_.span.young ? bodies : bodies + 2 + 2;
    }

    // A as it stands now, with its bound work the first time an attempt that holds L sees one.
    void read_chain() {
        if (chain_) a_ = chain_();
        if (a_ == nullptr || rep_.a_profile_read || !l_read_) return;
        rep_.a_profile = a_->bound_work();
        rep_.a_best = a_->best();
        rep_.a_profile_read = true;
    }
    void read_l() {
        l_read_ = true;
        read_chain();
    }
    // ---- the result ----
    AttemptReport finish() { return std::move(rep_); }
    bool fail(AttemptEnd e, const std::string& what) {
        rep_.end = e;
        rep_.what = what;
        rep_.alarms = st_ ? st_->alarm.count() : 0;
        return false;
    }
    AttemptReport end(AttemptEnd e, const std::string& what) {
        fail(e, what);
        return finish();
    }

    // ---- headers (3.3 step 2a; the positions the server claims) ----
    std::uint64_t header_page() const { return join_header_page(in_); }
    std::uint64_t frame_fit() const { return join_frame_fit(in_); }
    // A page of the list served: one more follows (its server's limit grows with the pages its chain needs).
    void page_served() {
        ++served_;
        if (ServerClock* c = src_[cur_].clock) c->header_page(served_);
    }
    // A reply that carries less than the request could carry (ruling 46 S4wa-2 (a)).
    bool short_headers(const ChainHeaders& r, std::uint64_t max, std::uint64_t range) const {
        const std::uint64_t could = std::min({max, range, frame_fit()});
        return r.headers.size() < could;
    }

    // The header phase (RULED 47 (a), RULED 48 (a); E-81, E-87):
    // every FC_HEADERS header of the attempt is checked on arrival, (1)-(4)
    // before (5). A failed (4) or (5) ends the attempt and excludes the server
    // with all its pairs, no token (AttemptEnd::Header); a repeat (2) is a
    // contradiction; an unresolved P_r (3) is non-service. The PRE headers,
    // once x0 is known, stay hash-linked with no PoW (P-43): (5) is skipped for
    // positions below x0.
    // Where the full table has not the rules of the epoch that a header states, those rules can order the heights in another
    // way, so (4) is not asked of it. (5) is, with the least difficulty: it ends a list of headers without work, however
    // long, and it sets the least work with which such a list can stop this node (shown_work). So a chain whose rules lower
    // the least difficulty is not known by its headers here.
    bool has_rules(const CarrierHeader& h) const { return rules_of_table(in_.T, h.own.side.rules_epoch).has_value(); }
    bool pow_ok(const CarrierHeader& h) const {
        return h.own.side.t_origin >= in_.p.d_min && join_detail::header_path_ok(in_, h);
    }

    // Adds one reply's headers below what is held; false: the attempt ended.
    bool take_headers(const ChainHeaders& r, const std::optional<Hash32>& stop) {
        if (r.status != LinkStatus::Served || r.headers.empty()) return fail(AttemptEnd::NotServed, "headers not served");
        // another form than its own rules', which the table has: refused as a page that does not decode (PathbJoinLink)
        if (std::any_of(r.headers.begin(), r.headers.end(),
                        [&](const CarrierHeader& h) { return h.other_form && has_rules(h); })) {
            rep_.strike += 1;
            return fail(AttemptEnd::NotServed, "a header in another form than its rules'");
        }
        // (1) the reply must link and end at stop
        for (std::size_t i = 1; i < r.headers.size(); ++i)
            if (r.headers[i].own.side.tip != receipt_id(r.headers[i - 1].own))
                return fail(AttemptEnd::NotServed, "headers do not link");
        if (stop && receipt_id(r.headers.back().own) != *stop) return fail(AttemptEnd::NotServed, "headers do not end at stop");
        if (!hdr_.empty() && r.first_pos + r.headers.size() != lo_pos_)
            return fail(AttemptEnd::Contradiction, "claimed positions contradict");
        // (2)-(4) per header, oldest (lowest position) first; (5) is a separate pass (check_span_pow), run only on
        // the span [x0, L] so the PRE's hash-linked headers (no PoW, P-43) are not rejected before x0 is known.
        std::vector<std::uint64_t> page_rec;  // the running greatest h of the page (check (3)): its records
        page_rec.reserve(r.headers.size());
        std::uint64_t H = 0, h0 = 0;  // that greatest h so far; h of the page's lowest header
        for (std::size_t i = 0; i < r.headers.size(); ++i) {
            const CarrierHeader& h = r.headers[i];
            const Hash32 id = receipt_id(h.own);
            // (2) no id repeats within the attempt's header-phase sequence (the cycle of the review)
            if (!phase_ids_.insert(id).second) return fail(AttemptEnd::Contradiction, "a repeated header id in the header phase");
            // (3) its P_r resolves, else non-service after P-53
            const std::optional<std::uint64_t> hh = h_of(h.own);
            if (!hh) return fail(AttemptEnd::NotServed, "a header's P_r not resolved");
            // (4) h does not decrease along the chain (S1.3 #6), where the table has the header's rules
            if (*hh < H && has_rules(h)) return fail(AttemptEnd::Header, "h decreases along the header chain");
            if (i == 0) h0 = *hh;
            H = std::max(H, *hh);
            page_rec.push_back(H);
        }
        // (4) at the page boundary: the existing lowest held header's h >= this page's top h
        if (lo_h_ && *lo_h_ < H && has_rules(hdr_.front()))
            return fail(AttemptEnd::Header, "h decreases at a page boundary");
        lo_h_ = h0;  // h at the new lowest position
        std::vector<CarrierHeader> merged = r.headers;
        merged.insert(merged.end(), hdr_.begin(), hdr_.end());
        hdr_ = std::move(merged);
        // the records, incremental: with (4) in the page and at its boundary every held record above is at least
        // the page's top h, so only the page's own records are new (the running max of h within it); above a header whose
        // rules order the heights in another way those that stand lower rise to it
        for (std::uint64_t& above : records_) {
            if (above >= H) break;
            above = H;
        }
        records_.insert(records_.begin(), page_rec.begin(), page_rec.end());
        lo_pos_ = r.first_pos;
        return true;
    }

    // (5) RULED 47 (a): the blob's PoW at its own claimed t_origin >= d_min, for every held span header not yet
    // checked. `floor` is x0 once known (the PRE below it stays hash-linked, no PoW), else lo_pos_ (every held header
    // is a candidate until x0 is resolved, so a no-PoW server is caught at the top before paging without bound). A
    // failure ends the attempt, the server excluded with all its pairs, no token (AttemptEnd::Header).
    bool check_span_pow(std::uint64_t floor) {
        const std::uint64_t from = std::max(lo_pos_, floor);
        const std::uint64_t hi = pow_lo_ == 0 ? rep_.L + 1 : pow_lo_;  // [from, hi): held but not yet (5)-checked
        for (std::uint64_t p = hi; p-- > from;) {
            const CarrierHeader* h = header_at(p);
            if (h != nullptr && !pow_ok(*h)) return fail(AttemptEnd::Header, "a header's PoW at its own t_origin");
        }
        pow_lo_ = from;
        return true;
    }

    // The record H(x) on the candidate's chain (running max of h from the
    // lowest held header up; H(0) = b0), kept by take_headers page by page
    // (each held header's P_r resolved once, at its check (3)).
    std::optional<std::uint64_t> rec(std::uint64_t x) const {
        if (x == 0) return in_.b0;
        if (x < lo_pos_ || x > rep_.L || x - lo_pos_ >= records_.size()) return std::nullopt;
        return records_[x - lo_pos_];
    }
    // h(r) = the height of its P_r + 1. A P_r the follower does not hold is
    // fetched as at a full node (data any peer may serve, within the abandon
    // timeout); nullopt: not resolved (the attempt ends as non-service).
    std::optional<std::uint64_t> h_of(const ReceiptBodyV3& r) {
        std::uint64_t h = join_detail::height_of(in_, r);
        if (h == 0 && bring(r.blob.prev_id)) h = join_detail::height_of(in_, r);
        if (h == 0) {
            rep_.unresolved_pr = r.blob.prev_id;  // the attempt ends NotServed on it: the pair waits on it
            rep_.unresolved_cause = Missing::MoneroBlock;
            return std::nullopt;
        }
        rep_.unresolved_pr.reset();
        return h;
    }
    const CarrierHeader* header_at(std::uint64_t x) const {
        if (x < lo_pos_ || x - lo_pos_ >= hdr_.size()) return nullptr;
        return &hdr_[x - lo_pos_];
    }

    // The next page below the lowest held header, down to `need_lo` at most, named to the link ahead of its use
    // (once: a page named already is not named again).
    void ahead_headers(std::uint64_t need_lo) {
        const std::uint64_t range = lo_pos_ > need_lo ? lo_pos_ - need_lo : 1;
        const std::pair<Hash32, std::uint64_t> next{hdr_.front().own.side.tip, std::min(header_page(), range)};
        if (named_ == next || spent(src_[cur_])) return;
        named_ = next;
        link().next_headers(next.first, next.second, timeout_);
    }
    // What bounds' next step asks (its need_lo), from the records held, with no effect on the attempt; nullopt: the
    // span is held, or the step ends the attempt.
    std::optional<std::uint64_t> next_need() const {
        if (force_young_) return lo_pos_ > 1 ? std::optional<std::uint64_t>(1) : std::nullopt;
        const SpanResult s = span_bounds(in_.p, rep_.L, [this](std::uint64_t x) { return rec(x); }, in_.b0);
        std::uint64_t need_lo = 1;
        bool held = false;
        if (s.status == SpanStatus::Ok) {
            const std::uint64_t nrt = join_n_rt(in_.p);
            const std::uint64_t want = s.bounds.young ? 1 : (s.bounds.x0 > nrt ? s.bounds.x0 - nrt : 1);
            need_lo = want;
            if (s.bounds.young) {
                held = lo_pos_ <= want;
            } else if (lo_pos_ <= want) {
                const PreStart ps = pre_start(in_.p, s.bounds.x0, [this](std::uint64_t x) { return rec(x); });
                if (ps.status == SpanStatus::Ok || prefix_waits(s.bounds.x0)) held = true;
                else if (ps.need >= lo_pos_) return std::nullopt;
                else need_lo = ps.need;
            }
        }
        if (held || lo_pos_ <= 1) return std::nullopt;
        return need_lo;
    }
    // The next page below the lowest held header, down to `need_lo` at most.
    bool more_headers(std::uint64_t need_lo = 1) {
        const Hash32 stop = hdr_.front().own.side.tip;  // the parent of the lowest held header
        const std::uint64_t range = lo_pos_ > need_lo ? lo_pos_ - need_lo : 1;
        const std::uint64_t max = std::min(header_page(), range);
        named_.reset();
        const ChainHeaders r = ask([&](JoinLink& l) { return l.headers(stop, max, timeout_); });
        if (r.status == LinkStatus::Served) page_served();
        if (r.status == LinkStatus::Served && short_headers(r, max, range))
            return fail(AttemptEnd::NotServed, "a short FC_HEADERS reply");
        return take_headers(r, stop);
    }

    bool fetch_top() {
        const std::uint64_t max = header_page();
        const ChainHeaders r = ask([&](JoinLink& l) { return l.headers(Hash32{}, max, timeout_); });
        if (r.status != LinkStatus::Served) return fail(AttemptEnd::NotServed, "headers not served");
        page_served();
        if (r.headers.empty()) {  // the server's chain is position 0: L = 0
            rep_.L = 0;
            rep_.tip = in_.pool_id;
            lo_pos_ = 1;
            read_l();
            return true;
        }
        rep_.L = r.first_pos + r.headers.size() - 1;
        rep_.tip = receipt_id(r.headers.back().own);
        // A's bound work in the step that records L
        read_l();
        if (short_headers(r, max, rep_.L)) return fail(AttemptEnd::NotServed, "a short FC_HEADERS reply");
        if (r.first_pos == 0) return fail(AttemptEnd::NotServed, "a header at position 0");
        if (!take_headers(r, std::nullopt)) return false;
        // a server on A's own chain: the end of step 2a, before a header of that page is hashed
        if (a_ != nullptr && a_->holds(rep_.tip)) return fail(AttemptEnd::OutOfScope, "L held by A");
        // the next page named before the top page is checked (VER m-15; one outstanding)
        if (const std::optional<std::uint64_t> need = next_need()) ahead_headers(*need);
        // (5) on the top page: x0 is not known, so every held header is a candidate (a no-PoW server is caught here,
        // before A's checks and the scope)
        return check_span_pow(lo_pos_);
    }

    // 3.3a (4) / ruling 47 (E-82): the fork of L with A's best chain, scanned
    // over each FC_HEADERS page of the header phase as it arrives (top down),
    // so the scope is decided at the first reply that shows the fork; never
    // below the held headers (the retarget-prefix start x0(L') - N_rt). "L held
    // by A" (any node) is tested first. The newest candidate header on A's best
    // chain is the fork: at or below A's x1, or below A's base -> deep, in
    // scope; above both -> out of scope, but for a candidate on the other side
    // of a vote A holds (other_side). If no candidate header lies on A's
    // chain down to the floor, the fork is below it and the candidate is in
    // scope (rule (4) decides).
    bool scope_on_page() {
        read_chain();
        return a_ == nullptr || scope_scan();
    }
    bool scope_scan() {
        if (scope_done_ || rep_.L == 0) return true;  // decided, or an empty / position-0 candidate
        const std::uint64_t hi = scope_lo_ == 0 ? rep_.L + 1 : scope_lo_;
        const std::uint64_t lo = std::max(lo_pos_, scope_floor_);  // never below x0(L') - N_rt (E-82, E-104)
        for (std::uint64_t x = hi; x-- > lo;) {
            const Hash32 id = receipt_id(header_at(x)->own);
            if (proved_ && id == *proved_) proved_.reset();
            if (!a_->on_chain(id)) continue;
            scope_done_ = true;
            const std::uint64_t f = a_->pos_of(id).value_or(x);
            const std::optional<std::uint64_t> ax1 = a_->joined_x1();
            const bool voted = other_side(*a_, f);
            const bool deep = (ax1 && f <= *ax1) || f < a_->store_base() || voted;
            if (!deep) return fail(AttemptEnd::OutOfScope, "the fork lies above A's x1 and at or above its base");
            if (!holds_proved(voted)) return false;
            // read here: a prune between the attempt and its outcome can take the share out of A's tree
            if (const std::optional<U128> w = voted ? std::nullopt : a_->work_at(id))
                rep_.common = AttemptReport::Common{id, *w};
            // a root-evidence pair at a full node (no x1), the fork held (at or above A's root) below its base: W
            if (root_evidence_ && !ax1) return w_condition(id, f);
            return true;
        }
        scope_lo_ = lo;
        return true;
    }
    // The candidate forks at f below the activation position of a vote that the chain `a` holds and states another epoch
    // there: a's tree holds one side of a vote, so the fork is deep. The headers above f are held.
    bool other_side(const AdoptedChain& a, std::uint64_t f) const {
        const std::optional<VoteSide> v = a.vote();
        if (!v || f >= v->h_act || v->h_act > rep_.L) return false;
        const CarrierHeader* h = header_at(v->h_act);
        return h != nullptr && h->own.side.rules_epoch != v->epoch;
    }
    // The table the candidate's chain is read with: the node's full one. The older one only where A, the node's own
    // chain, went past the activation position of a passed vote without its rules, and the candidate's newest header
    // lies there or above and states no newer epoch than A (the epoch never falls along a chain: a candidate that took
    // the rules states the new one there). Nothing of the server's is read for A's side; a node without a chain of its
    // own reads the full table.
    EpochTable candidate_table() const {
        const std::optional<VoteSide> v = a_ != nullptr ? a_->vote() : std::nullopt;
        if (!v || !v->older || rep_.L < v->h_act) return in_.T;
        const CarrierHeader* top = header_at(rep_.L);
        if (top == nullptr || top->own.side.rules_epoch > v->epoch) return in_.T;
        return older_table(in_.T, v->epoch);
    }
    // W: E-78's condition over the branch the attempt holds from f up to L, from A's own records at f; each header
    // with the header path's rows at d (#6 h against the record, #8 t_origin == d, #7 the header fields against P_r's
    // branch, #11 the PoW at d); the work against A's best read after the last hash (the header path's tie rule).
    // Wins: in scope. Does not win, or a row fails: OutOfScope. An input it cannot decide (P_r's weights, the seed):
    // NotServed on that input.
    bool w_condition(const Hash32& f_id, std::uint64_t f) {
        std::optional<WorkSeed> seed = a_->seed_at(f_id);
        if (!seed) {  // an input W cannot decide: non-service
            rep_.unresolved_pr.reset();
            return fail(AttemptEnd::NotServed, "E-78's condition: no work state at the fork");
        }
        CarrierTree::SideFold st = std::move(seed->fold);
        std::vector<CarrierAnnounce> ann;
        std::vector<const CarrierHeader*> hs;
        for (std::uint64_t x = f + 1; x <= rep_.L; ++x) {
            const CarrierHeader* h = header_at(x);
            if (h == nullptr) return fail(AttemptEnd::OutOfScope, "E-78's condition: a header from the fork up not held");
            const std::uint64_t hh = join_detail::height_of(in_, h->own);
            if (hh == 0) {
                rep_.unresolved_pr = h->own.blob.prev_id;
                rep_.unresolved_cause = Missing::MoneroBlock;
                return fail(AttemptEnd::NotServed, "E-78's condition: a header's P_r not resolved");
            }
            ann.push_back(CarrierAnnounce{receipt_id(h->own), h->own.side.tip, hh, h->own.side.receipts_root,
                                          h->own.side.ballot});
            hs.push_back(h);
        }
        std::size_t k = 0;
        std::optional<Missing> undecided;
        Hash32 undecided_pr{};
        std::string why;
        const auto rows = [&](const CarrierAnnounce&, std::uint64_t d) {
            const CarrierHeader& h = *hs[k++];
            if (h.own.side.t_origin != d) {
                why = "#8 t_origin " + std::to_string(h.own.side.t_origin) + " != d " + std::to_string(d);
                return false;
            }
            const PrInfo pr = in_.resolve_pr ? in_.resolve_pr(h.own.blob.prev_id) : PrInfo{};
            const HeaderFault hf = header_fields(h.own, encoded_length(h.own), pr.in);
            if (hf == HeaderFault::SizeUndecided) {
                undecided = Missing::MissingWeights;
                undecided_pr = h.own.blob.prev_id;
                return false;
            }
            if (header_fields_verdict(hf)) {
                why = "#7 header fault " + std::to_string(static_cast<int>(hf));
                return false;
            }
            const std::optional<SeedAnswer> sd = in_.seed_of ? in_.seed_of(h.own.blob.prev_id) : std::nullopt;
            if (!sd) {
                undecided = Missing::Seed;
                undecided_pr = h.own.blob.prev_id;
                return false;
            }
            // the PoW at t_origin == d, under the seed of this one answer: its median is the one asked below
            if (!in_.randomx || !in_.randomx(h.own.blob, h.own.side.t_origin, sd->id)) {
                why = "#11 PoW below d " + std::to_string(d);
                return false;
            }
            // #7's time rule, where #7 had no median: with the one that came with the seed
            if (const HeaderFault late = time_rule_after_hash(h.own.blob, pr.in, *sd, in_.late_medians);
                late != HeaderFault::None) {
                why = "#7 header fault " + std::to_string(static_cast<int>(late));
                return false;
            }
            return true;
        };
        const std::vector<SideHeader> side = CarrierTree::step_side_headers(st, ann, rows);
        U128 work = seed->cum_work;
        for (std::size_t i = 0; i < side.size(); ++i) {
            if (side[i].check != HeaderCheck::Passed) {
                if (undecided && k == i + 1) {
                    rep_.unresolved_pr = undecided_pr;
                    rep_.unresolved_cause = *undecided;
                    return fail(AttemptEnd::NotServed, "E-78's condition: an input not held");
                }
                if (why.empty() || k != i + 1) why = ann[i].parent != (i == 0 ? f_id : ann[i - 1].id) ? "the link" : "#6 h below the record";
                rep_.by_work = true;
                return fail(AttemptEnd::OutOfScope, "E-78's condition: header " + std::to_string(f + 1 + i) + ": " + why);
            }
            work = ::c2pool::xmr::native::u128_add(work, U128{side[i].work, 0});
        }
        const std::optional<ChainTip> b = a_->best();  // read after the last hash
        if (!b) {  // an input W cannot decide: non-service
            rep_.unresolved_pr.reset();
            return fail(AttemptEnd::NotServed, "E-78's condition: no best tip of A");
        }
        const Hash32 last = ann.empty() ? f_id : ann.back().id;
        if (!side_work_wins(b->cum_work, b->id, work, last)) {
            rep_.by_work = true;
            return fail(AttemptEnd::OutOfScope, "E-78's condition: the branch's work from the fork does not win");
        }
        return true;
    }
    bool in_scope() {
        if (!scope_scan()) return false;
        // the links reach x0(L') - N_rt without meeting A's chain; the fork lies below
        return holds_proved(other_side(*a_, 0));
    }
    // The headers read so far, down to the fork or to the floor, hold the share of the pair's proof (set_proved); `voted`: and
    // that chain is on the other side of a vote, where no proof stands for a second server.
    bool holds_proved(bool voted) {
        if (!by_proof_ || (!proved_ && !voted)) return true;
        rep_.unproved = true;
        return fail(AttemptEnd::NotServed, voted ? "the two chains took different sides of a passed vote"
                                                 : "not among the headers read: the share that the comparison by headers proved");
    }

    // ---- span ----
    bool bounds() {
        if (force_young_) {  // the ruling-47 fallback: the whole chain [1, L] verified in full, no claim
            for (;;) {  // (5) on arrival, page by page; the next page named before the check
                if (lo_pos_ > 1) ahead_headers(1);
                if (!check_span_pow(lo_pos_) || !scope_on_page()) return false;
                if (lo_pos_ <= 1) break;
                if (!more_headers(1)) return false;
            }
            if (!check_span_pow(1)) return false;
            rep_.span = SpanBounds{true, 0, 1, 1};
            if (!counts_more(rep_.span)) return false;  // the fallback counts [1, L]
            return true;
        }
        for (;;) {
            const SpanResult s = span_bounds(in_.p, rep_.L, [this](std::uint64_t x) { return rec(x); }, in_.b0);
            std::uint64_t need_lo = 1;
            bool held = false;
            if (s.status == SpanStatus::Ok) {
                rep_.span = s.bounds;
                const std::uint64_t nrt = join_n_rt(in_.p);
                if (!s.bounds.young) {
                    x0_known_ = true;  // below x0 the PRE is hash-linked, no PoW (header check (5))
                    x0_ = s.bounds.x0;
                    scope_floor_ = x0_ > nrt ? x0_ - nrt : 1;  // the scope scan's floor x0(L') - N_rt (E-82, E-104)
                }
                const std::uint64_t want = s.bounds.young ? 1 : (s.bounds.x0 > nrt ? s.bounds.x0 - nrt : 1);
                need_lo = want;  // pages down to x0 - N_rt: no page asks below what the span reads
                if (s.bounds.young) {
                    held = lo_pos_ <= want;
                } else if (lo_pos_ <= want) {
                    // ruling 53 (E-99): the claimed prefix starts at x_pre; below x0 - N_rt the attempt asks exactly the
                    // record the formula reads next
                    const PreStart ps = pre_start(in_.p, s.bounds.x0, [this](std::uint64_t x) { return rec(x); });
                    if (ps.status == SpanStatus::Ok) {
                        x_pre_ = ps.x_pre;
                        held = true;
                    } else if (prefix_waits(s.bounds.x0)) {
                        x_pre_ = want;  // all that the windows of the span read (proven)
                        prefix_due_ = held = true;
                    } else if (ps.need >= lo_pos_) {
                        return fail(AttemptEnd::NotServed, "the prefix start's record lies outside the chain");
                    } else {
                        need_lo = ps.need;
                    }
                }
            }
            // the next page goes out before the page that arrived last is checked (VER m-15; one outstanding); never
            // below what the span reads (need_lo)
            if (!held && lo_pos_ > 1) ahead_headers(need_lo);
            // (5) on the span held so far (floor = x0 once known, else every held header): the PRE below x0 is exempt
            if (!check_span_pow(x0_known_ ? x0_ : lo_pos_)) return false;
            if (!scope_on_page()) return false;  // the scope over the page that arrived last
            if (s.status == SpanStatus::Ok && !counts_more(s.bounds)) return false;
            if (held) return true;  // the span with its prefix (or the whole young chain) held
            if (lo_pos_ <= 1) return fail(AttemptEnd::NotServed, "the records do not reach the span");
            if (!more_headers(need_lo)) return false;
        }
    }

    // A comparison needs nothing below x0 - N_rt for its verdict on headers where the attempt cannot turn to the young path:
    // those headers carry no work, and their number, one a request, is the server's. They wait for the bodies' turn.
    bool prefix_waits(std::uint64_t x0) const { return compares_ && fallback_closed(x0); }
    // The rest of the prefix, for a chain whose bodies are asked. Each request stands beside the counted ones (one_more); a
    // Monero block that nobody brought is no server's miss.
    bool prefix() {
        while (prefix_due_) {
            const PreStart ps = pre_start(in_.p, rep_.span.x0, [this](std::uint64_t x) { return rec(x); });
            if (ps.status == SpanStatus::Ok) {
                x_pre_ = ps.x_pre;
                prefix_due_ = false;
                break;
            }
            if (ps.need >= lo_pos_) return fail(AttemptEnd::NotServed, "the prefix start's record lies outside the chain");
            one_more();
            while (!more_headers(ps.need)) {
                if (rep_.end == AttemptEnd::Contradiction) blame(link().peer());
                if (rep_.end != AttemptEnd::NotServed || rep_.unresolved_pr || !next_source()) return false;
            }
        }
        return true;
    }

    // ---- bodies of the span ----
    // The ids of [x, to] not yet held, at most 1 + R_MAX (one FC_GETCARRIER).
    std::vector<Hash32> batch_ids(std::uint64_t x, std::uint64_t to) const {
        const std::uint64_t batch = 1 + in_.p.r_max;  // FC_GETCARRIER n <= 1 + R_MAX
        std::vector<Hash32> ids;
        for (std::uint64_t k = x; k <= to && ids.size() < batch; ++k) {
            const Hash32 id = receipt_id(header_at(k)->own);
            if (span_bodies_.count(id) == 0) ids.push_back(id);
        }
        return ids;
    }
    bool fetch_bodies(std::uint64_t from, std::uint64_t to) {
        const std::uint64_t batch = 1 + in_.p.r_max;  // FC_GETCARRIER n <= 1 + R_MAX
        for (std::uint64_t x = from; x <= to;) {
            const std::vector<Hash32> ids = batch_ids(x, to);
            const std::uint64_t last = std::min(to, x + batch - 1);
            const std::uint64_t first = x;
            x += batch;
            if (ids.empty()) continue;
            while (!take_bodies(ask([&](JoinLink& l) { return l.carriers(ids, true, timeout_); }), ids, first, last)) {
                if (!next_source()) return false;
                drop_bodies(ids);  // what came of them is not judged beside another server's
            }
        }
        return true;
    }
    // The bodies of `ids`, the positions first .. last, from the current source; false: the reply is not all of them, or
    // not theirs.
    bool take_bodies(const CarrierFrames& r, const std::vector<Hash32>& ids, std::uint64_t first, std::uint64_t last) {
        if (r.status != LinkStatus::Served) return fail(AttemptEnd::NotServed, "bodies not served");
        if (r.bodies.size() < ids.size()) return fail(AttemptEnd::NotServed, "a short FC_GETCARRIER reply");
        const std::uint64_t peer = link().peer();
        for (const CarrierBodyV3& b : r.bodies) {
            const Hash32 id = receipt_id(b.own);
            if (std::find(ids.begin(), ids.end(), id) == ids.end()) continue;
            const auto [it, ins] = span_bodies_.emplace(id, b);
            if (ins) sent_by_[id] = peer;
            if (!ins && !(it->second == b)) {
                blame(peer);
                return fail(AttemptEnd::Contradiction, "a second body of a carrier");
            }
        }
        for (const Hash32& id : ids)
            if (span_bodies_.count(id) == 0) return fail(AttemptEnd::NotServed, "a requested body not served");
        // one server alone: the replay finds it (body_matches_header); of more than one the sender is known here
        for (std::uint64_t x = first; src_.size() > 1 && x <= last; ++x)
            if (!body_matches_header(x)) {
                blame(sent_by_.at(receipt_id(header_at(x)->own)));
                return fail(AttemptEnd::Contradiction, "a body is not its header");
            }
        return true;
    }
    // The bodies of a reply that failed, before they are asked of another server.
    void drop_bodies(const std::vector<Hash32>& ids) {
        for (const Hash32& id : ids) {
            span_bodies_.erase(id);
            sent_by_.erase(id);
        }
    }
    const CarrierBodyV3* body(std::uint64_t x) const {
        const auto it = span_bodies_.find(receipt_id(header_at(x)->own));
        return it == span_bodies_.end() ? nullptr : &it->second;
    }
    // A body that is not its header: the server contradicts itself.
    bool body_matches_header(std::uint64_t x) const {
        const CarrierBodyV3* b = body(x);
        const CarrierHeader* h = header_at(x);
        return b != nullptr && h != nullptr && b->own == h->own && b->carried.size() == h->n_carried;
    }

    // ---- the joined state ----
    bool build() {
        JoinedState& s = *st_;
        const SpanBounds& sb = rep_.span;
        s.young = sb.young;
        s.x0 = sb.x0;
        s.x1 = sb.x1;
        s.L = rep_.L;
        const EpochTable table = candidate_table();
        read_to_ = readable_to(sb.young ? 1 : sb.x0);
        if (sb.young) {
            s.tree.emplace(in_.p, in_.pool_id, in_.b0, table, std::span<const RetargetEntry>{}, in_.rp, in_.rules_g);
            s.store.emplace(in_.p, in_.journal_depth, in_.pool_id, in_.b0, 0);
            s.root_prev = in_.genesis_prev;
            return true;  // AR: the genesis AR (no rows, no joiner flag)
        }
        const std::uint64_t x0 = sb.x0;
        const std::uint64_t nrt = join_n_rt(in_.p);
        if (read_to_ < x0) read_to_ = rep_.L;  // the epoch falls along it: no such chain, judged as any other
        const std::uint64_t upto = read_to_;    // L, or the last position before rules that the full table has not
        if (!fetch_bodies(x0, x0) || !fetch_bodies(upto, upto)) return false;
        if (!body_matches_header(x0) || !body_matches_header(upto))
            return fail(AttemptEnd::Contradiction, "a body is not its header");
        // the root (x0 - 1) and the claimed retarget prefix [x_pre, x0 - 1] (ruling 53, E-99; the tree's window keeps
        // its newest N_rt entries)
        const std::uint64_t pre_lo = x_pre_;
        if (pre_lo > (x0 > nrt ? x0 - nrt : 1)) return fail(AttemptEnd::NotServed, "the retarget prefix not held");
        std::vector<RetargetEntry> pre;
        std::vector<Hash32> pre_ids;
        std::vector<std::uint64_t> pre_rec;
        for (std::uint64_t x = lo_pos_; x + 1 <= x0; ++x)
            if (const CarrierHeader* h = header_at(x)) s.prefix_headers[x] = *h;
        for (std::uint64_t x = pre_lo; x + 1 <= x0; ++x) {
            const CarrierHeader* h = header_at(x);
            if (h == nullptr) return fail(AttemptEnd::NotServed, "the retarget prefix not held");
            pre.push_back(RetargetEntry{h->own.side.t_origin, *rec(x)});
            pre_ids.push_back(receipt_id(h->own));
            pre_rec.push_back(*rec(x));
        }
        const CarrierBodyV3& cx0 = *body(x0);
        const CarrierBodyV3& cl = *body(upto);
        Hash32 root_id{};
        std::uint64_t root_h = in_.b0;
        RatchetState root_s = genesis_ratchet_state(in_.rules_g);
        std::vector<Hash32> peaks;
        const std::uint64_t root_H = x0 == 1 ? in_.b0 : pre_rec.back();
        const std::uint64_t lc0 = bin_leaf_count(root_H, in_.b0, in_.p.open_bins);
        if (x0 == 1) {  // the root is position 0, from the identity
            root_id = in_.pool_id;
            s.root_prev = in_.genesis_prev;
            pre_ids.assign(1, in_.pool_id);
            pre_rec.assign(1, in_.b0);
        } else {
            const CarrierHeader* rh = header_at(x0 - 1);
            root_id = receipt_id(rh->own);
            const std::optional<std::uint64_t> rh_h = h_of(rh->own);
            if (!rh_h) return fail(AttemptEnd::NotServed, "a header's P_r not resolved");
            root_h = *rh_h;
            s.root_prev = rh->own.blob.prev_id;
        }
        if (root_id != cx0.own.side.tip) return fail(AttemptEnd::Contradiction, "c_x0 does not link to the root");
        // fetch A: the peaks at lc(H(x0 - 1)) and S_{x0-1}, at c_x0
        const AtHeader at_x0{receipt_id(cx0.own), join_detail::digest_of(header_of(cx0)).value_or(Hash32{})};
        at_x0_ = at_x0;
        anchor_x0_ = BucketsAnchor{true, state_at(x0 - 1), root_H, cx0.own.side.mmr_root, cx0.own.side.receipts_root,
                                   ids_of(cx0)};
        if (x0 > 1) {
            const std::uint64_t bin = in_.b0 + (lc0 > 0 ? lc0 - 1 : 0);
            const BucketsFetch fa = fetch_buckets(anchor_x0_, at_x0, bin, bin);
            if (!take_fetch(fa, true)) return false;
            if (!fa.peaks || !fa.s_parent) return fail(AttemptEnd::NotServed, "fetch A: no peaks or S");
            peaks = *fa.peaks;
            root_s = *fa.s_parent;
        }
        // the prefix headers below the root [x_pre, x0 - 2] as claimed nodes of the joined tree (ruling 47, E-84;
        // ruling 53, E-99)
        std::vector<CarrierTree::PreNode> pre_nodes;
        if (x0 > 1) {
            for (std::uint64_t x = pre_lo; x + 1 < x0; ++x) {
                const CarrierHeader* hh = header_at(x);
                const std::optional<std::uint64_t> xh = h_of(hh->own);
                if (!xh) return fail(AttemptEnd::NotServed, "a retarget-prefix header's P_r not resolved");
                pre_nodes.push_back(CarrierTree::PreNode{receipt_id(hh->own), x, *xh, *rec(x), hh->own.side.t_origin});
            }
        }
        // the tree, the store, AR
        s.tree.emplace(CarrierTree::joined(in_.p, root_id, x0 - 1, root_h, root_s, table, pre, in_.rp, pre_nodes));
        BinStore::JoinedStart js;
        js.b0 = in_.b0;
        js.first_pos = x0 == 1 ? 0 : pre_lo;
        js.pre_ids = pre_ids;
        js.pre_records = pre_rec;
        js.root_h = root_h;
        js.peaks = peaks;
        js.adopt_bound = root_H + in_.p.fresh_max;
        std::optional<BinStore> st = BinStore::joined(in_.p, in_.journal_depth, js);
        if (!st) return fail(AttemptEnd::Alarm, "the peaks of c_x0 do not number popcount(leaf_count)");
        s.store.emplace(std::move(*st));
        s.ar.seed_joiner(root_s, x0);
        // fetch B at c_L (or at the body at `upto`): the bins sealed inside the span that can hold a placement before x0
        const std::uint64_t F = in_.p.open_bins;
        const std::optional<std::uint64_t> hl1 = rec(upto - 1);
        if (!hl1) return fail(AttemptEnd::NotServed, "the record of L - 1 not held");
        const std::uint64_t lo_b = root_H >= F ? root_H - F + 1 : in_.b0;
        const std::uint64_t hi_b = std::min(*hl1 >= F ? *hl1 - F : 0, root_H + in_.p.fresh_max);
        const std::uint64_t lo_bin = std::max(lo_b, in_.b0);
        if (lo_bin <= hi_b) {
            const AtHeader at_l{receipt_id(cl.own), join_detail::digest_of(header_of(cl)).value_or(Hash32{})};
            const BucketsAnchor anchor{true, state_at(upto - 1), *hl1, cl.own.side.mmr_root, cl.own.side.receipts_root,
                                       ids_of(cl)};
            const BucketsFetch fb = fetch_buckets(anchor, at_l, lo_bin, hi_b);
            if (!take_fetch(fb, false)) return false;
            for (const auto& [bin, sv] : fb.bins) {
                SealedBin sb2;
                sb2.bucket = sv.bucket;
                sb2.leaf = sv.leaf;
                sb2.refs = sv.refs;
                if (!s.store->adopt_served(sb2)) return fail(AttemptEnd::NotServed, "fetch B: a bin not adopted");
                s.claimed[bin] = at_l;
            }
        }
        return true;
    }

    StateAt state_at(std::uint64_t x) const { return StateAt{in_.rp, in_.p.r_max, x}; }
    static std::vector<Hash32> ids_of(const CarrierBodyV3& c) {
        std::vector<Hash32> out;
        for (const ReceiptBodyV3& r : c.carried) out.push_back(receipt_id(r));
        return out;
    }

    // A bucket fetch's end inside the attempt; false: the attempt ended.
    bool take_fetch(const BucketsFetch& f, bool fetch_a) {
        return take_fetch(f, fetch_a ? "fetch A not served" : "fetch B not served");
    }
    bool take_fetch(const BucketsFetch& f, const char* not_served) {
        for (const auto& [id, k] : f.refs) st_->refs.emplace(id, k);
        switch (f.end) {
            case BucketsEnd::Complete: return true;
            case BucketsEnd::NotServed: return fail(AttemptEnd::NotServed, not_served);
            case BucketsEnd::AtClaim:
                st_->alarm.raise(RowId::None, Basis::ClaimSpan, Hash32{}, Missing::ClaimAlarm);
                return fail(AttemptEnd::Alarm, "a bucket reply against a claimed at header");
            case BucketsEnd::Struck:
                rep_.strike += f.strike;
                return fail(AttemptEnd::NotServed, "a bucket frame refused (struck)");
        }
        return fail(AttemptEnd::NotServed, "fetch");
    }

    // ---- the replay ----
    bool replay() {
        JoinedState& s = *st_;
        std::uint64_t from = s.young ? 1 : s.x0;
        if (rep_.L < from) return true;  // L = 0: position 0
        const std::uint64_t batch = 1 + in_.p.r_max;
        for (std::uint64_t x = from; x <= rep_.L; ++x) {
            if (x > read_to_) {  // the first header under rules that the full table has not, its parent's state replayed
                if (under_other_rules(header_at(x)->own)) {
                    rep_.at = x;
                    return ends_at_other_rules();
                }
                read_to_ = rep_.L;  // no vote brought them in: its carrier and those above are read and judged as any other
                from = x;
            }
            if ((x - from) % batch == 0) {
                if (!fetch_bodies(x, std::min(read_to_, x + batch - 1))) return false;
                // the next batch goes out before this one is placed (one outstanding)
                if (x + batch <= read_to_) {
                    const std::vector<Hash32> next = batch_ids(x + batch, std::min(read_to_, x + 2 * batch - 1));
                    if (!next.empty() && !spent(src_[cur_])) link().next_carriers(next, true, timeout_);
                }
            }
            if (!body_matches_header(x)) return fail(AttemptEnd::Contradiction, "a body is not its header");
            const CarrierBodyV3& c = *body(x);
            s.learn_refs(c.own);
            for (const ReceiptBodyV3& r : c.carried) s.learn_refs(r);
            if (!place(c, CarrierRole::Frame, x)) {
                // refused: whoever sent this body is the one it is charged to
                if (rep_.end == AttemptEnd::Unplaceable)
                    if (const auto by = sent_by_.find(receipt_id(c.own)); by != sent_by_.end()) blame(by->second);
                return false;
            }
            for (const ReceiptBodyV3& r : c.carried) {
                const CarrierNode* t = s.tree->find(r.side.tip);
                if (t != nullptr && (s.young || t->pos >= s.x1))
                    ++s.full_bodies;
                else
                    ++s.span_claims;
            }
            if (s.young || x - 1 >= s.x1)
                ++s.full_bodies;
            else
                ++s.span_claims;
            if (on_step_) on_step_(s, x);
        }
        return true;
    }

    // ruling 47 (E-83), ruling 53 (E-100): a walked branch forking at a prefix
    // node f below x0 - 1 (r's tip branch, and every branch the walk entered:
    // the closure's) cannot be folded without S(f). The joiner fetches S(f)
    // from the attempt's server by FC_GETBUCKETS at = the branch's first
    // carrier, its fork that carrier's parent (B7), whose S_parent = S(f) and
    // whose peaks at lc(H(f)) are proved against its mmr_root; it sets the fork
    // node's claimed ratchet state and the store's claimed view at f, then
    // re-admits c. The fold runs over the first carrier's carried list: its
    // body set is fetched first.
    enum class SpanFold : std::uint8_t { None, Fetched, Young, Alarm, NotServed, Ended };
    // The first carrier of the walked branch through `t`: down its held header
    // variants to the carrier whose parent is a tree node (nullptr: not held).
    const HeaderVariant* first_carrier(const Hash32& t) const {
        const JoinedState& s = *st_;
        std::vector<const HeaderVariant*> vs = s.headers.variants(t);
        for (std::uint64_t k = 0; !vs.empty() && k <= admit_j0(in_.p) + 1; ++k) {
            const HeaderVariant* y = vs.front();
            if (s.tree->find(y->header.own.side.tip) != nullptr) return y;
            vs = s.headers.variants(y->header.own.side.tip);
        }
        return nullptr;
    }
    SpanFold try_span_fold(const CarrierBodyV3& c, const std::vector<Hash32>& walked) {
        JoinedState& s = *st_;
        if (s.young || !s.tree || !s.store) return SpanFold::None;
        const std::uint64_t root_pos = s.x0 > 0 ? s.x0 - 1 : 0;
        const std::uint64_t first_pos = s.store->first_record_pos();
        std::vector<Hash32> tips;
        for (const ReceiptBodyV3& r : c.carried) tips.push_back(r.side.tip);
        // the closure's branches (ruling 53, E-100): the top of every walked branch (a walked id no walked header names
        // as its parent), each followed down to its first carrier below
        std::set<Hash32> named;
        for (const Hash32& w : walked)
            for (const HeaderVariant* v : s.headers.variants(w)) named.insert(v->header.own.side.tip);
        for (const Hash32& w : walked)
            if (s.tree->find(w) == nullptr && named.count(w) == 0) tips.push_back(w);
        bool fetched = false;
        for (const Hash32& tip : tips) {
            if (s.tree->find(tip) != nullptr) continue;        // on the joined chain, or already placed
            const HeaderVariant* first = first_carrier(tip);
            if (first == nullptr) continue;                    // the side header is not held (the TipHeaders path fetches it)
            const Hash32 t = first->id;                        // the branch's first carrier (E-83)
            const CarrierHeader& y = first->header;
            const CarrierNode* fn = s.tree->find(y.own.side.tip);  // the fork: the first side carrier's parent
            if (fn == nullptr || fn->pos >= root_pos || fn->pos < first_pos) continue;  // not a PRE node below the root
            if (!span_s_done_.insert(t).second) continue;      // S(f) for this side branch already attempted
            ++rep_.side_needs;                                 // a side branch's state from the server (soak count)
            const std::uint64_t lc = bin_leaf_count(fn->H, in_.b0, in_.p.open_bins);
            if (lc == 0) return SpanFold::Young;               // no bin sealed at or before f (ruling 47): the young path
            std::vector<Hash32> cids;
            if (y.n_carried > 0) {
                if (s.headers.body_sets(t).empty() && !fetch_body_set(t)) return SpanFold::Ended;  // the attempt ended
                const std::vector<const BodySet*> bs = s.headers.body_sets(t);
                if (!bs.empty())
                    for (const ReceiptBodyV3& b : bs.front()->bodies) cids.push_back(receipt_id(b));
            }
            const AtHeader at_t{t, join_detail::digest_of(y).value_or(Hash32{})};
            const BucketsAnchor anchor{true, state_at(fn->pos), fn->H, y.own.side.mmr_root, y.own.side.receipts_root, cids};
            const std::uint64_t bin = in_.b0 + lc - 1;
            one_more();
            const BucketsFetch f = fetch_buckets(anchor, at_t, bin, bin);
            for (const auto& [id, k] : f.refs) s.refs.emplace(id, k);
            if (f.end == BucketsEnd::AtClaim) {
                s.alarm.raise(RowId::None, Basis::ClaimSpan, Hash32{}, Missing::ClaimAlarm);
                return SpanFold::Alarm;
            }
            if (f.end == BucketsEnd::Struck) {
                rep_.strike += f.strike;
                return SpanFold::NotServed;
            }
            if (!f.s_parent || !f.peaks) return SpanFold::NotServed;
            // S(f) and the view at f, claims of ruling 42: two replies naming one prefix node must agree
            const auto [cs, fresh] = claimed_s_.emplace(fn->id, *f.s_parent);
            if ((!fresh && !(cs->second == *f.s_parent)) || !s.store->claim_fork(fn->id, fn->pos, *f.peaks)) {
                s.alarm.raise(RowId::None, Basis::ClaimSpan, Hash32{}, Missing::ClaimAlarm);
                return SpanFold::Alarm;
            }
            if (s.tree->set_claimed_rs(y.own.side.tip, *f.s_parent)) fetched = true;
        }
        return fetched ? SpanFold::Fetched : SpanFold::None;
    }

    // ruling 53 (E-100): the bins pending at a parent on a branch forking at a
    // claimed prefix node, taken from a served bucket at the carrier being
    // placed on it (a carrier of that branch whose leaf_count covers them).
    bool fill_side_seals(const CarrierNode& pn, const CarrierBodyV3& c) {
        JoinedState& s = *st_;
        const LaneDelta* d = s.store->delta(pn.id);
        if (d == nullptr || d->pending.empty()) return true;
        ++rep_.side_needs;  // a side branch's bins from the server (soak count)
        const std::vector<std::uint64_t> bins = d->pending;
        const AtHeader at{receipt_id(c.own), join_detail::digest_of(header_of(c)).value_or(Hash32{})};
        const BucketsAnchor anchor{true, state_at(pn.pos), pn.H, c.own.side.mmr_root, c.own.side.receipts_root, ids_of(c)};
        one_more();
        const BucketsFetch f = fetch_buckets(anchor, at, bins.front(), bins.back());
        if (!take_fetch(f, "a side bin's bucket not served")) return false;
        for (const std::uint64_t bin : bins) {
            const auto it = f.bins.find(bin);
            if (it == f.bins.end()) return fail(AttemptEnd::NotServed, "a side bin's bucket not served");
            SealedBin sb;
            sb.bucket = it->second.bucket;
            sb.leaf = it->second.leaf;
            sb.refs = it->second.refs;
            if (!s.store->fill_side_seal(pn.id, sb)) return fail(AttemptEnd::NotServed, "a side bin not adopted");
        }
        return true;
    }

    // Admits and places one frame, fetching what its DEFERs name from the
    // attempt's server and placing the walked side carriers (claims) first.
    bool place(const CarrierBodyV3& c0, CarrierRole role0, std::uint64_t x) {
        JoinedState& s = *st_;
        struct Item {
            CarrierBodyV3 c;
            CarrierRole role;
        };
        std::vector<Item> stack{Item{c0, role0}};
        // the Monero input a context fetch just resolved for one item: the same item deferring on it again ends the
        // attempt (no second fetch, no re-admission loop)
        std::optional<std::tuple<Hash32, Missing, Hash32>> fetched;
        while (!stack.empty()) {
            const Item it = stack.back();
            const Hash32 id = receipt_id(it.c.own);
            if (s.tree->find(id) != nullptr) {
                stack.pop_back();
                continue;
            }
            const std::optional<std::vector<std::uint8_t>> frame = carrier_frame(it.c, in_.p.r_max);
            if (!frame) return fail(AttemptEnd::Unplaceable, "a frame that does not encode");
            AdmitEnv env = s.env();
            const AdmitResult r = admit_carrier(env, *frame, it.role);
            rep_.at = x;
            rep_.row = r.row;
            rep_.missing = r.missing;
            rep_.verdict = r.verdict;
            if (r.verdict == AdmitVerdict::AdmitCarrier) {
                // E-16: every mmr_root of the span (a carrier on a tip below x1 is not checked by the pipeline)
                const CarrierNode* pn = s.tree->find(it.c.own.side.tip);
                if (pn != nullptr && pn->below_root && !fill_side_seals(*pn, it.c)) return false;
                if (!s.young && pn != nullptr && pn->pos < s.x1) {
                    const LaneView pv = s.store->view_at(pn->id);
                    if (!pv.ok() || pv.pending_bin()) return fail(AttemptEnd::NotServed, "the parent's view not held");
                    if (pv.mmr_root() != it.c.own.side.mmr_root) {
                        s.alarm.raise(RowId::R10, Basis::ClaimSpan, id, Missing::ClaimAlarm);
                        return fail(AttemptEnd::Alarm, "an mmr_root of the span against the joined MMR");
                    }
                }
                const WriteResult w = place_admitted(*s.tree, *s.store, s.ar, s.bodies, r, &s.alarm);
                if (w.outcome == WriteOutcome::NodeInternal) return fail(AttemptEnd::NotServed, "a node-internal write");
                if (it.role == CarrierRole::Closure) s.headers.placed(id);
                stack.pop_back();
                continue;
            }
            // the same number for the epoch, and other rules
            if (it.role == CarrierRole::Frame && under_other_rules(it.c.own)) return ends_at_other_rules();
            if (r.verdict != AdmitVerdict::Defer) {
                rep_.strike += r.strike;
                return fail(AttemptEnd::Unplaceable, "a span carrier refused");
            }
            switch (*r.missing) {
                case Missing::ClaimAlarm: return fail(AttemptEnd::Alarm, "an alarm on a claim");
                case Missing::TipUnknown:
                case Missing::TipHeaders:
                    if (!fetch_side_headers(r.fetch)) return false;
                    break;
                case Missing::ClosureBodies:
                    if (!fetch_body_set(r.fetch)) return false;
                    break;
                case Missing::TipBodies: {
                    if (r.bind.empty()) return fail(AttemptEnd::Unplaceable, "a tip branch not held");
                    std::size_t pushed = 0;
                    for (auto b = r.bind.rbegin(); b != r.bind.rend(); ++b) {
                        if (s.tree->find(*b) != nullptr) continue;
                        const std::vector<const HeaderVariant*> vs = s.headers.variants(*b);
                        if (vs.empty()) return fail(AttemptEnd::Unplaceable, "a walked carrier without a header");
                        const HeaderVariant& y = *vs.front();
                        CarrierBodyV3 w;
                        w.own = y.header.own;
                        s.learn_refs(w.own);  // its payee / owner key references (placed from its header)
                        if (y.header.n_carried > 0) {
                            const std::vector<const BodySet*> sets = s.headers.body_sets(*b);
                            if (sets.empty()) {
                                if (!fetch_body_set(*b)) return false;
                                const std::vector<const BodySet*> again = s.headers.body_sets(*b);
                                if (again.empty()) return fail(AttemptEnd::Unplaceable, "a walked carrier's bodies");
                                w.carried = again.front()->bodies;
                            } else {
                                w.carried = sets.front()->bodies;
                            }
                        }
                        stack.push_back(Item{std::move(w), CarrierRole::Closure});
                        ++pushed;
                    }
                    if (pushed == 0) return fail(AttemptEnd::Unplaceable, "nothing to place");
                    break;
                }
                case Missing::Closure: {
                    // ruling 47: a side branch forking at a PRE node below x0 - 1 needs S(f) from the attempt's server
                    const SpanFold sf = try_span_fold(it.c, r.walked);
                    if (sf == SpanFold::Fetched) break;  // re-admit with the fork node's S(f) set
                    if (sf == SpanFold::Ended) return false;  // the side carrier's body set: the attempt ended there
                    if (sf == SpanFold::Young) {
                        rep_.force_young = true;
                        return fail(AttemptEnd::NotServed, "S(f) at a fork with no sealed bin: the young path");
                    }
                    if (sf == SpanFold::Alarm) return fail(AttemptEnd::Alarm, "the S(f) fold against the side carrier");
                    if (sf == SpanFold::NotServed) return fail(AttemptEnd::NotServed, "the S(f) fetch not served");
                    return fail(AttemptEnd::Unplaceable, "a span carrier deferred with nothing to fetch");
                }
                case Missing::Boundary:
                case Missing::EpochGrace: return fail(AttemptEnd::Unplaceable, "a span carrier deferred with nothing to fetch");
                case Missing::MoneroBlock:
                case Missing::Seed:
                case Missing::MissingBlock:
                case Missing::MissingWeights: {
                    // the weights of a block the follower holds (a band DEFER on the floor): no context to fetch; the
                    // pair waits on a RowWeights record
                    if (*r.missing == Missing::MissingWeights && in_.monero != nullptr && in_.monero->block(r.fetch)) {
                        rep_.unresolved_pr = r.fetch;
                        rep_.unresolved_cause = Missing::MissingWeights;
                        return fail(AttemptEnd::NotServed, "the weights of a held Monero block, not recorded");
                    }
                    const std::tuple<Hash32, Missing, Hash32> k{id, *r.missing, r.fetch};
                    if (fetched && *fetched == k) {
                        rep_.unresolved_pr = r.fetch;
                        rep_.unresolved_cause = *r.missing;
                        return fail(AttemptEnd::NotServed, "a fetched Monero input that did not resolve the DEFER");
                    }
                    if (!bring(r.fetch))
                        return fail(AttemptEnd::NotServed, "data any peer may serve, not resolved");
                    fetched = k;
                    break;
                }
                case Missing::MissingBucket:
                    if (!fetch_below(r.fetch_bin)) return false;
                    break;
                case Missing::Hold:
                    rep_.vote_at = vote_at(it.c);
                    rep_.vote_h = rec(rep_.L).value_or(0);
                    return fail(AttemptEnd::NotServed, "an H_hold DEFER");
                default: return fail(AttemptEnd::NotServed, "a DEFER the attempt cannot resolve");
            }
        }
        return true;
    }
    // The activation position of a passed vote at or below `c`, a carrier that states the epoch before it: from the
    // state at its parent, where the chain went past that position, takes the new rules with `c`, or took them. 0: none.
    std::uint64_t vote_at(const CarrierBodyV3& c) const {
        const JoinedState& s = *st_;
        const CarrierNode* p = s.tree->find(c.own.side.tip);
        if (p == nullptr) return 0;
        const EpochTable& T = s.tree->epoch_table();
        const std::uint32_t stated = c.own.side.rules_epoch;
        if (stated == p->rs.epoch_cur) {
            if (const std::optional<std::uint64_t> y = passed_h_act(in_.rp, p->rs, p->pos + 1, T)) return *y;
            return vote_acts(in_.rp, p->rs, p->pos + 1, T) ? p->pos + 1 : 0;
        }
        if (stated + 1 != p->rs.epoch_cur) return 0;
        const std::optional<VoteSide> v = vote_side(in_.rp, p->rs, p->pos, s.ar, T);
        return v && !v->older ? v->h_act : 0;
    }
    // `c`, a carrier of the candidate's own chain, stands under rules that the node's full table has not: the state at its
    // parent runs such rules, or it shows a passed vote that the table does not know and `c` takes the rules there. Read from
    // that state, which c_x0 binds or the replay made; a header that states another epoch without it says nothing.
    bool under_other_rules(const ReceiptBodyV3& c) const {
        const CarrierNode* p = st_->tree->find(c.side.tip);
        if (p == nullptr) return false;
        if (!base(p->rs, in_.T)) return true;
        const std::optional<std::uint64_t> at = unknown_vote_at(in_.rp, p->rs, p->pos + 1, in_.T);
        return at && *at <= p->pos + 1 && c.side.rules_epoch == std::uint32_t{p->rs.epoch_cur} + 1;
    }
    // The last position of [from, L] up to which every header states an epoch whose rules the full table has. What stands
    // above it can have bodies, roots, buckets and a difficulty in a form this program does not know, so nothing of it is
    // asked before the state below it has said that no vote brought those rules in (replay).
    std::uint64_t readable_to(std::uint64_t from) const {
        for (std::uint64_t x = from; x <= rep_.L; ++x)
            if (!rules_of_table(in_.T, header_at(x)->own.side.rules_epoch)) return x - 1;
        return rep_.L;
    }
    // Every header from x0 to L states an epoch whose rules the full table has not: the span lies past the change, and the
    // attempt ends before it asks for a body, a root or a bucket. The state it would begin with is what the server gives,
    // bound by the header at x0 alone, so it would prove no more. One header that states a known epoch, or a span from
    // position 1 on: the replay decides.
    bool past_known_rules() {
        const SpanBounds& b = rep_.span;
        if (b.young || b.x0 <= 1) return false;
        for (std::uint64_t x = b.x0; x <= rep_.L; ++x)
            if (rules_of_table(in_.T, header_at(x)->own.side.rules_epoch)) return false;
        rep_.at = b.x0;
        (void)ends_at_other_rules();
        return true;
    }
    // No fault of the server's, and no chain for this node: the report says how much work its headers show. Always false.
    bool ends_at_other_rules() {
        rep_.missing = Missing::Hold;  // in a comparison a verdict on its server, as at a passed vote's hold
        rep_.other_rules = shown_work();
        return fail(AttemptEnd::NotServed, "the chain runs rules that this program does not know");
    }
    // The work of the whole list, for a chain whose replay ends below its top: each counted header with the difficulty it
    // states, but no more than its window's next one (row #8, as in proven). Its hash meets both, and other rules can set it
    // in another way, so a greater one is no fault here; it counts for nothing.
    BoundWork shown_work() const {
        const SpanBounds& b = rep_.span;
        BoundWork w;
        w.from_start = b.young;
        RetargetWindow win(in_.p);
        for (std::uint64_t x = b.young ? 1 : x_pre_; x <= rep_.L; ++x) {
            std::uint64_t d = header_at(x)->own.side.t_origin;
            if (b.young || x >= b.x0) d = std::min(d, win.next_difficulty());
            if (b.young || x > b.x1) w.add(*rec(x), d);
            win.push(RetargetEntry{d, *rec(x)});
        }
        return w;
    }
    // Side headers of a walked id from the server; one variant per id and attempt.
    bool fetch_side_headers(const Hash32& id) {
        JoinedState& s = *st_;
        one_more();
        ChainHeaders r;
        do
            r = ask([&](JoinLink& l) { return l.headers(id, header_page(), timeout_); });
        while ((r.status != LinkStatus::Served || r.headers.empty()) && next_source());
        if (r.status != LinkStatus::Served) return fail(AttemptEnd::NotServed, "side headers not served");
        // a reply with no header: NotServed, the pair waits for a new candidate of its server
        if (r.headers.empty()) {
            rep_.side_unserved = true;
            return fail(AttemptEnd::NotServed, "side headers: the server holds no such branch");
        }
        bool fresh = false;
        for (const CarrierHeader& h : r.headers) {
            const Hash32 hid = receipt_id(h.own);
            if (s.tree->find(hid) != nullptr) {  // placed: its header must be the placed body's
                const CarrierBodyV3* b = s.bodies.get(hid);
                if (b != nullptr && !(b->own == h.own && b->carried.size() == h.n_carried))
                    return fail(AttemptEnd::Contradiction, "a header that is not the placed carrier's");
                continue;
            }
            const std::optional<std::uint64_t> hh = h_of(h.own);
            if (!hh) return fail(AttemptEnd::NotServed, "a side header's P_r not resolved");
            const IndexAdd a = s.headers.add(s.server(), h, *hh, join_detail::header_path_ok(in_, h));
            if (a == IndexAdd::Unencodable) return fail(AttemptEnd::NotServed, "a side header in another form");
            if (a == IndexAdd::Replaced) return fail(AttemptEnd::Contradiction, "a second variant of an id");
            if (a == IndexAdd::Added) fresh = true;
        }
        if (!fresh) return fail(AttemptEnd::Unplaceable, "no new side header");
        return true;
    }

    // A walked carrier's carried bodies from the server; one body set per carrier and attempt.
    bool fetch_body_set(const Hash32& id) {
        JoinedState& s = *st_;
        one_more();
        CarrierFrames r;
        do
            r = ask([&](JoinLink& l) { return l.carriers({id}, true, timeout_); });
        while ((r.status != LinkStatus::Served || r.bodies.empty()) && next_source());
        if (r.status != LinkStatus::Served) return fail(AttemptEnd::NotServed, "a walked body not served");
        if (r.bodies.empty()) return fail(AttemptEnd::NotServed, "a short FC_GETCARRIER reply");
        bool any = false;
        for (const CarrierBodyV3& b : r.bodies) {
            if (receipt_id(b.own) != id) continue;
            any = true;
            for (const ReceiptBodyV3& rr : b.carried) s.learn_refs(rr);
            s.learn_refs(b.own);
            const IndexAdd a = s.headers.add_body_set(s.server(), id, b.carried, header_digest(header_of(b)));
            if (a == IndexAdd::Replaced) return fail(AttemptEnd::Contradiction, "a second body set of a carrier");
            if (a != IndexAdd::Added && a != IndexAdd::Known) return fail(AttemptEnd::Unplaceable, "a body set not held");
        }
        if (!any) return fail(AttemptEnd::NotServed, "the walked body not served");
        return true;
    }

    // A bucket of a bin below lc(H(x0 - 1)) on demand: fetch A at c_x0.
    bool fetch_below(std::uint64_t bin) {
        JoinedState& s = *st_;
        if (s.young || bin < in_.b0 || bin - in_.b0 >= s.store->first_leaf())
            return fail(AttemptEnd::NotServed, "a bucket the join does not fetch");
        one_more();
        const BucketsFetch f = fetch_buckets(anchor_x0_, at_x0_, bin, bin);
        if (!take_fetch(f, true)) return false;
        const auto it = f.bins.find(bin);
        if (it == f.bins.end()) return fail(AttemptEnd::NotServed, "fetch A: the bin not served");
        SealedBin sb;
        sb.bucket = it->second.bucket;
        sb.leaf = it->second.leaf;
        sb.refs = it->second.refs;
        sb.path = it->second.path;
        if (!s.store->adopt_below(std::move(sb))) return fail(AttemptEnd::NotServed, "fetch A: the bin not adopted");
        s.claimed[bin] = at_x0_;
        return true;
    }

    const JoinInputs& in_;
    std::vector<Source> src_;  // the attempt's server; in a bodies' turn, then the others that showed the same headers
    std::size_t cur_ = 0;      // the one asked now
    std::uint64_t timeout_;
    const AdoptedChain* a_;
    std::function<const AdoptedChain*()> chain_;  // the caller's A of the moment (unset: a_ stands)
    bool l_read_ = false;                         // L is recorded: A's bound work may be read
    std::function<void(JoinedState&, std::uint64_t)> on_step_;
    std::function<bool(const Hash32&)> known_;
    JoinBuckets jb_;
    AttemptReport rep_;
    std::unique_ptr<JoinedState> st_;
    std::vector<CarrierHeader> hdr_;  // positions lo_pos_ .. L
    std::uint64_t lo_pos_ = 0;
    std::deque<std::uint64_t> records_;  // H(x) for x in lo_pos_ .. L (take_headers, page by page)
    std::set<Hash32> phase_ids_;  // ids seen in the header phase (header check (2))
    std::optional<std::uint64_t> lo_h_;  // h at the current lowest held header (header check (4) at a page boundary)
    bool x0_known_ = false;       // x0 fixed by bounds(): below it the PRE is hash-linked, no PoW (header check (5))
    std::uint64_t x0_ = 0;
    std::uint64_t pow_lo_ = 0;    // the lowest position (5)-checked so far (0 = none)
    bool force_young_ = false;    // the young path forced by the pair's mark (the ruling-47 fallback)
    bool root_evidence_ = false;  // a root-evidence pair (W at a full node's fork below its base)
    bool by_proof_ = false;       // one server is enough for this attempt, by the pair's proof (set_proved)
    std::optional<Hash32> proved_;  // the share the chain read must hold (set_proved); met: none
    std::optional<std::pair<Hash32, std::uint64_t>> named_;  // the page named to the link and not yet taken
    bool scope_done_ = false;     // the fork with A's best chain met (in scope: deep)
    std::uint64_t scope_lo_ = 0;  // the lowest position the scope scan has read (0: none)
    std::uint64_t scope_floor_ = 0;  // x0(L') - N_rt once x0 is known: the scope scan reads nothing below it
    std::uint64_t x_pre_ = 1;     // the claimed prefix start (ruling 53, E-99)
    bool prefix_due_ = false;     // the headers below x0 - N_rt are read at the bodies' turn (prefix)
    std::uint64_t read_to_ = 0;   // the bodies' end: L, or the last position before rules that the full table has not
    std::map<Hash32, RatchetState> claimed_s_;  // S(f) taken per prefix node (ruling 47, E-83)
    std::map<Hash32, CarrierBodyV3> span_bodies_;
    std::set<Hash32> span_s_done_;  // side carriers whose S(f) fetch was attempted (ruling 47)
    AtHeader at_x0_{};
    BucketsAnchor anchor_x0_{};
    // a comparison before the first adoption
    struct Kept {  // of a held list, for its bodies' turn
        Hash32 candidate{};
        std::uint64_t L = 0;
        Hash32 tip{};
        SpanBounds span;
        std::shared_ptr<const BoundWork> a_profile;
        bool a_profile_read = false;
    };
    Kept kept_;
    Best best_;
    bool compares_ = false;
    bool verdict_read_ = false;
    std::uint64_t served_ = 0;             // header pages served
    std::uint64_t side_ = 0;               // requests of this attempt beside the counted ones (one_more)
    std::map<Hash32, std::uint64_t> sent_by_;  // the server of each body held
};

// ---------------------------------------------------------------------------
// A joined node's own switch to a branch forking at `fork` (ruling 44 item (2);
// E-75; 35 DC-3): at or below its x1 the joiner path whatever its P-01; below
// its journal base the joiner path; otherwise a rewind by its journal.
// ---------------------------------------------------------------------------
enum class SwitchPath : std::uint8_t { Rewind, Joiner };

inline SwitchPath own_switch_path(const JoinedState& a, std::uint64_t fork) {
    if (!a.young && fork <= a.x1) return SwitchPath::Joiner;
    if (fork < a.store_base()) return SwitchPath::Joiner;
    return SwitchPath::Rewind;
}

// ---------------------------------------------------------------------------
// The Joiner of a node: the queue of pairs, the adopted state A and the
// replacement test (3.3, 3.3a, 3.6). abandon_timeout_s: P-53 per request (no
// default here: the caller's flag).
// ---------------------------------------------------------------------------
struct SwitchReport {
    bool adopted = false;    // the first completed attempt adopted
    bool replaced = false;   // a completed candidate replaced A (a switch by the joiner path)
    bool kept = false;       // a completed candidate that rule (4) did not take: A stays
    bool best = false;       // a turn of a comparison: the completed chain is the best so far, kept in memory
    bool compared = false;   // the end of a comparison before the first adoption: the best chain, against A if one rose
    std::size_t servers = 0;     // ... the servers it waited for
    std::size_t uncompared = 0;  // ... and those of them that got no verdict: their clock was spent, or they could only sleep
    std::uint64_t L = 0;         // ... the best chain's tip position
    Weighed weighed;             // the completed candidate against A: what decided, and both sums
    std::uint64_t lost = 0;  // the replaced A's open-bin placements, a joined state or a full node's own chain
                             // (the caller puts back what the taken chain can still place, and logs it)
};

// A node without a chain does not take the first one it completed. While the caller names its servers (server_up), the
// first attempt begins a comparison: each server of S (JoinServers) has a headers' turn, then each whose list counts more
// than the best chain so far has a bodies' turn, both in the order of offer. The best completed chain is kept in memory
// and is not A: nothing reads it but the comparison, so nothing of it is stored, named or signed. When no server of S
// holds the node any more, the best chain becomes A (hand_over). Every later candidate is weighed alone (complete). A
// caller that names no server compares nothing: its first completed attempt is adopted.
class Joiner {
public:
    Joiner(const JoinInputs& in, std::uint64_t abandon_timeout_s) : in_(in), timeout_(abandon_timeout_s) {}

    // The link `peer` passed HELLO (JoinServers::link); each listed address was tried once (JoinServers::set_tried).
    void server_up(std::uint64_t peer, const std::string& addr, bool listed, bool dialled) {
        servers_.link(peer, addr, listed, dialled, now_ms());
    }
    void listed_tried(bool all) { servers_.set_tried(all); }
    const JoinServers& servers() const noexcept { return servers_; }
    // The comparison goes on: a listed address was not tried yet, a server of S holds the node, or a best chain is kept.
    bool waits() const { return servers_.begun() && (best_.has_value() || !servers_.closed() || open_servers() != 0); }
    // The best chain waits only for its hand-over.
    bool compared() const { return servers_.begun() && best_.has_value() && servers_.closed() && open_servers() == 0; }
    // A chain of the node's own rose while it compares, each carrier of it verified here from the first position on, and no
    // server showed more, by the rule of the end (weigh_list): neither a completed chain nor a held list, whose headers
    // prove their work up to the first one under rules that the full table has not (proven). For the status line alone: the
    // jobs on that chain go on either way, and which chain stays is decided at the end (hand_over).
    bool own_leads() const {
        const AdoptedChain* own = a();
        if (own == nullptr || (best_ && beats_own())) return false;
        return std::none_of(lists_.begin(), lists_.end(), [&](const auto& kv) {
            const List& l = kv.second;
            return l.bodies_due && !own->holds(l.att->tip()) && weigh_list(*l.att, *own).takes;
        });
    }

    // A server offers its best tip (HELLO; a trigger of 3.1): the pair is
    // queued in the order of first offer. A trigger never discards A.
    void offer(const Hash32& candidate, JoinLink& server, const U128& claimed_work = {}, bool root_evidence = false,
               const std::optional<Hash32>& proved = std::nullopt) {
        links_[server.peer()] = &server;
        queue_.offer(candidate, server.peer(), claimed_work, root_evidence, proved);
    }
    void disconnect(std::uint64_t server) {
        links_.erase(server);
        queue_.disconnect(server);
        servers_.unlink(server, now_ms());
    }

    // A full node's own chain as A (a deep switch); nullptr: none.
    void set_own_chain(const AdoptedChain* own) { own_ = own; }

    // The adopted state (a joined one), and A as the attempts see it.
    const JoinedState* adopted() const noexcept { return adopted_.get(); }
    JoinedState* adopted() noexcept { return adopted_.get(); }
    // The adopted state that a later one took the place of lives until the caller has read what it still needs of it.
    void drop_left() noexcept { left_.reset(); }
    const AdoptedChain* a() const noexcept { return adopted_ ? static_cast<const AdoptedChain*>(adopted_.get()) : own_; }
    // 3.3a (2): A's answer; true only while the node has no adopted state.
    bool rests_on_claims() const noexcept { return a() == nullptr; }

    const AttemptQueue& queue() const noexcept { return queue_; }
    // The pair of the attempt taken from the queue and not yet applied (P-52: it lives); nullopt: none.
    const std::optional<AttemptQueue::Pair>& running() const noexcept { return running_; }
    // The attempt taken from the queue is not applied (the caller's store is poisoned): its pair no longer open.
    void drop_running() noexcept { running_.reset(); }
    std::size_t release_waits(const std::optional<Hash32>& id, const std::optional<Missing>& cause = std::nullopt) {
        return queue_.release_waits(id, cause);
    }
    const SwitchReport& last_switch() const noexcept { return switch_; }

    // Observes the attempt state while it runs (the caller's work between
    // steps: A's templates, relays).
    void set_on_step(std::function<void(JoinedState&, std::uint64_t)> f) { on_step_ = std::move(f); }
    // The caller's word before a completed chain becomes A. No: A stays, the attempt's pair is queued again, and after a
    // comparison the best chain waits for the next step. Not set: yes.
    void set_on_take(std::function<bool(JoinedState&)> f) { on_take_ = std::move(f); }

    // Runs the next pair's attempt; nullopt: no pair queued.
    std::optional<AttemptReport> run_next() {
        std::optional<Attempted> t = attempt_next();
        if (!t) return std::nullopt;
        return apply(std::move(*t));
    }

    // The two halves of run_next: the attempt (it reads A, changes nothing of the Joiner but the pair it takes) and
    // its outcome applied (the queue, the exclusion, the adoption or replacement of A).
    struct Attempted {
        AttemptQueue::Pair pair;
        AttemptReport report;
        std::string turn = {};  // a turn of a comparison: its server's address (empty: a whole attempt)
    };
    // The comparison begins with the first pair of a node that has no chain, where its servers are named; true: it goes on.
    bool begin() {
        if (!servers_.begun() && a() == nullptr && servers_.told() && queue_.size() != 0)
            servers_.begin(join_first_requests(in_));
        return waits();
    }
    // How long the caller waits before its next attempt_next, in a comparison: nothing while a server can be asked now;
    // else to the end of the first pause (a server whose attempt ended unserved is not asked within the abandon timeout).
    // attempt_next itself asks a pausing server only where no other can be asked.
    std::uint64_t pause_ms() const {
        const std::uint64_t now = now_ms();
        std::optional<std::uint64_t> next;
        for (const auto& [addr, s] : servers_.all()) {
            if (!holds(s) || !askable(s)) continue;
            const std::uint64_t left = s.not_before_ms > now ? s.not_before_ms - now : 0;
            if (!next || left < *next) next = left;
        }
        return next.value_or(0);
    }
    // A pair whose attempt met rules that this program has not is asked again only once that can change what this node does:
    // no such chain counts more than A, A's tip is another one, or its server showed a chain that this program can read
    // (server_moved). Its server's new link is a new pair. Until then the next attempt would read the same headers for the
    // same answer.
    void wake_sleepers() {
        if (other_) queue_.wake(other_rules_lead() ? std::optional<Hash32>(own_tip()) : std::nullopt);
    }
    void server_moved(std::uint64_t server) { queue_.wake_server(server); }
    // `proven`: the caller has fewer links than an attempt needs; a pair proved by headers alone may be tried.
    std::optional<Attempted> attempt_next(bool proven = false) {
        wake_sleepers();
        if (begin()) return next_turn();
        for (;;) {
            // The first attempt with a pair queued that finds the own chain on the old side of a passed vote fixes turns_:
            // the servers that have a pair at that moment, a waiting one too, each for one first turn. Nobody adds to them,
            // no new connection and no later server; the first attempt that finds the own chain there no more drops them
            const std::optional<VoteSide> v = a() != nullptr ? a()->vote() : std::nullopt;
            if (!v || !v->older) turns_.reset();
            else if (!turns_ && queue_.size() != 0) {
                turns_.emplace();
                for (const AttemptQueue::Pair& q : queue_.pairs()) turns_->insert(q.server);
            }
            const std::optional<AttemptQueue::Pair> p = queue_.next(turns_ ? &*turns_ : nullptr, proven);
            if (!p) return std::nullopt;
            const auto li = links_.find(p->server);
            if (li == links_.end()) continue;
            running_ = *p;
            JoinAttempt att(in_, *li->second, timeout_, a(), on_step_);
            att.set_chain([this] { return a(); });
            att.set_known([this](const Hash32& tip) { return known_.count(tip) != 0; });
            att.set_force_young(p->young);
            att.set_root_evidence(p->root_evidence);
            if (proven) att.set_proved(p->proved);
            try {
                return Attempted{*p, att.run(p->candidate)};
            } catch (const RandomxFailure& e) {  // node-internal: the attempt ends; no token; the pair stays queued
                return Attempted{*p, internal_end(*p, e)};
            }
        }
    }
    AttemptReport apply(Attempted&& t) {
        if (t.report.other_rules) note_other_rules(OtherRules{t.report.tip, *t.report.other_rules, std::nullopt});
        if (!t.turn.empty()) return apply_turn(std::move(t));
        const std::optional<AttemptQueue::Pair> p = t.pair;
        running_.reset();
        AttemptReport rep = std::move(t.report);
        switch_ = SwitchReport{};
        switch (rep.end) {
            case AttemptEnd::Completed:
                if (!complete(rep)) {
                    rep.state.reset();
                    switch_ = SwitchReport{};
                    AttemptQueue::Pair q = *p;
                    q.attempted = true;
                    queue_.requeue(q);
                }
                break;
            case AttemptEnd::NotServed: {
                // ruling 47: the pair's next attempt runs the young path (the mark rides the queue)
                AttemptQueue::Pair q = *p;
                q.attempted = true;
                q.young = q.young || rep.force_young;
                q.waits_on = rep.unresolved_pr;  // re-attempted once that input moves (release_waits)
                q.waits_cause = rep.unresolved_cause;
                q.waits_offer = rep.side_unserved;  // re-attempted once its server offers a new candidate
                if (rep.unproved) q.proved.reset();  // one of those that need the links now
                if (rep.other_rules && other_rules_lead()) q.sleeps = own_tip();
                queue_.requeue(q);
                break;
            }
            case AttemptEnd::NodeInternal: {
                AttemptQueue::Pair q = *p;
                q.attempted = true;
                queue_.requeue(q);
                break;
            }
            case AttemptEnd::Alarm:
            case AttemptEnd::Contradiction:
            case AttemptEnd::Unplaceable:
            case AttemptEnd::Header: queue_.exclude(p->server); break;
            case AttemptEnd::OutOfScope:
            case AttemptEnd::Known:
            case AttemptEnd::Lesser: break;
        }
        return rep;
    }
    // The comparison is over (compared()): the best chain is taken once. Against a chain of the node's own that rose
    // meanwhile it is weighed as two servers' chains are (weigh_list): what its state counts, at its L, and that chain as it
    // stands now. One that the node read from the first share of an old chain can have a share in common with the best. One
    // that it began itself has none: rule (4) between it and an old chain, here and at each later attempt. The headers
    // counted above L (raise_best) decide nothing here: nobody holds their bodies, and their #9 is not computed. A chain
    // that holds the best chain's tip stays: it is that chain further on, or prefers another.
    // A completed chain that stood behind by what the comparison could not settle (List::again) is offered again: it is
    // weighed as any later candidate, from its server's tip of then.
    bool hand_over() {
        if (!compared()) return false;
        const AdoptedChain* own = a();
        const bool takes = own == nullptr || beats_own();
        if (takes && !taken(*best_->state)) return false;
        switch_ = SwitchReport{};
        if (own != nullptr && !own->holds(best_->state->tip()))
            switch_.weighed = weigh_list(*best_->list, *own);
        switch_.compared = true;
        switch_.L = best_->L;
        for (const auto& [addr, s] : servers_.all()) {
            switch_.servers += s.member ? 1 : 0;
            switch_.uncompared += s.member && !s.done ? 1 : 0;
        }
        if (takes) {
            switch_.adopted = own == nullptr;
            switch_.replaced = own != nullptr;
            if (own != nullptr) switch_.lost = own->open_placements();
            const std::optional<ChainTip> was = own != nullptr ? own->best() : std::nullopt;
            left_ = std::exchange(adopted_, std::move(best_->state));
            own_ = nullptr;
            carry_other(was);
        } else {
            switch_.kept = true;
            if (!own->holds(best_->state->tip()))
                if (const auto l = lists_.find(best_->addr); l != lists_.end()) l->second.again = true;
        }
        offer_again();
        end_comparison();
        return true;
    }
    // A server's chain ended a turn at a passed vote's hold: read once, by the caller, for its late wait: at once at a node
    // with a chain of its own, else when the comparison ended with no best chain; none: no such end.
    struct VoteEnd {
        std::uint64_t at = 0;
        std::uint64_t h = 0;
    };
    std::optional<VoteEnd> take_vote_end() { return std::exchange(vote_end_, std::nullopt); }
    // ---- a chain under rules that this program has not ----
    // A checked one: an attempt's (AttemptReport::other_rules), or one a header comparison of the node's own followed. It is
    // no candidate, for nobody can take it with this program; the heaviest one is remembered and weighed against A each time
    // it is asked for. Memory only.
    struct OtherRules {
        Hash32 tip{};
        BoundWork work;           // an attempt's: its headers' work, by Monero height
        std::optional<U128> sum;  // the node's own: its whole sum in the measure of A's tree, which holds its fork
    };
    void note_other_rules(OtherRules c) {
        const std::optional<U128> by = leads_by(c);
        if (!by) return;
        const std::optional<U128> had = other_ ? leads_by(*other_) : std::nullopt;
        if (!had || !::c2pool::xmr::native::u128_greater(*had, *by)) other_ = std::move(c);
    }
    const std::optional<OtherRules>& other_rules() const noexcept { return other_; }
    // It counts more than A, or there is no A: a chain that this program could read would take A's place.
    bool other_rules_lead() const { return other_ && leads_by(*other_); }

    // The comparison for a status line.
    struct WaitState {
        bool stands = false;
        bool tries = false;          // a listed address was not tried yet
        std::size_t servers = 0;     // S
        std::size_t open = 0;        // those that hold the node
        std::size_t bodies = 0;      // of these, the ones whose header list waits for its bodies
        std::size_t incoming_only = 0;
        std::optional<std::uint64_t> best_L;
        std::uint64_t at_most_s = 0;  // the time those servers have left on their clocks, one after another
        bool level = true;            // the node's Monero view is level: until it is, what waits for it has no limit
        bool own_leads = false;       // a chain of the node's own rose, and no server showed more
        bool own = false;             // such a chain rose
    };
    WaitState wait_state() const {
        WaitState w;
        w.stands = waits();
        w.tries = servers_.begun() && !servers_.closed();
        w.servers = servers_.members();
        w.incoming_only = servers_.incoming_only();
        w.level = level();
        w.own_leads = own_leads();
        w.own = a() != nullptr;
        if (best_) w.best_L = best_->L;
        const std::uint64_t now = now_ms();
        std::uint64_t left = 0;
        for (const auto& [addr, s] : servers_.all()) {
            if (!holds(s)) continue;
            ++w.open;
            const auto l = lists_.find(addr);
            w.bodies += l != lists_.end() && l->second.bodies_due ? 1 : 0;
            left += s.clock.limit_ms(timeout_) - s.clock.spent_ms - JoinServers::away_ms(s, now);
        }
        w.at_most_s = ceil_div(left, 1000);
        return w;
    }

private:
    // ---- the comparison before the first adoption ----
    // A server's header list. It stays after a verdict on headers: the best chain can change, and then it is compared
    // again. A chain that completed was compared whole and gets no second turn, so each server ends once at most and the
    // best chain changes at most once a server.
    struct List {
        AttemptQueue::Pair pair;
        std::shared_ptr<JoinAttempt> att;
        bool bodies_due = false;  // it counts more than the best chain so far: its bodies' turn is due
        bool completed = false;   // its bodies' turn completed
        // It completed, and time or headers alone decided against it: it lost only to headers counted above the best
        // chain's L, whose bodies nobody has seen; or it was the best and was replaced as it stood, its servers' newer
        // headers not counted; or it was the best at the end and an own chain that went on meanwhile counts more.
        bool again = false;
    };
    struct BestChain {
        std::string addr;  // its server
        std::uint64_t L = 0;
        std::unique_ptr<JoinedState> state;
        std::shared_ptr<JoinAttempt> list;
        BoundWork work;  // its counted work, with the headers counted since (raise_best), to `tip`
        Hash32 tip{};
        std::optional<CarrierTree::SideFold> fold;  // the state after `tip`
        bool level = false;  // a server's pages of the last raise_best reach it: it is counted as far as its servers show
    };
    struct Turn {
        AttemptQueue::Pair pair;
        bool bodies = false;
    };

    std::uint64_t now_ms() const { return in_.now_ms ? in_.now_ms() : 0; }
    static AttemptReport internal_end(const AttemptQueue::Pair& p, const RandomxFailure& e) {
        AttemptReport rep;
        rep.end = AttemptEnd::NodeInternal;
        rep.server = p.server;
        rep.candidate = p.candidate;
        rep.alarms = 1;
        rep.what = e.what();
        if (const auto* nk = dynamic_cast<const RandomxNotKeyed*>(&e)) rep.not_keyed = nk->seed;
        return rep;
    }
    // Does this server hold the node: it is in S, has no verdict and has time left; and it is away (its clock runs), or a
    // pair of it can still get a verdict in this comparison (alive).
    bool holds(const JoinServers::Server& s) const {
        if (!JoinServers::open(s, timeout_, now_ms())) return false;
        if (s.away) return true;
        for (const AttemptQueue::Pair& p : queue_.pairs())
            if (s.links.count(p.server) != 0 && alive(p)) return true;
        return false;
    }
    // A pair that sleeps until its server offers another tip gets none. Nor does one whose attempt ended on a Monero block
    // nobody brought, once the node's Monero view is level: until then that block is the node's own lack.
    bool alive(const AttemptQueue::Pair& p) const { return !p.waits_offer && (asks(p) || !level()); }
    // The pair can be asked: it does not sleep, and waits for no Monero input (release_waits), or for a block held by now.
    bool asks(const AttemptQueue::Pair& p) const {
        if (p.waits_offer) return false;
        if (!p.waits_on) return true;
        return p.waits_cause == Missing::MoneroBlock && in_.resolve_pr
               && in_.resolve_pr(*p.waits_on).status == PrInfo::Status::Held;
    }
    bool askable(const JoinServers::Server& s) const {
        for (const AttemptQueue::Pair& p : queue_.pairs())
            if (s.links.count(p.server) != 0 && asks(p)) return true;
        return false;
    }
    std::size_t open_servers() const {
        std::size_t n = 0;
        for (const auto& [addr, s] : servers_.all()) n += holds(s) ? 1 : 0;
        return n;
    }
    JoinAttempt::Best best_so_far() const { return {&best_->work, best_->tip, best_->list.get(), best_->state.get()}; }
    bool beats_best(const JoinAttempt& list) const { return list.against(best_so_far()).takes; }
    // The best chain's own headers of later: both parts begin at one position.
    bool beats_best(const BoundWork& w, const Hash32& tip) const {
        return candidate_replaces(w, tip, best_->work, best_->tip);
    }
    // A server's list, by what its attempt counts, against a chain that this node holds: its own, or the best one's state at
    // its L. The rule is that of a completed attempt, and a share of both is known by its id, as there (weigh_completed).
    static Weighed weigh_list(const JoinAttempt& list, const AdoptedChain& o) {
        const std::shared_ptr<const BoundWork> w = o.bound_work();
        return list.against({w.get(), o.tip(), nullptr, &o});
    }
    bool beats_own() const { return !a()->holds(best_->state->tip()) && weigh_list(*best_->list, *a()).takes; }

    // The next turn, in the order of offer: every headers' turn before the first bodies' turn. A server in its pause is
    // passed over while another can be asked.
    std::optional<Turn> pick_turn() const {
        const std::uint64_t now = now_ms();
        for (const bool pausing : {false, true})
            for (const bool bodies : {false, true})
                for (const AttemptQueue::Pair& p : queue_.pairs()) {
                    const JoinServers::Server* s = servers_.of(p.server);
                    if (s == nullptr || !asks(p) || !JoinServers::open(*s, timeout_, now)) continue;
                    if ((now < s->not_before_ms) != pausing) continue;
                    const auto l = lists_.find(servers_.addr_of(p.server));
                    if ((l != lists_.end() && l->second.bodies_due) == bodies) return Turn{p, bodies};
                }
        return std::nullopt;
    }
    // Turns until one ends an attempt or completes it; nullopt: no server can be asked now.
    std::optional<Attempted> next_turn() {
        while (const std::optional<Turn> t = pick_turn()) {
            const AttemptQueue::Pair p = t->pair;
            const std::string addr = servers_.addr_of(p.server);
            const auto li = links_.find(p.server);
            if (li == links_.end()) return std::nullopt;
            JoinServers::Server& s = *servers_.at(addr);  // in S: it stays to the end of the comparison
            running_ = p;
            try {
                if (t->bodies) {
                    const std::shared_ptr<JoinAttempt> att = lists_.at(addr).att;
                    AttemptReport r = att->bodies_turn(sources(*att, p.server, s));
                    if (r.end == AttemptEnd::Completed && best_ && beats_best(*att)) raise_best();
                    return Attempted{p, std::move(r), addr};
                }
                List l;
                l.pair = p;
                l.att = std::make_shared<JoinAttempt>(in_, *li->second, timeout_, a(), on_step_);
                l.att->set_chain([this] { return a(); });
                l.att->set_force_young(p.young);
                l.att->set_root_evidence(p.root_evidence);
                (void)li->second->take_spent_ms();
                JoinAttempt::Best b;
                if (best_) b = best_so_far();
                std::optional<AttemptReport> ended = l.att->headers_turn(p.candidate, s.clock, b);
                if (ended && ended->end != AttemptEnd::Lesser) return Attempted{p, std::move(*ended), addr};
                l.bodies_due = !ended;
                lists_.insert_or_assign(addr, std::move(l));
                if (ended) return Attempted{p, std::move(*ended), addr};
                running_.reset();
            } catch (const RandomxFailure& e) {
                return Attempted{p, internal_end(p, e), addr};
            }
        }
        return std::nullopt;
    }
    // The servers a list's bodies are asked of: its own first, then each that showed the same headers and has time left.
    std::vector<JoinAttempt::Source> sources(const JoinAttempt& list, std::uint64_t server, JoinServers::Server& own) {
        std::vector<JoinAttempt::Source> v;
        const auto add = [&](JoinLink* link, JoinServers::Server& s) {
            (void)link->take_spent_ms();
            v.push_back(JoinAttempt::Source{link, &s.clock});
        };
        add(links_.at(server), own);
        for (const auto& [addr, l] : lists_)
            if (JoinServers::Server* s = shows_now(addr, l, list); s != nullptr && s != &own)
                add(links_.at(*s->links.begin()), *s);
        return v;
    }
    // The server at `addr`, if it has a link and time left and its list shows the bodies' part of `list`.
    JoinServers::Server* shows_now(const std::string& addr, const List& l, const JoinAttempt& list) {
        JoinServers::Server* s = servers_.at(addr);
        if (s == nullptr || s->links.empty() || links_.count(*s->links.begin()) == 0 || s->clock.over(timeout_)) return nullptr;
        return l.att->shows(list, list.bodies_from()) ? s : nullptr;
    }
    // The best chain stands at the tip its headers' turn saw, while a later candidate counts the time since. So before one
    // replaces it in the comparison, each server that showed its headers is asked for what stands above the last header
    // counted, page below page and on its own clock, and that is counted: linked, at its window's difficulty and hashed at
    // it. A server's chain can have left that header meanwhile (another share at its position): then what stands above the
    // highest header that the best's own state holds is counted, in place of the state's work above that one. Where no
    // server's pages reach down to such a header, the best is compared as it stands. This work decides only which completed
    // chain waits for an attempt after the hand-over: what is taken is the state, counted to its L (beats_own). A raise
    // comes once a completed rival, so S servers give at most S x S of a server's pages; hashing them is this node's own
    // time, on no server's clock.
    void raise_best() {
        if (!best_->fold) return;
        best_->level = false;
        for (const auto& [addr, l] : lists_) {
            JoinServers::Server* s = shows_now(addr, l, *best_->list);
            if (s == nullptr) continue;
            const std::optional<Above> above = pages_above(*links_.at(*s->links.begin()), s->clock);
            if (!above) continue;
            best_->level = true;
            count_above(*above, s->clock);
        }
    }
    // The lowest position that the best chain's state counts; `id` is a header of its chain from there up.
    std::uint64_t best_lo() const { return best_->state->young ? 1 : best_->state->x1 + 1; }
    bool best_holds(const Hash32& id) const {
        return best_->state->on_chain(id) && *best_->state->pos_of(id) >= best_lo();
    }
    struct Above {
        std::vector<CarrierHeader> v;
        Hash32 from{};  // the header they stand on: the last one counted, or one that the best's state holds
    };
    // A server's headers above the last one counted, or above the highest one that the best's state holds, up to its tip of
    // now, oldest first; none: its pages do not link down to such a one, or its clock is spent before. At most as many pages
    // as its whole list took, or as the smallest span's takes where that is more.
    std::optional<Above> pages_above(JoinLink& link, ServerClock& clock) {
        Above a;        // newest first
        Hash32 stop{};  // the parent of the lowest one
        (void)link.take_spent_ms();
        for (std::uint64_t n = std::max(clock.headers, join_first_requests(in_)); n > 0 && !clock.over(timeout_); --n) {
            const ChainHeaders r = on_clock(link, &clock, timeout_, [&](JoinLink& l) {
                return l.headers(stop, join_header_page(in_), timeout_);
            });
            if (r.status != LinkStatus::Served || r.headers.empty()) return std::nullopt;
            for (auto h = r.headers.rbegin(); h != r.headers.rend(); ++h) {
                const Hash32 id = receipt_id(h->own);
                if (stop != Hash32{} && id != stop) return std::nullopt;
                a.from = id;
                if (id != best_->tip && !best_holds(id)) {
                    a.v.push_back(*h);
                    a.from = stop = h->own.side.tip;
                }
                if (a.from != best_->tip && !best_holds(a.from)) continue;
                if (a.v.empty() && a.from != best_->tip) return std::nullopt;  // it stands further back
                std::reverse(a.v.begin(), a.v.end());
                return a;
            }
            if (r.first_pos <= best_lo()) return std::nullopt;  // another chain at every position that counts
        }
        return std::nullopt;
    }
    void count_above(const Above& above, ServerClock& clock) {
        std::vector<CarrierAnnounce> ann;
        for (const CarrierHeader& c : above.v) {
            const ReceiptBodyV3& o = c.own;
            std::uint64_t h = join_detail::height_of(in_, o);
            if (h == 0 && in_.fetch_context && !clock.over(timeout_)) {
                const bool charge = level();
                const std::uint64_t from = now_ms();
                if (in_.fetch_context(o.blob.prev_id, timeout_)) h = join_detail::height_of(in_, o);
                if (charge) clock.spent_ms += now_ms() - from;
            }
            if (h == 0) break;
            ann.push_back(CarrierAnnounce{receipt_id(o), o.side.tip, h, o.side.receipts_root, o.side.ballot});
        }
        const bool further = above.from == best_->tip;
        BoundWork work;
        std::optional<CarrierTree::SideFold> f;
        if (further) {
            work = best_->work;
            f = best_->fold;
        } else {  // a branch: on the state's work up to where it leaves, so that no position counts twice
            const JoinedState& s = *best_->state;
            work.from_start = s.young;
            for (std::uint64_t x = best_lo(), top = *s.pos_of(above.from); x <= top; ++x) {
                const CarrierNode& n = *s.tree->find(*s.store->best_at(x));
                work.add(n.h, n.d);
            }
            f = s.tree->side_fold_at(above.from);
        }
        if (!f) return;
        Hash32 tip = above.from;
        std::size_t k = 0;
        const std::vector<SideHeader> side =
                CarrierTree::step_side_headers(*f, ann, [&](const CarrierAnnounce&, std::uint64_t d) {
                    const CarrierHeader& h = above.v[k++];
                    return h.own.side.t_origin == d && join_detail::header_path_ok(in_, h);
                });
        for (std::size_t n = 0; n < side.size() && side[n].check == HeaderCheck::Passed; ++n) {
            work.add(ann[n].h, side[n].work);
            tip = side[n].id;
        }
        if (!further && !beats_best(work, tip)) return;  // the branch counts no more than what was counted
        best_->work = std::move(work);
        best_->tip = tip;
        best_->fold = std::move(f);
    }
    // A completed chain's list against the best chain's work at its L, its own computed #9 alone.
    bool beats_best_at_L(const JoinAttempt& list) const { return weigh_list(list, *best_->state).takes; }

    AttemptReport apply_turn(Attempted&& t) {
        running_.reset();
        AttemptReport rep = std::move(t.report);
        switch_ = SwitchReport{};
        JoinServers::Server& s = *servers_.at(t.turn);
        AttemptQueue::Pair q = t.pair;
        q.attempted = true;
        switch (rep.end) {
            case AttemptEnd::Completed:
                judged(s, q.server);
                lists_.at(t.turn).bodies_due = false;
                lists_.at(t.turn).completed = true;
                if (!best_ || beats_best(*lists_.at(t.turn).att)) {
                    if (best_ && !best_->level)
                        if (const auto l = lists_.find(best_->addr); l != lists_.end()) l->second.again = true;
                    take_best(rep, t.turn);
                    switch_.best = true;
                } else if (beats_best_at_L(*lists_.at(t.turn).att)) {
                    lists_.at(t.turn).again = true;
                }
                break;
            case AttemptEnd::Lesser:
            case AttemptEnd::OutOfScope:
            case AttemptEnd::Known: judged(s, q.server); break;
            case AttemptEnd::NotServed:
                lists_.erase(t.turn);  // the server moves on meanwhile: its headers again, from its tip of then
                q.young = q.young || rep.force_young;
                q.waits_offer = rep.side_unserved;
                q.waits_on = rep.unresolved_pr;  // asked again once that input is held (asks)
                q.waits_cause = rep.unresolved_cause;
                if (rep.other_rules && other_rules_lead()) q.sleeps = own_tip();  // for the time after the comparison
                queue_.update(q);
                if (rep.missing == Missing::Hold) {  // the old side of a passed vote: a verdict
                    s.done = true;
                    if (!vote_end_ || rep.vote_h > vote_end_->h) vote_end_ = VoteEnd{rep.vote_at, rep.vote_h};
                } else if (!rep.unresolved_pr) {
                    pause(s, true);
                }
                break;
            case AttemptEnd::NodeInternal:
                lists_.erase(t.turn);
                queue_.update(q);
                pause(s, level());
                break;
            case AttemptEnd::Alarm:
            case AttemptEnd::Contradiction:
            case AttemptEnd::Unplaceable:
            case AttemptEnd::Header:
                lists_.erase(t.turn);
                if (rep.at_fault.empty()) {  // else charged to who sent it (below); this server is asked again
                    exclude(q.server);
                    s.done = true;  // also where its link is gone meanwhile
                }
                break;
        }
        for (const std::uint64_t peer : rep.at_fault) exclude(peer);
        return rep;
    }
    bool level() const { return !in_.monero_level || in_.monero_level(); }
    // The pause after an end that brought no verdict. It is on the server's clock, so that replies without content end;
    // not an end inside the node while its Monero view is not level.
    void pause(JoinServers::Server& s, bool charge) {
        s.not_before_ms = now_ms() + timeout_ * 1000;
        if (charge) s.clock.spent_ms += timeout_ * 1000;
    }
    void judged(JoinServers::Server& s, std::uint64_t server) {
        s.done = true;
        queue_.judged(server);
    }
    void exclude(std::uint64_t peer) {
        queue_.exclude(peer);
        if (JoinServers::Server* s = servers_.of(peer)) s->done = true;
        lists_.erase(servers_.addr_of(peer));
    }
    // The best chain changes: each list that did not complete is compared with it, with no request. Where rule (4) decides,
    // h_f belongs to the pair of chains, so one that counted less than the old best can count more than the new one: its
    // server is asked again, while its clock lasts. A list that is the best chain itself, further on or further back, is
    // released: one further back (read before the best one's) is a part of the best chain, and its bodies would be read a
    // second time for nothing.
    void take_best(AttemptReport& rep, const std::string& addr) {
        BestChain b;
        b.addr = addr;
        b.L = rep.L;
        b.state = std::move(rep.state);
        b.list = lists_.at(addr).att;
        b.work = *b.state->bound_work();
        b.tip = rep.tip;
        b.fold = b.state->tree->side_fold_at(rep.tip);
        best_ = std::move(b);
        for (auto& [at, l] : lists_) {
            JoinServers::Server* s = servers_.at(at);
            if (l.completed || s == nullptr) continue;
            const bool same = l.att->goes_on_from(*best_->list) || best_->list->goes_on_from(*l.att);
            const bool more = !same && beats_best(*l.att);
            if (more && s->done) {
                s->done = false;
                l.bodies_due = false;  // its headers' turn first
                if (s->links.count(l.pair.server) != 0) queue_.put_back(l.pair);
            } else if (l.bodies_due && !more && (same || l.att->decides())) {
                l.bodies_due = false;
                judged(*s, l.pair.server);
            }
        }
    }
    // The pairs of the lists marked `again`, at the end of the queue, for an attempt after the hand-over.
    void offer_again() {
        for (const auto& [addr, l] : lists_) {
            const JoinServers::Server* s = servers_.at(addr);
            if (!l.again || s == nullptr || s->links.empty()) continue;
            AttemptQueue::Pair p = l.pair;
            p.server = *s->links.begin();  // the link it has now
            p.waits_on.reset();  // held since: the comparison asked it by that alone (asks), the queue would let it wait
            queue_.put_back(p);
        }
    }
    void end_comparison() {
        best_.reset();
        lists_.clear();
        servers_.end();
        known_.clear();
        vote_end_.reset();
    }

    // A completed candidate C against A; the first of the three that can be read decides. Both chains counted from position 1:
    // the whole sums (weigh). A share of both chains that both trees hold: below it the chains are the same, so the
    // difference of the whole sums is the difference of the work above it, and C's sum in the measure of A's tree is A's
    // there and C's work above it. Else rule (4) (weigh). C's tree begins at x0 - 1 and is A's after a switch: it still
    // holds that share, so the replaced chain, offered back, is weighed by the same measure, as long as it stands within the
    // same reach: its own x0 - 1, at its tip of then, not above that share. Else rule (4), and the node can go back once.
    // C's shares up to x1 count by their hash at their window's difficulty alone: S1.3 #9, the only row that ties a share's
    // parent and difficulty to the block that was hashed (receipt_id is of the blob), is not run for them (RowClass::Coinbase),
    // so the node knows that a hash of that difficulty was made, not that it was made for this place in this chain.
    Weighed weigh_completed(const AttemptReport& rep) const {
        const std::shared_ptr<const BoundWork> c = rep.state->bound_work();
        // a chain that came after the attempt's last look at A: its bound work of now, never an empty one
        const std::shared_ptr<const BoundWork> ap = rep.a_profile_read ? rep.a_profile : a()->bound_work();
        const bool whole = c->from_start && ap->from_start;
        if (!whole && rep.common && rep.a_best) {
            const std::optional<U128> at = rep.state->work_at(rep.common->id), top = rep.state->work_at(rep.tip);
            if (at && top) {
                Weighed w;
                w.by = WeighedBy::Fork;
                w.theirs = ::c2pool::xmr::native::u128_add(rep.common->a_work, bound_work_minus(*top, *at));
                w.ours = rep.a_best->cum_work;
                w.takes = fork_choice_prefers(ChainTip{w.theirs, rep.tip}, *rep.a_best);
                return w;
            }
        }
        return weigh(*c, rep.tip, *ap, a()->tip());
    }

    Hash32 own_tip() const { return a() != nullptr ? a()->tip() : Hash32{}; }
    // By how much a chain under other rules counts more than A, by the measure that decides between two chains (its sum in
    // A's tree, else weigh); nullopt: it does not. With no A all its work.
    std::optional<U128> leads_by(const OtherRules& c) const {
        const AdoptedChain* own = a();
        if (own == nullptr) return c.work.from(0);
        const std::optional<ChainTip> best = own->best();
        Weighed w;
        if (c.sum && best) {
            w.theirs = *c.sum;
            w.ours = best->cum_work;
            w.takes = fork_choice_prefers(ChainTip{w.theirs, c.tip}, *best);
        } else {
            w = weigh(c.work, c.tip, *own->bound_work(), own->tip());
        }
        if (!w.takes) return std::nullopt;
        return bound_work_minus(w.theirs, w.ours);
    }
    // A new A stands in place of the one whose best tip was `was` when the two were weighed (switch_). What a chain with a
    // sum counted more than the old one, it counts more than the new one, less the work by which that one won. Where nothing
    // is left it counts no more than A until it is seen again, and stays known.
    void carry_other(const std::optional<ChainTip>& was) {
        if (!other_ || !other_->sum) return;
        const U128 sum = *std::exchange(other_->sum, std::nullopt);
        const std::optional<ChainTip> now = a()->best();
        if (!was || !now) return;
        const U128 par = ::c2pool::xmr::native::u128_add(was->cum_work,
                                                         bound_work_minus(switch_.weighed.theirs, switch_.weighed.ours));
        if (::c2pool::xmr::native::u128_greater(sum, par))
            other_->sum = ::c2pool::xmr::native::u128_add(now->cum_work, bound_work_minus(sum, par));
    }

    bool taken(JoinedState& s) { return !on_take_ || on_take_(s); }
    // False: the chain would become A, and the caller does not take it now (set_on_take).
    bool complete(AttemptReport& rep) {
        if (a() == nullptr) {
            if (!taken(*rep.state)) return false;
            adopted_ = std::move(rep.state);
            switch_.adopted = true;
            end_comparison();  // one that ended with no best chain
            return true;
        }
        switch_.weighed = weigh_completed(rep);
        if (switch_.weighed.takes) {
            if (!taken(*rep.state)) return false;
            switch_.replaced = true;
            switch_.lost = a()->open_placements();  // A's (joined or the full node's own); the caller puts back what it can
            const std::optional<ChainTip> was = rep.a_profile_read ? rep.a_best : a()->best();
            left_ = std::exchange(adopted_, std::move(rep.state));  // the old A is discarded with its store (drop_left)
            own_ = nullptr;
            carry_other(was);
            end_comparison();
            return true;
        }
        known_.insert(rep.tip);  // kept by the tip id of the attempt's L
        switch_.kept = true;
        return true;
    }

    const JoinInputs& in_;
    std::uint64_t timeout_;
    AttemptQueue queue_;
    std::optional<std::set<std::uint64_t>> turns_;  // the servers whose first turn by claim is not spent (attempt_next)
    std::map<std::uint64_t, JoinLink*> links_;
    std::unique_ptr<JoinedState> adopted_;
    std::unique_ptr<JoinedState> left_;  // the one before it (drop_left)
    const AdoptedChain* own_ = nullptr;
    std::set<Hash32> known_;
    std::optional<AttemptQueue::Pair> running_;
    SwitchReport switch_;
    std::function<void(JoinedState&, std::uint64_t)> on_step_;
    std::function<bool(JoinedState&)> on_take_;
    JoinServers servers_;                 // whose chains are compared, and their clocks
    std::map<std::string, List> lists_;   // their header lists, by address
    std::optional<BestChain> best_;       // the best completed chain so far: kept, not A
    std::optional<VoteEnd> vote_end_;
    std::optional<OtherRules> other_;     // the heaviest checked chain under rules the full table has not
};

// ---------------------------------------------------------------------------
// C-1 (0) for FB_RECEIPTS: with a claim view, a relayed receipt the view does
// not judge now is DEFERred (CopyDeferred), no row run.
// ---------------------------------------------------------------------------
inline AdmitResult admit_receipt_from(const AdmitEnv& env, std::uint64_t peer, std::span<const std::uint8_t> body) {
    if (env.claims != nullptr) {
        const Hash32 digest = ::v37::sha256d(std::vector<std::uint8_t>(body.begin(), body.end()));
        if (!env.claims->judge_copy(peer, digest)) {
            AdmitResult r = admit_detail::defer(Missing::CopyDeferred, RowId::None);
            r.digest = digest;
            return r;
        }
    }
    return admit_receipt(env, body, Role::Pending);
}

}  // namespace c2pool::xmr::pathb
