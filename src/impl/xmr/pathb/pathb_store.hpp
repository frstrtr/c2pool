// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/pathb_store.hpp
// Path B, slice S4w-a: the node's own store (node-local records; a different
// layout forks nothing) and its load at a restart.
//
//   Kinds (beside K_BMMR 11, K_BLEAF 12, K_BLHASH 13 of pathb_bin_store.hpp);
//   every value starts u8 schema 1 | u8 kind:
//   14 K_PHEAD     v37s:phead:<chain %010u>
//                  u8 network | u32 chain_id | u8 form | u64 H | b32 block_hash
//                  | u8 len | headline | b32 pool_genesis | b32 pool_id
//                  | b32 genesis_id | u64 H(0) | b32 G | u64 best_pos | b32 best_id
//                  | u64 journal_base | u64 first_pos | u64 root_pos
//                  | u64 base_pos | u64 base_leaf_count | u8 n | n x peak
//                  | S_base[160]
//   15 K_PCARRIER  v37s:pcar:<chain>:<pos %020u>
//                  b32 id | b32 parent | u64 pos | u64 h | u64 d
//                  | u128 cum_work | u64 H | u8 has_state | S_x[160]
//                  | u8 kind (0 none, 1 carrier body, 2 header) | u32 len
//                  | bytes | u16 n | n x (u64 bin | u64 p_own | u8 live)
//   16 K_AR        v37s:ar:<chain>:<h_act %020u>    u16 e | u64 h_act | b32 digest
//   17 K_BWORK     v37s:bwork:<chain>:<h %020u>     u64 h | u128 work
//                  (A's bound work counted below its prune floor)
//   18 K_BLO       v37s:blo:<chain>                 u64 lo
//                  (a joined store: the position x1 + 1 its bound work is
//                  counted from; absent: from the tree's root)
//   19 K_BCLAIM    v37s:bclaim:<chain>:<bin %020u>  u64 bin | b32 at_id | b32 at_digest
//                  (a joined store: a leaf it adopted as a claim, proved
//                  against that at header; 3.7a, E-72)
//   20 K_NCU       v37s:ncu:<chain>                 (no field)
//                  (written by earlier versions: no longer written or read;
//                  deleted where a whole store is cleared)
//   21 K_PSIDE     v37s:pside:<chain>:<id hex>      K_PCARRIER's fields, kind 21
//                  (a placed carrier off the best chain, its body and
//                  placements: written when it is placed as a side carrier
//                  and by an adoption for the adopted tree's side carriers;
//                  a switch moves the abandoned branch's carriers here and
//                  deletes the rows of the new branch; the prune step deletes
//                  the rows below floors.sides and those of the side branches
//                  its re-root drops (forking below floors.sides); reloaded
//                  under their parents at a restart (step 9). A torn row is moved aside to
//                  v37s:psideaside:<chain>:<id hex>, never deleted, never a
//                  load failure; a scan LevelDB cannot read is a Scan fault
//                  (the store moved aside, an empty store in its place).
//                  Disk: one row per side carrier at a position at or above
//                  floors.sides (the lowest of P-51's body floor, the view
//                  horizon base_pos - J_0, --pathb-side-keep and an open join
//                  hold), plus those placed since the last prune step; each
//                  row at most 282 + 17 x 17 + FRAME_CAP = 16,100 bytes at hf
//                  16 (the fixed fields, 1 + R_MAX = 17 placements of 17
//                  bytes, the body at most FRAME_CAP = 15,529). With k side
//                  carriers per position over n = L + 1 - floors.sides
//                  positions: at most k x n x 16,100 bytes. At the defaults
//                  P-51's body floor binds: n >= 4,489 on a mature chain
//                  (k x 72.3 MB), up to about 5,640 on a young chain
//                  (k x 90.8 MB).)
//   22 K_CAUGHT    v37s:caught:<chain>              (no field)
//                  (the store caught up; absent: it has not, a store of an
//                  earlier version included. Written in the batch of the
//                  node's own carrier that extends the first position, in the
//                  batch that ends a catch-up, and in an adoption's batch
//                  when nothing the node received waits to be judged; never
//                  while the best tip is the first position)
//   24 K_BBELOW    v37s:bbelow:<chain>:<bin %020u>   (pathb_bin_store.hpp)
//                  (a joined store: a bin below its first leaf, with the
//                  siblings that prove it against the store's own peaks.
//                  Written in the adoption's batch, in the batch of the claim
//                  that a later fetched bin becomes, and by an adoption for the
//                  bins of the store it replaces (carry_old_bins). Deleted by
//                  a load only where the tree holds that body itself; written
//                  over by a proved body of the same bin)
//   The poison mark v37s:poison:<chain> (one byte): a store write failed.
//   The directory of a store is named by its pool_id and G (store_dir_name).
//
//   One batch per new best-chain position: K_PCARRIER(x), the lane records
//   sealed at x and K_BMMR (BinStore), K_AR if x activates, K_PHEAD. A switch
//   is one batch: K_PCARRIER and K_AR above the fork deleted, the new branch
//   written. A joined store (with its K_BLO, x1 + 1) and the first batch of a
//   pool launched here are written into an empty store (every key of its
//   prefixes deleted in the same batch). A failed write leaves the poison mark
//   (a batch of its own). A
//   retention prune is one batch (prune_batch): the records below first_pos
//   deleted, those below root_pos header records, K_BWORK of the heights
//   whose counted work the prune moved below the floor.
//
//   pathb_load (in order; any fault: the joiner path, but a start may load the
//   store once more at the depth a fault names, LoadResult::depth_max):
//     0. no poison mark;
//     1. K_PHEAD decodes and names the directory's pool_id and G (NoHead only
//        when no key of the store exists; an unreadable K_PHEAD, or one absent
//        beside other keys of the store, is a load failure);
//     2. K_PCARRIER from first_pos to the tip, each linked to the one below;
//        the lane records in their prefix form (the MMR from the store base);
//     3. the anchors: the tip carrier's committed mmr_root == the root over
//        lc(H(tip - 1)) leaves; its receipts_root == the fold of its carried
//        ids with rs_root(S_{tip - 1});
//     4. AR: ascending, at or below the tip, consistent with S_tip (or the
//        joiner seed of a joined store, at or below its root);
//     5. q0 = max(base_pos + 1, tip - J + 1); the anchor tip - J - J_0;
//        phase 1 (positions s2 .. q0 - 1, s2 the first position above the
//        root with H(x) >= f - Fresh, f the P-37 floor at the anchor,
//        max(b0, H(max(anchor, first_pos)) - 2 x (F + Fresh) + 1)): the
//        stored placements of the bins >= f, with their
//        stored p_own and live, each body checked against its stored id,
//        parent link and receipts_root fold; a root that can hold a placement
//        of a bin >= f (root_pos > 0, H(root_pos) + Fresh >= f, the store not
//        an unpruned joined store) or a position in (root_pos, s2) whose row
//        holds one is a Phase1 fault; the store restored with entry_floor f
//        (after phase 2 at most entry_floor_limit(), else a Phase2 fault);
//        the tree restored at root_pos .. q0 - 1 with each stored S, which
//        must be takeable (ratchet_state_takeable; else a State fault there);
//        phase 2 (q0 .. tip): every position placed again
//        as a live node places it (tree, BinStore, rs_step_at, AR), its
//        stored S, d, cum_work, H, live flags, mmr_root and AR row compared
//        (a joined store: the bins at or below H(x0 - 1) + Fresh sealed from
//        the served buckets its lane records hold, as in the join);
//    5a. the tip's S shows no activation position of the own attempt's passed
//        vote below tip + 1 (passed_h_act, the kept and the remembered levels,
//        under the node's own table; else a Passed fault at the tip): that
//        chain went past it without activating. Nothing is written before it;
//        the result names that position and the epoch the chain kept, also
//        where step 5 ends on it (the replay activates, the stored state did
//        not). A node's start (pathb_load_own_chain) then loads once more with
//        the older table and goes on with its chain;
//     6. the lane records at or beyond leaf_count deleted (one batch);
//     7. K_BWORK: each key names its own height (the bound work below the
//        floor; absent: none); K_BLO at least 1 and at most tip + 1, present
//        in a joined store; K_BCLAIM: each key names its own bin;
//     8. K_CAUGHT: present (caught up) or absent (not caught up);
//    8a. K_BBELOW (never a load failure): each row that decodes under its key,
//        with a key for each of its payees, and that the store's own peaks
//        prove, is held again; any other stays on the disk, not in use; that
//        of a bin that the tree holds is deleted;
//     9. K_PSIDE (a failed scan: Scan; no row is a load failure): each row
//        decodes under its key (else moved aside); ascending by position, a
//        row whose parent the tree holds is placed as a side carrier (the
//        tree, the BinStore while its fork is at or above the journal base,
//        the body), its stored d, H, cum_work and S compared; a row that does
//        not place is skipped, and so is a row restored from its values whose
//        S is not takeable.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "impl/xmr/native/contracts/types.hpp"  // U128

#include "pathb_admit.hpp"           // placement_of, CarrierBodies, carrier_frame
#include "pathb_bin_store.hpp"
#include "pathb_fork_choice.hpp"
#include "pathb_kv.hpp"
#include "pathb_pool_identity.hpp"
#include "pathb_ratchet_activation.hpp"
#include "pathb_ratchet_state.hpp"
#include "pathb_relay_wire.hpp"          // read_carrier_header

namespace c2pool::xmr::pathb {

inline constexpr std::uint8_t K_PHEAD = 14;
inline constexpr std::uint8_t K_PCARRIER = 15;
inline constexpr std::uint8_t K_AR = 16;
inline constexpr std::uint8_t K_BWORK = 17;
inline constexpr std::uint8_t K_BLO = 18;
inline constexpr std::uint8_t K_BCLAIM = 19;
inline constexpr std::uint8_t K_NCU = 20;  // a node-local store layout kind of earlier versions, the next after
                                           // K_BCLAIM; no longer written or read
inline constexpr std::uint8_t K_PSIDE = 21;  // a node-local store layout kind, the next after K_NCU; no chain byte,
                                             // digest, frame or verdict reads it
inline constexpr std::uint8_t K_CAUGHT = 22;  // a node-local store layout kind, the next after K_PSIDE; no chain byte,
                                              // digest, frame or verdict reads it

namespace store_detail {
inline constexpr std::array<std::uint8_t, 13> kRecordKinds{K_BMMR, K_BLEAF,  K_BLHASH, K_PHEAD, K_PCARRIER, K_AR,    K_BWORK,
                                                           K_BLO,  K_BCLAIM, K_NCU,    K_PSIDE, K_CAUGHT,   K_BBELOW};
inline constexpr bool kinds_differ() {
    for (std::size_t i = 0; i < kRecordKinds.size(); ++i)
        for (std::size_t j = 0; j < i; ++j)
            if (kRecordKinds[i] == kRecordKinds[j]) return false;
    return true;
}
static_assert(kinds_differ(), "two record kinds have one number");
}  // namespace store_detail

namespace store_keys {
inline std::string phead(std::uint32_t c) { return "v37s:phead:" + lane_keys::chain_fmt(c); }
inline std::string pcarrier_prefix(std::uint32_t c) { return "v37s:pcar:" + lane_keys::chain_fmt(c) + ":"; }
inline std::string pcarrier(std::uint32_t c, std::uint64_t pos) { return pcarrier_prefix(c) + lane_keys::index_fmt(pos); }
inline std::string ar_prefix(std::uint32_t c) { return "v37s:ar:" + lane_keys::chain_fmt(c) + ":"; }
inline std::string ar(std::uint32_t c, std::uint64_t h_act) { return ar_prefix(c) + lane_keys::index_fmt(h_act); }
inline std::string bwork_prefix(std::uint32_t c) { return "v37s:bwork:" + lane_keys::chain_fmt(c) + ":"; }
inline std::string bwork(std::uint32_t c, std::uint64_t h) { return bwork_prefix(c) + lane_keys::index_fmt(h); }
inline std::string blo(std::uint32_t c) { return "v37s:blo:" + lane_keys::chain_fmt(c); }
inline std::string bclaim_prefix(std::uint32_t c) { return "v37s:bclaim:" + lane_keys::chain_fmt(c) + ":"; }
inline std::string bclaim(std::uint32_t c, std::uint64_t bin) { return bclaim_prefix(c) + lane_keys::index_fmt(bin); }
inline std::string ncu(std::uint32_t c) { return "v37s:ncu:" + lane_keys::chain_fmt(c); }
inline std::string pside_prefix(std::uint32_t c) { return "v37s:pside:" + lane_keys::chain_fmt(c) + ":"; }
inline std::string pside(std::uint32_t c, const Hash32& id) { return pside_prefix(c) + pid_detail::hex(id); }
// a torn K_PSIDE row moved aside (kept, never read)
inline std::string pside_aside_prefix(std::uint32_t c) { return "v37s:psideaside:" + lane_keys::chain_fmt(c) + ":"; }
inline std::string caught(std::uint32_t c) { return "v37s:caught:" + lane_keys::chain_fmt(c); }
// The poison mark: a store write failed; the next load is a load failure.
inline std::string poison(std::uint32_t c) { return "v37s:poison:" + lane_keys::chain_fmt(c); }
}  // namespace store_keys

// The directory of a store: <pool_id hex>-<G hex>.
inline std::string store_dir_name(const Hash32& pool_id, const Hash32& rules_g) {
    return pid_detail::hex(pool_id) + "-" + pid_detail::hex(rules_g);
}

// A LaneBatch into a KV batch, committed synced.
inline bool commit_lane_batch(PathbKv& kv, const LaneBatch& b) {
    std::unique_ptr<PathbKvBatch> w = kv.batch();
    if (!w) return false;
    for (const auto& [k, v] : b.ops) {
        if (v)
            w->put(k, *v);
        else
            w->remove(k);
    }
    return w->commit_sync();
}

// ---------------------------------------------------------------------------
// K_PHEAD
// ---------------------------------------------------------------------------
struct StoreHead {
    PoolIdentity identity;            // network, chain_id, form, H, spec, pool_genesis, pool_id
    Hash32 genesis_id{};              // position 0: pool_id
    std::uint64_t h0 = 0;             // H(0) = H + 1 = b0
    Hash32 rules_g{};                 // the compiled G
    std::uint64_t best_pos = 0;
    Hash32 best_id{};
    std::uint64_t journal_base = 0;
    std::uint64_t first_pos = 0;      // the lowest K_PCARRIER held (0; a joined store: x0 - N_rt)
    std::uint64_t root_pos = 0;       // the lowest position with its S (0; a joined store: x0 - 1)
    std::uint64_t base_pos = 0;       // the store base (0; a joined store: its root x0 - 1)
    std::uint64_t base_leaf_count = 0;
    std::vector<Hash32> base_peaks;
    RatchetStateBytes s_base{};

    friend bool operator==(const StoreHead&, const StoreHead&) = default;
};

inline std::string encode_phead(const StoreHead& h) {
    lane_rec::Writer w;
    w.hdr(K_PHEAD);
    w.u8(static_cast<std::uint8_t>(h.identity.network));
    w.u32(h.identity.chain_id);
    w.u8(static_cast<std::uint8_t>(h.identity.form));
    w.u64(h.identity.height);
    w.bytes(h.identity.spec.block_hash);
    w.u8(static_cast<std::uint8_t>(h.identity.spec.headline.size()));
    w.s.append(h.identity.spec.headline);
    w.bytes(h.identity.pool_genesis);
    w.bytes(h.identity.pool_id);
    w.bytes(h.genesis_id);
    w.u64(h.h0);
    w.bytes(h.rules_g);
    w.u64(h.best_pos);
    w.bytes(h.best_id);
    w.u64(h.journal_base);
    w.u64(h.first_pos);
    w.u64(h.root_pos);
    w.u64(h.base_pos);
    w.u64(h.base_leaf_count);
    w.u8(static_cast<std::uint8_t>(h.base_peaks.size()));
    for (const Hash32& p : h.base_peaks) w.bytes(p);
    w.bytes(h.s_base);
    return w.s;
}

inline std::optional<StoreHead> decode_phead(const std::string& v) {
    lane_rec::Reader r(v);
    if (!lane_rec::read_hdr(r, K_PHEAD)) return std::nullopt;
    StoreHead h;
    const std::uint8_t net = r.u8();
    if (net > static_cast<std::uint8_t>(LaneNet::Regtest)) return std::nullopt;
    h.identity.network = static_cast<LaneNet>(net);
    h.identity.chain_id = r.u32();
    const std::uint8_t form = r.u8();
    if (form != static_cast<std::uint8_t>(GenesisForm::Derived) && form != static_cast<std::uint8_t>(GenesisForm::Raw))
        return std::nullopt;
    h.identity.form = static_cast<GenesisForm>(form);
    h.identity.height = r.u64();
    h.identity.spec.block_hash = r.bytes<kHashBytes>();
    const std::uint8_t len = r.u8();
    if (!r.need(len)) return std::nullopt;
    h.identity.spec.headline.assign(v, r.o, len);
    r.o += len;
    if (h.identity.form == GenesisForm::Derived) h.identity.spec.height = h.identity.height;
    h.identity.pool_genesis = r.bytes<kHashBytes>();
    h.identity.pool_id = r.bytes<kHashBytes>();
    h.genesis_id = r.bytes<kHashBytes>();
    h.h0 = r.u64();
    h.rules_g = r.bytes<kHashBytes>();
    h.best_pos = r.u64();
    h.best_id = r.bytes<kHashBytes>();
    h.journal_base = r.u64();
    h.first_pos = r.u64();
    h.root_pos = r.u64();
    h.base_pos = r.u64();
    h.base_leaf_count = r.u64();
    const std::uint8_t np = r.u8();
    if (!r.ok || np != popcount64(h.base_leaf_count) || np > r.remaining() / kHashBytes) return std::nullopt;
    h.base_peaks.resize(np);
    for (Hash32& p : h.base_peaks) p = r.bytes<kHashBytes>();
    h.s_base = r.bytes<rs_layout::kSize>();
    if (!r.done()) return std::nullopt;
    return h;
}

// Does a head name the pool_id and G its directory is named by?
inline bool head_names(const StoreHead& h, const Hash32& dir_pool_id, const Hash32& dir_rules_g) {
    return h.identity.pool_id == dir_pool_id && h.rules_g == dir_rules_g && h.genesis_id == h.identity.pool_id;
}

// K_PHEAD alone, before any load: what a start asks the store of the node's own directory. None: no head, one that does
// not decode, or one that names another pool_id or G than the directory. Nothing else of the store is read: a head says
// where the writer's chain began and how far it was, not that the store loads.
inline std::optional<StoreHead> read_store_head(PathbKv& kv, const Hash32& dir_pool_id, const Hash32& dir_rules_g,
                                                std::uint32_t chain = 0) {
    const KvRead hv = kv.read(store_keys::phead(chain));
    if (hv.status != KvRead::Status::Value) return std::nullopt;
    std::optional<StoreHead> head = decode_phead(hv.value);
    if (head && !head_names(*head, dir_pool_id, dir_rules_g)) return std::nullopt;
    return head;
}

// The starting block's height a store was begun at: position 0 lies one block above it.
inline std::uint64_t head_starting_height(const StoreHead& h) noexcept { return h.h0 == 0 ? 0 : h.h0 - 1; }

// The height of the identity given at a start against the head of the node's own store of that pool. The pool id fixes
// the network, the chain id, the block hash and the headline; the height is the one thing outside it, so it alone is
// compared. "" = the store began there; else the refusal, both heights named. A store at its first position holds no
// share, so it may be the store that is wrong: then the refusal says that it can go, and names its directory.
inline std::string store_height_refusal(const StoreHead& head, const PoolIdentity& id) {
    const std::optional<GenesisPosition> g0 = genesis_position(id);
    if (g0 && head.h0 == g0->height) return {};
    return "genesis: the pool identity given says H=" + std::to_string(id.height) +
           ", but this node's own store of this pool began at H=" + std::to_string(head_starting_height(head)) +
           ": check the height given; the store stays as it is" +
           (head.best_pos == 0 ? ". It is at its first position and holds no share: if the height given is right, move its "
                                 "directory pathb_db/" +
                                         store_dir_name(head.identity.pool_id, head.rules_g) + " away and start again"
                               : std::string());
}

// One line when the same pool is given in the other form than the store was written with (derived, raw): the pool id is
// the same and the start goes on.
inline std::optional<std::string> store_form_line(const StoreHead& head, const PoolIdentity& id) {
    if (head.identity.form == id.form) return std::nullopt;
    const auto name = [](GenesisForm f) { return std::string(f == GenesisForm::Derived ? "derived" : "raw"); };
    return "start: this node's own store of this pool was written with a " + name(head.identity.form) +
           " pool genesis, the one given is " + name(id.form) + ": the pool is the same, the start goes on";
}

// The start's line of a store beside the node's own (`path` its directory, `name` and `ours` the names of the two by
// store_dir_name). It is not opened, the name alone is read. It begins with the pool: a store of this pool with another
// digest of the rules was made by a program that has other pool rules, and the line says so. One of our own name was
// moved aside.
inline std::string other_store_line(const std::string& path, const std::string& name, const std::string& ours) {
    const std::size_t pool = ours.find('-') + 1;
    const bool other_rules =
            name.compare(0, pool, ours, 0, pool) == 0 && name.compare(0, ours.size(), ours) != 0;
    return "store: Path B store at " + path + ": " +
           (other_rules ? "it was made for this pool under other pool rules than this program's, so this node does not go on "
                          "from it: "
                        : "") +
           "not read, never deleted";
}

// ---------------------------------------------------------------------------
// K_PCARRIER
// ---------------------------------------------------------------------------
enum class RecordBody : std::uint8_t { None = 0, Carrier = 1, Header = 2 };

struct StoredPlacement {
    std::uint64_t bin = 0;
    std::uint64_t p_own = 0;
    bool live = false;

    friend bool operator==(const StoredPlacement&, const StoredPlacement&) = default;
};

struct CarrierRecord {
    Hash32 id{};
    Hash32 parent{};
    std::uint64_t pos = 0;
    std::uint64_t h = 0;
    std::uint64_t d = 0;
    ::c2pool::xmr::native::U128 cum_work{};
    std::uint64_t H = 0;
    std::optional<RatchetStateBytes> state;  // S_x (absent for a joined store's prefix headers)
    RecordBody kind = RecordBody::None;
    std::vector<std::uint8_t> bytes;         // the carrier body, or its header
    std::vector<StoredPlacement> placements; // the carried list (canonical order), then the carrier

    friend bool operator==(const CarrierRecord&, const CarrierRecord&) = default;
};

inline std::string encode_carrier_record(const CarrierRecord& c, std::uint8_t record_kind) {
    lane_rec::Writer w;
    w.hdr(record_kind);
    w.bytes(c.id);
    w.bytes(c.parent);
    w.u64(c.pos);
    w.u64(c.h);
    w.u64(c.d);
    w.u64(c.cum_work.lo);
    w.u64(c.cum_work.hi);
    w.u64(c.H);
    w.u8(c.state ? 1 : 0);
    w.bytes(c.state.value_or(RatchetStateBytes{}));
    w.u8(static_cast<std::uint8_t>(c.kind));
    w.u32(static_cast<std::uint32_t>(c.bytes.size()));
    w.s.append(reinterpret_cast<const char*>(c.bytes.data()), c.bytes.size());
    w.u8(static_cast<std::uint8_t>(c.placements.size() & 0xffu));
    w.u8(static_cast<std::uint8_t>(c.placements.size() >> 8));
    for (const StoredPlacement& p : c.placements) {
        w.u64(p.bin);
        w.u64(p.p_own);
        w.u8(p.live ? 1 : 0);
    }
    return w.s;
}

inline std::string encode_pcarrier(const CarrierRecord& c) { return encode_carrier_record(c, K_PCARRIER); }
inline std::string encode_pside(const CarrierRecord& c) { return encode_carrier_record(c, K_PSIDE); }

inline constexpr std::size_t kStoredPlacementBytes = kU64Bytes + kU64Bytes + kU8Bytes;

inline std::optional<CarrierRecord> decode_carrier_record(const std::string& v, std::uint8_t record_kind) {
    lane_rec::Reader r(v);
    if (!lane_rec::read_hdr(r, record_kind)) return std::nullopt;
    CarrierRecord c;
    c.id = r.bytes<kHashBytes>();
    c.parent = r.bytes<kHashBytes>();
    c.pos = r.u64();
    c.h = r.u64();
    c.d = r.u64();
    c.cum_work.lo = r.u64();
    c.cum_work.hi = r.u64();
    c.H = r.u64();
    const std::uint8_t has_state = r.u8();
    const RatchetStateBytes s = r.bytes<rs_layout::kSize>();
    if (has_state > 1) return std::nullopt;
    if (has_state == 1) c.state = s;
    const std::uint8_t kind = r.u8();
    if (kind > static_cast<std::uint8_t>(RecordBody::Header)) return std::nullopt;
    c.kind = static_cast<RecordBody>(kind);
    const std::uint32_t len = r.u32();
    if (!r.need(len)) return std::nullopt;
    c.bytes.assign(v.begin() + static_cast<std::ptrdiff_t>(r.o), v.begin() + static_cast<std::ptrdiff_t>(r.o + len));
    r.o += len;
    const std::uint32_t n_lo = r.u8();
    const std::uint32_t n_hi = r.u8();
    const std::uint32_t n = n_lo | (n_hi << 8);
    if (!r.ok || n > r.remaining() / kStoredPlacementBytes) return std::nullopt;
    c.placements.resize(n);
    for (StoredPlacement& p : c.placements) {
        p.bin = r.u64();
        p.p_own = r.u64();
        const std::uint8_t live = r.u8();
        if (live > 1) return std::nullopt;
        p.live = live == 1;
    }
    if (!r.done()) return std::nullopt;
    return c;
}
inline std::optional<CarrierRecord> decode_pcarrier(const std::string& v) { return decode_carrier_record(v, K_PCARRIER); }
inline std::optional<CarrierRecord> decode_pside(const std::string& v) { return decode_carrier_record(v, K_PSIDE); }

// The carrier body of a record (kind Carrier), its own body's header (kind
// Header); nullopt: none or it does not decode.
inline std::optional<CarrierBodyV3> record_body(const CarrierRecord& c, const LaneParams& p) {
    if (c.kind != RecordBody::Carrier) return std::nullopt;
    CarrierBodyV3 b;
    if (decode_carrier_body_v3(c.bytes.data(), c.bytes.size(),
                               CarrierLimits{receipt_max(UINT8_MAX), p.r_max}, b) != WireError::None)
        return std::nullopt;
    return b;
}

// ---------------------------------------------------------------------------
// K_AR
// ---------------------------------------------------------------------------
inline std::string encode_ar_row(const ActivationRow& a) {
    lane_rec::Writer w;
    w.hdr(K_AR);
    w.u8(static_cast<std::uint8_t>(a.epoch & 0xffu));
    w.u8(static_cast<std::uint8_t>(a.epoch >> 8));
    w.u64(a.h_act);
    w.bytes(a.rules_digest);
    return w.s;
}

inline std::optional<ActivationRow> decode_ar_row(const std::string& v) {
    lane_rec::Reader r(v);
    if (!lane_rec::read_hdr(r, K_AR)) return std::nullopt;
    ActivationRow a;
    const std::uint32_t e_lo = r.u8();
    const std::uint32_t e_hi = r.u8();
    a.epoch = static_cast<std::uint16_t>(e_lo | (e_hi << 8));
    a.h_act = r.u64();
    a.rules_digest = r.bytes<kHashBytes>();
    if (!r.done()) return std::nullopt;
    return a;
}

inline std::string encode_bwork(std::uint64_t h, const ::c2pool::xmr::native::U128& w_) {
    lane_rec::Writer w;
    w.hdr(K_BWORK);
    w.u64(h);
    w.u64(w_.lo);
    w.u64(w_.hi);
    return w.s;
}

inline std::optional<std::pair<std::uint64_t, ::c2pool::xmr::native::U128>> decode_bwork(const std::string& v) {
    lane_rec::Reader r(v);
    if (!lane_rec::read_hdr(r, K_BWORK)) return std::nullopt;
    std::pair<std::uint64_t, ::c2pool::xmr::native::U128> out;
    out.first = r.u64();
    out.second.lo = r.u64();
    out.second.hi = r.u64();
    if (!r.done()) return std::nullopt;
    return out;
}

inline std::string encode_blo(std::uint64_t lo) {
    lane_rec::Writer w;
    w.hdr(K_BLO);
    w.u64(lo);
    return w.s;
}

inline std::optional<std::uint64_t> decode_blo(const std::string& v) {
    lane_rec::Reader r(v);
    if (!lane_rec::read_hdr(r, K_BLO)) return std::nullopt;
    const std::uint64_t lo = r.u64();
    if (!r.done()) return std::nullopt;
    return lo;
}

inline std::string encode_caught() {
    lane_rec::Writer w;
    w.hdr(K_CAUGHT);
    return w.s;
}

inline bool decode_caught(const std::string& v) {
    lane_rec::Reader r(v);
    return lane_rec::read_hdr(r, K_CAUGHT) && r.done();
}

struct BclaimRecord {
    std::uint64_t bin = 0;
    Hash32 at_id{};
    Hash32 at_digest{};
};
inline std::string encode_bclaim(const BclaimRecord& c) {
    lane_rec::Writer w;
    w.hdr(K_BCLAIM);
    w.u64(c.bin);
    w.bytes(c.at_id);
    w.bytes(c.at_digest);
    return w.s;
}

inline std::optional<BclaimRecord> decode_bclaim(const std::string& v) {
    lane_rec::Reader r(v);
    if (!lane_rec::read_hdr(r, K_BCLAIM)) return std::nullopt;
    BclaimRecord c;
    c.bin = r.u64();
    c.at_id = r.bytes<kHashBytes>();
    c.at_digest = r.bytes<kHashBytes>();
    if (!r.done()) return std::nullopt;
    return c;
}

// ---------------------------------------------------------------------------
// Writes
// ---------------------------------------------------------------------------
inline void put_position(LaneBatch& b, std::uint32_t chain, const CarrierRecord& rec,
                         const std::optional<ActivationRow>& ar_row) {
    b.put(store_keys::pcarrier(chain, rec.pos), encode_pcarrier(rec));
    if (ar_row) b.put(store_keys::ar(chain, ar_row->h_act), encode_ar_row(*ar_row));
}

// A switch: K_PCARRIER of fork + 1 .. old_tip and K_AR rows above the fork deleted.
inline void delete_above(LaneBatch& b, std::uint32_t chain, std::uint64_t fork, std::uint64_t old_tip,
                         const ActivationRecord& ar_before) {
    for (std::uint64_t x = fork + 1; x <= old_tip; ++x) b.del(store_keys::pcarrier(chain, x));
    for (const ActivationRow& a : ar_before.rows())
        if (a.h_act > fork) b.del(store_keys::ar(chain, a.h_act));
}

inline void put_head(LaneBatch& b, std::uint32_t chain, const StoreHead& h) { b.put(store_keys::phead(chain), encode_phead(h)); }

// The record of a placed carrier at its position: the tree node's values,
// the body and the placements as the store holds them.
inline CarrierRecord record_of(const CarrierNode& n, const CarrierBodyV3* body, const LaneDelta* delta) {
    CarrierRecord c;
    c.id = n.id;
    c.parent = n.parent;
    c.pos = n.pos;
    c.h = n.h;
    c.d = n.d;
    c.cum_work = n.cum_work;
    c.H = n.H;
    c.state = encode_ratchet_state(n.rs);
    if (body != nullptr) {
        c.kind = RecordBody::Carrier;
        encode_carrier_body_v3(*body, UINT8_MAX, c.bytes);
    }
    if (delta != nullptr)
        for (const Placement& x : delta->placed) c.placements.push_back(StoredPlacement{x.bin, x.p_own, x.live});
    return c;
}

// K_PSIDE of a placed side carrier: its tree node, body and placements (false: the tree or the bodies do not hold it).
inline bool put_side(LaneBatch& b, std::uint32_t chain, const CarrierTree& tree, const BinStore& store,
                     const CarrierBodies& bodies, const Hash32& id) {
    const CarrierNode* n = tree.find(id);
    const CarrierBodyV3* body = bodies.get(id);
    if (n == nullptr || body == nullptr) return false;
    b.put(store_keys::pside(chain, id), encode_pside(record_of(*n, body, store.delta(id))));
    return true;
}

// A switch: the abandoned branch's carriers (`undone`, now side carriers) moved to K_PSIDE; the new branch's carriers
// (`added`, best now) leave K_PSIDE. In the switch's own batch.
inline void side_moves(LaneBatch& b, std::uint32_t chain, const CarrierTree& tree, const BinStore& store,
                       const CarrierBodies& bodies, const std::vector<Hash32>& undone, const std::vector<Hash32>& added) {
    for (const Hash32& id : undone) (void)put_side(b, chain, tree, store, bodies, id);
    for (const Hash32& id : added) b.del(store_keys::pside(chain, id));
}

// K_PSIDE of every carrier the tree holds off its best chain with its body (an adoption's batch).
inline void put_sides(LaneBatch& b, std::uint32_t chain, const CarrierTree& tree, const BinStore& store,
                      const CarrierBodies& bodies) {
    std::set<Hash32> on_best;
    for (const CarrierNode* n = &tree.best(); n != nullptr && on_best.insert(n->id).second; n = tree.find(n->parent)) {
    }
    bodies.for_each_id([&](const Hash32& id) {
        if (on_best.count(id) == 0 && tree.find(id) != nullptr) (void)put_side(b, chain, tree, store, bodies, id);
    });
}

// The head of a store at its best tip (the identity fields kept).
inline void head_at_tip(StoreHead& h, const BinStore& store) {
    h.best_pos = store.tip_pos();
    h.best_id = store.best_tip();
    h.journal_base = store.base_pos();
}

// The first batch of a pool launched here: K_PCARRIER(0) (the genesis node,
// its S), the lane records of position 0, K_PHEAD.
inline LaneBatch genesis_batch(std::uint32_t chain, StoreHead& head, const CarrierTree& tree, const BinStore& store) {
    LaneBatch b;
    store.write_all(b);
    const CarrierNode& g = tree.genesis();
    put_position(b, chain, record_of(g, nullptr, nullptr), std::nullopt);
    head_at_tip(head, store);
    put_head(b, chain, head);
    return b;
}

// The batch of one new best-chain position (place_admitted Extended): its lane
// records (`lane`, filled by switch_best), K_PCARRIER(x), the AR row of x, K_PHEAD.
inline LaneBatch extension_batch(std::uint32_t chain, StoreHead& head, const CarrierTree& tree, const BinStore& store,
                                 const CarrierBodies& bodies, const Hash32& id, LaneBatch lane,
                                 const std::optional<ActivationRow>& row) {
    const CarrierNode* n = tree.find(id);
    if (n != nullptr) put_position(lane, chain, record_of(*n, bodies.get(id), store.delta(id)), row);
    head_at_tip(head, store);
    put_head(lane, chain, head);
    return lane;
}

// The batch of a switch by the journal from old_tip to the store's new best
// tip forking at `fork`: its lane records (`lane`, filled by switch_best),
// K_PCARRIER and K_AR above the fork deleted (AR before the rewind), the new
// branch written (`ar_after`: AR after the replay), K_PHEAD.
inline LaneBatch switch_batch(std::uint32_t chain, StoreHead& head, const CarrierTree& tree, const BinStore& store,
                              const CarrierBodies& bodies, std::uint64_t fork, std::uint64_t old_tip,
                              const ActivationRecord& ar_before, const ActivationRecord& ar_after, LaneBatch lane) {
    delete_above(lane, chain, fork, old_tip, ar_before);
    for (std::uint64_t x = fork + 1; x <= store.tip_pos(); ++x) {
        const std::optional<Hash32> id = store.best_at(x);
        const CarrierNode* n = id ? tree.find(*id) : nullptr;
        if (n == nullptr) continue;
        std::optional<ActivationRow> row;
        for (const ActivationRow& a : ar_after.rows())
            if (a.h_act == x) row = a;
        put_position(lane, chain, record_of(*n, bodies.get(*id), store.delta(*id)), row);
    }
    head_at_tip(head, store);
    put_head(lane, chain, head);
    return lane;
}

// The batch of an adoption (S4wD 3.3; the caller prepends clear_store_batch:
// an EMPTY store, its poison mark deleted with it): the adopted state at its
// tip L. The lane records from the MMR's first leaf on; K_PCARRIER of every
// position the store holds: the claimed prefix [first_pos, root_pos) as
// header records without S (their header bytes from `prefix`, served to later
// joiners), the root (x0 - 1, or position 0 of a young chain) with its S (and
// its header bytes when its body is not held), the span with its bodies and
// placements; every AR row; K_PHEAD
// with the store base: base_pos = the root (x0 - 1; 0 on a young chain): a
// restart replays the positions the session's journal held, from q0 =
// max(root + 1, L - J + 1), its journal base the session's, max(L - J, root);
// base_leaf_count = first_leaf() = lc(H(x0 - 1)) and base_peaks its peaks (0
// and none on a young chain), S_base = S_L. nullopt: a position the store
// names that the tree does not hold.
inline std::optional<LaneBatch> adoption_batch(std::uint32_t chain, StoreHead& head, const CarrierTree& tree,
                                               const BinStore& store, const CarrierBodies& bodies,
                                               const ActivationRecord& ar, std::uint64_t root_pos,
                                               const std::map<std::uint64_t, CarrierHeader>* prefix = nullptr,
                                               const std::set<std::uint64_t>& carried = {}) {
    LaneBatch b;
    store.write_all(b);
    store.write_all_below(b, carried);  // the bins below its first leaf (K_BBELOW)
    // the open-bin placements by carrier (a position below the journal holds no delta)
    std::map<Hash32, std::map<Hash32, StoredPlacement>> open;
    for (const auto& [bin, xs] : store.placements_by_bin())
        for (const Placement& x : xs) open[x.carrier][x.id] = StoredPlacement{x.bin, x.p_own, x.live};
    const std::uint64_t first = store.first_record_pos();
    for (std::uint64_t x = first; x <= store.tip_pos(); ++x) {
        const std::optional<Hash32> id = store.best_at(x);
        const CarrierNode* n = id ? tree.find(*id) : nullptr;
        if (n == nullptr) return std::nullopt;
        CarrierRecord c = record_of(*n, bodies.get(*id), store.delta(*id));
        const CarrierBodyV3* body = bodies.get(*id);
        if (x > root_pos && store.delta(*id) == nullptr && body != nullptr) {
            // a placement of a bin sealed at the tip: {0, 0, false} (a restart ingests the open bins only)
            const auto oc = open.find(*id);
            const auto sp = [&](const ReceiptBodyV3& r) {
                if (oc != open.end())
                    if (const auto it = oc->second.find(receipt_id(r)); it != oc->second.end()) return it->second;
                return StoredPlacement{};
            };
            c.placements.clear();
            for (const ReceiptBodyV3& r : body->carried) c.placements.push_back(sp(r));
            c.placements.push_back(sp(body->own));
        }
        if (x < root_pos) {  // a claimed prefix header: no S, no body
            c.state.reset();
            c.kind = RecordBody::None;
            c.bytes.clear();
            c.placements.clear();
        }
        if (x <= root_pos && body == nullptr && prefix != nullptr)  // the claimed prefix's header kept (served)
            if (const auto it = prefix->find(x); it != prefix->end() && receipt_id(it->second.own) == c.id)
                if (const std::optional<std::vector<std::uint8_t>> hb = header_bytes(it->second)) {
                    c.kind = RecordBody::Header;
                    c.bytes = *hb;
                }
        if (x > first)
            if (const std::optional<Hash32> below = store.best_at(x - 1)) c.parent = *below;
        put_position(b, chain, c, std::nullopt);
    }
    for (const ActivationRow& a : ar.rows()) b.put(store_keys::ar(chain, a.h_act), encode_ar_row(a));
    head_at_tip(head, store);
    head.first_pos = first;
    head.root_pos = root_pos;
    head.base_pos = root_pos;
    head.base_leaf_count = store.first_leaf();
    head.base_peaks.clear();
    if (store.first_leaf() > 0) {
        const std::optional<std::vector<Hash32>> pk = store.best_mmr().prefix_peaks(store.first_leaf());
        if (!pk) return std::nullopt;
        head.base_peaks = *pk;
    }
    const CarrierNode* tip = tree.find(store.best_tip());
    if (tip == nullptr) return std::nullopt;
    head.s_base = encode_ratchet_state(tip->rs);
    put_head(b, chain, head);
    return b;
}

// The batch of a retention prune at the store's best tip (the node's prune
// step): K_PCARRIER below `first` deleted; the records of
// [max(first, root_pos), root) rewritten as header records (no S, no body,
// no placements; the header bytes from the body, else from `prefix`; the
// parent from the record below); the records from `root` up unchanged;
// K_PHEAD with first_pos = first, root_pos = root and base_pos at least
// root; K_BWORK of each height in `below` (A's bound work below
// the floor, at those heights). K_BMMR, K_BLHASH, K_BLEAF and K_AR
// untouched. `head`: the store's
// head (its first_pos and root_pos the current ones; the floors never move
// back). nullopt: first above root, root above the tip, or a position the
// store or the tree does not hold.
inline std::optional<LaneBatch> prune_batch(std::uint32_t chain, StoreHead& head, const CarrierTree& tree,
                                            const BinStore& store, const CarrierBodies& bodies, std::uint64_t first,
                                            std::uint64_t root,
                                            const std::map<std::uint64_t, CarrierHeader>* prefix = nullptr,
                                            const std::map<std::uint64_t, ::c2pool::xmr::native::U128>* below = nullptr) {
    first = std::max(first, head.first_pos);
    root = std::max(root, head.root_pos);
    if (first > root || root > store.tip_pos()) return std::nullopt;
    LaneBatch b;
    for (std::uint64_t x = head.first_pos; x < first; ++x) b.del(store_keys::pcarrier(chain, x));
    for (std::uint64_t x = std::max(first, head.root_pos); x < root; ++x) {
        const std::optional<Hash32> id = store.best_at(x);
        const CarrierNode* n = id ? tree.find(*id) : nullptr;
        if (n == nullptr) return std::nullopt;
        CarrierRecord c = record_of(*n, nullptr, nullptr);
        c.state.reset();
        std::optional<std::vector<std::uint8_t>> hb;
        if (const CarrierBodyV3* body = bodies.get(*id)) {
            hb = header_bytes(header_of(*body));
        } else if (prefix != nullptr) {
            if (const auto it = prefix->find(x); it != prefix->end() && receipt_id(it->second.own) == *id)
                hb = header_bytes(it->second);
        }
        if (hb) {
            c.kind = RecordBody::Header;
            c.bytes = *hb;
        }
        if (x > store.first_record_pos())
            if (const std::optional<Hash32> below = store.best_at(x - 1)) c.parent = *below;
        put_position(b, chain, c, std::nullopt);
    }
    head_at_tip(head, store);
    head.first_pos = first;
    head.root_pos = root;
    head.base_pos = std::max(head.base_pos, root);
    put_head(b, chain, head);
    if (below != nullptr)
        for (const auto& [h, w] : *below) b.put(store_keys::bwork(chain, h), encode_bwork(h, w));
    return b;
}

// The key prefixes of a store (its records, its lane records, its poison mark).
inline std::vector<std::string> store_prefixes(std::uint32_t chain) {
    return {store_keys::phead(chain),        store_keys::pcarrier_prefix(chain), store_keys::ar_prefix(chain),
            lane_keys::bmmr(chain),          lane_keys::blhash_prefix(chain),    lane_keys::bleaf_prefix(chain),
            store_keys::bwork_prefix(chain), store_keys::blo(chain),            store_keys::bclaim_prefix(chain),
            store_keys::ncu(chain),          store_keys::poison(chain),          store_keys::pside_prefix(chain),
            store_keys::caught(chain),       lane_keys::bbelow_prefix(chain)};
}

// The prune's K_PSIDE part at floors.sides: the rows at positions below `sides_floor`, and the rows of the carriers the
// step's re-root dropped (`gone`: side branches forking below the floor), deleted; false: the scan failed.
inline bool side_prune_batch(PathbKv& kv, std::uint32_t chain, std::uint64_t sides_floor, const std::set<Hash32>& gone,
                             LaneBatch& b) {
    const std::string prefix = store_keys::pside_prefix(chain);
    return kv.for_each_prefix(prefix, [&](const std::string& k, const std::string& v) {
        const std::optional<CarrierRecord> c = decode_pside(v);
        if (c && k == store_keys::pside(chain, c->id) && (c->pos < sides_floor || gone.count(c->id) != 0)) b.del(k);
        return true;
    });
}

// An adoption (the first completed join, or a replacement by rule (4)) and the
// first batch of a pool launched here write into an empty store: every key of
// the store's prefixes deleted first, but for the K_BBELOW rows of the bins in
// `carried` (carry_old_bins: `rows`).
inline bool clear_store_batch(PathbKv& kv, std::uint32_t chain, LaneBatch& b, const std::set<std::uint64_t>& carried = {}) {
    const std::string below = lane_keys::bbelow_prefix(chain);
    for (const std::string& prefix : store_prefixes(chain)) {
        if (!kv.for_each_prefix(prefix, [&](const std::string& k, const std::string&) {
                const std::optional<std::uint64_t> bin = prefix == below ? lane_keys::index_of(k, below) : std::nullopt;
                if (!bin || carried.count(*bin) == 0) b.del(k);
                return true;
            }))
            return false;
    }
    return true;
}

// The old bins that an adoption keeps: what the store it writes into holds of the pool's past, and no other node may. No
// body there (K_BLEAF, or K_BBELOW of an earlier join) whose bin lies below the adopted store's first leaf is deleted. One
// that this store's peaks prove goes into it. Its siblings: a node that the adopted store's own bins show, else the row's
// own, else one of the old store's tree (over its leaves, K_BLHASH). One that they do not prove is of another chain, or
// the siblings between are held by neither store: its row is on the disk too, and every load tries it again.
// read_old_bins only reads. write_old_bins writes the rows, before the store is cleared, in batches of about `batch_bytes`:
// a whole node's bodies of a long time are more than one batch should hold. A row that the old store proves by other
// siblings is the adoption batch's to write, with the change of chain or not at all. So a stop before that batch leaves the
// old store as it was, beside rows that its next load judges as any.
// The rows are read whether or not that store could be loaded.
struct CarriedBins {
    bool read = true;               // false: the old store could not be read to its end; nothing of it may be cleared
    bool written = true;            // false: that, or a batch failed
    std::set<std::uint64_t> bins;   // held by the adopted store now
    std::set<std::uint64_t> rows;   // whose row on the disk is right once write_old_bins is done: the clearing batch spares it
    std::set<std::uint64_t> write;  // of the held ones, those whose row write_old_bins writes
    std::map<std::uint64_t, SealedBin> apart;  // not proved, without a row so far: written as the old store shows them
    std::uint64_t left = 0;         // not proved: on the disk, not in use
    std::uint64_t bytes = 0;        // of the rows, with their keys, that are written again: these, or by the adoption batch
};
inline CarriedBins read_old_bins(PathbKv& kv, std::uint32_t chain, BinStore& store) {
    CarriedBins out;
    const std::uint64_t lc0 = store.first_leaf();
    if (lc0 == 0) return out;  // the adopted store has every bin from the pool's first
    std::optional<BinMmr> old;
    {
        const std::string prefix = lane_keys::blhash_prefix(chain);
        std::uint64_t first = 0;
        std::vector<Hash32> leaves;
        out.read = kv.for_each_prefix(prefix, [&](const std::string& k, const std::string& v) {
            const std::optional<std::uint64_t> i = lane_keys::index_of(k, prefix);
            const std::optional<Hash32> leaf = decode_blhash(v);
            if (!i || !leaf || (!leaves.empty() && *i != first + leaves.size())) return false;  // the run ends
            if (leaves.empty()) first = *i;
            leaves.push_back(*leaf);
            return true;
        });
        if (first == 0) {
            old.emplace();
        } else if (const KvRead h = kv.read(store_keys::phead(chain)); h.status == KvRead::Status::Value) {
            if (const std::optional<StoreHead> head = decode_phead(h.value); head && head->base_leaf_count == first)
                old = BinMmr::from_peaks(first, head->base_peaks);
        }
        if (old)
            for (const Hash32& leaf : leaves) old->append(leaf);
    }
    const auto shown = store.below_nodes();
    const auto begins = [](const std::vector<Hash32>& a, const std::vector<Hash32>& b) {  // b begins with a
        return a.size() <= b.size() && std::equal(a.begin(), a.end(), b.begin());
    };
    const auto size = [&](std::uint64_t bin, const SealedBin& sb) {
        return lane_keys::bbelow(chain, bin).size() + encode_bbelow(sb).size();
    };
    // One body of leaf i; `is_below`: it has a row, with siblings.
    const auto take = [&](SealedBin sb, std::uint64_t i, bool is_below) {
        const std::uint64_t bin = store.b0() + i;
        if (store.below(bin) != nullptr) return;  // the join brought it: the adoption batch writes it
        const std::vector<Hash32> own = sb.path;
        sb.path = store.siblings_known(shown, i, own, old ? &*old : nullptr);
        const bool stands = is_below && begins(sb.path, own);
        const bool other = is_below && !stands && !begins(own, sb.path);  // the old store proves its row by other siblings
        if (refs_cover_rows(sb.bucket.rows, sb.refs) && store.adopt_below(std::move(sb))) {
            out.bins.insert(bin);
            if (stands) {
                out.rows.insert(bin);
                return;
            }
            out.bytes += size(bin, *store.below(bin));
            if (other) return;
            out.rows.insert(bin);
            out.write.insert(bin);
            return;
        }
        ++out.left;
        out.rows.insert(bin);
        if (is_below) return;
        sb.path = store.siblings_known({}, i, {}, old ? &*old : nullptr);
        out.bytes += size(bin, sb);
        out.apart.emplace(bin, std::move(sb));
    };
    const std::string leaves = lane_keys::bleaf_prefix(chain), below = lane_keys::bbelow_prefix(chain);
    out.read = out.read && kv.for_each_prefix(leaves, [&](const std::string& k, const std::string& v) {
        const std::optional<std::uint64_t> i = lane_keys::index_of(k, leaves);
        if (!i || *i >= lc0) return true;
        if (std::optional<SealedBin> sb = decode_bleaf(v, *i, store.b0())) take(std::move(*sb), *i, false);
        return true;
    });
    out.read = out.read && kv.for_each_prefix(below, [&](const std::string& k, const std::string& v) {
        const std::optional<std::uint64_t> bin = lane_keys::index_of(k, below);
        if (!bin || !store.below_first_leaf(*bin)) return true;
        const auto a = out.apart.find(*bin);
        if (std::optional<SealedBin> sb = decode_bbelow(v, *bin)) {
            if (a != out.apart.end()) {  // left by an adoption that stopped: it can have siblings that the old tree has not
                --out.left;
                out.bytes -= size(*bin, a->second);
                out.apart.erase(a);
                out.rows.erase(*bin);  // take enters it again where the row stays
            }
            take(std::move(*sb), *bin - store.b0(), true);
        } else if (store.below(*bin) == nullptr && a == out.apart.end()) {  // torn: it stays as it is
            ++out.left;
            out.rows.insert(*bin);
        }
        return true;
    });
    out.written = out.read;
    return out;
}
inline void write_old_bins(PathbKv& kv, std::uint32_t chain, const BinStore& store, CarriedBins& old, std::uint64_t batch_bytes) {
    LaneBatch b;
    std::uint64_t bytes = 0;
    const auto flush = [&] {
        if (!b.ops.empty() && !commit_lane_batch(kv, b)) old.written = false;
        b = LaneBatch{};
        bytes = 0;
    };
    const auto put = [&](std::uint64_t bin, const SealedBin& sb) {
        b.put(lane_keys::bbelow(chain, bin), encode_bbelow(sb));
        bytes += b.ops.back().second->size();
        if (bytes >= batch_bytes) flush();
    };
    for (const std::uint64_t bin : old.write)
        if (old.written) put(bin, *store.below(bin));
    for (const auto& [bin, sb] : old.apart)
        if (old.written) put(bin, sb);
    if (old.written) flush();
}
inline CarriedBins carry_old_bins(PathbKv& kv, std::uint32_t chain, BinStore& store, std::uint64_t batch_bytes) {
    CarriedBins old = read_old_bins(kv, chain, store);
    write_old_bins(kv, chain, store, old, batch_bytes);
    return old;
}

// The batch of the poison mark (a store write failed).
inline LaneBatch poison_batch(std::uint32_t chain) {
    LaneBatch b;
    b.put(store_keys::poison(chain), std::string(1, '\x01'));
    return b;
}

// ---------------------------------------------------------------------------
// pathb_load
// ---------------------------------------------------------------------------
enum class StoreFault : std::uint8_t {
    None,
    NoHead,
    BadHead,
    Identity,   // K_PHEAD names another pool_id or G than its directory
    Records,    // a K_PCARRIER missing, torn, or not linked to the one below
    Lane,       // the lane records (load_lane_prefix)
    Anchor,     // the tip's committed mmr_root
    Fold,       // the tip's receipts_root fold
    Ar,         // AR inconsistent
    Phase1,     // a stored body below q0 fails its id, link or fold check
    Phase2,     // a replayed position differs from its record
    Scan,       // the KV scan failed
    Poisoned,   // the store's poison mark: a write failed before the last stop
    Work,       // a K_BWORK / K_BCLAIM record torn, not under its key or (K_BCLAIM) out of range; a K_BLO torn, out of
                // range, or absent (joined); a K_CAUGHT torn
    State,      // a restored position's S is not a state a node takes there (ratchet_state_takeable): refused
    Passed,     // the chain went past the activation position of the own attempt's passed vote without activating
};

struct LoadInputs {
    LaneParams p = kRuledLaneParams;
    RatchetParams rp = kRuledRatchetParams;
    EpochTable T;
    std::uint64_t journal_depth = 0;  // P-01
    std::uint32_t chain = 0;
};

struct LoadedState {
    StoreHead head;
    CarrierTree tree;
    BinStore store;
    ActivationRecord ar;
    CarrierBodies bodies;
    std::uint64_t q0 = 0;
    std::uint64_t phase1_from = 0;
    std::map<Hash32, XmrKeyRef> refs;  // the key references the restored placements and buckets hold, by identity
    std::map<std::uint64_t, CarrierHeader> prefix_headers;  // a joined store's claimed prefix headers, by position
    std::map<std::uint64_t, ::c2pool::xmr::native::U128> bound_below;  // K_BWORK: bound work below the floor, by height
    std::uint64_t bound_lo = 0;  // K_BLO: a joined store's x1 + 1 (0: count from the tree's root)
    std::map<std::uint64_t, BclaimRecord> claimed;  // K_BCLAIM: a joined store's adopted (claimed) leaves, by bin
    bool caught_up = false;                         // K_CAUGHT: the store caught up (absent: it has not)
    std::uint64_t below_apart = 0;                  // K_BBELOW: rows not proved: left on the disk, not held
    std::size_t side_loaded = 0;   // K_PSIDE: side carriers placed again
    std::size_t side_skipped = 0;  // K_PSIDE: rows that did not place (parent not held, a check failed)
    std::size_t side_aside = 0;    // K_PSIDE: torn rows moved aside
};

// LoadResult::check of a Phase1 fault at the tree root.
inline constexpr std::uint8_t kPhase1Root = 1;

struct LoadResult {
    StoreFault fault = StoreFault::None;
    std::uint64_t at = 0;    // the position a Records / Phase1 / Phase2 / State / Passed fault names
    // the check of that position that failed; of Phase1: 1 (kPhase1Root) the tree root can hold a placement of a bin
    // >= f, 2 a row below s2 holds one, 3 the body, its id or its parent link, 4 the receipts_root fold, 5 the number
    // of stored placements
    std::uint8_t check = 0;
    // set with kPhase1Root only: the largest journal depth at which this store's tree root passes that check (every
    // smaller depth passes it too); none: no depth does. The store is as it was: that check comes before every write
    // of the load
    std::optional<std::uint64_t> depth_max;
    // The chain went past the activation position of the own table's passed vote without its rules: that position and
    // the epoch the chain kept.
    struct PastVote {
        std::uint64_t h_act = 0;
        std::uint16_t epoch = 0;
    };
    std::optional<PastVote> past_vote;
    std::optional<LoadedState> state;
};

namespace store_detail {

inline bool scan(PathbKv& kv, const std::string& prefix, LaneKv& out) {
    return kv.for_each_prefix(prefix, [&](const std::string& k, const std::string& v) {
        out[k] = v;
        return true;
    });
}

// The bins below a joined store's first leaf (K_BBELOW), and their keys: no peer is asked for a key alone. A row whose own
// siblings do not prove it is tried again with the nodes that the held ones show, and written anew if they do. One that
// stays without a proof is not held and not deleted: no other node may have that body (below_apart). Only the row of a bin
// whose body the tree itself holds goes, a second copy; where that write fails the next start judges it again.
inline void load_below(PathbKv& kv, std::uint32_t chain, LoadedState& st) {
    const std::string prefix = lane_keys::bbelow_prefix(chain);
    BinStore& store = st.store;
    const auto hold = [&](SealedBin& sb) {
        const std::uint64_t bin = sb.bucket.bin_lo;
        if (!store.adopt_below(std::move(sb))) return false;
        for (const XmrKeyRef& ref : store.below(bin)->refs) st.refs[key_ref_identity(ref)] = ref;
        return true;
    };
    const LaneView at_tip = store.view_at(store.best_tip());
    LaneBatch b;
    std::vector<SealedBin> apart;
    (void)kv.for_each_prefix(prefix, [&](const std::string& k, const std::string& v) {
        const std::optional<std::uint64_t> bin = lane_keys::index_of(k, prefix);
        if (bin && !store.below_first_leaf(*bin) && at_tip.bucket(*bin) != nullptr) {
            b.del(k);
            return true;
        }
        std::optional<SealedBin> sb = bin ? decode_bbelow(v, *bin) : std::nullopt;
        if (!sb) ++st.below_apart;
        else if (!hold(*sb)) apart.push_back(std::move(*sb));
        return true;
    });
    const auto shown = store.below_nodes();
    for (SealedBin& sb : apart) {
        const std::uint64_t bin = sb.bucket.bin_lo;
        if (store.below_first_leaf(bin)) sb.path = store.siblings_known(shown, bin - store.b0(), sb.path);
        if (hold(sb)) store.write_below(b, bin);
        else ++st.below_apart;
    }
    if (!b.ops.empty()) (void)commit_lane_batch(kv, b);
}

inline Placement placement_from(const ReceiptBodyV3& r, const StoredPlacement& sp, std::uint64_t q, const Hash32& carrier) {
    Placement x = admit_detail::placement_of(r, receipt_id(r), sp.bin, sp.p_own);
    x.q = q;
    x.live = sp.live;
    x.carrier = carrier;
    return x;
}

}  // namespace store_detail

// Step 9: the K_PSIDE rows; false: the scan failed. A row that does not decode under its key is moved aside (kept
// under the aside prefix); the others, ascending by position, are placed as side carriers under parents the tree
// holds, their stored d, H, cum_work and S compared, the marks set and the body kept:
//   - a row with its placements: placed as place_admitted places one (the tree; the BinStore add / ingest / seal
//     while its fork is at or above the journal base); the tree only otherwise, or when the BinStore cannot place it
//     again, as a running node holds a side carrier once BinStore::prune dropped its delta;
//   - a row without them (written once its delta had left the BinStore): restored in the tree from its values.
// A row that does not place, or would become the best tip, is skipped (its partial placement undone); so is a row
// without placements whose S is not takeable (ratchet_state_takeable): the state is refused, the load goes on.
inline bool load_side_carriers(PathbKv& kv, std::uint32_t chain, const LaneParams& p, const RatchetParams& rp,
                               LoadedState& st) {
    std::vector<std::pair<std::string, std::string>> rows;
    if (!kv.for_each_prefix(store_keys::pside_prefix(chain), [&rows](const std::string& k, const std::string& v) {
            rows.emplace_back(k, v);
            return true;
        }))
        return false;
    LaneBatch aside;
    std::vector<CarrierRecord> recs;
    const std::string prefix = store_keys::pside_prefix(chain);
    for (const auto& [k, v] : rows) {
        std::optional<CarrierRecord> c = decode_pside(v);
        if (!c || k != store_keys::pside(chain, c->id) || !c->state) {
            aside.put(store_keys::pside_aside_prefix(chain) + k.substr(prefix.size()), v);
            aside.del(k);
            ++st.side_aside;
            continue;
        }
        recs.push_back(std::move(*c));
    }
    if (!aside.ops.empty()) (void)commit_lane_batch(kv, aside);
    std::stable_sort(recs.begin(), recs.end(), [](const CarrierRecord& a, const CarrierRecord& b) { return a.pos < b.pos; });
    CarrierTree& tree = st.tree;
    BinStore& store = st.store;
    for (const CarrierRecord& c : recs) {
        const std::optional<CarrierBodyV3> b = record_body(c, p);
        const bool placed_list = b && c.placements.size() == b->carried.size() + 1;
        if (tree.find(c.id) != nullptr || tree.find(c.parent) == nullptr || !b || receipt_id(b->own) != c.id ||
            b->own.side.tip != c.parent || !(placed_list || c.placements.empty())) {
            ++st.side_skipped;
            continue;
        }
        bool in_store = false;
        bool ok = true;
        if (placed_list) {
            std::vector<CarriedPlacement> cp;
            std::vector<Placement> sp;
            for (std::size_t k = 0; k < b->carried.size(); ++k) {
                const ReceiptBodyV3& r = b->carried[k];
                cp.push_back(CarriedPlacement{receipt_id(r), r.side.t_origin, r.side.ballot, c.placements[k].live});
                sp.push_back(admit_detail::placement_of(r, receipt_id(r), c.placements[k].bin, c.placements[k].p_own));
            }
            sp.push_back(admit_detail::placement_of(b->own, c.id, c.placements.back().bin, c.placements.back().p_own));
            ok = tree.place(CarrierAnnounce{c.id, c.parent, c.h, b->own.side.receipts_root, b->own.side.ballot}, cp)
                         .verdict == PlaceVerdict::Placed;
            // the BinStore only for a fork at or above its journal base (a switch by the journal can reach it; the
            // restored store holds every entry its seals read)
            const LaneView pv = store.view_at(c.parent);
            const bool in_journal = pv.ok() && pv.fork_pos() >= store.base_pos();
            const AddVerdict av = ok && in_journal ? store.add_carrier(c.id, c.parent, c.h) : AddVerdict::Deep;
            in_store = av == AddVerdict::Added;
            for (std::size_t i = 0; in_store && i < sp.size(); ++i) {
                const std::optional<Ingest> ig = store.ingest(c.id, sp[i]);
                in_store = ig.has_value() && *ig == Ingest::Accepted;
            }
            if (in_store) {
                const LaneDelta* d = store.delta(c.id);
                in_store = d != nullptr && d->placed.size() == c.placements.size();
                for (std::size_t k = 0; in_store && k < d->placed.size(); ++k)
                    in_store = d->placed[k].live == c.placements[k].live;
                in_store = in_store && store.seal(c.id).has_value();
            }
            if (av == AddVerdict::Added && !in_store) (void)store.drop_side(c.id);  // the tree only
        } else {
            CarrierTree::RestoredNode rn;
            rn.id = c.id;
            rn.parent = c.parent;
            rn.pos = c.pos;
            rn.h = c.h;
            rn.H = c.H;
            rn.d = c.d;
            rn.cum_work = c.cum_work;
            rn.receipts_root = b->own.side.receipts_root;
            rn.ballot = b->own.side.ballot;
            rn.rs = decode_ratchet_state(*c.state);
            if (!ratchet_state_takeable(rn.rs, StateAt{rp, p.r_max, c.pos})) {
                ++st.side_skipped;
                continue;
            }
            ok = tree.restore_side(rn);
        }
        const CarrierNode* n = ok ? tree.find(c.id) : nullptr;
        ok = ok && n != nullptr && n->d == c.d && n->H == c.H && n->cum_work == c.cum_work &&
             encode_ratchet_state(n->rs) == *c.state;
        if (ok) {
            tree.mark_verified(c.id);
            tree.mark_bodies(c.id);
            ok = tree.best().id == store.best_tip();
        }
        if (!ok) {
            if (in_store) (void)store.drop_side(c.id);
            if (tree.find(c.id) != nullptr) {
                tree.unmark(c.id);
                tree.drop(c.id);
            }
            ++st.side_skipped;
            continue;
        }
        st.bodies.put(c.id, *b);
        for (const ReceiptBodyV3& r : b->carried) {
            st.refs[key_ref_identity(r.payee)] = r.payee;
            if (r.owner) st.refs[key_ref_identity(*r.owner)] = *r.owner;
        }
        st.refs[key_ref_identity(b->own.payee)] = b->own.payee;
        if (b->own.owner) st.refs[key_ref_identity(*b->own.owner)] = *b->own.owner;
        ++st.side_loaded;
    }
    return true;
}

// The phase-1 start: the first position x >= lo with H(x) > floor_h.
inline std::uint64_t first_above(const std::vector<std::uint64_t>& records, std::uint64_t first_pos, std::uint64_t lo,
                                 std::uint64_t floor_h) {
    std::uint64_t x = std::max(lo, first_pos);
    while (x - first_pos < records.size() && records[x - first_pos] <= floor_h) ++x;
    return x;
}

// The store of directory `dir_pool_id` / `dir_rules_g` at a restart.
inline LoadResult pathb_load(PathbKv& kv, const Hash32& dir_pool_id, const Hash32& dir_rules_g, const LoadInputs& in) {
    LoadResult out;
    const auto fail = [&out](StoreFault f, std::uint64_t at = 0, std::uint8_t check = 0) {
        out.fault = f;
        out.at = at;
        out.check = check;
        out.state.reset();
        return std::move(out);
    };
    const LaneParams& p = in.p;
    // 0. the poison mark
    {
        const KvRead pm = kv.read(store_keys::poison(in.chain));
        if (pm.status == KvRead::Status::Value) return fail(StoreFault::Poisoned);
        if (pm.status == KvRead::Status::Error) return fail(StoreFault::Scan);
    }
    // 1. K_PHEAD: absent in an empty store only; unreadable, or absent beside other keys of the store: a load failure
    const KvRead hv = kv.read(store_keys::phead(in.chain));
    if (hv.status == KvRead::Status::Error) return fail(StoreFault::BadHead);
    if (hv.status == KvRead::Status::Absent) {
        bool any = false;
        for (const std::string& prefix : store_prefixes(in.chain))
            if (!kv.for_each_prefix(prefix, [&any](const std::string&, const std::string&) {
                    any = true;
                    return false;
                }))
                return fail(StoreFault::Scan);
        return fail(any ? StoreFault::BadHead : StoreFault::NoHead);
    }
    const std::optional<StoreHead> head = decode_phead(hv.value);
    if (!head) return fail(StoreFault::BadHead);
    if (!head_names(*head, dir_pool_id, dir_rules_g)) return fail(StoreFault::Identity);
    const StoreHead& H = *head;
    const std::uint64_t tip = H.best_pos;
    if (tip < H.root_pos || H.root_pos < H.first_pos || H.base_pos < H.root_pos || H.base_pos > tip)
        return fail(StoreFault::BadHead);

    // 2. K_PCARRIER first_pos .. tip
    std::vector<CarrierRecord> recs;  // grows with the records read (a head naming more ends at the first missing one)
    for (std::uint64_t x = H.first_pos; x <= tip; ++x) {
        const KvRead v = kv.read(store_keys::pcarrier(in.chain, x));
        if (v.status != KvRead::Status::Value) return fail(StoreFault::Records, x);
        std::optional<CarrierRecord> c = decode_pcarrier(v.value);
        if (!c || c->pos != x) return fail(StoreFault::Records, x);
        if (x > H.first_pos && c->parent != recs.back().id) return fail(StoreFault::Records, x);
        if (x >= H.root_pos && !c->state) return fail(StoreFault::Records, x);
        recs.push_back(std::move(*c));
    }
    if (recs.back().id != H.best_id) return fail(StoreFault::Records, tip);
    if (H.first_pos == 0 && (recs[0].id != H.genesis_id || recs[0].H != H.h0)) return fail(StoreFault::Records, 0);
    std::vector<std::uint64_t> records;
    std::vector<Hash32> ids;
    for (const CarrierRecord& c : recs) {
        records.push_back(c.H);
        ids.push_back(c.id);
    }
    const auto rec_at = [&](std::uint64_t x) -> const CarrierRecord& { return recs[x - H.first_pos]; };
    LaneKv lane;
    const KvRead bm = kv.read(lane_keys::bmmr(in.chain));
    if (bm.status != KvRead::Status::Value || !store_detail::scan(kv, lane_keys::blhash_prefix(in.chain), lane)
        || !store_detail::scan(kv, lane_keys::bleaf_prefix(in.chain), lane))
        return fail(StoreFault::Scan);
    lane[lane_keys::bmmr(in.chain)] = bm.value;
    LaneLoad ll = load_lane_prefix(lane, in.chain, H.h0, p.open_bins, H.best_id, tip, records.back(), H.base_leaf_count,
                                   H.base_peaks);
    if (ll.fault != LoadFault::None) return fail(StoreFault::Lane);

    // 3. the anchors at the tip
    if (tip > H.root_pos) {
        const std::optional<CarrierBodyV3> tb = record_body(rec_at(tip), p);
        if (!tb || receipt_id(tb->own) != H.best_id) return fail(StoreFault::Records, tip);
        const std::uint64_t lc_parent = bin_leaf_count(rec_at(tip - 1).H, H.h0, p.open_bins);
        const std::optional<Hash32> root = ll.mmr.prefix_root(lc_parent);
        if (!root || *root != tb->own.side.mmr_root) return fail(StoreFault::Anchor);
        std::vector<Hash32> carried;
        for (const ReceiptBodyV3& r : tb->carried) carried.push_back(receipt_id(r));
        const RatchetState s_parent = decode_ratchet_state(*rec_at(tip - 1).state);
        if (check_carried_fold(tb->own.side.receipts_root, carried, s_parent) != FoldVerdict::Match)
            return fail(StoreFault::Fold);
    }

    // 4. AR
    std::vector<ActivationRow> rows;
    {
        LaneKv arkv;
        if (!store_detail::scan(kv, store_keys::ar_prefix(in.chain), arkv)) return fail(StoreFault::Scan);
        for (const auto& [k, v] : arkv) {
            const std::optional<ActivationRow> a = decode_ar_row(v);
            if (!a || k != store_keys::ar(in.chain, a->h_act) || a->h_act > tip) return fail(StoreFault::Ar);
            rows.push_back(*a);
        }
    }
    const RatchetState s_tip = decode_ratchet_state(*recs.back().state);
    // a joined store (its MMR from c_x0's prefix, base_leaf_count > 0) holds the joiner seed as its first AR row; a
    // young-chain adoption (root at position 0) and a pool launched here, pruned or not, hold the genesis AR
    const bool joined = H.root_pos > 0 && H.base_leaf_count > 0;
    const std::uint64_t q0 = std::max(H.base_pos + 1, tip + 1 > in.journal_depth ? tip + 1 - in.journal_depth : 0);
    ActivationRecord ar;
    std::size_t ri = 0;
    if (joined) {
        // the joiner seed (S_{p0 - 1}.epoch_cur, p0 - 1, S_{p0 - 1}.rules_cur): p0 - 1 = the root, or below it once
        // the store is pruned
        if (rows.empty() || rows[0].h_act > H.root_pos) return fail(StoreFault::Ar);
        RatchetState s_seed = decode_ratchet_state(*rec_at(H.root_pos).state);
        if (rows[0].h_act == H.root_pos) {
            if (rows[0] != ActivationRow{s_seed.epoch_cur, H.root_pos, s_seed.rules_cur}) return fail(StoreFault::Ar);
        } else {
            s_seed.epoch_cur = rows[0].epoch;
            s_seed.rules_cur = rows[0].rules_digest;
        }
        ar.seed_joiner(s_seed, rows[0].h_act + 1);
        ri = 1;
    }
    std::vector<ActivationRow> replay_rows;
    for (; ri < rows.size(); ++ri) {
        if (rows[ri].h_act >= q0) {
            replay_rows.push_back(rows[ri]);
            continue;
        }
        if (!ar.append(rows[ri])) return fail(StoreFault::Ar);
    }
    {
        // the last row (all of them) against S_tip
        const ActivationRow* last = replay_rows.empty() ? (ar.rows().empty() ? nullptr : &ar.rows().back())
                                                        : &replay_rows.back();
        if (last == nullptr ? s_tip.epoch_cur != 0
                            : (last->epoch != s_tip.epoch_cur || last->rules_digest != s_tip.rules_cur))
            return fail(StoreFault::Ar);
    }

    // 5. phase 1: positions below q0 (the placements of the bins at or above the P-37 floor f at the anchor
    // tip - J - J_0)
    const std::uint64_t root = q0 - 1;
    const std::uint64_t H_root = rec_at(root).H;
    // the floor f and its inverse depth_max read the same values: 2 x (F + Fresh), J_0, the records from first_pos up
    const std::uint64_t span2 = 2 * (p.open_bins + p.fresh_max);
    const std::uint64_t j0 = journal_j0(p, kSealDepth);
    const std::uint64_t f = [&] {
        const std::uint64_t back = in.journal_depth > UINT64_MAX - j0 ? UINT64_MAX : in.journal_depth + j0;
        const std::uint64_t at = tip > back ? tip - back : 0;
        const std::uint64_t a = rec_at(std::max(at, H.first_pos)).H;
        return std::max(H.h0, (a > span2 ? a - span2 : 0) + 1);
    }();
    // The largest J whose floor lies above every bin the tree root can hold (H(root_pos) + Fresh < f): its anchor
    // tip - J - J_0 is x_min, the lowest position from first_pos up with H(x) >= H(root_pos) + Fresh + 2 x (F + Fresh)
    // (tip + 1 where no record has it). None: x_min above tip - J_0.
    const auto depth_max = [&]() -> std::optional<std::uint64_t> {
        const std::uint64_t x_min =
                first_above(records, H.first_pos, H.first_pos, rec_at(H.root_pos).H + p.fresh_max + span2 - 1);
        if (tip < j0 || x_min > tip - j0) return std::nullopt;
        return tip - j0 - x_min;
    };
    // s2: the first position above the tree root with H(x) >= f - Fresh
    const std::uint64_t s2 = f > p.fresh_max ? first_above(records, H.first_pos, H.root_pos + 1, f - p.fresh_max - 1)
                                             : std::max(H.root_pos + 1, H.first_pos);
    // the tree root (and the positions below it) may hold a placement of a bin >= f that phase 1 does not place
    // (an unpruned joined store: its positions below x0 hold no placements)
    const bool joined_unpruned = joined && rows[0].h_act == H.root_pos;
    if (H.root_pos > 0 && !joined_unpruned && rec_at(H.root_pos).H + p.fresh_max >= f) {
        out.depth_max = depth_max();
        return fail(StoreFault::Phase1, H.root_pos, kPhase1Root);
    }
    std::vector<Placement> placements;
    CarrierBodies bodies;
    for (std::uint64_t x = std::max(H.root_pos, H.first_pos); x <= root; ++x) {
        const CarrierRecord& c = rec_at(x);
        const std::optional<CarrierBodyV3> b = record_body(c, p);
        if (b) bodies.put(c.id, *b);
        if (x < s2) {
            // a position in (root_pos, s2) holds no stored placement of a bin >= f
            if (x > H.root_pos)
                for (const StoredPlacement& sp : c.placements)
                    if (sp.bin >= f) return fail(StoreFault::Phase1, x, 2);
            continue;
        }
        // x > root_pos: its body, its id, its parent link and its receipts_root fold over S_{x-1}
        if (!b || receipt_id(b->own) != c.id || b->own.side.tip != c.parent) return fail(StoreFault::Phase1, x, 3);
        std::vector<Hash32> carried;
        for (const ReceiptBodyV3& r : b->carried) carried.push_back(receipt_id(r));
        if (check_carried_fold(b->own.side.receipts_root, carried, decode_ratchet_state(*rec_at(x - 1).state))
            != FoldVerdict::Match)
            return fail(StoreFault::Phase1, x, 4);
        if (c.placements.size() != b->carried.size() + 1) return fail(StoreFault::Phase1, x, 5);
        // the placements of the bins at or above the P-37 floor
        const auto held = [&](const StoredPlacement& sp) { return sp.bin >= f; };
        for (std::size_t k = 0; k < b->carried.size(); ++k)
            if (held(c.placements[k])) placements.push_back(store_detail::placement_from(b->carried[k], c.placements[k], x, c.id));
        if (held(c.placements.back())) placements.push_back(store_detail::placement_from(b->own, c.placements.back(), x, c.id));
    }
    // the store at the root
    BinStore::RestoredStart rs;
    rs.b0 = H.h0;
    rs.first_pos = H.first_pos;
    rs.ids.assign(ids.begin(), ids.begin() + static_cast<std::ptrdiff_t>(root - H.first_pos + 1));
    rs.records.assign(records.begin(), records.begin() + static_cast<std::ptrdiff_t>(root - H.first_pos + 1));
    rs.root_h = rec_at(root).h;
    rs.lc0 = H.base_leaf_count;
    rs.peaks0 = H.base_peaks;
    const std::uint64_t lc_root = bin_leaf_count(H_root, H.h0, p.open_bins);
    if (lc_root < H.base_leaf_count) return fail(StoreFault::Lane);
    for (std::uint64_t i = H.base_leaf_count; i < lc_root; ++i) {
        SealedBin sb;
        if (ll.bodies[i]) {
            sb = *ll.bodies[i];
        } else {
            sb.bucket.bin_lo = sb.bucket.bin_hi = H.h0 + i;
            sb.leaf = *ll.mmr.leaf(i);
            sb.held = false;
        }
        rs.sealed.push_back(std::move(sb));
    }
    rs.placements = std::move(placements);
    rs.entry_floor = f;
    // the join's adopt bound H(x0 - 1) + Fresh (base_leaf_count = lc(H(x0 - 1)) > 0, pruned or not) and its served
    // buckets above the replay's root (sealed from them, as in the join)
    std::optional<std::uint64_t> adopt_bound;
    if (joined) adopt_bound = H.base_leaf_count + H.h0 + p.open_bins - 1 + p.fresh_max;
    if (joined) {
        rs.adopt_bound = adopt_bound;
        for (std::uint64_t i = lc_root; i < ll.bodies.size(); ++i)
            if (ll.bodies[i] && H.h0 + i <= *rs.adopt_bound) rs.served.push_back(*ll.bodies[i]);
    }
    std::optional<BinStore> store = BinStore::restored(p, in.journal_depth, std::move(rs), in.chain);
    if (!store) return fail(StoreFault::Lane);
    // the tree at the root
    std::vector<CarrierTree::RestoredNode> nodes;
    std::vector<RetargetEntry> inherited;
    for (std::uint64_t x = H.first_pos; x <= root; ++x) {
        const CarrierRecord& c = rec_at(x);
        if (x < H.root_pos) {
            continue;
        }
        CarrierTree::RestoredNode n;
        n.id = c.id;
        n.parent = c.parent;
        n.pos = c.pos;
        n.h = c.h;
        n.H = c.H;
        n.d = c.d;
        n.cum_work = c.cum_work;
        n.rs = decode_ratchet_state(*c.state);
        if (!ratchet_state_takeable(n.rs, StateAt{in.rp, p.r_max, x})) return fail(StoreFault::State, x);
        if (const CarrierBodyV3* b = bodies.get(c.id)) {
            n.receipts_root = b->own.side.receipts_root;
            n.ballot = b->own.side.ballot;
        }
        for (const ActivationRow& a : ar.rows())
            if (a.h_act == x && !(joined && a.h_act == H.root_pos)) n.activation = a;
        nodes.push_back(n);
    }
    if (H.root_pos > H.first_pos) {
        // the retarget entries of the N_rt positions through the root (position 0 is never in a window)
        const std::uint64_t lo = H.root_pos + 1 > p.retarget_span ? H.root_pos + 1 - p.retarget_span : 0;
        for (std::uint64_t x = std::max({lo, H.first_pos, std::uint64_t{1}}); x <= H.root_pos; ++x)
            inherited.push_back(RetargetEntry{rec_at(x).d, rec_at(x).H});
    }
    // an unpruned joined store (its joiner seed row at the root): the claimed prefix [first_pos, root_pos - 1] as the
    // joined tree's nodes below the root (claims)
    std::vector<CarrierTree::PreNode> pre_nodes;
    if (joined && rows[0].h_act == H.root_pos)
        for (std::uint64_t x = H.first_pos; x < H.root_pos; ++x) {
            const CarrierRecord& c = rec_at(x);
            pre_nodes.push_back(CarrierTree::PreNode{c.id, c.pos, c.h, c.H, c.d});
        }
    std::optional<CarrierTree> tree = CarrierTree::restored(p, nodes, in.T, inherited, in.rp, pre_nodes);
    if (!tree) return fail(StoreFault::Records, root);

    // 6. phase 2: q0 .. tip placed again
    std::size_t rj = 0;
    for (std::uint64_t x = q0; x <= tip; ++x) {
        const CarrierRecord& c = rec_at(x);
        const std::optional<CarrierBodyV3> b = record_body(c, p);
        if (!b || receipt_id(b->own) != c.id || b->own.side.tip != c.parent || c.placements.size() != b->carried.size() + 1)
            return fail(StoreFault::Phase2, x, 1);
        std::vector<CarriedPlacement> cp;
        std::vector<Placement> sp;
        for (std::size_t k = 0; k < b->carried.size(); ++k) {
            const ReceiptBodyV3& r = b->carried[k];
            cp.push_back(CarriedPlacement{receipt_id(r), r.side.t_origin, r.side.ballot, c.placements[k].live});
            sp.push_back(admit_detail::placement_of(r, receipt_id(r), c.placements[k].bin, c.placements[k].p_own));
        }
        sp.push_back(admit_detail::placement_of(b->own, c.id, c.placements.back().bin, c.placements.back().p_own));
        const PlaceOutcome po =
                tree->place(CarrierAnnounce{c.id, c.parent, c.h, b->own.side.receipts_root, b->own.side.ballot}, cp);
        if (po.verdict != PlaceVerdict::Placed) return fail(StoreFault::Phase2, x, 2);
        if (store->add_carrier(c.id, c.parent, c.h) != AddVerdict::Added) return fail(StoreFault::Phase2, x, 3);
        for (const Placement& pl : sp) {
            const std::optional<Ingest> ig = store->ingest(c.id, pl);
            if (!ig || *ig != Ingest::Accepted) return fail(StoreFault::Phase2, x, 4);
        }
        const LaneDelta* d = store->delta(c.id);
        for (std::size_t k = 0; d != nullptr && k < d->placed.size(); ++k)
            if (d->placed[k].live != c.placements[k].live) return fail(StoreFault::Phase2, x, 5);
        if (!store->seal(c.id)) return fail(StoreFault::Phase2, x, 6);
        if (store->switch_best(c.id) != SwitchVerdict::Switched) return fail(StoreFault::Phase2, x, 7);
        tree->mark_verified(c.id);
        tree->mark_bodies(c.id);
        const CarrierNode* n = tree->find(c.id);
        if (n == nullptr || n->d != c.d || n->H != c.H || !(n->cum_work == c.cum_work) || !c.state
            || encode_ratchet_state(n->rs) != *c.state || tree->best().id != c.id) {
            // the replay took the rules of a passed vote here, the stored chain kept its epoch
            if (n != nullptr && n->activation && c.state) {
                const std::uint16_t kept = decode_ratchet_state(*c.state).epoch_cur;
                const Deployment* d = own_attempt(in.T, n->activation->epoch);
                if (d != nullptr && d->kind == kKindVote && std::uint32_t{kept} + 1 == n->activation->epoch
                    && n->activation->h_act == x)
                    out.past_vote = LoadResult::PastVote{x, kept};
            }
            return fail(StoreFault::Phase2, x, 8);
        }
        const LaneView pv = store->view_at(c.parent);
        if (!pv.ok() || pv.mmr_root_at(pv.pos()) != b->own.side.mmr_root) return fail(StoreFault::Phase2, x, 9);
        if (n->activation) {
            if (rj >= replay_rows.size() || replay_rows[rj] != *n->activation || !ar.append(*n->activation))
                return fail(StoreFault::Phase2, x, 10);
            ++rj;
        }
        bodies.put(c.id, *b);
    }
    if (rj != replay_rows.size()) return fail(StoreFault::Ar);
    if (store->head().root != ll.head.root || store->best_tip() != H.best_id) return fail(StoreFault::Phase2, tip);
    // the floor at the replayed tip: at most the P-37 limit (equal: the same anchor)
    if (store->entry_floor() > store->entry_floor_limit()) return fail(StoreFault::Phase2, tip);
    // 5a. a chain that went past an activation position of the own table's passed vote without activating: not
    // resumed under this table
    if (const std::optional<std::uint64_t> y = passed_h_act(in.rp, tree->best().rs, tip + 1, in.T)) {
        out.past_vote = LoadResult::PastVote{*y, tree->best().rs.epoch_cur};
        return fail(StoreFault::Passed, tip);
    }
    // the lane records at or beyond leaf_count (3.4 step 2): deleted
    if (!ll.cleanup.ops.empty() && !commit_lane_batch(kv, ll.cleanup)) return fail(StoreFault::Lane);

    std::map<Hash32, XmrKeyRef> refs;
    const auto learn = [&refs](const ReceiptBodyV3& r) {
        refs[key_ref_identity(r.payee)] = r.payee;
        if (r.owner) refs[key_ref_identity(*r.owner)] = *r.owner;
    };
    for (std::uint64_t x = s2; x <= tip; ++x)
        if (const CarrierBodyV3* b = bodies.get(rec_at(x).id)) {
            learn(b->own);
            for (const ReceiptBodyV3& r : b->carried) learn(r);
        }
    for (const std::optional<SealedBin>& sb : ll.bodies)
        if (sb)
            for (const XmrKeyRef& ref : sb->refs) refs[key_ref_identity(ref)] = ref;
    LoadedState st{H, std::move(*tree), std::move(*store), std::move(ar), std::move(bodies), q0, s2, std::move(refs), {}, {}, 0, {}};
    // a joined store's claimed prefix headers (header records at or below the root)
    for (std::uint64_t x = H.first_pos; x <= std::min(H.root_pos, tip); ++x) {
        const CarrierRecord& c = rec_at(x);
        if (c.kind != RecordBody::Header) continue;
        BlobReader r(c.bytes.data(), c.bytes.size());
        CarrierHeader h;
        if (read_carrier_header(r, p.r_max, h) != WireError::None || r.remaining() != 0 || receipt_id(h.own) != c.id)
            return fail(StoreFault::Records, x);
        st.prefix_headers[x] = std::move(h);
    }
    // 7. K_BWORK
    {
        LaneKv bw;
        if (!store_detail::scan(kv, store_keys::bwork_prefix(in.chain), bw)) return fail(StoreFault::Scan);
        for (const auto& [k, v] : bw) {
            const auto e = decode_bwork(v);
            if (!e || k != store_keys::bwork(in.chain, e->first)) return fail(StoreFault::Work);
            st.bound_below[e->first] = e->second;
        }
        const KvRead lo = kv.read(store_keys::blo(in.chain));
        if (lo.status == KvRead::Status::Error) return fail(StoreFault::Scan);
        if (lo.status == KvRead::Status::Value) {
            const std::optional<std::uint64_t> v = decode_blo(lo.value);
            if (!v || *v == 0 || *v > tip + 1) return fail(StoreFault::Work);
            st.bound_lo = *v;
        } else if (joined) {
            return fail(StoreFault::Work);  // a joined store holds its K_BLO (its adoption batch writes it)
        }
        LaneKv bc;
        if (!store_detail::scan(kv, store_keys::bclaim_prefix(in.chain), bc)) return fail(StoreFault::Scan);
        for (const auto& [k, v] : bc) {
            const std::optional<BclaimRecord> c = decode_bclaim(v);
            if (!c || k != store_keys::bclaim(in.chain, c->bin)) return fail(StoreFault::Work);
            // a sealed leaf at the tip; in a joined store below its MMR's first leaf or at or below the adopt bound
            const std::uint64_t lc_tip = bin_leaf_count(rec_at(tip).H, H.h0, p.open_bins);
            if (c->bin < H.h0 || c->bin - H.h0 >= lc_tip) return fail(StoreFault::Work);
            if (joined && c->bin - H.h0 >= H.base_leaf_count && c->bin > *adopt_bound) return fail(StoreFault::Work);
            st.claimed[c->bin] = *c;
        }
    }
    // 8. K_CAUGHT
    {
        const KvRead cu = kv.read(store_keys::caught(in.chain));
        if (cu.status == KvRead::Status::Error) return fail(StoreFault::Scan);
        // a torn mark reads as no mark: the chain beside it is whole, the node waits for a peer as a store without it
        st.caught_up = cu.status == KvRead::Status::Value && decode_caught(cu.value);
    }
    // 8a. K_BBELOW
    store_detail::load_below(kv, in.chain, st);
    // 9. K_PSIDE (a scan LevelDB cannot read: Scan; no row is a load failure)
    if (!load_side_carriers(kv, in.chain, p, in.rp, st)) return fail(StoreFault::Scan);
    out.state.emplace(std::move(st));
    out.fault = StoreFault::None;
    return out;
}

// The load at a node's start. A store whose chain went past the activation position of the own table's passed vote
// without its rules is loaded once more, with the older table: the node goes on with its chain, and the result still
// names the position and the epoch. Any other fault stands, and so does a fault of the second load.
inline LoadResult pathb_load_own_chain(PathbKv& kv, const Hash32& dir_pool_id, const Hash32& dir_rules_g,
                                       const LoadInputs& in) {
    LoadResult first = pathb_load(kv, dir_pool_id, dir_rules_g, in);
    if (!first.past_vote) return first;
    LoadInputs older = in;
    older.T = older_table(in.T, first.past_vote->epoch);
    LoadResult second = pathb_load(kv, dir_pool_id, dir_rules_g, older);
    second.past_vote = first.past_vote;
    return second;
}

}  // namespace c2pool::xmr::pathb
