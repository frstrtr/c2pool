// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/test/v37_xmr_pathb_store_kat.cpp
// The node's own store (pathb_store.hpp, BinStore::restored, load_lane_prefix):
//   (1) codecs: K_PHEAD, K_PCARRIER, K_AR round trip; refusals;
//   (2) one batch per position: genesis + every extension one commit, each
//       with K_PCARRIER(x) and K_PHEAD; a switch by the journal is one batch
//       (K_PCARRIER and K_AR above the fork deleted, the new branch written);
//   (3) load: a node reloaded from its store has the lane state of the live
//       node (tip, S, d, cum_work, AR, MMR head, window_root, mmr_root, every
//       open-bin entry list with q and p_own) at J 64 and at J_0 = 1,152, and
//       stays equal after both place the same next carriers (the phase-1
//       placements reproduce the next seals); a store younger than J reloads;
//   (4) the prefix load: a store whose leaves below its base are gone loads
//       from the base's peaks (the full form fails LeafHash); a joined-shape
//       store (first_pos, root_pos, base_pos, its AR seed) reloads with the
//       live node's window and roots; one position after the base reloads;
//       F-5: a joined store (its base at lc(H(x0 - 1)) and its peaks)
//       restarted at tip == base_pos reloads with no re-join, live-equal,
//       first_leaf() = lc(H(x0 - 1)) (V-F5a, a bin sealed at L_j and not);
//       a leaf it holds replaced: Anchor at tip == base_pos (V-F5b);
//   (5) phase 1 checks every stored body below q0 (id, parent, fold): a
//       corrupted body is a load failure; so is a broken parent link;
//   (6) a write failure poisons the node and leaves the poison mark (the
//       next load fails; the last committed batch is whole under it); a torn
//       K_PCARRIER, a stale K_AR row above the tip, an anchor mismatch, a
//       placement of a bin sealed in phase 2, a phase-1 parent link: load
//       failure (the joiner path);
//   (9) the head: K_PHEAD absent in an empty store only (NoHead); absent
//       beside other keys, or unreadable: a load failure; a head naming more
//       positions than the store holds: Records (no allocation from the head);
//       the lane records beyond leaf_count deleted at load; the head read
//       alone, as a start looks at it, and its starting block's height
//       against the one given;
//   (7) the directory: K_PHEAD naming another pool_id or G is a load failure;
//       another pool or G has its own directory name; the start's line names
//       a store of this pool under other rules (0.1 % for the author) and
//       says why it is not read; an adoption clears every key of the old
//       store;
//  (14) K_BBELOW: the bins below a joined store's first leaf: the row, the load
//       (a bad row is left out and deleted, never a load failure), a store
//       without them, and what an adoption keeps of the store it replaces;
//   (8) the LevelDB archive: the same store written through it, reopened,
//       loads to the live state;
//  (8b) a store LevelDB cannot read: its load and an adoption's clear batch
//       fail; moved aside once to <dir>.corrupt-<unix s>, an empty store in
//       its place takes the adoption and loads; no second move, no poison;
//  (10) a pruned store (prune_batch): records below first_pos deleted, header
//       records to root_pos, the root's record whole; K_BLHASH, K_BLEAF and
//       K_AR untouched; a store launched here and a joined store (its AR seed
//       below the pruned root) reload live-equal from the root;
//  (11) K_PSIDE: a torn row (truncated, or under another id's key) moved
//       aside with its bytes, never a load failure; a corrupted table file of
//       K_PSIDE rows: a load failure, the store moved aside (8b);
//  (13) a store whose chain went past the activation position of a vote the
//       node's table lists, without activating (built by a release without the
//       attempt): Passed at the tip, nothing written; it loads under the table
//       it was built with, with its tip below that position, and once S shows
//       that window no more; inside q0 .. tip the replayed S differs: Phase2
//       there;
//  (12) the restart's P-37 floor f (max(b0, H(max(L - J - J_0, first_pos)) -
//       2 x (F + Fresh) + 1)): the store loads the placements of the bins >= f
//       from s2 (the first position above the root with H >= f - Fresh) and
//       sets entry_floor() = f = entry_floor_limit(); a Closure carrier on f
//       in [root - J_0, root): bound and placed as at the never-restarted
//       twin, the same window and canonical coinbase, no BAN; side branches
//       forking at R - J_0 and R - 1 (R = L - J), their carriers carrying
//       receipts (the deepest fresh receipt included): on the fork and on the
//       sealed side carrier accepted and BANned as at the twin, the same
//       windows, mmr_root and canonical coinbases; R - J_0 - 1 outside the
//       view horizon; side carriers forking at R - J_0 and R - 1 written as
//       K_PSIDE rows: in the tree only after the restart, a carrier on them
//       DEFERs, never BAN; a carrier whose
//       window reads a bin below f: DEFER MissingEntries (node-internal),
//       never BAN, again on re-evaluation; receipts on tips below the root:
//       the twin's verdicts; a root with H(root) + Fresh >= f, a missing body
//       at s2, a placement of a bin >= f below s2: Phase1; a side branch
//       forking below the root: no pending bin, the twin's roots (at a
//       joined store with an adopt bound: pending); each Phase1 place names
//       its own check, only the tree root's a depth; that depth against every
//       depth tried; none where the root leaves no depth; a pending
//       bin of a store without an adopt bound: DEFER MissingEntries, no
//       fetch; an unpruned joined store: loads, live-equal; root_pos() after
//       a fall: max(store base, L - J); floors across restarts; J = 2 x J_0;
//       a pool launched here: floor b0; restored() refusals; a store from
//       genesis through drop_records_below, a tip fall by switch_best and a
//       switch below base_pos(): root_pos() = first_record_pos() <=
//       base_pos() - J_0, base_pos() never lower.
// ---------------------------------------------------------------------------
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <optional>
#include <set>
#include <unistd.h>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "c2pool/v37/xmr/pathb/pathb_launch.hpp"
#include "c2pool/v37/xmr/pathb/xmr_pathb_store.hpp"
#include "impl/xmr/pathb/pathb_store.hpp"
#include "pathb_kat_admit.hpp"
#include "pathb_kat_store.hpp"

using namespace pathb_kat;
namespace pb = ::c2pool::xmr::pathb;

namespace {

pb::LoadInputs inputs(const KatNode& n, std::uint64_t J) {
    pb::LoadInputs in;
    in.T = n.T;
    in.journal_depth = J;
    return in;
}

// A KatNode with the loaded state.
struct Reloaded {
    std::optional<KatNode> n;
    pb::LoadResult r;
};

// The siblings of leaf i at the tree's own leaf count, the lowest first.
std::vector<pb::Hash32> siblings_of(const pb::BinMmr& m, std::uint64_t i) {
    std::vector<pb::Hash32> out;
    const std::optional<pb::MmrProof> pr = m.prefix_proof(i, m.leaf_count());
    if (pr)
        for (const auto& sib : pr->path) out.push_back(sib.first);
    return out;
}
std::size_t rows_under(const MemoryKv& kv, const std::string& prefix) {
    std::size_t n = 0;
    for (auto it = kv.data.lower_bound(prefix); it != kv.data.end() && it->first.compare(0, prefix.size(), prefix) == 0; ++it) ++n;
    return n;
}

// The store loaded under rp and T.
Reloaded reload_under(const KatNet& net, MemoryKv& kv, std::uint64_t J, const pb::RatchetParams& rp, const pb::EpochTable& T) {
    Reloaded out;
    pb::LoadInputs in;
    in.rp = rp;
    in.T = T;
    in.journal_depth = J;
    out.r = pb::pathb_load(kv, net.pool_id, net.rules_g, in);
    if (out.r.fault != pb::StoreFault::None || !out.r.state) return out;
    out.n.emplace(net, J, rp, T);
    out.n->tree = std::move(out.r.state->tree);
    out.n->store = std::move(out.r.state->store);
    out.n->ar = std::move(out.r.state->ar);
    out.n->bodies = std::move(out.r.state->bodies);
    out.n->spy();
    return out;
}

// The store loaded under the ruled parameters and the net's table (no attempt).
Reloaded reload(const KatNet& net, MemoryKv& kv, std::uint64_t J) {
    return reload_under(net, kv, J, pb::kRuledRatchetParams, kat_table(net));
}

const char* fault_name(pb::StoreFault f) {
    switch (f) {
        case pb::StoreFault::None: return "None";
        case pb::StoreFault::NoHead: return "NoHead";
        case pb::StoreFault::BadHead: return "BadHead";
        case pb::StoreFault::Identity: return "Identity";
        case pb::StoreFault::Records: return "Records";
        case pb::StoreFault::Lane: return "Lane";
        case pb::StoreFault::Anchor: return "Anchor";
        case pb::StoreFault::Fold: return "Fold";
        case pb::StoreFault::Ar: return "Ar";
        case pb::StoreFault::Phase1: return "Phase1";
        case pb::StoreFault::Phase2: return "Phase2";
        case pb::StoreFault::Scan: return "Scan";
        case pb::StoreFault::Poisoned: return "Poisoned";
        case pb::StoreFault::Work: return "Work";
        case pb::StoreFault::State: return "State";
        case pb::StoreFault::Passed: return "Passed";
    }
    return "?";
}

std::string why(const pb::LoadResult& r) {
    return std::string(fault_name(r.fault)) + " at " + std::to_string(r.at) + " check " + std::to_string(r.check);
}

// ---------------------------------------------------------------------------
void codecs() {
    const KatNet net;
    pb::StoreHead h = kat_head(net);
    h.best_pos = 77;
    h.best_id = seq32(0x44);
    h.journal_base = 13;
    h.first_pos = 2;
    h.root_pos = 3;
    h.base_pos = 9;
    h.base_leaf_count = 5;
    h.base_peaks = {seq32(1), seq32(2)};
    h.identity.form = pb::GenesisForm::Derived;
    h.identity.spec.headline = "a headline";
    h.identity.spec.height = h.identity.height;
    h.identity.spec.block_hash = seq32(0x10);
    for (std::size_t i = 0; i < h.s_base.size(); ++i) h.s_base[i] = static_cast<std::uint8_t>(i);
    const std::optional<pb::StoreHead> d = pb::decode_phead(pb::encode_phead(h));
    check(d && *d == h, "(1) K_PHEAD round trip");
    pb::StoreHead bad = h;
    bad.base_peaks.pop_back();
    check(!pb::decode_phead(pb::encode_phead(bad)), "(1) K_PHEAD with n_peaks != popcount(base_leaf_count) refused");
    std::string tr = pb::encode_phead(h);
    tr.push_back('x');
    check(!pb::decode_phead(tr), "(1) K_PHEAD with a trailing byte refused");

    pb::CarrierRecord c;
    c.id = seq32(0x20);
    c.parent = seq32(0x21);
    c.pos = 12;
    c.h = 3000200;
    c.d = 18180;
    c.cum_work = ::c2pool::xmr::native::U128{12345, 6};
    c.H = 3000201;
    c.state = pb::RatchetStateBytes{};
    c.kind = pb::RecordBody::Carrier;
    c.bytes = {1, 2, 3, 4};
    c.placements = {{3000100, 4, true}, {3000150, 12, false}};
    const std::optional<pb::CarrierRecord> cd = pb::decode_pcarrier(pb::encode_pcarrier(c));
    check(cd && *cd == c, "(1) K_PCARRIER round trip");
    std::string cs = pb::encode_pcarrier(c);
    cs.resize(cs.size() - 1);
    check(!pb::decode_pcarrier(cs), "(1) a torn K_PCARRIER refused");
    const pb::ActivationRow a{3, 4000, seq32(0x55)};
    const std::optional<pb::ActivationRow> ad = pb::decode_ar_row(pb::encode_ar_row(a));
    check(ad && *ad == a && pb::encode_ar_row(a).size() == 2 + 42, "(1) K_AR round trip (42 B row)");
    check(pb::store_keys::pcarrier(0, 12) == "v37s:pcar:0000000000:00000000000000000012", "(1) K_PCARRIER key");
}

// ---------------------------------------------------------------------------
void batches_and_load() {
    const KatNet net;
    for (const std::uint64_t J : {std::uint64_t{64}, std::uint64_t{1152}}) {
        KatStoreNode sn(net, J);
        const std::uint64_t count = J == 64 ? 420 : 1400;
        const std::vector<pb::Hash32> ids = store_chain(sn, count, 0x61, 3, 7 + J);
        const std::string tag = "(J " + std::to_string(J) + ") ";
        check(ids.size() == count && !sn.poisoned, tag + "(2) the chain placed and written");
        check(sn.kv.commits == count + 1, tag + "(2) one commit per position (genesis + " + std::to_string(count) + ")");
        bool keys = true;
        for (std::uint64_t x = 0; x <= count; ++x) keys = keys && sn.kv.get(pb::store_keys::pcarrier(0, x)).has_value();
        const std::optional<pb::StoreHead> h = pb::decode_phead(*sn.kv.get(pb::store_keys::phead(0)));
        check(keys && h && h->best_pos == count && h->best_id == ids.back(), tag + "(2) K_PCARRIER 0 .. tip and K_PHEAD at the tip");
        Reloaded r = reload(net, sn.kv, J);
        check(r.r.fault == pb::StoreFault::None, tag + "(3) the store loads: " + why(r.r));
        if (!r.n) continue;
        const std::string live = lane_digest(sn.n), loaded = lane_digest(*r.n);
        check(live == loaded, tag + "(3) the reloaded lane state equals the live node's");
        check(r.r.state->q0 == count + 1 - J, tag + "(3) q0 = tip - J + 1");
        // both place the same next carriers: the same state (the restored placements seal as the live ones)
        KatStoreNode* live_sn = &sn;
        Rng rng(99 + J);
        bool same = true;
        for (int i = 0; i < 150 && same; ++i) {
            const pb::CarrierNode& best = live_sn->n.tree.best();
            const std::uint64_t x = best.pos + 1;
            std::vector<pb::ReceiptBodyV3> carried;
            for (int k = 0; k < 2; ++k) {
                const std::uint64_t back = 1 + rng.below(20);
                const std::optional<pb::Hash32> tip = live_sn->n.store.best_at(best.pos - back);
                const pb::CarrierNode* t = live_sn->n.tree.find(*tip);
                carried.push_back(scaffold_receipt(live_sn->n, *tip, t->h + rng.below(3), rng.below(20), 0xABC000 + x * 4 + k));
            }
            canonical_sort(net, carried, best.id);
            const pb::CarrierBodyV3 c = scaffold_carrier(live_sn->n, best.id, h_pos(x), 0x62, x, rng.below(20), carried);
            const pb::WriteResult w1 = sn.place(c);
            const pb::WriteResult w2 = place_direct(*r.n, c);
            same = w1.outcome == pb::WriteOutcome::Extended && w2.outcome == pb::WriteOutcome::Extended
                   && lane_digest(sn.n) == lane_digest(*r.n);
        }
        check(same, tag + "(3) live and reloaded place the next 150 carriers to the same state (seals, windows, roots)");
    }
    // a store younger than J reloads (q0 = 1)
    {
        KatStoreNode sn(net, 1152);
        store_chain(sn, 300, 0x63, 2, 5);
        Reloaded r = reload(net, sn.kv, 1152);
        check(r.n && lane_digest(sn.n) == lane_digest(*r.n) && r.r.state->q0 == 1,
              "(3) a store younger than J reloads (the whole chain replayed): " + why(r.r));
    }
}

// ---------------------------------------------------------------------------
void switch_batch() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 200, 0x71, 2, 11);
    KatNode& n = sn.n;
    const pb::Hash32 fork = *n.store.best_at(190);
    // an activation row recorded on the losing branch (the switch must delete it)
    // branch A: 190 -> 200 is the best chain; branch B from 190, 12 carriers (heavier)
    pb::Hash32 p = fork;
    std::optional<pb::WriteResult> last;
    std::uint64_t commits_before = sn.kv.commits;
    std::vector<pb::Hash32> b_ids;
    for (std::uint64_t i = 1; i <= 12; ++i) {
        const std::uint64_t x = 190 + i;
        const pb::CarrierBodyV3 c = scaffold_carrier(n, p, h_pos(x), 0x72, 10000 + x, 3, {});
        pb::WriteResult w = place_direct(n, c);
        p = pb::receipt_id(c.own);
        b_ids.push_back(p);
        if (w.outcome == pb::WriteOutcome::SwitchToCaller) {
            // the switch by the journal: one batch
            const std::uint64_t old_tip = n.store.tip_pos();
            const pb::ActivationRecord ar_before = n.ar;
            pb::LaneBatch lane;
            const pb::SwitchVerdict sv = n.store.switch_best(n.tree.best().id, &lane);
            (void)n.ar.rewind(190);
            const pb::LaneBatch b = pb::switch_batch(0, sn.head, n.tree, n.store, n.bodies, 190, old_tip, ar_before, n.ar, lane);
            check(sv == pb::SwitchVerdict::Switched && pb::commit_lane_batch(sn.kv, b), "(2) the switch committed");
        } else if (w.outcome == pb::WriteOutcome::Extended) {
            const pb::LaneBatch b = pb::extension_batch(0, sn.head, n.tree, n.store, n.bodies, p, w.batch, w.ar_row);
            check(pb::commit_lane_batch(sn.kv, b), "(2) an extension committed");
        }
        last = w;
    }
    check(n.store.best_tip() == b_ids.back() && n.store.tip_pos() == 202, "(2) the node switched to branch B (tip 202)");
    check(sn.kv.commits - commits_before == 3, "(2) the switch is one batch (switch + 2 extensions after it)");
    bool a_gone = true;
    for (std::uint64_t x = 191; x <= 202; ++x) {
        const std::optional<pb::CarrierRecord> c = pb::decode_pcarrier(*sn.kv.get(pb::store_keys::pcarrier(0, x)));
        a_gone = a_gone && c && c->id == b_ids[x - 191];
    }
    check(a_gone, "(2) K_PCARRIER 191 .. 202 hold branch B");
    Reloaded r = reload(net, sn.kv, 64);
    check(r.n && lane_digest(n) == lane_digest(*r.n), "(3) the store after a switch reloads to the live state: " + why(r.r));
    // a losing branch that reached above the winner's tip (old tip 205): its records 203 .. 205 go in the same batch
    {
        MemoryKv kv2 = sn.kv;
        pb::LaneBatch stale;
        for (std::uint64_t x = 203; x <= 205; ++x)
            stale.put(pb::store_keys::pcarrier(0, x), *sn.kv.get(pb::store_keys::pcarrier(0, 202)));
        check(pb::commit_lane_batch(kv2, stale), "(2) stale records 203 .. 205 written");
        const pb::LaneBatch b = pb::switch_batch(0, sn.head, n.tree, n.store, n.bodies, 190, 205, n.ar, n.ar, pb::LaneBatch{});
        bool gone = pb::commit_lane_batch(kv2, b);
        for (std::uint64_t x = 203; x <= 205; ++x) gone = gone && !kv2.get(pb::store_keys::pcarrier(0, x));
        bool kept = true;
        for (std::uint64_t x = 191; x <= 202; ++x) kept = kept && kv2.get(pb::store_keys::pcarrier(0, x)) == sn.kv.get(pb::store_keys::pcarrier(0, x));
        check(gone && kept, "(2) the switch batch deletes K_PCARRIER above the fork through the old tip and writes the new branch");
    }
}

// ---------------------------------------------------------------------------
void prefix_and_joined() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 3700, 0x81, 2, 21);
    KatNode& n = sn.n;
    // a joined-shape store: first_pos = root - N_rt + 1, root_pos = x0 - 1, base_pos (the store base, set by
    // hand) = 3,600 (every bin open at the root sealed by the base, as in a join span), the leaves below the
    // base's leaf count gone, the AR seed at the root
    const std::uint64_t root = 2300, base = 3600;
    const std::uint64_t first = root + 1 - pb::kRuledLaneParams.retarget_span;
    MemoryKv kv = sn.kv;
    pb::StoreHead h = *pb::decode_phead(*kv.get(pb::store_keys::phead(0)));
    h.first_pos = first;
    h.root_pos = root;
    h.base_pos = base;
    // the base at the joined MMR's start (F-5): lc(H(x0 - 1)), its peaks
    h.base_leaf_count = pb::bin_leaf_count(n.tree.find(*n.store.best_at(root))->H, kLaneB0, pb::kRuledLaneParams.open_bins);
    h.base_peaks = *n.store.best_mmr().prefix_peaks(h.base_leaf_count);
    const pb::RatchetState s_root = n.tree.find(*n.store.best_at(root))->rs;
    h.s_base = pb::encode_ratchet_state(n.tree.find(*n.store.best_at(base))->rs);
    kv.data[pb::store_keys::phead(0)] = pb::encode_phead(h);
    kv.data[pb::store_keys::ar(0, root)] = pb::encode_ar_row(pb::ActivationRow{s_root.epoch_cur, root, s_root.rules_cur});
    for (std::uint64_t x = 0; x < first; ++x) kv.data.erase(pb::store_keys::pcarrier(0, x));
    for (std::uint64_t i = 0; i < h.base_leaf_count; ++i) {
        kv.data.erase(pb::lane_keys::blhash(0, i));
        kv.data.erase(pb::lane_keys::bleaf(0, i));
    }
    for (std::uint64_t x = first; x < root; ++x) {  // the prefix: headers, no S
        pb::CarrierRecord c = *pb::decode_pcarrier(kv.data[pb::store_keys::pcarrier(0, x)]);
        c.state.reset();
        c.kind = pb::RecordBody::None;
        c.bytes.clear();
        c.placements.clear();
        kv.data[pb::store_keys::pcarrier(0, x)] = pb::encode_pcarrier(c);
    }
    // the full form fails without the leaves below the base; the prefix form loads
    pb::LaneKv lane;
    kv.for_each_prefix("v37s:b", [&](const std::string& k, const std::string& v) {
        lane[k] = v;
        return true;
    });
    const pb::LaneView tv = n.store.view_at(n.store.best_tip());
    check(pb::load_lane(lane, 0, kLaneB0, 96, n.store.best_tip(), n.store.tip_pos(), tv.record(tv.pos())).fault
                  == pb::LoadFault::LeafHash,
          "(4) the full load of a store without its leaves below the base fails (LeafHash)");
    const pb::LaneLoad ll = pb::load_lane_prefix(lane, 0, kLaneB0, 96, n.store.best_tip(), n.store.tip_pos(),
                                                 tv.record(tv.pos()), h.base_leaf_count, h.base_peaks);
    check(ll.fault == pb::LoadFault::None && ll.mmr.root() == n.store.head().root, "(4) the prefix load from the base's peaks");
    // a joined store holds its K_BLO (x1 + 1; here x1 = the root); without it the load fails (Work)
    check(reload(net, kv, 64).r.fault == pb::StoreFault::Work, "(4) a joined-shape store without K_BLO: Work");
    kv.data[pb::store_keys::blo(0)] = pb::encode_blo(root + 1);
    Reloaded r = reload(net, kv, 64);
    check(r.r.fault == pb::StoreFault::None, "(4) the joined-shape store loads: " + why(r.r));
    if (r.n) {
        const pb::TipWindow a = n.window(n.tree.best().id), b = r.n->window(r.n->tree.best().id);
        check(a.ok() && b.ok() && a.window_root == b.window_root && a.mmr_root == b.mmr_root
                      && r.n->tree.best().id == n.tree.best().id && r.n->tree.best().rs == n.tree.best().rs
                      && r.n->ar.rows().size() == 1 && r.n->ar.joiner_p0() == root + 1,
              "(4) the joined-shape store: the live window and roots, S at the tip, AR = the joiner seed");
    }
    // K_BCLAIM's range: a sealed leaf at the tip, below the first leaf or at or below the adopt bound H(x0 - 1) + Fresh
    {
        const pb::LaneParams& p = pb::kRuledLaneParams;
        const std::uint64_t lc_tip = pb::bin_leaf_count(n.tree.best().H, kLaneB0, p.open_bins);
        const std::uint64_t bound = h.base_leaf_count + kLaneB0 + p.open_bins - 1 + p.fresh_max;
        const auto with_claim = [&](std::uint64_t bin) {
            MemoryKv k3 = kv;
            k3.data[pb::store_keys::bclaim(0, bin)] = pb::encode_bclaim(pb::BclaimRecord{bin, seq32(0x61), seq32(0x62)});
            return reload(net, k3, 64);
        };
        // a full store (no adopt bound): a sealed leaf at the tip loads, the first unsealed bin is Work
        const auto full_with_claim = [&](std::uint64_t bin) {
            MemoryKv k4 = sn.kv;
            k4.data[pb::store_keys::bclaim(0, bin)] = pb::encode_bclaim(pb::BclaimRecord{bin, seq32(0x63), seq32(0x64)});
            return reload(net, k4, 64).r.fault;
        };
        check(full_with_claim(kLaneB0 + lc_tip - 1) == pb::StoreFault::None
                      && full_with_claim(kLaneB0 + lc_tip) == pb::StoreFault::Work,
              "(4) K_BCLAIM in a full store: a sealed leaf at the tip loads; an unsealed bin: Work");
        const Reloaded below = with_claim(kLaneB0 + h.base_leaf_count - 1);
        const Reloaded at_bound = with_claim(bound);
        const Reloaded above_bound = with_claim(bound + 1);
        const Reloaded unsealed = with_claim(kLaneB0 + lc_tip);
        check(bound + 1 < kLaneB0 + lc_tip && below.r.fault == pb::StoreFault::None && below.r.state->claimed.size() == 1
                      && at_bound.r.fault == pb::StoreFault::None && above_bound.r.fault == pb::StoreFault::Work
                      && unsealed.r.fault == pb::StoreFault::Work,
              "(4) K_BCLAIM below the first leaf and at the adopt bound load; above the bound and on an unsealed bin: Work");
    }
    // one position after the base
    {
        MemoryKv k2 = kv;
        pb::StoreHead h2 = h;
        h2.base_pos = 3699;  // the store base, set by hand
        k2.data[pb::store_keys::phead(0)] = pb::encode_phead(h2);
        Reloaded r2 = reload(net, k2, 64);
        check(r2.n && r2.r.state->q0 == 3700 && r2.n->tree.best().id == n.tree.best().id,
              "(4) a store one position after its base reloads: " + why(r2.r));
    }
}

// ---------------------------------------------------------------------------
// (4) F-5: a joined store restarted at its base (tip == base_pos = L_j, before its first extension), the base at the
// joined MMR's start lc(H(x0 - 1)) with its peaks. V-F5a: L_j 3,708 (a bin sealed at L_j) and 3,700 load with no
// re-join, live-equal, first_leaf() = lc(H(x0 - 1)). V-F5b: a leaf in [lc(H(x0 - 1)), lc(H(L_j - 1))) replaced (K_BMMR
// consistent): the anchor at tip == base_pos -> Anchor.
void f5_at(std::uint64_t L) {
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, L, 0x85, 2, 25);
    KatNode& n = sn.n;
    const std::uint64_t F = pb::kRuledLaneParams.open_bins;
    const auto Hx = [&](std::uint64_t x) { return n.tree.find(*n.store.best_at(x))->H; };
    const std::uint64_t root = 2300;  // x0 - 1
    const std::uint64_t lc0 = pb::bin_leaf_count(Hx(root), kLaneB0, F);
    const std::uint64_t lc_l1 = pb::bin_leaf_count(Hx(L - 1), kLaneB0, F);
    const std::uint64_t lc_l = pb::bin_leaf_count(Hx(L), kLaneB0, F);
    const std::string tag = "(4) joined store restarted at L_j " + std::to_string(L) + " (lc " + std::to_string(lc0) + " / " + std::to_string(lc_l1)
                            + " / " + std::to_string(lc_l) + "): ";
    check(n.tree.best().pos == L && lc0 < lc_l1 && (L % 12 != 0 || lc_l > lc_l1), tag + "the chain");
    {
        MemoryKv kv = joined_shape(sn.kv, n, root, L);
        const pb::StoreHead hd = *pb::decode_phead(kv.data[pb::store_keys::phead(0)]);
        Reloaded r = reload(net, kv, 64);
        bool same = false;
        if (r.n) {
            const pb::TipWindow a = n.window(n.tree.best().id), b = r.n->window(r.n->tree.best().id);
            same = a.ok() && b.ok() && a.window_root == b.window_root && a.mmr_root == b.mmr_root
                   && r.n->tree.best().id == n.tree.best().id && r.n->tree.best().rs == n.tree.best().rs
                   && r.n->store.head().root == n.store.head().root && r.n->ar.rows().size() == 1
                   && r.n->ar.joiner_p0() == root + 1;
        }
        check(hd.base_leaf_count == lc0 && r.r.fault == pb::StoreFault::None && r.r.state && r.r.state->q0 == L + 1 && same
                      && r.n && r.n->store.first_leaf() == lc0,
              tag + "restart at tip == base_pos loads with no re-join, live-equal (tip, S, AR seed, MMR head, "
                    "window_root, mmr_root), first_leaf() = lc(H(x0 - 1)): " + why(r.r));
    }
    {
        MemoryKv kv = joined_shape(sn.kv, n, root, L);
        pb::BmmrHead bh = *pb::decode_bmmr(kv.data[pb::lane_keys::bmmr(0)]);
        const std::uint64_t li = (lc0 + lc_l1) / 2;
        kv.data[pb::lane_keys::blhash(0, li)] = pb::encode_blhash(seq32(0x99));
        kv.data.erase(pb::lane_keys::bleaf(0, li));
        pb::BinMmr m = *pb::BinMmr::from_peaks(lc0, *n.store.best_mmr().prefix_peaks(lc0));
        for (std::uint64_t i = lc0; i < bh.leaf_count; ++i) m.append(*pb::decode_blhash(kv.data[pb::lane_keys::blhash(0, i)]));
        bh.root = m.root();
        bh.peaks = m.peaks();
        kv.data[pb::lane_keys::bmmr(0)] = pb::encode_bmmr(bh);
        const Reloaded r = reload(net, kv, 64);
        check(r.r.fault == pb::StoreFault::Anchor,
              tag + "leaf " + std::to_string(li) + " replaced (K_BMMR consistent): the anchor at tip == base_pos: " + why(r.r));
    }
}
void f5() {
    f5_at(3708);  // a bin sealed at L_j (309 x 12)
    f5_at(3700);  // none sealed at L_j
}

// ---------------------------------------------------------------------------
void faults() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    const std::uint64_t T = 1300;
    store_chain(sn, T, 0x91, 3, 31);
    // (5) a corrupted body below q0 (phase 1)
    {
        MemoryKv kv = sn.kv;
        const std::uint64_t x = T - 64 - 5;  // below q0 = T - 63
        pb::CarrierRecord c = *pb::decode_pcarrier(kv.data[pb::store_keys::pcarrier(0, x)]);
        pb::CarrierBodyV3 b = *pb::record_body(c, pb::kRuledLaneParams);
        check(!b.carried.empty(), "(5) the corrupted position carries receipts");
        b.carried[0].blob.nonce ^= 1;  // another carried id: the fold no longer matches
        c.bytes.clear();
        pb::encode_carrier_body_v3(b, 16, c.bytes);
        kv.data[pb::store_keys::pcarrier(0, x)] = pb::encode_pcarrier(c);
        const Reloaded r = reload(net, kv, 64);
        check(r.r.fault == pb::StoreFault::Phase1 && r.r.at == x, "(5) a corrupted carried body below q0: Phase1 at x: " + why(r.r));
        pb::CarrierRecord c2 = *pb::decode_pcarrier(sn.kv.data[pb::store_keys::pcarrier(0, x)]);
        pb::CarrierBodyV3 b2 = *pb::record_body(c2, pb::kRuledLaneParams);
        b2.own.blob.nonce ^= 1;  // another own id
        c2.bytes.clear();
        pb::encode_carrier_body_v3(b2, 16, c2.bytes);
        MemoryKv kv2 = sn.kv;
        kv2.data[pb::store_keys::pcarrier(0, x)] = pb::encode_pcarrier(c2);
        check(reload(net, kv2, 64).r.fault == pb::StoreFault::Phase1, "(5) a stored body whose id differs from its record: Phase1");
        MemoryKv kv3 = sn.kv;
        pb::CarrierRecord c3 = *pb::decode_pcarrier(kv3.data[pb::store_keys::pcarrier(0, x)]);
        c3.parent[0] ^= 1;
        kv3.data[pb::store_keys::pcarrier(0, x)] = pb::encode_pcarrier(c3);
        check(reload(net, kv3, 64).r.fault == pb::StoreFault::Records, "(5) a broken parent link: Records");
    }
    // a stored S at q0 - 1 that is not takeable, a constructed S (no node takes one at join adoption or store load): a
    // kept level above 1 alone, a remembered level above 1 alone, y2 != 0 alone, y1 above all, more work than the positions
    // of its window hold, or an epoch above the ballot's 15 bits; the state is refused and the load fails at that position
    // (the joiner path)
    {
        MemoryKv kv0 = sn.kv;
        const Reloaded clean = reload(net, kv0, 64);
        const std::uint64_t x = clean.r.state ? clean.r.state->q0 - 1 : 0;
        for (const char* what : {"a level above 1", "a remembered level above 1", "y2 != 0", "y1 above all",
                                 "more work than its window holds", "an epoch above 15 bits"}) {
            MemoryKv kv = sn.kv;
            pb::CarrierRecord c = *pb::decode_pcarrier(kv.data[pb::store_keys::pcarrier(0, x)]);
            pb::RatchetState s = pb::decode_ratchet_state(*c.state);
            const bool before = s.y2.is_zero() && !s.all.is_zero();
            if (std::string(what) == "a level above 1")
                s.levels.back() = pb::kLevelNextButOne;
            else if (std::string(what) == "a remembered level above 1")
                s.remembered.back() = pb::kLevelNextButOne;
            else if (std::string(what) == "y2 != 0")
                s.y2 = s.all;
            else if (std::string(what) == "y1 above all")
                s.y1 = s.all + pb::RsWork(1);
            else if (std::string(what) == "more work than its window holds")
                s.all = pb::most_tallied(pb::StateAt{sn.n.RP, sn.n.P.r_max, x}) + pb::RsWork(1);
            else
                s.epoch_cur = static_cast<std::uint16_t>(pb::kBallotEpochMask + 1);
            c.state = pb::encode_ratchet_state(s);
            kv.data[pb::store_keys::pcarrier(0, x)] = pb::encode_pcarrier(c);
            const Reloaded r = reload(net, kv, 64);
            check(clean.r.fault == pb::StoreFault::None && x > 0 && before && r.r.fault == pb::StoreFault::State && r.r.at == x
                          && !r.n,
                  std::string("a stored S at q0 - 1 with ") + what
                          + ": the state is refused, the load fails at that position: " + why(r.r));
        }
    }
    // (6) a torn K_PCARRIER, a stale K_AR row, the anchor
    {
        MemoryKv kv = sn.kv;
        kv.data[pb::store_keys::pcarrier(0, T)].resize(20);
        check(reload(net, kv, 64).r.fault == pb::StoreFault::Records, "(6) a torn K_PCARRIER at the tip: load failure");
        MemoryKv kv2 = sn.kv;
        kv2.data[pb::store_keys::ar(0, T + 1)] = pb::encode_ar_row(pb::ActivationRow{1, T + 1, seq32(0x66)});
        check(reload(net, kv2, 64).r.fault == pb::StoreFault::Ar, "(6) a stale K_AR row above the tip: load failure");
        MemoryKv kv3 = sn.kv;
        kv3.data[pb::store_keys::ar(0, T - 10)] = pb::encode_ar_row(pb::ActivationRow{1, T - 10, seq32(0x66)});
        check(reload(net, kv3, 64).r.fault == pb::StoreFault::Ar, "(6) a K_AR row S_tip does not show: load failure");
        MemoryKv kv4 = sn.kv;
        pb::BmmrHead bh = *pb::decode_bmmr(kv4.data[pb::lane_keys::bmmr(0)]);
        (void)bh;
        // a leaf the tip's mmr_root covers, replaced (its K_BLHASH and K_BMMR rewritten consistently)
        pb::LaneKv lane;
        for (const auto& [k, v] : kv4.data)
            if (k.rfind("v37s:bl", 0) == 0) lane[k] = v;
        const std::string k0 = pb::lane_keys::blhash(0, 0);
        check(kv4.data.count(k0) == 1, "(6) leaf 0 is held");
        kv4.data[k0] = pb::encode_blhash(seq32(0x99));
        kv4.data.erase(pb::lane_keys::bleaf(0, 0));
        pb::BinMmr m;
        for (std::uint64_t i = 0; i < bh.leaf_count; ++i) m.append(*pb::decode_blhash(kv4.data[pb::lane_keys::blhash(0, i)]));
        bh.root = m.root();
        bh.peaks = m.peaks();
        kv4.data[pb::lane_keys::bmmr(0)] = pb::encode_bmmr(bh);
        check(reload(net, kv4, 64).r.fault == pb::StoreFault::Anchor, "(6) a lane MMR the tip's mmr_root does not commit: Anchor");
    }
    // (6) a stored placement whose bin seals during phase 2, altered: its leaf differs from the one the next carrier's
    // mmr_root commits (phase 2 check 9 at that carrier, before the final root)
    {
        MemoryKv kv = sn.kv;
        const std::uint64_t x = 120;  // own bin b0 + 10: sealed at H = b0 + 106, inside q0 .. tip
        pb::CarrierRecord c = *pb::decode_pcarrier(kv.data[pb::store_keys::pcarrier(0, x)]);
        c.placements.back().live = !c.placements.back().live;
        kv.data[pb::store_keys::pcarrier(0, x)] = pb::encode_pcarrier(c);
        const Reloaded r = reload(net, kv, 64);
        check(r.r.fault == pb::StoreFault::Phase2 && r.r.check == 9 && r.r.at < T,
              "(6) an altered placement of a bin sealed in phase 2: Phase2 check 9 at the first carrier over it: " + why(r.r));
    }
    // (6) a write failure poisons the node and leaves the poison mark: the next load is a load failure (the joiner path)
    {
        KatStoreNode s2(net, 64);
        store_chain(s2, 100, 0x92, 2, 41);
        s2.kv.fail_next = 1;
        store_chain(s2, 1, 0x92, 2, 42);
        check(s2.poisoned && s2.kv.get(pb::store_keys::poison(0)).has_value(),
              "(6) a failed commit poisons the node and writes the poison mark");
        const Reloaded r = reload(net, s2.kv, 64);
        check(!r.n && r.r.fault == pb::StoreFault::Poisoned, "(6) the next load: Poisoned (a load failure): " + why(r.r));
        MemoryKv kv3 = s2.kv;
        kv3.data.erase(pb::store_keys::poison(0));
        const Reloaded r3 = reload(net, kv3, 64);
        check(r3.n && r3.n->tree.best().pos == 100, "(6) under the mark the last committed batch is whole: " + why(r3.r));
    }
}

// ---------------------------------------------------------------------------
// (9) the head: absent only in an empty store; unreadable or missing beside other keys: a load failure.
void head_reads() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 40, 0xC1, 1, 71);
    {
        MemoryKv empty;
        check(reload(net, empty, 64).r.fault == pb::StoreFault::NoHead, "(9) an empty store: NoHead (the empty-store start)");
        MemoryKv kv = sn.kv;
        kv.data.erase(pb::store_keys::phead(0));
        const Reloaded r = reload(net, kv, 64);
        check(r.r.fault == pb::StoreFault::BadHead, "(9) K_PHEAD absent beside the store's other keys: a load failure, "
                                                   "not an empty store: " + why(r.r));
        MemoryKv kv2 = sn.kv;
        kv2.read_error.insert(pb::store_keys::phead(0));
        const Reloaded r2 = reload(net, kv2, 64);
        check(r2.r.fault == pb::StoreFault::BadHead, "(9) an unreadable K_PHEAD (IO / checksum error): a load failure: " + why(r2.r));
        MemoryKv kv3 = sn.kv;
        kv3.read_error.insert(pb::store_keys::pcarrier(0, 20));
        check(reload(net, kv3, 64).r.fault == pb::StoreFault::Records, "(9) an unreadable K_PCARRIER: Records");
    }
    {
        // a head that names more positions than the store holds: Records at the first missing one, no allocation from it
        MemoryKv kv = sn.kv;
        pb::StoreHead h = *pb::decode_phead(kv.data[pb::store_keys::phead(0)]);
        h.best_pos = UINT64_MAX - 3;
        kv.data[pb::store_keys::phead(0)] = pb::encode_phead(h);
        pb::LoadResult r;
        bool threw = false;
        try {
            KatNode probe(net, 64);
            r = pb::pathb_load(kv, net.pool_id, net.rules_g, inputs(probe, 64));
        } catch (...) {
            threw = true;
        }
        check(!threw && r.fault == pb::StoreFault::Records && r.at == 41,
              "(9) a head naming position 2^64 - 4: Records at 41, no exception: " + why(r));
    }
    {
        // the lane records beyond leaf_count: deleted at load (3.4 step 2)
        MemoryKv kv = sn.kv;
        const pb::BmmrHead bh = *pb::decode_bmmr(kv.data[pb::lane_keys::bmmr(0)]);
        const std::string stale = pb::lane_keys::blhash(0, bh.leaf_count + 3);
        kv.data[stale] = pb::encode_blhash(seq32(0x5A));
        const Reloaded r = reload(net, kv, 64);
        check(r.n && kv.data.count(stale) == 0, "(9) a K_BLHASH beyond leaf_count: deleted at load: " + why(r.r));
    }
    {
        // the look of a start: K_PHEAD alone
        const std::string key = pb::store_keys::phead(0);
        MemoryKv kv;
        kv.data[key] = sn.kv.data[key];
        const auto look = [&](MemoryKv& from) { return pb::read_store_head(from, net.pool_id, net.rules_g); };
        const std::optional<pb::StoreHead> h = look(kv);
        check(h && h->identity.pool_id == net.pool_id && h->h0 == kLaneB0 && h->best_pos == 40 && kv.commits == 0
                      && kv.data.size() == 1,
              "(9) the look of a start: the head is read with nothing else of the store there, and nothing is written");
        if (!h) return;
        MemoryKv empty, torn = kv, unread = kv, poisoned = kv;
        torn.data[key].pop_back();
        unread.read_error.insert(key);
        poisoned.data[pb::store_keys::poison(0)] = "1";
        check(!look(empty) && !look(torn) && !look(unread), "(9) the look: no head, a torn one, an unreadable one: none");
        check(look(poisoned) == h, "(9) the look: a poisoned store's head is read as it stands");
        check(!pb::read_store_head(kv, seq32(0x01), net.rules_g) && !pb::read_store_head(kv, net.pool_id, seq32(0x02)),
              "(9) the look: a head that names another pool_id or G than its directory: none");
        // the height given against the head's
        pb::PoolIdentity id = h->identity;
        const std::string same = pb::store_height_refusal(*h, id);
        id.height = kPoolH + 1;
        const std::string above = pb::store_height_refusal(*h, id);
        id.height = kPoolH - 1;
        const std::string below = pb::store_height_refusal(*h, id);
        check(same.empty() && !below.empty() && above.find("says H=" + std::to_string(kPoolH + 1)) != std::string::npos
                      && above.find("began at H=" + std::to_string(kPoolH) + ":") != std::string::npos,
              "(9) the store's starting height: the same one passes, another one is refused with both named");
        pb::StoreHead begun = *h;
        begun.best_pos = 0;
        const std::string first = pb::store_height_refusal(begun, id);
        check(first.find("holds no share") != std::string::npos
                      && first.find("move its directory pathb_db/" + pb::store_dir_name(net.pool_id, net.rules_g) + " away")
                                 != std::string::npos
                      && below.find("holds no share") == std::string::npos && below.find("move") == std::string::npos,
              "(9) ... a store at its first position may be moved away, by the name of its directory, and a store with "
              "shares is never said to be empty");
        // the same pool given in the other form: a line, no refusal
        pb::PoolIdentity derived = h->identity;
        derived.form = pb::GenesisForm::Derived;
        const std::optional<std::string> line = pb::store_form_line(*h, derived);
        check(pb::store_height_refusal(*h, derived).empty() && line && line->find("written with a raw") != std::string::npos
                      && line->find("given is derived") != std::string::npos && !pb::store_form_line(*h, h->identity),
              "(9) the same pool given in the other form: a line, no refusal");
    }
}

// (6) the phase-1 body parent link: a stored body whose tip is not its record's parent (the record links consistent)
void phase1_link() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 4000, 0xC5, 1, 73);  // phase 1 from above position 1: the floor above b0 + Fresh
    KatNode probe(net, 64);
    const pb::LoadResult clean = pb::pathb_load(sn.kv, net.pool_id, net.rules_g, inputs(probe, 64));
    check(clean.fault == pb::StoreFault::None && clean.state, "(6) the 4,000-position store loads");
    if (!clean.state) return;
    const std::uint64_t s1 = clean.state->phase1_from;
    check(s1 > 1, "(6) phase 1 starts above position 1 (s1 " + std::to_string(s1) + ")");
    MemoryKv kv = sn.kv;
    const pb::Hash32 fake = seq32(0xFA);
    pb::CarrierRecord below = *pb::decode_pcarrier(kv.data[pb::store_keys::pcarrier(0, s1 - 1)]);
    pb::CarrierRecord at = *pb::decode_pcarrier(kv.data[pb::store_keys::pcarrier(0, s1)]);
    below.id = fake;  // below phase 1: its body is not checked
    at.parent = fake;  // the record links stay consistent
    kv.data[pb::store_keys::pcarrier(0, s1 - 1)] = pb::encode_pcarrier(below);
    kv.data[pb::store_keys::pcarrier(0, s1)] = pb::encode_pcarrier(at);
    const Reloaded r = reload(net, kv, 64);
    check(r.r.fault == pb::StoreFault::Phase1 && r.r.at == s1,
          "(6) a stored body whose tip is not its record's parent: Phase1 at s1: " + why(r.r));
}

void directory() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 40, 0xA1, 1, 51);
    KatNode probe(net, 64);
    check(pb::pathb_load(sn.kv, seq32(0x01), net.rules_g, inputs(probe, 64)).fault == pb::StoreFault::Identity,
          "(7) a store opened under another pool_id: Identity (load failure)");
    check(pb::pathb_load(sn.kv, net.pool_id, seq32(0x02), inputs(probe, 64)).fault == pb::StoreFault::Identity,
          "(7) a store opened under another G: Identity (load failure)");
    check(pb::store_dir_name(net.pool_id, net.rules_g) != pb::store_dir_name(seq32(0x01), net.rules_g)
                  && pb::store_dir_name(net.pool_id, net.rules_g) != pb::store_dir_name(net.pool_id, seq32(0x02))
                  && pb::store_dir_name(net.pool_id, net.rules_g).size() == 129,
          "(7) the directory is named by pool_id and G (64 + 1 + 64 characters)");
    // a store that a program with 0.1 % for the author in its list wrote (40 carriers, as above): it loads under its own
    // digest of the rules and under this program's it does not; this program's start opens a directory of another name and
    // says of the old one, in one line, why it is not read
    {
        pb::PathbLaneRules list = pb::epoch0_lane_rules(pb::LaneNet::Regtest);
        const pb::Hash32 now_g = pb::rules_digest(list);
        list.give_author_bp = 10;
        KatNet was;
        was.rules_g = pb::rules_digest(list);
        KatStoreNode sw(was, 64);
        store_chain(sw, 40, 0xA1, 1, 51);
        KatNode pw(was, 64);
        check(was.rules_g != now_g && pb::pathb_load(sw.kv, was.pool_id, was.rules_g, inputs(pw, 64)).fault == pb::StoreFault::None
                      && pb::pathb_load(sw.kv, was.pool_id, now_g, inputs(pw, 64)).fault == pb::StoreFault::Identity
                      && !pb::read_store_head(sw.kv, was.pool_id, now_g),
              "(7) a store written under the rules with 0.1 % for the author loads under their digest and not under this "
              "program's");
        const std::string ours = pb::store_dir_name(was.pool_id, now_g);
        const auto line = [&](const std::string& name) { return pb::other_store_line("DIR", name, ours); };
        const std::string plain = "store: Path B store at DIR: not read, never deleted";
        const std::string old = pb::store_dir_name(was.pool_id, was.rules_g);
        const std::string says = line(old);
        check(old != ours
                      && says == "store: Path B store at DIR: it was made for this pool under other pool rules than this "
                                 "program's, so this node does not go on from it: not read, never deleted"
                      && line(old + ".corrupt-1") == says,
              "(7) the line of a store of this pool under other rules says why it is not read: " + says);
        check(line(pb::store_dir_name(seq32(0x01), now_g)) == plain && line(pb::store_dir_name(seq32(0x01), was.rules_g)) == plain
                      && line(ours + ".corrupt-1") == plain && line("x") == plain,
              "(7) another pool's store, and one of this pool and these rules that was moved aside: the line names no rules");
    }
    pb::LaneBatch clear;
    check(pb::clear_store_batch(sn.kv, 0, clear) && pb::commit_lane_batch(sn.kv, clear), "(7) an adoption's clear batch");
    std::size_t left = 0;
    for (const auto& [k, v] : sn.kv.data) left += k.rfind("v37s:", 0) == 0 ? 1 : 0;
    check(left == 0, "(7) an adoption leaves no key of the old store (K_PCARRIER, K_AR, lane records, K_PHEAD)");
}

// ---------------------------------------------------------------------------
void archive() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 300, 0xB1, 2, 61);
    const std::filesystem::path dir = std::filesystem::temp_directory_path()
                                      / ("pathb_store_kat_" + pb::store_dir_name(net.pool_id, net.rules_g).substr(0, 16));
    std::filesystem::remove_all(dir);
    {
        std::unique_ptr<pb::PathbKv> db = pb::open_pathb_store(dir.string());
        check(db != nullptr, "(8) the archive opens a new directory");
        if (!db) return;
        pb::LaneBatch all;
        for (const auto& [k, v] : sn.kv.data) all.put(k, v);
        check(pb::commit_lane_batch(*db, all), "(8) a batch commits (synced)");
    }
    {
        std::unique_ptr<pb::PathbKv> db = pb::open_pathb_store(dir.string());
        check(db != nullptr && db->get(pb::store_keys::phead(0)) == sn.kv.get(pb::store_keys::phead(0)),
              "(8) the archive reopens with its records");
        if (!db) return;
        const std::optional<pb::StoreHead> look = pb::read_store_head(*db, net.pool_id, net.rules_g);
        check(look && look->best_pos == 300 && look->h0 == kLaneB0, "(8) the look of a start reads the archive's head");
        KatNode probe(net, 64);
        pb::LoadResult r = pb::pathb_load(*db, net.pool_id, net.rules_g, inputs(probe, 64));
        check(r.fault == pb::StoreFault::None && r.state && r.state->tree.best().id == sn.n.tree.best().id
                      && r.state->store.head().root == sn.n.store.head().root,
              "(8) the store loads from the archive to the live tip and MMR: " + why(r));
        pb::LaneBatch del;
        del.del(pb::store_keys::phead(0));
        check(pb::commit_lane_batch(*db, del) && !db->get(pb::store_keys::phead(0)), "(8) a delete commits");
    }
    std::filesystem::remove_all(dir);
}

// ---------------------------------------------------------------------------
// (8b) a store LevelDB cannot read: written through the archive, a table file's middle bytes flipped. Its load fails,
// a full scan fails and so does an adoption's clear batch (the poison of a write failure); moved aside once to the
// sibling <dir>.corrupt-<unix s> (nothing deleted), an empty store in its place takes the adoption (clear batch +
// the joined store's records) and loads it; the next start reads it whole (no second move, no poison).
void archive_corrupt() {
    namespace fs = std::filesystem;
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 300, 0xC1, 2, 71);
    const fs::path base = fs::temp_directory_path() / ("pathb_store_kat_corrupt_" + std::to_string(::getpid()));
    fs::remove_all(base);
    const fs::path dir = base / pb::store_dir_name(net.pool_id, net.rules_g);
    fs::create_directories(dir);
    {
        std::unique_ptr<pb::PathbKv> db = pb::open_pathb_store(dir.string());
        pb::LaneBatch all;
        for (const auto& [k, v] : sn.kv.data) all.put(k, v);
        check(db && pb::commit_lane_batch(*db, all), "(8b) the store written through the archive");
    }
    { std::unique_ptr<pb::PathbKv> db = pb::open_pathb_store(dir.string()); }  // reopened: the log goes into a table file
    fs::path victim;
    std::uintmax_t vsz = 0;
    for (const auto& de : fs::directory_iterator(dir))
        if (de.path().extension() == ".ldb" && de.file_size() > vsz) {
            victim = de.path();
            vsz = de.file_size();
        }
    check(!victim.empty(), "(8b) a table file to corrupt");
    if (victim.empty()) return;
    {
        std::FILE* f = std::fopen(victim.string().c_str(), "r+b");
        std::vector<unsigned char> blk(64);
        std::fseek(f, static_cast<long>(vsz / 2), SEEK_SET);
        const std::size_t n = std::fread(blk.data(), 1, blk.size(), f);
        for (std::size_t i = 0; i < n; ++i) blk[i] ^= 0xa5;
        std::fseek(f, static_cast<long>(vsz / 2), SEEK_SET);
        std::fwrite(blk.data(), 1, n, f);
        std::fclose(f);
    }
    std::unique_ptr<pb::PathbKv> db = pb::open_pathb_store(dir.string());
    check(db != nullptr, "(8b) the corrupted store opens");
    if (!db) return;
    KatNode probe(net, 64);
    const pb::LoadResult r = pb::pathb_load(*db, net.pool_id, net.rules_g, inputs(probe, 64));
    pb::LaneBatch clear;
    check(r.fault != pb::StoreFault::None && r.fault != pb::StoreFault::NoHead && !pb::store_readable(*db)
                  && !pb::clear_store_batch(*db, 0, clear),
          "(8b) the corrupted store: a load failure, a full scan fails, an adoption's clear batch cannot be built: " + why(r));
    std::string moved, mwhy;
    db = pb::move_store_aside(std::move(db), dir.string(), 1000, moved, mwhy);
    std::size_t siblings = 0;
    for (const auto& de : fs::directory_iterator(base)) siblings += de.path().filename().string().find(".corrupt-") != std::string::npos;
    check(db != nullptr && moved == dir.string() + ".corrupt-1000" && fs::exists(fs::path(moved) / victim.filename())
                  && siblings == 1 && pb::store_readable(*db) && !db->get(pb::store_keys::phead(0)),
          "(8b) moved aside to <dir>.corrupt-1000 (its files kept), an empty store in its place: " + mwhy);
    // the launch sign's object finds it beside the empty store, whatever its file says
    const std::uint8_t lane = static_cast<std::uint8_t>(pb::LaneNet::Regtest);
    pb::LaunchSignFile sign(base / pb::launch_sign_file_name(lane, hex32(net.pool_id)), lane, hex32(net.pool_id), dir);
    check(sign.sign() == pb::LaunchSign::SetAside && sign.not_yet() && sign.sign() == pb::LaunchSign::SetAside
                  && sign.line().find(moved) != std::string::npos,
          "(8b) the launch sign names the store set aside: the launch order does not count");
    if (!db) return;
    pb::LaneBatch adopt;
    bool ok = pb::clear_store_batch(*db, 0, adopt);
    for (const auto& [k, v] : sn.kv.data) adopt.put(k, v);
    ok = ok && pb::commit_lane_batch(*db, adopt);
    const pb::LoadResult r2 = pb::pathb_load(*db, net.pool_id, net.rules_g, inputs(probe, 64));
    check(ok && r2.fault == pb::StoreFault::None && r2.state && r2.state->tree.best().id == sn.n.tree.best().id
                  && !db->get(pb::store_keys::poison(0)),
          "(8b) the empty store takes the adoption batch and loads it, no poison mark: " + why(r2));
    db.reset();
    std::unique_ptr<pb::PathbKv> again = pb::open_pathb_store(dir.string());
    const pb::LoadResult r3 = again ? pb::pathb_load(*again, net.pool_id, net.rules_g, inputs(probe, 64)) : pb::LoadResult{};
    std::size_t siblings2 = 0;
    for (const auto& de : fs::directory_iterator(base)) siblings2 += de.path().filename().string().find(".corrupt-") != std::string::npos;
    check(again && r3.fault == pb::StoreFault::None && pb::store_readable(*again) && siblings2 == 1,
          "(8b) the next start loads it whole: no second move, no poison loop: " + why(r3));
    again.reset();
    fs::remove_all(base);
}

// ---------------------------------------------------------------------------
// sidetorn: K_PSIDE rows that do not decode under their key (a truncated row; a row under another id's key) are moved
// aside, their bytes kept under v37s:psideaside:, never deleted and never a load failure; the good row is placed; the
// next load moves nothing.
void side_torn() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 40, 0x73, 1, 13);
    KatNode& n = sn.n;
    std::vector<pb::Hash32> side;
    for (const std::uint64_t fork : {35u, 36u}) {
        const pb::CarrierBodyV3 c = scaffold_carrier(n, *n.store.best_at(fork), h_pos(fork + 1), 0x74, 50000 + fork, 3, {});
        check(place_direct(n, c).outcome == pb::WriteOutcome::SideBranch, "sidetorn: a side carrier at " + std::to_string(fork + 1));
        side.push_back(pb::receipt_id(c.own));
    }
    pb::LaneBatch b;
    check(pb::put_side(b, 0, n.tree, n.store, n.bodies, side[0]) && pb::put_side(b, 0, n.tree, n.store, n.bodies, side[1])
                  && pb::commit_lane_batch(sn.kv, b),
          "sidetorn: two K_PSIDE rows written");
    MemoryKv kv = sn.kv;
    const std::string k1 = pb::store_keys::pside(0, side[1]);
    std::string torn = kv.data.at(k1);
    torn.pop_back();
    kv.data[k1] = torn;
    pb::Hash32 other{};
    other[0] = 0x5a;
    const std::string ko = pb::store_keys::pside(0, other);
    const std::string moved = kv.data.at(pb::store_keys::pside(0, side[0]));
    kv.data[ko] = moved;
    KatNode probe(net, 64);
    const pb::LoadResult r = pb::pathb_load(kv, net.pool_id, net.rules_g, inputs(probe, 64));
    const std::string aside = pb::store_keys::pside_aside_prefix(0);
    const std::string prefix = pb::store_keys::pside_prefix(0);
    check(r.fault == pb::StoreFault::None && r.state && r.state->side_loaded == 1 && r.state->side_aside == 2
                  && r.state->tree.find(side[0]) != nullptr && r.state->tree.find(side[1]) == nullptr,
          "sidetorn: the load stands; the good row placed, the two torn rows moved aside: " + why(r));
    check(kv.data.count(k1) == 0 && kv.data.count(ko) == 0 && kv.data.count(aside + k1.substr(prefix.size())) == 1
                  && kv.data.at(aside + k1.substr(prefix.size())) == torn && kv.data.at(aside + ko.substr(prefix.size())) == moved,
          "sidetorn: their bytes kept under the aside prefix (nothing deleted)");
    const pb::LoadResult r2 = pb::pathb_load(kv, net.pool_id, net.rules_g, inputs(probe, 64));
    check(r2.fault == pb::StoreFault::None && r2.state && r2.state->side_loaded == 1 && r2.state->side_aside == 0
                  && kv.data.count(aside + k1.substr(prefix.size())) == 1,
          "sidetorn: the next load moves nothing and keeps the aside rows: " + why(r2));
    // a K_PSIDE row without placements (restored from its values) whose S is not takeable, a constructed S (no node
    // takes one at join adoption or store load) with y2 != 0: the row is skipped, the load goes on
    {
        const std::string k0 = pb::store_keys::pside(0, side[0]);
        MemoryKv k3 = sn.kv;
        pb::CarrierRecord c = *pb::decode_pside(k3.data.at(k0));
        c.placements.clear();
        k3.data[k0] = pb::encode_pside(c);
        MemoryKv k4 = k3;
        pb::RatchetState s = pb::decode_ratchet_state(*c.state);
        const bool before = s.y2.is_zero() && !s.all.is_zero();
        s.y2 = s.all;
        c.state = pb::encode_ratchet_state(s);
        k4.data[k0] = pb::encode_pside(c);
        const pb::LoadResult base = pb::pathb_load(k3, net.pool_id, net.rules_g, inputs(probe, 64));
        const pb::LoadResult r4 = pb::pathb_load(k4, net.pool_id, net.rules_g, inputs(probe, 64));
        check(before && base.fault == pb::StoreFault::None && base.state && base.state->tree.find(side[0]) != nullptr
                      && r4.fault == pb::StoreFault::None && r4.state && r4.state->tree.find(side[0]) == nullptr
                      && r4.state->side_skipped == base.state->side_skipped + 1
                      && r4.state->side_loaded + 1 == base.state->side_loaded,
              "a K_PSIDE row restored from its values whose S has y2 != 0: the row is skipped (one more), the load "
              "goes on: " + why(r4));
    }
}

// ---------------------------------------------------------------------------
// sidecorrupt: a corrupted table file of K_PSIDE rows (AC-08b): the load fails at a scan LevelDB cannot complete, the
// store is unreadable, it is moved aside to <dir>.corrupt-<unix s> with its files (nothing deleted) and an empty store
// opens in its place (the node starts on the joiner path).
// stateat: each stored state is asked at the position it stands after (ratchet_state_takeable). The vote's grid window is
// two positions long, so that a state after an even position, asked one position lower or higher, would stand after a
// window's end, where no tally is. A chain of 100 whose load restores the positions up to 36, and two side rows without
// placements, restored from their values, at 92 and 94.
void state_at_rows() {
    const KatNet net;
    const pb::RatchetParams rp{2, 8, 52};
    KatStoreNode sn(net, 64);
    sn.n.RP = rp;
    sn.n.tree = pb::CarrierTree(pb::kRuledLaneParams, net.pool_id, kLaneB0, kat_table(net), {}, rp, net.rules_g);
    store_chain(sn, 100, 0x75, 1, 14);
    KatNode& n = sn.n;
    std::vector<pb::Hash32> side;
    pb::LaneBatch b;
    bool rows = true;
    for (const std::uint64_t fork : {91u, 93u}) {
        const pb::CarrierBodyV3 c = scaffold_carrier(n, *n.store.best_at(fork), h_pos(fork + 1), 0x76, 51000 + fork, 3, {});
        rows = rows && place_direct(n, c).outcome == pb::WriteOutcome::SideBranch;
        side.push_back(pb::receipt_id(c.own));
        rows = rows && pb::put_side(b, 0, n.tree, n.store, n.bodies, side.back());
    }
    rows = rows && pb::commit_lane_batch(sn.kv, b);
    bool tallied = true;
    for (const pb::Hash32& id : side) {
        pb::CarrierRecord c = *pb::decode_pside(sn.kv.data.at(pb::store_keys::pside(0, id)));
        tallied = tallied && c.pos % 2 == 0 && !pb::decode_ratchet_state(*c.state).all.is_zero();
        c.placements.clear();
        sn.kv.data[pb::store_keys::pside(0, id)] = pb::encode_pside(c);
    }
    pb::LoadInputs in = inputs(KatNode(net, 64), 64);
    in.rp = rp;
    const pb::LoadResult r = pb::pathb_load(sn.kv, net.pool_id, net.rules_g, in);
    check(rows && tallied && !n.node(*n.store.best_at(36)).rs.all.is_zero() && n.node(*n.store.best_at(37)).rs.all.is_zero(),
          "stateat: set-up: a grid window of two positions, tallies after every even one");
    check(r.fault == pb::StoreFault::None && r.state && r.state->q0 == 37 && r.state->tree.best().pos == 100,
          "stateat: every restored state of the chain is taken at its own position: " + why(r));
    check(r.state && r.state->side_loaded == 2 && r.state->side_skipped == 0 && r.state->tree.find(side[0]) != nullptr
                  && r.state->tree.find(side[1]) != nullptr,
          "stateat: so are the two side rows restored from their values");
}

void side_corrupt() {
    namespace fs = std::filesystem;
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 300, 0xC3, 2, 73);
    const fs::path base = fs::temp_directory_path() / ("pathb_store_kat_sidecorrupt_" + std::to_string(::getpid()));
    fs::remove_all(base);
    const fs::path dir = base / pb::store_dir_name(net.pool_id, net.rules_g);
    fs::create_directories(dir);
    {
        std::unique_ptr<pb::PathbKv> db = pb::open_pathb_store(dir.string());
        pb::LaneBatch all;
        for (const auto& [k, v] : sn.kv.data) all.put(k, v);
        check(db && pb::commit_lane_batch(*db, all), "sidecorrupt: the store written");
    }
    std::set<fs::path> before;
    { std::unique_ptr<pb::PathbKv> db = pb::open_pathb_store(dir.string()); }  // the log into a table file
    for (const auto& de : fs::directory_iterator(dir))
        if (de.path().extension() == ".ldb") before.insert(de.path());
    {
        // K_PSIDE rows in a table file of their own
        std::unique_ptr<pb::PathbKv> db = pb::open_pathb_store(dir.string());
        pb::LaneBatch sides;
        for (std::uint64_t x = 1; x <= 300; ++x) {
            const std::optional<pb::CarrierRecord> c = pb::decode_pcarrier(sn.kv.data.at(pb::store_keys::pcarrier(0, x)));
            if (c) sides.put(pb::store_keys::pside(0, c->id), pb::encode_pside(*c));
        }
        check(db && pb::commit_lane_batch(*db, sides), "sidecorrupt: 300 K_PSIDE rows written");
    }
    { std::unique_ptr<pb::PathbKv> db = pb::open_pathb_store(dir.string()); }
    fs::path victim;
    std::uintmax_t vsz = 0;
    for (const auto& de : fs::directory_iterator(dir))
        if (de.path().extension() == ".ldb" && before.count(de.path()) == 0 && de.file_size() > vsz) {
            victim = de.path();
            vsz = de.file_size();
        }
    check(!victim.empty(), "sidecorrupt: the K_PSIDE table file");
    if (victim.empty()) return;
    {
        std::FILE* f = std::fopen(victim.string().c_str(), "r+b");
        std::vector<unsigned char> blk(64);
        std::fseek(f, static_cast<long>(vsz / 2), SEEK_SET);
        const std::size_t nr = std::fread(blk.data(), 1, blk.size(), f);
        for (std::size_t i = 0; i < nr; ++i) blk[i] ^= 0xa5;
        std::fseek(f, static_cast<long>(vsz / 2), SEEK_SET);
        std::fwrite(blk.data(), 1, nr, f);
        std::fclose(f);
    }
    std::unique_ptr<pb::PathbKv> db = pb::open_pathb_store(dir.string());
    check(db != nullptr, "sidecorrupt: the corrupted store opens");
    if (!db) return;
    KatNode probe(net, 64);
    const pb::LoadResult r = pb::pathb_load(*db, net.pool_id, net.rules_g, inputs(probe, 64));
    check(r.fault != pb::StoreFault::None && r.fault != pb::StoreFault::NoHead && !pb::store_readable(*db),
          "sidecorrupt: a load failure, a full scan fails: " + why(r));
    std::string moved, mwhy;
    db = pb::move_store_aside(std::move(db), dir.string(), 1000, moved, mwhy);
    check(db != nullptr && moved == dir.string() + ".corrupt-1000" && fs::exists(fs::path(moved) / victim.filename())
                  && pb::store_readable(*db) && !db->get(pb::store_keys::phead(0))
                  && pb::pathb_load(*db, net.pool_id, net.rules_g, inputs(probe, 64)).fault == pb::StoreFault::NoHead,
          "sidecorrupt: moved aside with its files, an empty store in its place: " + mwhy);
    db.reset();
    fs::remove_all(base);
}

// ---------------------------------------------------------------------------
// (10) a pruned store (prune_batch): K_PCARRIER below first deleted, [first, root) header records, the record at the
// root whole, K_PHEAD first_pos / root_pos / base_pos >= root; K_BLHASH, K_BLEAF and K_AR untouched. A store launched
// here (no AR seed) and a joined store (its AR seed below the pruned root) reload live-equal (the tree from the root,
// its retarget window from the records), the header records as prefix headers; the reloaded node places the next
// carriers as the live one. Each pruned root with H(root) + Fresh below the restart's P-37 floor at 6,200 (J 64).
std::size_t keys_under(const MemoryKv& kv, const std::string& prefix) {
    std::size_t n = 0;
    for (auto it = kv.data.lower_bound(prefix); it != kv.data.end() && it->first.compare(0, prefix.size(), prefix) == 0; ++it)
        ++n;
    return n;
}

std::vector<std::pair<std::uint64_t, std::uint64_t>> window_through(const pb::CarrierTree& t, const pb::Hash32& id) {
    std::vector<std::pair<std::uint64_t, std::uint64_t>> out;
    if (const auto e = t.window_entries(id, pb::kRuledLaneParams.retarget_span))
        for (const pb::RetargetEntry& r : *e) out.emplace_back(r.d, r.H);
    return out;
}

void pruned() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 6200, 0x87, 2, 27);
    KatNode& n = sn.n;
    const auto header_only = [](const std::optional<std::string>& v) {
        const std::optional<pb::CarrierRecord> c = v ? pb::decode_pcarrier(*v) : std::nullopt;
        return c && !c->state && c->kind == pb::RecordBody::Header && c->placements.empty();
    };
    const auto whole = [](const std::optional<std::string>& v) {
        const std::optional<pb::CarrierRecord> c = v ? pb::decode_pcarrier(*v) : std::nullopt;
        return c && c->state && c->kind == pb::RecordBody::Carrier;
    };
    {
        const std::uint64_t first = 100, root = 2400;  // first <= root + 1 - N_rt: the root's retarget window held
        MemoryKv kv = sn.kv;
        pb::StoreHead h = *pb::decode_phead(*kv.get(pb::store_keys::phead(0)));
        const std::size_t blhash = keys_under(kv, pb::lane_keys::blhash_prefix(0)),
                          bleaf = keys_under(kv, pb::lane_keys::bleaf_prefix(0));
        const std::optional<pb::LaneBatch> b = pb::prune_batch(0, h, n.tree, n.store, n.bodies, first, root);
        check(b && pb::commit_lane_batch(kv, *b), "(10) the prune batch of a store launched here commits");
        const pb::StoreHead hd = *pb::decode_phead(*kv.get(pb::store_keys::phead(0)));
        check(!kv.get(pb::store_keys::pcarrier(0, first - 1)) && header_only(kv.get(pb::store_keys::pcarrier(0, first)))
                      && header_only(kv.get(pb::store_keys::pcarrier(0, root - 1))) && whole(kv.get(pb::store_keys::pcarrier(0, root)))
                      && hd.first_pos == first && hd.root_pos == root && hd.base_pos >= root
                      && keys_under(kv, pb::lane_keys::blhash_prefix(0)) == blhash && keys_under(kv, pb::lane_keys::bleaf_prefix(0)) == bleaf
                      && keys_under(kv, pb::store_keys::ar_prefix(0)) == 0,
              "(10) records below first deleted, header records to the root, the root's whole; K_BLHASH, K_BLEAF untouched");
        Reloaded r = reload(net, kv, 64);
        check(r.r.fault == pb::StoreFault::None, "(10) the pruned store reloads: " + why(r.r));
        if (r.n) {
            const pb::Hash32 root_id = *n.store.best_at(root);
            check(lane_digest(*r.n) == lane_digest(n) && r.n->tree.genesis().id == root_id && r.n->store.first_record_pos() == first
                          && r.r.state->prefix_headers.size() == root - first && r.n->ar.rows().empty() && !r.n->ar.joiner_p0()
                          && window_through(r.n->tree, root_id) == window_through(n.tree, root_id)
                          && window_through(n.tree, root_id).size() == pb::kRuledLaneParams.retarget_span,
                  "(10) live-equal from the root (" + std::to_string(root) + "), the root's retarget window, the prefix headers, "
                  "the genesis AR");
            KatNode live(n);
            bool same = true;
            for (std::uint64_t k = 0; k < 5; ++k) {
                const pb::CarrierNode& best = live.tree.best();
                const pb::CarrierBodyV3 c = scaffold_carrier(live, best.id, h_pos(best.pos + 1), 0x88, 9000 + k, 2, {});
                same = same && place_direct(live, c).outcome == pb::WriteOutcome::Extended
                       && place_direct(*r.n, c).outcome == pb::WriteOutcome::Extended && lane_digest(live) == lane_digest(*r.n);
            }
            check(same, "(10) the reloaded node places the next carriers as the live one");
        }
    }
    {
        // a joined store (root 2,300, its AR seed there, base 3,600) pruned at root 2,450 (the seed below it;
        // H(2,450) + Fresh below the restart's P-37 floor at J 64), its records from 200 (the root's retarget window held)
        const std::uint64_t first = 200, root = 2450;
        MemoryKv kv = joined_shape(sn.kv, n, 2300, 3600);
        pb::StoreHead h = *pb::decode_phead(*kv.get(pb::store_keys::phead(0)));
        const std::string seed = *kv.get(pb::store_keys::ar(0, 2300));
        const std::optional<pb::LaneBatch> b = pb::prune_batch(0, h, n.tree, n.store, n.bodies, first, root);
        check(b && pb::commit_lane_batch(kv, *b) && kv.get(pb::store_keys::ar(0, 2300)) == seed,
              "(10) the prune batch of a joined store commits; its AR seed row kept");
        Reloaded r = reload(net, kv, 64);
        check(r.r.fault == pb::StoreFault::None, "(10) the pruned joined store reloads: " + why(r.r));
        if (r.n) {
            const pb::TipWindow a = n.window(n.tree.best().id), c = r.n->window(r.n->tree.best().id);
            check(a.ok() && c.ok() && a.window_root == c.window_root && a.mmr_root == c.mmr_root
                          && r.n->tree.best().id == n.tree.best().id && r.n->tree.best().rs == n.tree.best().rs
                          && r.n->tree.genesis().pos == root && r.n->ar.rows().size() == 1 && r.n->ar.joiner_p0() == 2301,
                  "(10) the pruned joined store: the live window and roots, S at the tip, AR = the joiner seed below the root");
        }
        // its root's S not takeable, a constructed S (no node takes one at join adoption or store load) with a kept or a
        // remembered level above 1: the state is refused and the load fails at the root (phase 1 starts above root + 1:
        // no fold reads it)
        for (const bool remembered : {false, true}) {
            MemoryKv k2 = kv;
            const pb::StoreHead hk = *pb::decode_phead(*k2.get(pb::store_keys::phead(0)));
            pb::CarrierRecord c = *pb::decode_pcarrier(k2.data[pb::store_keys::pcarrier(0, hk.root_pos)]);
            pb::RatchetState s = pb::decode_ratchet_state(*c.state);
            if (remembered)
                s.remembered.front() = pb::kLevelNextButOne;
            else
                s.levels.back() = pb::kLevelNextButOne;
            c.state = pb::encode_ratchet_state(s);
            k2.data[pb::store_keys::pcarrier(0, hk.root_pos)] = pb::encode_pcarrier(c);
            const Reloaded rr = reload(net, k2, 64);
            check(r.r.state && r.r.state->phase1_from > hk.root_pos + 1 && hk.root_pos == root
                          && rr.r.fault == pb::StoreFault::State && rr.r.at == hk.root_pos && !rr.n,
                  std::string("a pruned joined store whose root S has a ") + (remembered ? "remembered " : "")
                          + "level above 1: the state is refused, the load fails at the root: " + why(rr.r));
        }
    }
}

// ---------------------------------------------------------------------------
// (13) a passed vote: L 5, GRACE 20, TIMEOUT 130 (W_R 4, N_W 26). A node of a release without the attempt writes its
// store; its carriers' ballots name epoch 1 in window 0, so the attempt's activation position is 24, and S shows
// window 0 at every x below 31 x 5 = 155. J 64: q0 = tip - 63.
// ---------------------------------------------------------------------------
// One more carrier on n's best tip, its ballot naming `epoch`.
pb::CarrierBodyV3 vote_carrier(KatNode& n, std::uint16_t epoch) {
    const pb::CarrierNode& best = n.tree.best();
    const std::uint64_t x = best.pos + 1;
    pb::CarrierBodyV3 c = scaffold_carrier(n, best.id, h_pos(x), 0xB1, x, 1, {});
    c.own.side.ballot = pb::make_ballot(epoch, false);
    return c;
}

void passed_vote() {
    const KatNet net;
    const pb::RatchetParams rp{5, 20, 130};
    const pb::Hash32 r1 = seq32(0xA1);
    const pb::EpochTable none = kat_table(net);
    pb::EpochTable with = none;
    with.compiled.push_back(pb::CompiledEpoch{1, r1, std::nullopt});
    with.attempts.push_back(pb::Deployment{1, r1, pb::kKindVote, 0, 130, 0});
    const std::uint64_t h_act = pb::window_h_act(rp, 0);
    KatStoreNode sn(net, 64);
    sn.n.RP = rp;
    sn.n.tree = pb::CarrierTree(pb::kRuledLaneParams, net.pool_id, kLaneB0, none, {}, rp, net.rules_g);
    std::map<std::uint64_t, MemoryKv> at_tip;  // the store with its tip at each position below
    for (std::uint64_t x = 1; x <= 160; ++x) {
        if (sn.place(vote_carrier(sn.n, x < rp.window ? 1 : 0)).outcome != pb::WriteOutcome::Extended) {
            check(false, "(13) carrier not placed at " + std::to_string(x));
            return;
        }
        for (const std::uint64_t t : {20, 80, 100, 104, 153, 154, 160})
            if (t == x) at_tip.emplace(x, sn.kv);
    }
    check(h_act == 24 && sn.n.ar.rows().empty() && sn.n.tree.best().rs.epoch_cur == 0 && !sn.poisoned,
          "(13) the store's chain went past position 24 without activating");
    // past it, the position restored and not placed again (q0 37): the new fault, nothing written; a lane record beyond
    // leaf_count, which a load that passes deletes, stays
    {
        MemoryKv kv = at_tip.at(100);
        const pb::BmmrHead bh = *pb::decode_bmmr(kv.data[pb::lane_keys::bmmr(0)]);
        const std::string stale = pb::lane_keys::blhash(0, bh.leaf_count + 3);
        kv.data[stale] = pb::encode_blhash(seq32(0x5A));
        const pb::LaneKv before = kv.data;
        const std::uint64_t commits = kv.commits;
        const Reloaded r = reload_under(net, kv, 64, rp, with);
        check(r.r.fault == pb::StoreFault::Passed && r.r.at == 100 && !r.n && kv.data == before && kv.commits == commits,
              "(13) load_passed_fault: the tip past the activation position of the table's vote, which no replayed position "
              "reaches: Passed at the tip, the store unchanged: " + why(r.r));
        const Reloaded o = reload_under(net, kv, 64, rp, none);
        // at 101 the newest completed window is 19: window 0 is 20 back
        check(o.r.fault == pb::StoreFault::None && o.r.state && o.r.state->q0 == 37 && o.n && kv.data.count(stale) == 0
                      && o.n->tree.best().pos == 100 && o.n->tree.best().rs.remembered[30 - 20] == pb::kLevelNext,
              "(13) load_same_table: the same store loads under the table it was built with: " + why(o.r));
    }
    // a tip at a window's last position (104 of the window 100 .. 104): S has taken that window in, so the kept and the
    // remembered windows are those of tip + 1
    {
        MemoryKv kv = at_tip.at(104);
        const Reloaded r = reload_under(net, kv, 64, rp, with);
        check(r.r.fault == pb::StoreFault::Passed && r.r.at == 104 && !r.n,
              "(13) load_passed_window_end: the tip the last position of a window: Passed at the tip: " + why(r.r));
    }
    // the tip below the position: it loads, and the node activates there
    {
        MemoryKv kv = at_tip.at(20);
        Reloaded r = reload_under(net, kv, 64, rp, with);
        bool placed = r.r.fault == pb::StoreFault::None && r.n.has_value();
        while (placed && r.n->tree.best().pos < h_act)
            placed = place_direct(*r.n, vote_carrier(*r.n, 0)).outcome == pb::WriteOutcome::Extended;
        check(placed && r.n->ar.rows().size() == 1 && r.n->ar.rows()[0] == pb::ActivationRow{1, h_act, r1}
                      && r.n->tree.best().rs.epoch_cur == 1 && r.n->tree.best().rs.rules_cur == r1,
              "(13) load_before_position: the tip below the activation position: the store loads under the new table and "
              "the node activates at that position: " + why(r.r));
    }
    // the position inside q0 .. tip (q0 17): the replayed S differs there
    {
        MemoryKv kv = at_tip.at(80);
        const Reloaded r = reload_under(net, kv, 64, rp, with);
        check(r.r.fault == pb::StoreFault::Phase2 && r.r.at == h_act && r.r.check == 8 && !r.n,
              "(13) load_inside_replace: the activation position replayed: the state compare fails there: " + why(r.r));
    }
    // the last tip whose S shows window 0 at tip + 1 is 153; from 154 on the store loads under the new table
    {
        MemoryKv k153 = at_tip.at(153), k154 = at_tip.at(154), k160 = at_tip.at(160);
        const Reloaded r153 = reload_under(net, k153, 64, rp, with), r154 = reload_under(net, k154, 64, rp, with),
                       r160 = reload_under(net, k160, 64, rp, with);
        check(r153.r.fault == pb::StoreFault::Passed && r153.r.at == 153,
              "(13) load_after_forgotten: the window the oldest remembered one: Passed: " + why(r153.r));
        check(r154.n && r160.n && r160.n->tree.best().rs == sn.n.tree.best().rs && r160.n->ar.rows().empty()
                      && pb::h_hold(rp, r160.n->tree.best().rs, 161, with) == pb::kNoHold,
              "(13) load_after_forgotten: no level-1 window of the range in S: the store loads under the new table, no "
              "hold: " + why(r154.r) + ", " + why(r160.r));
    }
    // a node's start: where the load ends on the passed vote, at the tip (100, 153) or at the replayed position (80), it
    // names the position and the epoch the chain kept, and the store loads once more with the older table
    const auto start = [&](const std::map<std::uint64_t, MemoryKv>& stores, std::uint64_t tip, const pb::EpochTable& T) {
        MemoryKv kv = stores.at(tip);
        pb::LoadInputs in;
        in.rp = rp;
        in.T = T;
        in.journal_depth = 64;
        return pb::pathb_load_own_chain(kv, net.pool_id, net.rules_g, in);
    };
    {
        bool twice = true;
        std::string ends;
        for (const std::uint64_t t : {80, 100, 153}) {
            const pb::LoadResult r = start(at_tip, t, with);
            ends += " " + why(r);
            twice = twice && r.fault == pb::StoreFault::None && r.state && r.past_vote && r.past_vote->h_act == h_act
                    && r.past_vote->epoch == 0 && r.state->tree.best().pos == t && r.state->ar.rows().empty()
                    && r.state->tree.epoch_table().attempts.empty()
                    && r.state->tree.epoch_table().compiled.size() == with.compiled.size()
                    && !pb::hold(rp, r.state->tree.best().rs, t, r.state->tree.epoch_table())
                    && pb::hold(rp, r.state->tree.best().rs, t, with);
        }
        check(twice, "(13) cform_second_load: a chain past the position without the rules loads with the older table: the node "
                     "goes on with it, no hold, nothing activated; the result names position 24 and epoch 0:" + ends);
        bool once = true;
        ends.clear();
        for (const std::uint64_t t : {20, 154, 160}) {
            const pb::LoadResult r = start(at_tip, t, with);
            ends += " " + why(r);
            once = once && r.fault == pb::StoreFault::None && r.state && !r.past_vote && r.state->tree.best().pos == t
                   && r.state->tree.epoch_table().attempts.size() == with.attempts.size();
        }
        check(once, "(13) cform_second_load: a tip below the position, and one whose S shows the window no more: one load, the "
                    "full table:" + ends);
    }
    // the next program's table: without the attempt, or with a later one for the same epoch (the last one counts; the old
    // window lies before its start, the first window after the tip 100)
    {
        pb::EpochTable later = with;
        const std::uint64_t from = (100 / rp.window + 1) * rp.window;
        later.attempts.push_back(pb::Deployment{1, r1, pb::kKindVote, from, from + rp.timeout, 0});
        bool plain = true;
        std::string ends;
        for (const std::uint64_t t : {80, 100})
            for (const pb::EpochTable* T : {&none, static_cast<const pb::EpochTable*>(&later)}) {
                const pb::LoadResult r = start(at_tip, t, *T);
                ends += " " + why(r);
                plain = plain && r.fault == pb::StoreFault::None && r.state && !r.past_vote
                        && r.state->tree.best().pos == t && r.state->ar.rows().empty()
                        && r.state->tree.epoch_table().attempts.size() == T->attempts.size()
                        && pb::h_hold(rp, r.state->tree.best().rs, t + 1, *T) == pb::kNoHold;
            }
        check(plain, "(13) next_program_reads_old_chain: the store of the old chain loads at once under both tables, no hold:"
                             + ends);
        // an activated node's store (its carriers from 24 on state epoch 1) under the same two tables
        KatStoreNode up(net, 64);
        up.n.RP = rp;
        up.n.tree = pb::CarrierTree(pb::kRuledLaneParams, net.pool_id, kLaneB0, with, {}, rp, net.rules_g);
        std::map<std::uint64_t, MemoryKv> up_tip;
        for (std::uint64_t x = 1; x <= 100; ++x) {
            pb::CarrierBodyV3 c = vote_carrier(up.n, x < rp.window || x >= h_act ? 1 : 0);
            if (x >= h_act) c.own.side.rules_epoch = 1;
            if (up.place(c).outcome != pb::WriteOutcome::Extended) {
                check(false, "(13) activated carrier not placed at " + std::to_string(x));
                return;
            }
            if (x == 80 || x == 100) up_tip.emplace(x, up.kv);
        }
        const pb::LoadResult same = start(up_tip, 80, with);
        check(up.n.ar.rows().size() == 1 && up.n.ar.rows()[0] == pb::ActivationRow{1, h_act, r1} && same.state && !same.past_vote,
              "(13) next_program_reads_old_chain: set-up: an activated store loads under its own table: " + why(same));
        bool joins = true, holds = true;
        for (const pb::EpochTable* T : {&none, static_cast<const pb::EpochTable*>(&later)}) {
            const pb::LoadResult in_tail = start(up_tip, 80, *T), below = start(up_tip, 100, *T);
            joins = joins && in_tail.fault == pb::StoreFault::Phase2 && in_tail.at == h_act && in_tail.check == 8
                    && !in_tail.past_vote && !in_tail.state;
            // without the attempt the rules of the state are not the table's: it holds; with a later attempt for the same
            // rules it works on
            holds = holds && below.fault == pb::StoreFault::None && below.state && !below.past_vote
                    && pb::hold(rp, below.state->tree.best().rs, 100, *T) == T->attempts.empty();
        }
        check(joins, "(13) next_program_reads_old_chain: an activated store, the position in the replayed tail: the load fails "
                     "there under both tables and is not tried again: the node joins");
        check(holds, "(13) next_program_reads_old_chain: an activated store, the position below the tail: it loads; without the "
                     "attempt the node holds at once, with a later attempt for the same rules it works on");
    }
}


// ---------------------------------------------------------------------------
// (12) the restart's P-37 floor (pathb_load step 5): f = max(b0, H(max(L - J - J_0, first_pos)) - 2 x (F + Fresh) + 1)
// at the best tip L; phase 1 from s2 = the first position above the tree root with H(x) >= f - Fresh; the stored
// placements of the bins >= f; the restored store's entry_floor() = f. The twin: the never-restarted node that wrote
// the store (J_0 = 1,152 for its journal and view horizon); its store reloads at J 64 or J_0.
namespace eb {

const pb::LaneParams& P = pb::kRuledLaneParams;

std::uint64_t j0() { return pb::journal_j0(P, pb::kSealDepth); }

// H(x) on a node's best chain.
std::uint64_t H_at(const KatNode& n, std::uint64_t x) { return n.tree.find(*n.store.best_at(x))->H; }

// The restart's floor at the best tip L with journal depth J (first: the store's first record).
std::uint64_t floor_of(const KatNode& n, std::uint64_t L, std::uint64_t J, std::uint64_t first = 0) {
    const std::uint64_t back = J + j0();
    const std::uint64_t at = std::max(L > back ? L - back : 0, first);
    const std::uint64_t a = H_at(n, at);
    const std::uint64_t span2 = 2 * (P.open_bins + P.fresh_max);
    return std::max<std::uint64_t>(kLaneB0, (a > span2 ? a - span2 : 0) + 1);
}

// s2: the first position above root_pos with H(x) >= f - Fresh.
std::uint64_t s2_of(const KatNode& n, std::uint64_t f, std::uint64_t root_pos, std::uint64_t L) {
    std::uint64_t x = root_pos + 1;
    if (f <= P.fresh_max) return x;
    while (x <= L && H_at(n, x) < f - P.fresh_max) ++x;
    return x;
}

// The first position with H(x) >= h.
std::uint64_t pos_of_H(const KatNode& n, std::uint64_t h, std::uint64_t L) {
    std::uint64_t x = 1;
    while (x <= L && H_at(n, x) < h) ++x;
    return x;
}

// One chain of 6,000 positions (two receipts per carrier at most) written by a node with J_0; the store and the twin
// at 3,960, 4,000 and 4,300 kept.
struct Chain {
    KatNet net;
    std::optional<KatStoreNode> sn;
    MemoryKv kv3960, kv4000, kv4300;
    std::optional<KatNode> t4000, t4300;
};

Chain& chain() {
    static Chain* c = [] {
        auto* x = new Chain;
        x->sn.emplace(x->net, 1152);
        store_chain(*x->sn, 3960, 0xE1, 2, 1201);
        x->kv3960 = x->sn->kv;
        store_chain(*x->sn, 40, 0xE1, 2, 1202);
        x->kv4000 = x->sn->kv;
        x->t4000.emplace(x->sn->n);
        store_chain(*x->sn, 300, 0xE1, 2, 1203);
        x->kv4300 = x->sn->kv;
        x->t4300.emplace(x->sn->n);
        store_chain(*x->sn, 1700, 0xE1, 2, 1204);
        check(x->sn->n.tree.best().pos == 6000, "eb chain: 6,000 positions");
        return x;
    }();
    return *c;
}

// The header variant of a carrier as served by `peer`.
pb::HeaderVariant variant_of(const KatNet& net, const pb::CarrierBodyV3& c, std::uint64_t peer) {
    pb::HeaderVariant y;
    y.header = pb::header_of(c);
    y.id = pb::receipt_id(c.own);
    y.digest = *pb::header_digest(y.header);
    y.peers = {peer};
    y.height = h_of(net, c.own);
    return y;
}

// The header of c served by `peer`, bound through bind_walked (its body set with it).
struct HeaderBound {
    pb::BindReport rep;
    bool placed = false;
};
HeaderBound by_header(KatNode& n, const pb::CarrierBodyV3& c, std::uint64_t peer) {
    HeaderBound out;
    const pb::Hash32 id = pb::receipt_id(c.own);
    const pb::CarrierHeader h = pb::header_of(c);
    n.headers.add(peer, h, h_of(*n.net, c.own), true);
    if (!c.carried.empty()) n.headers.add_body_set(peer, id, c.carried, pb::header_digest(h));
    out.rep = pb::bind_walked(n.env(), pb::NodeRefs{n.tree, n.store, n.ar, n.headers, n.bodies}, {id});
    out.placed = n.tree.find(id) != nullptr;
    return out;
}

bool same_entries(const KatNode& a, const KatNode& b, const pb::Hash32& at, std::uint64_t bin) {
    const pb::LaneView va = a.store.view_at(at), vb = b.store.view_at(at);
    if (!va.ok() || !vb.ok() || !vb.entries_held(bin)) return false;
    const std::vector<const pb::Placement*> ea = va.entries(bin, va.pos()), e2 = vb.entries(bin, vb.pos());
    if (ea.size() != e2.size()) return false;
    for (std::size_t i = 0; i < ea.size(); ++i)
        if (ea[i]->id != e2[i]->id || ea[i]->q != e2[i]->q || ea[i]->p_own != e2[i]->p_own || ea[i]->live != e2[i]->live)
            return false;
    return true;
}

// The best tip, its S, its window and roots, and the entries of the bins open at it (the AR rows aside: a joined
// store holds its joiner seed).
bool live_equal(KatNode& a, KatNode& b) {
    const pb::CarrierNode& x = a.tree.best();
    const pb::CarrierNode& y = b.tree.best();
    if (x.id != y.id || !(x.rs == y.rs)) return false;
    const pb::TipWindow wa = a.window(x.id), wb = b.window(y.id);
    if (!wa.ok() || !wb.ok() || wa.window_root != wb.window_root || wa.mmr_root != wb.mmr_root) return false;
    for (std::uint64_t bin = x.H - P.open_bins + 1; bin <= x.H + P.fresh_max; ++bin)
        if (!same_entries(a, b, x.id, bin)) return false;
    return true;
}

std::string verdict_of(const pb::AdmitResult& r) {
    return std::string(verdict_name(r.verdict)) + " row " + std::to_string(static_cast<int>(r.row));
}

// ---------------------------------------------------------------------------
// closure: a restarted full node (not joined) whose first Closure carrier c1 has H(f) < H(root), f = parent(c1) =
// root - J_0 + 8 in [root - J_0, root) (window(f) reads bins below H(root) - F + 1): the header binds and c1 is placed
// as at the twin, no BAN, no alarm; window(f) (window_root) and the canonical coinbase on it equal the twin's. At J 64
// (L 4,000) and J_0 (L 6,000).
void closure_below_root_at(const MemoryKv& kv, KatNode& twin, std::uint64_t J, std::uint64_t L) {
    const KatNet& net = chain().net;
    const std::string tag = "eb closure (J " + std::to_string(J) + ", L " + std::to_string(L) + "): ";
    MemoryKv k = kv;
    Reloaded r = reload(net, k, J);
    check(r.n.has_value() && r.r.state->q0 == L - J + 1, tag + "the store reloads at root L - J: " + why(r.r));
    if (!r.n) return;
    const std::uint64_t root = L - J;
    const std::uint64_t fpos = root - j0() + 8;
    const pb::Hash32 fid = *twin.store.best_at(fpos);
    check(H_at(twin, fpos) < H_at(twin, root) && fpos + j0() >= root,
          tag + "f " + std::to_string(fpos) + " in [root - J_0, root), H(f) " + std::to_string(H_at(twin, fpos) - kLaneB0)
                  + " < H(root) " + std::to_string(H_at(twin, root) - kLaneB0) + " (above b0)");
    const pb::CarrierBodyV3 c1 = carrier_on(twin, fid, twin.node(fid).h + 1, {}, 3, 0xE1000 + J);
    KatNode tw(twin), rs(*r.n);
    const HeaderBound bt = by_header(tw, c1, 7), br = by_header(rs, c1, 7);
    check(bt.placed && bt.rep.banned.empty(), tag + "the twin binds the header and places c1");
    check(br.placed == bt.placed && br.rep.banned.empty() && br.rep.struck.empty()
                  && pb::coinbase_internal_count(rs.alarm) == 0,
          tag + "the restarted node binds the header and places c1 as the twin: no BAN ("
                  + std::to_string(br.rep.banned.size()) + " banned), no alarm");
    const pb::TipWindow wt = twin.window(fid), wr = r.n->window(fid);
    const pb::CarrierBodyV3 c1r = carrier_on(*r.n, fid, twin.node(fid).h + 1, {}, 3, 0xE1000 + J);
    check(wt.ok() && wr.ok() && wt.window_root == wr.window_root && frame_of(c1r) == frame_of(c1),
          tag + "window(f) and the canonical coinbase on it equal the twin's");
}
void closure_below_root() {
    Chain& c = chain();
    closure_below_root_at(c.kv4000, *c.t4000, 64, 4000);
    closure_below_root_at(c.sn->kv, c.sn->n, 1152, 6000);
}

// ---------------------------------------------------------------------------
// edges (J 64, L 4,000; J 1,152, L 6,000): the restarted store (no adopt bound, root_pos() = base_pos() = R = L - J)
// and side branches forking at the edges of [R - J_0, R): P = R - J_0 (the lowest fork of the view horizon) and
// P = R - 1. On each P (r: the deepest fresh receipt, its tip t the lowest position at or above pos(P) - J_0 with
// h(t) + Fresh >= H(P) - F + 1, h(r) = max(H(P) - F + 1, h(t))):
//   window(P) and window(t): window_root and mmr_root equal (the bins read and the oldest bin read printed);
//   on P    c_own (c1 with its own coinbase paying window(L)): BAN row 10 body 0; c_rcv (carrying r' whose coinbase
//           pays window(L)): BAN row 26 body 1;
//   c1      the side carrier on P carrying r: placed as at the twin; mmr_root and leaf_count at c1 (one bin sealed
//           there), no pending bin, window(c1) equal;
//   on c1   carriers carrying r2 (tip c1, h(r2) = h(c1)) and r3 (the deepest fresh receipt of a carrier on c1):
//           c2_root (own mmr_root byte 0 ^ 1): BAN row 10 body 0; c2_cb (own coinbase paying window(L)): BAN row 10
//           body 0; c2_rcv (r2' pays window(L)): BAN row 26; c2_rroot (r2's mmr_root byte 0 ^ 1): BAN row 27; c2_ok:
//           placed as at the twin, mmr_root, leaf_count and window(c2_ok) equal;
//   c1 and c2_ok built on the restarted store (their canonical coinbases) are the twin's; no alarm at the restarted
//   store. P - 1 below R - J_0: outside the view horizon; a carrier on it is not placed (at a twin with the same
//   base_pos() as well, the same word and outcome). Also on a chain whose windows read sealed buckets far below their
//   open bins (D_net 100 x the default).
bool same_word(const pb::AdmitResult& a, const pb::AdmitResult& b) {
    return a.verdict == b.verdict && a.row == b.row && a.body == b.body && a.missing == b.missing;
}

// The deepest tip of a fresh receipt carried on a parent at position pp with record Hp (a best-chain tip at or below
// min(pp, the best-chain part of the branch)): the lowest position at or above pp - J_0 with h(t) + Fresh >= Hp - F +
// 1; h(r) = max(Hp - F + 1, h(t)). `top`: the highest best-chain position it may take.
std::pair<pb::Hash32, std::uint64_t> deepest_tip(const KatNode& n, std::uint64_t pp, std::uint64_t Hp, std::uint64_t top) {
    const std::uint64_t lowest = Hp - P.open_bins + 1;
    std::uint64_t x = pp - j0();
    while (x < top && n.node(*n.store.best_at(x)).h + P.fresh_max < lowest) ++x;
    const pb::Hash32 t = *n.store.best_at(x);
    return {t, std::max(lowest, n.node(t).h)};
}

struct EdgeBodies {
    bool ok = false;
    pb::Hash32 pid{}, tid{}, c1id{};
    std::uint64_t h_r = 0;
    pb::ReceiptBodyV3 rr;
    pb::CarrierBodyV3 c1, c_own, c_rcv, c2_ok, c2_root, c2_cb, c2_rcv, c2_rroot, c_deep;
};

// The bodies of one edge built on a copy of `n` (c1 placed there to build the carriers on it).
EdgeBodies edge_bodies(const KatNode& n, std::uint64_t fpos, std::uint64_t nonce) {
    EdgeBodies e;
    const KatNet& net = *n.net;
    KatNode b(n);
    const pb::TipWindow wl = b.window(n.tree.best().id);
    const auto pay_l = [&](pb::ReceiptBodyV3& r, const pb::Hash32& tip, std::uint64_t h) {
        return wl.ok() && commit_miner_tx(r, *wl.window, tip, r.blob.prev_id, h, net.book, net.author);
    };
    const auto flip_mmr = [](pb::ReceiptBodyV3& r) { r.side.mmr_root[0] ^= 1; };
    e.pid = *n.store.best_at(fpos);
    const std::uint64_t h1 = n.node(e.pid).h + 1;
    std::tie(e.tid, e.h_r) = deepest_tip(n, fpos, n.node(e.pid).H, fpos);
    e.rr = body_on(b, e.tid, e.h_r, 5, nonce + 1);
    pb::ReceiptBodyV3 rbad = body_on(b, e.tid, e.h_r, 6, nonce + 2);
    bool ok = pay_l(rbad, e.tid, e.h_r);
    e.c1 = carrier_on(b, e.pid, h1, {e.rr}, 7, nonce + 3);
    e.c_own = carrier_on(b, e.pid, h1, {e.rr}, 8, nonce + 4);
    ok = pay_l(e.c_own.own, e.pid, h1) && ok;
    e.c_rcv = carrier_on(b, e.pid, h1, {rbad}, 9, nonce + 5);
    if (fpos > 0) {
        const pb::Hash32 q = *n.store.best_at(fpos - 1);
        e.c_deep = carrier_on(b, q, n.node(q).h + 1, {}, 19, nonce + 15);
    }
    ok = admit_place(b, e.c1, pb::CarrierRole::Closure).placed && ok;
    e.c1id = pb::receipt_id(e.c1.own);
    const std::uint64_t hc1 = b.node(e.c1id).h, h2 = hc1 + 1;
    const auto [t3, h3] = deepest_tip(n, fpos + 1, b.node(e.c1id).H, fpos);
    const pb::ReceiptBodyV3 r2 = body_on(b, e.c1id, hc1, 10, nonce + 6);
    const pb::ReceiptBodyV3 r3 = body_on(b, t3, h3, 11, nonce + 7);
    pb::ReceiptBodyV3 r2bad = body_on(b, e.c1id, hc1, 12, nonce + 8);
    ok = pay_l(r2bad, e.c1id, hc1) && ok;
    const pb::ReceiptBodyV3 r2root = body_on(b, e.c1id, hc1, 13, nonce + 9, {}, flip_mmr);
    e.c2_ok = carrier_on(b, e.c1id, h2, {r2, r3}, 14, nonce + 10);
    e.c2_root = carrier_on(b, e.c1id, h2, {r2, r3}, 15, nonce + 11, {}, flip_mmr);
    e.c2_cb = carrier_on(b, e.c1id, h2, {r2, r3}, 16, nonce + 12);
    ok = pay_l(e.c2_cb.own, e.c1id, h2) && ok;
    e.c2_rcv = carrier_on(b, e.c1id, h2, {r2bad, r3}, 17, nonce + 13);
    e.c2_rroot = carrier_on(b, e.c1id, h2, {r2root, r3}, 18, nonce + 14);
    e.ok = ok;
    return e;
}

// Admitted and placed at both stores: the same word, placed; the view at c: no pending bin, the fork at fpos, the
// leaf count one above its parent's, mmr_root and window(c) equal.
bool placed_as_twin(KatNode& tw, KatNode& rs, const pb::CarrierBodyV3& c, std::uint64_t fpos, std::string& d) {
    const Admitted at = admit_place(tw, c, pb::CarrierRole::Closure), ar = admit_place(rs, c, pb::CarrierRole::Closure);
    d = desc(at.r) + " / " + desc(ar.r);
    const pb::Hash32 id = pb::receipt_id(c.own);
    const pb::LaneView vt = tw.store.view_at(id), vr = rs.store.view_at(id);
    if (!(at.r.verdict == pb::AdmitVerdict::AdmitCarrier && same_word(at.r, ar.r) && at.placed && ar.placed && vt.ok()
          && vr.ok()))
        return false;
    const pb::LaneView pv = rs.store.view_at(c.own.side.tip);
    const pb::TipWindow wt = tw.window(id), wr = rs.window(id);
    return vr.fork_pos() == fpos && !vr.pending_bin() && pv.ok() && vr.leaf_count() == pv.leaf_count() + 1
           && vr.leaf_count() == vt.leaf_count() && vr.mmr_root() == vt.mmr_root() && wt.ok() && wr.ok()
           && wr.window_root == wt.window_root && wr.mmr_root == wt.mmr_root;
}

void edges_at(const MemoryKv& kv, KatNode& twin, std::uint64_t J, std::uint64_t L, std::uint64_t seed, const std::string& shape) {
    const KatNet& net = *twin.net;
    const std::string tag0 = "eb edges (J " + std::to_string(J) + ", L " + std::to_string(L) + shape + "): ";
    MemoryKv k = kv;
    Reloaded r = reload(net, k, J);
    const std::uint64_t R = L - J;
    check(r.n && r.n->store.root_pos() == R && r.n->store.base_pos() == R && !r.n->store.adopt_bound()
                  && r.n->store.fork_in_view(R - j0()) && !r.n->store.fork_in_view(R - j0() - 1),
          tag0 + "the store reloads: root_pos() = base_pos() = L - J, no adopt bound, the lowest fork in view R - J_0 ("
                  + why(r.r) + ")");
    if (!r.n) return;
    const std::uint64_t f = r.n->store.entry_floor();
    for (const std::uint64_t fpos : {R - j0(), R - 1}) {
        const std::string tag = tag0 + (fpos == R - 1 ? "P = R - 1 (" : "P = R - J_0 (") + std::to_string(fpos) + "): ";
        const EdgeBodies e = edge_bodies(twin, fpos, seed + 64 * fpos);
        const EdgeBodies er = edge_bodies(*r.n, fpos, seed + 64 * fpos);
        const std::uint64_t tpos = twin.node(e.tid).pos;
        check(e.ok && er.ok && fpos - tpos <= j0(), tag + "the bodies built (t at pos(P) - " + std::to_string(fpos - tpos) + ")");
        if (!e.ok) continue;
        {
            KatNode tw(twin), rs(*r.n);
            const pb::TipWindow wpt = tw.window(e.pid), wpr = rs.window(e.pid), wtt = tw.window(e.tid), wtr = rs.window(e.tid);
            std::printf("  %sP %llu: t %llu, f b0 + %llu; window(t): %llu bins read, oldest bin b0 + %llu, its oldest "
                        "open bin f + %llu\n",
                        tag0.c_str(), (unsigned long long)fpos, (unsigned long long)tpos, (unsigned long long)(f - kLaneB0),
                        (unsigned long long)wtt.bins_read, (unsigned long long)(wtt.oldest_bin - kLaneB0),
                        (unsigned long long)(twin.node(e.tid).H - P.open_bins + 1 - f));
            check(wpt.ok() && wpr.ok() && wpt.window_root == wpr.window_root && wpt.mmr_root == wpr.mmr_root && wtt.ok()
                          && wtr.ok() && wtt.window_root == wtr.window_root && wtt.mmr_root == wtr.mmr_root
                          && wtr.oldest_bin == wtt.oldest_bin,
                  tag + "window(P) and window(t): the twin's window_root and mmr_root");
            for (const bool own : {true, false}) {
                const std::vector<std::uint8_t> fr = frame_of(own ? e.c_own : e.c_rcv);
                const pb::AdmitResult at = pb::admit_carrier(tw.env(), fr, pb::CarrierRole::Closure);
                const pb::AdmitResult ar = pb::admit_carrier(rs.env(), fr, pb::CarrierRole::Closure);
                check(at.verdict == pb::AdmitVerdict::Ban && at.row == (own ? pb::RowId::R10 : pb::RowId::R26)
                              && at.body == (own ? 0u : 1u) && same_word(at, ar),
                      tag + "on P: " + (own ? "c_own (its coinbase pays window(L))" : "c_rcv (r' pays window(L))")
                              + ": the twin's word (" + desc(at) + " / " + desc(ar) + ")");
            }
        }
        KatNode tw(twin), rs(*r.n);
        std::string d;
        const bool c1_ok = placed_as_twin(tw, rs, e.c1, fpos, d);
        check(c1_ok,
              tag + "c1 (carrying r) on P: placed as at the twin (" + d + "), mmr_root at c1 (one bin sealed there), no "
                    "pending bin, window(c1) the twin's");
        {
            const pb::TipWindow wt = tw.window(e.c1id), wr = rs.window(e.c1id);
            check(wt.ok() && wr.ok() && wt.window_root == wr.window_root && wt.mmr_root == wr.mmr_root,
                  tag + "window(c1) (the side tip): the twin's window_root and mmr_root");
        }
        struct Ban {
            const pb::CarrierBodyV3* c;
            pb::RowId row;
            bool own;
            const char* what;
        };
        for (const Ban& b : {Ban{&e.c2_root, pb::RowId::R10, true, "c2_root (own mmr_root byte 0 ^ 1)"},
                             Ban{&e.c2_cb, pb::RowId::R10, true, "c2_cb (own coinbase pays window(L))"},
                             Ban{&e.c2_rcv, pb::RowId::R26, false, "c2_rcv (r2' on c1 pays window(L))"},
                             Ban{&e.c2_rroot, pb::RowId::R27, false, "c2_rroot (r2's mmr_root byte 0 ^ 1)"}}) {
            const std::vector<std::uint8_t> fr = frame_of(*b.c);
            const pb::AdmitResult at = pb::admit_carrier(tw.env(), fr, pb::CarrierRole::Closure);
            const pb::AdmitResult ar = pb::admit_carrier(rs.env(), fr, pb::CarrierRole::Closure);
            check(at.verdict == pb::AdmitVerdict::Ban && at.row == b.row && (b.own ? at.body == 0 : at.body >= 1)
                          && same_word(at, ar),
                  tag + "on c1: " + b.what + ": the twin's word (" + desc(at) + " / " + desc(ar) + ")");
        }
        const bool c2_placed = placed_as_twin(tw, rs, e.c2_ok, fpos, d);
        check(c2_placed,
              tag + "c2_ok (carrying r2, r3) on c1: placed as at the twin (" + d + "), mmr_root at c2_ok, no pending bin, "
                    "window(c2_ok) the twin's");
        check(bytes_of(er.rr) == bytes_of(e.rr) && frame_of(er.c1) == frame_of(e.c1) && frame_of(er.c2_ok) == frame_of(e.c2_ok)
                      && rs.alarm.count() == 0,
              tag + "r, c1 and c2_ok built on the restarted store (their canonical coinbases) are the twin's; no alarm");
        if (fpos == R - j0()) {
            KatNode t2(twin), r2(*r.n);
            const std::uint64_t q = fpos - 1;
            const Admitted at = admit_place(t2, e.c_deep, pb::CarrierRole::Closure);
            const Admitted ar = admit_place(r2, e.c_deep, pb::CarrierRole::Closure);
            const pb::Hash32 id = pb::receipt_id(e.c_deep.own);
            const bool rs_deep = !r2.store.fork_in_view(q) && !ar.placed && r2.store.view_at(id).status() != pb::ViewStatus::Ok;
            const bool tw_deep = !t2.store.fork_in_view(q) && !at.placed && same_word(at.r, ar.r) && at.w.outcome == ar.w.outcome;
            const bool same_base = twin.store.base_pos() == R;  // a twin with a larger J holds P - 1 in its view
            check(rs_deep && (!same_base || tw_deep),
                  tag + "P - 1 = " + std::to_string(q) + ": outside the view horizon, a carrier on it not placed ("
                          + desc(ar.r)
                          + (same_base ? "; at the twin as well: " + desc(at.r)
                                       : "; the twin's view (base_pos() " + std::to_string(twin.store.base_pos()) + ") holds it")
                          + ")");
        }
    }
}
// A chain of 4,000 positions on a net whose Monero difficulty is 100 x the default (coverage = 2 x D_net): windows
// read their open bins and sealed buckets far below them; written by a node with J 64.
struct DeepChain {
    KatNet net{kMonDiff * 100};
    std::optional<KatStoreNode> sn;
};
DeepChain& deep_chain() {
    static DeepChain* c = [] {
        auto* x = new DeepChain;
        x->sn.emplace(x->net, 64);
        store_chain(*x->sn, 4000, 0xE7, 2, 1301);
        check(x->sn->n.tree.best().pos == 4000, "eb deep chain: 4,000 positions");
        return x;
    }();
    return *c;
}
void edges() {
    Chain& c = chain();
    edges_at(c.kv4000, *c.t4000, 64, 4000, 0xED0000, "");
    edges_at(c.sn->kv, c.sn->n, 1152, 6000, 0xED80000, "");
    DeepChain& d = deep_chain();
    edges_at(d.sn->kv, d.sn->n, 64, 4000, 0xEE00000, ", D_net 100 x");
}

// ---------------------------------------------------------------------------
// oldbranch (J 64, L 4,000; J 1,152, L 6,000): side carriers s forking at R - J_0 and R - 1 (R = L - J), each carrying
// one receipt, placed at the twin and written as K_PSIDE rows; the store restarted at J: each s in the tree, not in
// the BinStore (its fork below base_pos()). A carrier on s carrying a receipt on s: c3_ok (the twin: CARRIER) and c3_bad
// (its own coinbase paying window(L); the twin: BAN row 10 body 0); at the restarted store, in the role Closure and
// in the role Frame: DEFER, never BAN; bind_walked of their headers bans nobody and places nothing.
void old_branch_at(const MemoryKv& kv0, const KatNode& twin0, std::uint64_t J, std::uint64_t L, std::uint64_t seed) {
    const KatNet& net = *twin0.net;
    const std::uint64_t R = L - J;
    const std::string tag0 = "eb oldbranch (J " + std::to_string(J) + ", L " + std::to_string(L) + "): ";
    KatNode tw(twin0);
    MemoryKv kv = kv0;
    pb::LaneBatch b;
    bool ok = true;
    std::vector<std::pair<std::uint64_t, pb::Hash32>> sides;
    for (const std::uint64_t fpos : {R - j0(), R - 1}) {
        const pb::Hash32 pid = *tw.store.best_at(fpos);
        const pb::ReceiptBodyV3 rr = body_on(tw, pid, tw.node(pid).h, 4, seed + 8 * fpos + 1);
        const pb::CarrierBodyV3 sc = carrier_on(tw, pid, tw.node(pid).h + 1, {rr}, 3, seed + 8 * fpos + 2);
        const Admitted a = admit_place(tw, sc, pb::CarrierRole::Closure);
        const pb::Hash32 sid = pb::receipt_id(sc.own);
        ok = a.placed && a.w.outcome == pb::WriteOutcome::SideBranch && pb::put_side(b, 0, tw.tree, tw.store, tw.bodies, sid) && ok;
        sides.emplace_back(fpos, sid);
    }
    ok = pb::commit_lane_batch(kv, b) && ok;
    Reloaded r = reload(net, kv, J);
    check(ok && r.n && r.r.state->side_loaded == 2 && r.n->store.base_pos() == R,
          tag0 + "two side carriers placed at the twin and written as K_PSIDE rows; the store reloads with both ("
                  + why(r.r) + ")");
    if (!r.n) return;
    const pb::TipWindow wl = tw.window(tw.tree.best().id);
    for (const auto& [fpos, sid] : sides) {
        const std::string tag = tag0 + (fpos == R - 1 ? "s on R - 1 (" : "s on R - J_0 (") + std::to_string(fpos) + "): ";
        check(r.n->tree.find(sid) != nullptr && r.n->store.view_at(sid).status() == pb::ViewStatus::Unknown
                      && fpos < r.n->store.base_pos(),
              tag + "s in the tree, not in the BinStore (its fork below base_pos())");
        const std::uint64_t h3 = tw.node(sid).h + 1;
        const pb::ReceiptBodyV3 r3 = body_on(tw, sid, tw.node(sid).h, 6, seed + 8 * fpos + 3);
        const pb::CarrierBodyV3 c3_ok = carrier_on(tw, sid, h3, {r3}, 7, seed + 8 * fpos + 4);
        pb::CarrierBodyV3 c3_bad = carrier_on(tw, sid, h3, {r3}, 8, seed + 8 * fpos + 5);
        const bool cb = wl.ok() && commit_miner_tx(c3_bad.own, *wl.window, sid, c3_bad.own.blob.prev_id, h3, net.book, net.author);
        for (const bool bad : {false, true}) {
            const pb::CarrierBodyV3& c3 = bad ? c3_bad : c3_ok;
            KatNode t2(tw), rs(*r.n);
            const pb::AdmitResult at = pb::admit_carrier(t2.env(), frame_of(c3), pb::CarrierRole::Closure);
            const pb::AdmitResult ac = pb::admit_carrier(rs.env(), frame_of(c3), pb::CarrierRole::Closure);
            const pb::AdmitResult af = pb::admit_carrier(rs.env(), frame_of(c3), pb::CarrierRole::Frame);
            KatNode rs2(*r.n);
            const HeaderBound hb = by_header(rs2, c3, 9);
            const bool twin_word = bad ? at.verdict == pb::AdmitVerdict::Ban && at.row == pb::RowId::R10 && at.body == 0
                                       : at.verdict == pb::AdmitVerdict::AdmitCarrier;
            std::printf("  %s%s: the twin %s; restarted: Closure %s, Frame %s\n", tag.c_str(), bad ? "c3_bad" : "c3_ok",
                        desc(at).c_str(), desc(ac).c_str(), desc(af).c_str());
            check(cb && twin_word && ac.verdict == pb::AdmitVerdict::Defer && af.verdict == pb::AdmitVerdict::Defer
                          && hb.rep.banned.empty() && hb.rep.struck.empty() && !hb.placed,
                  tag + (bad ? "c3_bad" : "c3_ok") + " on s (the twin: " + desc(at) + "): at the restarted store DEFER, never "
                          "BAN (Closure: " + desc(ac) + "; Frame: " + desc(af) + "); bind_walked bans nobody, places nothing");
        }
    }
}
void old_branch() {
    Chain& c = chain();
    old_branch_at(c.kv4000, *c.t4000, 64, 4000, 0xEF00000);
    old_branch_at(c.sn->kv, c.sn->n, 1152, 6000, 0xEF80000);
}

// ---------------------------------------------------------------------------
// defer: the restarted node (J 64, L 4,000); entry_floor() = entry_floor_limit() = f > b0. A carrier
// c2 whose own receipt's tip P lies below the floor (H(P) = f - 1: window(P) reads bin f - 1 first): row 10 DEFERs
// (MissingEntries, the node-internal alarm, no token), never BAN; its header binds nothing, nobody is banned; evaluated
// again it DEFERs again; win_bins_at(P): MissingEntries f - 1. The twin (every placement held) binds c2's header. At
// a tip P2 with H(P2) = f + 40: bins f and f + 1 hold the twin's entries. Phase 1 starts at s2, position s2 - 1 holds
// no stored placement of a bin >= f.
void defer_below_floor() {
    Chain& c = chain();
    KatNode& twin = *c.t4000;
    const std::uint64_t J = 64, L = 4000;
    const std::string tag = "eb defer (J 64, L 4,000): ";
    MemoryKv k = c.kv4000;
    Reloaded r = reload(c.net, k, J);
    check(r.n.has_value(), tag + "the store reloads: " + why(r.r));
    if (!r.n) return;
    const std::uint64_t f = floor_of(twin, L, J), s2 = s2_of(twin, f, 0, L);
    check(r.n->store.entry_floor() == f && r.n->store.entry_floor_limit() == f && f > kLaneB0,
          tag + "entry_floor() " + std::to_string(r.n->store.entry_floor() - kLaneB0) + " = entry_floor_limit() = f "
                  + std::to_string(f - kLaneB0) + " (above b0), > b0");
    check(r.r.state->phase1_from == s2 && s2 > 1, tag + "phase 1 from s2 " + std::to_string(s2));
    {
        const pb::CarrierRecord below = *pb::decode_pcarrier(k.data.at(pb::store_keys::pcarrier(0, s2 - 1)));
        bool none = !below.placements.empty();
        for (const pb::StoredPlacement& sp : below.placements) none = none && sp.bin < f;
        check(none, tag + "position s2 - 1 holds no stored placement of a bin >= f");
    }
    const std::uint64_t ppos = pos_of_H(twin, f - 1, L);
    const pb::Hash32 pid = *twin.store.best_at(ppos);
    const pb::CarrierBodyV3 c2 = carrier_on(twin, pid, twin.node(pid).h + 1, {}, 2, 0xE2000);
    const pb::HeaderVariant y = variant_of(c.net, c2, 9);
    check(pb::bind_header(twin.env(), y).bind == pb::HeaderBind::Match, tag + "the twin binds c2's header");
    KatNode rs(*r.n);
    const pb::HeaderBindResult hb = pb::bind_header(rs.env(), y);
    const std::uint64_t alarms0 = rs.alarm.count_of(pb::RowId::R10, pb::Missing::NodeInternal);
    const pb::AdmitResult a1 = pb::admit_carrier(rs.env(), frame_of(c2), pb::CarrierRole::Closure);
    const pb::AdmitResult a2 = pb::admit_carrier(rs.env(), frame_of(c2), pb::CarrierRole::Closure);
    const std::uint64_t alarms1 = rs.alarm.count_of(pb::RowId::R10, pb::Missing::NodeInternal);
    const auto defer_entries = [&](const pb::AdmitResult& a) {
        return a.verdict == pb::AdmitVerdict::Defer && a.row == pb::RowId::R10 && a.missing == pb::Missing::MissingEntries
               && a.alarm && a.fetch_bin == f - 1 && a.fetch == pb::Hash32{};
    };
    check(hb.bind == pb::HeaderBind::Wait && hb.word != pb::AdmitVerdict::Ban,
          tag + "c2's header binds nothing at the restarted node (no BAN)");
    check(defer_entries(a1) && defer_entries(a2) && alarms1 >= alarms0 + 2,
          tag + "row 10 DEFERs MissingEntries (bin f - 1), the node-internal alarm, no token, never BAN; "
                "again on a second evaluation (" + verdict_of(a1) + ", " + verdict_of(a2) + ")");
    KatNode rs2(*r.n);
    const HeaderBound bb = by_header(rs2, c2, 9);
    check(bb.rep.banned.empty() && bb.rep.struck.empty() && !bb.placed,
          tag + "bind_walked bans nobody (" + std::to_string(bb.rep.banned.size()) + "), places nothing");
    const pb::WinResult wb = pb::win_bins_at(r.n->store, pid);
    check(wb.status == pb::WinStatus::MissingEntries && wb.missing_bin == f - 1 && !r.n->store.view_at(pid).entries_held(f - 1),
          tag + "window(P) misses bin f - 1 (MissingEntries)");
    const std::uint64_t p2pos = pos_of_H(twin, f + 40, L);
    const pb::Hash32 p2id = *twin.store.best_at(p2pos);
    check(H_at(twin, ppos) == f - 1 && same_entries(twin, *r.n, p2id, f) && same_entries(twin, *r.n, p2id, f + 1)
                  && !twin.store.view_at(p2id).entries(f, p2pos).empty(),
          tag + "bins f and f + 1 at P2 (H(P2) = f + 40): the twin's entries");
}

// ---------------------------------------------------------------------------
// belowroot (J 64, L 4,000; root R = L - J): a Frame on the best tip carrying a receipt whose tip t lies on the best chain with
// H(t) < H(R) (pos(t) < R) and h(r) open at the Frame's parent: placed as at the twin, no BAN, no alarm, the same lane
// state after it; the receipt's window_root and canonical coinbase at t equal the twin's. The same receipt
// unsolicited: the twin's word. Closure carriers on P' in [R - J_0, R): a carried receipt already placed in a
// bin open at P' (STRIKE row 22, the twin's word); a fresh carried receipt (rows 10, 26, 27: placed as at the twin).
void below_root_reads() {
    Chain& c = chain();
    KatNode& twin = *c.t4000;
    const std::uint64_t J = 64, L = 4000, R = L - J;
    const std::string tag = "eb belowroot (J 64, L 4,000): ";
    MemoryKv k = c.kv4000;
    Reloaded r = reload(c.net, k, J);
    check(r.n.has_value(), tag + "the store reloads: " + why(r.r));
    if (!r.n) return;
    const pb::Hash32 Lid = twin.tree.best().id;
    const std::uint64_t HL = twin.tree.best().H;
    // t: t.h = H(L) - 97; h(r) = t.h + 2 (fresh), open at L (H(L) < h(r) + F)
    const std::uint64_t tpos = pos_of_H(twin, HL - 97, L);
    const pb::Hash32 tid = *twin.store.best_at(tpos);
    const std::uint64_t h_r = twin.node(tid).h + 2;
    check(tpos < R && H_at(twin, tpos) < H_at(twin, R) && HL < h_r + P.open_bins,
          tag + "t at " + std::to_string(tpos) + ": H(t) < H(R), h(r) open at L");
    const pb::ReceiptBodyV3 rr = body_on(twin, tid, h_r, 5, 0xE3001);
    const pb::CarrierBodyV3 cf = carrier_on(twin, Lid, h_pos(L + 1), {rr}, 6, 0xE3002);
    {
        KatNode tw(twin), rs(*r.n);
        const Admitted at = admit_place(tw, cf), ar = admit_place(rs, cf);
        check(at.placed && ar.placed && ar.r.verdict == at.r.verdict && pb::coinbase_internal_count(rs.alarm) == 0
                      && lane_digest(tw) == lane_digest(rs),
              tag + "the Frame: placed as at the twin (" + desc(at.r) + " / " + desc(ar.r)
                      + "), no BAN, no alarm, the same lane state");
        const pb::ReceiptBodyV3 rr2 = body_on(*r.n, tid, h_r, 5, 0xE3001);
        check(bytes_of(rr2) == bytes_of(rr) && twin.window(tid).window_root == r.n->window(tid).window_root,
              tag + "window(t) and the canonical coinbase on it equal the twin's");
    }
    {
        KatNode tw(twin), rs(*r.n);
        const std::vector<std::uint8_t> b = bytes_of(rr);
        const pb::AdmitResult at = pb::admit_receipt(tw.env(), b, pb::Role::Pending);
        const pb::AdmitResult ar = pb::admit_receipt(rs.env(), b, pb::Role::Pending);
        check(ar.verdict == at.verdict && ar.row == at.row && ar.verdict != pb::AdmitVerdict::Ban,
              tag + "the receipt unsolicited: the twin's word (" + desc(at) + " / " + desc(ar) + ")");
    }
    // P' = R - 300; a receipt placed on the best chain in a bin open at P', below H(R) - F + 1
    const std::uint64_t pp = R - 300;
    const pb::Hash32 ppid = *twin.store.best_at(pp);
    const std::uint64_t Hp = H_at(twin, pp), HR = H_at(twin, R);
    std::optional<pb::ReceiptBodyV3> placed_body;
    {
        const pb::LaneView v = twin.store.view_at(ppid);
        for (std::uint64_t bin = Hp - P.open_bins + 1; bin + P.open_bins <= HR && !placed_body; ++bin)
            for (const pb::Placement* x : v.live_entries(bin, pp)) {
                if (x->id == x->carrier) continue;
                const pb::CarrierBodyV3* cb = twin.bodies.get(x->carrier);
                for (const pb::ReceiptBodyV3& b : cb ? cb->carried : std::vector<pb::ReceiptBodyV3>{})
                    if (pb::receipt_id(b) == x->id) placed_body = b;
                if (placed_body) break;
            }
    }
    check(placed_body.has_value(), tag + "a carried receipt placed in a bin open at P' and below H(R) - F + 1");
    if (placed_body) {
        const pb::CarrierBodyV3 cb = carrier_on(twin, ppid, twin.node(ppid).h + 1, {*placed_body}, 7, 0xE3003);
        KatNode tw(twin), rs(*r.n);
        const pb::AdmitResult at = pb::admit_carrier(tw.env(), frame_of(cb), pb::CarrierRole::Closure);
        const pb::AdmitResult ar = pb::admit_carrier(rs.env(), frame_of(cb), pb::CarrierRole::Closure);
        check(at.verdict == pb::AdmitVerdict::Strike && at.row == pb::RowId::R22 && ar.verdict == at.verdict && ar.row == at.row,
              tag + "row 22 on P': the twin's word (" + desc(at) + " / " + desc(ar) + ")");
    }
    // a fresh receipt on t' = P' - 1, carried by a Closure carrier on P'
    {
        const pb::Hash32 t2 = *twin.store.best_at(pp - 1);
        const pb::ReceiptBodyV3 r2 = body_on(twin, t2, twin.node(t2).h + 2, 8, 0xE3004);
        const pb::CarrierBodyV3 cc = carrier_on(twin, ppid, twin.node(ppid).h + 1, {r2}, 9, 0xE3005);
        KatNode tw(twin), rs(*r.n);
        const Admitted at = admit_place(tw, cc, pb::CarrierRole::Closure), ar = admit_place(rs, cc, pb::CarrierRole::Closure);
        check(at.placed && ar.placed && at.r.verdict == ar.r.verdict && pb::coinbase_internal_count(rs.alarm) == 0,
              tag + "rows 10, 26, 27 on P': placed as at the twin (" + desc(at.r) + " / " + desc(ar.r) + ")");
    }
}

// ---------------------------------------------------------------------------
// rootedge (J 64, L 4,000): a store pruned at a root with H(root) = f - Fresh faults Phase1 at the root (the joiner path),
// never a narrower load; H(root) = f - Fresh - 1 loads, live-equal. A record at s2 without its body: Phase1 at s2; a
// position in (root, s2) whose stored row holds a placement of a bin >= f: Phase1 there.
void root_edge() {
    Chain& c = chain();
    KatNode& twin = *c.t4000;
    const std::uint64_t J = 64, L = 4000;
    const std::string tag = "eb rootedge (J 64, L 4,000): ";
    const std::uint64_t f = floor_of(twin, L, J);
    const auto pruned_at = [&](std::uint64_t root) {
        MemoryKv kv = c.kv4000;
        pb::StoreHead h = *pb::decode_phead(*kv.get(pb::store_keys::phead(0)));
        const std::optional<pb::LaneBatch> b = pb::prune_batch(0, h, twin.tree, twin.store, twin.bodies, 0, root);
        check(b && pb::commit_lane_batch(kv, *b), tag + "pruned at " + std::to_string(root));
        return kv;
    };
    const std::uint64_t at_edge = pos_of_H(twin, f - P.fresh_max, L);  // H = f - Fresh
    MemoryKv kf = pruned_at(at_edge), kl = pruned_at(at_edge - 1);
    Reloaded rf = reload(c.net, kf, J), rl = reload(c.net, kl, J);
    check(H_at(twin, at_edge) == f - P.fresh_max && rf.r.fault == pb::StoreFault::Phase1 && rf.r.at == at_edge && !rf.n,
          tag + "root " + std::to_string(at_edge) + " with H(root) = f - Fresh: Phase1 at the root: " + why(rf.r));
    check(H_at(twin, at_edge - 1) + 1 == f - P.fresh_max && rl.n && lane_digest(*rl.n) == lane_digest(twin)
                  && rl.r.state->phase1_from == at_edge,
          tag + "root " + std::to_string(at_edge - 1) + " with H(root) = f - Fresh - 1: loads, live-equal, phase 1 from "
                  + std::to_string(at_edge) + ": " + why(rl.r));
    const std::uint64_t s2 = s2_of(twin, f, 0, L);
    {
        MemoryKv kv = c.kv4000;
        pb::CarrierRecord rec = *pb::decode_pcarrier(kv.data.at(pb::store_keys::pcarrier(0, s2)));
        rec.kind = pb::RecordBody::None;
        rec.bytes.clear();
        kv.data[pb::store_keys::pcarrier(0, s2)] = pb::encode_pcarrier(rec);
        const Reloaded r = reload(c.net, kv, J);
        check(r.r.fault == pb::StoreFault::Phase1 && r.r.at == s2, tag + "a record at s2 without its body: Phase1 at s2: " + why(r.r));
    }
    {
        MemoryKv kv = c.kv4000;
        pb::CarrierRecord rec = *pb::decode_pcarrier(kv.data.at(pb::store_keys::pcarrier(0, s2 - 1)));
        rec.placements.back().bin = f;
        kv.data[pb::store_keys::pcarrier(0, s2 - 1)] = pb::encode_pcarrier(rec);
        const Reloaded r = reload(c.net, kv, J);
        check(r.r.fault == pb::StoreFault::Phase1 && r.r.at == s2 - 1,
              tag + "a stored row below s2 holding a placement of bin f: Phase1 there: " + why(r.r));
    }
}

// The 4,000-position store pruned at `root` (every record kept).
MemoryKv pruned_4000(std::uint64_t root) {
    Chain& c = chain();
    KatNode& twin = *c.t4000;
    MemoryKv kv = c.kv4000;
    pb::StoreHead h = *pb::decode_phead(*kv.get(pb::store_keys::phead(0)));
    const std::optional<pb::LaneBatch> b = pb::prune_batch(0, h, twin.tree, twin.store, twin.bodies, 0, root);
    check(b && pb::commit_lane_batch(kv, *b), "eb (L 4,000): the store pruned at " + std::to_string(root));
    return kv;
}

// ---------------------------------------------------------------------------
// phase1places (J 64, L 4,000): the five places that return Phase1 give the checks 1 to 5 in their order: the tree root
// with H(root) = f - Fresh; a row below s2 holding a placement of bin f; from s2 on a record without its body, a body
// whose carried ids do not fold to its receipts_root, a record with one stored placement less. Only the first one
// names a depth.
void phase1_places() {
    Chain& c = chain();
    KatNode& twin = *c.t4000;
    const std::uint64_t J = 64, L = 4000;
    const std::string tag = "eb phase1places (J 64, L 4,000): ";
    const std::uint64_t f = floor_of(twin, L, J), s2 = s2_of(twin, f, 0, L);
    std::uint64_t xc = s2;  // the first position from s2 on whose body carries a receipt
    while (xc < L - J && twin.bodies.get(*twin.store.best_at(xc))->carried.empty()) ++xc;
    check(s2 > 1 && xc < L - J, tag + "s2 " + std::to_string(s2) + ", a carried receipt at " + std::to_string(xc)
                                        + ", both below the replayed positions");
    const auto load = [&](MemoryKv kv) { return pb::pathb_load(kv, c.net.pool_id, c.net.rules_g, inputs(twin, J)); };
    const auto edited = [&](std::uint64_t x, const auto& edit) {
        MemoryKv kv = c.kv4000;
        pb::CarrierRecord rec = *pb::decode_pcarrier(kv.data.at(pb::store_keys::pcarrier(0, x)));
        edit(rec);
        kv.data[pb::store_keys::pcarrier(0, x)] = pb::encode_pcarrier(rec);
        return load(std::move(kv));
    };
    const auto place = [&](const pb::LoadResult& r, std::uint64_t at, unsigned n, const std::string& what) {
        check(r.fault == pb::StoreFault::Phase1 && r.at == at && r.check == n && r.depth_max.has_value() == (n == 1),
              tag + what + ": check " + std::to_string(n) + (n == 1 ? " with a depth: " : " and no depth: ") + why(r));
    };
    const std::uint64_t at_edge = pos_of_H(twin, f - P.fresh_max, L);
    place(load(pruned_4000(at_edge)), at_edge, 1, "the tree root with H = f - Fresh");
    place(edited(s2 - 1, [&](pb::CarrierRecord& r) { r.placements.back().bin = f; }), s2 - 1, 2,
          "a row below s2 with a placement of bin f");
    place(edited(s2,
                 [](pb::CarrierRecord& r) {
                     r.kind = pb::RecordBody::None;
                     r.bytes.clear();
                 }),
          s2, 3, "a record without its body");
    place(edited(xc,
                 [](pb::CarrierRecord& r) {
                     pb::CarrierBodyV3 b = *pb::record_body(r, P);
                     b.carried[0].blob.nonce ^= 1;  // another carried id
                     r.bytes.clear();
                     pb::encode_carrier_body_v3(b, 16, r.bytes);
                 }),
          xc, 4, "carried ids that do not fold to the receipts_root");
    place(edited(xc, [](pb::CarrierRecord& r) { r.placements.pop_back(); }), xc, 5, "one stored placement less");
}

// ---------------------------------------------------------------------------
// depthmax (L 4,000, the store pruned at the highest root J 64 loads with): the depth the tree root's fault names, asked
// with J = L, is the largest one the store loads at: every depth from 1 up to it loads, the next one faults at the
// root and names it again; no load wrote to the store.
void depth_max_tried() {
    Chain& c = chain();
    KatNode& twin = *c.t4000;
    const std::uint64_t J = 64, L = 4000;
    const std::string tag = "eb depthmax (L 4,000): ";
    const std::uint64_t root = pos_of_H(twin, floor_of(twin, L, J) - P.fresh_max, L) - 1;
    MemoryKv kv = pruned_4000(root);
    const std::uint64_t commits = kv.commits;
    const auto load = [&](std::uint64_t j) { return pb::pathb_load(kv, c.net.pool_id, c.net.rules_g, inputs(twin, j)); };
    const pb::LoadResult all = load(L);
    const std::uint64_t most = all.depth_max.value_or(0);
    check(all.fault == pb::StoreFault::Phase1 && all.at == root && all.check == pb::kPhase1Root && most >= J && most < L,
          tag + "J = L faults at the tree root " + std::to_string(root) + " and names the depth " + std::to_string(most)
                  + ": " + why(all));
    std::uint64_t loads = 0, fails = 0;
    for (std::uint64_t j = 1; j <= std::min(most, L); ++j) {
        const pb::LoadResult r = load(j);
        if (r.fault == pb::StoreFault::None && !r.depth_max) ++loads;
        else if (++fails == 1) std::printf("  %sdepth %llu: %s\n", tag.c_str(), (unsigned long long)j, why(r).c_str());
    }
    const pb::LoadResult next = load(most + 1);
    check(loads == most && fails == 0 && next.fault == pb::StoreFault::Phase1 && next.at == root
                  && next.check == pb::kPhase1Root && next.depth_max == most && kv.commits == commits,
          tag + std::to_string(loads) + " of the " + std::to_string(most) + " depths up to it load, the next one faults at "
                  "the root (" + why(next) + ") and names " + std::to_string(next.depth_max.value_or(0))
                  + "; nothing written");
}

// ---------------------------------------------------------------------------
// nodepth (L 4,000): the depth the tree root's fault names is counted down from L - J_0 to x_min, the first position with
// H(x) >= H(root) + Fresh + 2 x (F + Fresh). At the last root with x_min at or below L - J_0 the fault names a depth; at
// the next one (x_min above L - J_0) and at the first root with no x_min at all it names none, asked with L and with 1.
void depth_none() {
    Chain& c = chain();
    KatNode& twin = *c.t4000;
    const std::uint64_t L = 4000, span2 = 2 * (P.open_bins + P.fresh_max);
    const std::string tag = "eb nodepth (L 4,000): ";
    const auto last = [&](std::uint64_t top) {  // the last root whose x_min is at or below `top`
        std::uint64_t r = 1;
        while (H_at(twin, r + 1) + P.fresh_max + span2 <= H_at(twin, top)) ++r;
        return r;
    };
    const auto asked = [&](std::uint64_t root, std::uint64_t j) {
        MemoryKv kv = pruned_4000(root);
        return pb::pathb_load(kv, c.net.pool_id, c.net.rules_g, inputs(twin, j));
    };
    const auto refused = [](const pb::LoadResult& r, std::uint64_t root) {
        return r.fault == pb::StoreFault::Phase1 && r.at == root && r.check == pb::kPhase1Root;
    };
    const std::uint64_t some = last(L - j0()), end = last(L);
    const pb::LoadResult named = asked(some, L);
    check(some < end && refused(named, some) && named.depth_max.has_value(),
          tag + "root " + std::to_string(some) + ": the fault names the depth " + std::to_string(named.depth_max.value_or(0))
                  + ": " + why(named));
    for (const std::uint64_t root : {some + 1, end + 1}) {
        const pb::LoadResult most = asked(root, L), least = asked(root, 1);
        check(refused(most, root) && refused(least, root) && !most.depth_max && !least.depth_max,
              tag + "root " + std::to_string(root) + ": refused with L and with 1, no depth named: " + why(least));
    }
}

// ---------------------------------------------------------------------------
// sidebranch (J 64, L 4,000): after the restart a side branch forking at fpos in [root - J_0, root), H rising 2 per carrier,
// sealing the bins up to H(fpos) + Fresh on the branch: no bin pending (the store holds no adopt bound), the branch's
// mmr_root and window at its tip equal the twin's. The same branch at a joined-shape store (root 2,300, store base
// 3,600; an adopt bound) restarted at L: a bin at or below H(fpos) + Fresh pending at its first carrier that seals a
// bin, window MissingBucket.
void side_below_root() {
    Chain& c = chain();
    KatNode& twin = *c.t4000;
    const std::uint64_t J = 64, L = 4000, root = L - J;
    const std::string tag = "eb sidebranch (J 64, L 4,000): ";
    MemoryKv k = c.kv4000;
    Reloaded r = reload(c.net, k, J);
    check(r.n.has_value(), tag + "the store reloads: " + why(r.r));
    if (!r.n) return;
    const std::uint64_t fpos = root - 400;
    KatNode tw(twin), rs(*r.n);
    pb::Hash32 prev = *twin.store.best_at(fpos);
    std::uint64_t h = twin.node(prev).h;
    bool ok = true;
    std::vector<pb::CarrierBodyV3> branch;
    for (std::uint64_t i = 1; i <= 6 && ok; ++i) {
        h += P.fresh_max;
        const pb::CarrierBodyV3 cb = scaffold_carrier(tw, prev, h, 0xE6, 0xE6000 + i, 4, {});
        ok = place_direct(tw, cb).outcome == pb::WriteOutcome::SideBranch
             && place_direct(rs, cb).outcome == pb::WriteOutcome::SideBranch;
        branch.push_back(cb);
        prev = pb::receipt_id(cb.own);
    }
    const pb::LaneView vt = tw.store.view_at(prev), vr = rs.store.view_at(prev);
    const pb::TipWindow wt = tw.window(prev), wr = rs.window(prev);
    check(ok && vt.ok() && vr.ok() && vr.fork_pos() == fpos && fpos < rs.store.root_pos()
                  && vt.leaf_count() > pb::bin_leaf_count(H_at(twin, fpos), kLaneB0, P.open_bins) && !vr.pending_bin()
                  && vr.mmr_root() == vt.mmr_root() && wt.ok() && wr.ok() && wr.window_root == wt.window_root,
          tag + "a side branch forking below the restored root seals its bins from the store's placements: no pending "
                "bin, the twin's mmr_root and window");
    MemoryKv kj = joined_shape(c.kv4000, twin, 2300, 3600);
    Reloaded rj = reload(c.net, kj, J);
    check(rj.n && rj.n->store.adopt_bound() && fpos < rj.n->store.root_pos(),
          tag + "the joined-shape store reloads (an adopt bound, fpos below its root): " + why(rj.r));
    if (!rj.n) return;
    // the branch placed up to its first carrier that seals a bin (a carrier on a pending bin is not sealed)
    KatNode js(*rj.n);
    pb::Hash32 tipj{};
    std::optional<std::uint64_t> pj;
    for (const pb::CarrierBodyV3& cb : branch) {
        if (place_direct(js, cb).outcome != pb::WriteOutcome::SideBranch) break;
        tipj = pb::receipt_id(cb.own);
        const pb::LaneView vj = js.store.view_at(tipj);
        if (vj.ok() && (pj = vj.pending_bin())) break;
    }
    const pb::TipWindow wj = js.window(tipj);
    check(pj && *pj <= H_at(twin, fpos) + P.fresh_max && wj.defer == pb::WindowDefer::MissingBucket && wj.pending,
          tag + "the same branch at the joined-shape store: bin b0 + " + std::to_string(pj ? *pj - kLaneB0 : 0)
                  + " (<= H(fpos) + Fresh) pending at its first sealing carrier, window MissingBucket");
}

// ---------------------------------------------------------------------------
// pending: a MissingBucket of a pending bin (claim_fork) on a store without an adopt bound: DEFER MissingEntries, no
// fetch, no alarm (no FC_GETBUCKETS, no re-run); on a joined store: MissingBucket, FC_GETBUCKETS at the best tip.
void pending_no_adopt() {
    Chain& c = chain();
    MemoryKv k = c.kv4000;
    Reloaded full = reload(c.net, k, 64);
    MemoryKv kj = joined_shape(c.kv4000, *c.t4000, 2300, 3600);
    Reloaded joined = reload(c.net, kj, 64);
    check(full.n && joined.n && !full.n->store.adopt_bound() && joined.n->store.adopt_bound(),
          "eb pending: a full store (no adopt bound) and a joined-shape store (its adopt bound)");
    if (!full.n || !joined.n) return;
    pb::TipWindow tw;
    tw.defer = pb::WindowDefer::MissingBucket;
    tw.pending = true;
    tw.missing_bin = kLaneB0 + 7;
    const pb::admit_detail::Body b{};
    const pb::AdmitResult af = pb::admit_detail::window_defer(full.n->env(), tw, b, pb::RowId::R26, 1);
    const pb::AdmitResult aj = pb::admit_detail::window_defer(joined.n->env(), tw, b, pb::RowId::R26, 1);
    check(af.verdict == pb::AdmitVerdict::Defer && af.missing == pb::Missing::MissingEntries && af.fetch == pb::Hash32{}
                  && af.fetch_bin == kLaneB0 + 7 && !af.alarm,
          "eb pending: a pending bin on a full store: DEFER MissingEntries, nothing to fetch, no alarm");
    check(aj.verdict == pb::AdmitVerdict::Defer && aj.missing == pb::Missing::MissingBucket
                  && aj.fetch == joined.n->store.best_tip() && aj.fetch_bin == kLaneB0 + 7,
          "eb pending: a pending bin on a joined store: DEFER MissingBucket at the best tip");
    tw.pending = false;
    const pb::AdmitResult an = pb::admit_detail::window_defer(full.n->env(), tw, b, pb::RowId::R26, 1);
    const pb::BinStore& fs = full.n->store;
    check(an.missing == pb::Missing::MissingBucket && an.fetch == fs.best_at(fs.base_pos() + 1) && an.fetch_bin == kLaneB0 + 7,
          "eb pending: a MissingBucket of a sealed bin's bucket on a full store: DEFER MissingBucket, FC_GETBUCKETS at the "
          "first carrier above the journal's base, which the peers of another branch have too");
    // the newest sealed bin: no carrier near the base has it; the deepest one that has
    const auto covers = [&](std::uint64_t x, std::uint64_t i) {
        return pb::bin_leaf_count(full.n->tree.find(*fs.best_at(x - 1))->H, kLaneB0, pb::kRuledLaneParams.open_bins) > i;
    };
    std::uint64_t newest = 0;
    while (covers(fs.tip_pos(), newest + 1)) ++newest;
    const pb::CarrierNode* deep = full.n->tree.find(fs.bucket_at(kLaneB0 + newest));
    check(deep != nullptr && deep->pos > fs.base_pos() + 1 && fs.best_at(deep->pos) == deep->id && covers(deep->pos, newest)
                  && !covers(deep->pos - 1, newest),
          "eb pending: the newest sealed bin is asked for at the deepest carrier whose committed leaves have it");
    check(fs.bucket_at(kLaneB0 + newest + 1) == fs.best_tip(), "eb pending: ... and one that none of them has at the best tip");
}

// ---------------------------------------------------------------------------
// joined (J 64): an unpruned joined-shape store (root 2,300 = x0 - 1, store base 3,600) restarted at L 4,000, its floor at
// or below the adopt bound H(x0 - 1) + Fresh: no Phase1 fault from the positions below x0, the twin's lane state; at
// L 6,000 (the floor above the adopt bound) it loads too; a record without its body at s2 (>= x0): Phase1 in both.
// joined frame (L 4,000): belowroot's Frame (a receipt whose tip has H(t) < H(R)) at the restarted joined-shape store: the twin's
// verdict, no BAN at row 26.
void joined_restart() {
    Chain& c = chain();
    const std::uint64_t J = 64, root = 2300;
    const auto at = [&](const MemoryKv& from, KatNode& twin, std::uint64_t L) {
        const std::string tag = "eb joined (J 64, L " + std::to_string(L) + "): ";
        const std::uint64_t f = floor_of(twin, L, J, root + 1 - P.retarget_span);
        const std::uint64_t bound = H_at(twin, root) + P.fresh_max;
        MemoryKv kv = joined_shape(from, twin, root, 3600);
        Reloaded r = reload(c.net, kv, J);
        check(r.n && live_equal(twin, *r.n) && r.n->store.entry_floor() == f,
              tag + "the unpruned joined store (floor " + std::to_string(f - kLaneB0) + (f <= bound ? " <= " : " > ")
                      + "the adopt bound " + std::to_string(bound - kLaneB0) + ") loads, live-equal: " + why(r.r));
        const std::uint64_t s2 = s2_of(twin, f, root, L);
        pb::CarrierRecord rec = *pb::decode_pcarrier(kv.data.at(pb::store_keys::pcarrier(0, s2)));
        rec.kind = pb::RecordBody::None;
        rec.bytes.clear();
        MemoryKv kv2 = kv;
        kv2.data[pb::store_keys::pcarrier(0, s2)] = pb::encode_pcarrier(rec);
        const Reloaded r2 = reload(c.net, kv2, J);
        check(s2 > root && r2.r.fault == pb::StoreFault::Phase1 && r2.r.at == s2,
              tag + "a record at s2 " + std::to_string(s2) + " (>= x0) without its body: Phase1: " + why(r2.r));
        return f <= bound;
    };
    const bool inside = at(c.kv4000, *c.t4000, 4000);
    const bool outside = !at(c.sn->kv, c.sn->n, 6000);
    check(inside && outside, "eb joined: L 4,000 inside the exemption window, L 6,000 outside it");
    // the Frame at the restarted joined-shape store
    KatNode& twin = *c.t4000;
    const std::uint64_t L = 4000, R = L - J;
    MemoryKv kv = joined_shape(c.kv4000, twin, root, 3600);
    Reloaded r = reload(c.net, kv, J);
    if (!r.n) return;
    const std::uint64_t tpos = pos_of_H(twin, twin.tree.best().H - 97, L);
    const pb::Hash32 tid = *twin.store.best_at(tpos);
    const pb::ReceiptBodyV3 rr = body_on(twin, tid, twin.node(tid).h + 2, 5, 0xE7001);
    const pb::CarrierBodyV3 cf = carrier_on(twin, twin.tree.best().id, h_pos(L + 1), {rr}, 6, 0xE7002);
    KatNode tw(twin), rs(*r.n);
    const Admitted a1 = admit_place(tw, cf), a2 = admit_place(rs, cf);
    check(tpos > root && H_at(twin, tpos) < H_at(twin, R) && a1.placed && a2.placed && a2.r.verdict == a1.r.verdict
                  && pb::coinbase_internal_count(rs.alarm) == 0,
          "eb joined frame (J 64, L 4,000): the restarted joined-shape store places the Frame as the twin (" + desc(a1.r) + " / "
                  + desc(a2.r) + "), no BAN at row 26");
}

// ---------------------------------------------------------------------------
// fallroot (J 64): after a fall (the best tip at 3,960, the session's journal base 3,936 persisted in K_PHEAD) a restart's
// root_pos() and base_pos() are max(store base, L - J) = 3,896, not the persisted journal base; a joined store in its
// first J positions (store base 3,990 above L - J): the store base.
void fall_root() {
    Chain& c = chain();
    {
        MemoryKv kv = c.kv3960;
        pb::StoreHead h = *pb::decode_phead(kv.data.at(pb::store_keys::phead(0)));
        h.journal_base = 4000 - 64;  // the base a session at 4,000 keeps after a switch to a tip at 3,960
        kv.data[pb::store_keys::phead(0)] = pb::encode_phead(h);
        const Reloaded r = reload(c.net, kv, 64);
        check(r.n && r.n->store.root_pos() == 3960 - 64 && r.n->store.base_pos() == 3960 - 64 && r.r.state->q0 == 3960 - 63,
              "eb fallroot: after a fall, root_pos() = base_pos() = L - J (" + std::to_string(r.n ? r.n->store.root_pos() : 0)
                      + "), not the persisted journal base " + std::to_string(h.journal_base) + ": " + why(r.r));
    }
    {
        MemoryKv kv = joined_shape(c.kv4000, *c.t4000, 2300, 3990);
        const Reloaded r = reload(c.net, kv, 64);
        check(r.n && r.n->store.root_pos() == 3990 && r.n->store.base_pos() == 3990,
              "eb fallroot: a joined store in its first J positions: root_pos() = base_pos() = the store base 3,990: " + why(r.r));
    }
}

// ---------------------------------------------------------------------------
// twice: restarts at 4,000 and at 4,300 (J 64): the second floor >= the first, both live-equal. j2j0: J = 2 x J_0 at 6,000:
// the floor at L - J - J_0, phase 1 from its s2, live-equal. young: a pool launched here at 300 positions (the limit
// saturates at b0): floor b0, phase 1 from position 1, every placement of the twin loaded.
void restart_twice() {
    Chain& c = chain();
    MemoryKv k1 = c.kv4000, k2 = c.kv4300;
    Reloaded r1 = reload(c.net, k1, 64), r2 = reload(c.net, k2, 64);
    check(r1.n && r2.n && r2.n->store.entry_floor() >= r1.n->store.entry_floor()
                  && r2.n->store.entry_floor() > r1.n->store.entry_floor() && lane_digest(*r1.n) == lane_digest(*c.t4000)
                  && lane_digest(*r2.n) == lane_digest(*c.t4300),
          "eb twice: restarts at 4,000 and 4,300: floors " + std::to_string(r1.n ? r1.n->store.entry_floor() - kLaneB0 : 0)
                  + " <= " + std::to_string(r2.n ? r2.n->store.entry_floor() - kLaneB0 : 0) + ", both live-equal");
}
void journal_two_j0() {
    Chain& c = chain();
    const std::uint64_t J = 2 * j0(), L = 6000;
    MemoryKv k = c.sn->kv;
    Reloaded r = reload(c.net, k, J);
    const std::uint64_t f = floor_of(c.sn->n, L, J);
    check(r.n && r.n->store.entry_floor() == f && f > kLaneB0 && r.r.state->phase1_from == s2_of(c.sn->n, f, 0, L)
                  && r.r.state->q0 == L - J + 1 && lane_digest(*r.n) == lane_digest(c.sn->n),
          "eb j2j0: J = 2 x J_0 at 6,000: floor " + std::to_string(f - kLaneB0) + " at L - J - J_0, phase 1 from its s2, "
                  "live-equal: " + why(r.r));
}
void young_pool() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 300, 0xE9, 2, 1209);
    Reloaded r = reload(net, sn.kv, 64);
    check(r.n.has_value(), "eb young: the store reloads: " + why(r.r));
    if (!r.n) return;
    const std::size_t nt = sn.n.store.view_at(sn.n.store.best_tip()).placement_count();
    const std::size_t nr = r.n->store.view_at(r.n->store.best_tip()).placement_count();
    check(r.n->store.entry_floor() == kLaneB0 && r.n->store.entry_floor_limit() == kLaneB0 && r.r.state->phase1_from == 1
                  && nr == nt && lane_digest(*r.n) == lane_digest(sn.n),
          "eb young: a pool launched here at 300 positions: floor b0, phase 1 from 1, every placement loaded ("
                  + std::to_string(nr) + " / " + std::to_string(nt) + ")");
}

// ---------------------------------------------------------------------------
// ratchet (J 64, a store from genesis: no adopt bound, never restarted). After every step: root_pos() =
// first_record_pos() (the lowest held record), root_pos() = 0 or root_pos() <= base_pos() - J_0, base_pos() not below
// any earlier base_pos(). Steps: 1,600 positions; drop_records_below(tip): root_pos() = tip - J - J_0 = 384; a side
// branch of 3 carriers forking at tip - 10 and a side carrier forking at base_pos() - 1; switch_best to the 3-carrier
// branch's tip (the tip falls 7 positions, base_pos() stays 1,536); drop_records_below(tip) after it (nothing moves);
// switch_best to the carrier below base_pos(): Deep, nothing moves; switch_best back to the first tip; 200 positions
// more; drop_records_below(tip): root_pos() = 584.
void ratchet() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    store_chain(sn, 1600, 0xA7, 1, 4001);
    KatNode& n = sn.n;
    pb::BinStore& s = n.store;
    std::uint64_t base_hi = 0;
    const auto step = [&](const std::string& what) {
        const std::uint64_t base = s.base_pos();
        std::printf("  eb ratchet %s: tip %llu, base_pos %llu, root_pos %llu, first_record_pos %llu\n", what.c_str(),
                    (unsigned long long)s.tip_pos(), (unsigned long long)base, (unsigned long long)s.root_pos(),
                    (unsigned long long)s.first_record_pos());
        const bool ok = !s.adopt_bound() && s.root_pos() == s.first_record_pos()
                        && (s.root_pos() == 0 || s.root_pos() + j0() <= base) && base >= base_hi;
        check(ok, "eb ratchet " + what + ": root_pos() " + std::to_string(s.root_pos()) + " = first_record_pos() "
                          + std::to_string(s.first_record_pos()) + ", <= base_pos() - J_0 (base_pos() "
                          + std::to_string(base) + "), base_pos() not below " + std::to_string(base_hi));
        base_hi = std::max(base_hi, base);
    };
    const std::uint64_t tip0 = s.tip_pos();
    const pb::Hash32 tip0_id = s.best_tip();
    step("1,600 positions");
    (void)s.drop_records_below(tip0);
    check(s.root_pos() == tip0 - 64 - j0(), "eb ratchet: drop_records_below(tip): root_pos() = tip - J - J_0 = "
                                                    + std::to_string(s.root_pos()));
    step("drop_records_below(tip)");
    const std::uint64_t base0 = s.base_pos();
    pb::Hash32 parent = *s.best_at(tip0 - 10);
    bool sides = true;
    for (std::uint64_t x = tip0 - 9; x <= tip0 - 7; ++x) {
        const pb::CarrierBodyV3 c = scaffold_carrier(n, parent, h_pos(x), 0xA8, 900000 + x, 3, {});
        sides = sides && place_direct(n, c).outcome == pb::WriteOutcome::SideBranch;
        parent = pb::receipt_id(c.own);
    }
    const pb::Hash32 side_tip = parent;
    const pb::CarrierBodyV3 cb = scaffold_carrier(n, *s.best_at(base0 - 1), h_pos(base0), 0xA9, 910000, 3, {});
    sides = sides && place_direct(n, cb).outcome == pb::WriteOutcome::SideBranch;
    check(sides, "eb ratchet: a side branch of 3 carriers forking at tip - 10, a side carrier forking at base_pos() - 1");
    step("side branches placed");
    const pb::SwitchVerdict v1 = s.switch_best(side_tip);
    check(v1 == pb::SwitchVerdict::Switched && s.tip_pos() == tip0 - 7 && s.base_pos() == base0,
          "eb ratchet: switch_best to the 3-carrier branch: the tip falls to " + std::to_string(s.tip_pos())
                  + ", base_pos() " + std::to_string(s.base_pos()));
    step("the tip fallen 7 positions");
    (void)s.drop_records_below(s.tip_pos());
    step("drop_records_below(tip) after the fall");
    const pb::SwitchVerdict v2 = s.switch_best(pb::receipt_id(cb.own));
    check(v2 == pb::SwitchVerdict::Deep && s.tip_pos() == tip0 - 7,
          "eb ratchet: switch_best to the carrier forking below base_pos(): Deep, the tip stays");
    step("a switch below base_pos()");
    const pb::SwitchVerdict v3 = s.switch_best(tip0_id);
    check(v3 == pb::SwitchVerdict::Switched && s.tip_pos() == tip0 && s.best_tip() == n.tree.best().id,
          "eb ratchet: switch_best back to the first tip");
    step("back at the first tip");
    store_chain(sn, 200, 0xA7, 1, 4002);
    step("200 positions more");
    (void)s.drop_records_below(s.tip_pos());
    check(s.root_pos() == tip0 + 200 - 64 - j0(), "eb ratchet: drop_records_below(tip): root_pos() = tip - J - J_0 = "
                                                          + std::to_string(s.root_pos()));
    step("drop_records_below(tip) at 1,800");
}

// ---------------------------------------------------------------------------
// restored (restored()): a floor at or below the bin of every placement builds the store (entry_floor() the floor); a
// placement below the floor, or a nonzero floor below b0, refuses.
void restored_floor() {
    const auto start = [](std::uint64_t floor) {
        pb::BinStore::RestoredStart rs;
        rs.b0 = kLaneB0;
        rs.first_pos = 0;
        rs.ids = {seq32(0x51)};
        rs.records = {kLaneB0 + 3};
        rs.root_h = kLaneB0 + 3;
        pb::Placement x;
        x.id = seq32(0x52);
        x.bin = kLaneB0 + 5;
        x.q = 0;
        x.carrier = seq32(0x51);
        x.live = true;
        rs.placements = {x};
        rs.entry_floor = floor;
        return pb::BinStore::restored(pb::kRuledLaneParams, 64, rs);
    };
    const std::optional<pb::BinStore> at = start(kLaneB0 + 5);
    check(start(0) && start(kLaneB0) && at && at->entry_floor() == kLaneB0 + 5 && start(0)->entry_floor() == 0,
          "eb restored: restored() with a floor at or below every placement's bin: a store, entry_floor() the floor");
    check(!start(kLaneB0 + 6), "eb restored: restored() refuses a placement below the floor");
    check(!start(kLaneB0 - 1) && !start(1), "eb restored: restored() refuses a nonzero floor below b0");
}

}  // namespace eb

// ---------------------------------------------------------------------------
// (cheapshare) receipts of 18,180 beside a launch's climb (as v37_xmr_joiner_kat's section cheap), in the store: a restart
// while their bins are open and one 2,158 shares later, when they are sealed; and a joined store that takes the buckets
// its window reads. Each time the window is the one of a chain that carries none, back to b0 + 6.
void cheap_share() {
    const KatNet net(1000000000000ull);  // D_net far above the pool's work: the dust bound alone ends a window
    constexpr std::uint64_t L = 2960, root = 2300;
    const auto hof = [](std::uint64_t x) {
        return x <= 800 ? kLaneB0 + 2 + (x - 1) / 100 : x <= 802 ? kLaneB0 + 9 : kLaneB0 + 10 + (x - 803) / 6;
    };
    KatStoreNode sn(net, 64), plain(net, 64);
    const auto step = [&](KatStoreNode& z, std::uint64_t x, std::vector<pb::ReceiptBodyV3> carried) {
        const pb::Hash32 tip = z.n.tree.best().id;
        for (pb::ReceiptBodyV3& r : carried) r.side.give_author_bp = 0;
        canonical_sort(net, carried, tip);
        return z.place(scaffold_carrier(z.n, tip, hof(x), 0x86, x, x % 4, carried)).outcome == pb::WriteOutcome::Extended;
    };
    bool ok = step(sn, 1, {}) && step(sn, 2, {});
    const pb::CarrierBodyV3 side = scaffold_carrier(sn.n, net.pool_id, kLaneB0 + 8, 0x87, 1, 5, {});
    const pb::Hash32 y = pb::receipt_id(side.own);
    ok = ok && sn.place(side).outcome == pb::WriteOutcome::SideBranch;
    for (std::uint64_t x = 3; ok && x <= 800; ++x) ok = step(sn, x, {});
    check(ok, "cheapshare: 800 shares on eight Monero blocks, a side share on position 0");
    if (!ok) return;
    ok = step(sn, 801, {scaffold_receipt(sn.n, net.pool_id, kLaneB0 + 9, 10, 8801),
                        scaffold_receipt(sn.n, *sn.n.store.best_at(5), kLaneB0 + 4, 11, 8803)})
         && step(sn, 802, {scaffold_receipt(sn.n, y, kLaneB0 + 9, 12, 8802)});
    for (std::uint64_t x = 1; ok && x <= 802; ++x) ok = step(plain, x, {});
    check(ok, "cheapshare: receipts of 18,180 on position 0, on share 5 and on the side share, carried by 801 and 802");
    if (!ok) return;
    const auto same = [&](KatNode& n, std::uint64_t oldest, const std::string& what) {
        const pb::TipWindow w = n.window(n.tree.best().id), p = plain.n.window(plain.n.tree.best().id);
        check(w.ok() && p.ok() && p.oldest_bin == kLaneB0 + oldest && w.oldest_bin == p.oldest_bin
                      && w.window_root == p.window_root && w.window->W == p.window->W,
              "cheapshare: " + what + ": the window of a chain without them, back to b0 + " + std::to_string(oldest));
    };
    same(sn.n, 4, "at share 802");
    {
        MemoryKv kv = sn.kv;
        Reloaded r = reload(net, kv, 64);
        check(r.n.has_value(), "cheapshare: restarted at share 802: " + why(r.r));
        if (r.n) same(*r.n, 4, "restarted, their bins open");
    }
    for (std::uint64_t x = 803; ok && x <= L; ++x) ok = step(sn, x, {}) && step(plain, x, {});
    check(ok, "cheapshare: 2,158 shares more, six on a Monero block");
    if (!ok) return;
    const pb::Hash32 tip = sn.n.tree.best().id;
    const pb::SealedBin* a = sn.n.store.view_at(tip).bucket(kLaneB0 + 9);
    const pb::SealedBin* c = plain.n.store.view_at(plain.n.tree.best().id).bucket(kLaneB0 + 9);
    check(a != nullptr && c != nullptr && a->bucket.d_min == c->bucket.d_min && a->bucket.d_min > pb::kDMin
                  && a->bucket.rows.size() == c->bucket.rows.size() + 2,
          "cheapshare: sealed, the bin's d_min is its own shares', beside two rows of 18,180");
    same(sn.n, 6, "their bins sealed");
    {
        MemoryKv kv = sn.kv;
        Reloaded r = reload(net, kv, 64);
        check(r.n.has_value(), "cheapshare: restarted at share 2,960: " + why(r.r));
        if (r.n) same(*r.n, 6, "restarted, their bins sealed");
    }
    {
        MemoryKv kv = joined_shape(sn.kv, sn.n, root, L);
        Reloaded j = reload(net, kv, 64);
        check(j.n.has_value(), "cheapshare: a joined store, root 2,300: " + why(j.r));
        if (!j.n) return;
        std::uint64_t taken = 0;
        pb::TipWindow w = j.n->window(tip);
        while (w.defer == pb::WindowDefer::MissingBucket && taken < 1000) {
            const pb::SealedBin* full = sn.n.store.view_at(tip).bucket(w.missing_bin);
            if (full == nullptr) break;
            std::optional<pb::SealedBin> got = pb::decode_bleaf(pb::encode_bleaf(*full), w.missing_bin - kLaneB0, kLaneB0);
            if (!got) break;
            got->path = siblings_of(sn.n.store.best_mmr(), w.missing_bin - kLaneB0);
            if (!j.n->store.adopt_below(std::move(*got))) break;
            ++taken;
            w = j.n->window(tip);
        }
        check(taken > 100, "cheapshare: the joined store takes the buckets its window reads (" + std::to_string(taken) + ")");
        same(*j.n, 6, "a joined store");
    }
}

// ---------------------------------------------------------------------------
// (shortened) a window with more payouts than its bound, and one with more payees than the count allows, each cut inside an
// older bin than the tip's, in stores that hold bodies: the node that wrote the chain, the same node restarted, and a
// second one with another journal and a side branch, first with every bin open, then with all but the newest sealed. 48
// shares, six on a Monero block, and 8 carried receipts: 21 payouts, 12 of them of miners who keep nothing (5 % to one of
// three owners, the rest to the author) and whom the count, 12 payees, does not know. The parameters are the test's own:
// B / f_spend = 120, so the floor is 8,484 where a share is 18,180 and an owner has 3,636.
void shortened() {
    const KatNet net(1000000000000ull);
    pb::WindowParams wp;
    wp.d_net = pb::DNet{1} << 100;
    wp.B = 600000000000ull;
    wp.f_spend = wp.B / 120;
    wp.N = 14;
    wp.outs_fit = 13;
    wp.author = net.author_id;
    const auto gives = [&](pb::ReceiptBodyV3& r, std::uint64_t miner) {  // ids 0 .. 11 keep nothing, 20 .. 22 are the owners
        if (miner >= 12 && miner < 20) return;
        r.side.give_author_bp = miner >= 20 ? 10000 : 9500;
        if (miner >= 20) return;
        r.side.fee_rate_bp = 500;
        r.side.owner = net.ids[20 + miner % 3];
        r.owner = net.refs[20 + miner % 3];
    };
    KatStoreNode a(net, 64);
    KatNode b(net, 128);
    bool ok = true;
    const auto step = [&](std::uint64_t x, std::uint64_t h, std::uint64_t miner, std::optional<std::uint64_t> receipt_of) {
        const pb::Hash32 tip = a.n.tree.best().id;
        std::vector<pb::ReceiptBodyV3> carried;
        if (receipt_of) {
            carried.push_back(scaffold_receipt(a.n, tip, h, *receipt_of, 8900 + x));
            gives(carried[0], *receipt_of);
        }
        pb::CarrierBodyV3 c = scaffold_carrier(a.n, tip, h, 0x8a, x, miner, carried);
        gives(c.own, miner);
        ok = ok && c.own.side.t_origin == pb::kDMin && a.place(c).outcome == pb::WriteOutcome::Extended
             && place_direct(b, c).outcome == pb::WriteOutcome::Extended;
    };
    for (std::uint64_t x = 1; ok && x <= 48; ++x) {
        const std::uint64_t bin = (x - 1) / 6, slot = (x - 1) % 6;
        const std::uint64_t miner = slot == 2 && bin < 4 ? 8 + bin : slot == 3 ? 20 + bin % 3 : 12 + bin;
        step(x, kLaneB0 + 2 + bin, miner, slot == 1 ? std::optional<std::uint64_t>(bin) : std::nullopt);
        if (x == 40)  // the second node also holds a share beside the chain
            ok = ok && place_direct(b, scaffold_carrier(b, *b.store.best_at(38), kLaneB0 + 8, 0x8b, 1, 5, {})).outcome
                               == pb::WriteOutcome::SideBranch;
    }
    check(ok, "shortened: 48 shares of 18,180 on two nodes");
    if (!ok) return;
    pb::WindowParams few = wp;  // the count alone, 6 payees
    few.N = 6;
    few.outs_fit = 0;
    // cut: the oldest bin left keeps its newest entries (open); else it stands whole and the next left whole (sealed)
    const auto same = [&](bool cut, std::uint64_t oldest, std::uint64_t work, std::uint64_t oldest_few, const std::string& what) {
        const pb::Hash32 tip = a.n.tree.best().id;
        pb::WindowParams free = wp;
        free.outs_fit = 0;
        const pb::TipWindow u = pb::tip_window(a.n.store, tip, free, 16), w = pb::tip_window(a.n.store, tip, wp, 16),
                            f = pb::tip_window(a.n.store, tip, few, 16);
        check(u.ok() && u.window->weight.size() == 21 && !u.n_dropped_bins && u.window->merged_back,
              "shortened: " + what + ": 21 payouts without the bound");
        check(w.ok() && w.window->weight.size() == 13 && w.oldest_bin == kLaneB0 + oldest && w.outs_dropped_bins
                      && w.outs_cut_position == cut && w.window->W == pb::Work(work * pb::kDMin),
              "shortened: " + what + ": the bins below b0 + " + std::to_string(oldest) + " leave, "
                      + std::to_string(w.ok() ? w.window->weight.size() : 0) + " are paid");
        check(f.ok() && f.window->weight.size() == 6 && f.oldest_bin == kLaneB0 + oldest_few && f.n_dropped_bins && f.n_cut_position == cut,
              "shortened: " + what + ": the count of 6 leaves the bins from b0 + " + std::to_string(oldest_few) + ", "
                      + std::to_string(f.ok() ? f.window->weight.size() : 0) + " are paid");
        const auto alike = [&](const pb::BinStore& s) {
            const pb::TipWindow x = pb::tip_window(s, tip, wp, 16), y = pb::tip_window(s, tip, few, 16);
            return x.ok() && x.window_root == w.window_root && x.mmr_root == w.mmr_root && x.oldest_bin == w.oldest_bin && y.ok()
                   && y.window_root == f.window_root && y.oldest_bin == f.oldest_bin;
        };
        check(alike(b.store), "shortened: " + what + ": a second node has the same windows");
        MemoryKv kv = a.kv;
        const Reloaded r = reload(net, kv, 64);
        check(r.n.has_value(), "shortened: " + what + ": restarted: " + why(r.r));
        check(r.n && alike(r.n->store), "shortened: " + what + ": the restarted node has the same windows");
    };
    same(true, 4, 38, 7, "every bin open");
    step(49, kLaneB0 + 109, 12, std::nullopt);
    check(ok, "shortened: a share 100 Monero blocks above");
    if (ok) same(false, 5, 36, 8, "sealed");
}

// ---------------------------------------------------------------------------
// (14) K_BBELOW: the bins below a joined store's first leaf. One whole chain of 3,700 shares; joined stores of it whose
// first leaf is 96 (peaks over 64 + 32 leaves), 121 and 130 (128 + 2). Payee 19 has shares in the first 50 bins only, so
// a joined store learns that key from these rows alone.
void below_rows() {
    const KatNet net;
    KatStoreNode sn(net, 64);
    KatNode& n = sn.n;
    for (std::uint64_t x = 1; x <= 3700; ++x) {
        const pb::Hash32 best = n.tree.best().id;
        if (sn.place(scaffold_carrier(n, best, h_pos(x), 0x87, x, x <= 600 ? 19 : x % 7, {})).outcome != pb::WriteOutcome::Extended) {
            check(false, "(14) the chain: share " + std::to_string(x));
            return;
        }
    }
    const pb::Hash32 tip = n.tree.best().id;
    const auto row_of = [&](std::uint64_t i) {
        pb::SealedBin sb = *n.store.view_at(tip).bucket(kLaneB0 + i);
        sb.path = siblings_of(n.store.best_mmr(), i);
        return sb;
    };
    const auto key = [](std::uint64_t i) { return pb::lane_keys::bbelow(0, kLaneB0 + i); };
    const std::string below = pb::lane_keys::bbelow_prefix(0);
    const std::uint64_t kFrame = 1u << 20;  // more than all these rows together
    {  // the row
        const pb::SealedBin sb = row_of(3);
        const std::string enc = pb::encode_bbelow(sb);
        const std::optional<pb::SealedBin> d = pb::decode_bbelow(enc, kLaneB0 + 3);
        check(d && pb::encode_bbelow(*d) == enc && d->leaf == sb.leaf && d->path == sb.path && sb.path.size() >= 6,
              "(14) a row encodes, decodes to the same bin and siblings, and encodes to the same bytes");
        check(!pb::decode_bbelow(enc, kLaneB0 + 4), "(14) a row under another bin's key is refused");
        check(!pb::decode_bbelow(enc.substr(0, enc.size() - 1), kLaneB0 + 3) && !pb::decode_bbelow(enc + "x", kLaneB0 + 3),
              "(14) a row cut short, and one with a byte after it, are refused");
        pb::SealedBin few = sb;
        few.refs.pop_back();
        check(!pb::decode_bbelow(pb::encode_bbelow(few), kLaneB0 + 3) && pb::decode_bleaf(pb::encode_bleaf(few), 3, kLaneB0),
              "(14) a row without the key of one of its payees is refused: no hash shows that a key is missing");
        std::string big = enc;
        for (std::size_t k = 0; k < 4; ++k) big[big.size() - 32 * sb.path.size() - 4 + k] = '\xff';
        check(!pb::decode_bbelow(big, kLaneB0 + 3), "(14) a row that names 2^32 - 1 siblings is refused before any is read");
    }
    {  // the load
        MemoryKv kv = joined_shape(sn.kv, n, 2300, 3700);
        const Reloaded bare = reload(net, kv, 64);
        check(bare.n && bare.n->store.first_leaf() == 96 && bare.n->store.below_count() == 0 && bare.r.state->refs.count(net.ids[19]) == 0,
              "(14) a joined store written before there were such rows loads as it did, its first leaf 96: " + why(bare.r));
        for (std::uint64_t i = 0; i < 96; ++i) kv.data[key(i)] = pb::encode_bbelow(row_of(i));
        {
            const Reloaded r = reload(net, kv, 64);
            const pb::SealedBin* b0 = r.n ? r.n->store.below(kLaneB0) : nullptr;
            const pb::SealedBin* b70 = r.n ? r.n->store.below(kLaneB0 + 70) : nullptr;
            check(r.n && r.n->store.below_count() == 96 && rows_under(kv, below) == 96 && b0 && b0->path.size() == 6 && b70 &&
                          b70->path.size() == 5,
                  "(14) all 96 rows are held again, their siblings cut at the peaks of the first leaf: " + why(r.r));
            check(r.n && r.r.state->refs.count(net.ids[19]) == 1, "(14) the load learns the payout keys of these rows");
        }
        const MemoryKv good = kv;
        pb::SealedBin wrong = row_of(3), keyless = row_of(7);
        wrong.path[0][0] ^= 1;
        keyless.refs.pop_back();
        kv.data[key(3)] = pb::encode_bbelow(wrong);
        kv.data[key(4)] = pb::encode_bbelow(row_of(5));
        kv.data[key(6)] = kv.data[key(6)].substr(0, 200);
        kv.data[key(7)] = pb::encode_bbelow(keyless);
        kv.data[key(96)] = pb::encode_bbelow(row_of(96));  // the first leaf itself: the store's tree has it
        const MemoryKv bad = kv;
        kv.fail_next = 1;
        const auto four_out = [&](const Reloaded& r) {
            bool out = r.n.has_value() && r.n->store.below_count() == 93 && r.r.state->below_apart == 3;
            for (const std::uint64_t i : {4, 6, 7, 96}) out = out && r.n->store.below(kLaneB0 + i) == nullptr;
            return out && r.n->store.below(kLaneB0 + 3) != nullptr;
        };
        const Reloaded r1 = reload(net, kv, 64);
        check(four_out(r1) && kv.data == bad.data && kv.fail_next == 0,
              "(14) rows with another bin's body, a cut end, a key short and a bin of the tree are left out, one with a wrong "
              "sibling is held by those that the other rows show; a failed write leaves them for the next start: " + why(r1.r));
        const Reloaded r2 = reload(net, kv, 64);
        const std::optional<pb::SealedBin> again = pb::decode_bbelow(kv.data[key(3)], kLaneB0 + 3);
        bool stay = kv.data.count(key(96)) == 0 && rows_under(kv, below) == 96;
        for (const std::uint64_t i : {4, 6, 7}) stay = stay && kv.data.at(key(i)) == bad.data.at(key(i));
        check(four_out(r2) && stay && again && again->path == r2.n->store.below(kLaneB0 + 3)->path,
              "(14) the next start writes that row with the right siblings, deletes the second copy of the tree's own bin, and "
              "leaves the three rows that it cannot prove as they are");
        const MemoryKv once = kv;
        const Reloaded r4 = reload(net, kv, 64);
        check(four_out(r4) && kv.data == once.data && kv.commits == once.commits, "(14) the start after that writes nothing");
        MemoryKv lone = joined_shape(sn.kv, n, 2300, 3700);
        lone.data[key(3)] = pb::encode_bbelow(wrong);
        const MemoryKv was = lone;
        const Reloaded l = reload(net, lone, 64);
        check(l.n && l.n->store.below_count() == 0 && l.r.state->below_apart == 1 && lone.data == was.data,
              "(14) that row alone: nothing shows the right sibling, so it is not held; it stays on the disk: " + why(l.r));
        MemoryKv only = joined_shape(sn.kv, n, 2300, 3700);
        const bool gone = only.data.erase(pb::lane_keys::bleaf(0, 96)) == 1;
        only.data[key(96)] = pb::encode_bbelow(row_of(96));
        const MemoryKv had = only;
        const Reloaded o = reload(net, only, 64);
        check(gone && o.n && o.r.state->below_apart == 1 && only.data == had.data,
              "(14) a bin whose leaf the tree has and whose body it lacks: that row is the only copy and stays: " + why(o.r));
        MemoryKv whole = sn.kv;
        whole.data[key(3)] = good.data.at(key(3));
        Reloaded w = reload(net, whole, 64);
        check(w.n && w.n->store.first_leaf() == 0 && w.n->store.below_count() == 0 && whole.data == sn.kv.data &&
                      lane_digest(*w.n) == lane_digest(n),
              "(14) a whole store beside rows that a stopped adoption left loads as it was and drops them: " + why(w.r));
    }
    // an adoption over an older store: the adopted store at `root`, without a bin below its first leaf
    const auto adopted = [&](std::uint64_t root) {
        MemoryKv kv = joined_shape(sn.kv, n, root, 3700);
        return reload(net, kv, 64);
    };
    const auto cut_at = [&](std::uint64_t leaves) {  // the whole store of a node that knew only so many leaves
        MemoryKv kv = sn.kv;
        for (std::uint64_t i = leaves; i < n.store.best_mmr().leaf_count(); ++i) {
            kv.data.erase(pb::lane_keys::blhash(0, i));
            kv.data.erase(pb::lane_keys::bleaf(0, i));
        }
        return kv;
    };
    const auto kept = [](const pb::CarriedBins& c) {
        return std::to_string(c.bins.size()) + " kept, " + std::to_string(c.left) + " left" + (c.written ? "" : ", a write failed");
    };
    {
        MemoryKv old = sn.kv, slow = sn.kv, none = sn.kv;
        Reloaded a = adopted(2300), b = adopted(2300), c = adopted(2300);
        if (!a.n || !b.n || !c.n) {
            check(false, "(14) an adoption: setup");
            return;
        }
        const std::uint64_t before = old.commits;
        const pb::CarriedBins ca = pb::carry_old_bins(old, 0, a.n->store, kFrame);
        const std::uint64_t one = old.commits - before;
        const pb::CarriedBins cb = pb::carry_old_bins(slow, 0, b.n->store, 1);
        check(ca.written && ca.bins.size() == 96 && ca.left == 0 && a.n->store.below_count() == 96 && rows_under(old, below) == 96
                      && one == 1 && slow.commits - before == 96 && slow.data == old.data,
              "(14) a whole store's 96 bodies below the adopted first leaf get their rows, in batches of the size given: " + kept(ca));
        pb::LaneBatch clear;
        check(pb::clear_store_batch(old, 0, clear, ca.rows) && pb::commit_lane_batch(old, clear) && old.data.size() == 96
                      && rows_under(old, below) == 96,
              "(14) the adoption's clear batch leaves these rows and nothing else");
        none.fail_next = 1;
        const pb::CarriedBins cc = pb::carry_old_bins(none, 0, c.n->store, kFrame);
        check(!cc.written && none.data == sn.kv.data && none.fail_next == 0, "(14) a failed write is told, and the old store is as it was: " + kept(cc));
        for (const std::string& part : {pb::lane_keys::blhash_prefix(0), pb::lane_keys::bleaf_prefix(0), below}) {
            MemoryKv bad = sn.kv;
            bad.scan_error = part;
            Reloaded d = adopted(2300);
            const pb::CarriedBins cd = d.n ? pb::carry_old_bins(bad, 0, d.n->store, kFrame) : pb::CarriedBins{};
            check(d.n && !cd.read && !cd.written && bad.data == sn.kv.data,
                  "(14) an old store that cannot be read to its end (" + part + "): nothing is written, and nothing may be cleared");
        }
    }
    {
        MemoryKv o1 = cut_at(80), o2 = o1, o3 = sn.kv;
        Reloaded a = adopted(2300), b = adopted(2300), c = adopted(2300);
        const bool brought = b.n && b.n->store.adopt_below(row_of(90));
        o3.data[pb::lane_keys::blhash(0, 5)] = pb::encode_blhash(seq32(0x99));
        if (!a.n || !brought || !c.n) {
            check(false, "(14) an older store: setup");
            return;
        }
        const pb::CarriedBins ca = pb::carry_old_bins(o1, 0, a.n->store, kFrame);
        pb::LaneBatch clear;
        const bool cleared = pb::clear_store_batch(o1, 0, clear, ca.rows) && pb::commit_lane_batch(o1, clear);
        check(ca.bins.size() == 64 && ca.left == 16 && cleared && rows_under(o1, below) == 80 && o1.data.size() == 80,
              "(14) an old store of 80 leaves proves the 64 under its whole peak; the siblings of the others came later, and they "
              "stay on the disk without them: " + kept(ca));
        {  // that disk under the adopted chain, before a peer served a bin of the other peak and after it
            MemoryKv now = joined_shape(sn.kv, n, 2300, 3700);
            for (const auto& [k, v] : o1.data) now.data[k] = v;
            const Reloaded r = reload(net, now, 64);
            const bool first = r.n && r.n->store.below_count() == 64 && r.r.state->below_apart == 16;
            now.data[key(90)] = pb::encode_bbelow(row_of(90));
            const Reloaded r2 = reload(net, now, 64);
            check(first && r2.n && r2.n->store.below_count() == 81 && r2.r.state->below_apart == 0 && rows_under(now, below) == 81,
                  "(14) a start with them holds the 64; once one bin from there is here, the next start holds these 16 too: " + why(r2.r));
        }
        const pb::CarriedBins cb = pb::carry_old_bins(o2, 0, b.n->store, kFrame);
        check(cb.bins.size() == 80 && cb.left == 0 && b.n->store.below_count() == 81,
              "(14) one bin that the join brought from there shows the missing siblings: " + kept(cb));
        Reloaded b2 = adopted(2300);  // that adoption stopped here; the next one's join brings no such bin
        const pb::CarriedBins cs = b2.n ? pb::carry_old_bins(o2, 0, b2.n->store, kFrame) : pb::CarriedBins{};
        check(cs.bins.size() == 80 && cs.left == 0 && rows_under(o2, below) == 80,
              "(14) the next adoption after a stop reads the rows that the first one wrote: " + kept(cs));
        const pb::CarriedBins cc = pb::carry_old_bins(o3, 0, c.n->store, kFrame);
        check(cc.bins.size() == 33 && cc.left == 63 && c.n->store.below(kLaneB0 + 5) != nullptr && c.n->store.below(kLaneB0 + 4) == nullptr
                      && rows_under(o3, below) == 96,
              "(14) a leaf of another chain in the old tree: no body whose siblings rest on it is taken, and each keeps a row: " + kept(cc));
    }
    {  // the old store is a joined one, with its rows
        MemoryKv old = joined_shape(sn.kv, n, 2300, 3700);
        Reloaded j = reload(net, old, 64), a = adopted(2600), b = adopted(2700);
        bool set = j.n && a.n && b.n && a.n->store.first_leaf() == 121 && b.n->store.first_leaf() == 130;
        pb::LaneBatch rows;
        for (std::uint64_t i = 0; set && i < 96; ++i) set = j.n->store.adopt_below(row_of(i));
        if (set) j.n->store.write_all_below(rows);
        if (!set || !pb::commit_lane_batch(old, rows) || rows_under(old, below) != 96) {
            check(false, "(14) an adoption over a joined store: setup");
            return;
        }
        MemoryKv o2 = old;
        const pb::CarriedBins ca = pb::carry_old_bins(old, 0, a.n->store, kFrame);
        check(ca.bins.size() == 121 && ca.left == 0 && rows_under(old, below) == 121 && old.batch_sizes.back() == 25,
              "(14) over a joined store: its 96 rows stand as they are, the 25 bins since get theirs: " + kept(ca));
        const pb::CarriedBins cb = pb::carry_old_bins(o2, 0, b.n->store, kFrame);
        const std::optional<pb::SealedBin> r3 = pb::decode_bbelow(o2.data[key(3)], kLaneB0 + 3);
        check(cb.bins.size() == 130 && cb.left == 0 && rows_under(o2, below) == 130 && r3 && r3->path.size() == 7,
              "(14) a first leaf under a higher peak: the rows get the siblings that the old store's tree has above theirs: " + kept(cb));
    }
    {  // another chain, parted from this one in the middle of a peak: from the first share of leaf 40 on, other payees (a
       // leaf holds payees and their work, not the shares' ids)
        KatStoreNode sn2(net, 64);
        for (std::uint64_t x = 1; x <= 3700; ++x) {
            const std::uint64_t nonce = x < 480 ? x : x + 100000;
            const std::uint64_t payee = x < 480 ? 19 : x <= 600 ? 18 : (x + 1) % 7;
            if (sn2.place(scaffold_carrier(sn2.n, sn2.n.tree.best().id, h_pos(x), 0x87, nonce, payee, {})).outcome
                != pb::WriteOutcome::Extended) {
                check(false, "(14) the other chain: share " + std::to_string(x));
                return;
            }
        }
        const auto theirs = [&](std::uint64_t i) {
            pb::SealedBin sb = *sn2.n.store.view_at(sn2.n.tree.best().id).bucket(kLaneB0 + i);
            sb.path = siblings_of(sn2.n.store.best_mmr(), i);
            return sb;
        };
        const auto leaf_of = [](const KatStoreNode& s, std::uint64_t i) { return s.n.store.best_mmr().leaf(i); };
        // the store before: a joined one of the first chain, with the bins 0..39 and 64..95 of the 96 below its first leaf
        MemoryKv old = joined_shape(sn.kv, n, 2300, 3700), take = joined_shape(sn2.kv, sn2.n, 2300, 3700);
        for (std::uint64_t i = 0; i < 96; ++i)
            if (i < 40 || i >= 64) old.data[key(i)] = pb::encode_bbelow(row_of(i));
        MemoryKv start = take;
        Reloaded a = reload(net, start, 64);
        if (!a.n || a.n->store.first_leaf() != 96 || !a.n->store.adopt_below(theirs(45)) || leaf_of(sn, 39) != leaf_of(sn2, 39)
            || leaf_of(sn, 40) == leaf_of(sn2, 40)) {
            check(false, "(14) another chain: setup: " + why(a.r));
            return;
        }
        pb::CarriedBins c = pb::carry_old_bins(old, 0, a.n->store, kFrame);
        MemoryKv stopped = old;
        const Reloaded s = reload(net, stopped, 64);
        check(c.written && c.bins.size() == 40 && c.left == 32 && s.n && s.n->store.below_count() == 72 && s.r.state->below_apart == 0,
              "(14) a chain that parted at leaf 40, one bin of that peak brought by the join: the 40 before it are kept; a stop "
              "before the adoption: the old store holds its 72 as before: " + kept(c) + ", " + why(s.r));
        pb::LaneBatch b;
        const bool cleared = pb::clear_store_batch(old, 0, b, c.rows);
        for (const auto& [k, v] : take.data) b.put(k, v);
        a.n->store.write_all_below(b, c.rows);
        const bool in = cleared && pb::commit_lane_batch(old, b);
        std::uint64_t right = 0;
        for (std::uint64_t i = 0; i < 40; ++i)
            if (const std::optional<pb::SealedBin> r = pb::decode_bbelow(old.data[key(i)], kLaneB0 + i);
                r && a.n->store.below(kLaneB0 + i) != nullptr && r->path == a.n->store.below(kLaneB0 + i)->path)
                ++right;
        const Reloaded r = reload(net, old, 64);
        check(in && right == 40 && r.n && r.n->store.below_count() == 41 && r.r.state->below_apart == 32 && rows_under(old, below) == 73,
              "(14) after the adoption these 40 rows have the siblings of the new chain (" + std::to_string(right) + "), the next start "
              "holds them and the one from the join, and the 32 that are not of that chain stay on the disk: " + why(r.r));
    }
}

}  // namespace

int main(int argc, char** argv) {
    std::printf("v37_xmr_pathb_store_kat\n");
    const std::string only = argc > 1 ? argv[1] : "";
    const auto run = [&](const char* name, void (*fn)()) {
        if (only.empty() || only == name) run_part(name, fn);
    };
    run("codecs", codecs);
    run("load", batches_and_load);
    run("switch", switch_batch);
    run("prefix", prefix_and_joined);
    run("f5", f5);
    run("faults", faults);
    run("head", head_reads);
    run("phase1link", phase1_link);
    run("directory", directory);
    run("archive", archive);
    run("archivecorrupt", archive_corrupt);
    run("pruned", pruned);
    run("passedvote", passed_vote);
    run("sidetorn", side_torn);
    run("stateat", state_at_rows);
    run("sidecorrupt", side_corrupt);
    run("ebclosure", eb::closure_below_root);
    run("ebedges", eb::edges);
    run("eboldbranch", eb::old_branch);
    run("ebdefer", eb::defer_below_floor);
    run("ebbelowroot", eb::below_root_reads);
    run("ebrestored", eb::restored_floor);
    run("ebrootedge", eb::root_edge);
    run("ebphase1places", eb::phase1_places);
    run("ebdepthmax", eb::depth_max_tried);
    run("ebnodepth", eb::depth_none);
    run("ebsidebranch", eb::side_below_root);
    run("ebpending", eb::pending_no_adopt);
    run("ebjoined", eb::joined_restart);
    run("ebfallroot", eb::fall_root);
    run("ebtwice", eb::restart_twice);
    run("ebj2j0", eb::journal_two_j0);
    run("ebyoung", eb::young_pool);
    run("ebratchet", eb::ratchet);
    run("cheapshare", cheap_share);
    run("shortened", shortened);
    run("belowrows", below_rows);
    return finish("v37_xmr_pathb_store_kat");
}
