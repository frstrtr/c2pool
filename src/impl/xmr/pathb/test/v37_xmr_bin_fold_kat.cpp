// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// v37_xmr_bin_fold_kat (pathb_buckets.hpp, pathb_receipt_admission.hpp, C01,
// C33, K06, ruling 27 K-11): the fold carrier f is the first position with
// H(f) >= b + F; f still carries bin b, f+1 does not (open_at over H(pos - 1));
// the bin SEALS at f, D_fin = 0; a late push into a sealed bin is REFUSED by
// check_carried_list (STRIKE SealedBin, the entry named), never dropped
// silently; a reorg across the fold re-seals to the same bytes as a fresh node.
// ---------------------------------------------------------------------------
#include <cstdint>
#include <vector>

#include "impl/xmr/pathb/pathb_buckets.hpp"
#include "impl/xmr/pathb/pathb_params.hpp"
#include "impl/xmr/pathb/pathb_ratchet_state.hpp"
#include "impl/xmr/pathb/pathb_receipt_admission.hpp"
#include "pathb_kat_bodies.hpp"
#include "pathb_kat_check.hpp"

using namespace pathb_kat;
namespace pb = ::c2pool::xmr::pathb;

static pb::Hash32 rep(std::uint8_t b) { pb::Hash32 h{}; h.fill(b); return h; }

// ---------------------------------------------------------------------------
// S3b-1a (pathb_bin_store.hpp; C25, C36, E-8, ruling 31 P-2 / P-3): the bin
// store per held branch, the seal driver, the dense MMR.
//   V1  sealed push: q = f Accepted, q = f + 1 Expired, the store unchanged
//   V2  dedup and rewind: Duplicate on one chain, Accepted after a rewind
//   V3  FR-B1 gap: dense leaves, mmr_root dc6ff5da..., not the sparse fc3c8bd1...
//   V4  dead-only bin: the empty leaf; window W 240,000, 3 payees
//   V5  S(b) = the live placements with q <= f
//   V6  leaf_count law: b0 + 95 -> 0, b0 + 96 -> 1, b0 + 98 -> 3
//   V7  reorg across a fold: leaf popped, a different leaf re-sealed, a fresh
//       store reproduces leaf_count, mmr_root and the bucket bytes
//   V8  bucket cross-check against the rows
//   V8b the rows' weights add up to raw_sum with no carry lost: the largest sum
//       that fits (2^256 - 1) is taken, one of 2^256 or more is refused, also
//       when the bucket is read from the own store
//   V9  sibling race with a shared receipt and an orphan re-carry: both admitted
//   V10 at J = J_0 (2 J_0 + 9 positions): a fork J_0 below the tip rewinds;
//       J_0 + 1: held and read (view horizon), switch_best Deep; 2 J_0: held;
//       2 J_0 + 1: Deep, nothing stored; the P-37 floor H(L - J - J_0) - 2 x
//       (F + Fresh) keeps the bins a judging reads (the nested on-chain tip, a
//       side view forked 2 J_0 below the tip)
//   V10b switch to a best-chain ancestor below the journal base: Deep, nothing
//       changes (the store equals a fresh store fed the same chain)
//   V11 side-branch seal: the side view's mmr_root_at == a fresh node's root
//   V12 many ids against one view: placed_open over side_placed() answers what
//       placed_open(id) does, on the best chain and on side paths of 1 to 3
//   P-2 miner_count = distinct row.miner, rows with w_miner 0 included
// ---------------------------------------------------------------------------
#include <algorithm>
#include <exception>
#include <optional>
#include <stdexcept>
#include <string>

#include "impl/xmr/pathb/pathb_bin_store.hpp"
#include "impl/xmr/pathb/pathb_window.hpp"
#include "impl/xmr/pathb/pathb_window_chain.hpp"  // win_bins_at

namespace {

constexpr std::uint64_t kB0 = 3500000;
constexpr std::uint64_t kJ = 64;

// distinct ids: tag byte, then a counter.
pb::Hash32 idn(std::uint8_t tag, std::uint64_t n) {
    pb::Hash32 h{};
    h[0] = tag;
    for (int i = 0; i < 8; ++i) h[1 + i] = static_cast<std::uint8_t>(n >> (8 * i));
    return h;
}

std::string hx(const pb::Hash32& h) { return hex(h.data(), h.size()); }

pb::Placement rcpt(const pb::Hash32& id, std::uint64_t bin, std::uint64_t p_own, const pb::Hash32& payee,
                   std::uint64_t work, std::uint16_t p = 0, std::uint16_t ga = 0,
                   const pb::Hash32& owner = pb::Hash32{}) {
    pb::Placement x;
    x.id = id;
    x.bin = bin;
    x.p_own = p_own;
    x.payee = payee;
    x.owner = owner;
    x.p = p;
    x.give_author_bp = ga;
    x.work = work;
    return x;
}

// add + ingest + seal (+ best); every verdict appended to *v.
bool extend(pb::BinStore& s, const pb::Hash32& id, const pb::Hash32& parent, std::uint64_t h,
            const std::vector<pb::Placement>& pls, bool best, std::vector<pb::Ingest>* v = nullptr) {
    if (s.add_carrier(id, parent, h) != pb::AddVerdict::Added) return false;
    for (const pb::Placement& x : pls) {
        const std::optional<pb::Ingest> r = s.ingest(id, x);
        if (!r) return false;
        if (v) v->push_back(*r);
    }
    if (!s.seal(id)) return false;
    if (best && s.switch_best(id) != pb::SwitchVerdict::Switched) return false;
    return true;
}

pb::L1Bucket bucket_of(const std::vector<pb::Placement>& xs, std::uint64_t bin, std::uint64_t q) {
    std::vector<pb::WinEntry> e;
    for (pb::Placement x : xs) {
        x.q = q;
        e.push_back(pb::win_entry_of(x));
    }
    return pb::seal_from_entries(bin, e);
}

std::size_t count_id(const std::vector<const pb::Placement*>& v, const pb::Hash32& id) {
    std::size_t n = 0;
    for (const pb::Placement* x : v) n += x->id == id ? 1 : 0;
    return n;
}

}  // namespace

// A vector that throws (a broken store invariant) fails by name instead of aborting the KAT.
template <class Body>
static void run_vector(const char* name, Body&& body) {
    try {
        body();
    } catch (const std::exception& e) {
        check(false, std::string(name) + ": exception " + e.what());
    }
}

static void s3b_store_vectors() {
    const pb::LaneParams P = pb::kRuledLaneParams;
    const std::uint64_t F = P.open_bins;  // 96
    // H over carriers: one Monero height every 12 positions (120 s / T 10 s).
    auto h_at = [](std::uint64_t pos) -> std::uint64_t { return kB0 + pos / 12; };
    const std::uint64_t b = kB0;
    bool found = false;
    const std::uint64_t f = pb::fold_pos(h_at, /*n_positions=*/4000, b, F, found);
    check(found && f == 1152 && h_at(f) == b + F && h_at(f - 1) == b + F - 1,
          "store chain: fold at f = 1152, H(f) = b + 96 exactly, H(f - 1) = b + 95");

    // ---- V1 / V5 / V6 on one best chain: positions 1 .. 1180, h = b0 + pos / 12 ----
    run_vector("V1 / V5 / V6 on one best chain: positions 1 .. 1180, h = b0 + pos / 12", [&] {
        pb::BinStore s(P, kJ, idn(0xC0, 0), h_at(0));
        const pb::Placement p1 = rcpt(idn(0xA1, 1), b, 9, rep(0x11), 30000);   // q 10: H(9) = b0, live
        const pb::Placement p2 = rcpt(idn(0xA1, 2), b, 5, rep(0x12), 25000);   // q 50, tip at 4: live
        const pb::Placement pa = rcpt(idn(0xA1, 3), b, 3, rep(0x13), 40000);   // q = f, tip at 2: live
        const pb::Placement pb_late = rcpt(idn(0xA1, 4), b, 3, rep(0x14), 50000);  // q = f + 1
        const pb::Placement own = rcpt(idn(0xC0, 11), b, 11, rep(0x15), 45000);    // q 11: that carrier's own share
        bool built = true;
        std::optional<pb::Ingest> at_f, at_f1;
        std::size_t count_before = 0, count_after = 0, delta_before = 0, delta_after = 0;
        for (std::uint64_t x = 1; x <= 1180 && built; ++x) {
            const pb::Hash32 id = idn(0xC0, x), parent = idn(0xC0, x - 1);
            built = s.add_carrier(id, parent, h_at(x)) == pb::AddVerdict::Added;
            if (x == 10) built = built && s.ingest(id, p1) == pb::Ingest::Accepted;
            if (x == 11) built = built && s.ingest(id, own) == pb::Ingest::Accepted;
            if (x == 50) built = built && s.ingest(id, p2) == pb::Ingest::Accepted;
            if (x == f) at_f = s.ingest(id, pa);
            if (x == f + 1) {
                count_before = s.view_at(parent).placement_count();
                delta_before = s.delta(id)->placed.size();
                at_f1 = s.ingest(id, pb_late);
                delta_after = s.delta(id)->placed.size();
            }
            built = built && s.seal(id).has_value() && s.switch_best(id) == pb::SwitchVerdict::Switched;
            if (x == f + 1) count_after = s.view_at(id).placement_count();
        }
        check(built, "V1 chain of 1,180 carriers built");
        check(at_f == pb::Ingest::Accepted, "V1 bin-b placement carried by the fold carrier (q = f) Accepted");
        check(at_f1 == pb::Ingest::Expired, "V1 bin-b placement at q = f + 1 Expired (H(f) == b + F)");
        check(delta_before == delta_after && count_before == count_after,
              "V1 the refusal leaves the store unchanged");
        check(s.ingest(idn(0xC0, 1180), pb_late) == std::nullopt, "V1 a sealed carrier takes no placement");

        const pb::LaneView v = s.view_at(s.best_tip());
        check(v.ok() && v.pos() == 1180, "best view at 1,180");
        // V5: S(b) = {q 10, q 11 (the carrier's own share), q 50, q f}; the q f + 1 attempt is not in it.
        const pb::SealedBin* sb = v.bucket(b);
        const pb::L1Bucket want = [&] {
            std::vector<pb::WinEntry> e;
            pb::Placement a = p1, o = own, c = p2, d = pa;
            a.q = 10;
            o.q = 11;
            o.carrier = o.id;
            c.q = 50;
            d.q = f;
            for (const pb::Placement* x : {&a, &o, &c, &d}) e.push_back(pb::win_entry_of(*x));
            return pb::seal_from_entries(b, e);
        }();
        check(sb != nullptr && sb->sealed_at == f, "V5 bin b sealed at f");
        check(sb != nullptr && pb::mmr_leaf_of(sb->bucket) == pb::mmr_leaf_of(want),
              "V5 S(b) = the live placements with q <= f (q 10, q 11, q 50, q f)");
        check(sb != nullptr && sb->bucket.raw_sum == pb::Work(140000) && sb->bucket.miner_count == 4
                      && sb->bucket.d_min == 45000 && sb->bucket.rows.size() == 4,
              "V5 raw_sum 140,000, miner_count 4 from the rows; d_min 45,000, the carrier's own share, not the receipts' 25,000");
        check(sb != nullptr && pb::bucket_consistent(sb->bucket), "V5 the sealed bucket is consistent");
        // V6: the leaf_count law on the chain's own record.
        check(v.record(1151) == b + 95 && v.leaf_count_at(1151) == 0, "V6 H = b0 + 95 -> leaf_count 0");
        check(v.record(1152) == b + 96 && v.leaf_count_at(1152) == 1, "V6 H = b0 + 96 -> leaf_count 1");
        check(v.record(1176) == b + 98 && v.leaf_count_at(1176) == 3, "V6 H = b0 + 98 -> leaf_count 3");
        check(pb::bin_leaf_count(b + 95, kB0, F) == 0 && pb::bin_leaf_count(b + 96, kB0, F) == 1
                      && pb::bin_leaf_count(b + 98, kB0, F) == 3 && pb::bin_leaf_count(b - 1, kB0, F) == 0,
              "V6 lc(H) = max(0, H - F - b0 + 1)");
        check(s.best_mmr().leaf_count() == v.leaf_count() && s.head().root == v.mmr_root(),
              "V6 the best MMR holds exactly lc(H(tip)) leaves");
        check(v.mmr_root_at(1151) == pb::Hash32{} && v.mmr_root_at(1152) != pb::Hash32{}
                      && v.mmr_root_at(1152) == *s.best_mmr().prefix_root(1),
              "mmr_root_at(t) = the root over lc(H(t)) leaves (zero before the first seal)");
    });
    // ---- a bin below b0 is refused by the store (no leaf would ever commit it) ----
    run_vector("below b0", [&] {
        pb::BinStore s(P, kJ, idn(0xC9, 0), kB0);
        check(s.b0() == kB0, "b0 = H(0), the genesis template height (P-3)");
        check(s.add_carrier(idn(0xC9, 1), idn(0xC9, 0), kB0) == pb::AddVerdict::Added, "below-b0 store");
        check(s.ingest(idn(0xC9, 1), rcpt(idn(0xA9, 1), kB0 - 1, 1, rep(0x19), 30000)) == pb::Ingest::Expired,
              "a placement of bin b0 - 1 Expired");
    });

    // ---- V2 dedup and rewind ----
    run_vector("V2 dedup and rewind", [&] {
        pb::BinStore s(P, kJ, idn(0xD0, 0), kB0);
        const pb::Placement r = rcpt(idn(0xA2, 1), kB0, 1, rep(0x21), 30000);
        bool ok = true;
        ok = ok && extend(s, idn(0xD0, 1), idn(0xD0, 0), kB0, {}, true);
        std::vector<pb::Ingest> v;
        ok = ok && s.add_carrier(idn(0xD0, 2), idn(0xD0, 1), kB0) == pb::AddVerdict::Added;
        v.push_back(*s.ingest(idn(0xD0, 2), r));
        v.push_back(*s.ingest(idn(0xD0, 2), r));
        ok = ok && s.seal(idn(0xD0, 2)) && s.switch_best(idn(0xD0, 2)) == pb::SwitchVerdict::Switched;
        for (std::uint64_t x = 3; x <= 5; ++x) ok = ok && extend(s, idn(0xD0, x), idn(0xD0, x - 1), kB0, {}, true);
        ok = ok && s.add_carrier(idn(0xD0, 6), idn(0xD0, 5), kB0) == pb::AddVerdict::Added;
        v.push_back(*s.ingest(idn(0xD0, 6), r));
        check(ok && v[0] == pb::Ingest::Accepted && v[1] == pb::Ingest::Duplicate && v[2] == pb::Ingest::Duplicate,
              "V2 the same id twice on one chain -> Duplicate");
        // branch E forks at position 1 (below the placement at q 2) and grows to 7.
        bool okb = true;
        for (std::uint64_t x = 2; x <= 7; ++x)
            okb = okb && extend(s, idn(0xE0, x), x == 2 ? idn(0xD0, 1) : idn(0xE0, x - 1), kB0, {}, false);
        check(okb && s.switch_best(idn(0xE0, 7)) == pb::SwitchVerdict::Switched, "V2 switch to the branch forked at 1");
        check(!s.view_at(idn(0xE0, 7)).placed_open(r.id), "V2 the rewind freed the id");
        check(s.add_carrier(idn(0xE0, 8), idn(0xE0, 7), kB0) == pb::AddVerdict::Added
                      && s.ingest(idn(0xE0, 8), r) == pb::Ingest::Accepted,
              "V2 the same id Accepted again after the rewind (S2.3 #8)");
        check(s.view_at(idn(0xD0, 5)).status() == pb::ViewStatus::Ok && s.view_at(idn(0xD0, 5)).placed_open(r.id),
              "V2 the abandoned branch still sees its own placement");
    });

    // ---- V3 FR-B1 gap: dense MMR (E-8) ----
    run_vector("V3 FR-B1 gap: dense MMR (E-8)", [&] {
        pb::BinStore s(P, kJ, idn(0xF0, 0), kB0);
        const pb::Hash32 aa = rep(0xAA);
        bool ok = extend(s, idn(0xF0, 1), idn(0xF0, 0), kB0, {rcpt(idn(0xF0, 1), kB0, 1, aa, 18180)}, true);
        ok = ok && extend(s, idn(0xF0, 2), idn(0xF0, 1), kB0 + 2, {rcpt(idn(0xF0, 2), kB0 + 2, 2, aa, 18180)}, true);
        ok = ok && s.add_carrier(idn(0xF0, 3), idn(0xF0, 2), kB0 + 98) == pb::AddVerdict::Added;
        const std::optional<std::uint64_t> n_sealed = s.seal(idn(0xF0, 3));
        ok = ok && s.switch_best(idn(0xF0, 3)) == pb::SwitchVerdict::Switched;
        const pb::LaneView v = s.view_at(idn(0xF0, 3));
        check(ok && n_sealed == std::uint64_t{3}, "V3 one carrier seals three bins (record jump)");
        check(v.leaf_count() == 3 && s.best_mmr().leaf_count() == 3, "V3 H = 3,500,098: leaf_count 3");
        const pb::BinMmr& m = s.best_mmr();
        check(m.leaf(0) && hx(*m.leaf(0)) == "2236549787e6f158bfe596d94b96457abc7e6c822c2c9793f6e073e50485a201",
              "V3 leaf 0 golden");
        check(m.leaf(1) && hx(*m.leaf(1)) == "dcd7becdd422d3ff25c6477a1f9f26de4c109baf2930b1361bc7d09d46dc8417",
              "V3 leaf 1 = the zero leaf of 3,500,001");
        check(m.leaf(2) && hx(*m.leaf(2)) == "891c80d0569ee5b875f2d4f3c53b011845a9086cd940074d7821644ef76ff239",
              "V3 leaf 2 golden");
        check(hx(v.mmr_root()) == "dc6ff5da350b6e8e7b21fd6e75332e3d5acb872e3637378a5c476486ed9dd49c",
              "V3 mmr_root golden (dense)");
        check(hx(v.mmr_root()) != "fc3c8bd1c504726dc626436ae725d1c7a62007142e006a1e4bf5950fcaf5fdff",
              "V3 the sparse form is not the root");
        const pb::SealedBin* e = v.bucket(kB0 + 1);
        check(e != nullptr && e->bucket.rows.empty() && e->bucket.raw_sum.is_zero() && e->bucket.d_min == 0
                      && e->bucket.miner_count == 0 && e->bucket.comp_root_v == pb::Hash32{},
              "V3 the empty bin's LeafPayload: raw_sum 0, miner_count 0, d_min 0, comp_root zero");
    });

    // ---- V4 dead-only bin ----
    run_vector("V4 dead-only bin", [&] {
        pb::BinStore s(P, kJ, idn(0xF4, 0), kB0);
        bool ok = extend(s, idn(0xF4, 1), idn(0xF4, 0), kB0,
                         {rcpt(idn(0xA4, 1), kB0, 1, rep(0xBB), 80000), rcpt(idn(0xA4, 2), kB0, 1, rep(0xCC), 80000)},
                         true);
        ok = ok && extend(s, idn(0xF4, 2), idn(0xF4, 1), kB0 + 2, {rcpt(idn(0xA4, 3), kB0 + 2, 2, rep(0xAA), 80000)},
                          true);
        // q 3, own position 3: live iff b0 + 1 >= H(2) = b0 + 2: DEAD (open: H(2) < b0 + 1 + F).
        const pb::Placement dead = rcpt(idn(0xA4, 4), kB0 + 1, 3, rep(0xDD), 18180);
        std::vector<pb::Ingest> iv;
        ok = ok && extend(s, idn(0xF4, 3), idn(0xF4, 2), kB0 + 5, {dead}, true, &iv);
        check(ok && iv.size() == 1 && iv[0] == pb::Ingest::Accepted, "V4 the dead placement is stored");
        const pb::LaneView v3 = s.view_at(idn(0xF4, 3));
        check(v3.placement_count() == 4 && v3.live_entries(kB0 + 1, 3).empty(), "V4 stored dead, never live");
        check(s.add_carrier(idn(0xF4, 4), idn(0xF4, 3), kB0 + 98) == pb::AddVerdict::Added
                      && s.ingest(idn(0xF4, 4), dead) == pb::Ingest::Duplicate,
              "V4 a dead placement still deduplicates");
        ok = ok && s.seal(idn(0xF4, 4)) && s.switch_best(idn(0xF4, 4)) == pb::SwitchVerdict::Switched;
        const pb::LaneView v = s.view_at(idn(0xF4, 4));
        check(ok && v.leaf_count() == 3, "V4 three bins sealed");
        check(s.best_mmr().leaf(1)
                      && hx(*s.best_mmr().leaf(1)) == "dcd7becdd422d3ff25c6477a1f9f26de4c109baf2930b1361bc7d09d46dc8417",
              "V4 the dead-only bin seals the zero leaf");
        std::vector<pb::WinBin> bins;
        for (std::uint64_t bin : {kB0 + 2, kB0 + 1, kB0}) {
            pb::WinBin wb;
            wb.bin = bin;
            for (const pb::Placement* x : v.live_entries(bin, v.pos())) wb.entries.push_back(pb::win_entry_of(*x));
            bins.push_back(wb);
        }
        const std::uint64_t B = 600000000000ull;
        const pb::Window w = pb::window(bins, /*D_net=*/1000000000ull, B, /*f_spend=*/B / 4, /*N=*/100, pb::Hash32{});
        check(w.W == pb::Work(240000) && pb::detail_win::payee_count(w) == 3,
              "V4 window over the sealed views: W 240,000, 3 payees");
    });

    // ---- V7 reorg across a fold ----
    run_vector("V7 reorg across a fold", [&] {
        const pb::Placement r1 = rcpt(idn(0xA7, 1), kB0, 1, rep(0x21), 30000);
        const pb::Placement r2 = rcpt(idn(0xA7, 2), kB0, 1, rep(0x22), 40000);
        const pb::Placement r3 = rcpt(idn(0xA7, 3), kB0, 1, rep(0x23), 50000);
        pb::BinStore s(P, kJ, idn(0x70, 0), kB0);
        bool ok = extend(s, idn(0x70, 1), idn(0x70, 0), kB0, {r1}, true);
        ok = ok && extend(s, idn(0x70, 2), idn(0x70, 1), kB0 + 96, {r2}, true);  // fold of bin b0 at 2
        const pb::Hash32 leaf_a = *s.best_mmr().leaf(0);
        const pb::Hash32 root_fork = s.view_at(idn(0x70, 1)).mmr_root();
        check(ok && s.head().leaf_count == 1, "V7 branch A seals bin b0 at position 2");
        // branch B forks at 1 (below f): its position 2 does not fold.
        ok = ok && extend(s, idn(0x7B, 2), idn(0x70, 1), kB0 + 50, {}, false);
        check(ok && s.switch_best(idn(0x7B, 2)) == pb::SwitchVerdict::Switched, "V7 switch to B");
        check(s.head().leaf_count == 0 && s.best_mmr().leaf_count() == 0 && s.head().root == root_fork,
              "V7 the switch pops the leaf: leaf_count and root of the fork point");
        ok = ok && extend(s, idn(0x7B, 3), idn(0x7B, 2), kB0 + 96, {r2, r3}, true);  // B's fold carries one more
        check(ok && s.head().leaf_count == 1 && *s.best_mmr().leaf(0) != leaf_a, "V7 B seals a different leaf");
        pb::BinStore fresh(P, kJ, idn(0x70, 0), kB0);
        bool okf = extend(fresh, idn(0x70, 1), idn(0x70, 0), kB0, {r1}, true);
        okf = okf && extend(fresh, idn(0x7B, 2), idn(0x70, 1), kB0 + 50, {}, true);
        okf = okf && extend(fresh, idn(0x7B, 3), idn(0x7B, 2), kB0 + 96, {r2, r3}, true);
        check(okf && fresh.head().leaf_count == s.head().leaf_count && fresh.head().root == s.head().root,
              "V7 a fresh store fed B reproduces leaf_count and mmr_root");
        const pb::SealedBin* x = s.view_at(s.best_tip()).bucket(kB0);
        const pb::SealedBin* y = fresh.view_at(fresh.best_tip()).bucket(kB0);
        check(x && y && pb::encode_bleaf(*x) == pb::encode_bleaf(*y), "V7 ... and the bucket bytes");
        check(s.switch_best(idn(0x70, 2)) == pb::SwitchVerdict::Switched && *s.best_mmr().leaf(0) == leaf_a,
              "V7 switching back re-seals branch A's leaf");
    });

    // ---- V8 cross-check of a bucket against its rows ----
    run_vector("V8 cross-check of a bucket against its rows", [&] {
        std::vector<pb::Placement> xs = {rcpt(idn(0xA8, 1), kB0, 1, rep(0x31), 30000, 100, 10, rep(0x51)),
                                         rcpt(idn(0xA8, 2), kB0, 1, rep(0x32), 20000)};
        const pb::L1Bucket good = bucket_of(xs, kB0, 1);
        check(pb::bucket_check(good) == pb::BucketFault::None, "V8 a sealed bucket is consistent");
        pb::L1Bucket bad = good;
        bad.raw_sum += pb::Work(1);
        check(pb::bucket_check(bad) == pb::BucketFault::RawSum && !pb::bucket_consistent(bad),
              "V8 raw_sum off by 1 from the rows fails");
        bad = good;
        bad.miner_count = 3;
        check(pb::bucket_check(bad) == pb::BucketFault::MinerCount, "V8 miner_count not from the rows fails");
        bad = good;
        bad.comp_root_v[0] ^= 1;
        check(pb::bucket_check(bad) == pb::BucketFault::CompRoot, "V8 comp_root not from the rows fails");
        bad = good;
        std::swap(bad.rows[0], bad.rows[1]);
        check(pb::bucket_check(bad) == pb::BucketFault::RowOrder, "V8 rows out of order fail");
        bad = good;
        check(bad.d_min == 0, "V8 a bucket of carried receipts alone: d_min 0, consistent");
        bad.d_min = 25001;
        check(pb::bucket_consistent(bad), "V8 a row under d_min: a receipt may be lower than every share of the chain's own");
        bad.d_min = 50001;
        check(pb::bucket_check(bad) == pb::BucketFault::OwnBound, "V8 d_min > raw_sum fails");
        bad = pb::seal_from_entries(kB0, {});
        bad.d_min = 1;
        check(pb::bucket_check(bad) == pb::BucketFault::Empty, "V8 d_min 1 in the empty bucket fails");
        bad = good;
        bad.bin_hi = bad.bin_lo + 1;
        check(pb::bucket_check(bad) == pb::BucketFault::BinRange, "V8 bin_lo != bin_hi fails");
        check(pb::bucket_consistent(pb::seal_from_entries(kB0, {})), "V8 the empty bucket is consistent");
    });

    // ---- V8b the rows' weights add up to raw_sum, no carry lost ----
    run_vector("V8b the rows' weights add up to raw_sum, no carry lost", [&] {
        const std::uint64_t top = std::uint64_t{1} << 63, all = ~std::uint64_t{0};
        const auto limbs = [](std::uint64_t l3, std::uint64_t l2, std::uint64_t l1, std::uint64_t l0) {
            pb::Work w;
            w.v = {l0, l1, l2, l3};
            return w;
        };
        const auto row = [](std::uint8_t miner, const pb::Work& w_miner) {
            pb::BucketRow r;
            r.miner = rep(miner);
            r.w_miner = w_miner;
            return r;
        };
        // A bucket of these rows: every other field as bucket_check recomputes it, raw_sum as given.
        const auto made = [](std::vector<pb::BucketRow> rows, const pb::Work& raw_sum) {
            std::sort(rows.begin(), rows.end(), pb::row_key_less);
            return pb::seal_bucket(kB0, rows, raw_sum, pb::miner_count_of(rows), pb::kRuledLaneParams.d_min);
        };
        const pb::L1Bucket two = made({row(0x31, limbs(top, 0, 0, 200000)), row(0x32, limbs(top, 0, 0, 300000))},
                                      pb::Work(500000));
        check(pb::bucket_check(two) == pb::BucketFault::RawSum,
              "V8b two rows of 2^255 + x (2^256 + 500,000), raw_sum 500,000: refused");
        const pb::L1Bucket above = made({row(0x31, limbs(all, all, all, all - 99999)), row(0x32, pb::Work(600000))},
                                        pb::Work(500000));
        check(pb::bucket_check(above) == pb::BucketFault::RawSum,
              "V8b rows of 2^256 - 100,000 and 600,000, raw_sum 500,000: refused");
        pb::BucketRow by_author = row(0x31, limbs(top, 0, 0, 0));
        by_author.w_author = limbs(top, 0, 0, 500000);
        const pb::L1Bucket one_author = made({by_author}, pb::Work(500000));
        check(pb::bucket_check(one_author) == pb::BucketFault::RawSum,
              "V8b one row, miner 2^255 + author 2^255 + 500,000, raw_sum 500,000: refused");
        pb::BucketRow by_owner = row(0x31, limbs(top, 0, 0, 0));
        by_owner.owner = rep(0x51);
        by_owner.w_owner = limbs(top, 0, 0, 500000);
        check(pb::bucket_check(made({by_owner}, pb::Work(500000))) == pb::BucketFault::RawSum,
              "V8b one row, miner 2^255 + owner 2^255 + 500,000, raw_sum 500,000: refused");
        // both sides of the limit
        const pb::L1Bucket full = made({row(0x31, limbs(top, 0, 0, 200000)),
                                        row(0x32, limbs(all >> 1, all, all, all - 200000))},
                                       limbs(all, all, all, all));
        check(pb::bucket_check(full) == pb::BucketFault::None, "V8b the largest sum that fits, 2^256 - 1: taken");
        const pb::L1Bucket over = made({row(0x31, limbs(top, 0, 0, 200000)),
                                        row(0x32, limbs(all >> 1, all, all, all - 199999))},
                                       pb::Work{});
        check(pb::bucket_check(over) == pb::BucketFault::RawSum, "V8b one more, 2^256, raw_sum 0: refused");
        // the record of the own store
        const auto read_back = [](const pb::L1Bucket& b) {
            pb::SealedBin sb;
            sb.bucket = b;
            return pb::decode_bleaf(pb::encode_bleaf(sb), 0, kB0).has_value();
        };
        check(read_back(full), "V8b from the own store: the bucket of 2^256 - 1 is read");
        check(!read_back(two) && !read_back(above) && !read_back(one_author),
              "V8b from the own store: the buckets with a lost carry are not read");
    });

    // ---- P-2 miner_count (ruling 31) ----
    run_vector("P-2 miner_count (ruling 31)", [&] {
        // one miner with two owners -> two rows, one miner; a row whose w_miner is 0 is counted.
        const pb::L1Bucket two_owner = bucket_of({rcpt(idn(0xA9, 1), kB0, 1, rep(0x41), 30000, 100, 0, rep(0x61)),
                                                  rcpt(idn(0xA9, 2), kB0, 1, rep(0x41), 30000, 200, 0, rep(0x62)),
                                                  rcpt(idn(0xA9, 3), kB0, 1, rep(0x42), 30000)},
                                                 kB0, 1);
        check(two_owner.rows.size() == 3 && two_owner.miner_count == 2,
              "P-2 miner_count = distinct row.miner (3 rows, 2 miners)");
        const pb::L1Bucket zero_w = bucket_of({rcpt(idn(0xAA, 1), kB0, 1, rep(0x43), 20000, 9990, 10, rep(0x63)),
                                               rcpt(idn(0xAA, 2), kB0, 1, rep(0x44), 20000)},
                                              kB0, 1);
        bool has_zero = false;
        for (const pb::BucketRow& r : zero_w.rows) has_zero = has_zero || r.w_miner.is_zero();
        check(has_zero && zero_w.miner_count == 2, "P-2 a row with w_miner 0 (p + give_author_bp = 10000) is counted");
        check(pb::bucket_consistent(two_owner) && pb::bucket_consistent(zero_w), "P-2 both buckets consistent");
    });

    // ---- V9 sibling race: shared receipt, orphan re-carry ----
    run_vector("V9 sibling race: shared receipt, orphan re-carry", [&] {
        pb::BinStore s(P, kJ, idn(0x90, 0), kB0);
        bool ok = extend(s, idn(0x90, 1), idn(0x90, 0), kB0, {}, true);
        const pb::Hash32 c1 = idn(0x9F, 2), c2 = idn(0x91, 2), c3 = idn(0x91, 3);  // c2 < c1
        const pb::Placement r = rcpt(idn(0xAB, 1), kB0, 2, rep(0x71), 30000);
        const pb::Placement own_c1 = rcpt(c1, kB0, 2, rep(0x72), 30000);
        const pb::Placement own_c2 = rcpt(c2, kB0, 2, rep(0x73), 30000);
        const pb::Placement own_c3 = rcpt(c3, kB0, 3, rep(0x74), 30000);
        std::vector<pb::Ingest> iv;
        ok = ok && extend(s, c1, idn(0x90, 1), kB0, {r, own_c1}, true, &iv);   // seen first: best
        ok = ok && extend(s, c2, idn(0x90, 1), kB0, {r, own_c2}, false, &iv);  // r on c2's own view
        ok = ok && s.add_carrier(c3, c2, kB0) == pb::AddVerdict::Added;
        iv.push_back(*s.ingest(c3, own_c1));  // the orphan c1 re-carried on c2's chain
        check(s.ingest(c3, r) == pb::Ingest::Duplicate, "V9 r is placed on c2's chain already");
        iv.push_back(*s.ingest(c3, own_c3));
        check(s.best_tip() == c1 && s.view_at(c1).placed_open(c1), "V9 the best chain still holds c1");
        ok = ok && s.seal(c3).has_value();
        std::uint64_t dup = 0, tokens = 0;
        for (pb::Ingest x : iv) {
            dup += x == pb::Ingest::Duplicate ? 1 : 0;
            tokens += pb::strike_tokens(x == pb::Ingest::Accepted ? pb::AdmitVerdict::AdmitCarrier
                                                                  : pb::AdmitVerdict::Strike);
        }
        check(ok && iv.size() == 6 && dup == 0 && tokens == 0,
              "V9 both siblings and the orphan re-carry admitted: Duplicate 0, strike tokens 0");
        check(s.switch_best(c3) == pb::SwitchVerdict::Switched, "V9 fork choice moves to c2's branch");
        const pb::LaneView v = s.view_at(c3);
        const std::vector<const pb::Placement*> e = v.live_entries(kB0, v.pos());
        check(count_id(e, r.id) == 1 && count_id(e, c1) == 1 && count_id(e, c2) == 1 && count_id(e, c3) == 1,
              "V9 r placed once on the new best chain; the orphan c1 credited once");
        check(!s.view_at(idn(0x90, 1)).placed_open(r.id) && s.view_at(c1).placed_open(r.id),
              "V9 each branch reads its own placements");
    });

    // ---- V10 at the floor journal J = J_0: the journal base routes the switch, the view horizon the reads ----
    run_vector("V10 deep fork at J_0 + 1, view horizon 2 J_0", [&] {
        const std::uint64_t J0 = pb::journal_j0(P, pb::kSealDepth);
        const std::uint64_t tip = 2 * J0 + 9;
        pb::BinStore s(P, J0, idn(0x10, 0), kB0);
        bool ok = true;
        for (std::uint64_t x = 1; x <= tip; ++x) ok = ok && extend(s, idn(0x10, x), idn(0x10, x - 1), kB0, {}, true);
        check(ok && s.base_pos() == tip - J0 && s.view_horizon_depth() == J0 && J0 == 1152,
              "V10 tip 2 J_0 + 9, J = J_0 = 1,152: journal base tip - J_0");
        // control: a side branch forked J_0 below the tip is held; switch rewinds and back
        const std::uint64_t f0 = tip - J0;
        ok = extend(s, idn(0x1A, f0 + 1), idn(0x10, f0), kB0, {}, false)
             && extend(s, idn(0x1A, f0 + 2), idn(0x1A, f0 + 1), kB0, {}, false);
        check(ok && s.switch_best(idn(0x1A, f0 + 2)) == pb::SwitchVerdict::Switched && s.tip_pos() == f0 + 2
                      && s.switch_best(idn(0x10, tip)) == pb::SwitchVerdict::Switched && s.tip_pos() == tip,
              "V10 control: a branch forked J_0 below the tip is held; the switch rewinds, and back");
        // forked J_0 + 1 below the tip: held (view horizon), switch Deep, nothing changes
        const std::uint64_t f1 = tip - J0 - 1;
        const pb::BmmrHead head = s.head();
        ok = extend(s, idn(0x1B, f1 + 1), idn(0x10, f1), kB0, {rcpt(idn(0xAB, 1), kB0, f1 + 1, rep(0x81), 30000)}, false);
        check(ok && s.view_at(idn(0x1B, f1 + 1)).ok() && s.view_at(idn(0x1B, f1 + 1)).fork_pos() == f1,
              "V10 fork J_0 + 1 below the tip: add_carrier / ingest / seal and view_at work (view horizon)");
        pb::LaneBatch batch;
        check(s.switch_best(idn(0x1B, f1 + 1), &batch) == pb::SwitchVerdict::Deep && batch.ops.empty()
                      && s.best_tip() == idn(0x10, tip) && s.head() == head,
              "V10 fork J_0 + 1 below the tip: switch_best Deep, nothing changed (the switch takes the joiner path)");
        // down to a fork 2 J_0 below the tip: held; 2 J_0 + 1: Deep, nothing stored
        const std::uint64_t f2 = tip - 2 * J0;
        ok = extend(s, idn(0x1C, f2 + 1), idn(0x10, f2), kB0, {rcpt(idn(0xAB, 2), kB0, f2 + 1, rep(0x82), 30000)}, false)
             && extend(s, idn(0x1C, f2 + 2), idn(0x1C, f2 + 1), kB0, {}, false);
        check(ok && s.view_at(idn(0x1C, f2 + 2)).ok() && s.view_at(idn(0x1C, f2 + 2)).fork_pos() == f2,
              "V10 fork 2 J_0 below the tip: add_carrier / ingest / seal and view_at work");
        const pb::AddVerdict deep = s.add_carrier(idn(0x1D, f2), idn(0x10, f2 - 1), kB0);
        check(deep == pb::AddVerdict::Deep && pb::add_defers(deep) && s.view_at(idn(0x1D, f2)).status() == pb::ViewStatus::Unknown,
              "V10 fork 2 J_0 + 1 below the tip: Deep -> DEFER, nothing stored");
        // the tip advances one position: the branch forked at 2 J_0 below is now beyond the horizon
        ok = extend(s, idn(0x10, tip + 1), idn(0x10, tip), kB0, {}, true);
        check(ok && s.view_at(idn(0x1C, f2 + 2)).status() == pb::ViewStatus::Deep
                      && s.ingest(idn(0x1C, f2 + 2), rcpt(idn(0xAC, 1), kB0, 1, rep(0x81), 30000)) == std::nullopt,
              "V10 a held side branch now forks below the horizon: Deep, no verdict");
        check(s.add_carrier(idn(0x1E, 1), idn(0x77, 0), kB0) == pb::AddVerdict::ParentUnknown,
              "V10 an unknown parent DEFERs");
    });

    // ---- V10 P-37 floor H(L - J - J_0) - 2 x (F + Fresh): the reads a judging makes stay held ----
    run_vector("V10 P-37 floor at J = J_0", [&] {
        const std::uint64_t J0 = pb::journal_j0(P, pb::kSealDepth);
        const std::uint64_t span = P.open_bins + P.fresh_max;  // 98
        const std::uint64_t L = 4 * J0 + 12 * 2 * span;        // H(L - 2 J_0) = b0 + 2 (F + Fresh) + 192
        const auto h_of = [](std::uint64_t pos) -> std::uint64_t { return kB0 + pos / 12; };
        pb::BinStore s(P, J0, idn(0x60, 0), kB0), full(P, J0, idn(0x60, 0), kB0);
        bool ok = true;
        for (std::uint64_t x = 1; x <= L; ++x) {
            const std::vector<pb::Placement> pls{rcpt(idn(0xE0, x), h_of(x) > kB0 ? h_of(x) - 1 : kB0, x,
                                                      idn(0xA0, x % 5), 20000 + x)};
            ok = ok && extend(s, idn(0x60, x), idn(0x60, x - 1), h_of(x), pls, true)
                 && extend(full, idn(0x60, x), idn(0x60, x - 1), h_of(x), pls, true);
        }
        const std::uint64_t f = L - 2 * J0;
        const std::uint64_t limit = s.entry_floor_limit();
        check(ok && limit == h_of(L - J0 - J0) - 2 * span + 1,
              "P-37: entry_floor_limit = H(L - J - J_0) - 2 x (F + Fresh) + 1");
        check(s.prune_entries(UINT64_MAX) == limit && s.entry_floor() == limit && limit > kB0,
              "P-37: the floor clamped to the limit drops placements");
        // the nested on-chain tip: a best-chain carrier at H(f) - F - Fresh + 1
        std::uint64_t tpos = 0;
        while (h_of(tpos) < h_of(f) - span + 1) ++tpos;
        const pb::WinResult wn = pb::win_bins_at(s, idn(0x60, tpos)), wf = pb::win_bins_at(full, idn(0x60, tpos));
        check(wn.view == pb::ViewStatus::Ok && wn.status == pb::WinStatus::Ok && wf.status == pb::WinStatus::Ok
                      && wn.bins.size() == wf.bins.size(),
              "P-37: the window bins of the nested on-chain tip are held at the floor (no MissingEntries)");
        // a side view forked 2 J_0 below the tip, carrying a receipt of the lowest open bin
        const pb::Placement low = rcpt(idn(0xE1, 1), h_of(f) - P.open_bins + 1, f + 1, idn(0xA0, 1), 30000);
        ok = extend(s, idn(0x61, f + 1), idn(0x60, f), h_of(f), {low}, false)
             && extend(full, idn(0x61, f + 1), idn(0x60, f), h_of(f), {low}, false);
        const pb::WinResult sn = pb::win_bins_at(s, idn(0x61, f + 1)), sf = pb::win_bins_at(full, idn(0x61, f + 1));
        check(ok && sn.status == pb::WinStatus::Ok && sn.bins.size() == sf.bins.size(),
              "P-37: a store at the floor holds the open-bin placements of a side view forked 2 J_0 below the tip");
    });

    // ---- V10b switch to a best-chain ancestor below the journal base ----
    run_vector("V10b switch to a best-chain ancestor below the journal base", [&] {
        const std::uint64_t J = 8;
        const auto rc_x = [](std::uint64_t x) {
            return rcpt(idn(0xAE, x), kB0 + x / 2, x - 1, idn(0x77, x % 3), 1000 + x);
        };
        const auto feed = [&](pb::BinStore& st, std::uint64_t x) {
            return extend(st, idn(0x30, x), idn(0x30, x - 1), kB0 + x / 2, {rc_x(x)}, true);
        };
        const auto same_state = [](const pb::BinStore& a, const pb::BinStore& c) {
            if (!(a.head() == c.head())) return false;
            const pb::LaneView va = a.view_at(a.best_tip()), vc = c.view_at(c.best_tip());
            if (va.placement_count() != vc.placement_count()) return false;
            for (std::uint64_t bin = kB0; bin <= kB0 + 130; ++bin) {
                const std::vector<const pb::Placement*> ea = va.live_entries(bin, va.pos());
                const std::vector<const pb::Placement*> ec = vc.live_entries(bin, vc.pos());
                if (ea.size() != ec.size()) return false;
                for (std::size_t i = 0; i < ea.size(); ++i)
                    if (ea[i]->id != ec[i]->id || ea[i]->q != ec[i]->q) return false;
            }
            return true;
        };
        pb::BinStore s(P, J, idn(0x30, 0), kB0);
        pb::BinStore fresh(P, J, idn(0x30, 0), kB0);
        bool ok = true;
        for (std::uint64_t x = 1; x <= 20; ++x) ok = ok && feed(s, x) && feed(fresh, x);
        check(ok && s.base_pos() == 12, "V10b tip 20, J 8: journal base 12");
        pb::LaneBatch batch;
        const pb::SwitchVerdict deep7 = s.switch_best(idn(0x30, 5), &batch);    // J + 7 below the tip
        const pb::SwitchVerdict deep1 = s.switch_best(idn(0x30, 11), &batch);   // J + 1 below the tip
        check(deep7 == pb::SwitchVerdict::Deep && deep1 == pb::SwitchVerdict::Deep && batch.ops.empty(),
              "V10b a best-chain ancestor J + 1 / J + 7 below the tip: Deep, no record batch");
        check(s.best_tip() == idn(0x30, 20) && same_state(s, fresh),
              "V10b ... nothing changed: the store equals a fresh store fed the same chain");
        check(s.switch_best(idn(0x30, 12)) == pb::SwitchVerdict::Switched && s.tip_pos() == 12 &&
                      s.switch_best(idn(0x30, 20)) == pb::SwitchVerdict::Switched && same_state(s, fresh),
              "V10b control: the ancestor J below the tip rewinds; back at 20 the store equals the fresh one");
        bool same = true;
        for (std::uint64_t x = 21; x <= 240; ++x) {
            ok = ok && feed(s, x) && feed(fresh, x);
            same = same && s.head() == fresh.head();
        }
        check(ok && same && s.head().leaf_count == 25 && same_state(s, fresh),
              "V10b the chain continued to 240 (25 bins sealed): head and placements equal the fresh store's");
    });

    // ---- view reads outside the view fail closed ----
    run_vector("view reads fail closed", [&] {
        pb::BinStore s(P, kJ, idn(0x31, 0), kB0);
        bool ok = extend(s, idn(0x31, 1), idn(0x31, 0), kB0, {}, true);
        ok = ok && extend(s, idn(0x3A, 2), idn(0x31, 1), kB0 + 1, {}, false);
        const pb::LaneView best = s.view_at(idn(0x31, 1));
        const pb::LaneView side = s.view_at(idn(0x3A, 2));
        const pb::LaneView unknown = s.view_at(idn(0x99, 9));
        const auto throws = [](auto&& f) {
            try {
                (void)f();
            } catch (const std::out_of_range&) {
                return true;
            }
            return false;
        };
        check(ok && throws([&] { return best.record(best.pos() + 1); }) &&
                      throws([&] { return best.mmr_root_at(best.pos() + 1); }),
              "record / mmr_root_at beyond pos() on a best-chain view throw");
        check(throws([&] { return side.record(side.pos() + 1); }) &&
                      throws([&] { return side.mmr_root_at(side.pos() + 1); }) && side.record(side.pos()) == kB0 + 1,
              "record / mmr_root_at beyond pos() on a side view throw; pos() itself reads");
        check(!unknown.ok() && throws([&] { return unknown.record(0); }) && throws([&] { return unknown.mmr_root_at(0); }),
              "a view that is not Ok reads nothing");
    });

    // ---- V11 side-branch seal ----
    run_vector("V11 side-branch seal", [&] {
        const pb::Placement r = rcpt(idn(0xAD, 1), kB0, 1, rep(0x91), 30000);
        pb::BinStore s(P, kJ, idn(0x20, 0), kB0);
        bool ok = extend(s, idn(0x20, 1), idn(0x20, 0), kB0, {r}, true);
        ok = ok && extend(s, idn(0x20, 2), idn(0x20, 1), kB0 + 50, {}, true);         // best: no fold
        ok = ok && extend(s, idn(0x2A, 2), idn(0x20, 1), kB0 + 96, {}, false);        // side: folds bin b0
        const pb::LaneView side = s.view_at(idn(0x2A, 2));
        check(ok && side.ok() && side.fork_pos() == 1 && side.leaf_count() == 1, "V11 the side branch seals bin b0");
        check(s.head().leaf_count == 0 && s.delta(idn(0x2A, 2))->sealed.size() == 1,
              "V11 ... in its own delta; the best chain has not");
        pb::BinStore fresh(P, kJ, idn(0x20, 0), kB0);
        bool okf = extend(fresh, idn(0x20, 1), idn(0x20, 0), kB0, {r}, true);
        okf = okf && extend(fresh, idn(0x2A, 2), idn(0x20, 1), kB0 + 96, {}, true);
        check(okf && side.mmr_root_at(2) == fresh.head().root && side.mmr_root_at(1) == pb::Hash32{},
              "V11 view_at(side).mmr_root_at == a fresh node's root with that branch best");
        const pb::SealedBin* sb = side.bucket(kB0);
        check(sb != nullptr && sb->bucket.raw_sum == pb::Work(30000) && s.view_at(idn(0x20, 2)).bucket(kB0) == nullptr,
              "V11 the side bucket is read through the side view only");
    });

    // ---- V12 many ids against one view ----
    run_vector("V12 many ids against one view", [&] {
        pb::BinStore s(P, kJ, idn(0x40, 0), kB0);
        const auto at = [&](const pb::Hash32& id, std::uint64_t bin) { return rcpt(id, bin, 1, rep(0x41), 30000); };
        const pb::Hash32 low = idn(0xB0, 1), high = idn(0xB0, 2), both = idn(0xB0, 3), first = idn(0xB0, 4),
                         last = idn(0xB0, 5), old = idn(0xB0, 6), none = idn(0xB0, 7);
        // the best chain: low at 1, the fork at 2, high at 3, both at 4; bins b0 (low) and b0 + 1
        bool ok = extend(s, idn(0x40, 1), idn(0x40, 0), kB0, {at(low, kB0)}, true);
        ok = ok && extend(s, idn(0x40, 2), idn(0x40, 1), kB0, {}, true);
        ok = ok && extend(s, idn(0x40, 3), idn(0x40, 2), kB0 + 1, {at(high, kB0 + 1)}, true);
        ok = ok && extend(s, idn(0x40, 4), idn(0x40, 3), kB0 + 1, {at(both, kB0 + 1)}, true);
        // the side path from 2: first and old (bin b0) at 3, both at 4, last at 5, where bin b0 seals
        ok = ok && extend(s, idn(0x4A, 3), idn(0x40, 2), kB0 + 1, {at(first, kB0 + 1), at(old, kB0)}, false);
        ok = ok && extend(s, idn(0x4A, 4), idn(0x4A, 3), kB0 + 1, {at(both, kB0 + 1)}, false);
        ok = ok && extend(s, idn(0x4A, 5), idn(0x4A, 4), kB0 + F, {at(last, kB0 + 1)}, false);
        check(ok, "V12 the best chain to 4 and a side path from 2 to 5");
        const std::vector<pb::Hash32> ids{low, high, both, first, last, old, none};
        // want: for each id, 1 placed in an open bin, 0 not
        const auto row = [&](const char* what, const pb::Hash32& tip, const std::string& want, std::size_t n_side) {
            const pb::LaneView v = s.view_at(tip);
            std::string many, one;
            const pb::LaneView::SidePlaced side = v.side_placed();
            for (const pb::Hash32& id : ids) {
                many += v.ok() && v.placed_open(id, side) ? '1' : '0';
                one += v.ok() && v.placed_open(id) ? '1' : '0';
            }
            check(many == want && one == want && side.size() == n_side,
                  std::string("V12 ") + what + ": low high both first last old none = " + many + ", one by one " + one +
                          " (" + want + "); " + std::to_string(side.size()) + " placed above the fork (" +
                          std::to_string(n_side) + ")");
        };
        row("the best tip", idn(0x40, 4), "1110000", 0);
        row("the fork itself", idn(0x40, 2), "1000000", 0);
        row("a side path of 1", idn(0x4A, 3), "1001010", 2);
        row("a side path of 2", idn(0x4A, 4), "1011010", 3);
        row("a side path of 3, bin b0 sealed at its tip", idn(0x4A, 5), "0011100", 4);
    });
}

int main() {
    const pb::LaneParams& lp = pb::kRuledLaneParams;
    const std::uint64_t F = lp.open_bins;  // 96
    check(pb::seal_depth(lp) == 0, "D_fin == 0 (K06, ruling 27 K-11)");

    // H over carriers: height advances by 1 every 12 positions (Monero/T cadence).
    auto h_at = [](std::uint64_t pos) -> std::uint64_t { return 1000 + pos / 12; };
    const std::uint64_t origin_bin = 1000;  // b

    // fold_pos: first f with H(f) >= b + F = 1096. H(f) = 1000 + f/12 >= 1096 ->
    // f/12 >= 96 -> f >= 1152.
    bool found = false;
    const std::uint64_t f = pb::fold_pos(h_at, /*n_positions=*/4000, origin_bin, F, found);
    check(found && f == 1152, "fold at the first f with H(f) >= b + F");
    check(h_at(f) >= origin_bin + F, "f carries: H(f) >= b + F");
    check(h_at(f - 1) < origin_bin + F, "f-1 does not: H(f-1) < b + F");

    // open_at reads H at the carrier's parent: the carrier at f (parent f-1) is
    // still open for bin b; the carrier at f+1 (parent f) is sealed.
    check(pb::open_at(h_at(f - 1), origin_bin, F), "carrier f: bin b open (H(f-1) < b + F)");
    check(!pb::open_at(h_at(f), origin_bin, F), "carrier f+1: bin b sealed (H(f) >= b + F)");
    check(!pb::open_at(h_at(f + 500), origin_bin, F), "every later carrier: bin b sealed");
    check(pb::open_at(h_at(f), origin_bin + 1, F), "carrier f+1: bin b+1 still open");

    // seal at f, D_fin 0: the live entries become a frozen L1 bucket + MMR leaf.
    pb::BucketRow x; x.miner = rep(0x41); x.w_miner = pb::Work(50000);
    pb::BucketRow y; y.miner = rep(0x42); y.w_miner = pb::Work(70000);
    const pb::L1Bucket sealed = pb::seal_bucket(origin_bin, {x, y}, pb::Work(120000), 2, 50000);
    const pb::Hash32 leaf = pb::mmr_leaf_of(sealed);

    // a late push into the SEALED bin is REFUSED (never dropped silently): a
    // carrier at f+1 carrying a bin-b receipt is STRIKE SealedBin naming the entry;
    // the same list on the carrier at f is admitted.
    {
        const pb::RatchetState s_tip = pb::genesis_ratchet_state(seq32(0x55));
        const pb::ReceiptBodyV3 late = make_body(2, false, 0x43);
        const pb::ReceiptBodyV3 open_one = make_body(2, false, 0x44);
        std::vector<pb::CarriedReceipt> list{{late, origin_bin}};
        std::vector<pb::Hash32> ids{pb::receipt_id(late)};
        pb::ReceiptBodyV3 c = make_body(2, false, 0x10);
        c.side.receipts_root = pb::carrier_receipts_root_over(ids, s_tip);
        pb::PlacedSet placed;
        const pb::CarriedListResult at_f = pb::check_carried_list(c, h_at(f - 1), list, placed, s_tip, lp);
        check(!at_f.verdict && at_f.fault == pb::CarriedFault::None && at_f.ids == ids,
              "carrier f carries the bin-b receipt");
        const pb::CarriedListResult at_f1 = pb::check_carried_list(c, h_at(f), list, placed, s_tip, lp);
        check(at_f1.verdict == pb::AdmitVerdict::Strike && at_f1.fault == pb::CarriedFault::SealedBin
                      && at_f1.index == 0 && pb::strike_tokens(*at_f1.verdict) == 1,
              "late push into a sealed bin REFUSED: STRIKE SealedBin at entry 0 (not dropped)");
        // the same carrier with a bin b+1 receipt instead: still open at f+1.
        std::vector<pb::CarriedReceipt> next{{open_one, origin_bin + 1}};
        std::vector<pb::Hash32> next_ids{pb::receipt_id(open_one)};
        c.side.receipts_root = pb::carrier_receipts_root_over(next_ids, s_tip);
        const pb::CarriedListResult r2 = pb::check_carried_list(c, h_at(f), next, placed, s_tip, lp);
        check(!r2.verdict && r2.fault == pb::CarriedFault::None, "carrier f+1 carries a bin b+1 receipt");
    }

    // a reorg across the fold rewinds and re-seals to the SAME bytes as a fresh
    // node (determinism of the seal).
    const pb::L1Bucket reseal = pb::seal_bucket(origin_bin, {y, x}, pb::Work(120000), 2, 50000);
    check(pb::mmr_leaf_of(reseal) == leaf, "reorg re-seal reproduces the same MMR leaf");
    check(reseal.comp_root_v == sealed.comp_root_v, "re-seal reproduces comp_root");

    s3b_store_vectors();

    return finish("v37_xmr_bin_fold_kat");
}
