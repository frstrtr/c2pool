// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// xmr_window_spend_floor_kat (pathb_window.hpp / pathb_emission.hpp, C38, K11a):
//   W_max = B(A_t) x d / f_spend, d the lowest of the chain's own shares; the F6 vector stops the window at
//   1,500 bins (W 1,440,000,000, entry value 33,333,333; bin 1,501 would give
//   W 1,440,240,000, entry value 8,331,944); the pool's first bins at the least
//   difficulty are in the window while all its work fits the cap over that
//   difficulty, and out of it once a newer bin passes the cap; a window of 47,885 entries at one d
//   (B / f_spend at 6e11, hf 16) and no payee output below f_spend, entry 47,886
//   excluded; the cap stops at <= (W x f == B x d_min kept, one unit more cut);
//   f_spend(6e11, 300k, hf16) == 12,530,000; f_spend(6e11, 625k, hf17) ==
//   12,660,000 (reference weight 12,500, no 0.95); a larger fee median M
//   quarters the fee per byte; B(A_t) on both sides (the window reads B, never R:
//   signature); a carried entry below every carrier in its bin ends nothing and
//   its payee, under the floor, is left out (a reading over every entry would
//   cut the bin); two build
//   orders (carrier entries first / carried entries first, placements in chain
//   order / reverse) give one window_root and one split, the in-bin cut included.
// S3b-1b (pathb_window_chain.hpp; P-37 / P-38, C38, C41):
//   through the store: carrier-first, carried-first and reversed cross-bin
//   ingest orders give one window_root (N 3,747 / 6 / 2, the cut of an older
//   open bin and the in-bin cut at one placing position included); a dead
//   placement at the least difficulty is not credited;
//   M(A_t) doubles between two tips (300,000 -> 600,000 at A_t; f_spend
//   12,530,000 -> 3,140,000): the second window reaches bins older than every
//   window in the journal; a store whose bucket bodies are pruned to the oldest
//   bin those windows read DEFERs (MissingBucket, 54 fetches), never a
//   different window_root, and after the fetches is byte-equal to a store that
//   never pruned; a served body that does not hash to the leaf is refused;
//   placements pruned at the P-37 limit H(L - J - J_0) - 2 x (F + Fresh) + 1
//   (b0 at this tip): every tip in the journal and an older tip unchanged
//   (the floor vectors at a higher tip: v37_xmr_bin_fold_kat V10).
// The chain's own shares and the floor by payee (own_units, own_store):
//   the bound of a bin, open and sealed; a bin with receipts and no share of the
//   chain's own; the cut and its newest own share; the floor on raw work, before
//   the count, fixed at the selected sum and tested again; owners, one left out
//   who would hold it at the smaller sum; nobody holds
//   it; a payee who comes back; a receipt inside the bin that is cut; the oldest
//   bin read, selected and kept; a level window byte for byte; a share of the
//   least difficulty on position 0, on a side share and on an early position,
//   one and 3,748 of them, on two nodes, open and sealed; the first 870 million
//   hashes; a pool from its first share on until the window is full (young_pool).
// The bin that does not fit the count (fill_units, fill_store): open, it keeps
//   its newest entries, below a carried receipt that stands above the tip's own
//   height and one share later; sealed, it leaves whole; exactly N payees; two
//   entries of one position; receipts under the floor take no place; the tip's
//   own share is counted first; an owner's small part goes back to his miner; a
//   miner with less than the floor gets nothing in that block; at N 3,747
//   through the store: an older open bin cut alike by three orders of placing, a
//   side branch, a restored store and a joined one, and the same bins sealed.
// More payouts than a block holds (outs_units, outs_running, outs_store):
//   miners who keep nothing and whose owner's or author's part comes back after
//   the count: 7,497 outputs change nothing, of 7,498 the oldest entry leaves,
//   or the oldest bin when it is sealed; without any cut of the count and after
//   one; the author; a bin that leaves and brings more outputs; the cut inside
//   the newest bin, open and sealed; the newest own share stays; the running sum
//   and the count's cut against the same sequence summed again at every step on
//   4,000 made-up windows; at Monero's own zone through the store, on two nodes,
//   open and sealed.
// ---------------------------------------------------------------------------
#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <type_traits>
#include <vector>

#include "impl/xmr/pathb/pathb_emission.hpp"
#include "impl/xmr/pathb/pathb_window.hpp"
#include "impl/xmr/pathb/pathb_window_chain.hpp"
#include "pathb_kat_check.hpp"
#include "pathb_kat_lane.hpp"

using namespace pathb_kat;
namespace pb = ::c2pool::xmr::pathb;

namespace {

pb::Hash32 rep(std::uint8_t b) { pb::Hash32 h{}; h.fill(b); return h; }
pb::WinEntry e(std::uint8_t miner, std::uint64_t work, std::uint64_t pos) {
    pb::WinEntry x; x.miner = rep(miner); x.work = work; x.position = pos; x.id = rep(miner); return x;
}
// identity with `i` in the last 8 bytes big-endian: memcmp order == numeric order.
pb::Hash32 id_of(std::uint64_t i) {
    pb::Hash32 h{};
    for (int b = 0; b < 8; ++b) h[31 - b] = static_cast<std::uint8_t>(i >> (8 * b));
    return h;
}
std::uint64_t raw_work(const std::vector<pb::WinBin>& bins) {
    std::uint64_t w = 0;
    for (const pb::WinBin& b : bins)
        for (const pb::WinEntry& x : b.entries) w += x.work;
    return w;
}
std::uint64_t smallest(const std::vector<pb::SplitOutput>& o) {
    std::uint64_t s = ~std::uint64_t{0};
    for (const auto& x : o) s = x.amount < s ? x.amount : s;
    return s;
}

// The window reads B(A_t) and f_spend; R (base + fees) is not an input.
static_assert(std::is_same_v<decltype(&pb::select_window_bins),
                             std::vector<pb::WinBin> (*)(const std::vector<pb::WinBin>&, pb::DNet, std::uint64_t,
                                                         std::uint64_t)>,
              "select_window_bins(bins, D_net, B, f_spend)");
static_assert(std::is_same_v<decltype(&pb::window),
                             pb::Window (*)(const std::vector<pb::WinBin>&, pb::DNet, std::uint64_t, std::uint64_t,
                                            std::uint64_t, const pb::Hash32&)>,
              "window(bins, D_net, B, f_spend, N, author)");
static_assert(std::is_same_v<pb::DNet, unsigned __int128>, "D_net is u128");

constexpr pb::DNet kHuge = pb::DNet{1} << 100;

pb::WindowParams params(std::uint64_t N) {
    pb::WindowParams wp;
    wp.d_net = kHuge;
    wp.B = 600000000000ull;
    wp.f_spend = pb::f_spend(wp.B, 300000, 16);
    wp.N = N;
    return wp;
}

// ---- build orders through the store ----
void s3b_store_build_orders() {
    const pb::LaneParams P = pb::kRuledLaneParams;
    constexpr std::uint64_t b0 = 5000;
    // the carried list of position 4 holds bins b0 and b0 + 1 (canonical: bin ascending).
    struct C { std::uint64_t pos, h; std::vector<pb::Placement> own, carried; };
    const std::vector<C> chain{
            {1, b0, {rcpt(idn(0xC5, 1), b0, 1, idn(0xA5, 1), 30000)}, {}},
            {2, b0, {rcpt(idn(0xC5, 2), b0, 2, idn(0xA5, 2), 31000)}, {}},
            {3, b0, {rcpt(idn(0xC5, 3), b0, 3, idn(0xA5, 3), 32000)}, {}},
            {4, b0 + 1, {rcpt(idn(0xC5, 4), b0 + 1, 4, idn(0xA5, 4), 33000)},
             {rcpt(idn(0xD6, 5), b0, 3, idn(0xA5, 5), 34000), rcpt(idn(0xD6, 6), b0 + 1, 3, idn(0xA5, 6), 35000)}},
            {5, b0 + 1, {rcpt(idn(0xC5, 5), b0 + 1, 5, idn(0xA5, 7), 36000)},
             {rcpt(idn(0xD6, 8), b0 + 1, 4, idn(0xA5, 8), 37000), rcpt(idn(0xD6, 9), b0 + 1, 4, idn(0xA5, 9), 38000)}},
    };
    // 0: carried list then the carrier (canonical); 1: the carrier first; 2: carried list reversed.
    std::vector<pb::Hash32> roots[3];
    for (int order = 0; order < 3; ++order) {
        pb::BinStore s(P, 64, idn(0xC5, 0), b0);
        bool ok = true;
        for (const C& c : chain) {
            std::vector<pb::Placement> pls;
            std::vector<pb::Placement> carried = c.carried;
            if (order == 2) std::reverse(carried.begin(), carried.end());
            if (order == 1) pls.insert(pls.end(), c.own.begin(), c.own.end());
            pls.insert(pls.end(), carried.begin(), carried.end());
            if (order != 1) pls.insert(pls.end(), c.own.begin(), c.own.end());
            ok = ok && extend(s, idn(0xC5, c.pos), idn(0xC5, c.pos - 1), c.h, pls, true);
        }
        check(ok, "store build order " + std::to_string(order) + ": chain built");
        for (const std::uint64_t N : {std::uint64_t{3747}, std::uint64_t{6}, std::uint64_t{2}}) {
            const pb::TipWindow w = pb::tip_window(s, idn(0xC5, 5), params(N), 16);
            roots[order].push_back(w.ok() ? w.window_root : pb::Hash32{});
            if (order == 0 && N == 3747) check(w.ok() && w.window->weight.size() == 9, "store: N 3,747 -> 9 payees");
            if (order == 0 && N == 6)
                check(w.ok() && w.window->weight.size() == 6 && w.window->weight.count(idn(0xA5, 5)) == 1 && w.oldest_bin == b0
                              && !w.n_dropped_bins && w.n_cut_position,
                      "store: N 6 -> the newest bin, 5 payees, and the newest entry of the older one, placed at position 4");
            if (order == 0 && N == 2) check(w.ok() && w.window->weight.size() == 2, "store: N 2 -> cut at position 5, 2 payees");
        }
    }
    check(roots[0] == roots[1] && roots[0] == roots[2] && roots[0].size() == 3,
          "store: carrier-first, carried-first and reversed cross-bin orders give one window_root (N 3,747 / 6 / 2)");
}

// ---- the window holds LIVE entries only, through the store ----
void s3b_store_dead_dmin() {
    const pb::LaneParams P = pb::kRuledLaneParams;
    constexpr std::uint64_t b0 = 6000;
    pb::BinStore s(P, 64, idn(0xC6, 0), b0);
    bool ok = true;
    for (std::uint64_t pos = 1; pos <= 6; ++pos) {
        const std::uint64_t h = pos <= 3 ? b0 : b0 + 5;
        std::vector<pb::Placement> pls{rcpt(idn(0xC6, pos), h, pos, idn(0xA7, pos), 3000000)};
        // position 6 carries a receipt of bin b0 + 1 whose own position reads H = b0 + 5: dead.
        if (pos == 6) pls.insert(pls.begin(), rcpt(idn(0xD8, 6), b0 + 1, 6, idn(0xA8, 6), pb::kDMin));
        ok = ok && extend(s, idn(0xC6, pos), idn(0xC6, pos - 1), h, pls, true);
    }
    check(ok, "dead d_min: chain built");
    const pb::WinResult bins = pb::win_bins_at(s, idn(0xC6, 6));
    check(bins.view == pb::ViewStatus::Ok && bins.status == pb::WinStatus::Ok && bins.bins.size() == 8
                  && bins.bins[2].entries.size() == 3 && bins.bins[6].entries.empty() && bins.bins[7].entries.size() == 3,
          "dead d_min: win_bins_at b0 + 7 .. b0: 3 live entries in b0 + 5, none in b0 + 1, 3 in b0");
    bool dead_stored = false;
    for (const pb::Placement& x : s.delta(idn(0xC6, 6))->placed)
        if (x.id == idn(0xD8, 6)) dead_stored = !x.live;
    check(dead_stored, "dead d_min: the placement of the least difficulty is stored dead");
    const pb::TipWindow w = pb::tip_window(s, idn(0xC6, 6), params(3747), 16);
    check(w.ok() && w.window->weight.size() == 6 && w.window->W == pb::Work(18000000ull),
          "dead d_min: the dead entry, worth more than f_spend here, is not in the window: 6 payees, W 18,000,000");
    check(w.ok() && w.window->weight.count(idn(0xA8, 6)) == 0, "dead d_min: the dead receipt is not credited");
}

// ---- M(A_t) doubles; P-38 / P-37 retention ----
void s3b_m_doubles_and_retention() {
    const pb::LaneParams P = pb::kRuledLaneParams;
    constexpr std::uint64_t b0 = 1000;
    constexpr std::uint8_t kTag = 0x4d;
    constexpr std::uint64_t kJ = 64;
    constexpr std::uint64_t kSmallPos = 180;
    constexpr std::uint64_t kL = 20000000;
    const std::uint64_t t1 = 299, t2 = 300;
    // A_t of t2 is Monero 1,239 (P_t2 = 1,299): Z = M = 600,000 there, 300,000 elsewhere.
    KatMoneroRows m = monero_chain(kTag, 1305, 2000000000ull, [](std::uint64_t h) {
        return std::optional<pb::RowWeights>(h == 1239 ? rw(kTailAgc, 600000, 600000) : rw(kTailAgc, 300000, 300000));
    });
    const pb::FollowerBranchView view(m);
    pb::BinStore full(P, kJ, idn(0xC7, 0), b0), pruned(P, kJ, idn(0xC7, 0), b0), ent(P, kJ, idn(0xC7, 0), b0);
    bool ok = true;
    for (std::uint64_t pos = 1; pos <= t2; ++pos) {
        const std::vector<pb::Placement> pls{
                rcpt(idn(0xC7, pos), b0 + pos, pos, idn(0xA9, pos % 8), pos == kSmallPos ? 18180 : kL)};
        for (pb::BinStore* st : {&full, &pruned, &ent})
            ok = ok && extend(*st, idn(0xC7, pos), idn(0xC7, pos - 1), b0 + pos, pls, true);
    }
    check(ok, "M doubles: three stores of 300 carriers, one height per position");
    const pb::Hash32 author{};
    auto eval = [&](const pb::BinStore& st, std::uint64_t pos) {
        return pb::evaluate_window_at(st, idn(0xC7, pos), block_id(kTag, b0 + pos - 1), view, 16, author);
    };
    check(pb::f_spend(600000000000ull, 300000, 16) == 12530000ull && pb::f_spend(600000000000ull, 600000, 16) == 3140000ull,
          "M doubles: f_spend 12,530,000 at M 300,000, 3,140,000 at M 600,000");

    // every tip in the journal before t2: windows stop above the small bin.
    std::uint64_t min_oldest = std::numeric_limits<std::uint64_t>::max(), min_read = min_oldest;
    bool journal_ok = true;
    std::vector<pb::Hash32> journal_roots;
    for (std::uint64_t pos = t2 - kJ; pos < t2; ++pos) {
        const pb::TipWindow w = eval(full, pos);
        journal_ok = journal_ok && w.ok() && w.inputs.weights.fee_median == 300000;
        if (!w.ok()) continue;
        journal_roots.push_back(w.window_root);
        min_oldest = std::min(min_oldest, w.oldest_bin);
        min_read = std::min(min_read, b0 + pos + P.fresh_max + 1 - w.bins_read);
    }
    check(journal_ok, "M doubles: the 64 tips before t2 evaluate at M 300,000");
    check(min_oldest == b0 + kSmallPos + 1 && min_read == b0 + kSmallPos,
          "M doubles: their windows stop at bin b0 + 181 and read down to b0 + 180");
    const pb::TipWindow w1 = eval(full, t1);
    check(w1.ok() && w1.oldest_bin == b0 + kSmallPos + 1 && w1.window->W == pb::Work(119 * kL),
          "M doubles: window(t1): bins b0 + 299 .. b0 + 181, W 2,380,000,000");
    const pb::TipWindow w2 = eval(full, t2);
    check(w2.ok() && w2.inputs.weights.fee_median == 600000 && w2.oldest_bin == b0 + 127,
          "M doubles: window(t2) at M 600,000 reaches bin b0 + 127, older than every window before it");
    check(w2.ok() && w2.window->W == pb::Work(173 * kL + 18180), "M doubles: window(t2) W 3,460,018,180");

    // P-38: bucket bodies pruned to the oldest bin the journal's windows read.
    const std::size_t dropped = pruned.prune_buckets(min_read);
    check(dropped == kSmallPos, "P-38: 180 bucket bodies dropped (bins b0 .. b0 + 179), leaves kept");
    check(pruned.best_mmr().root() == full.best_mmr().root(), "P-38: the MMR is unchanged");
    bool same_journal = true;
    for (std::uint64_t pos = t2 - kJ, i = 0; pos < t2; ++pos, ++i) {
        const pb::TipWindow w = eval(pruned, pos);
        same_journal = same_journal && w.ok() && i < journal_roots.size() && w.window_root == journal_roots[i];
    }
    check(same_journal, "P-38: every tip before t2 evaluates on the pruned store with the same window_root");
    std::uint64_t defers = 0;
    bool only_missing_bucket = true, refused_bad = false, refused_held = false;
    pb::TipWindow w2p = eval(pruned, t2);
    check(!w2p.ok() && w2p.defer == pb::WindowDefer::MissingBucket && w2p.missing_bin == b0 + 179,
          "P-38: window(t2) on the pruned store DEFERs: MissingBucket b0 + 179");
    while (!w2p.ok() && defers < 1000) {
        only_missing_bucket = only_missing_bucket && w2p.defer == pb::WindowDefer::MissingBucket;
        if (w2p.defer != pb::WindowDefer::MissingBucket) break;
        ++defers;
        const pb::SealedBin* sb = full.view_at(full.best_tip()).bucket(w2p.missing_bin);
        if (sb == nullptr) break;
        if (defers == 1) {
            pb::L1Bucket bad = sb->bucket;  // consistent, but not the sealed body
            bad.rows.front().w_miner += pb::Work(1);
            bad.raw_sum += pb::Work(1);
            bad.comp_root_v = pb::comp_root(bad.rows);
            refused_bad = pb::bucket_consistent(bad) && !pruned.restore_bucket(bad, sb->refs);
        }
        pruned.restore_bucket(sb->bucket, sb->refs);
        w2p = eval(pruned, t2);
    }
    {
        const pb::SealedBin* held = full.view_at(full.best_tip()).bucket(b0 + 200);
        refused_held = held != nullptr && !pruned.restore_bucket(held->bucket, held->refs);
    }
    check(only_missing_bucket && defers == 54, "P-38: 54 DEFERs (b0 + 179 .. b0 + 126), each a MissingBucket");
    check(refused_bad && refused_held, "P-38: a served body that does not hash to the leaf, or of a held bin, is refused");
    check(w2p.ok() && w2.ok() && w2p.window_root == w2.window_root && w2p.sum == w2.sum
                  && w2p.mmr_root == w2.mmr_root && w2p.window->weight == w2.window->weight
                  && w2p.oldest_bin == w2.oldest_bin,
          "P-38: after the fetches window(t2) is byte-equal to the never-pruned store");

    // P-37: placements pruned at the limit H(L - J - J_0) - 2 x (F + Fresh) + 1 (L - J - J_0 below 0 here).
    const std::uint64_t limit = ent.entry_floor_limit();
    check(limit == b0, "P-37: the limit at tip 300, J 64: H(L - J - J_0) - 2 x (F + Fresh) + 1 clamps to b0");
    check(ent.prune_entries(std::numeric_limits<std::uint64_t>::max()) == limit && ent.entry_floor() == limit,
          "P-37: a floor above the limit is clamped to it");
    bool ent_journal = true;
    for (std::uint64_t pos = t2 - kJ, i = 0; pos < t2; ++pos, ++i) {
        const pb::TipWindow w = eval(ent, pos);
        ent_journal = ent_journal && w.ok() && i < journal_roots.size() && w.window_root == journal_roots[i];
    }
    const pb::TipWindow w2e = eval(ent, t2);
    check(ent_journal && w2e.ok() && w2e.window_root == w2.window_root,
          "P-37: every tip in the journal and t2 unchanged");
    const pb::TipWindow old_full = eval(full, 150), old_ent = eval(ent, 150);
    check(old_full.ok() && old_ent.ok() && old_ent.window_root == old_full.window_root,
          "P-37: a tip below the journal keeps its open bins at this floor (the floor is b0)");
}

// ---------------------------------------------------------------------------
// The chain's own shares and the floor by payee
// ---------------------------------------------------------------------------
constexpr std::uint64_t kTail = 600000000000ull;  // B
constexpr std::uint64_t kFs = 12530000ull;        // f_spend at M 300,000: B / f_spend = 47,885

// a carried receipt: not a share of the chain's own
pb::WinEntry carried(std::uint8_t miner, std::uint64_t work, std::uint64_t pos, std::uint64_t id) {
    pb::WinEntry x = e(miner, work, pos);
    x.id = id_of(id);
    x.own = false;
    return x;
}

pb::WinEval eval(const std::vector<pb::WinBin>& bins, std::uint64_t N = 3747, const pb::Hash32& author = pb::Hash32{},
                 std::uint64_t B = kTail, std::uint64_t f = kFs) {
    return pb::window_from(pb::ListedBins{bins}, kHuge, B, f, N, author);
}

void own_units() {
    // ---- the bound of a bin: open, sealed, hashed ----
    {
        const std::vector<pb::WinEntry> low{e(1, 30000, 9), e(2, 20000, 8), carried(3, 18180, 9, 77)};
        const std::vector<pb::WinEntry> high{e(1, 30000, 9), e(2, 20000, 8), carried(3, 25000, 9, 77)};
        const std::vector<pb::WinEntry> none{carried(3, 18180, 9, 77), carried(4, 25000, 9, 78)};
        const pb::L1Bucket a = pb::seal_from_entries(5, low), b = pb::seal_from_entries(5, high),
                           c = pb::seal_from_entries(5, none), z = pb::seal_from_entries(5, {});
        check(a.d_min == 20000 && b.d_min == 20000 && c.d_min == 0 && z.d_min == 0,
              "bound: the lowest own share, 20,000 beside a receipt of 18,180 and of 25,000; 0 for receipts alone");
        const pb::L1Bucket a_every = pb::seal_bucket(5, a.rows, a.raw_sum, a.miner_count, 18180);
        const pb::L1Bucket b_every = pb::seal_bucket(5, b.rows, b.raw_sum, b.miner_count, 20000);
        check(!(pb::mmr_leaf_of(a) == pb::mmr_leaf_of(a_every)) && pb::mmr_leaf_of(b) == pb::mmr_leaf_of(b_every),
              "bound: the leaf's bytes are those of the lowest entry of any kind where that is an own share, others where a "
              "receipt was lower");
        check(pb::bucket_consistent(a) && pb::bucket_consistent(c) && c.rows.size() == 2 && pb::bucket_consistent(z),
              "bound: a row under d_min and a bucket with rows and d_min 0 are consistent");
        for (const std::vector<pb::WinEntry>* x : {&low, &high, &none}) {
            pb::WinBin open, sealed;
            open.bin = sealed.bin = 5;
            open.entries = *x;
            const pb::L1Bucket k = pb::seal_from_entries(5, *x);
            sealed.sealed = &k;
            pb::Work wo, ws;
            std::uint64_t d_o = 1, d_s = 2;
            pb::detail_win::bin_stats(open, wo, d_o);
            pb::detail_win::bin_stats(sealed, ws, d_s);
            check(wo == ws && d_o == d_s && d_o == k.d_min, "bound: an open bin and its bucket give one sum and one bound");
        }
    }
    // ---- a bin with receipts and no share of the chain's own ----
    {
        const std::vector<pb::WinBin> mid{{12, {e(1, 3000000, 40)}}, {11, {carried(2, 20000, 40, 70)}}, {10, {e(3, 3000000, 20)}}};
        const pb::WinEval w = eval(mid);
        check(w.oldest_bin == 10 && w.window.W == pb::Work(6020000) && w.window.weight.size() == 3,
              "no own share: the bin sets no bound and does not end the window: three bins, W 6,020,000");
        // the bound read above such a bin holds below it: 3,000,000 x 47,885 is under 150,000,000,000
        const pb::WinEval held = eval({{12, {e(1, 3000000, 40)}}, {11, {carried(2, 20000, 40, 70)}}, {10, {e(3, 150000000000ull, 20)}}});
        check(held.oldest_bin == 11 && held.read == 3 && held.window.W == pb::Work(3020000),
              "no own share: the bound of the newer bins holds past it");
        // the receipts' bin stands above the newest own share, 18,180, that fails alone at 900,018,180 > 870.5 million
        const std::vector<pb::WinBin> top{{12, {carried(1, 900000000, 40, 70)}}, {11, {e(2, 18180, 39), e(3, 18180, 38)}},
                                          {10, {e(4, 3000000, 20)}}};
        const auto sel = pb::select_window_bins(top, kHuge, kTail, kFs);
        check(sel.size() == 2 && sel[0].bin == 12 && sel[1].bin == 11 && sel[1].entries.size() == 1
                      && sel[1].entries[0].id == rep(2),
              "cut: the bin of receipts above stays, the newest own share is kept though it alone fails, the next is not");
        const pb::Window t = eval(top).window;
        check(!t.empty_finder_only && t.weight.size() == 1 && t.weight.count(rep(1)) && t.W == pb::Work(900000000),
              "cut: that share is under the floor of its own window (18,795) and is left out; not finder-only");
    }
    // ---- the floor reads raw work, not what the owner's part leaves ----
    {
        pb::WinEntry x = e(1, 12530, 21), z = e(2, 599987470, 20);  // W x f_spend == B x 12,530
        x.owner = z.owner = rep(9);
        x.p = 5000;
        z.p = 100;
        const pb::Window w = eval({{11, {x}}, {10, {z}}}).window;
        check(w.weight.size() == 3 && w.weight.count(rep(1)) && w.weight.at(rep(1)) == pb::Work(6265)
                      && w.W == pb::Work(600000000),
              "raw work: a miner at the floor with an owner's part of half is paid what his share leaves, 6,265");
    }
    // ---- a payee under the floor is left out, and comes back when his part is large enough ----
    {
        const std::vector<pb::WinBin> once{{11, {e(1, 1000000000, 50), carried(5, 18180, 50, 71)}}};
        const pb::Window a = eval(once).window;
        check(a.weight.count(rep(5)) == 0 && a.weight.size() == 1 && a.W == pb::Work(1000000000)
                      && pb::split(kTail, a).size() == 1 && pb::split(kTail, a)[0].amount == kTail,
              "under the floor (20,883): 18,180 alone is left out, the block is paid out whole to the others");
        std::vector<pb::WinBin> twice{{12, {e(1, 1000000, 51), carried(5, 18180, 51, 72)}}};
        twice.push_back(once[0]);
        const pb::Window b = eval(twice).window;
        check(b.weight.count(rep(5)) == 1 && b.weight.at(rep(5)) == pb::Work(36360) && b.W == pb::Work(1001036360),
              "a second share: the same payee is over the floor and BOTH shares count");
        check(a.left_out == 1 && a.left_out_work == pb::Work(18180) && b.left_out == 0 && b.left_out_work.is_zero(),
              "status: the split says one payee and 18,180 of work were left out, and nobody once he is paid again");
    }
    // ---- the floor before the count ----
    {
        std::vector<pb::WinEntry> five;
        for (std::uint8_t i = 0; i < 5; ++i) five.push_back(carried(static_cast<std::uint8_t>(0x20 + i), 20000, 40, 80 + i));
        const std::vector<pb::WinBin> bins{{12, five}, {11, {e(1, 1000000000, 39), e(2, 1000000000, 38), e(3, 1000000000, 37)}},
                                           {10, {e(4, 1000000000, 20)}}};
        const pb::WinEval w = eval(bins, 2);
        check(w.window.weight.size() == 2 && w.window.weight.count(rep(1)) && w.window.weight.count(rep(2))
                      && w.window.W == pb::Work(2000000000) && w.n_dropped_bins && w.n_cut_position && w.oldest_bin == 11,
              "count: five addresses under the floor in the newest bin take no place; N 2 cuts the bin below by position");
        check(w.window.left_out == 5 && w.window.left_out_work == pb::Work(100000),
              "status: five payees and 100,000 of work were left out");
        // who is left out is fixed at the selected sum (83,534) and stays out at the smaller one (41,767)
        const pb::Window f1 = eval({{3, {e(1, 2000000000, 40), carried(5, 50000, 40, 90)}}, {2, {e(2, 2000000000, 30)}}}, 1).window;
        check(f1.weight.size() == 1 && f1.weight.count(rep(1)) && f1.W == pb::Work(2000000000),
              "count: a payee left out at the selected sum stays out when the count has dropped a bin");
        // over the floor at the selected sum with 120,000, under it with the 20,000 that the count leaves
        const pb::Window f2 = eval({{3, {e(1, 2000000000, 40), carried(6, 20000, 40, 91)}},
                                    {2, {e(2, 2000000000, 30), carried(6, 100000, 29, 92)}}}, 2).window;
        check(f2.weight.size() == 1 && f2.weight.count(rep(1)) && f2.W == pb::Work(2000000000),
              "count: the floor is tested again at the sum the count leaves");
    }
    // ---- owners ----
    {
        pb::WinEntry y = e(2, 100000, 39);
        y.owner = rep(9);
        y.p = 1;  // the owner's part: 10
        const pb::WinEval w = eval({{5, {e(1, 2000000000, 40), y}}}, 2);
        check(w.window.weight.size() == 2 && w.window.weight.at(rep(2)) == pb::Work(100000) && w.window.merged_back
                      && !w.n_cut_position,
              "owner: an owner under the floor gives his part back and takes no place in the count");
        check(w.window.left_out == 0, "status: an owner whose part goes back to his miner is not counted as left out");
        // two miners whose whole work goes to owners and the author: the owners' parts go back to them, so they count
        pb::WinEntry m1 = e(2, 1000000, 39), m2 = e(3, 1000000, 38);
        m1.owner = rep(11);
        m2.owner = rep(12);
        m1.p = m2.p = 5000;
        m1.give_author_bp = m2.give_author_bp = 5000;
        const pb::Window v = eval({{5, {e(1, 35000000000ull, 40), m1, m2}}}, 3, rep(0x63)).window;
        check(v.weight.size() <= 3 && v.weight.size() == 2 && v.W == pb::Work(35001000000ull),
              "owner: a miner who gets an owner's part back counts: never more outputs than N");
    }
    // ---- nobody holds the floor: B / f_spend = 10, 22 payees ----
    {
        std::vector<pb::WinEntry> r;
        for (std::uint8_t i = 0; i < 20; ++i) r.push_back(carried(static_cast<std::uint8_t>(0x20 + i), 20000, 40, 100 + i));
        const pb::Window w = eval({{5, r}, {4, {e(7, 18180, 39), e(8, 18180, 30)}}}, 3747, pb::Hash32{}, 1000, 100).window;
        check(!w.empty_finder_only && w.weight.size() == 21 && w.weight.count(rep(7)) && !w.weight.count(rep(8))
                      && w.W == pb::Work(418180),
              "empty result: where nobody holds the floor it takes nobody out; the finder never gets it all");
        const pb::Window none = eval({}).window;
        check(none.empty_finder_only && none.weight.empty() && none.W == pb::Work{}, "empty result: a window without entries is the finder's");
        // the count leaves the 21 receipts of 20,000 above the tip's own height and the tip's own share. Address 1 held the
        // floor at the selected sum, 4,438,180, with the 2,000,000 that the count takes away; at 438,180 nobody holds it
        std::vector<pb::WinEntry> c;
        for (std::uint8_t i = 0; i < 20; ++i) c.push_back(carried(static_cast<std::uint8_t>(0x20 + i), 20000, 40, 100 + i));
        c.push_back(carried(1, 20000, 40, 120));
        const pb::WinEval after = eval({{5, c}, {4, {carried(2, 2000000, 40, 90), carried(1, 2000000, 40, 91), e(7, 18180, 40)}}}, 1,
                                       pb::Hash32{}, 1000, 100);
        check(after.n_dropped_bins && !after.window.empty_finder_only && after.window.weight.size() == 1
                      && after.window.weight.count(rep(1)) && after.window.W == pb::Work(20000) && after.window.left_out == 21,
              "empty result: where the count leaves nobody who holds the floor, he who held it at the selected sum is paid; the "
              "finder never gets it all");
    }
    // ---- a level window: no receipt under the chain's own shares: byte for byte the reading over every entry ----
    for (const std::uint64_t N : {std::uint64_t{3747}, std::uint64_t{20}}) {
        std::vector<pb::WinBin> bins;
        std::uint64_t k = 0, pos = 90000;
        for (std::uint64_t b = 0; b < 60; ++b) {
            pb::WinBin x;
            x.bin = 5000 - b;
            for (int j = 0; j < 12; ++j, ++k) {
                // the first entry, 0.79 of 3,000,000, is the lowest of the window: an own share
                const std::uint64_t work = k == 0 ? 2370000 : 2400000 + 30000 * ((k * 37) % 50);
                pb::WinEntry y = e(static_cast<std::uint8_t>(1 + (k * 11) % 40), work, pos--);
                y.id = id_of(1 + k);
                y.own = j % 4 != 3;
                x.entries.push_back(y);
            }
            bins.push_back(x);
        }
        std::vector<pb::WinBin> every = bins;
        for (pb::WinBin& b : every)
            for (pb::WinEntry& y : b.entries) y.own = true;
        const pb::WinEval a = eval(bins, N, pb::Hash32{}, kTail, 100 * kFs), b = eval(every, N, pb::Hash32{}, kTail, 100 * kFs);
        check(a.read == b.read && a.read < 60 && a.oldest_bin == b.oldest_bin && a.window.weight == b.window.weight
                      && a.window.W == b.window.W && pb::window_root(a.window) == pb::window_root(b.window)
                      && a.n_dropped_bins == (N == 20),
              "level: receipts at the chain's difficulty change nothing, byte for byte (N " + std::to_string(N) + ", "
                      + std::to_string(a.read) + " bins read)");
    }
    // ---- the maker of an entry says whose share it is ----
    {
        pb::Placement own, other;
        own.id = own.carrier = other.carrier = id_of(7);
        other.id = id_of(8);
        check(pb::win_entry_of(own).own && !pb::win_entry_of(other).own,
              "maker: a carrier's own placement is an own entry, a receipt it carries is not");
    }
    // ---- a carried receipt inside the bin that is cut ----
    {
        // the bin's 151,003,020,000 pass the cap over 3,000,000 (143,655,227,454), its first three entries do not; they
        // do pass the cap over the receipt's 20,000 (957,701,516)
        const std::vector<pb::WinEntry> cut{e(1, 3000000, 40), carried(5, 20000, 39, 95), e(2, 1000000000, 38),
                                            e(3, 150000000000ull, 37)};
        const std::vector<pb::WinBin> bins{{11, cut}, {10, {e(4, 3000000, 20)}}};
        const auto sel = pb::select_window_bins(bins, kHuge, kTail, kFs);
        check(sel.size() == 1 && sel[0].entries.size() == 3 && !sel[0].entries[1].own && sel[0].entries[2].id == rep(2),
              "cut: a receipt between the bin's own shares does not set the bound of the cut: three entries stay");
        const pb::Window w = eval(bins).window;
        check(w.weight.size() == 2 && w.weight.count(rep(1)) && w.weight.count(rep(2)) && w.W == pb::Work(1003000000)
                      && w.left_out == 1,
              "cut: the receipt is in the sum and, under its floor (20,946), its payee is left out");
    }
    // ---- an owner left out at the selected sum who holds the floor at the smaller one ----
    {
        pb::WinEntry y = e(6, 500000, 39);
        y.owner = rep(9);
        y.p = 1000;  // the owner's part: 50,000, between 41,777 and 83,543
        const pb::WinEval w = eval({{3, {e(1, 2000000000, 40), y}}, {2, {e(2, 2000000000, 30)}}}, 2);
        check(w.n_dropped_bins && w.window.weight.size() == 2 && w.window.weight.count(rep(6))
                      && w.window.weight.at(rep(6)) == pb::Work(500000) && w.window.W == pb::Work(2000500000)
                      && w.window.merged_back && w.window.left_out == 0,
              "owner: left out at the selected sum, he stays out at the smaller one, and his part is his miner's");
    }
    // ---- the work left out is what the owner's part leaves of it ----
    {
        pb::WinEntry y = carried(5, 20000, 39, 96);  // under the floor, 20,884
        y.owner = rep(1);
        y.p = 5000;
        const pb::Window w = eval({{3, {e(1, 1000000000, 40), y}}}).window;
        check(w.left_out == 1 && w.left_out_work == pb::Work(10000) && w.weight.size() == 1
                      && w.W == pb::Work(1000010000),
              "status: of 20,000 with half to an owner who is paid, 10,000 is left out");
    }
    // ---- the oldest bin read, selected and kept ----
    {
        const pb::WinBin b12{12, {e(1, 3000000, 40)}}, b11{11, {e(2, 3000000, 30)}};
        const pb::WinEval stop = eval({b12, b11, {10, {e(3, 150000000000ull, 20)}}});
        const pb::WinEval count = eval({b12, b11, {10, {e(3, 3000000, 20)}}}, 2);
        const pb::WinEval empty = eval({b12, b11, {10, {}}});
        check(stop.oldest_bin == 11 && stop.oldest_selected == 11 && stop.oldest_read == 10,
              "read: the bin that ends the reading is read, not selected");
        check(count.oldest_bin == 11 && count.oldest_selected == 10 && count.oldest_read == 10,
              "read: a bin that the count drops was selected, not kept");
        check(empty.oldest_bin == 11 && empty.oldest_selected == 11 && empty.oldest_read == 10,
              "read: an empty bin is read");
    }
}

// A chain of n shares of 20,000,000, one height each, and share n + 1 with `count` carried receipts of the least
// difficulty, each of an address of its own, in bin b0 + at. p_own is the position they were made for: 1 on position 0,
// 2 on a side share of position 0, more on a share of the chain.
constexpr std::uint64_t kOwnB0 = 7000;
constexpr std::uint64_t kShare = 20000000;
struct CheapRun {
    pb::BinStore s;
    bool built = true;
    pb::Hash32 tip{};
    pb::TipWindow w;
};
CheapRun cheap_run(std::uint64_t n, std::uint64_t count, std::uint64_t p_own, std::uint64_t at, bool carrier_first = false) {
    CheapRun r{pb::BinStore(pb::kRuledLaneParams, 64, idn(0xC8, 0), kOwnB0), true, {}, {}};
    for (std::uint64_t pos = 1; pos <= n + 1; ++pos) {
        std::vector<pb::Placement> pls;
        if (pos == n + 1)
            for (std::uint64_t i = 0; i < count; ++i)
                pls.push_back(rcpt(idn(0xDC, i), kOwnB0 + at, p_own, idn(0xAC, i), pb::kDMin));
        pls.insert(carrier_first ? pls.begin() : pls.end(), rcpt(idn(0xC8, pos), kOwnB0 + pos, pos, idn(0xA8, pos), kShare));
        r.built = r.built && extend(r.s, idn(0xC8, pos), idn(0xC8, pos - 1), kOwnB0 + pos, pls, true);
    }
    r.tip = idn(0xC8, n + 1);
    r.w = pb::tip_window(r.s, r.tip, params(3747), 16);
    return r;
}

void own_store() {
    const CheapRun none = cheap_run(60, 0, 1, 61);
    check(none.built && none.w.ok() && none.w.oldest_bin == kOwnB0 + 1 && none.w.window->W == pb::Work(61 * kShare)
                  && none.w.window->weight.size() == 61,
          "own store: 61 shares, W 1,220,000,000: every payee in the window");
    // own = the placement's id is its placing carrier's; such a placement is never dead
    bool own_ok = true;
    for (std::uint64_t pos = 1; pos <= 61; ++pos)
        for (const pb::Placement& x : none.s.delta(idn(0xC8, pos)) ? none.s.delta(idn(0xC8, pos))->placed : std::vector<pb::Placement>{})
            own_ok = own_ok && x.live && pb::win_entry_of(x).own;
    check(own_ok, "own store: a share's own placement is an own entry and live");
    struct Way { const char* name; std::uint64_t p_own, at; };
    for (const Way& y : {Way{"on position 0", 1, 61}, Way{"on a side share of position 0", 2, 61}, Way{"on an early share", 6, 7}})
        for (const std::uint64_t count : {std::uint64_t{1}, std::uint64_t{3748}}) {
            const std::string tag = std::string("own store: ") + std::to_string(count) + " receipt(s) of 18,180 " + y.name;
            CheapRun a = cheap_run(60, count, y.p_own, y.at), b = cheap_run(60, count, y.p_own, y.at, true);
            bool listed = true;
            for (const pb::Placement& x : a.s.delta(a.tip)->placed)
                listed = listed && x.live && pb::win_entry_of(x).own == (x.id == a.tip);
            check(a.built && b.built && listed && a.s.delta(a.tip)->placed.size() == count + 1,
                  tag + ": placed, live, not own entries");
            check(a.w.ok() && a.w.window_root == none.w.window_root && a.w.oldest_bin == none.w.oldest_bin
                          && a.w.window->W == none.w.window->W,
                  tag + ": the window is the one without them (oldest bin b0 + " + std::to_string(a.w.oldest_bin - kOwnB0)
                          + ", payees " + std::to_string(a.w.ok() ? a.w.window->weight.size() : 0) + ")");
            check(b.w.ok() && b.w.window_root == a.w.window_root && b.w.mmr_root == a.w.mmr_root,
                  tag + ": a second node that placed them in another order has the same window");
            // the same bins sealed: a share 100 heights above seals them all
            CheapRun c = none;
            const pb::Hash32 up = idn(0xC8, 62);
            const std::uint64_t h = kOwnB0 + 61 + 100;
            bool ok = true;
            for (CheapRun* z : {&a, &c})
                ok = ok && extend(z->s, up, z->tip, h, {rcpt(up, h, 62, idn(0xA8, 62), kShare)}, true);
            const pb::TipWindow wa = pb::tip_window(a.s, up, params(3747), 16), wc = pb::tip_window(c.s, up, params(3747), 16);
            const pb::SealedBin* sb = ok ? a.s.view_at(up).bucket(kOwnB0 + y.at) : nullptr;
            check(sb != nullptr && sb->bucket.d_min == kShare && sb->bucket.rows.size() == count + 1
                          && pb::bucket_consistent(sb->bucket),
                  tag + ": sealed, the bin's d_min is its own share's, 20,000,000");
            check(wa.ok() && wc.ok() && wa.window_root == wc.window_root && wa.window->weight.size() == 62,
                  tag + ": sealed, the window is still the one without them");
        }
    // a bin with a receipt and no share of the chain's own, through the store
    {
        pb::BinStore s(pb::kRuledLaneParams, 64, idn(0xC8, 0), kOwnB0);
        bool ok = true;
        for (std::uint64_t pos = 1; pos <= 30; ++pos)
            ok = ok && extend(s, idn(0xC8, pos), idn(0xC8, pos - 1), kOwnB0 + pos, {rcpt(idn(0xC8, pos), kOwnB0 + pos, pos, idn(0xA8, pos), kShare)}, true);
        ok = ok && extend(s, idn(0xC8, 31), idn(0xC8, 30), kOwnB0 + 33,
                          {rcpt(idn(0xDC, 1), kOwnB0 + 32, 31, idn(0xAC, 1), 30000000), rcpt(idn(0xC8, 31), kOwnB0 + 33, 31, idn(0xA8, 31), kShare)}, true);
        const pb::TipWindow open = pb::tip_window(s, idn(0xC8, 31), params(3747), 16);
        ok = ok && extend(s, idn(0xC8, 32), idn(0xC8, 31), kOwnB0 + 140, {}, true);
        const pb::TipWindow sealed = pb::tip_window(s, idn(0xC8, 32), params(3747), 16);
        const pb::SealedBin* sb = ok ? s.view_at(idn(0xC8, 32)).bucket(kOwnB0 + 32) : nullptr;
        check(sb != nullptr && sb->bucket.d_min == 0 && sb->bucket.rows.size() == 1 && open.ok() && sealed.ok()
                      && open.window->W == pb::Work(31 * kShare + 30000000) && open.window->weight.size() == 32
                      && sealed.window_root == open.window_root && sealed.oldest_bin == kOwnB0 + 1,
              "own store: a bin with a receipt and no own share: d_min 0, no end of the window, open and sealed");
    }
    // NOT closed, as named: while the window holds under 870.5 million hashes in all, a share of 18,180 is over the floor
    // and 3,748 of them take the older bins' place for that block. Above it they take nothing.
    {
        const CheapRun young = cheap_run(20, 3748, 1, 21), all = cheap_run(20, 0, 1, 21);
        check(young.w.ok() && all.w.ok() && all.w.window->weight.size() == 21 && young.w.window->weight.size() == 3747
                      && young.w.oldest_bin == kOwnB0 + 21 && young.w.window->W == pb::Work(kShare + 3746 * pb::kDMin),
              "young window: 420,000,000 hashes of others, 3,748 addresses drop the older bins (the first 870 million hashes)");
        const CheapRun past = cheap_run(44, 3748, 1, 45), clean = cheap_run(44, 0, 1, 45);
        check(past.w.ok() && clean.w.ok() && past.w.window_root == clean.w.window_root,
              "past 870.5 million hashes in the window the same 3,748 addresses move nothing");
    }
}

// ---------------------------------------------------------------------------
// More payouts than a block holds
// ---------------------------------------------------------------------------
constexpr std::uint64_t kUnit = 1000000;  // whole tens of thousands: 1 bp and 9,999 bp of it leave its miner nothing

// one entry of `miner` that gives p to `owner` and ga to the author (0: no owner)
pb::WinEntry part(std::uint64_t miner, std::uint64_t pos, std::uint64_t id, std::uint64_t owner = 0, std::uint16_t p = 0,
                  std::uint16_t ga = 0, bool own = false) {
    pb::WinEntry x;
    x.miner = id_of(miner);
    x.work = kUnit;
    x.position = pos;
    x.id = id_of(id);
    x.owner = owner == 0 ? pb::Hash32{} : id_of(owner);
    x.p = p;
    x.give_author_bp = ga;
    x.own = own;
    return x;
}
pb::WinEval fitted(const std::vector<pb::WinBin>& bins, std::uint64_t N, std::uint64_t fit, const pb::Hash32& author) {
    return pb::window_from(pb::ListedBins{bins}, kHuge, kTail, kFs, N, author, fit);
}
bool same_window(const pb::WinEval& a, const pb::WinEval& b) {
    return a.status == b.status && a.read == b.read && a.oldest_bin == b.oldest_bin && a.window.weight == b.window.weight
           && a.window.W == b.window.W && a.window.left_out == b.window.left_out
           && a.window.merged_back == b.window.merged_back && a.n_dropped_bins == b.n_dropped_bins
           && a.n_cut_position == b.n_cut_position && pb::window_root(a.window) == pb::window_root(b.window);
}
constexpr std::uint64_t kAuthor = 9000000, kOwner = 9000100;

// ---------------------------------------------------------------------------
// The bin that does not fit: open, it keeps its newest entries; sealed, it leaves whole
// ---------------------------------------------------------------------------
// bin 12: a receipt of miner 26 that the tip carries, one Monero block above it; bin 11: the shares of miners 1 .. 6, the
// last the tip's; bin 10: a share of miner 25
std::vector<pb::WinBin> filled() {
    std::vector<pb::WinBin> bins{{12, {part(26, 16, 60)}, nullptr}, {11, {}, nullptr}, {10, {part(25, 5, 50, 0, 0, 0, true)}, nullptr}};
    for (std::uint64_t i = 1; i <= 6; ++i) bins[1].entries.push_back(part(i, 10 + i, 10 + i, 0, 0, 0, true));
    return bins;
}
// The window pays these miners and nobody else.
bool pays(const pb::WinEval& a, const std::vector<std::uint64_t>& who) {
    bool all = a.status == pb::WinStatus::Ok && a.window.weight.size() == who.size();
    for (const std::uint64_t m : who) all = all && a.window.weight.count(id_of(m)) == 1;
    return all;
}

void fill_units() {
    const pb::Hash32 none{};
    // ---- a receipt above the tip's own height, and one share later ----
    const pb::WinEval row = fitted(filled(), 5, 0, none);
    check(pays(row, {26, 6, 5, 4, 3}) && row.window.W == pb::Work(5 * kUnit) && row.oldest_bin == 11 && row.n_dropped_bins
                  && row.n_cut_position,
          "fill: N 5, one receipt above a bin of six: it stays and the newest four of the bin with it");
    std::vector<pb::WinBin> later = filled();
    later[0].entries.push_back(part(7, 17, 17, 0, 0, 0, true));
    const pb::WinEval open = fitted(later, 5, 0, none);
    check(pays(open, {7, 26, 6, 5, 4}) && open.oldest_bin == 11, "fill: one share later the tip stands in the newer bin, three of the older one stay");
    // ---- the same bins sealed ----
    {
        const pb::L1Bucket k11 = pb::seal_from_entries(11, later[1].entries), k10 = pb::seal_from_entries(10, later[2].entries);
        const pb::WinEval sealed = fitted({later[0], {11, {}, &k11}, {10, {}, &k10}}, 5, 0, none);
        check(pays(sealed, {7, 26}) && sealed.window.W == pb::Work(2 * kUnit) && sealed.oldest_bin == 12 && sealed.n_dropped_bins
                      && !sealed.n_cut_position && !(pb::window_root(sealed.window) == pb::window_root(open.window)),
              "fill: sealed, the bin that does not fit leaves whole: not the window of the same bins open");
        const pb::WinEval all = fitted({later[0], {11, {}, &k11}, {10, {}, &k10}}, 9, 0, none), all_open = fitted(later, 9, 0, none);
        check(all.window.weight == all_open.window.weight && pb::window_root(all.window) == pb::window_root(all_open.window),
              "fill: where everything fits, open and sealed give one window");
    }
    // ---- exactly N payees ----
    {
        const pb::WinEval nine = fitted(later, 9, 0, none), free = fitted(later, 3747, 0, none), eight = fitted(later, 8, 0, none);
        check(nine.window.weight.size() == 9 && same_window(nine, free) && !nine.n_dropped_bins && !nine.n_cut_position,
              "fill: exactly N payees: the window without a cut, byte for byte");
        check(pays(eight, {7, 26, 1, 2, 3, 4, 5, 6}) && eight.n_dropped_bins && !eight.n_cut_position && eight.oldest_bin == 11,
              "fill: N payees in the newer bins: of the next one nothing fits, it leaves whole");
    }
    // ---- entries of one position ----
    {
        const std::vector<pb::WinBin> bins{{12, {part(7, 17, 17, 0, 0, 0, true)}, nullptr},
                                           {11, {part(33, 16, 33), part(31, 16, 31), part(32, 16, 32)}, nullptr}};
        check(pays(fitted(bins, 3, 0, none), {7, 31, 32}), "fill: of three entries of one position the two lowest ids stay");
    }
    // ---- receipts under the floor take no place in the cut ----
    {
        std::vector<pb::WinBin> bins{{12, {part(7, 17, 17, 0, 0, 0, true)}, nullptr},
                                     {11, {part(6, 16, 16, 0, 0, 0, true), part(40, 15, 40), part(41, 15, 41), part(5, 14, 14, 0, 0, 0, true),
                                           part(4, 13, 13, 0, 0, 0, true)}, nullptr}};
        bins[1].entries[1].work = bins[1].entries[2].work = 5;
        const pb::WinEval w = fitted(bins, 3, 0, none);
        check(pays(w, {7, 6, 5}) && w.window.left_out == 2, "fill: two receipts under the floor between the shares of the cut bin take no place");
    }
    // ---- the tip's own share is counted first ----
    {
        std::vector<pb::WinBin> bins = filled();
        bins[0].entries = {part(27, 16, 61), part(28, 16, 62), part(29, 16, 63)};
        const pb::WinEval w = fitted(bins, 3, 0, none);
        check(pays(w, {6, 27, 28}) && w.oldest_bin == 11 && w.window.W == pb::Work(3 * kUnit),
              "own share, count: three receipts above it fill N 3: the tip's own stays and the last of them leaves");
        const std::vector<pb::WinBin> tip{{11, {part(6, 16, 99, 0, 0, 0, true), part(20, 16, 10), part(21, 16, 11), part(22, 16, 12),
                                                part(5, 15, 98, 0, 0, 0, true)}, nullptr}};
        check(pays(fitted(tip, 3, 0, none), {6, 20, 21}),
              "own share, count: the last by id at its position, it stays beside the first two receipts it carries");
    }
    // ---- who gets less than from the newest receipt alone ----
    {
        // 26 gives 1 bp to owner 90, who has his own work in the oldest bin: 100 of 1,000,000 hold the floor of the receipt
        // alone (21) and not that of the six entries that stay (126)
        std::vector<pb::WinBin> bins{{12, {part(26, 18, 60, 90, 1)}, nullptr}, {11, {}, nullptr}, {10, {part(90, 5, 50, 0, 0, 0, true)}, nullptr}};
        for (std::uint64_t i = 1; i <= 8; ++i) bins[1].entries.push_back(part(i, 10 + i, 10 + i, 0, 0, 0, true));
        const pb::WinEval w = fitted(bins, 7, 0, none), alone = fitted({bins[0]}, 7, 0, none);
        check(pays(alone, {26, 90}) && alone.window.weight.at(id_of(90)) == pb::Work(100), "owner: beside one receipt his part of 1 bp is paid");
        check(pays(w, {26, 8, 7, 6, 5, 4}) && w.window.merged_back && w.window.left_out == 0 && w.window.weight.at(id_of(26)) == pb::Work(kUnit)
                      && w.window.W == pb::Work(6 * kUnit),
              "owner: beside six entries it is under the floor and goes back to his miner, whole");
    }
    {
        // 26 has 20,000 in the newest bin and a full share in the one that leaves: 25,060 is the floor of what stays
        std::vector<pb::WinBin> bins = filled();
        for (pb::WinEntry& x : bins[1].entries) x.work = 300000000;
        bins[0].entries[0].work = 20000;
        bins[2].entries = {part(26, 5, 50, 0, 0, 0, true)};
        bins[2].entries[0].work = 300000000;
        const pb::WinEval w = fitted(bins, 5, 0, none);
        check(pays(w, {6, 5, 4, 3}) && w.window.left_out == 1 && w.window.left_out_work == pb::Work(20000)
                      && w.window.W == pb::Work(1200000000),
              "small receipt: a miner with less than the floor in the window that stays gets nothing in this block");
    }
}

// 18 shares at N 3,747, 400 carried receipts with each from position 3 on, every entry of a payee of its own: positions 1 and
// 2 at b0, 3 .. 7 at b0 + 101, 8 .. 13 at b0 + 102, 14 .. 18 at b0 + 103. The newest bin holds 2,005 payees and the next
// 2,406: the cut falls at position 9, in an older bin.
constexpr std::uint64_t kFillB0 = 1000;
constexpr std::uint8_t kFillTag = 0x4f;
pb::Hash32 fill_share(std::uint64_t pos) { return idn(0xE9, pos); }
pb::Hash32 fill_receipt(std::uint64_t pos, std::uint64_t i) { return idn(0xDD, 1000 * pos + i); }
pb::Hash32 fill_payee(std::uint64_t pos, std::uint64_t i) { return idn(0xB1, 1000 * pos + i); }  // i 999: the share's own
std::uint64_t fill_height(std::uint64_t pos) { return kFillB0 + (pos <= 2 ? 0 : pos <= 7 ? 101 : pos <= 13 ? 102 : 103); }
// order: 0 the carried list first, 1 the carrier first, 2 the carried list turned round
std::vector<pb::Placement> fill_placed(std::uint64_t pos, int order) {
    const std::uint64_t h = fill_height(pos);
    std::vector<pb::Placement> pls;
    for (std::uint64_t i = 0; pos >= 3 && i < 400; ++i) pls.push_back(rcpt(fill_receipt(pos, i), h, pos, fill_payee(pos, i), kShare));
    if (order == 2) std::reverse(pls.begin(), pls.end());
    pls.insert(order == 1 ? pls.begin() : pls.end(), rcpt(fill_share(pos), h, pos, fill_payee(pos, 999), kShare));
    return pls;
}
bool fill_chain(pb::BinStore& s, std::uint64_t from, std::uint64_t to, int order, bool best = true) {
    bool ok = true;
    for (std::uint64_t pos = from; pos <= to; ++pos)
        ok = ok && extend(s, fill_share(pos), fill_share(pos - 1), fill_height(pos), fill_placed(pos, order), best);
    return ok;
}

void fill_store() {
    const KatMoneroRows m = monero_chain(kFillTag, kFillB0 + 230, 1000000000000ull,
                                         [](std::uint64_t) { return std::optional<pb::RowWeights>(rw(kTailAgc, 300000, 300000)); });
    const pb::FollowerBranchView view(m);
    const pb::Hash32 author = idn(0xAA, 1), tip = fill_share(18);
    const auto window_at = [&](const pb::BinStore& s, const pb::Hash32& t, std::uint64_t h) {
        return pb::evaluate_window_at(s, t, block_id(kFillTag, h - 1), view, 16, author);
    };
    const std::uint64_t h_tip = fill_height(18);
    const auto fresh = [] { return pb::BinStore(pb::kRuledLaneParams, 64, fill_share(0), kFillB0); };

    pb::BinStore a = fresh();
    const bool built = fill_chain(a, 1, 18, 0);
    const pb::TipWindow w = window_at(a, tip, h_tip);
    std::vector<pb::Hash32> ids;  // position 9's receipts in the cut's order
    for (std::uint64_t i = 0; i < 400; ++i) ids.push_back(fill_receipt(9, i));
    std::sort(ids.begin(), ids.end());
    std::uint64_t newer = 0, kept = 0;
    for (std::uint64_t i = 0; w.ok() && i < 400; ++i) {
        for (std::uint64_t pos = 10; pos <= 18; ++pos) newer += w.window->weight.count(fill_payee(pos, i));
        kept += (w.window->weight.count(fill_payee(9, i)) == 1) == (fill_receipt(9, i) < ids[138]) ? 1 : 0;
    }
    check(built && w.ok() && w.window->weight.size() == 3747 && w.window->W == pb::Work(3747 * kShare) && w.oldest_bin == kFillB0 + 102
                  && w.n_dropped_bins && w.n_cut_position && newer == 9 * 400 && kept == 400,
          "fill, store: 3,747 of 6,418 payees stay: positions 18 to 10 whole and the first 138 receipts of position 9 ("
                  + std::to_string(w.ok() ? w.window->weight.size() : 0) + ")");
    const auto one_window = [&](const pb::TipWindow& x) { return w.ok() && x.ok() && x.window_root == w.window_root && x.mmr_root == w.mmr_root; };
    // ---- other orders of placing ----
    pb::BinStore b = fresh(), c = fresh();
    check(fill_chain(b, 1, 18, 1) && fill_chain(c, 1, 18, 2) && one_window(window_at(b, tip, h_tip)) && one_window(window_at(c, tip, h_tip)),
          "fill, store: nodes that placed the same receipts in other orders cut the older bin alike");
    // ---- the chain as a side branch: it leaves the best chain inside the bin that is cut ----
    {
        pb::BinStore s = fresh();
        bool ok = fill_chain(s, 1, 10, 0);
        for (std::uint64_t pos = 11; pos <= 19; ++pos) {
            const std::uint64_t h = kFillB0 + 103;
            ok = ok && extend(s, idn(0xEA, pos), pos == 11 ? fill_share(10) : idn(0xEA, pos - 1), h,
                              {rcpt(idn(0xEA, pos), h, pos, idn(0xB2, pos), kShare)}, true);
        }
        ok = ok && fill_chain(s, 11, 18, 0, false);
        const pb::TipWindow other = window_at(s, idn(0xEA, 19), kFillB0 + 103);
        check(ok && one_window(window_at(s, tip, h_tip)), "fill, store: beside a longer branch the window of this tip is the same");
        check(other.ok() && other.window->weight.size() == 3219 && !other.n_cut_position && !other.n_dropped_bins,
              "fill, store: the other branch reads its own positions: its 3,219 payees all fit ("
                      + std::to_string(other.ok() ? other.window->weight.size() : 0) + ")");
    }
    // ---- a store restored from its records, and a joined one ----
    const pb::LaneView v = a.view_at(tip);
    {
        pb::BinStore::RestoredStart rs;
        rs.b0 = kFillB0;
        rs.root_h = h_tip;
        for (std::uint64_t pos = 0; pos <= 18; ++pos) {
            rs.ids.push_back(fill_share(pos));
            rs.records.push_back(v.record(pos));
            const pb::LaneDelta* d = a.delta(fill_share(pos));
            if (d != nullptr) rs.placements.insert(rs.placements.end(), d->placed.begin(), d->placed.end());
        }
        for (std::uint64_t k = 0; k < v.leaf_count(); ++k)
            if (const pb::SealedBin* sb = v.bucket(kFillB0 + k)) rs.sealed.push_back(*sb);
        const std::optional<pb::BinStore> r = pb::BinStore::restored(pb::kRuledLaneParams, 64, std::move(rs));
        check(r && one_window(window_at(*r, tip, h_tip)), "fill, store: a node restored from its records cuts the older bin alike");
    }
    {
        // the root is position 2: what it and the ones below placed is known only from the served buckets of b0 .. b0 + 2;
        // every bin open at the tip was placed from position 3 on, by bodies the node replays itself
        pb::BinStore::JoinedStart js;
        js.b0 = kFillB0;
        for (std::uint64_t pos = 0; pos <= 2; ++pos) {
            js.pre_ids.push_back(fill_share(pos));
            js.pre_records.push_back(v.record(pos));
        }
        js.root_h = fill_height(2);
        js.adopt_bound = js.pre_records.back() + pb::kRuledLaneParams.fresh_max;
        std::optional<pb::BinStore> j = pb::BinStore::joined(pb::kRuledLaneParams, 64, js);
        bool ok = j.has_value();
        for (std::uint64_t bin = kFillB0; ok && bin <= js.adopt_bound; ++bin) {
            const pb::SealedBin* sb = v.bucket(bin);
            ok = sb != nullptr && j->adopt_served(*sb);
        }
        ok = ok && fill_chain(*j, 3, 18, 1);
        check(ok && one_window(window_at(*j, tip, h_tip)), "fill, store: a joined node cuts the older bin alike");
    }
    // ---- a share 100 heights above seals every bin but its own ----
    {
        const pb::Hash32 up = fill_share(19);
        const std::uint64_t h = h_tip + 100;
        const bool ok = extend(a, up, tip, h, {rcpt(up, h, 19, fill_payee(19, 999), kShare)}, true);
        const pb::TipWindow z = window_at(a, up, h);
        check(ok && z.ok() && z.window->weight.size() == 2006 && z.oldest_bin == kFillB0 + 103 && z.n_dropped_bins && !z.n_cut_position
                      && z.window->W == pb::Work(2006 * kShare),
              "fill, store: the same bins sealed: the one that does not fit leaves whole, 2,006 are paid ("
                      + std::to_string(z.ok() ? z.window->weight.size() : 0) + ")");
    }
}

// k miners, 100 to a bin, who keep nothing: the author gets nearly all, one of six node owners 1 bp. The six mine one
// share each (the newest bin) and give all of it to the author, so they are not left out by the floor and yet their
// parts are under it: they come back to the k miners after the count, which took 7 payees.
std::vector<pb::WinBin> uncounted(std::uint64_t k) {
    std::vector<pb::WinBin> bins(1);
    bins[0].bin = 500;
    for (std::uint64_t j = 0; j < 6; ++j) bins[0].entries.push_back(part(kOwner + j, 90000 - j, j + 1, 0, 0, 10000, true));
    for (std::uint64_t i = 0; i < k; ++i) {
        if (i % 100 == 0) bins.push_back(pb::WinBin{499 - i / 100, {}, nullptr});
        bins.back().entries.push_back(part(i + 1, 80000 - i, i + 100, kOwner + i % 6, 1, 9999));
    }
    return bins;
}

void outs_units() {
    const std::uint64_t fit = pb::outputs_fit(300000, 16, kTail), N = pb::n_rule(300000, 16, kTail);
    // ---- up to 7,497 outputs nothing changes; of 7,498 the oldest entry leaves. No cut of the count ----
    {
        const std::vector<pb::WinBin> bins = uncounted(7496);
        const pb::WinEval a = fitted(bins, N, fit, id_of(kAuthor)), b = fitted(bins, N, 0, id_of(kAuthor));
        check(fit == 7497 && a.window.weight.size() == 7497 && same_window(a, b) && !a.outs_dropped_bins && !a.outs_cut_position,
              "outputs: 7,497 of them are the window of before, byte for byte");
    }
    {
        const std::vector<pb::WinBin> bins = uncounted(7497);
        const pb::WinEval a = fitted(bins, N, fit, id_of(kAuthor)), b = fitted(bins, N, 0, id_of(kAuthor));
        check(b.window.weight.size() == 7498 && !b.n_dropped_bins && !b.n_cut_position,
              "outputs: 7,498 after the merge-back, and the count, 7 payees, cut nothing");
        check(a.window.weight.size() == 7497 && a.oldest_bin == b.oldest_bin && !a.outs_dropped_bins && a.outs_cut_position
                      && a.window.W == pb::Work(7502 * kUnit) && a.window.weight.count(id_of(7496)) == 1
                      && a.window.weight.count(id_of(7497)) == 0 && a.window.weight.at(id_of(1)) == pb::Work(100),
              "outputs: of 7,498 the oldest entry of the oldest bin, an open one, leaves and 7,497 are paid ("
                      + std::to_string(a.window.weight.size()) + ")");
        std::vector<pb::L1Bucket> buckets;
        buckets.reserve(bins.size());
        std::vector<pb::WinBin> sealed = bins;
        for (std::size_t k = 1; k < sealed.size(); ++k) {
            buckets.push_back(pb::seal_from_entries(sealed[k].bin, sealed[k].entries));
            sealed[k] = pb::WinBin{sealed[k].bin, {}, &buckets.back()};
        }
        const pb::WinEval z = fitted(sealed, N, fit, id_of(kAuthor));
        check(z.window.weight.size() == 7401 && z.oldest_bin == b.oldest_bin + 1 && z.outs_dropped_bins && !z.outs_cut_position
                      && z.window.W == pb::Work(7406 * kUnit) && z.window.weight.count(id_of(7400)) == 1
                      && z.window.weight.count(id_of(7401)) == 0,
              "outputs: the same bins sealed: the oldest leaves whole, its 97 miners with it, and 7,401 are paid ("
                      + std::to_string(z.window.weight.size()) + ")");
        check(a.oldest_selected == b.oldest_bin && b.oldest_selected == b.oldest_bin,
              "outputs: the window still names the oldest bin it was cut from");
        std::uint64_t sum = 0;
        for (const pb::SplitOutput& o : pb::split(kTail, a.window)) sum += o.amount;
        check(sum == kTail, "outputs: the shorter window pays out the whole reward");
    }
    // ---- the author is the small one: 5 miners give an owner 9,999 bp and the author 1; 20 ordinary miners ----
    {
        std::vector<pb::WinBin> bins{{60, {part(kAuthor, 900, 1, kOwner, 10000, 0, true)}, nullptr}};
        for (std::uint64_t i = 0; i < 5; ++i) bins[0].entries.push_back(part(1 + i, 899, 10 + i, kOwner, 9999, 1));
        for (std::uint64_t i = 0; i < 20; ++i) bins.push_back(pb::WinBin{59 - i, {part(20 + i, 800 - i, 30 + i, 0, 0, 0, true)}, nullptr});
        const pb::WinEval b = fitted(bins, 22, 0, id_of(kAuthor)), a = fitted(bins, 22, 24, id_of(kAuthor));
        check(b.window.weight.size() == 26 && !b.n_dropped_bins, "author: 26 outputs beside 22 payees counted: his parts came back");
        check(a.window.weight.size() == 24 && a.oldest_bin == b.oldest_bin + 2 && a.window.W == pb::Work(24 * kUnit)
                      && a.window.weight.count(id_of(kAuthor)) == 0 && a.window.weight.at(id_of(1)) == pb::Work(100),
              "author: the two oldest bins leave for 24 outputs");
    }
    // ---- after a cut of the count: the owner had his work in the bin that the count dropped ----
    {
        std::vector<pb::WinBin> bins{{60, {}, nullptr}};
        for (std::uint64_t i = 0; i < 4; ++i) bins[0].entries.push_back(part(1 + i, 900 - i, 10 + i, kOwner, 1, 9999, true));
        for (std::uint64_t i = 0; i < 20; ++i) bins.push_back(pb::WinBin{59 - i, {part(20 + i, 800 - i, 30 + i, 0, 0, 0, true)}, nullptr});
        bins.push_back(pb::WinBin{39, {part(50, 700, 60, kOwner, 5000, 0, true), part(51, 699, 61, 0, 0, 0, true)}, nullptr});
        const pb::WinEval b = fitted(bins, 22, 0, id_of(kAuthor)), a = fitted(bins, 22, 23, id_of(kAuthor));
        check(b.n_dropped_bins && b.oldest_bin == 40 && b.window.weight.size() == 25,
              "after the count: it kept 22 payees, and 25 are paid: the owner fell under the floor");
        check(a.n_dropped_bins && a.outs_dropped_bins && a.oldest_bin == 42 && a.window.weight.size() == 23,
              "after the count: two bins more leave for 23 outputs");
    }
    // ---- a bin that leaves brings MORE outputs: the sequence goes on past it, and its first fit is not its shortest ----
    {
        std::vector<pb::WinBin> bins{{60, {}, nullptr}};
        for (std::uint64_t i = 0; i < 4; ++i) bins[0].entries.push_back(part(1 + i, 900 - i, 10 + i, kOwner, 1, 9999, true));
        for (std::uint64_t i = 0; i < 16; ++i) bins.push_back(pb::WinBin{59 - i, {part(20 + i, 800 - i, 30 + i, 0, 0, 0, true)}, nullptr});
        bins.push_back(pb::WinBin{43, {part(50, 700, 60, kOwner, 100, 0, true)}, nullptr});  // the owner's work
        bins.push_back(pb::WinBin{42, {part(51, 699, 61, 0, 0, 0, true)}, nullptr});
        bins.push_back(pb::WinBin{41, {part(52, 698, 62, 0, 0, 0, true)}, nullptr});
        const auto outs = [&](std::uint64_t f) { return fitted(bins, 100, f, id_of(kAuthor)); };
        const std::vector<pb::WinBin> two(bins.begin(), bins.end() - 2), three(bins.begin(), bins.end() - 3);
        check(outs(0).window.weight.size() == 21 && fitted(two, 100, 0, id_of(kAuthor)).window.weight.size() == 19
                      && fitted(three, 100, 0, id_of(kAuthor)).window.weight.size() == 21,
              "rise: 21 outputs, 19 when two bins have left and 21 again when the owner's bin leaves");
        const pb::WinEval a = outs(20), c = outs(18);
        check(a.window.weight.size() == 20 && a.oldest_bin == 42, "rise: for 20 the oldest bin leaves and no other");
        check(c.window.weight.size() == 17 && c.oldest_bin == 45, "rise: for 18 the sequence passes the 21 and stops at 17");
    }
    // ---- inside the newest bin with a payee that counts, and the newest own share ----
    {
        // position 100: the tip's own share, its id the highest, and 5 receipts it carries; 99 and 98: a share each
        pb::WinBin b{70, {part(1, 100, 99, 0, 0, 0, true)}, nullptr};
        for (std::uint64_t i = 0; i < 5; ++i) b.entries.push_back(part(10 + i, 100, 10 + i));
        b.entries.push_back(part(2, 99, 98, 0, 0, 0, true));
        b.entries.push_back(part(3, 98, 97, 0, 0, 0, true));
        const std::vector<pb::WinBin> bins{b, {69, {part(4, 90, 96, 0, 0, 0, true)}, nullptr}};
        const pb::WinEval a = fitted(bins, 100, 7, id_of(kAuthor)), c = fitted(bins, 100, 4, id_of(kAuthor));
        check(a.window.weight.size() == 7 && a.outs_dropped_bins && a.outs_cut_position && a.oldest_bin == 70
                      && a.window.weight.count(id_of(2)) == 1 && a.window.weight.count(id_of(3)) == 0,
              "position: the older bin leaves, then the oldest place of the newest bin");
        check(c.window.weight.size() == 4 && c.window.weight.count(id_of(1)) == 1 && c.window.weight.count(id_of(12)) == 1
                      && c.window.weight.count(id_of(13)) == 0,
              "own share: the last by id at its position, it stays beside the first three receipts it carries");
        // a receipt that stands a Monero block above the tip's own share: of the tip's bin its own share stays in any case
        const std::vector<pb::WinBin> above{{71, {part(20, 100, 9)}, nullptr}, b};
        const pb::WinEval d = fitted(above, 100, 3, id_of(kAuthor)), h = fitted(above, 100, 2, id_of(kAuthor));
        check(d.window.weight.size() == 3 && d.window.weight.count(id_of(20)) == 1 && d.window.weight.count(id_of(1)) == 1
                      && d.window.weight.count(id_of(10)) == 1 && d.oldest_bin == 70 && !d.outs_dropped_bins && d.outs_cut_position,
              "own share: under a newer receipt's bin its own is cut, and it stays beside the first receipt it carries");
        check(h.window.weight.size() == 2 && h.window.weight.count(id_of(20)) == 1 && h.window.weight.count(id_of(1)) == 1
                      && h.oldest_bin == 70 && h.outs_dropped_bins && !h.outs_cut_position,
              "own share: nothing else of its bin fits, the share itself stays");
        // receipts under the floor above it take no output and stay in; the same bin sealed cannot be cut
        std::vector<pb::WinBin> low{{71, {part(30, 100, 7), part(31, 100, 8)}, nullptr}, b};
        for (pb::WinEntry& x : low[0].entries) x.work = 100;
        const pb::WinEval g = fitted(low, 100, 4, id_of(kAuthor));
        check(g.window.weight.size() == 4 && g.window.left_out == 2 && g.outs_cut_position && !g.outs_dropped_bins,
              "position: a bin of receipts under the floor stays above the bin that is cut");
        const pb::L1Bucket k = pb::seal_from_entries(70, b.entries);
        pb::WinBin sealed{70, {}, &k};
        const pb::WinEval z = fitted({sealed, bins[1]}, 100, 4, id_of(kAuthor)), y = fitted({sealed, bins[1]}, 100, 8, id_of(kAuthor));
        check(z.status == pb::WinStatus::SealedCut && z.missing_bin == 70 && z.window.weight.empty() && !z.window.empty_finder_only,
              "sealed: a cut inside a sealed bin gives no window");
        check(y.status == pb::WinStatus::Ok && y.window.weight.size() == 8 && y.oldest_bin == 70, "sealed: a whole bin leaves above it");
    }
    // ---- receipts alone: a window that pays nobody is passed by ----
    {
        // five small receipts, left out for the 1,005,050,000 of the window, whose 1 bp goes to five owners; below them four
        // ordinary receipts, then the owners' own work. Without that work the five parts of 1 are under the floor of the
        // newest bin alone (1.04) and over the floor of three of its receipts (0.63).
        std::vector<pb::WinBin> bins{{90, {}, nullptr}, {89, {}, nullptr}, {88, {}, nullptr}};
        for (std::uint64_t i = 0; i < 5; ++i) bins[0].entries.push_back(part(1 + i, 50 - i, 10 + i, 20 + i, 1));
        for (std::uint64_t i = 0; i < 4; ++i) bins[1].entries.push_back(part(30 + i, 40, 20 + i));
        for (std::uint64_t i = 0; i < 5; ++i) bins[2].entries.push_back(part(20 + i, 30, 30 + i));
        for (pb::WinEntry& x : bins[0].entries) x.work = 10000;
        for (pb::WinEntry& x : bins[1].entries) x.work = 250000000;
        const pb::WinEval a = fitted(bins, 100, 3, pb::Hash32{});
        check(a.window.weight.size() == 3 && a.window.W == pb::Work(750000000) && a.oldest_bin == 89 && a.outs_cut_position
                      && a.outs_dropped_bins && a.window.weight.count(id_of(32)) == 1 && a.window.weight.count(id_of(33)) == 0,
              "receipts alone: three of the four ordinary receipts stay and are paid");
        // the four sealed do not fit three outputs and leave whole
        const pb::L1Bucket k1 = pb::seal_from_entries(89, bins[1].entries), k2 = pb::seal_from_entries(88, bins[2].entries);
        const pb::WinEval z = fitted({bins[0], {89, {}, &k1}, {88, {}, &k2}}, 100, 3, pb::Hash32{});
        check(z.window.weight.size() == 3 && !z.window.empty_finder_only && z.window.W == pb::Work(3) && z.outs_cut_position
                      && z.outs_dropped_bins && z.window.weight.count(id_of(22)) == 1,
              "receipts alone: the newest bin whole would pay nobody, three of its receipts pay three owners");
    }
}

// ---- the running sum is the plain sequence ----
// The one sequence as the rule says it: while the oldest bin left is open its last entry leaves, a sealed one leaves whole.
// The entries stand in the cut's order. false: nothing is left to leave.
bool next_shorter(std::vector<pb::WinBin>& bins) {
    if (bins.empty()) return false;
    if (bins.back().sealed == nullptr && bins.back().entries.size() > 1)
        bins.back().entries.pop_back();
    else
        bins.pop_back();
    return true;
}
// The bins with the newest share of the chain's own, which never leaves (`own`: that share alone in its bin).
std::vector<pb::WinBin> with_own(std::vector<pb::WinBin> bins, const std::optional<pb::WinBin>& own) {
    bool in = !own;
    for (const pb::WinBin& b : bins)
        for (const pb::WinEntry& x : b.entries) in = in || x.id == own->entries[0].id;
    if (!in) bins.push_back(*own);
    return bins;
}
// The first window of the sequence for which `stops` holds, summed again at every step; nullopt: none.
template <class Stops>
std::optional<std::vector<pb::WinBin>> plain_sequence(std::vector<pb::WinBin> sel, Stops&& stops) {
    namespace dw = pb::detail_win;
    std::optional<pb::WinBin> own;
    for (std::size_t k = 0; k < sel.size() && !own && (sel[k].sealed == nullptr || sel[k].sealed->d_min == 0); ++k)
        for (const pb::WinEntry& x : sel[k].entries)
            if (x.own && (!own || dw::newer_first(x, own->entries[0]))) own = pb::WinBin{sel[k].bin, {x}, nullptr};
    for (pb::WinBin& b : sel) dw::sort_newest_first(b.entries);
    do {
        const std::vector<pb::WinBin> w = with_own(sel, own);
        if (stops(w)) return w;
    } while (next_shorter(sel));
    return std::nullopt;
}

// Few addresses in few bins, most of them keeping nothing, so that owners and the author cross the floor both ways. In a
// third of the windows the author is the one who gets little; a quarter has receipts alone and a floor so high that often
// nobody holds it.
struct MadeUp {
    std::vector<pb::WinBin> bins;
    std::vector<pb::L1Bucket> buckets;  // of the sealed ones
    pb::Hash32 author{};
    std::uint64_t f_spend = 0;
    std::uint64_t fit = 0;
};
MadeUp made_up(Rng& rng) {
    MadeUp m;
    const std::uint64_t a = rng.below(8);
    m.author = a == 0 ? pb::Hash32{} : a == 1 ? id_of(1 + rng.below(20)) : id_of(99);
    const bool poor = rng.below(3) == 0, coarse = rng.below(4) == 0;  // the author; the floor
    m.f_spend = coarse ? kTail / (2 + rng.below(12)) : kFs;
    const std::uint64_t nb = 2 + rng.below(7);
    const std::uint64_t sealed_from = rng.below(16) == 0 ? 0 : 1 + rng.below(nb);
    std::uint64_t pos = 1000, nid = 0;
    m.buckets.reserve(nb);
    for (std::uint64_t b = 0; b < nb; ++b) {
        pb::WinBin x;
        x.bin = 100 - b;
        const std::uint64_t n = 1 + rng.below(6);
        for (std::uint64_t j = 0; j < n; ++j) {
            const std::uint64_t kind = rng.below(10);
            const std::uint16_t least = static_cast<std::uint16_t>(1 + rng.below(3)), most = static_cast<std::uint16_t>(10000 - least);
            const std::uint64_t o = rng.below(3);
            const pb::Hash32 owner = id_of(30 + o);
            pb::WinEntry y;
            y.miner = id_of(1 + rng.below(24));
            y.work = 10000 * (5 + rng.below(10));
            y.own = rng.below(3) != 0 && !coarse;
            y.id = id_of(1000 * rng.below(1000) + ++nid);
            pos -= rng.below(2);
            y.position = pos;
            if (kind < 5) {  // keeps nothing
                y.owner = owner;
                y.p = poor || kind == 4 ? most : least;
                y.give_author_bp = static_cast<std::uint16_t>(10000 - y.p);
            } else if (kind == 5) {  // an owner's own work, all of it given away
                y.miner = owner;
                if (poor) y.owner = id_of(30 + (o + 1) % 3);
                (poor ? y.p : y.give_author_bp) = 10000;
            } else if (kind == 6) {  // a small receipt
                y.work = 5 + rng.below(100);
                y.own = false;
            } else if (kind == 7) {  // an owner on his own node
                y.miner = y.owner = owner;
                y.p = most;
                y.give_author_bp = least;
            } else {  // an ordinary miner
                y.give_author_bp = poor ? 0 : 10;
                if (kind == 8) {
                    y.owner = owner;
                    y.p = 100;
                } else {
                    y.work += rng.below(10000);
                }
            }
            x.entries.push_back(y);
        }
        if (b >= sealed_from) {
            m.buckets.push_back(pb::seal_from_entries(x.bin, x.entries));
            x.entries.clear();
            x.sealed = &m.buckets.back();
        }
        m.bins.push_back(std::move(x));
    }
    m.fit = 3 + rng.below(10);
    return m;
}

void outs_running() {
    namespace dw = pb::detail_win;
    Rng rng(0x0F17);
    std::uint64_t over = 0, by_bins = 0, by_position = 0, older = 0, no_window = 0, steps = 0, nobody = 0;
    std::uint64_t cuts = 0, cut_older = 0, own_alone = 0, cut_none = 0;
    bool same = true, each = true, plain_below = true, counted = true;
    for (int r = 0; r < 4000; ++r) {
        const MadeUp m = made_up(rng);
        const auto eval_at = [&](std::uint64_t N, std::uint64_t fit) {
            return pb::window_from(pb::ListedBins{m.bins}, kHuge, kTail, m.f_spend, N, m.author, fit);
        };
        std::vector<pb::WinBin> sel = pb::select_window_bins(m.bins, kHuge, kTail, m.f_spend);
        pb::Work W;
        const std::vector<pb::BucketRow> rows = dw::rows_of_bins(sel, W);
        const std::set<pb::Hash32> left_out = dw::under_floor(dw::holdings_of(rows, m.author), W, kTail, m.f_spend);
        const auto resolved = [&](const std::vector<pb::WinBin>& bins) {
            return dw::resolve_bins(bins, kTail, m.f_spend, m.author, left_out);
        };
        // the outputs of a window; none where everybody in it is left out
        const auto outs = [&](const std::vector<pb::WinBin>& bins) {
            const pb::Window w = resolved(bins);
            for (const auto& [id, x] : w.weight)
                if (left_out.count(id) == 0) return w.weight.size();
            return std::size_t{0};
        };
        const auto equal = [&](const pb::WinEval& a, const std::vector<pb::WinBin>& bins) {
            const pb::Window w = resolved(bins);
            return a.status == pb::WinStatus::Ok && a.window.weight == w.weight && a.window.W == w.W
                   && pb::window_root(a.window) == pb::window_root(w) && a.oldest_bin == (bins.empty() ? 0 : bins.back().bin);
        };
        // the counter, entry by entry and sealed bin by sealed bin: the outputs of the same rows summed anew
        dw::OutputCount n(m.author, left_out, kTail, m.f_spend);
        std::vector<pb::WinBin> grown;
        const auto ask = [&] {
            const std::size_t got = n.count();
            ++steps;
            nobody += got == 0 ? 1 : 0;
            each = each && got == outs(grown);
        };
        for (pb::WinBin& b : sel) {
            if (b.sealed != nullptr) {
                n.add_bin(b);
                grown.push_back(b);
                ask();
                continue;
            }
            dw::sort_newest_first(b.entries);
            grown.push_back(pb::WinBin{b.bin, {}, nullptr});
            for (const pb::WinEntry& x : b.entries) {
                n.add_entry(x);
                grown.back().entries.push_back(x);
                ask();
            }
        }
        // the count's cut, N 1 .. 12: the first window of the sequence with at most N payees that count, or the shortest
        const std::uint64_t N = 1 + static_cast<std::uint64_t>(r) % 12;
        const auto payees = [&](const std::vector<pb::WinBin>& bins) {
            dw::PayeeCount c(m.author, &left_out);
            for (const pb::WinBin& b : bins) c.add_bin(b);
            return c.count();
        };
        std::vector<pb::WinBin> shortest;
        const std::optional<std::vector<pb::WinBin>> first = plain_sequence(sel, [&](const std::vector<pb::WinBin>& w) {
            shortest = w;
            return payees(w) <= N;
        });
        const std::vector<pb::WinBin>& kept = first ? *first : shortest;
        const pb::WinEval c = eval_at(N, 0);
        if (c.status == pb::WinStatus::SealedCut) {
            ++cut_none;
            counted = counted && payees(kept) == 0;
        } else {
            counted = counted && equal(c, kept);
            cuts += c.n_dropped_bins || c.n_cut_position ? 1 : 0;
            cut_older += c.n_cut_position && kept.front().bin != kept.back().bin ? 1 : 0;
            own_alone += c.n_dropped_bins && !c.n_cut_position && !kept.empty() && kept.back().sealed == nullptr
                                         && kept.back().entries.size() == 1 && kept.back().entries[0].own
                                 ? 1
                                 : 0;
        }
        // the outputs' bound
        const pb::WinEval a = eval_at(100000, m.fit), b = eval_at(100000, 0);
        if (b.window.weight.size() <= m.fit) {
            plain_below = plain_below && same_window(a, b);
            continue;
        }
        ++over;
        const std::optional<std::vector<pb::WinBin>> want = plain_sequence(sel, [&](const std::vector<pb::WinBin>& w) {
            const std::size_t k = outs(w);
            return k > 0 && k <= m.fit;
        });
        if (!want) {
            ++no_window;
            same = same && a.status == pb::WinStatus::SealedCut;
            continue;
        }
        ++(a.outs_cut_position ? by_position : by_bins);
        older += a.outs_cut_position && want->front().bin != want->back().bin ? 1 : 0;
        same = same && equal(a, *want);
    }
    check(each && steps > 30000 && nobody > 300,
          "running sum: the outputs of " + std::to_string(steps) + " growing windows are those summed anew");
    check(plain_below, "running sum: a window with no more outputs than the bound is the one without a bound");
    check(same && by_bins > 500 && by_position > 500 && older > 300 && no_window > 10,
          "running sum: " + std::to_string(over) + " of 4,000 made-up windows are over the bound and end as the plain sequence does ("
                  + std::to_string(by_bins) + " at a whole bin, " + std::to_string(by_position) + " by position, "
                  + std::to_string(older) + " of them below a newer bin, " + std::to_string(no_window) + " in a sealed bin)");
    check(counted && cuts > 1500 && cut_older > 300 && own_alone > 100 && cut_none > 10,
          "count: " + std::to_string(cuts) + " made-up windows of N 1 to 12 are cut as the plain sequence is ("
                  + std::to_string(cut_older) + " by position below a newer bin, " + std::to_string(cut_none) + " in a sealed bin)");
}

// ---- through the store, at Monero's own zone of 300,000: N 3,747, 7,497 outputs ----
// 22 shares of the six node owners of uncounted(), each given to the author whole; shares 7 .. 22 carry 469 receipts each,
// whose miners keep nothing: 7,505 outputs. One Monero height each, or all on one. order: 0 the carried list first, 1 the
// carrier first, 2 the carried list turned round.
constexpr std::uint64_t kOutsB0 = 1000;
constexpr std::uint8_t kOutsTag = 0x4e;
pb::Hash32 giver_receipt(std::uint64_t pos, std::uint64_t i) { return idn(0xDC, 1000 * pos + i); }
pb::Hash32 giver(std::uint64_t pos, std::uint64_t i) { return idn(0xAD, 1000 * pos + i); }
struct OutsRun {
    pb::BinStore s;
    bool built = true;
    pb::Hash32 tip{};
    std::uint64_t h = 0;  // of the tip
};
OutsRun outs_run(bool one_height, int order) {
    OutsRun r{pb::BinStore(pb::kRuledLaneParams, 64, idn(0xE8, 0), kOutsB0), true, {}, 0};
    for (std::uint64_t pos = 1; pos <= 22; ++pos) {
        r.h = kOutsB0 + (one_height ? 1 : pos);
        r.tip = idn(0xE8, pos);
        std::vector<pb::Placement> pls;
        for (std::uint64_t i = 0; pos >= 7 && i < 469; ++i)
            pls.push_back(rcpt(giver_receipt(pos, i), r.h, pos, giver(pos, i), kShare, 1, 9999, idn(0xAB, i % 6)));
        if (order == 2) std::reverse(pls.begin(), pls.end());
        pls.insert(order == 1 ? pls.begin() : pls.end(), rcpt(r.tip, r.h, pos, idn(0xAB, pos % 6), kShare, 0, 10000));
        r.built = r.built && extend(r.s, r.tip, idn(0xE8, pos - 1), r.h, pls, true);
    }
    return r;
}

void outs_store() {
    const KatMoneroRows m = monero_chain(kOutsTag, kOutsB0 + 130, 1000000000000ull,
                                         [](std::uint64_t) { return std::optional<pb::RowWeights>(rw(kTailAgc, 300000, 300000)); });
    const pb::FollowerBranchView view(m);
    const pb::Hash32 author = idn(0xAA, 1);
    const auto window_at_tip = [&](const pb::BinStore& s, const pb::Hash32& t, std::uint64_t h) {
        return pb::evaluate_window_at(s, t, block_id(kOutsTag, h - 1), view, 16, author);
    };
    // ---- one Monero height a share: the oldest bins leave, and the oldest entries of the next ----
    {
        const OutsRun a = outs_run(false, 0);
        const pb::TipWindow w = window_at_tip(a.s, a.tip, a.h);
        check(a.built && w.ok() && !w.n_dropped_bins && !w.n_cut_position && w.outs_dropped_bins && w.outs_cut_position,
              "outputs, store: the count cuts nothing, the outputs do");
        std::vector<pb::Hash32> ids;  // bin b0 + 7's receipts in the cut's order
        for (std::uint64_t i = 0; i < 469; ++i) ids.push_back(giver_receipt(7, i));
        std::sort(ids.begin(), ids.end());
        std::uint64_t kept = 0;
        for (std::uint64_t i = 0; w.ok() && i < 469; ++i)
            kept += (w.window->weight.count(giver(7, i)) == 1) == (giver_receipt(7, i) < ids[461]) ? 1 : 0;
        check(w.ok() && w.window->weight.size() == 7497 && w.oldest_bin == kOutsB0 + 7 && w.window->W == pb::Work(7511 * kShare)
                      && kept == 469 && w.window->weight.count(giver(8, 468)) == 1,
              "outputs, store: 7,505 of them: the bins to b0 + 6 leave and 8 receipts of b0 + 7, 7,497 stay ("
                      + std::to_string(w.ok() ? w.window->weight.size() : 0) + ")");
        // its work does not reach back over the window's whole length: every bin was read, down to the empty first one
        check(pb::window_reads(w, kOutsB0) && !pb::window_reads(w, kOutsB0 - 1),
              "outputs, store: the window was made from the bins down to b0, those that left included");
        const OutsRun b = outs_run(false, 1), c = outs_run(false, 2);
        const pb::TipWindow wb = window_at_tip(b.s, b.tip, b.h), wc = window_at_tip(c.s, c.tip, c.h);
        check(b.built && c.built && wb.ok() && wc.ok() && wb.window_root == w.window_root && wc.window_root == w.window_root,
              "outputs, store: nodes that placed the same receipts in other orders have one window");
        // a share 100 heights above seals every bin but its own
        OutsRun d = outs_run(false, 0);
        const pb::Hash32 up = idn(0xE8, 23);
        const std::uint64_t h = d.h + 100;
        const bool ok = extend(d.s, up, d.tip, h, {rcpt(up, h, 23, idn(0xAB, 5), kShare, 0, 10000)}, true);
        const pb::TipWindow wd = window_at_tip(d.s, up, h);
        check(ok && d.s.view_at(up).bucket(kOutsB0 + 8) != nullptr && wd.ok() && wd.window->weight.size() == 7036
                      && wd.oldest_bin == kOutsB0 + 8 && wd.window->W == pb::Work(7051 * kShare),
              "outputs, store: the same bins sealed: b0 + 7 leaves whole, 7,036 stay");
    }
    // ---- every share on one Monero height: the cut inside the tip's own bin ----
    {
        const OutsRun a = outs_run(true, 0), b = outs_run(true, 1), c = outs_run(true, 2);
        const pb::TipWindow w = window_at_tip(a.s, a.tip, a.h), wb = window_at_tip(b.s, b.tip, b.h),
                            wc = window_at_tip(c.s, c.tip, c.h);
        check(a.built && w.ok() && !w.n_cut_position && w.outs_cut_position && !w.outs_dropped_bins,
              "outputs, store: one open bin alone is cut by position");
        std::vector<pb::Hash32> ids;  // position 7's receipts in the cut's order
        for (std::uint64_t i = 0; i < 469; ++i) ids.push_back(giver_receipt(7, i));
        std::sort(ids.begin(), ids.end());
        std::uint64_t newer = 0, kept = 0;
        for (std::uint64_t i = 0; w.ok() && i < 469; ++i) {
            for (std::uint64_t pos = 8; pos <= 22; ++pos) newer += w.window->weight.count(giver(pos, i));
            const bool in = w.window->weight.count(giver(7, i)) == 1;
            kept += in == (giver_receipt(7, i) < ids[461]) ? 1 : 0;
        }
        check(w.ok() && w.window->weight.size() == 7497 && w.window->W == pb::Work(7511 * kShare) && newer == 15 * 469 && kept == 469,
              "outputs, store: 7,497 stay: positions 22 to 8 whole and the first 461 receipts of position 7 ("
                      + std::to_string(w.ok() ? w.window->weight.size() : 0) + ")");
        check(b.built && c.built && wb.ok() && wc.ok() && wb.window_root == w.window_root && wc.window_root == w.window_root,
              "outputs, store: by position, one window whatever the order of placing");
    }
    // ---- the tip's own share stays: a receipt it carries can stand one Monero block above it, or before it by id ----
    for (const bool newer : {true, false}) {
        pb::BinStore s(pb::kRuledLaneParams, 64, idn(0xE8, 0), kOutsB0);
        bool ok = true;
        for (std::uint64_t pos = 1; pos <= 3; ++pos) {
            const std::uint64_t h = kOutsB0 + 1;
            std::vector<pb::Placement> pls{rcpt(idn(0xDC, 2 * pos), h, pos, idn(0xAE, 2 * pos), kShare),
                                           rcpt(idn(0xDC, 2 * pos + 1), h, pos, idn(0xAE, 2 * pos + 1), kShare)};
            if (newer && pos == 3) pls.push_back(rcpt(idn(0xDC, 50), h + 1, pos, idn(0xAE, 50), kShare));
            pls.push_back(rcpt(idn(0xE8, pos), h, pos, idn(0xAF, pos), kShare));
            ok = ok && extend(s, idn(0xE8, pos), idn(0xE8, pos - 1), h, pls, true);
        }
        pb::WindowParams wp = params(100);
        wp.outs_fit = 3;
        const pb::TipWindow w = pb::tip_window(s, idn(0xE8, 3), wp, 16);
        const std::size_t n = w.ok() ? w.window->weight.size() : 0;
        check(ok && w.ok() && w.window->weight.count(idn(0xAF, 3)) == 1 && n == 3 && w.outs_cut_position
                      && w.window->weight.count(idn(0xAE, 50)) == (newer ? 1u : 0u) && w.window->weight.count(idn(0xAE, 6)) == 1,
              std::string("own share, store: the tip's own share stays, ")
                      + (newer ? "its bin cut under a newer receipt's" : "the last by id at its position") + " (" + std::to_string(n) + " payees)");
    }
}

// A pool from its first share on, at one hash rate. The first share stands on the newest Monero block, as high above
// position 0 as a share may (K07); every later one stands where the work before it puts it (36,000 hashes a second, 120
// s a Monero height), and each has the difficulty the lane asks of it (RetargetWindow). A window is whole heights, the
// newest back, and pays every share in them. The first height is in it until the window is full: until all the work
// passes B / f_spend times the first share's 18,180, or, beside a small D_net, until the newer work reaches 2 x D_net.
// Then it leaves whole and stays out. It leaves the first way sealed and the second way open.
constexpr std::uint64_t kYoungB0 = 8000;
constexpr std::uint64_t kYoungHeight = 4320000;      // the pool's work in one Monero height
constexpr std::uint64_t kYoungSmallNet = 100000000;  // a D_net: 2 x it is below the first share's bound
void young_pool() {
    const pb::LaneParams P = pb::kRuledLaneParams;
    const std::uint64_t first = kYoungB0 + pb::fresh_range(0, P, 0).most;
    const std::uint64_t full = kTail * pb::kDMin / kFs;  // the most work a window holds beside a share of 18,180
    struct Row { std::uint64_t h, sum; };          // a share's height, the chain's work up to it
    struct Older { std::uint64_t work, shares; };  // what the chain holds below a height
    std::vector<Row> c;                            // c[i]: position i + 1
    std::map<std::uint64_t, Older> older;
    pb::BinStore s(P, 64, idn(0xCA, 0), kYoungB0);
    pb::RetargetWindow rt(P);
    bool built = true, climbs = true;
    std::uint64_t sum = 0;
    while (sum < full + 8 * kYoungHeight) {  // eight Monero heights past the full window
        const std::uint64_t pos = c.size() + 1, h = first + sum / kYoungHeight;
        const std::uint64_t d = rt.extend(h);
        older.emplace(h, Older{sum, pos - 1});
        climbs = climbs && (pos == 1 || h - c.back().h <= P.fresh_max);
        built = built && (pos > 1 || d == pb::kDMin)
                && extend(s, idn(0xCA, pos), idn(0xCA, pos - 1), h, {rcpt(idn(0xCA, pos), h, pos, idn(0xAE, pos), d)}, true);
        sum += d;
        c.push_back(Row{h, sum});
    }
    const Older one = older.at(first + 1);  // the first height alone
    check(built && climbs && one.shares > 1 && older.size() == c.back().h - first + 1 && c.size() <= 3747,
          "young pool: the first share 95 heights above position 0 at 18,180, every other at the lane's own difficulty and at "
          "most two heights above the one before, a share on every height, no more payees than N");
    const pb::TipWindow start = pb::tip_window(s, idn(0xCA, 0), params(3747), 16);
    check(start.ok() && start.window->empty_finder_only,
          "young pool: on position 0 the window holds nobody: the first share, if it is a Monero block, pays its miner alone");
    for (const bool small : {false, true}) {
        const std::string tag = small ? "young pool, 2 x D_net ends the window: " : "young pool, the first share's bound ends the window: ";
        pb::WindowParams wp = params(3747);
        if (small) wp.d_net = kYoungSmallNet;
        // the oldest height in the window of a tip, by the chain's work alone
        const auto oldest = [&](std::uint64_t pos) -> std::uint64_t {
            const Row& t = c[pos - 1];
            if (!small) return t.sum <= full ? first : first + 1;
            std::uint64_t h = t.h;
            while (h > first && t.sum - older.at(h).work < 2 * kYoungSmallNet) --h;
            return h;
        };
        std::uint64_t last = 0;  // the newest tip whose window holds the first height
        for (std::uint64_t pos = 1; pos <= c.size(); ++pos)
            if (oldest(pos) == first) last = pos;
        bool paid = last > 2, gone = last < c.size();
        for (std::uint64_t pos = 1; pos <= c.size(); ++pos) {
            if (pos > 2 && pos % 128 != 0 && pos != last && pos != last + 1) continue;
            const std::uint64_t back = oldest(pos);
            const Older out = older.at(back);
            const pb::TipWindow w = pb::tip_window(s, idn(0xCA, pos), wp, 16);
            const bool all = w.ok() && w.oldest_bin == back && w.window->weight.size() == pos - out.shares
                             && w.window->W == pb::Work(c[pos - 1].sum - out.work);
            const std::size_t in = w.ok() ? w.window->weight.count(idn(0xAE, 1)) : 0;
            if (pos <= last)
                paid = paid && all && in == 1 && w.window->weight.at(idn(0xAE, 1)) == pb::Work(pb::kDMin);
            else
                gone = gone && all && in == 0;
        }
        check(paid, tag + "until it is full it holds every share since the first, and the first by its whole work");
        check(gone, tag + "then the first height leaves whole and stays out, and every newer share is paid");
        const pb::TipWindow w = pb::tip_window(s, idn(0xCA, last), wp, 16);
        std::vector<pb::SplitOutput> outs;
        if (w.ok()) outs = pb::split(kTail, *w.window);
        check(outs.size() == last && smallest(outs) >= kFs,
              tag + "the last block that pays the first share pays every share, each no less than it costs to spend");
        const pb::SealedBin* sb = s.view_at(idn(0xCA, last)).bucket(first);
        check(small ? sb == nullptr : (sb != nullptr && sb->bucket.d_min == pb::kDMin && sb->bucket.rows.size() == one.shares),
              tag + (small ? "the first height is still open there" : "the first height is long sealed there, all its shares in the bucket"));
    }
}

}  // namespace

int main() {
    const std::uint64_t B = 600000000000ull;  // 6e11
    const std::uint64_t kHugeDnet = 1000000000000000ull;  // COVERAGE never binds

    // ---- f_spend values (K11d, ruling 5) ----
    check(pb::f_spend(B, 300000, 16) == 12530000ull, "f_spend(6e11, M 300k, hf16) == 12,530,000");
    // fee per byte scales as 1/M^2: M 600k -> a quarter of the M 300k value.
    check(pb::fee_per_byte(B, 600000, 16) * 4 == pb::fee_per_byte(B, 300000, 16),
          "fee per byte at M 600k == 1/4 of the M 300k value");
    // the floor at max(M, zone): M below the penalty-free zone reads the zone.
    check(pb::f_spend(B, 100000, 16) == pb::f_spend(B, 300000, 16), "f_spend floors M at the zone");

    // hf 17 constants at hf 17: reference weight 12,500, no 0.95, zone 625,000.
    check(pb::fee_per_byte(B, 625000, 17) == 19200ull, "fee per byte (6e11, M 625k, hf17) == 19,200");
    check(pb::f_spend(B, 625000, 17) == 12660000ull, "f_spend(6e11, M 625k, hf17) == 12,660,000");
    check(pb::f_spend(B, 300000, 17) == 12660000ull, "f_spend(6e11, M 300k, hf17) floors M at the hf 17 zone");
    check(pb::fee_per_byte(B, 300000, 15) == pb::fee_per_byte(B, 300000, 16), "0.95 at hf 15 and 16");

    const std::uint64_t f = pb::f_spend(B, 300000, 16);  // 12,530,000

    // ---- the F6 W_max vector: 1,500 bins at d 80,000 then bins at d 20,000 ----
    {
        std::vector<pb::WinBin> bins;
        std::uint64_t pos = 2000000;
        for (int k = 0; k < 1500; ++k) {           // newest-first, d = 80,000
            pb::WinBin b; b.bin = 2000000 - k;
            for (int j = 0; j < 12; ++j) b.entries.push_back(e(static_cast<std::uint8_t>(0x60 + j), 80000, pos--));
            bins.push_back(b);
        }
        for (int k = 0; k < 20; ++k) {             // then d = 20,000
            pb::WinBin b; b.bin = 1000000 - k;
            for (int j = 0; j < 12; ++j) b.entries.push_back(e(static_cast<std::uint8_t>(0x60 + j), 20000, pos--));
            bins.push_back(b);
        }
        const auto sel = pb::select_window_bins(bins, kHugeDnet, B, f);
        check(sel.size() == 1500, "W_max per entry stops the window at 1,500 bins (F6)");
        const std::uint64_t W = raw_work(sel);
        check(W == 1440000000ull && B * 80000 / W == 33333333ull && B * 80000 / W >= f,
              "F6: W 1,440,000,000, entry value 33,333,333 >= f_spend");
        const std::uint64_t W1501 = W + 12 * 20000;
        check(W1501 == 1440240000ull && B * 20000 / W1501 == 8331944ull && B * 20000 / W1501 < f,
              "F6: bin 1,501 would give W 1,440,240,000, entry value 8,331,944 < f_spend");
        const pb::Window w = pb::window(bins, kHugeDnet, B, f, 3747, pb::Hash32{});
        check(w.W == pb::Work(1440000000ull) && w.weight.size() == 12, "F6: window() W 1,440,000,000, 12 payees");
    }

    // ---- the pool's first bins at the least difficulty, the tip before and past the cap over it ----
    {
        const std::uint64_t bin_work = 12 * 80000, first_work = 12 * pb::kDMin;  // a newer bin, a first bin
        const std::uint64_t cap = B * pb::kDMin / f;                              // W x f <= B x d_min
        const std::uint64_t n = (cap - 3 * first_work) / bin_work;  // the most newer bins beside all three first bins
        const auto chain = [&](std::uint64_t newer) {
            std::vector<pb::WinBin> bins;  // newest first: the newer bins at d 80,000, then the 3 first bins
            std::uint64_t pos = 2000000;
            for (std::uint64_t k = 0; k < newer + 3; ++k) {
                const bool first = k >= newer;
                pb::WinBin b; b.bin = 2000000 - k;
                for (int j = 0; j < 12; ++j)
                    b.entries.push_back(e(static_cast<std::uint8_t>((first ? 0x50 : 0x60) + j), first ? pb::kDMin : 80000, pos--));
                bins.push_back(b);
            }
            return bins;
        };
        const std::vector<pb::WinBin> in = chain(n), past = chain(n + 1);
        check(raw_work(in) <= cap && pb::select_window_bins(in, kHugeDnet, B, f).size() == n + 3
                      && pb::window(in, kHugeDnet, B, f, 3747, pb::Hash32{}).weight.size() == 24,
              "the first bins at the least difficulty, all work within the cap: every bin in the window, 24 payees");
        check((n + 1) * bin_work + first_work > cap && pb::select_window_bins(past, kHugeDnet, B, f).size() == n + 1
                      && pb::window(past, kHugeDnet, B, f, 3747, pb::Hash32{}).weight.size() == 12,
              "one newer bin more, the tip past the cap: no first bin in the window, the 12 newer payees only");
    }

    // ---- 47,885 entries at one d: B / f_spend = 47,885.03 (6e11, hf 16) ----
    {
        const std::uint64_t n = 47886;  // one entry per bin, distinct payees, newest first
        std::vector<pb::WinBin> bins;
        bins.reserve(n);
        for (std::uint64_t k = 0; k < n; ++k) {
            pb::WinBin b; b.bin = 5000000 - k;
            pb::WinEntry x; x.miner = id_of(k + 1); x.work = 80000; x.position = 9000000 - k; x.id = x.miner;
            b.entries.push_back(x);
            bins.push_back(b);
        }
        const std::uint64_t N = pb::n_rule(3830978, 16, B);
        check(N == 47885, "N(B) at Z 3,830,978 hf16 == 47,885 (the N rule does not bind)");
        const auto sel = pb::select_window_bins(bins, kHugeDnet, B, f);
        check(sel.size() == 47885, "47,885 entries kept, entry 47,886 excluded");
        const pb::Window w = pb::window(bins, kHugeDnet, B, f, N, pb::Hash32{});
        check(w.weight.size() == 47885 && w.W == pb::Work(47885ull * 80000), "window of 47,885 payees");
        const auto outs = pb::split(B, w);
        check(outs.size() == 47885 && smallest(outs) >= f && smallest(outs) == 12530019ull,
              "no payee output below f_spend in a window of 47,885 entries (smallest 12,530,019)");
    }

    // ---- the cap stops at <=: W x f == B x d_min is kept, one unit more is cut ----
    {
        // d_min 12,530: B x d_min = 7.518e15 = 600,000,000 x f.
        std::vector<pb::WinBin> eq{{11, {e(0x51, 12530, 21)}}, {10, {e(0x52, 599987470, 20)}}};
        std::vector<pb::WinBin> over{{11, {e(0x51, 12530, 21)}}, {10, {e(0x52, 599987471, 20)}}};
        check(pb::select_window_bins(eq, kHugeDnet, B, f).size() == 2, "W x f == B x d_min: bin kept");
        check(pb::select_window_bins(over, kHugeDnet, B, f).size() == 1, "W x f == B x d_min + f: bin cut");
    }

    // ---- a carried entry below every carrier: it ends nothing, its payee is under the floor ----
    {
        // bins 3 and 2 hold one carrier each (d 3,000,000); bin 1 holds a carrier
        // (d 3,000,000) and a carried entry (d 100, placed by the carrier at 35).
        // W 9,000,100: the floor is 187.
        std::vector<pb::WinBin> bins;
        bins.push_back({3, {e(0x70, 3000000, 30)}});
        bins.push_back({2, {e(0x71, 3000000, 20)}});
        bins.push_back({1, {e(0x72, 3000000, 10), e(0x73, 100, 35)}});
        bins[2].entries[1].own = false;
        check(pb::select_window_bins(bins, kHugeDnet, B, f).size() == 3,
              "the reach reads the chain's own shares alone: the carried entry's bin is in the window");
        std::vector<pb::WinBin> every = bins;
        every[2].entries[1].own = true;
        check(pb::select_window_bins(every, kHugeDnet, B, f).size() == 2, "a reading over every entry would cut that bin");
        const pb::Window w = pb::window(bins, kHugeDnet, B, f, 3747, pb::Hash32{});
        const auto outs = pb::split(B, w);
        check(outs.size() == 3 && w.W == pb::Work(9000000) && w.weight.count(rep(0x73)) == 0 && smallest(outs) >= f,
              "the payee of the carried entry is left out, W 9,000,000, no output below f_spend");
    }

    // ---- two build orders give one window (carrier-first vs carried-first,
    // placements in chain order vs reverse), the in-bin N cut included ----
    {
        struct Placement {
            std::uint64_t origin_bin;
            std::uint8_t miner;
            std::uint64_t work;
            std::uint64_t carrier_pos;  // the position that placed it
            bool carried;
        };
        // chain order: each carrier, then the receipts it carries.
        const std::vector<Placement> chain{
                {50, 1, 1000, 100, false}, {50, 2, 1100, 101, false},
                {51, 3, 1200, 102, false}, {50, 4, 900, 102, true},
                {51, 1, 1000, 103, false}, {51, 5, 950, 103, true},
                {52, 2, 1300, 104, false}, {50, 6, 800, 104, true}, {51, 7, 850, 104, true},
                {52, 8, 700, 105, false},  {52, 9, 600, 105, true}, {52, 10, 650, 105, true},
        };
        auto build = [](const std::vector<Placement>& ps) {
            std::map<std::uint64_t, pb::WinBin> by;
            for (const Placement& p : ps) {
                pb::WinEntry x;
                x.miner = rep(p.miner);
                x.work = p.work;
                x.position = p.carrier_pos;
                x.id = id_of(1000 * p.carrier_pos + p.miner);
                x.own = !p.carried;
                by[p.origin_bin].bin = p.origin_bin;
                by[p.origin_bin].entries.push_back(x);
            }
            std::vector<pb::WinBin> out;
            for (auto it = by.rbegin(); it != by.rend(); ++it) out.push_back(it->second);  // newest first
            return out;
        };
        std::vector<Placement> carried_first;
        for (const Placement& p : chain)
            if (p.carried) carried_first.push_back(p);
        for (const Placement& p : chain)
            if (!p.carried) carried_first.push_back(p);
        const std::vector<Placement> reverse(chain.rbegin(), chain.rend());
        const auto a = build(chain), b = build(carried_first), c = build(reverse);
        check(!(a.front().entries.front().id == b.front().entries.front().id)
                      && !(a.front().entries.front().id == c.front().entries.front().id),
              "three build orders give three entry orders");
        const std::uint64_t R = B + 3000000000ull;
        for (const std::uint64_t N : {std::uint64_t{3747}, std::uint64_t{3}}) {
            const pb::Window wa = pb::window(a, kHugeDnet, B, f, N, pb::Hash32{});
            const pb::Window wb = pb::window(b, kHugeDnet, B, f, N, pb::Hash32{});
            const pb::Window wc = pb::window(c, kHugeDnet, B, f, N, pb::Hash32{});
            const std::string tag = " (N " + std::to_string(N) + ")";
            check(pb::window_root(wa) == pb::window_root(wb) && pb::window_root(wa) == pb::window_root(wc),
                  "build orders give one window_root" + tag);
            const auto sa = pb::split(R, wa), sb = pb::split(R, wb), sc = pb::split(R, wc);
            bool same = sa.size() == sb.size() && sa.size() == sc.size();
            for (std::size_t i = 0; same && i < sa.size(); ++i)
                same = sa[i].payee == sb[i].payee && sa[i].payee == sc[i].payee && sa[i].amount == sb[i].amount
                       && sa[i].amount == sc[i].amount;
            check(same, "build orders give one split" + tag);
            if (N == 3)
                check(wa.weight.size() == 3 && wa.weight.count(rep(8)) && wa.weight.count(rep(9))
                              && wa.weight.count(rep(10)) && wa.W == pb::Work(1950),
                      "N 3: newest bin cut by carrier position: miners 8, 9, 10 (W 1,950)");
            else
                check(wa.weight.size() == 10 && wa.W == pb::Work(11050), "N 3747: 10 payees, W 11,050");
        }
    }

    run_part("s3b_store_build_orders", s3b_store_build_orders);
    run_part("s3b_store_dead_dmin", s3b_store_dead_dmin);
    run_part("s3b_m_doubles_and_retention", s3b_m_doubles_and_retention);
    run_part("own_units", own_units);
    run_part("own_store", own_store);
    run_part("fill_units", fill_units);
    run_part("fill_store", fill_store);
    run_part("outs_units", outs_units);
    run_part("outs_running", outs_running);
    run_part("outs_store", outs_store);
    run_part("young_pool", young_pool);

    return finish("xmr_window_spend_floor_kat");
}
