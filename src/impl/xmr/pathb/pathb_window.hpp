// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/impl/xmr/pathb/pathb_window.hpp
// Path B, slice S3: the payout WINDOW measured in work, the owner / author weight
// shares and merge-back, the exact hf-16 split of the full reward R, the output
// order and the Merkle-SUM window_root (side_data offset 141).
//
//   window(bins, D_net, B, f_spend, N, author): whole bins back from the block's
//     OWN tip until the raw work reaches COVERAGE x D_net (D_net u128, compared
//     in U256), never past W_max ((W + w_b) x f_spend <= B x min(d_own,
//     d_own(b)), d_own the lowest work of the chain's own shares, 0 where none
//     stands: no bound; a W + w_b that does not fit 256 bits is past it), no
//     decay; when the newest bin with a share of the chain's own fails W_max it
//     is cut by carrier position while W_kept x f_spend <= B x d_own(kept), its
//     newest own share always kept (R-12);
//     then the N rule: the newest own share is counted first and stays, the
//     bins are taken newest first while payees <= N; the first that does not
//     fit keeps, when it is open, its entries newest carrier position first,
//     then id ascending, while payees <= N; when it is sealed it leaves whole;
//     every older bin leaves. Payees counted for N: the identities that hold
//     the floor and whose total weight after shares (miner + owner + author
//     parts, before merge-back) is > 0 (R-13). [C38, C13, K09, K11a, rulings
//     15/19]
//     An owner or the author who falls under the floor gives his part back to
//     miners who may keep nothing else and whom N did not count, so after the
//     merge-back there can be more outputs than payees counted. Where they are
//     more than a block holds for certain (outputs_fit) the window is shortened
//     in one exact sequence until they are not: while the oldest bin left is
//     open its last entry in the cut's own order leaves, a sealed one leaves
//     whole; the newest share of the chain's own always stays. Up to
//     outputs_fit nothing changes.
//   the floor by payee, on raw work: an identity whose mined raw work (before
//     the owner's and the author's parts) and whose total after shares are both
//     under W x f_spend / B gets nothing in this block and is not counted; the
//     others share its part. Tested at the selected W, before the count, and
//     again at the W the count leaves. Nobody holds it: it takes nobody out.
//   A bin is OPEN (its live entries) or SEALED (its L1 bucket: raw_sum, d_min =
//     the bin's d_own, rows) at the window's tip: every node reads it alike.
//     A bin that is in the window whole weighs the same either way (ruling 20
//     Q-K). The one bin where the N rule or outputs_fit cuts does not: open it
//     gives its newest entries, sealed nothing, for a bucket holds no carrier
//     positions. The bins are read newest first from a source that may name a
//     bin it does not hold (MissingBucket / MissingEntries): the window is then
//     not evaluated.
//   shares: w_owner = floor(work x p / 10000), w_author = floor(work x ga /
//     10000), w_miner = work - w_owner - w_author. [K15, K16]
//   merge_back: identity X whose TOTAL window weight w_X (miner + owner + author
//     parts, before merge-back) has w_X x B(A_t) < W x f_spend returns its owner /
//     author share to the contributing receipts' miners. [K11b, 24 K-1] Then
//     the identities under the floor leave with all their weight, and W = the
//     sum of the weights that remain.
//   split(R, w): q_i = floor(R w_i / W), largest remainder, ties by identity
//     ascending, Sum(vout) == R exactly; no outputs unless the weights add up to
//     W with no carry lost, every quotient fits 64 bits and the amounts add up
//     to R. [K29a, C07, C21]
//   window_root: Merkle-SUM, leaf = (sha256d(0x06 || payee || LE256(w)), w),
//     node sums bound into the hash (0x07). [S3.2]
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <numeric>
#include <optional>
#include <queue>
#include <set>
#include <utility>
#include <vector>

#include "pathb_buckets.hpp"  // BucketRow, domain bytes, sha256d helpers
#include "pathb_emission.hpp"
#include "pathb_params.hpp"
#include "pathb_wide.hpp"

namespace c2pool::xmr::pathb {

// COVERAGE (K09, ruling 19 R-C1).
inline constexpr std::uint64_t kCoverage = 2;

// D_net (D2.13): u128; COVERAGE x D_net is compared with the window work in U256.
using DNet = wide::u128;

// A receipt's work is >= d_min (K02) > 10000 basis points, so a share at bp >= 1
// is >= 1: owner and author presence reads the same from rows and from entries.
static_assert(kRuledLaneParams.d_min > kBasisPointsScale, "d_min must exceed the basis-point scale");

// One live receipt entry placed in a window bin (carrier or carried; a dead
// receipt is never passed here — it carries weight 0 and never enters the window).
struct WinEntry {
    Hash32 miner{};              // the receipt's payee identity
    Hash32 owner{};              // zero iff p == 0
    std::uint64_t work = 0;      // raw work(T_origin)
    std::uint16_t p = 0;         // fee_rate basis points (K15)
    std::uint16_t give_author_bp = 0;  // donation basis points (K16)
    std::uint64_t position = 0;  // carrier position (in-bin cut key)
    Hash32 id{};                 // receipt id (in-bin cut tiebreak)
    bool own = true;             // the chain's own share: the entry of its placing carrier; false: a carried receipt
};

struct WinBin {
    std::uint64_t bin = 0;  // origin bin h(r); newest bins come first in the list
    std::vector<WinEntry> entries;     // open bin: live receipt entries only
    const L1Bucket* sealed = nullptr;  // sealed bin: its bucket, which must have passed bucket_check; entries empty
};

// shares of one receipt's raw work (S3.1 item 10). The shares are defined iff
// p + give_author_bp <= 10000: then w_owner + w_author <= work and the three
// shares sum to the work exactly. A receipt with p + give_author_bp > 10000 is
// refused at admission #2 (side_data_v3_check, STRIKE); a window holding such an
// entry has no split (split() returns no outputs).
struct Shares {
    std::uint64_t w_miner = 0;
    std::uint64_t w_owner = 0;
    std::uint64_t w_author = 0;
};

inline Shares shares_of(std::uint64_t work, std::uint16_t p, std::uint16_t ga) {
    Shares s;
    s.w_owner = share_floor(work, p);
    s.w_author = share_floor(work, ga);
    const std::uint64_t taken = s.w_owner + s.w_author;
    s.w_miner = taken <= work ? work - taken : 0;
    return s;
}

// A resolved window: payee -> weight (after shares, merge-back and the payee
// floor), their sum W, and the sealed-bin-equivalent bucket rows it was read from.
struct Window {
    std::map<Hash32, Work> weight;  // final payee weights, identity order
    Work W{};
    std::vector<BucketRow> rows;    // one per (miner, owner) group, pre-merge-back, those under the floor included
    bool empty_finder_only = false; // no window payee: one output of R to the finder
    bool merged_back = false;       // output only (logs): an owner or the author, below the floor, was merged back
    std::size_t left_out = 0;       // output only (status): the payees the floor left without an output
    Work left_out_work{};           // output only (status): their weights (after shares and merge-back), not in W
};

namespace detail_win {

// The lower of two bounds of the chain's own shares; 0: no share of the chain's own (K02 keeps every work above 0).
inline constexpr std::uint64_t lower_own(std::uint64_t a, std::uint64_t b) noexcept {
    return a == 0 ? b : b == 0 ? a : std::min(a, b);
}

inline bool bin_empty(const WinBin& b) { return b.sealed != nullptr ? b.sealed->rows.empty() : b.entries.empty(); }

// Raw live-work sum of a bin and the lowest work of the chain's own shares in it (0: none stands in the bin); a
// carried receipt counts in the sum alone (a sealed bin: its bucket's raw_sum and d_min).
inline void bin_stats(const WinBin& b, Work& raw_sum, std::uint64_t& d_own) {
    if (b.sealed != nullptr) {
        raw_sum = b.sealed->raw_sum;
        d_own = b.sealed->d_min;
        return;
    }
    raw_sum = Work{};
    d_own = 0;
    for (const WinEntry& e : b.entries) {
        raw_sum += Work(e.work);
        if (e.own) d_own = lower_own(d_own, e.work);
    }
}

// Group entries into (miner, owner) bucket rows with summed shares.
inline std::vector<BucketRow> rows_of(const std::vector<WinEntry>& entries) {
    std::map<std::pair<Hash32, Hash32>, BucketRow> by;
    for (const WinEntry& e : entries) {
        const Shares s = shares_of(e.work, e.p, e.give_author_bp);
        auto& row = by[{e.miner, e.owner}];
        row.miner = e.miner;
        row.owner = e.owner;
        row.w_miner += Work(s.w_miner);
        row.w_owner += Work(s.w_owner);
        row.w_author += Work(s.w_author);
    }
    std::vector<BucketRow> out;
    out.reserve(by.size());
    for (auto& [k, v] : by) out.push_back(v);
    return out;
}

// The rows of a set of bins: open entries after shares and sealed bucket rows,
// aggregated by (miner, owner); W = their raw work. Over the bins the selection
// took, no sum here, in holdings_of, in resolve_rows, in OutputCount or in
// window_root loses a carry: W is the selection's own sum of these bins or a part of it, formed with
// its carry seen. (Where a share of the chain's own bounds it, W_max, W x f_spend
// <= B x d_own, holds it below 2^128 for f_spend >= 1; a cut that keeps such a
// share past W_max leaves at most COVERAGE x D_net and the works of one bin.) The
// weights of a bucket add up to its raw_sum (bucket_check), an entry adds three
// u64 shares, and each sum below takes a weight once.
inline std::vector<BucketRow> rows_of_bins(const std::vector<WinBin>& bins, Work& W) {
    std::map<std::pair<Hash32, Hash32>, BucketRow> by;
    W = Work{};
    for (const WinBin& b : bins) {
        if (b.sealed != nullptr) {
            for (const BucketRow& r : b.sealed->rows) {
                auto& row = by[{r.miner, r.owner}];
                row.miner = r.miner;
                row.owner = r.owner;
                row.w_miner += r.w_miner;
                row.w_owner += r.w_owner;
                row.w_author += r.w_author;
            }
            W += b.sealed->raw_sum;
            continue;
        }
        for (const WinEntry& e : b.entries) {
            const Shares s = shares_of(e.work, e.p, e.give_author_bp);
            auto& row = by[{e.miner, e.owner}];
            row.miner = e.miner;
            row.owner = e.owner;
            row.w_miner += Work(s.w_miner);
            row.w_owner += Work(s.w_owner);
            row.w_author += Work(s.w_author);
            W += Work(e.work);
        }
    }
    std::vector<BucketRow> out;
    out.reserve(by.size());
    for (auto& [k, v] : by) out.push_back(v);
    return out;
}

// weight_X x B  <  W x f_spend   (below the spend floor), both sides U320.
inline bool below_floor(const Work& weight_x, std::uint64_t B, const Work& W, std::uint64_t f_spend) {
    return wide::mul_u256_u64(weight_x, B) < wide::mul_u256_u64(W, f_spend);
}

// What an identity has in a window's rows: `mined`, the raw work of its own entries, before the owner's and the
// author's parts; `total`, its miner, owner and author parts after shares, before merge-back (w_X).
struct Holding {
    Work mined{};
    Work total{};
};

inline std::map<Hash32, Holding> holdings_of(const std::vector<BucketRow>& rows, const Hash32& author) {
    std::map<Hash32, Holding> h;
    const bool have_author = !(author == kZeroHash);
    for (const BucketRow& r : rows) {
        Holding& m = h[r.miner];
        m.mined += r.w_miner + r.w_owner + r.w_author;
        m.total += r.w_miner;
        if (!(r.owner == kZeroHash)) h[r.owner].total += r.w_owner;
        if (have_author) h[author].total += r.w_author;
    }
    return h;
}

// The payee floor, on raw work: an identity holds it when the work it mined, or its total after shares, is worth
// f_spend at the sum W. A miner's fee parts never put him under it; an owner or the author reads its total, as the
// merge-back does. While a share of the chain's own bounds W (W_max), the miner of each such share holds it.
//
// Returns `out`, the identities already left out, and those that do not hold the floor at W. A test that would leave
// nobody takes nobody out: a window with entries is never the finder's alone (ruling 35 R-12).
inline std::set<Hash32> under_floor(const std::map<Hash32, Holding>& h, const Work& W, std::uint64_t B,
                                    std::uint64_t f_spend, const std::set<Hash32>& out = {}) {
    std::set<Hash32> under = out;
    bool some_left = false, some_hold = false;
    for (const auto& [id, x] : h) {
        if (out.count(id) != 0) continue;
        some_left = true;
        if (below_floor(x.mined, B, W, f_spend) && below_floor(x.total, B, W, f_spend))
            under.insert(id);
        else
            some_hold = true;
    }
    if (some_hold) return under;
    return some_left ? out : std::set<Hash32>{};
}

// Merge-back over the window rows (W = their raw work), then the payee floor. author is the fixed donation identity;
// author weight merges back exactly like an owner's. left_out: the identities under the floor at the selected sum;
// they stay out, those under it at W go with them, each with all its parts, what was merged back to it included.
inline Window resolve_rows(std::vector<BucketRow> rows, const Work& W, std::uint64_t B, std::uint64_t f_spend,
                           const Hash32& author, const std::set<Hash32>& left_out = {}) {
    Window w;
    w.rows = std::move(rows);
    w.W = W;
    const std::map<Hash32, Holding> h = holdings_of(w.rows, author);
    const std::set<Hash32> out = under_floor(h, W, B, f_spend, left_out);

    std::map<Hash32, Work> miner_w, owner_w;
    Work author_w{};
    for (const BucketRow& r : w.rows) {
        miner_w[r.miner] += r.w_miner;
        if (!(r.owner == kZeroHash)) owner_w[r.owner] += r.w_owner;
        author_w += r.w_author;
    }
    // Every merge-back test reads the pre-merge totals w_X (Holding::total) at W; an owner or the author that is left
    // out returns its share too.
    const bool have_author = !(author == kZeroHash);
    auto merges = [&](const Hash32& x) {
        return out.count(x) != 0 || below_floor(h.at(x).total, B, W, f_spend);
    };
    std::set<Hash32> owners_merging;
    for (const auto& [oid, ow] : owner_w)
        if (merges(oid)) owners_merging.insert(oid);
    const bool author_merges = !have_author || author_w.is_zero() || merges(author);
    // merge-back: an owner below the floor returns its share to each contributing
    // receipt group's miner. One pass over the rows, however many owners return
    // theirs (owners_merging holds no zero identity).
    for (const BucketRow& r : w.rows)
        if (owners_merging.count(r.owner) != 0) miner_w[r.miner] += r.w_owner;
    for (const Hash32& oid : owners_merging) owner_w[oid] = Work{};  // merged back: no owner share
    w.merged_back = !owners_merging.empty() || (have_author && !author_w.is_zero() && author_merges);
    if (author_merges) {
        for (const BucketRow& r : w.rows) miner_w[r.miner] += r.w_author;
    }
    // assemble final payees by identity.
    for (auto& [id, mw] : miner_w)
        if (!mw.is_zero()) w.weight[id] += mw;
    for (auto& [oid, ow] : owner_w)
        if (!ow.is_zero()) w.weight[oid] += ow;
    if (!author_merges && !author_w.is_zero()) w.weight[author] += author_w;
    // the payee floor: those left out go with all their weight; W = the sum of what remains. Rows whose shares are
    // undefined (p + give_author_bp > 10000) do not sum to W: W stays, and there is no split.
    Work all;
    for (const auto& [id, wt] : w.weight) all += wt;
    if (all == W) {
        w.W = Work{};
        for (auto it = w.weight.begin(); it != w.weight.end();) {
            if (out.count(it->first) != 0) {
                ++w.left_out;
                w.left_out_work += it->second;
                it = w.weight.erase(it);
            } else {
                w.W += it->second;
                ++it;
            }
        }
    }
    return w;
}

// Shares + merge-back + the payee floor over a set of window bins.
inline Window resolve_bins(const std::vector<WinBin>& bins, std::uint64_t B, std::uint64_t f_spend,
                           const Hash32& author, const std::set<Hash32>& left_out = {}) {
    Work W;
    std::vector<BucketRow> rows = rows_of_bins(bins, W);
    return resolve_rows(std::move(rows), W, B, f_spend, author, left_out);
}

// Shares + merge-back + the payee floor over a set of live entries.
inline Window resolve(const std::vector<WinEntry>& entries, std::uint64_t B, std::uint64_t f_spend,
                      const Hash32& author) {
    std::vector<WinBin> one(1);
    one.front().entries = entries;
    return resolve_bins(one, B, f_spend, author);
}

// Distinct identity count the N rule bounds (the window payees).
inline std::size_t payee_count(const Window& w) { return w.weight.size(); }

// The payees the N rule counts (R-13): the identities whose total window weight
// after shares (miner + owner + author parts, before merge-back) is > 0, without
// those left out by the payee floor. A part of an owner or of the author that is
// left out is its miner's (the merge-back returns it). The parts are >= 0 and
// `left_out` is fixed before the count, so an identity counts once any part of it
// is > 0; the count is monotone in the entry set and reads the same from entries
// and from rows.
class PayeeCount {
public:
    // left_out must outlive the counter (nullptr: nobody is left out)
    explicit PayeeCount(const Hash32& author, const std::set<Hash32>* left_out = nullptr)
        : author_(author), have_author_(!(author == kZeroHash)), left_out_(left_out) {}

    void add_entry(const WinEntry& e) {
        const Shares s = shares_of(e.work, e.p, e.give_author_bp);
        add_parts(e.miner, e.owner, s.w_miner > 0, s.w_owner > 0, s.w_author > 0);
    }
    void add_row(const BucketRow& r) {
        add_parts(r.miner, r.owner, !r.w_miner.is_zero(), !r.w_owner.is_zero(), !r.w_author.is_zero());
    }
    void add_bin(const WinBin& b) {
        if (b.sealed != nullptr) {
            for (const BucketRow& r : b.sealed->rows) add_row(r);
            return;
        }
        for (const WinEntry& e : b.entries) add_entry(e);
    }
    std::size_t count() const noexcept { return ids_.size(); }

private:
    bool out(const Hash32& id) const { return left_out_ != nullptr && left_out_->count(id) != 0; }
    void add_parts(const Hash32& miner, const Hash32& owner, bool m, bool o, bool a) {
        o = o && !(owner == kZeroHash);
        a = a && have_author_;
        const bool o_back = o && out(owner), a_back = a && out(author_);
        if ((m || o_back || a_back) && !out(miner)) ids_.insert(miner);
        if (o && !o_back) ids_.insert(owner);
        if (a && !a_back) ids_.insert(author_);
    }

    Hash32 author_;
    bool have_author_;
    const std::set<Hash32>* left_out_;
    std::set<Hash32> ids_;
};

inline std::size_t distinct_identities(const std::vector<WinEntry>& entries, const Hash32& author) {
    PayeeCount c(author);
    for (const WinEntry& e : entries) c.add_entry(e);
    return c.count();
}

// The in-bin cut order: carrier position descending (newest first), then id ascending.
inline bool newer_first(const WinEntry& a, const WinEntry& b) {
    if (a.position != b.position) return a.position > b.position;
    return std::lexicographical_compare(a.id.begin(), a.id.end(), b.id.begin(), b.id.end());
}
inline void sort_newest_first(std::vector<WinEntry>& e) { std::sort(e.begin(), e.end(), newer_first); }

// The newest share of the chain's own in a list of bins: the tip's own, in any window of a chain. No cut takes it out.
struct NewestOwn {
    std::size_t at = 0;             // the place of its bin in the list
    std::uint64_t bin = 0;          // its origin bin
    std::optional<WinEntry> share;  // none: no such share, or it stands in a sealed bin (never the tip's)
};
inline NewestOwn newest_own(const std::vector<WinBin>& sel) {
    NewestOwn own;
    for (std::size_t k = 0; k < sel.size() && !own.share; ++k) {
        if (sel[k].sealed != nullptr && sel[k].sealed->d_min != 0) break;
        own.at = k;
        own.bin = sel[k].bin;
        for (const WinEntry& e : sel[k].entries)
            if (e.own && (!own.share || newer_first(e, *own.share))) own.share = e;
    }
    return own;
}

// One cut of the listed bins: those above sel[k] stay, of sel[k] its first `keep` entries (sorted newest first; 0: it
// leaves whole), and the newest own share, alone where its bin or its place goes.
inline void cut_at(std::vector<WinBin>& sel, std::size_t k, std::size_t keep, const NewestOwn& own, bool& dropped_bins,
                   bool& cut_position) {
    const std::size_t bins = keep > 0 ? k + 1 : k;
    const bool own_stays = !own.share || own.at < k
                           || (own.at == k && keep > 0 && !newer_first(sel[k].entries[keep - 1], *own.share));
    dropped_bins = bins < sel.size();
    cut_position = keep > 0;
    sel.resize(bins);
    if (keep > 0) sel.back().entries.resize(keep);
    if (own_stays) return;
    if (own.at != k || keep == 0) sel.push_back(WinBin{own.bin, {}, nullptr});
    sel.back().entries.push_back(*own.share);
}

// W_max over a prefix: W x f_spend <= B x d_own; a prefix without a share of the chain's own (0) has no bound.
inline bool within_w_max(const Work& W, std::uint64_t d_own, std::uint64_t B, std::uint64_t f_spend) {
    return d_own == 0 || !(wide::mul_u64_u64(B, d_own) < wide::mul_u256_u64(W, f_spend));
}

// The outputs of a window that grows: count() is the number of payees resolve_bins gives for the bins and entries
// added so far with the same left_out. Every sum it needs only grows, so a row is added once, however often the
// outputs are asked for: an identity meets the floor again when a part of it arrives and when W has grown past its
// work or its total (`marks_`), and the miners who keep nothing are told when an owner of theirs comes to hold the
// floor or falls under it. The shares of every row must be defined (weights_sum_to_W of the whole window).
class OutputCount {
public:
    // left_out must outlive the counter
    OutputCount(const Hash32& author, const std::set<Hash32>& left_out, std::uint64_t B, std::uint64_t f_spend)
        : author_(author), have_author_(!(author == kZeroHash)), left_out_(left_out), B_(B), f_spend_(f_spend) {
        if (have_author_) at(author_);  // ids_[0]
    }

    void add_entry(const WinEntry& e) {
        const Shares s = shares_of(e.work, e.p, e.give_author_bp);
        add_row(BucketRow{e.miner, e.owner, Work(s.w_miner), Work(s.w_owner), Work(s.w_author)});
        W_ += Work(e.work);
    }
    void add_bin(const WinBin& b) {
        if (b.sealed != nullptr) {
            for (const BucketRow& r : b.sealed->rows) add_row(r);
            W_ += b.sealed->raw_sum;
            return;
        }
        for (const WinEntry& e : b.entries) add_entry(e);
    }

    std::size_t count() {
        for (const std::size_t i : touched_) {
            reread(i);
            if (ids_[i].solid) marks_.push(Mark{ids_[i].total, i});
            if (!under(ids_[i].mined)) marks_.push(Mark{ids_[i].mined, i});
        }
        touched_.clear();
        while (!marks_.empty() && under(marks_.top().value)) {
            const std::size_t i = marks_.top().id;
            marks_.pop();
            reread(i);
        }
        if (holders_ == 0) return miners_;  // nobody holds the floor: it takes nobody out, every part returns to its miner
        return paid_ + (by_author_ != 0 && returns(0) ? by_author_ : 0);
    }

private:
    struct Id {
        Work mined{};                     // Holding::mined
        Work total{};                     // Holding::total
        bool left_out = false;            // fixed before the count
        bool solid = false;               // its total holds the floor: as an owner or the author it keeps its parts
        bool holds = false;               // solid, or its mined work holds the floor
        bool keeps = false;               // a miner with a part of his own
        bool receives = false;            // an owner's or the author's part goes to it
        bool gives_author = false;        // a miner with an author's part
        std::size_t back = 0;             // his rows whose owner's part returns
        std::vector<std::size_t> givers;  // the miners of the rows it is the owner of, who had kept nothing
        bool paid = false;                // counted in paid_
        bool by_author = false;           // counted in by_author_
    };
    struct Mark {
        Work value{};
        std::size_t id = 0;
    };
    struct LowestFirst {
        bool operator()(const Mark& a, const Mark& b) const { return b.value < a.value; }
    };

    bool under(const Work& x) const { return below_floor(x, B_, W_, f_spend_); }
    // the parts it gets as an owner or the author go back to the miners
    bool returns(std::size_t i) const { return ids_[i].left_out || !ids_[i].solid; }

    std::size_t at(const Hash32& id) {
        const auto [it, fresh] = index_.try_emplace(id, ids_.size());
        if (fresh) {
            ids_.emplace_back();
            ids_.back().left_out = left_out_.count(id) != 0;
        }
        return it->second;
    }

    void add_row(const BucketRow& r) {
        const std::size_t m = at(r.miner);
        const Work mined = r.w_miner + r.w_owner + r.w_author;
        if (!ids_[m].left_out && ids_[m].mined.is_zero() && !mined.is_zero()) ++miners_;
        ids_[m].mined += mined;
        ids_[m].total += r.w_miner;
        // without an author his part is the miner's
        if (!r.w_miner.is_zero() || (!have_author_ && !r.w_author.is_zero())) ids_[m].keeps = true;
        if (!(r.owner == kZeroHash)) {
            const std::size_t o = at(r.owner);
            ids_[o].total += r.w_owner;
            if (!r.w_owner.is_zero()) {
                ids_[o].receives = true;
                if (!ids_[m].keeps) {
                    ids_[o].givers.push_back(m);
                    if (returns(o)) ++ids_[m].back;
                }
            }
            touched_.push_back(o);
        }
        if (have_author_ && !r.w_author.is_zero()) {
            ids_[0].total += r.w_author;
            ids_[0].receives = true;
            ids_[m].gives_author = true;
            touched_.push_back(0);
        }
        touched_.push_back(m);
    }

    // The floor at W for one identity; the miners it returns a part to hear of a change.
    void reread(std::size_t i) {
        const bool solid = !under(ids_[i].total);
        const bool holds = solid || !under(ids_[i].mined);
        if (holds != ids_[i].holds) {
            ids_[i].holds = holds;
            if (!ids_[i].left_out) holders_ = holds ? holders_ + 1 : holders_ - 1;
        }
        if (solid != ids_[i].solid) {
            ids_[i].solid = solid;
            if (!ids_[i].left_out)  // the parts of one left out return in any case
                for (const std::size_t m : ids_[i].givers) {
                    ids_[m].back = solid ? ids_[m].back - 1 : ids_[m].back + 1;
                    tell(m);
                }
        }
        tell(i);
    }

    // What an identity adds to the outputs: one, one only while the author's part returns, or none.
    void tell(std::size_t i) {
        Id& x = ids_[i];
        const bool in = !x.left_out && x.holds;
        const bool paid = in && (x.keeps || x.back != 0 || (x.receives && x.solid));
        const bool by_author = in && !paid && x.gives_author;
        if (paid != x.paid) paid_ = paid ? paid_ + 1 : paid_ - 1;
        if (by_author != x.by_author) by_author_ = by_author ? by_author_ + 1 : by_author_ - 1;
        x.paid = paid;
        x.by_author = by_author;
    }

    Hash32 author_;
    bool have_author_;
    const std::set<Hash32>& left_out_;
    std::uint64_t B_, f_spend_;
    Work W_{};
    std::map<Hash32, std::size_t> index_;
    std::vector<Id> ids_;
    std::vector<std::size_t> touched_;  // identities a row was added to since the last count()
    std::priority_queue<Mark, std::vector<Mark>, LowestFirst> marks_;  // what held the floor when it was last added to
    std::size_t holders_ = 0;    // not left out, holding the floor
    std::size_t miners_ = 0;     // not left out, with an entry
    std::size_t paid_ = 0;       // with an output whatever the author's part does
    std::size_t by_author_ = 0;  // with an output only while the author's part returns
};

}  // namespace detail_win

// ---------------------------------------------------------------------------
// The bins of a window are read newest first from a source: a Bin, the End of
// the lane, or a bin the source does not hold (its bucket, or the placements of
// an open bin). A window is never evaluated over a partial bin list.
// ---------------------------------------------------------------------------
enum class PullKind : std::uint8_t { Bin, End, MissingBucket, MissingEntries };

struct BinPull {
    PullKind kind = PullKind::End;
    WinBin bin;
    std::uint64_t missing_bin = 0;
};

enum class WinStatus : std::uint8_t {
    Ok,
    MissingBucket,   // missing_bin: the sealed bin whose bucket is not held (fetch it)
    MissingEntries,  // missing_bin: the open bin whose placements are not held (rebuild)
    SealedCut,       // a sealed bin that does not fit, and nobody paid without it: a bucket cannot be cut (no window)
};

struct WinSelect {
    WinStatus status = WinStatus::Ok;
    std::uint64_t missing_bin = 0;
    std::vector<WinBin> bins;  // selected, newest first
    std::uint64_t read = 0;    // bins read from the source
    std::uint64_t oldest_read = 0;  // the oldest of them, selected or not (0: none)
};

// step 1 of window(): select whole bins back to COVERAGE x D_net, never past
// W_max ((W + w_b) x f_spend <= B x min(d_own, d_own(b)), over the chain's own
// shares), no decay. A bin without one sets no bound: its work counts, and the
// bins above the newest bin with one stay in. That bin failing W_max is cut by
// carrier position while W_kept x f_spend <= B x d_own(kept) (R-12); its newest
// own share is kept, also when it alone fails: the cut never empties a window.
// W + w_b is formed with its carry seen: for f_spend >= 1 a sum that does not fit
// 256 bits is past W_max (B x d_own is below 2^128), and it is taken as past it
// for f_spend 0, and where no share of the chain's own bounds W, too: the bin is
// left out and the window ends before it, as at any bin past W_max; only the
// newest bin with a share of the chain's own is cut there, as above.
// pull() yields the next bin.
template <class Pull>
inline WinSelect select_window_bins_from(Pull&& pull, DNet D_net, std::uint64_t B, std::uint64_t f_spend) {
    Work coverage_target;
    const Work d_net = Work::from_u128(D_net);
    for (std::uint64_t i = 0; i < kCoverage; ++i) coverage_target += d_net;
    WinSelect out;
    Work cum;              // running raw work == running W
    std::uint64_t d_own_g = 0;  // the lowest of the chain's own shares read so far (0: none yet)
    for (;;) {
        if (!(cum < coverage_target)) break;  // reached coverage
        BinPull p = pull();
        if (p.kind == PullKind::End) break;
        ++out.read;
        if (p.kind == PullKind::MissingBucket || p.kind == PullKind::MissingEntries) {
            out.status = p.kind == PullKind::MissingBucket ? WinStatus::MissingBucket : WinStatus::MissingEntries;
            out.missing_bin = p.missing_bin;
            out.bins.clear();
            return out;
        }
        WinBin& b = p.bin;
        out.oldest_read = b.bin;
        if (detail_win::bin_empty(b)) continue;
        Work bin_raw;
        std::uint64_t bin_own = 0;
        detail_win::bin_stats(b, bin_raw, bin_own);
        Work W_new = cum;
        const bool fits = wide::add_fits(W_new, bin_raw);  // always for the first bin (cum 0) and an open one (u64 works)
        const std::uint64_t own_new = detail_win::lower_own(d_own_g, bin_own);  // a bin without one: unchanged
        // W_max: (W + w_b) x f_spend <= B x min(d_own, d_own(b)).
        if (!fits || !detail_win::within_w_max(W_new, own_new, B, f_spend)) {
            // the newest bin with a share of the chain's own fails W_max: cut it (R-12)
            if (d_own_g == 0 && bin_own != 0) {
                if (b.sealed != nullptr) {
                    out.status = WinStatus::SealedCut;
                    out.missing_bin = b.bin;
                    out.bins.clear();
                    return out;
                }
                std::vector<WinEntry>& e = b.entries;
                detail_win::sort_newest_first(e);
                Work W = cum;  // the bins above it stay in
                std::uint64_t d = 0;
                std::size_t keep = 0;
                for (std::size_t i = 0; i < e.size(); ++i) {
                    const bool newest_own = e[i].own && d == 0;
                    W += Work(e[i].work);
                    if (e[i].own) d = detail_win::lower_own(d, e[i].work);
                    const bool within = detail_win::within_w_max(W, d, B, f_spend);  // monotone in the prefix
                    if (within || newest_own) keep = i + 1;
                    if (!within) break;
                }
                e.resize(keep);  // >= 1: the entries down to the newest own share are always kept
                out.bins.push_back(std::move(b));
            }
            break;
        }
        out.bins.push_back(std::move(b));
        cum = W_new;
        d_own_g = own_new;
    }
    return out;
}

// A source over bins already listed newest first.
struct ListedBins {
    const std::vector<WinBin>& bins;
    std::size_t next = 0;
    BinPull operator()() {
        if (next == bins.size()) return BinPull{};
        return BinPull{PullKind::Bin, bins[next++], 0};
    }
};

// step 1 over listed bins. Exposed so the spend-floor KAT can assert the F6
// 1,500-bin stop.
inline std::vector<WinBin> select_window_bins(const std::vector<WinBin>& bins_newest_first, DNet D_net,
                                              std::uint64_t B, std::uint64_t f_spend) {
    WinSelect s = select_window_bins_from(ListedBins{bins_newest_first}, D_net, B, f_spend);
    return std::move(s.bins);
}

// A window evaluated from a source, or the bin that stopped it.
struct WinEval {
    WinStatus status = WinStatus::Ok;
    std::uint64_t missing_bin = 0;
    Window window;
    std::uint64_t read = 0;        // bins read from the source
    std::uint64_t oldest_read = 0;  // the oldest of them (0: none), selected or not
    std::uint64_t oldest_bin = 0;  // the oldest bin left in the window (0: none)
    // the oldest bin selected, before any cut (0: none): a bin that a cut dropped still helped to decide who is left out
    // and where the cut falls
    std::uint64_t oldest_selected = 0;
    // output only (logs; never a digest, verdict, coinbase or wire value): the N rule dropped the oldest bins; the
    // oldest bin left was cut by carrier position
    bool n_dropped_bins = false;
    bool n_cut_position = false;
    // the same for the outputs after the merge-back
    bool outs_dropped_bins = false;
    bool outs_cut_position = false;
};

inline bool weights_sum_to_W(const Window& w);

namespace detail_win {

// Step 6 of window(): the window the N rule left (`sel`, over outs_fit outputs) is shortened in one exact sequence,
// which stops at the first window of at most outs_fit outputs and never at one that pays nobody:
//   while the oldest bin left is open, its last entry in the in-bin cut order leaves; a sealed one leaves whole, a
//   bucket holds no positions. The newest share of the chain's own never leaves: when its bin or its place goes, it
//   stays alone.
// The windows of the sequence lie one in the other, so the first that fits on the way down is the last that fits on the
// way up from the shortest, and on the way up each row is added once (OutputCount). The outputs can rise when an entry
// leaves (an owner who had work in it falls under the floor), so the way up goes to the end.
// false: the shortest window that pays anybody does not fit and ends with a sealed bin (out.missing_bin).
inline bool shorten_to_fit(std::vector<WinBin>& sel, std::uint64_t outs_fit, std::uint64_t B, std::uint64_t f_spend,
                           const Hash32& author, const std::set<Hash32>& left_out, WinEval& out) {
    const NewestOwn own = newest_own(sel);
    OutputCount n(author, left_out, B, f_spend);
    // the longest that fits; where none does, the shortest that pays anybody: the bins above sel[bins] and the first
    // `entries` of its own
    std::size_t bins = 0, entries = 0;
    bool any = false, fits = false;
    const auto ask = [&](std::size_t k, std::size_t i) {
        const std::size_t c = n.count();
        if (c == 0 || (any && c > outs_fit)) return;
        any = true;
        fits = c <= outs_fit;
        bins = k;
        entries = i;
    };
    if (own.share) {
        n.add_entry(*own.share);
        ask(0, 0);
    }
    for (std::size_t k = 0; k < sel.size(); ++k) {
        if (sel[k].sealed != nullptr) {
            n.add_bin(sel[k]);
            ask(k + 1, 0);
            continue;
        }
        std::vector<WinEntry>& e = sel[k].entries;
        sort_newest_first(e);
        bool first_own = own.share && own.at == k;  // it is in the sum
        for (std::size_t i = 0; i < e.size(); ++i) {
            if (first_own && e[i].own)
                first_own = false;
            else
                n.add_entry(e[i]);
            if (i + 1 < e.size())
                ask(k, i + 1);
            else
                ask(k + 1, 0);
        }
    }
    if (!any) return true;  // every payee is one the floor took out: nothing to shorten
    if (!fits && entries == 0 && bins > 0 && sel[bins - 1].sealed != nullptr) {
        out.missing_bin = sel[bins - 1].bin;
        return false;
    }
    cut_at(sel, bins, entries, own, out.outs_dropped_bins, out.outs_cut_position);
    return true;
}

}  // namespace detail_win

// window(source, D_net, B, f_spend, N, author, outs_fit): the whole payout window (D2.7
// steps 0-6) over the bins the source yields newest first. outs_fit = outputs_fit(Z(A_t), v, B);
// 0: no bound on the outputs (KATs of the steps before it; tip_window always gives one).
template <class Pull>
inline WinEval window_from(Pull&& pull, DNet D_net, std::uint64_t B, std::uint64_t f_spend, std::uint64_t N,
                           const Hash32& author, std::uint64_t outs_fit = 0) {
    WinEval out;
    // --- step 1: select whole bins back to COVERAGE x D_net, never past W_max ---
    WinSelect s = select_window_bins_from(std::forward<Pull>(pull), D_net, B, f_spend);
    out.read = s.read;
    out.oldest_read = s.oldest_read;
    if (s.status != WinStatus::Ok) {
        out.status = s.status;
        out.missing_bin = s.missing_bin;
        return out;
    }
    std::vector<WinBin>& sel = s.bins;
    out.oldest_selected = sel.empty() ? 0 : sel.back().bin;

    // --- step 2: the payee floor at the selected sum: who is left out of this
    // block, fixed before the count (a floor that moved with each dropped bin
    // would make the count non-monotone). ---
    Work W_sel;
    std::vector<BucketRow> rows = detail_win::rows_of_bins(sel, W_sel);
    const std::set<Hash32> left_out =
            detail_win::under_floor(detail_win::holdings_of(rows, author), W_sel, B, f_spend);

    // --- steps 3-4: N rule. The newest share of the chain's own is counted
    // first and stays. The bins are taken newest first while the payees (R-13,
    // without those left out) stay <= N (the count is monotone). The first bin
    // that does not fit is cut when it is open: its entries stay in the order of
    // carrier positions, newest first, then id ascending, while payees <= N;
    // when it is sealed it leaves whole. Every older bin leaves. ---
    bool cut_by_n = false;
    if (N >= 1 && !sel.empty()) {
        const detail_win::NewestOwn own = detail_win::newest_own(sel);
        detail_win::PayeeCount pc(author, &left_out);
        if (own.share) pc.add_entry(*own.share);
        std::size_t k = 0;
        std::size_t newer = 0;  // the payees without sel[k]
        for (; k < sel.size(); ++k) {
            newer = pc.count();
            pc.add_bin(sel[k]);
            if (pc.count() > N) break;
        }
        cut_by_n = k < sel.size();
        if (cut_by_n) {
            std::size_t keep = 0;
            if (sel[k].sealed == nullptr) {
                detail_win::sort_newest_first(sel[k].entries);
                detail_win::PayeeCount cut(author, &left_out);
                if (own.share) cut.add_entry(*own.share);
                for (std::size_t i = 0; i < k; ++i) cut.add_bin(sel[i]);
                for (const WinEntry& e : sel[k].entries) {
                    cut.add_entry(e);
                    if (cut.count() > N) break;  // monotone: once over N, no later prefix fits
                    ++keep;
                }
            } else if (newer == 0) {  // without it the window would pay nobody
                out.status = WinStatus::SealedCut;
                out.missing_bin = sel[k].bin;
                return out;
            }
            detail_win::cut_at(sel, k, keep, own, out.n_dropped_bins, out.n_cut_position);
        }
    }

    // --- step 5: shares + merge-back over the surviving bins, then the floor. ---
    out.window = cut_by_n ? detail_win::resolve_bins(sel, B, f_spend, author, left_out)
                          : detail_win::resolve_rows(std::move(rows), W_sel, B, f_spend, author, left_out);

    // --- step 6: more outputs than a block holds: the shorter window that fits. ---
    if (outs_fit >= 1 && out.window.weight.size() > outs_fit && weights_sum_to_W(out.window)) {
        if (!detail_win::shorten_to_fit(sel, outs_fit, B, f_spend, author, left_out, out)) {
            out.status = WinStatus::SealedCut;
            out.window = Window{};
            return out;
        }
        out.window = detail_win::resolve_bins(sel, B, f_spend, author, left_out);
    }
    out.oldest_bin = sel.empty() ? 0 : sel.back().bin;
    if (out.window.weight.empty()) out.window.empty_finder_only = true;
    return out;
}

// window(bins newest-first, D_net, B, f_spend, N, author) over listed bins, without
// a bound on the outputs (step 6). A list that stops the window (a cut inside a
// sealed bin) gives an empty window that is not finder-only.
inline Window window(const std::vector<WinBin>& bins_newest_first, DNet D_net, std::uint64_t B,
                     std::uint64_t f_spend, std::uint64_t N, const Hash32& author) {
    WinEval e = window_from(ListedBins{bins_newest_first}, D_net, B, f_spend, N, author);
    if (e.status != WinStatus::Ok) return Window{};
    return std::move(e.window);
}

// ---------------------------------------------------------------------------
// split(R, window) (S3.4 `split`; K29a, C07, C21): q_i = floor(R w_i / W) in
// U320, largest remainder, ties by payee identity ascending, Sum(vout) == R.
// It relies on no check made before it. No outputs (the caller's NodeInternal)
// unless
//   the payee weights add up to W with no carry lost, so each is at most W (they
//     do not in a window holding an entry with p + give_author_bp > 10000);
//   every quotient fits 64 bits;
//   the amounts add up to R exactly.
// ---------------------------------------------------------------------------
struct SplitOutput {
    Hash32 payee{};
    std::uint64_t amount = 0;
};

// The payee weights sum to W exactly, no carry lost (merge-back only moves
// weight; W is what the payee floor leaves): then every weight is at most W.
inline bool weights_sum_to_W(const Window& w) {
    Work sum;
    for (const auto& [payee, wt] : w.weight)
        if (!wide::add_fits(sum, wt)) return false;
    return sum == w.W;
}

inline std::vector<SplitOutput> split(std::uint64_t R, const Window& w) {
    std::vector<SplitOutput> out;
    if (w.weight.empty()) return out;       // empty window -> finder-only (caller)
    if (!weights_sum_to_W(w)) return out;   // shares undefined, or a weight above W: no split
    struct Row {
        Hash32 payee;
        Work w;
        std::uint64_t q;
        Work rem;
    };
    std::vector<Row> rows;
    rows.reserve(w.weight.size());
    std::uint64_t assigned = 0;
    for (const auto& [payee, wt] : w.weight) {  // std::map -> identity ascending
        Work rem;
        const std::optional<std::uint64_t> q = wide::divmod_u320_u256(wide::mul_u256_u64(wt, R), w.W, rem);
        if (!q) return out;  // beyond 64 bits (W 0): no split
        assigned += *q;
        rows.push_back({payee, wt, *q, rem});
    }
    std::uint64_t deficit = R - assigned;  // 0 <= deficit < count: the weights add up to W
    // largest remainder: rank by remainder desc, ties by identity ascending
    // (rows are already in identity order, so a stable sort keeps the tie order).
    std::vector<std::size_t> order(rows.size());
    std::iota(order.begin(), order.end(), 0);
    std::stable_sort(order.begin(), order.end(),
                     [&](std::size_t a, std::size_t b) { return rows[b].rem < rows[a].rem; });
    for (std::size_t j = 0; j < order.size() && deficit > 0; ++j) {
        ++rows[order[j]].q;
        --deficit;
    }
    wide::u128 paid = 0;  // the amounts add up to R exactly, or there is no split
    for (const Row& r : rows) paid += r.q;
    if (paid != R) return out;
    for (const Row& r : rows) out.push_back({r.payee, r.q});  // identity order
    return out;
}

// ---------------------------------------------------------------------------
// window_root (S3.4 `window_root`; S3.2): the Merkle-SUM root over (payee, w),
// payees sorted ascending by identity. Returns (hash, sum == W). Empty -> zero.
// ---------------------------------------------------------------------------
inline Hash32 window_sum_leaf(const Hash32& payee, const Work& w) {
    std::vector<std::uint8_t> pre;
    pre.reserve(1 + kHashBytes + 32);
    pre.push_back(kDomWinLeaf);
    pre.insert(pre.end(), payee.begin(), payee.end());
    const auto wb = le256(w);
    pre.insert(pre.end(), wb.begin(), wb.end());
    return ::v37::sha256d(pre);
}

inline Hash32 window_sum_node(const Hash32& lh, const Work& ls, const Hash32& rh, const Work& rs) {
    std::vector<std::uint8_t> pre;
    pre.reserve(1 + 2 * (kHashBytes + 32));
    pre.push_back(kDomWinNode);
    pre.insert(pre.end(), lh.begin(), lh.end());
    const auto lb = le256(ls);
    pre.insert(pre.end(), lb.begin(), lb.end());
    pre.insert(pre.end(), rh.begin(), rh.end());
    const auto rb = le256(rs);
    pre.insert(pre.end(), rb.begin(), rb.end());
    return ::v37::sha256d(pre);
}

inline Hash32 window_root(const Window& w, Work* sum_out = nullptr) {
    if (w.weight.empty()) {
        if (sum_out) *sum_out = Work{};
        return kZeroHash;
    }
    std::vector<std::pair<Hash32, Work>> level;  // (hash, sum) per node
    level.reserve(w.weight.size());
    for (const auto& [payee, wt] : w.weight) level.emplace_back(window_sum_leaf(payee, wt), wt);
    while (level.size() > 1) {
        std::vector<std::pair<Hash32, Work>> next;
        next.reserve((level.size() + 1) / 2);
        for (std::size_t i = 0; i < level.size(); i += 2) {
            if (i + 1 < level.size())
                next.emplace_back(window_sum_node(level[i].first, level[i].second, level[i + 1].first,
                                                  level[i + 1].second),
                                  level[i].second + level[i + 1].second);
            else
                next.push_back(level[i]);  // promote lone node (hash and sum)
        }
        level.swap(next);
    }
    if (sum_out) *sum_out = level.front().second;
    return level.front().first;
}

}  // namespace c2pool::xmr::pathb
