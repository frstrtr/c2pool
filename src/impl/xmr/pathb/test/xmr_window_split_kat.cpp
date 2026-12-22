// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// xmr_window_split_kat (pathb_window.hpp, C07, C21, K29a): q_i = floor(R w_i / W)
// in U320, largest remainder, ties by payee identity ascending, Sum(vout) == R
// exactly for 1 / 2 / 3,747 / 10,000 payees; the equal-remainder tie goes to the
// lowest identity; with unequal remainders the larger remainder gets the +1
// (R 10, w 1 / 2 -> 3 / 7; R 100, w 1 / 1 / 5 -> 14 / 14 / 72; 40 random
// windows against a u128 reference); fees shared in proportion to work (two R
// values, no key change); the smallest output >= f_spend when N does not bind
// and R >= B. A window no bucket check has seen: no outputs when its weights
// reach W only modulo 2^256, or when W is 0; weights of 2^256 - 1 in sum are
// paid. A bucket whose row carries an owner share without an owner passes its
// check, and its window has no outputs.
// ---------------------------------------------------------------------------
#include <algorithm>
#include <cstdint>
#include <vector>

#include "impl/xmr/pathb/pathb_window.hpp"
#include "pathb_kat_check.hpp"

using namespace pathb_kat;
namespace pb = ::c2pool::xmr::pathb;

// identity with `i` in the last 8 bytes big-endian: memcmp order == numeric order.
static pb::Hash32 id_of(std::uint64_t i) {
    pb::Hash32 h{};
    for (int b = 0; b < 8; ++b) h[31 - b] = static_cast<std::uint8_t>(i >> (8 * b));
    return h;
}

static pb::Window mk_window(std::uint64_t n, std::uint64_t base_w, std::uint64_t jitter) {
    pb::Window w;
    Rng rng(0x5157 + n);
    for (std::uint64_t i = 0; i < n; ++i) {
        const std::uint64_t wt = base_w + (jitter ? rng.below(jitter) : 0);
        w.weight[id_of(i + 1)] = pb::Work(wt);
        w.W += pb::Work(wt);
    }
    return w;
}

static std::uint64_t sum_amounts(const std::vector<pb::SplitOutput>& o) {
    std::uint64_t s = 0;
    for (const auto& x : o) s += x.amount;
    return s;
}

static pb::Work limbs(std::uint64_t l3, std::uint64_t l2, std::uint64_t l1, std::uint64_t l0) {
    pb::Work w;
    w.v = {l0, l1, l2, l3};
    return w;
}

// A window written by hand: the i-th weight to identity i + 1.
static pb::Window by_hand(const std::vector<pb::Work>& weights, const pb::Work& W) {
    pb::Window w;
    for (std::size_t i = 0; i < weights.size(); ++i) w.weight[id_of(i + 1)] = weights[i];
    w.W = W;
    return w;
}

// ---- a window no bucket check has seen ----
static void unchecked_windows() {
    const std::uint64_t top = std::uint64_t{1} << 63, all = ~std::uint64_t{0};
    const std::uint64_t R = 600000000000ull;
    check(pb::split(R, by_hand({limbs(top, 0, 0, 200000), limbs(top, 0, 0, 300000)}, pb::Work(500000))).empty(),
          "weights of 2^255 + 200,000 and 2^255 + 300,000 in a W of 500,000: no outputs");
    check(pb::split(R, by_hand({limbs(all, all, all, all - 99999), pb::Work(600000)}, pb::Work(500000))).empty(),
          "weights of 2^256 - 100,000 and 600,000 in a W of 500,000: no outputs");
    const pb::Work half = limbs(top, 0, 0, 0);  // 2^255
    check(pb::split(R, by_hand({half, half, half}, half)).empty(),
          "three weights equal to a W of 2^255: no outputs");
    // W + 2^256 in all, each weight below W: at R 1 the amounts 1 / 0 / 0 would add up to R
    check(pb::split(1, by_hand({limbs(all, all, all, all - 1), half, limbs(top, 0, 0, 1)},
                               limbs(all, all, all, all)))
                  .empty(),
          "three weights below W, W + 2^256 in sum, R 1: no outputs");
    // both sides of the limit
    const std::vector<pb::SplitOutput> full = pb::split(
            R, by_hand({limbs(top, 0, 0, 200000), limbs(all >> 1, all, all, all - 200000)}, limbs(all, all, all, all)));
    check(full.size() == 2 && full[0].amount == 300000000000ull && full[1].amount == 300000000000ull,
          "weights of 2^256 - 1 in sum: both paid, 300,000,000,000 each");
    check(pb::split(R, by_hand({limbs(top, 0, 0, 200000), limbs(all >> 1, all, all, all - 199999)}, pb::Work{}))
                  .empty(),
          "weights of 2^256 in sum, W 0: no outputs");
    // a quotient beyond 64 bits: a weight of 0 in a W of 0, at the largest R
    check(pb::split(all, by_hand({pb::Work{}}, pb::Work{})).empty(), "one weight of 0, W 0, R 2^64 - 1: no outputs");
}

// ---- a row without an owner that carries an owner share: its bucket adds up, its window does not ----
static void ownerless_share() {
    pb::BucketRow a, b;
    a.miner = id_of(1);
    a.w_miner = pb::Work(100000);
    a.w_owner = pb::Work(40000);
    b.miner = id_of(2);
    b.owner = id_of(9);
    b.w_miner = pb::Work(100000);
    const auto no_split = [&](std::uint64_t owner_share, std::uint64_t B, std::uint64_t f_spend) {
        b.w_owner = pb::Work(owner_share);
        const pb::L1Bucket k =
                pb::seal_bucket(7, {a, b}, pb::Work(240000 + owner_share), 2, pb::kRuledLaneParams.d_min);
        std::vector<pb::WinBin> bins(1);
        bins[0].bin = 7;
        bins[0].sealed = &k;
        const pb::Window w = pb::window(bins, 1, B, f_spend, 3747, pb::Hash32{});
        return pb::bucket_consistent(k) && !w.weight.empty() && w.W == pb::Work(240000 + owner_share)
               && pb::split(600000000000ull, w).empty();
    };
    check(no_split(20000, 1, 0), "an owner share of 40,000 without an owner, no merge-back: no outputs");
    check(no_split(5000, 1000000000000ull, 60000000000ull),
          "an owner share of 40,000 without an owner, the other owner merged back: no outputs");
}

int main() {
    const std::uint64_t R = 734123456789ull;  // base + fees, a mainnet-shaped reward

    // ---- Sum(vout) == R exactly for 1 / 2 / 3,747 / 10,000 payees ----
    for (std::uint64_t n : {std::uint64_t{1}, std::uint64_t{2}, std::uint64_t{3747}, std::uint64_t{10000}}) {
        const pb::Window w = mk_window(n, 1000, 500);
        const auto outs = pb::split(R, w);
        check(outs.size() == n, "one output per window payee");
        check(sum_amounts(outs) == R, "Sum(vout) == R exactly");
        // outputs in identity-ascending order (hf 16 order).
        bool ordered = true;
        for (std::size_t i = 1; i < outs.size(); ++i)
            if (!(outs[i - 1].payee < outs[i].payee)) ordered = false;
        check(ordered, "outputs ordered by identity ascending");
    }

    // ---- largest-remainder tie goes to the lowest identity ----
    {
        pb::Window w;
        for (std::uint64_t i = 0; i < 3; ++i) w.weight[id_of(i + 1)] = pb::Work(1);
        w.W = pb::Work(3);
        const auto outs = pb::split(10, w);  // floor(10/3)=3 each, rem 1 each; +1 to lowest id
        check(sum_amounts(outs) == 10, "equal-remainder: Sum == R");
        check(outs[0].amount == 4 && outs[1].amount == 3 && outs[2].amount == 3,
              "equal remainder -> +1 to the lowest identity");
    }
    {
        // 3,747 equal remainders: R = 3747*5 + 100, every rem == 100, the 100
        // lowest identities get +1.
        pb::Window w;
        for (std::uint64_t i = 0; i < 3747; ++i) w.weight[id_of(i + 1)] = pb::Work(1);
        w.W = pb::Work(3747);
        const std::uint64_t Rt = 3747ull * 5 + 100;
        const auto outs = pb::split(Rt, w);
        check(sum_amounts(outs) == Rt, "3747 equal remainders: Sum == R");
        std::size_t plus = 0, base = 0;
        for (std::size_t i = 0; i < outs.size(); ++i) {
            if (outs[i].amount == 6) ++plus;
            else if (outs[i].amount == 5) ++base;
        }
        check(plus == 100 && base == 3647, "exactly the 100 lowest identities get +1");
        for (std::size_t i = 0; i < 100; ++i) check(outs[i].amount == 6, "lowest-100 got the +1");
    }

    // ---- largest remainder with UNEQUAL remainders: the larger remainder wins,
    // whatever its identity ----
    {
        pb::Window w;
        w.weight[id_of(1)] = pb::Work(1);
        w.weight[id_of(2)] = pb::Work(2);
        w.W = pb::Work(3);
        const auto outs = pb::split(10, w);  // floors 3 (rem 1) and 6 (rem 2), deficit 1
        check(outs.size() == 2 && outs[0].amount == 3 && outs[1].amount == 7,
              "R 10, w 1 / 2: outputs 3 / 7 (the +1 to the larger remainder, identity 2)");
    }
    {
        pb::Window w;
        w.weight[id_of(1)] = pb::Work(1);
        w.weight[id_of(2)] = pb::Work(1);
        w.weight[id_of(3)] = pb::Work(5);
        w.W = pb::Work(7);
        const auto outs = pb::split(100, w);  // floors 14 / 14 / 71, rems 2 / 2 / 3, deficit 1
        check(outs.size() == 3 && outs[0].amount == 14 && outs[1].amount == 14 && outs[2].amount == 72,
              "R 100, w 1 / 1 / 5: outputs 14 / 14 / 72");
    }
    {
        // many payees, random weights and R, against an independent u128 reference:
        // q_i = floor(R w_i / W), deficit to the largest remainders, ties by identity.
        Rng rng(0x4C52);
        bool all_match = true;
        int with_deficit = 0;
        for (int trial = 0; trial < 40 && all_match; ++trial) {
            const std::uint64_t n = 2 + rng.below(600);
            const std::uint64_t Rt = 1 + rng.below(std::uint64_t{1} << 62);
            pb::Window w;
            std::vector<std::uint64_t> wt(n);
            unsigned __int128 W = 0;
            for (std::uint64_t i = 0; i < n; ++i) {
                wt[i] = 1 + rng.below(std::uint64_t{1} << 40);
                w.weight[id_of(i + 1)] = pb::Work(wt[i]);
                W += wt[i];
            }
            w.W = pb::Work(static_cast<std::uint64_t>(W));
            std::vector<std::uint64_t> q(n);
            std::vector<unsigned __int128> rem(n);
            std::uint64_t assigned = 0;
            for (std::uint64_t i = 0; i < n; ++i) {
                const unsigned __int128 p = static_cast<unsigned __int128>(Rt) * wt[i];
                q[i] = static_cast<std::uint64_t>(p / W);
                rem[i] = p % W;
                assigned += q[i];
            }
            std::vector<std::uint64_t> order(n);
            for (std::uint64_t i = 0; i < n; ++i) order[i] = i;
            std::sort(order.begin(), order.end(), [&](std::uint64_t a, std::uint64_t b) {
                return rem[a] != rem[b] ? rem[a] > rem[b] : a < b;
            });
            const std::uint64_t deficit = Rt - assigned;
            if (deficit > 0) ++with_deficit;
            for (std::uint64_t j = 0; j < deficit; ++j) ++q[order[j]];
            const auto outs = pb::split(Rt, w);
            if (outs.size() != n) all_match = false;
            for (std::uint64_t i = 0; all_match && i < n; ++i)
                if (!(outs[i].payee == id_of(i + 1)) || outs[i].amount != q[i]) all_match = false;
        }
        check(all_match && with_deficit >= 30, "40 random windows (2..601 payees) == the u128 largest-remainder reference");
    }

    // ---- fees shared in proportion to work: more fees -> every amount grows, no key ----
    {
        const pb::Window w = mk_window(50, 2000, 1000);
        const auto a = pb::split(100000000ull, w);
        const auto b = pb::split(120000000ull, w);  // same window, +20% fees
        check(sum_amounts(a) == 100000000ull && sum_amounts(b) == 120000000ull, "each Sum == its R");
        bool same_payees = a.size() == b.size();
        for (std::size_t i = 0; same_payees && i < a.size(); ++i)
            if (!(a[i].payee == b[i].payee)) same_payees = false;
        check(same_payees, "fees change amounts, not the payee set / keys");
        bool grew = true;
        for (std::size_t i = 0; i < a.size(); ++i)
            if (b[i].amount < a[i].amount) grew = false;
        check(grew, "more fees -> every amount grows");
    }

    // ---- smallest output >= f_spend when N does not bind and R >= B ----
    {
        const std::uint64_t B = 600000000000ull;
        const std::uint64_t f = 12530000ull;      // f_spend at M 300k, hf16
        const std::uint64_t dmin = 20000;
        // W at the W_max edge: W * f == B * dmin -> W = B*dmin/f.
        const std::uint64_t W = (static_cast<unsigned __int128>(B) * dmin / f);
        pb::Window w;
        // one payee holding the smallest entry dmin, the rest filling to W.
        w.weight[id_of(1)] = pb::Work(dmin);
        w.weight[id_of(2)] = pb::Work(W - dmin);
        w.W = pb::Work(W);
        const auto outs = pb::split(B, w);  // R == B (the normal case R >= B)
        std::uint64_t smallest = ~std::uint64_t{0};
        for (const auto& o : outs) smallest = o.amount < smallest ? o.amount : smallest;
        check(smallest >= f, "smallest output >= f_spend when N does not bind and R >= B");
    }

    unchecked_windows();
    ownerless_share();

    return finish("xmr_window_split_kat");
}
