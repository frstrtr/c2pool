// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// v37_xmr_window_independent_kat (pathb_window.hpp, pathb_emission.hpp; C07,
// C13, C19, C21, C35, C37, C38, K10, K11, K15, K16, K29): the hf 16 payout of
// a second, independent calculation. gen_window_independent.py computes, from
// the canon statements alone, who is paid how much from R for each listed
// window; v37_xmr_window_independent_vectors.hpp holds its output. This test
// feeds every vector to n_rule, window and split and requires each amount to
// agree to the piconero, Sum(vout) == R, one output per payee in identity
// order, and an empty window to be finder-only (R to the receipt payee, which
// the coinbase builder pays).
//
// Every vector runs a second time with its bins sealed: each bucket passes
// bucket_check, and the window of the buckets pays the same listed amounts. A
// vector whose newest bin alone is above W_max or N has no such window: a sealed
// bin is not cut by carrier position. A vector whose N cut falls in an older bin
// pays less there: that bin, sealed, leaves whole, and the window is the one of
// the bins above it. The vector with entry work at the top of
// u64 also has its window_root fixed: the value was computed outside this code
// from the leaf and node byte forms of pathb_window.hpp.
//
// A vector whose entry work or D_net does not fit the C++ input types
// (WinEntry.work u64, DNet u128) is reported as SKIP and counted; it is not a
// pass.
// ---------------------------------------------------------------------------
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "impl/xmr/pathb/pathb_bin_store.hpp"  // seal_from_entries
#include "impl/xmr/pathb/pathb_emission.hpp"
#include "impl/xmr/pathb/pathb_window.hpp"
#include "pathb_kat_check.hpp"
#include "v37_xmr_window_independent_vectors.hpp"

using namespace pathb_kat;
namespace pb = ::c2pool::xmr::pathb;
namespace iv = v37_xmr_window_independent;

// identity with `i` in the last 8 bytes big-endian: memcmp order == numeric
// order, so "ties by payee identity ascending" reads the same on both sides.
static pb::Hash32 id_of(std::uint64_t i) {
    pb::Hash32 h{};
    for (int b = 0; b < 8; ++b) h[31 - b] = static_cast<std::uint8_t>(i >> (8 * b));
    return h;
}

static std::uint64_t num_of(const pb::Hash32& h) {
    std::uint64_t x = 0;
    for (int b = 24; b < 32; ++b) x = (x << 8) | h[b];
    return x;
}

// Lower-case hex -> 256-bit limbs (low first); false when it needs more than
// `max_bits` bits.
static bool hex_limbs(const char* s, std::uint64_t limbs[4], unsigned max_bits) {
    limbs[0] = limbs[1] = limbs[2] = limbs[3] = 0;
    while (*s == '0' && s[1] != '\0') ++s;
    const std::size_t n = std::strlen(s);
    const unsigned d0 = (s[0] >= 'a') ? unsigned(s[0] - 'a' + 10) : unsigned(s[0] - '0');
    unsigned top = 0;
    while ((d0 >> top) != 0) ++top;
    const std::size_t bits = 4 * (n - 1) + top;
    if (bits > max_bits || bits > 256) return false;
    for (std::size_t i = 0; i < n; ++i) {
        const char c = s[n - 1 - i];
        const std::uint64_t d = (c >= 'a') ? std::uint64_t(c - 'a' + 10) : std::uint64_t(c - '0');
        limbs[(4 * i) / 64] |= d << ((4 * i) % 64);
    }
    return true;
}

static bool to_u64(const char* s, std::uint64_t& out) {
    std::uint64_t l[4];
    if (!hex_limbs(s, l, 64)) return false;
    out = l[0];
    return true;
}

static bool to_u128(const char* s, pb::DNet& out) {
    std::uint64_t l[4];
    if (!hex_limbs(s, l, 128)) return false;
    out = (static_cast<pb::DNet>(l[1]) << 64) | l[0];
    return true;
}

// Every entry of these vectors is a share of the chain's own and nobody in them is under the spend floor by payee:
// carried receipts and that floor are xmr_window_spend_floor_kat's (own_units, own_store).
int main() {
    int skipped = 0;
    int compared = 0;
    int older_cuts = 0;  // vectors whose N cut falls in an older bin
    const pb::Hash32 author = id_of(iv::kAuthorIdentity);
    for (const iv::Case& c : iv::kCases) {
        const std::string tag = std::string("[") + c.name + "] ";
        check(c.hf == 16, tag + "hf 16 vector");

        // N(B) (C13, K10): both sides compute it from Z and B.
        const std::uint64_t N = pb::n_rule(c.Z, static_cast<std::uint8_t>(c.hf), c.B);
        check(N == c.n_rule, tag + "N(B) " + std::to_string(N) + " vs independent " + std::to_string(c.n_rule));

        // Bins, newest first, entries in the listed order.
        bool fits = true;
        pb::DNet d_net = 0;
        if (!to_u128(c.D_net, d_net)) fits = false;
        std::vector<pb::WinBin> bins(c.n_bins);
        for (std::uint32_t b = 0; b < c.n_bins; ++b) bins[b].bin = 1000 - b;  // origin bins, newest first
        for (std::size_t i = 0; i < c.n_entries; ++i) {
            const iv::Entry& x = c.entries[i];
            pb::WinEntry e;
            if (!to_u64(x.work, e.work)) fits = false;
            e.miner = id_of(x.miner);
            e.owner = x.p_bp ? id_of(x.owner) : pb::kZeroHash;
            e.p = static_cast<std::uint16_t>(x.p_bp);
            e.give_author_bp = static_cast<std::uint16_t>(x.g_bp);
            if (x.g_bp) check(x.author == iv::kAuthorIdentity, tag + "one author identity");
            e.position = x.q;
            e.id = id_of(x.id);
            bins[x.bin].entries.push_back(e);
        }
        if (!fits) {
            ++skipped;
            std::printf("  SKIP %s: an entry work above 2^64 or D_net above 2^128 does not fit "
                        "WinEntry.work (u64) / DNet (u128)\n", c.name);
            continue;
        }
        ++compared;

        const pb::Window w = pb::window(bins, d_net, c.B, c.f_spend, N, author);
        std::map<std::uint64_t, std::uint64_t> got;
        if (w.empty_finder_only) {
            got[c.receipt_payee] = c.R;  // the coinbase builder's finder-only output (C37)
        } else {
            const std::vector<pb::SplitOutput> outs = pb::split(c.R, w);
            check(outs.size() == w.weight.size(), tag + "one output per window payee");
            std::uint64_t sum = 0;
            std::uint64_t prev = 0;
            bool ordered = true;
            for (std::size_t i = 0; i < outs.size(); ++i) {
                const std::uint64_t id = num_of(outs[i].payee);
                if (i > 0 && !(prev < id)) ordered = false;
                prev = id;
                got[id] = outs[i].amount;
                sum += outs[i].amount;
            }
            check(ordered, tag + "outputs by identity ascending");
            check(sum == c.R, tag + "Sum(vout) == R");
        }

        // Every independent amount, to the piconero.
        check(got.size() == c.n_expect,
              tag + "payee count " + std::to_string(got.size()) + " vs independent " + std::to_string(c.n_expect));
        for (std::size_t i = 0; i < c.n_expect; ++i) {
            const iv::Payout& p = c.expect[i];
            const auto it = got.find(p.payee);
            const std::uint64_t a = it == got.end() ? 0 : it->second;
            check(it != got.end() && a == p.amount,
                  tag + "payee " + std::to_string(p.payee) + ": pathb " +
                          (it == got.end() ? std::string("absent") : std::to_string(a)) + " vs independent " +
                          std::to_string(p.amount));
        }
        for (const auto& [id, a] : got) {
            bool listed = false;
            for (std::size_t i = 0; i < c.n_expect; ++i) listed = listed || c.expect[i].payee == id;
            check(listed, tag + "payee " + std::to_string(id) + " paid " + std::to_string(a) +
                                  " by pathb, absent from the independent vector");
        }
        // The root of the largest entry values, computed outside this code (python, hashlib): five payees ascending with the
        // weights
        //   54     0xf95810624dd2f1aa
        //   55     0xf95810624dd2f1a9
        //   56     0x7fdf3b645a1cac0e
        //   900001 0xccccccccccccccc
        //   900002 0xa3d70a3d70a3d5
        // leaf = sha256d(0x06 | id 32 | weight LE 32), node = sha256d(0x07 | left | its sum LE 32 | right | its sum LE 32),
        // a node without a partner goes up as it is.
        const pb::Hash32 root = pb::window_root(w);
        if (std::strcmp(c.name, "u64_extreme_work") == 0)
            check(hex(root.data(), root.size()) == "940a58cec22d5be12cbff61fbe62f29049883f3458b659d28b1e1deb8b7c7f60",
                  tag + "window_root");

        // The same bins sealed.
        std::vector<pb::L1Bucket> buckets;
        buckets.reserve(bins.size());
        std::vector<pb::WinBin> sealed(bins.size());
        bool passed = true;
        for (std::size_t b = 0; b < bins.size(); ++b) {
            buckets.push_back(pb::seal_from_entries(bins[b].bin, bins[b].entries));
            passed = passed && pb::bucket_check(buckets[b]) == pb::BucketFault::None;
            sealed[b].bin = bins[b].bin;
            sealed[b].sealed = &buckets[b];
        }
        check(passed, tag + "sealed: every bucket passes bucket_check");
        pb::detail_win::PayeeCount newest(author);
        if (!bins.empty()) newest.add_bin(bins[0]);
        const bool newest_cut = std::strcmp(c.stop, "wmax-newest-cut") == 0 || newest.count() > N;
        const pb::WinEval es = pb::window_from(pb::ListedBins{sealed}, d_net, c.B, c.f_spend, N, author);
        check(es.status == (newest_cut ? pb::WinStatus::SealedCut : pb::WinStatus::Ok),
              tag + "sealed: a window unless the newest bin has to be cut");
        if (es.status != pb::WinStatus::Ok) continue;
        const pb::WinEval eo = pb::window_from(pb::ListedBins{bins}, d_net, c.B, c.f_spend, N, author);
        if (eo.n_cut_position && eo.oldest_bin < bins[0].bin) {
            ++older_cuts;
            const std::vector<pb::WinBin> above(bins.begin(),
                                                bins.begin() + static_cast<std::ptrdiff_t>(bins[0].bin - eo.oldest_bin));
            const pb::Window a = pb::window(above, d_net, c.B, c.f_spend, N, author);
            check(es.window.W == a.W && es.window.weight == a.weight && es.window.W < w.W,
                  tag + "sealed: the older bin that does not fit leaves whole, the bins above it stay");
            continue;
        }
        check(es.window.W == w.W && es.window.weight == w.weight && pb::window_root(es.window) == root,
              tag + "sealed: W, the weights and the window_root of the open bins");
        std::map<std::uint64_t, std::uint64_t> listed, paid;
        for (std::size_t i = 0; i < c.n_expect; ++i) listed[c.expect[i].payee] = c.expect[i].amount;
        if (es.window.empty_finder_only)
            paid[c.receipt_payee] = c.R;
        else
            for (const pb::SplitOutput& o : pb::split(c.R, es.window)) paid[num_of(o.payee)] = o.amount;
        check(paid == listed, tag + "sealed: the amounts of the independent vector");
    }
    std::printf("v37_xmr_window_independent_kat: %d vectors compared, %d skipped (not representable)\n", compared,
                skipped);
    check(compared > 0, "at least one vector compared");
    check(older_cuts == 4, "four vectors whose N cut falls in an older bin (" + std::to_string(older_cuts) + ")");
    return finish("v37_xmr_window_independent_kat");
}
