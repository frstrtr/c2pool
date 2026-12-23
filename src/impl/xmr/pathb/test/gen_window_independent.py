#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
#
# This file is part of c2pool and is distributed under the terms of the GNU
# Affero General Public License, version 3 or (at your option) any later
# version. See COPYING in the repository root.
#
# A second, independent calculation of the hf 16 payout split: who is paid
# how much from one block reward R. Written from the statements in
# docs/canon/CANON.yaml alone (C07, C13, C19, C21, C35, C37, C38, K10, K11,
# K15, K16, K29), without reading src/impl/xmr/pathb/. Python 3 standard
# library, integers only (Python int is exact at any width, which covers the
# 256/288/320-bit widths of C35).
#
# Prints a C++ header (v37_xmr_window_independent_vectors.hpp) to stdout:
#     python3 gen_window_independent.py > v37_xmr_window_independent_vectors.hpp
#
# The model, rule by rule (the words in quotes are the canon's):
#
#  Entry weights (C19, K15, K16). One receipt entry has raw work w, owner fee
#  p and donation g, both in basis points. "The owner is credited
#  floor(work x p / 10000) ... and the miner the rest". The canon gives the
#  author no formula; READING (guess G1): author = floor(w x g / 10000), taken
#  the same way, and the miner gets w - owner - author.
#
#  Window (C38, K11). Origin bins are taken whole, newest first, "while raw
#  work < COVERAGE x D_net (COVERAGE = 2) and (W + w_b) x f_spend <= B(A_t) x
#  min(d_min_so_far, d_min(b))", d_min = the smallest raw work of an entry.
#  READING (G2): both conditions are tested before a bin is taken; the first
#  that fails stops the walk, so the last bin taken may carry raw work past
#  2 x D_net. "weight = work(T_origin), no decay": W is the raw work sum.
#  When the newest bin alone fails W_max (C13) its entries are taken in the
#  order q descending, then id ascending, "kept while W_kept x f_spend <=
#  B(A_t) x d_min(kept)"; READING (G3): the first entry that breaks it ends
#  the cut.
#
#  N rule (C13, K10). N(B) = max(1, floor((Z - 2 x OVH) / (2 x OUT))), OVH(16)
#  = 89, OUT(16) = 34 + the varint length of the base reward B. Payees are the
#  identities whose weight after shares is > 0. "the bins are taken newest
#  first while the payees that count stay <= N(B); the first bin that does not
#  fit, when it is open at the tip ..., keeps its entries in the order q
#  descending ..., then id ascending, while the payees stay <= N(B); when it is
#  sealed it leaves whole; every older bin leaves". That is mode 'B' (the
#  default): the oldest bins leave until payees <= N, then the last bin that
#  left comes back cut, entries kept in that order while payees <= N, and the
#  first entry that would break it ends the cut. Every bin of these cases is
#  open, and every entry is a share of the chain's own, so the newest one, which
#  the canon counts first, is the first in that order. Mode 'A' (the rule of
#  n_rule_version 1, named only in a comment where it differs): whole oldest
#  bins leave while payees > N and more than one bin is left; only the one bin
#  left is cut.
#
#  Merge-back (C38, K11). "an owner or author identity whose aggregated window
#  weight w (its own raw entries included) has w x B(A_t) < W x f_spend
#  returns its owner and author shares to the miners of the contributing
#  receipts, W unchanged". READING (G5): one pass, every identity tested on
#  the weights before any share moves; each entry's owner or author share
#  goes to that entry's miner; the identity keeps the weight it has as miner.
#
#  Split (C07, C21, C37, K29). hf 16: "the full reward R split exactly over
#  window(tip, v) by work (floor, largest remainder, ties by payee identity)",
#  one output per payee, no fee output; "an empty window pays R to the
#  receipt payee". amount_i = floor(R x w_i / W); the R - sum leftover units go
#  one each to the payees with the largest remainder (R x w_i) mod W; READING
#  (G6): ties go to the smaller identity first (identities compare as the
#  integers used here). Outputs are listed by identity ascending (C37 hf 16).
#
# Not computed here (inputs, not rules of this file): f_spend (C38, from
# Monero's get_dynamic_base_fee), Z and the long-term median (C41), D_net,
# B(A_t) and R. hf 17 has no amount rule (K29, C37 open item): not covered.

import sys

COVERAGE = 2
BP = 10000
OVH = {16: 89}
OUT_BASE = {16: 34}


def varint_len(x):
    n = 1
    while x >= 0x80:
        x >>= 7
        n += 1
    return n


def n_rule(hf, Z, B):
    out = OUT_BASE[hf] + varint_len(B)
    return max(1, (Z - 2 * OVH[hf]) // (2 * out))


class Entry:
    def __init__(self, eid, q, work, miner, owner=None, p=0, author=None, g=0):
        assert work > 0 and 0 <= p <= BP and 0 <= g <= BP and p + g <= BP
        self.id, self.q, self.work = eid, q, work
        self.miner, self.owner, self.p = miner, owner, p
        self.author, self.g = author, g

    def shares(self):
        """(identity, weight) parts of this entry; G1."""
        ow = self.work * self.p // BP if self.owner is not None else 0
        aw = self.work * self.g // BP if self.author is not None else 0
        return [(self.miner, self.work - ow - aw, 'm'),
                (self.owner, ow, 'o'), (self.author, aw, 'a')]


def weights(entries):
    w = {}
    for e in entries:
        for ident, x, _ in e.shares():
            if x > 0:
                w[ident] = w.get(ident, 0) + x
    return w


def payees(entries):
    return len(weights(entries))


def cut_order(entries):
    return sorted(entries, key=lambda e: (-e.q, e.id))


def take_bins(bins, D_net, f_spend, B):
    """C38 walk over bins (newest first). Returns list of kept bins (each a
    list of entries), newest first, and the reason the walk stopped."""
    kept, W, dmin = [], 0, None
    for i, b in enumerate(bins):
        if W >= COVERAGE * D_net:
            return kept, 'coverage'
        wb = sum(e.work for e in b)
        db = min(e.work for e in b)
        d = db if dmin is None else min(dmin, db)
        if (W + wb) * f_spend <= B * d:
            kept.append(list(b))
            W += wb
            dmin = d
            continue
        if i == 0:  # newest bin alone fails W_max: C13 cut, G3
            cut, Wk, dk = [], 0, None
            for e in cut_order(b):
                d2 = e.work if dk is None else min(dk, e.work)
                if (Wk + e.work) * f_spend <= B * d2:
                    cut.append(e)
                    Wk += e.work
                    dk = d2
                else:
                    break
            return ([cut] if cut else []), 'wmax-newest-cut'
        return kept, 'wmax'
    return kept, 'end'


def n_cut(kept, N, mode='B'):
    """C13 N rule on kept bins (newest first)."""
    def flat(bs):
        return [e for b in bs for e in b]
    bins = [list(b) for b in kept]
    if mode == 'A':
        while payees(flat(bins)) > N and len(bins) > 1:
            bins.pop()
        if payees(flat(bins)) > N:
            out = []
            for e in cut_order(bins[0]):
                if payees(out + [e]) <= N:
                    out.append(e)
                else:
                    break
            bins = [out]
        return flat(bins)
    # mode B
    last = None
    while payees(flat(bins)) > N and bins:
        last = bins.pop()
    if last is None:
        return flat(bins)
    out = flat(bins)
    for e in cut_order(last):
        if payees(out + [e]) <= N:
            out.append(e)
        else:
            break
    return out


def merge_back(entries, f_spend, B):
    """C38 merge-back; G5. Returns {identity: weight}."""
    W = sum(e.work for e in entries)
    agg = weights(entries)
    low = {i for i, w in agg.items() if w * B < W * f_spend}
    out = {}
    for e in entries:
        for ident, x, role in e.shares():
            if x == 0:
                continue
            to = e.miner if (role in 'oa' and ident in low) else ident
            out[to] = out.get(to, 0) + x
    assert sum(out.values()) == W
    return {i: w for i, w in out.items() if w > 0}


def split(R, wts):
    """Largest-remainder split of R by weight; G6. Returns {identity: amount}."""
    W = sum(wts.values())
    amt = {i: R * w // W for i, w in wts.items()}
    rem = {i: R * w % W for i, w in wts.items()}
    left = R - sum(amt.values())
    assert 0 <= left < max(1, len(wts))
    for i in sorted(wts, key=lambda i: (-rem[i], i))[:left]:
        amt[i] += 1
    assert sum(amt.values()) == R
    return amt


def payout(case, n_mode='B'):
    kept, stop = take_bins(case['bins'], case['D_net'], case['f_spend'], case['B'])
    N = n_rule(case['hf'], case['Z'], case['B'])
    entries = n_cut(kept, N, n_mode)
    if not entries:
        return {case['receipt_payee']: case['R']}, stop, N, entries
    wts = merge_back(entries, case['f_spend'], case['B'])
    return split(case['R'], wts), stop, N, entries


# ---------------------------------------------------------------- cases
XMR = 10 ** 12
TAIL = 6 * 10 ** 11          # 0.6 XMR, varint length 6 -> OUT(16) = 40
Z_TAIL = 300000              # K10: N = 3747 here
OWNER, AUTHOR = 900001, 900002   # identities of the node owner and author


def base(**kw):
    c = dict(hf=16, R=TAIL + 12345678, B=TAIL, Z=Z_TAIL, D_net=10 ** 12,
             f_spend=10 ** 8, receipt_payee=1)
    c.update(kw)
    return c


def E(eid, work, miner, q=0, p=0, g=0):
    return Entry(eid, q or eid, work, miner,
                 OWNER if p else None, p, AUTHOR if g else None, g)


def cases():
    cs = []
    cs.append(('empty_window', 'no entry: R to the receipt payee (C37)',
               base(bins=[], receipt_payee=7)))
    cs.append(('one_payee', 'one entry, one payee, no fee',
               base(bins=[[E(1, 5 * 10 ** 9, 11)]])))
    cs.append(('two_payees', 'two payees, unequal work',
               base(bins=[[E(1, 3 * 10 ** 9, 11), E(2, 7 * 10 ** 9 + 1, 12)]])))
    cs.append(('two_payees_odd_R', 'two payees 1:2, R not divisible by 3',
               base(R=10 ** 12 + 1, bins=[[E(1, 10 ** 9, 21), E(2, 2 * 10 ** 9, 22)]])))
    cs.append(('equal_remainders', 'three equal weights, R mod 3 = 2: ties by identity',
               base(R=10 ** 12 + 2, bins=[[E(1, 10 ** 9, 33), E(2, 10 ** 9, 31), E(3, 10 ** 9, 32)]])))
    cs.append(('equal_remainders_7', 'seven equal weights, R mod 7 = 6',
               base(R=7 * 10 ** 11 + 6, bins=[[E(i, 10 ** 9, 100 + (i * 3) % 7) for i in range(1, 8)]])))
    cs.append(('same_miner_two_bins', 'one miner in two bins aggregates to one output',
               base(bins=[[E(3, 4 * 10 ** 9, 41)], [E(2, 10 ** 9, 42), E(1, 2 * 10 ** 9, 41)]])))
    big = 2 ** 250
    cs.append(('very_large_work', 'work near 2^250 (C35 wide products)',
               base(R=2 ** 63 - 25, B=2 ** 43, D_net=2 ** 255, f_spend=1,
                    bins=[[E(1, big + 12345, 51), E(2, big - 99, 52), E(3, 3 * big + 7, 53)]])))
    m = 2 ** 64
    cs.append(('u64_extreme_work', 'entry work at the top of u64, D_net near 2^127, fee and donation',
               base(R=2 ** 63 + 11, D_net=2 ** 127 - 1, f_spend=10 ** 8,
                    bins=[[E(1, m - 1, 54, p=250, g=10), E(2, m - 2, 55, p=250, g=10),
                           E(3, m // 2 + 5, 56, g=10)]])))
    cs.append(('very_small_work', 'work 1, 2, 3',
               base(R=TAIL + 1, D_net=1, f_spend=1,
                    bins=[[E(1, 1, 61), E(2, 2, 62), E(3, 3, 63)]])))
    # window bounds
    cs.append(('coverage_stop', 'third bin not taken: raw work reached 2 x D_net',
               base(D_net=5 * 10 ** 9,
                    bins=[[E(5, 6 * 10 ** 9, 71)], [E(4, 6 * 10 ** 9, 72)], [E(3, 6 * 10 ** 9, 73)]])))
    cs.append(('coverage_just_below', 'raw work 1 below 2 x D_net after two bins: third taken',
               base(D_net=6 * 10 ** 9,
                    bins=[[E(5, 6 * 10 ** 9, 71)], [E(4, 6 * 10 ** 9 - 1, 72)], [E(3, 6 * 10 ** 9, 73)]])))
    # W_max: B*d >= (W+wb)*f. f chosen so the third bin breaks it exactly by one.
    d = 10 ** 9
    f_eq = TAIL * d // (3 * d)          # W = 3d is exactly allowed
    cs.append(('wmax_exact_fit', 'W x f_spend = B x d_min exactly: bin taken',
               base(f_spend=f_eq, D_net=10 ** 15,
                    bins=[[E(3, d, 81)], [E(2, d, 82)], [E(1, d, 83)]])))
    cs.append(('wmax_one_over', 'third bin would put W x f_spend one step over: stops',
               base(f_spend=f_eq + 1, D_net=10 ** 15,
                    bins=[[E(3, d, 81)], [E(2, d, 82)], [E(1, d, 83)]])))
    cs.append(('wmax_small_dmin_bin', 'older bin with a small entry lowers d_min: stops',
               base(f_spend=10 ** 8, D_net=10 ** 15,
                    bins=[[E(3, 10 ** 9, 81)], [E(2, 10 ** 9, 82), E(1, 10 ** 5, 84)]])))
    cs.append(('wmax_newest_cut', 'newest bin alone fails W_max: kept by q desc, id asc',
               base(f_spend=TAIL // 3, D_net=10 ** 15,
                    bins=[[Entry(1, 5, 10 ** 9, 91), Entry(2, 9, 10 ** 9, 92),
                           Entry(3, 9, 10 ** 9, 93), Entry(4, 1, 10 ** 9, 94)]])))
    # N rule
    N = n_rule(16, Z_TAIL, TAIL)
    assert N == 3747
    w = 10 ** 8
    fN = TAIL // (N + 1) // 2

    def many(n, first_id=1):
        return [E(first_id + i, w + i, 100000 + first_id + i) for i in range(n)]
    cs.append(('n_one_more_single_bin', 'N = 3747 at tail emission, N + 1 payees in one bin: cut by q desc keeps N',
               base(f_spend=fN, D_net=10 ** 18, bins=[many(N + 1)])))
    zN3 = 178 + 80 * 3
    cs.append(('n_exactly_fits', 'Z small: N = 3, three payees in one bin: all paid',
               base(Z=zN3, f_spend=10 ** 6, D_net=10 ** 18,
                    bins=[[E(3, 10 ** 9, 213), E(2, 10 ** 9, 212), E(1, 10 ** 9, 211)]])))
    cs.append(('n_one_more_two_bins', 'N = 3: three payees in the newest bin, one more in an older bin',
               base(Z=zN3, f_spend=10 ** 6, D_net=10 ** 18,
                    bins=[[E(5, 10 ** 9, 221), E(4, 10 ** 9, 222), E(3, 10 ** 9, 223)],
                          [E(2, 10 ** 9, 221), E(1, 10 ** 9, 224)]])))
    six = [E(10 + i, 10 ** 9 + i, 240 + i) for i in range(6, 0, -1)]
    older = [E(5, 10 ** 9 + 5, 249)]
    cs.append(('n_fill_one_above', 'N = 5: one payee in the newest bin, six in the next: its newest four stay',
               base(Z=178 + 80 * 5, f_spend=10 ** 6, D_net=10 ** 18,
                    bins=[[Entry(17, 16, 10 ** 9, 250)], six, older])))
    cs.append(('n_fill_one_later', 'N = 5: the same one share later: three of the next bin stay',
               base(Z=178 + 80 * 5, f_spend=10 ** 6, D_net=10 ** 18,
                    bins=[[E(18, 10 ** 9 + 7, 247), Entry(17, 16, 10 ** 9, 250)], six, older])))
    cs.append(('n_fill_same_position', 'N = 3: three entries of one position in the next bin: the two lowest ids stay',
               base(Z=zN3, f_spend=10 ** 6, D_net=10 ** 18,
                    bins=[[E(9, 10 ** 9, 261)], [Entry(3, 8, 10 ** 9 + 3, 263), Entry(1, 8, 10 ** 9 + 1, 264),
                                                Entry(2, 8, 10 ** 9 + 2, 262)]])))
    cs.append(('n_one_more_payee_in_entry', 'N = 3: the fourth payee is an owner share',
               base(Z=zN3, f_spend=10 ** 6, D_net=10 ** 18,
                    bins=[[E(3, 10 ** 9, 231), E(2, 10 ** 9, 232)], [E(1, 10 ** 9, 233, p=100)]])))
    cs.append(('n_Z_one_below', 'Z one below the N = 3 line: N = 2',
               base(Z=zN3 - 1, f_spend=10 ** 6, D_net=10 ** 18,
                    bins=[[E(3, 10 ** 9, 213), E(2, 10 ** 9, 212), E(1, 10 ** 9, 211)]])))
    cs.append(('n_small_Z', 'Z small: N = 3, five payees over three bins',
               base(Z=178 + 80 * 3, f_spend=10 ** 6, D_net=10 ** 18,
                    bins=[[E(5, 10 ** 9, 205), E(4, 10 ** 9, 204)],
                          [E(3, 10 ** 9, 203)], [E(2, 10 ** 9, 202), E(1, 10 ** 9, 201)]])))
    cs.append(('n_Z_tiny_floor_one', 'Z below 2 x OVH: N = max(1, .) = 1',
               base(Z=100, f_spend=10 ** 6, D_net=10 ** 18,
                    bins=[[Entry(1, 2, 10 ** 9, 301), Entry(2, 1, 10 ** 9, 302)]])))
    # owner fee
    for p, nm in ((0, 'owner_fee_0'), (0, 'owner_fee_default_0'),
                  (100, 'owner_fee_1pct'), (BP - 10, 'owner_fee_max_with_default_donation'),
                  (BP, 'owner_fee_10000')):
        g = 10 if p == BP - 10 else 0
        cs.append((nm, 'owner fee p = %d bp, donation %d bp' % (p, g),
                   base(bins=[[E(1, 3 * 10 ** 9 + 7, 401, p=p, g=g), E(2, 10 ** 9 + 3, 402, p=p, g=g)]])))
    cs.append(('owner_fee_floor', 'floor(work x p / 10000) with work not a multiple',
               base(bins=[[E(1, 9999, 411, p=1), E(2, 10001, 412, p=1), E(3, 12345, 413, p=3333)]],
                    f_spend=1, D_net=10 ** 12)))
    cs.append(('owner_is_miner', 'owner identity also mines: one output',
               base(bins=[[Entry(1, 1, 10 ** 9, OWNER, OWNER, 500), Entry(2, 2, 10 ** 9, 421, OWNER, 500)]])))
    # donation
    cs.append(('donation_default', 'author donation 10 bp on every entry',
               base(bins=[[E(1, 5 * 10 ** 11, 501, g=10), E(2, 5 * 10 ** 11 + 9, 502, g=10)]],
                    f_spend=10 ** 3)))
    cs.append(('donation_and_fee', 'owner 250 bp and author 10 bp',
               base(bins=[[E(1, 5 * 10 ** 11, 511, p=250, g=10), E(2, 3 * 10 ** 11, 512, g=10)]],
                    f_spend=10 ** 3)))
    cs.append(('donation_10000', 'give_author_bp = 10000: all to the author',
               base(bins=[[E(1, 10 ** 9, 521, g=BP), E(2, 10 ** 9, 522)]])))
    # merge-back
    cs.append(('merge_back_author', 'author weight below the merge-back line: returned to miners',
               base(f_spend=10 ** 9, bins=[[E(1, 10 ** 9, 601, g=10), E(2, 10 ** 9, 602, g=10)]])))
    cs.append(('merge_back_owner', 'owner weight below the line returns, author above stays',
               base(f_spend=10 ** 9,
                    bins=[[E(1, 10 ** 9, 611, p=1, g=5000), E(2, 2 * 10 ** 9, 612, p=2)]])))
    cs.append(('merge_back_line_exact', 'w x B = W x f_spend exactly: not below, kept',
               base(R=TAIL, f_spend=TAIL // 1000, D_net=10 ** 15,
                    bins=[[E(1, 10 ** 6, 621, p=10), E(2, 10 ** 6, 622, p=10)]])))
    cs.append(('merge_back_line_one_below', 'f_spend one higher: owner returned',
               base(R=TAIL, f_spend=TAIL // 1000 + 1, D_net=10 ** 15,
                    bins=[[E(1, 10 ** 6, 621, p=10), E(2, 10 ** 6, 622, p=10)]])))
    return cs


def hx(x):
    return '"%x"' % x


def emit(out):
    cs = cases()
    w = out.write
    w('// SPDX-License-Identifier: AGPL-3.0-or-later\n')
    w('// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)\n//\n')
    w('// This file is part of c2pool and is distributed under the terms of the GNU\n')
    w('// Affero General Public License, version 3 or (at your option) any later\n')
    w('// version. See COPYING in the repository root.\n//\n')
    w('// GENERATED by gen_window_independent.py; do not edit by hand.\n')
    w('// Independent hf 16 payout vectors from docs/canon/CANON.yaml alone.\n')
    w('// Big integers are lower-case hex strings. Bins are newest first.\n')
    w('// owner identity %d, author identity %d.\n\n' % (OWNER, AUTHOR))
    w('#pragma once\n#include <cstdint>\n#include <cstddef>\n\n')
    w('namespace v37_xmr_window_independent {\n\n')
    w('inline constexpr std::uint32_t kOwnerIdentity = %d;\n' % OWNER)
    w('inline constexpr std::uint32_t kAuthorIdentity = %d;\n\n' % AUTHOR)
    w('struct Entry { std::uint32_t bin; std::uint64_t id; std::uint64_t q; const char* work;\n'
      '               std::uint32_t miner; std::uint32_t owner; std::uint32_t p_bp;\n'
      '               std::uint32_t author; std::uint32_t g_bp; };\n')
    w('struct Payout { std::uint32_t payee; std::uint64_t amount; };\n')
    w('struct Case { const char* name; const char* what; int hf; std::uint64_t R; std::uint64_t B;\n'
      '              std::uint64_t Z; const char* D_net; std::uint64_t f_spend;\n'
      '              std::uint32_t receipt_payee; std::uint32_t n_rule;\n'
      '              const Entry* entries; std::size_t n_entries; std::uint32_t n_bins;\n'
      '              const Payout* expect; std::size_t n_expect; const char* stop; };\n\n')
    names = []
    for name, what, c in cs:
        amt, stop, N, kept = payout(c)
        alt, _, _, _ = payout(c, 'A')
        assert c['R'] < 2 ** 64 and c['B'] < 2 ** 64 and c['f_spend'] < 2 ** 64
        w('// %s: %s. stop=%s, N=%d, payees=%d%s\n' % (
            name, what, stop, N, len(amt),
            '' if alt == amt else '; the N rule of version 1 would differ'))
        w('inline constexpr Entry %s_e[] = {\n' % name)
        if not c['bins']:
            w('    {0, 0, 0, "0", 0, 0, 0, 0, 0},  // placeholder, n_entries = 0\n')
        for bi, b in enumerate(c['bins']):
            for e in b:
                w('    {%d, %d, %d, %s, %d, %d, %d, %d, %d},\n' % (
                    bi, e.id, e.q, hx(e.work), e.miner,
                    e.owner or 0, e.p, e.author or 0, e.g))
        w('};\n')
        w('inline constexpr Payout %s_x[] = {\n' % name)
        for i in sorted(amt):
            w('    {%d, %dULL},\n' % (i, amt[i]))
        w('};\n')
        ne = sum(len(b) for b in c['bins'])
        names.append('    {"%s", "%s", %d, %dULL, %dULL, %dULL, %s, %dULL, %d, %d, %s_e, %d, %d, %s_x, %d, "%s"},\n' % (
            name, what, c['hf'], c['R'], c['B'], c['Z'], hx(c['D_net']), c['f_spend'],
            c['receipt_payee'], N, name, ne, len(c['bins']), name, len(amt), stop))
    w('\ninline constexpr Case kCases[] = {\n')
    for n in names:
        w(n)
    w('};\n\n} // namespace v37_xmr_window_independent\n')


def check_floor_lines(out):
    """Report payees paid below f_spend (C38 'no payee output below f_spend')."""
    for name, _, c in cases():
        amt, _, _, _ = payout(c)
        if c['bins']:
            low = [i for i, a in amt.items() if a < c['f_spend']]
            if low:
                out.write('%s: %d payee(s) below f_spend\n' % (name, len(low)))


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--check-floor':
        check_floor_lines(sys.stdout)
    else:
        emit(sys.stdout)
