// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// v37_xmr_joiner_kat (pathb_join.hpp, pathb_joiner.hpp; C43; S3.1a): the
// joiner J joins a chain built by a full node A and reaches A's lane digest at
// L and L + 200. Sections (argv[1] runs one): span (span_bounds at L'), young,
// buckets (fetch A / B at the at header, at-header claims, re-ask scope),
// afterl (the attempt server's regime, AR seed, forged top, P-50), claims
// (span claims, PRE, Boundary, one variant per id), attempts (ends, re-queue,
// L from the reply, P-51 hold, an unresolved P_r, fake and starved
// candidates), candidates (the bound-work rule, P-52, two states, own switch),
// scope (the fork with A's chain through a held side branch, no body before
// it, A's kept profile, the lost count), d1 (retarget claims), fastpool,
// ratchet (rs_step_at in the joined tree), latejoin (a chain that went past the
// activation position of the joiner's own vote without activating: the end of
// the attempt on either side of that position, the hold, the server of the
// release after it), jc1-jc5 (ruling 53: the claimed
// prefix from x_pre, d below the root a claim, the claimed view at a prefix
// fork, side bins from served buckets, no below-root best; V1-V16, V2b),
// deadspan and forgedlive (ruling 62: a dead receipt in the span; a substituted
// tip that changes a receipt's liveness), claimread (a false claim in a bin
// that the window read and did not keep), weighing and weighvote (two whole
// chains against each other: from their first share, above their last common
// share, else rule (4); a common share below the candidate's tree; the first
// choice of a new node; the two sides of a vote).
// Shards and their gather: pathb_kat_shard.hpp.
// ---------------------------------------------------------------------------
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include "pathb_kat_join.hpp"
#include "pathb_kat_shard.hpp"
using namespace pathb_kat;
namespace pb = ::c2pool::xmr::pathb;
namespace {
const std::uint64_t kJ0 = pb::admit_j0(pb::kRuledLaneParams);
const std::uint64_t kNrt = pb::join_n_rt(pb::kRuledLaneParams);           // 2,160
const std::uint64_t kSpan = pb::join_span(pb::kRuledLaneParams, 0);       // 1,176
constexpr std::uint64_t kP53 = 11;  // the abandon timeout of the KAT (a parameter; P-53's derived value)
double secs(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}
// ---------------------------------------------------------------------------
// span: span_bounds at L' (E-75; E-16 read at L'; the young chain E-69)
// ---------------------------------------------------------------------------
// The heights of a chain whose 1,176 positions before L' = L - N_rt advance v
// Monero heights (12 per height elsewhere).
HOf span_heights(std::uint64_t L, std::uint64_t v) {
    const std::uint64_t lp = L - kNrt, lo = lp - kSpan;
    const std::uint64_t h_lo = kLaneB0 + lo / 12, h_lp = h_lo + v;
    return [=](std::uint64_t x) {
        if (x <= lo) return kLaneB0 + x / 12;
        if (x <= lp) return h_lo + (x - lo) * v / kSpan;
        return h_lp + (x - lp) / 12;
    };
}

// The definitions of E-75, by brute force over a record function.
pb::SpanBounds span_reference(std::uint64_t L, const HOf& H) {
    pb::SpanBounds b;
    const std::uint64_t fr = 98;
    if (L < kNrt || H(L) < fr) return pb::SpanBounds{true, 0, 1, 1};
    std::optional<std::uint64_t> last;
    for (std::uint64_t x = 0; x <= L; ++x)
        if (H(x) <= H(L) - fr) last = x;
    if (!last) return pb::SpanBounds{true, 0, 1, 1};
    const std::uint64_t lp = std::min(L - kNrt, *last);
    std::optional<std::uint64_t> first;
    for (std::uint64_t x = 0; x <= lp && !first; ++x)
        if (H(x) > H(lp) - fr) first = x;
    const std::int64_t x0 = std::min<std::int64_t>(static_cast<std::int64_t>(lp) - 1175, static_cast<std::int64_t>(*first));
    if (x0 <= 0) return pb::SpanBounds{true, 0, 1, 1};
    std::uint64_t x1 = static_cast<std::uint64_t>(x0);
    while (H(x1) < H(static_cast<std::uint64_t>(x0) - 1) + fr) ++x1;
    b.young = false;
    b.l_prime = lp;
    b.x0 = static_cast<std::uint64_t>(x0);
    b.x1 = x1;
    return b;
}

// The P-51 header floor at x0 (ruling 53, E-102) by its definitions: the prefix start x_pre = max(1, min(x0 - N_rt,
// g)), g = the first x with H(x) > H(max(0, x0 - 1 - J_0)) - F - Fresh, with the record below it that fixes it where g
// decides (g <= x0 - N_rt, g >= 2); 0 (position 1 on) where x0 <= N_rt.
std::uint64_t header_floor_ref(std::uint64_t x0, const HOf& hof) {
    if (x0 <= kNrt) return 0;
    const auto H = [&](std::uint64_t x) { return x == 0 ? kLaneB0 : hof(x); };
    const std::uint64_t y = x0 >= 1 + kJ0 ? x0 - 1 - kJ0 : 0;
    const std::int64_t thr = static_cast<std::int64_t>(H(y)) - 98;
    std::uint64_t g = 0;
    while (static_cast<std::int64_t>(H(g)) <= thr) ++g;
    if (g > x0 - kNrt) return x0 - kNrt;
    return g >= 2 ? g - 1 : 1;
}

pb::SpanResult span_of(std::uint64_t L, const HOf& H, std::uint64_t lo = 0) {
    return pb::span_bounds(pb::kRuledLaneParams, L, [&](std::uint64_t x) -> std::optional<std::uint64_t> {
        if (x != 0 && x < lo) return std::nullopt;
        return x == 0 ? kLaneB0 : H(x);
    });
}

bool same(const pb::SpanBounds& a, const pb::SpanBounds& b) {
    return a.young == b.young && a.x0 == b.x0 && a.x1 == b.x1 && (a.young || a.l_prime == b.l_prime);
}

// The expected counters of a join of A's chain at L: bodies whose tip lies at or above x1, and below it.
std::pair<std::uint64_t, std::uint64_t> expected_counts(KatNode& a, std::uint64_t x0, std::uint64_t x1, std::uint64_t L) {
    std::uint64_t full = 0, claims = 0;
    for (std::uint64_t x = x0; x <= L; ++x) {
        const pb::CarrierBodyV3* b = a.bodies.get(at_pos(a, x));
        const std::uint64_t n = 1 + (b ? b->carried.size() : 0);
        (x - 1 >= x1 ? full : claims) += n;
    }
    return {full, claims};
}

void span() {
    // span_bounds against the definitions
    {
        const std::uint64_t L = 4700;
        for (std::uint64_t v : {90, 93, 97, 98, 104}) {
            const HOf hof = span_heights(L, v);
            const pb::SpanResult r = span_of(L, hof);
            const pb::SpanBounds ref = span_reference(L, hof);
            const std::string tag = "span bounds v=" + std::to_string(v);
            check(r.status == pb::SpanStatus::Ok && same(r.bounds, ref), tag + ": span_bounds == the definitions of E-75");
            check(hof(r.bounds.l_prime) - hof(r.bounds.l_prime - kSpan) == v, tag + ": H(L') - H(L' - 1,176) == v");
            check(r.bounds.x1 <= r.bounds.l_prime && r.bounds.l_prime <= L - kNrt, tag + ": x1 <= L' <= L - N_rt");
            check(L - r.bounds.x0 + 1 >= kNrt + kSpan, tag + ": the span holds at least N_rt + 1,176 = 3,336 positions");
            check((v < 98) == (r.bounds.x0 < r.bounds.l_prime - 1175), tag + ": the height bound takes x0 lower iff v < 98");
            // a record function holding less than the span names the position it needs
            const pb::SpanResult part = span_of(L, hof, r.bounds.x0);
            check(part.status == pb::SpanStatus::NeedRecord && part.need == r.bounds.x0 - 1,
                  tag + ": records from x0 only -> the record of x0 - 1 is named");
        }
        // the young chain: no L' (L < N_rt), x0 <= 0 at L' (L' <= 1,175), H(L') - H(0) < 98
        for (std::uint64_t L : {0, 600, 1175, 2159, 3335}) {
            const pb::SpanResult r = span_of(L, h_pos);
            check(r.status == pb::SpanStatus::Ok && r.bounds.young && r.bounds.x0 == 1 && r.bounds.x1 == 1 &&
                          same(r.bounds, span_reference(L, h_pos)),
                  "span bounds L=" + std::to_string(L) + ": the young chain, x0 = x1 = 1");
        }
        {
            const pb::SpanResult r = span_of(3336, h_pos);
            check(r.status == pb::SpanStatus::Ok && !r.bounds.young && r.bounds.x0 == 1 && r.bounds.l_prime == 1176 &&
                          same(r.bounds, span_reference(3336, h_pos)),
                  "span bounds L=3,336: the E-75 formula (no b0) gives x0 = 1 at L' = 1,176");
            // with b0 (ruling 47, E-79): x0 = 1 has no bin sealed before it (lc(H(0)) = 0): the young chain
            const pb::SpanResult y = pb::span_bounds(pb::kRuledLaneParams, 3336, [](std::uint64_t x) -> std::optional<std::uint64_t> {
                return x == 0 ? kLaneB0 : h_pos(x); }, kLaneB0);
            check(y.status == pb::SpanStatus::Ok && y.bounds.young && y.bounds.x0 == 1 && y.bounds.x1 == 1,
                  "span bounds L=3,336 with b0: x0 = 1 is the young chain, x0 = x1 = 1");
        }
        {
            const HOf slow = [](std::uint64_t x) { return kLaneB0 + x / 30; };  // H(L') - H(0) < 98
            const pb::SpanResult r = span_of(5000, slow);
            check(r.status == pb::SpanStatus::Ok && r.bounds.young && same(r.bounds, span_reference(5000, slow)),
                  "span bounds: H(L') - H(0) < F + Fresh -> the young chain");
        }
        {
            // a fast pool: H(L) - H(L - N_rt) < F + Fresh, L' taken by height below L - N_rt
            const std::uint64_t L = 6000;
            const HOf fast = [](std::uint64_t x) { return x <= 3800 ? kLaneB0 + x / 12 : kLaneB0 + 3800 / 12 + (x - 3800) / 24; };
            const pb::SpanResult r = span_of(L, fast);
            check(r.status == pb::SpanStatus::Ok && !r.bounds.young && r.bounds.l_prime < L - kNrt &&
                          same(r.bounds, span_reference(L, fast)),
                  "span bounds, fast pool: L' below L - N_rt by height");
        }
    }
    // end to end: J's lane digest == A's at L and at L + 200 for every v
    const std::uint64_t L = 4700;
    JoinNet net(900);
    for (std::uint64_t v : {90, 93, 97, 98, 104}) {
        const std::string tag = "span v=" + std::to_string(v);
        const auto t0 = std::chrono::steady_clock::now();
        KatNode a(net, kJ0);
        ChainShape shape;
        shape.hof = span_heights(L, v);
        grow(a, L + 200, shape);
        KatServer s(a, 21);
        s.top = L;
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        bool claims_during = true, ever = false;
        j.set_on_step([&](pb::JoinedState&, std::uint64_t) {
            ever = true;
            claims_during = claims_during && j.rests_on_claims();
        });
        j.offer(at_pos(a, L), s);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Completed, tag + ": the honest attempt completes" + (r ? ": " + rep_desc(*r) : ""));
        check(r && r->side_needs == 0, tag + ": no side branch's state taken from the server (side needs " +
                                               std::to_string(r ? r->side_needs : 0) + ")");
        if (!j.adopted()) continue;
        pb::JoinedState& js = *j.adopted();
        const pb::SpanBounds ref = span_reference(L, shape.hof);
        check(js.x0 == ref.x0 && js.x1 == ref.x1 && !js.young, tag + ": the joined span is E-75's");
        check(ever && claims_during && !j.rests_on_claims(),
              tag + ": no template before L + 1 (rests_on_claims through the replay), templates from L + 1");
        const auto [full, claims] = expected_counts(a, js.x0, js.x1, L);
        check(js.full_bodies == full && js.span_claims == claims,
              tag + ": fully verified bodies " + std::to_string(js.full_bodies) + " == " + std::to_string(full) +
                      ", span claims " + std::to_string(js.span_claims) + " == " + std::to_string(claims));
        bool roots = true, wroots = true;
        for (std::uint64_t x = js.x0; x <= L; ++x) {
            const pb::Hash32 id = at_pos(a, x);
            const pb::LaneView jv = js.store->view_at(id), av = a.store.view_at(id);
            roots = roots && jv.ok() && av.ok() && jv.mmr_root() == av.mmr_root();
            if (x >= js.x1) {
                const pb::Hash32 pt = a.prev_of(id);
                const pb::TipWindow jw = pb::evaluate_window_at(*js.store, id, pt, je.mon, 16, net.author_id);
                const pb::TipWindow aw = a.window(id, 16);
                wroots = wroots && jw.ok() && aw.ok() && jw.window_root == aw.window_root;
            }
        }
        check(roots, tag + ": every span mmr_root of J == A's");
        check(wroots, tag + ": window_root of J == A's for every x >= x1");
        check(digest_of(js, at_pos(a, L)) == digest_of(a, at_pos(a, L)), tag + ": J's lane digest == A's at L");
        check(follow(js, a, L, L + 200), tag + ": J admits A's next 200 carriers (a template at L + 1 equal to A's)");
        check(digest_of(js, at_pos(a, L + 200)) == digest_of(a, at_pos(a, L + 200)),
              tag + ": J's lane digest == A's at L + 200");
        std::printf("  %s: %.1f s\n", tag.c_str(), secs(t0));
    }
}

// ---------------------------------------------------------------------------
// young: the young chain (E-69 at L', E-75 (iii)); the empty-store start
// ---------------------------------------------------------------------------
// One attempt of J at A's chain with top L; the report (and J adopted when it completed).
struct OneJoin {
    std::unique_ptr<JoinerEnv> je;
    std::unique_ptr<pb::Joiner> j;
    std::optional<pb::AttemptReport> r;
};
OneJoin join_at(const KatNet& net, KatServer& s, std::uint64_t L) {
    OneJoin o;
    o.je = std::make_unique<JoinerEnv>(net);
    o.j = std::make_unique<pb::Joiner>(o.je->in, kP53);
    s.top = L;
    o.j->offer(s.best_id(), s);
    o.r = o.j->run_next();
    return o;
}

void young() {
    JoinNet net(900);
    KatNode a(net, kJ0);
    grow(a, 3336 + 200);
    KatServer s(a, 31);
    for (std::uint64_t L : {0, 600, 1175, 3335, 3336}) {
        const std::string tag = "young L=" + std::to_string(L);
        OneJoin o = join_at(net, s, L);
        check(o.r && o.r->end == pb::AttemptEnd::Completed && o.r->span.young,
              tag + ": completes as the young chain" + (o.r ? ": " + rep_desc(*o.r) : ""));
        if (!o.j->adopted()) continue;
        pb::JoinedState& js = *o.j->adopted();
        check(js.young && js.x0 == 1 && js.x1 == 1, tag + ": x0 = x1 = 1");
        check(js.span_claims == 0 && js.claimed.empty() && js.store->first_leaf() == 0, tag + ": no claim, no adopted leaf");
        const auto [full, claims] = expected_counts(a, 1, 0, L);
        check(js.full_bodies == full && claims == 0, tag + ": every body of [1, L] checked in full (" +
                                                             std::to_string(js.full_bodies) + ")");
        check(js.ar.rows().empty() && !js.ar.joiner_p0() && a.ar.rows() == js.ar.rows(),
              tag + ": AR is the genesis AR (no rows, no joiner flag), J's == A's");
        check(js.tree->genesis().id == net.pool_id && js.store->b0() == kLaneB0 &&
                      js.tree->genesis().rs == pb::genesis_ratchet_state(net.rules_g),
              tag + ": position 0 and S_0 from the pool identity");
        check(digest_of(js, at_pos(a, L)) == digest_of(a, at_pos(a, L)), tag + ": J's lane digest == A's");
        if (L == 600 || L == 3336) {
            // a receipt whose tip is position 0 with rules_epoch 1: STRIKE on J and on A
            const pb::ReceiptBodyV3 r = body_on(a, a.tree.genesis().id, kLaneB0 + 1, 5, 7777001,
                                                [](pb::ReceiptBodyV3& b) { b.side.rules_epoch = 1; });
            const std::vector<std::uint8_t> bytes = bytes_of(r);
            const pb::AdmitResult ra = pb::admit_receipt(a.env(), bytes, pb::Role::Pending);
            pb::AdmitEnv env = js.env();
            const pb::AdmitResult rj = pb::admit_receipt(env, bytes, pb::Role::Pending);
            check(ra.verdict == pb::AdmitVerdict::Strike && ra.row == pb::RowId::R18 &&
                          rj.verdict == pb::AdmitVerdict::Strike && rj.row == pb::RowId::R18,
                  tag + ": a receipt on position 0 with rules_epoch 1 -> STRIKE on J (" + desc(rj) + ") and on A (" +
                          desc(ra) + ")");
        }
        if (L == 0) {
            check(js.tree->best().id == net.pool_id && js.store->tip_pos() == 0, tag + ": the result is position 0");
            check(follow(js, a, 0, 200) && digest_of(js, at_pos(a, 200)) == digest_of(a, at_pos(a, 200)),
                  tag + ": the empty-store start follows A to 200 with A's digest");
        }
        if (L == 3336)  // x0 = 1 at L' = 1,176 by the formula: the young chain (ruling 47, E-79)
            check(follow(js, a, 3336, 3536) && digest_of(js, at_pos(a, 3536)) == digest_of(a, at_pos(a, 3536)),
                  tag + ": J's digest == A's at L + 200");
    }
    {
        // H(L') - H(0) < F + Fresh: the raw form launched at the Monero tip
        KatNode b(net, kJ0);
        ChainShape slow;
        slow.hof = [](std::uint64_t x) { return kLaneB0 + x / 30; };
        grow(b, 5000, slow);
        KatServer sb(b, 32);
        OneJoin o = join_at(net, sb, 5000);
        check(o.r && o.r->end == pb::AttemptEnd::Completed && o.r->span.young,
              "young H(L') - H(0) < 98: the whole chain in full" + (o.r ? ": " + rep_desc(*o.r) : ""));
        if (o.j->adopted())
            check(digest_of(*o.j->adopted(), at_pos(b, 5000)) == digest_of(b, at_pos(b, 5000)) &&
                          o.j->adopted()->span_claims == 0,
                  "young H(L') - H(0) < 98: J's digest == A's, no claim");
    }
    {
        // empty store: position 0 from the identity, never from a peer. A server whose chain stands on another
        // position 0 is not joined; the honest server is.
        KatNode f(net, kJ0);
        const pb::Hash32 g2 = seq32(0xE1);
        f.tree = pb::CarrierTree(f.P, g2, kLaneB0, f.T, {}, f.RP, net.rules_g);
        f.store = pb::BinStore(f.P, kJ0, g2, kLaneB0);
        ChainShape fs;
        fs.nonce0 = 50000;
        grow(f, 700, fs);
        KatServer sf(f, 33), sh(a, 34);
        sf.top = 600;
        sh.top = 600;
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(sf.best_id(), sf);
        j.offer(sh.best_id(), sh);
        const std::optional<pb::AttemptReport> r1 = j.run_next();
        check(r1 && r1->end != pb::AttemptEnd::Completed && !j.adopted(),
              "empty store: a chain on another position 0 is not joined" + (r1 ? ": " + rep_desc(*r1) : ""));
        std::optional<pb::AttemptReport> r2;
        while (!j.adopted() && (r2 = j.run_next())) {}
        check(j.adopted() && j.adopted()->tree->genesis().id == net.pool_id &&
                      digest_of(*j.adopted(), at_pos(a, 600)) == digest_of(a, at_pos(a, 600)),
              "empty store: J with only b0, G and the identity reaches A's digest");
    }
    // ruling 47 (RULED 47 (a), E-79): the formula gives x0 >= 1 but lc(H(x0 - 1)) = 0 (no bin sealed before x0):
    // the whole chain [1, L] in full, no claim, from the genesis state, no fetch A. At 12 per height, every L in
    // [3,337, 4,487]; L = 4,488 (lc = 1) and 4,600 take the span at L'.
    {
        KatNode c(net, kJ0);
        grow(c, 4487 + 200);
        KatServer sc(c, 41);
        for (std::uint64_t L : {3337, 4000, 4487}) {
            const pb::SpanBounds fm = span_reference(L, h_pos);  // the E-75 formula (without ruling 47): x0 >= 1
            const std::uint64_t lc = pb::bin_leaf_count(h_pos(fm.x0 - 1), kLaneB0, pb::kRuledLaneParams.open_bins);
            OneJoin o = join_at(net, sc, L);
            const std::string tag = "ruling 47 L=" + std::to_string(L);
            check(!fm.young && fm.x0 > 1 && lc == 0, tag + ": the formula gives x0 = " + std::to_string(fm.x0) + " >= 2, lc(H(x0-1)) = 0");
            check(o.r && o.r->end == pb::AttemptEnd::Completed && o.r->span.young,
                  tag + ": the young path (x0 = x1 = 1, the whole chain)" + (o.r ? ": " + rep_desc(*o.r) : ""));
            check(o.j->adopted() && o.j->adopted()->span_claims == 0 && o.j->adopted()->claimed.empty() &&
                          digest_of(*o.j->adopted(), at_pos(c, L)) == digest_of(c, at_pos(c, L)),
                  tag + ": no claim, no adopted leaf, J's digest == A's");
        }
        for (std::uint64_t L : {4488, 4600}) {
            OneJoin o = join_at(net, sc, L);
            check(o.r && o.r->end == pb::AttemptEnd::Completed && !o.r->span.young && o.r->span.x0 > 1,
                  "ruling 47 L=" + std::to_string(L) + ": lc(H(x0-1)) >= 1 -> the span at L'" + (o.r ? ": " + rep_desc(*o.r) : ""));
        }
    }
    // ruling 47's record: a fast phase, 20 positions per height; the formula gives x0 >= 1 with
    // lc(H(x0 - 1)) = 0, so the young path; a server at the default P-51 retention serves it from position 1 by the
    // serving note.
    {
        KatNode d(net, kJ0);
        ChainShape fast;
        fast.hof = [](std::uint64_t x) { return kLaneB0 + x / 20; };
        grow(d, 5620 + 100, fast);
        const std::uint64_t L = 5620;
        const pb::SpanBounds fm = span_reference(L, fast.hof);
        const std::uint64_t lc = pb::bin_leaf_count(fast.hof(fm.x0 - 1), kLaneB0, pb::kRuledLaneParams.open_bins);
        KatServer sd(d, 42);
        sd.retention = true;  // the default P-51 retention: the serving note serves the young path from position 1
        sd.top = L;
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(sd.best_id(), sd);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(!fm.young && fm.x0 > 1 && lc == 0, "ruling 47 fast phase: the formula gives x0 = " + std::to_string(fm.x0) + " >= 2, lc = 0");
        check(r && r->end == pb::AttemptEnd::Completed && r->span.young && j.adopted() &&
                      digest_of(*j.adopted(), at_pos(d, L)) == digest_of(d, at_pos(d, L)),
              "ruling 47 fast phase: the young path completes at a default-retention server " + (r ? ": " + rep_desc(*r) : ""));
    }
    // the serving note of ruling 47's record (P-51): a server keeps everything from position 1 while no bin is sealed
    // at or before its body floor x0(L') - J_0 - 1 (lc(H(x0(L') - J_0 - 1)) = 0), else bodies from x0(L') - J_0 - 1 and
    // headers from the prefix start x_pre(L') with the record that fixes it (ruling 53, E-102). join_serve_floors
    // against that, for every L in [3,400, 7,000] at 12 per height; the
    // note reaches past the young chain (lc(H(x0 - 1)) >= 1: the young path of a side branch whose fork has no sealed
    // bin, E-83).
    {
        const pb::LaneParams& P = pb::kRuledLaneParams;
        const std::uint64_t j0 = pb::journal_j0(P, pb::kSealDepth);
        const auto lc = [&](std::uint64_t H) { return pb::bin_leaf_count(H, kLaneB0, P.open_bins); };
        const auto rec = [](std::uint64_t x) -> std::optional<std::uint64_t> { return x == 0 ? kLaneB0 : h_pos(x); };
        std::uint64_t bad = 0, first_bad = 0, beyond = 0, lo = 0, hi = 0;
        for (std::uint64_t L = 3400; L <= 7000; ++L) {
            const pb::SpanBounds f = span_reference(L, h_pos);  // the E-75 formula (no b0)
            pb::JoinServeFloors want{0, 0};
            if (!f.young && lc(h_pos(f.x0 - 1)) > 0) {  // not the young chain (E-79)
                const std::uint64_t body = f.x0 > j0 + 1 ? f.x0 - j0 - 1 : 0;
                if (lc(*rec(body)) > 0) {
                    want = pb::JoinServeFloors{body, header_floor_ref(f.x0, h_pos)};
                } else {
                    if (beyond++ == 0) lo = L;
                    hi = L;
                }
            }
            const pb::JoinServeFloors got = pb::join_serve_floors(P, L, rec, kLaneB0);
            if (got.bodies != want.bodies || got.headers != want.headers) {
                if (bad++ == 0) first_bad = L;
            }
        }
        check(bad == 0 && beyond > 0,
              "serving note: join_serve_floors keeps everything from position 1 exactly while lc(H(x0(L') - J_0 - 1)) = 0 (" +
                      std::to_string(beyond) + " L past the young chain, L in [" + std::to_string(lo) + ", " +
                      std::to_string(hi) + "]; " + std::to_string(bad) + " L differ, the first " + std::to_string(first_bad) + ")");
    }
}

// ---------------------------------------------------------------------------
// buckets: FC_BUCKETS at a joiner (3.4): at's own header, fetch C none, the
// adopt bound, (peer, at) assemblies, at-header claims, the re-ask scope
// ---------------------------------------------------------------------------
pb::BucketsAnchor anchor_of(KatNode& a, const pb::Hash32& at) {
    const pb::CarrierNode& n = a.node(at);
    const pb::CarrierBodyV3& b = *a.bodies.get(at);
    std::vector<pb::Hash32> ids;
    for (const pb::ReceiptBodyV3& r : b.carried) ids.push_back(pb::receipt_id(r));
    const pb::CarrierNode& par = a.node(n.parent);
    return pb::BucketsAnchor{true, pb::StateAt{a.RP, a.P.r_max, par.pos}, par.H, b.own.side.mmr_root,
                             b.own.side.receipts_root, ids};
}
pb::AtHeader at_header_of(KatNode& a, const pb::Hash32& at) {
    return pb::AtHeader{at, pb::header_digest(pb::header_of(*a.bodies.get(at))).value_or(pb::Hash32{})};
}
std::uint64_t lc_of(std::uint64_t H) { return pb::bin_leaf_count(H, kLaneB0, pb::kRuledLaneParams.open_bins); }

// Re-encodes every frame of a reply after `edit`.
void edit_frames(pb::BucketFrames& out, const std::function<void(pb::BucketsReply&)>& edit) {
    for (std::vector<std::uint8_t>& f : out.frames) {
        pb::BucketsReply r;
        if (pb::decode_buckets(f, 0, r) != pb::BucketsWireError::None) continue;
        edit(r);
        if (std::optional<std::vector<std::uint8_t>> e = pb::encode_buckets(r)) f = std::move(*e);
    }
}

void buckets() {
    JoinNet net(900);
    KatNode a(net, kJ0);
    grow(a, 4810);
    const std::uint64_t F = pb::kRuledLaneParams.open_bins;
    const std::uint64_t fb = KatServer::frame_bytes();
    // the bucket pass of the retired joiner_bucket_pass, on BucketsAssembly
    {
        check(pb::journal_j0(pb::kRuledLaneParams, 0) == 1152 && kSpan == 1176 && kNrt == 2160,
              "J_0 == 1,152; join_span == 1,176; N_rt == 2,160");
        const pb::Hash32 at = at_pos(a, 3000);
        const pb::BucketsAnchor an = anchor_of(a, at);
        const std::uint64_t lc = lc_of(an.tip_record);
        const pb::GetBuckets q{0, at, kLaneB0 + 5, kLaneB0 + 15};
        const std::optional<pb::RatchetStateBytes> sp = pb::encode_ratchet_state(a.node(a.node(at).parent).rs);
        const std::vector<std::vector<std::uint8_t>> frames = pb::serve_buckets(a.store, q, sp, fb, UINT64_MAX / 4);
        pb::BucketsReply rep;
        check(!frames.empty() && pb::decode_buckets(frames[0], 0, rep) == pb::BucketsWireError::None &&
                      rep.leaf_count == lc && pb::peaks_match_root(rep.peaks, rep.leaf_count, an.mmr_root),
              "the at carrier's peaks bag to its mmr_root under leaf_count(tip(at))");
        pb::BucketsAssembly ok(q, kLaneB0, F, fb);
        bool acc = true;
        for (const auto& f : frames) acc = acc && ok.add_frame(1, f, an).verdict == pb::BucketsFrameVerdict::Accepted;
        check(acc && ok.complete() && ok.bins().size() == 11, "every served bucket verifies with its MMR proof");
        const auto refused = [&](const std::function<void(pb::BucketsReply&)>& edit, pb::BucketsFault want) {
            pb::BucketFrames bf{pb::LinkStatus::Served, frames};
            edit_frames(bf, edit);
            pb::BucketsAssembly x(q, kLaneB0, F, fb);
            const pb::FrameOutcome o = x.add_frame(2, bf.frames[0], an);
            return o.verdict == pb::BucketsFrameVerdict::Refused && o.fault == want;
        };
        check(refused([](pb::BucketsReply& r) { r.peaks.front()[0] ^= 1; }, pb::BucketsFault::Peaks), "forged peaks refused");
        check(refused([](pb::BucketsReply& r) { r.entries[4].payload.comp_root_v[0] ^= 1; }, pb::BucketsFault::Proof),
              "a forged bucket (its composition changed) refused by its MMR proof");
        check(refused([](pb::BucketsReply& r) { r.entries[4].path = r.entries[7].path; }, pb::BucketsFault::Proof),
              "a bucket without a matching proof refused");
    }
    // at's own header: fetch A at c_x0 serves leaf_count(tip(c_x0)) = lc(H(x0 - 1)); a bin sealed at x0 is not served there
    {
        const std::uint64_t L = 4607;  // x0 = 1,272 = the first position of a new Monero height
        KatServer s(a, 41);
        std::vector<pb::GetBuckets> reqs;
        std::map<pb::Hash32, std::uint64_t> served_lc;
        s.on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames& out) {
            reqs.push_back(q);
            pb::BucketsReply r;
            if (!out.frames.empty() && pb::decode_buckets(out.frames[0], 0, r) == pb::BucketsWireError::None &&
                !r.entries.empty())
                served_lc.emplace(q.at, r.leaf_count);
        };
        OneJoin o = join_at(net, s, L);
        check(o.r && o.r->end == pb::AttemptEnd::Completed, "at's own header: the join completes" + (o.r ? ": " + rep_desc(*o.r) : ""));
        if (o.j->adopted()) {
            const pb::JoinedState& js = *o.j->adopted();
            const pb::Hash32 cx0 = at_pos(a, js.x0);
            check(a.node(cx0).H > a.node(at_pos(a, js.x0 - 1)).H, "at's own header: a bin seals at x0 (H(x0) > H(x0 - 1))");
            check(served_lc.count(cx0) && served_lc[cx0] == lc_of(a.node(at_pos(a, js.x0 - 1)).H),
                  "at's own header: fetch A at c_x0 serves leaf_count(tip(c_x0)) = lc(H(x0 - 1))");
            const std::uint64_t bin_at_x0 = kLaneB0 + lc_of(a.node(cx0).H) - 1;
            const pb::GetBuckets q{0, cx0, bin_at_x0, bin_at_x0};
            const auto f = pb::serve_buckets(a.store, q, pb::encode_ratchet_state(a.node(at_pos(a, js.x0 - 1)).rs), fb, UINT64_MAX / 4);
            pb::BucketsReply r;
            check(f.size() == 1 && pb::decode_buckets(f[0], 0, r) == pb::BucketsWireError::None && r.entries.empty(),
                  "at's own header: a bin sealed at x0 is not served at c_x0");
        }
    }
    // fetch C none (ruling 44: no bucket fetch at a child of L); the adopt bound
    {
        const std::uint64_t L = 4608;  // H(L) > H(L - 1): bins seal at L
        KatServer s(a, 42);
        std::set<pb::Hash32> ats;
        s.on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames&) { ats.insert(q.at); };
        OneJoin o = join_at(net, s, L);
        check(o.r && o.r->end == pb::AttemptEnd::Completed, "fetch C none: the join completes" + (o.r ? ": " + rep_desc(*o.r) : ""));
        if (o.j->adopted()) {
            pb::JoinedState& js = *o.j->adopted();
            const pb::Hash32 cl = at_pos(a, L), cx0 = at_pos(a, js.x0);
            check(a.node(cl).H > a.node(at_pos(a, L - 1)).H, "fetch C none: bins seal at L");
            bool only = true;
            for (const pb::Hash32& at : ats) only = only && (at == cx0 || at == cl);
            check(only && !ats.empty(), "fetch C none: no FC_GETBUCKETS at a child of L (every at is c_x0 or c_L)");
            const pb::LaneDelta* jd = js.store->delta(cl);
            const pb::LaneDelta* ad = a.store.delta(cl);
            bool same_seal = jd && ad && !jd->sealed.empty() && jd->sealed.size() == ad->sealed.size();
            for (std::size_t i = 0; same_seal && i < jd->sealed.size(); ++i)
                same_seal = jd->sealed[i].leaf == ad->sealed[i].leaf && js.claimed.count(jd->sealed[i].bucket.bin_lo) == 0;
            check(same_seal, "fetch C none: every bin sealed at L is recomputed from J's placements and equals A's");
            check(follow(js, a, L, L + 1) && digest_of(js, at_pos(a, L + 1)) == digest_of(a, at_pos(a, L + 1)),
                  "fetch C none: a child of L admitted with no MissingBucket of the join; J's digest == A's at L + 1");
            // the adopt bound: a bin b <= H(x0 - 1) + Fresh sealed inside the span is the served bucket
            const std::uint64_t hx = a.node(at_pos(a, js.x0 - 1)).H;
            const std::uint64_t b = hx;  // a bin with placements before x0, sealed inside the span
            const pb::LaneView jv = js.store->view_at(cl), av = a.store.view_at(cl);
            const pb::SealedBin* jb = jv.ok() ? jv.bucket(b) : nullptr;
            const pb::SealedBin* ab = av.ok() ? av.bucket(b) : nullptr;
            check(js.claimed.count(b) && jb && ab && jb->leaf == ab->leaf, "adopt bound: bin H(x0 - 1) is the served bucket, A's");
            std::vector<pb::WinEntry> partial;
            for (const pb::Placement* x : jv.live_entries(b, jv.pos())) partial.push_back(pb::win_entry_of(*x));
            check(ab && pb::mmr_leaf_of(pb::seal_from_entries(b, partial)) != ab->leaf,
                  "adopt bound: J's own placements of that bin (no pre-x0 ones) would seal another leaf");
        }
    }
    // (peer, at): outside an attempt, a server abandoned for at -> its late frame DROPs, no strike; the next request
    // for at goes to another peer
    {
        const pb::Hash32 at = at_pos(a, 3000);
        const pb::BucketsAnchor an = anchor_of(a, at);
        KatServer s1(a, 51), s2(a, 52);
        std::vector<std::vector<std::uint8_t>> late;
        std::uint64_t n1 = 0;
        s1.on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames& out) {
            if (n1++ == 0) {  // a prefix: the first bin only
                out.frames = pb::serve_buckets(a.store, pb::GetBuckets{0, q.at, q.bin_lo, q.bin_lo},
                                               pb::encode_ratchet_state(a.node(a.node(q.at).parent).rs), KatServer::frame_bytes(),
                                               UINT64_MAX / 4);
            } else {  // then nothing in time; its frame arrives late
                late = out.frames;
                out.frames.clear();
                out.status = pb::LinkStatus::NoReply;
            }
        };
        pb::JoinBuckets jb(kLaneB0, F, fb, 0);
        std::optional<std::uint64_t> by;
        const pb::BucketsFetch f = jb.fetch_any({&s1, &s2}, an, at_header_of(a, at), kLaneB0 + 5, kLaneB0 + 15, kP53, &by);
        check(f.end == pb::BucketsEnd::Complete && by && *by == 52 && s2.bucket_requests == 1,
              "(peer, at): the abandoned server's range is asked at another peer, which completes it");
        bool dropped = !late.empty();
        for (const auto& fr : late) {
            const pb::FrameOutcome o = jb.late_frame(51, at, fr, an);
            dropped = dropped && o.verdict == pb::BucketsFrameVerdict::Drop && o.strike == 0;
        }
        check(dropped, "(peer, at): the abandoned server's late frame for at -> DROP, no strike");
    }
    // at-header claims: a proof, a leaf_count or an S_parent against the claimed at header -> alarm, the
    // attempt ends, 0 tokens; a frame that does not decode -> 1 strike
    {
        const std::uint64_t L = 4600;
        KatServer fp(a, 61), fl(a, 62), fs(a, 63), fw(a, 64), h(a, 65);
        for (KatServer* x : {&fp, &fl, &fs, &fw, &h}) x->top = L;
        const pb::Hash32 cx0 = at_pos(a, 1265);  // x0 at L = 4,600
        const auto on_x0 = [&](const std::function<void(pb::BucketsReply&)>& e) {
            return [=](const pb::GetBuckets& q, pb::BucketFrames& out) {
                if (q.at == cx0) edit_frames(out, e);
            };
        };
        fp.on_buckets = on_x0([](pb::BucketsReply& r) {
            if (!r.entries.empty() && !r.entries[0].path.empty()) r.entries[0].path[0][0] ^= 1;
        });
        fl.on_buckets = on_x0([](pb::BucketsReply& r) {
            // another leaf_count with the same popcount (the frame still decodes)
            const std::uint64_t lc = r.leaf_count;
            const std::uint64_t low = lc & (~lc + 1);
            if ((lc & (low << 1)) == 0) r.leaf_count = lc - low + (low << 1);
        });
        fs.on_buckets = on_x0([](pb::BucketsReply& r) { r.s_parent[2] ^= 1; });
        fw.on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames& out) {
            if (q.at == cx0 && !out.frames.empty()) out.frames[0].resize(out.frames[0].size() - 3);
        };
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        for (KatServer* x : {&fp, &fl, &fs, &fw, &h}) j.offer(x->best_id(), *x);
        std::map<std::uint64_t, pb::AttemptReport> reps;
        for (int i = 0; i < 8 && !j.adopted(); ++i)
            if (std::optional<pb::AttemptReport> r = j.run_next()) reps.emplace(r->server, std::move(*r));
        for (std::uint64_t sv : {61, 62, 63}) {
            const auto it = reps.find(sv);
            check(it != reps.end() && it->second.end == pb::AttemptEnd::Alarm && it->second.strike == 0 &&
                          j.queue().excluded(sv),
                  "at-header claims: server " + std::to_string(sv) + " -> alarm, the attempt ends, 0 tokens, excluded" +
                          (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        }
        const auto w = reps.find(64);
        check(w != reps.end() && w->second.strike == 1 && w->second.end != pb::AttemptEnd::Completed,
              "at-header claims: a frame that does not decode -> 1 strike" + (w != reps.end() ? ": " + rep_desc(w->second) : ""));
        check(j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == digest_of(a, at_pos(a, L)),
              "at-header claims: J reaches A's digest from the honest server");
    }
    // fetch A whose only S folds with c_x0's receipts_root but is not takeable: a server whose chain stands on a
    // constructed S at position 0 (no node takes one at join adoption or store load) with a kept or a remembered level
    // above 1, held to x0 - 1 (no window end before it). The answer is that of an S that does not fold: the alarm on the
    // claimed at header ends the attempt, no strike, the server out of this join's queue
    for (const bool remembered : {false, true}) {
        const std::uint64_t L = 4600;
        KatNode b(net, kJ0);
        pb::RatchetState s0 = pb::genesis_ratchet_state(net.rules_g);
        if (remembered)
            s0.remembered.back() = pb::kLevelNextButOne;
        else
            s0.levels.back() = pb::kLevelNextButOne;
        b.tree = pb::CarrierTree::joined(b.P, net.pool_id, 0, kLaneB0, s0, b.T, {}, b.RP);
        grow(b, L);
        KatServer sb(b, 66);
        OneJoin o = join_at(net, sb, L);
        const bool kept = o.r && !o.r->span.young && o.r->span.x0 > 1
                          && b.node(at_pos(b, o.r->span.x0 - 1)).rs.levels == s0.levels
                          && b.node(at_pos(b, o.r->span.x0 - 1)).rs.remembered == s0.remembered;
        check(kept && o.r->end == pb::AttemptEnd::Alarm && o.r->what == "a bucket reply against a claimed at header"
                      && o.r->strike == 0 && pb::attempt_excludes(o.r->end) && o.j->queue().excluded(sb.id) && !o.j->adopted(),
              std::string("fetch A: an S that folds but has a ") + (remembered ? "remembered " : "") +
                      "level above 1 is refused as one that does not fold: the alarm ends the attempt, no strike" +
                      (o.r ? ": " + rep_desc(*o.r) : ""));
    }
    // the re-ask scope (3.4): the claimed leaves whose at header (id and digest) is not a bound carrier of the
    // heavier chain, and those a claim-leaf mismatch entered; each at a carrier of that chain whose leaf_count
    // covers the bin; a seal below the journal base -> the joiner path
    {
        const pb::Hash32 cl{seq32(0xC1)}, cl_variant_digest{seq32(0xC7)}, kept{seq32(0xC2)};
        std::map<std::uint64_t, pb::AtHeader> claimed{{kLaneB0 + 10, {cl, seq32(0xD1)}},
                                                      {kLaneB0 + 11, {cl, seq32(0xD1)}},
                                                      {kLaneB0 + 40, {kept, seq32(0xD2)}},
                                                      {kLaneB0 + 41, {kept, seq32(0xD2)}},
                                                      {kLaneB0 + 12, {cl, cl_variant_digest}}};
        // the heavier chain has bound `kept` (digest D2) and cl with ANOTHER digest (D1 is a variant of cl)
        const std::vector<pb::AtHeader> bound{{kept, seq32(0xD2)}, {cl, cl_variant_digest}};
        // carriers of the heavier chain by position, with leaf_count(tip(at))
        const std::vector<std::pair<pb::Hash32, std::uint64_t>> heavier{{seq32(0xA1), 11}, {seq32(0xA2), 12}, {seq32(0xA3), 60}};
        const std::vector<pb::JoinBuckets::Reask> r = pb::JoinBuckets::reask_scope(claimed, bound, {kLaneB0 + 41}, heavier, kLaneB0);
        std::map<std::uint64_t, pb::Hash32> got;
        for (const auto& x : r) got[x.bin] = x.at;
        check(got.size() == 3 && got.count(kLaneB0 + 10) && got.count(kLaneB0 + 11) && got.count(kLaneB0 + 41) &&
                      !got.count(kLaneB0 + 40) && !got.count(kLaneB0 + 12),
              "re-ask scope: the leaves at a c_L variant not bound on the heavier chain and the mismatched one, only");
        check(got[kLaneB0 + 10] == seq32(0xA1) && got[kLaneB0 + 11] == seq32(0xA2) && got[kLaneB0 + 41] == seq32(0xA3),
              "re-ask scope: each asked at the first carrier whose leaf_count covers its bin");
        check(!pb::reask_replay(5000, 4000).joiner_path && pb::reask_replay(5000, 4000).from == 4999 &&
                      pb::reask_replay(3000, 4000).joiner_path,
              "re-ask: replay from the bin's seal; a seal below the journal base -> the joiner path");
    }
}

// ---------------------------------------------------------------------------
// afterl: the joined node after L and the attempt's regime during the replay:
// the AR seed, the attempt server's copies during the replay, every peer's copy
// after L, the forged top (E-72), the P-50 budget
// ---------------------------------------------------------------------------
// A forged tip on `tip` at A whose committed mmr_root differs from the honest one in the leaf of bin `bin`
// (its coinbase canonical over the forged side_data).
pb::CarrierBodyV3 forged_top(KatNode& a, const pb::Hash32& tip, std::uint64_t bin, std::uint64_t nonce) {
    const pb::LaneView v = a.store.view_at(tip);
    const std::uint64_t lc = v.leaf_count();
    pb::BinMmr m;
    for (std::uint64_t i = 0; i < lc; ++i) {
        pb::Hash32 leaf = a.store.best_mmr().leaf(i).value_or(pb::Hash32{});
        if (i == bin - kLaneB0) leaf[0] ^= 0x5a;
        m.append(leaf);
    }
    const pb::Hash32 root = m.root();
    const std::uint64_t h = a.node(tip).h;
    return carrier_on(a, tip, h, {}, 3, nonce, {}, [&](pb::ReceiptBodyV3& r) { r.side.mmr_root = root; });
}

void afterl() {
    JoinNet net(900);
    KatNode a(net, kJ0);
    grow(a, 4810);
    const std::uint64_t L = 4600;
    const std::uint64_t kB = 81;  // a peer relaying to J
    // the attempt's regime during the replay: copies from another peer are DEFERred (CopyDeferred, 0 tokens)
    KatServer s(a, 71);
    s.top = L;
    JoinerEnv je(net);
    pb::Joiner j(je.in, kP53);
    bool b_frame = false, b_receipt = false, b_checked = false;
    std::uint64_t deferred_alarms = 0;
    j.set_on_step([&](pb::JoinedState& st, std::uint64_t x) {
        if (b_checked || st.young || x + 1 > st.x1 || (x + 1) % 3 != 0) return;
        b_checked = true;
        // B relays the next span carrier with its carried body's payee substituted (the tip below x1: #12 a claim)
        pb::CarrierBodyV3 c = *a.bodies.get(at_pos(a, x + 1));
        if (c.carried.empty()) return;
        c.carried[0].side.payee = net.ids[20];
        c.carried[0].payee = net.refs[20];
        const std::vector<std::uint8_t> f = frame_of(c);
        pb::AdmitEnv env = st.env();
        const std::size_t al0 = st.alarm.count();
        const pb::AdmitResult r = pb::admit_frame_from(env, kB, f, pb::CarrierRole::Frame);
        b_frame = r.verdict == pb::AdmitVerdict::Defer && r.missing == pb::Missing::CopyDeferred && r.strike == 0;
        if (r.verdict == pb::AdmitVerdict::AdmitCarrier)  // a node places what it admits
            (void)pb::place_admitted(*st.tree, *st.store, st.ar, st.bodies, r, &st.alarm);
        // an honest receipt at a span tip relayed by B
        const pb::ReceiptBodyV3 rb = body_on(a, at_pos(a, x), a.node(at_pos(a, x)).h, 9, 8100000 + x);
        const pb::AdmitResult rr = pb::admit_receipt_from(env, kB, bytes_of(rb));
        b_receipt = rr.verdict == pb::AdmitVerdict::Defer && rr.missing == pb::Missing::CopyDeferred && rr.strike == 0;
        deferred_alarms = st.alarm.count() - al0;
    });
    j.offer(s.best_id(), s);
    const std::optional<pb::AttemptReport> r = j.run_next();
    check(r && r->end == pb::AttemptEnd::Completed, "afterl: the join completes" + (r ? ": " + rep_desc(*r) : ""));
    check(b_checked && b_frame && deferred_alarms == 0,
          "attempt server: B's copy of a span frame (a substituted payee in a carried body below x1) -> CopyDeferred, 0 tokens");
    check(b_receipt, "attempt server: an honest receipt at a span tip relayed by B during the replay -> DEFER, 0 tokens");
    if (!j.adopted()) return;
    pb::JoinedState& js = *j.adopted();
    check(digest_of(js, at_pos(a, L)) == digest_of(a, at_pos(a, L)), "attempt server: J places the server's copy: J's digest == A's at L");
    // the AR seed: rows == [(e, x0 - 1, rules)]; a restore below x0 - 1 refused, AR unchanged
    {
        const pb::RatchetState& s0 = a.node(at_pos(a, js.x0 - 1)).rs;
        const std::vector<pb::ActivationRow> want{pb::ActivationRow{s0.epoch_cur, js.x0 - 1, s0.rules_cur}};
        check(js.ar.rows() == want && js.ar.joiner_p0() == js.x0, "AR seed: AR rows == [(e, x0 - 1, rules)], p0 = x0");
        pb::ActivationRecord copy = js.ar;
        check(copy.rewind(js.x0 - 2) == pb::ArRewind::BelowJoinerSeed && copy.rows() == want,
              "AR seed: a restore below x0 - 1 refused, AR unchanged");
    }
    // after L every peer's copy is judged as at a full node
    check(follow(js, a, L, L + 1, kB) && js.tree->find(at_pos(a, L + 1)) != nullptr,
          "after L: an honest frame relayed by B is judged and placed");
    // the forged top: a #13 mismatch into which an adopted leaf enters -> alarm + DEFER at J, no token; A BANs it
    {
        check(!js.claimed.empty(), "forged top: J holds leaves adopted from fetch B");
        const std::uint64_t bin = js.claimed.begin()->first;
        const pb::CarrierBodyV3 lstar = forged_top(a, at_pos(a, L + 1), bin, 9100001);
        const std::vector<std::uint8_t> f = frame_of(lstar);
        pb::AdmitEnv env = js.env();
        const pb::AdmitResult rj = pb::admit_frame_from(env, kB, f, pb::CarrierRole::Frame);
        const pb::AdmitResult ra = pb::admit_carrier(a.env(), f, pb::CarrierRole::Frame);
        check(rj.verdict == pb::AdmitVerdict::Defer && rj.missing == pb::Missing::ClaimAlarm && rj.alarm && rj.strike == 0,
              "forged top: J's #13 at L* -> local alarm + DEFER, no token, no BAN (" + desc(rj) + ")");
        check(ra.verdict == pb::AdmitVerdict::Ban && ra.row == pb::RowId::R10, "forged top: A, a full node, BANs it (" + desc(ra) + ")");
        check(follow(js, a, L + 1, L + 2) && js.tree->find(at_pos(a, L + 2)) != nullptr, "forged top: the honest child is placed");
    }
    // P-50: 18 claim-leaf alarms at once from one peer -> 18 DEFERs, 0 tokens, the peer disconnected at the 18th; a peer
    // with one per T stays connected
    {
        pb::ClaimAlarmBudget budget(js.inputs().p);
        const std::uint64_t T = js.inputs().p.carrier_interval_s;
        const std::uint64_t bin = js.claimed.begin()->first;
        std::uint64_t alarms = 0, tokens = 0, cut_at = 0;
        for (std::uint64_t k = 1; k <= 18; ++k) {
            const pb::CarrierBodyV3 c = forged_top(a, at_pos(a, L + 2), bin, 9200000 + k);
            pb::AdmitEnv env = js.env();
            const pb::AdmitResult x = pb::admit_frame_from(env, 91, frame_of(c), pb::CarrierRole::Frame);
            alarms += x.missing == pb::Missing::ClaimAlarm ? 1 : 0;
            tokens += x.strike;
            if (!budget.charge(91, 1000, true) && cut_at == 0) cut_at = k;
        }
        check(alarms == 18 && tokens == 0 && cut_at == 18,
              "P-50: 18 frames at once -> 18 alarms and DEFERs, 0 tokens, the peer disconnected at the 18th (cut at " +
                      std::to_string(cut_at) + ")");
        bool connected = true;
        for (std::uint64_t k = 1; k <= 40; ++k) {
            const pb::CarrierBodyV3 c = forged_top(a, at_pos(a, L + 2), bin, 9300000 + k);
            pb::AdmitEnv env = js.env();
            (void)pb::admit_frame_from(env, 92, frame_of(c), pb::CarrierRole::Frame);
            connected = connected && budget.charge(92, 2000 + k * T, true);
        }
        check(connected, "P-50: a peer relaying one such frame per T stays connected");
        check(follow(js, a, L + 2, L + 200) && digest_of(js, at_pos(a, L + 200)) == digest_of(a, at_pos(a, L + 200)),
              "P-50: J reaches A's digest at L + 200");
    }
}

// ---------------------------------------------------------------------------
// claims: span claims (ruling 42), the PRE (ruling 43), the span's d (E-76) at
// the joiner; ended attempts; Boundary / Closure in the replay; one variant
// per id and attempt; every mmr_root of the span
// ---------------------------------------------------------------------------
// A chain for joins at L = 4,600 (x0 = 1,265, x1 = 2,436) with races: side carrier s on 2,426 (carrying one
// receipt) and a carrier at 2,441 carrying a receipt on s; side carrier s2 on 1,266 (for a deep-tip carrier at
// 2,420); a carrier at 1,270 carrying a receipt whose P_r is a Monero side block.
struct RaceChain {
    pb::Hash32 s{}, s2{};
    std::uint64_t c_s = 2441;     // carries a receipt on s
    std::uint64_t c_deep = 2420;  // a span carrier whose forged copy carries a receipt on s2 (J_0 + 1 below its parent)
    std::uint64_t c_alt = 1270;   // carries a receipt whose P_r is on the Monero side branch
    pb::Hash32 alt_pr{};
    std::unique_ptr<KatNode> b;   // an adversary: A's chain to 2,419, then a carrier carrying a receipt on s2 at
                                  // 2,420 (placed without admission: every node DEFERs it) and its own chain on it
    pb::Hash32 deep{};            // that carrier
};
RaceChain grow_race(KatNode& a) {
    RaceChain rc;
    ChainShape sh;
    grow(a, 1263, sh);
    {
        // P-11 at x0 - 1 = 1,264: a carrier carrying a receipt of bin H(x0 - 1) + Fresh + 2 (its tip a side carrier
        // two heights above its parent) is refused by A, so no placement before x0 lies above H(x0 - 1) + Fresh
        const pb::Hash32 p = at_pos(a, 1261);
        const pb::CarrierBodyV3 s3 = carrier_on(a, p, a.node(p).h + 2, {}, 6, 3300010);
        const Admitted as3 = admit_place(a, s3);
        const pb::Hash32 s3id = pb::receipt_id(s3.own);
        const pb::ReceiptBodyV3 r3 = body_on(a, s3id, a.node(s3id).h + 2, 7, 3300011);
        const pb::Hash32 tip = at_pos(a, 1263);
        const pb::CarrierBodyV3 c = carrier_on(a, tip, h_pos(1264), {r3}, 1264 % 4, 3300012);
        const Admitted ac = admit_place(a, c);
        check(as3.placed && !ac.placed && ac.r.verdict == pb::AdmitVerdict::Strike && ac.r.row == pb::RowId::R21,
              "race chain: a receipt above h(c) + Fresh carried at x0 - 1 is refused by A (P-11): " + desc(ac.r));
        if (!ac.placed) grow(a, 1, sh);
    }
    grow(a, rc.c_alt - 1 - 1264, sh);
    {
        const pb::Hash32 tip = at_pos(a, rc.c_alt - 1);
        const std::uint64_t hr = a.node(tip).h;
        rc.alt_pr = block_id(kAltTag, hr - 1);
        const pb::ReceiptBodyV3 r = body_on(a, tip, hr, 6, 3300001, [&](pb::ReceiptBodyV3& b) { b.blob.prev_id = rc.alt_pr; });
        const pb::CarrierBodyV3 c = carrier_on(a, tip, h_pos(rc.c_alt), {r}, rc.c_alt % 4, 1 + rc.c_alt);
        check(admit_place(a, c).placed, "race chain: the carrier with a side-block P_r placed");
    }
    grow(a, 1300 - rc.c_alt, sh);
    {
        const pb::Hash32 f = at_pos(a, 1266);
        const pb::CarrierBodyV3 c = carrier_on(a, f, h_pos(1267), {}, 5, 3300002);
        const Admitted ad = admit_place(a, c);
        rc.s2 = pb::receipt_id(c.own);
        check(ad.placed && a.store.best_at(1267) != rc.s2, "race chain: s2 placed on a side branch at 1,267");
    }
    grow(a, rc.c_deep - 1 - 1300, sh);
    {
        rc.b = std::make_unique<KatNode>(a);
        KatNode& b = *rc.b;
        const pb::Hash32 tip = at_pos(b, rc.c_deep - 1);
        const pb::ReceiptBodyV3 r2 = body_on(b, rc.s2, b.node(rc.s2).h + 1, 9, 3300006);
        const pb::CarrierBodyV3 c = carrier_on(b, tip, h_pos(rc.c_deep), {r2}, rc.c_deep % 4, 3300007);
        rc.deep = pb::receipt_id(c.own);
        const pb::WriteResult w = place_direct(b, c);
        check(w.outcome == pb::WriteOutcome::Extended, "race chain: the adversary's deep-tip carrier placed (scaffold)");
        ChainShape bs;
        bs.nonce0 = 70000;
        grow(b, 4610 - rc.c_deep, bs);
    }
    grow(a, 2426 - (rc.c_deep - 1), sh);
    grow(a, rc.c_s - 1 - 2426, sh);
    {
        const pb::Hash32 p = at_pos(a, 2426);
        const pb::ReceiptBodyV3 r = body_on(a, p, h_pos(2427), 7, 3300003);
        const pb::CarrierBodyV3 c = carrier_on(a, p, h_pos(2427), {r}, 5, 3300004);
        const Admitted ad = admit_place(a, c);
        rc.s = pb::receipt_id(c.own);
        check(ad.placed && a.store.best_at(2427) != rc.s, "race chain: s placed on a side branch at 2,427");
    }
    {
        const pb::Hash32 tip = at_pos(a, rc.c_s - 1);
        const pb::ReceiptBodyV3 r = body_on(a, rc.s, a.node(rc.s).h, 8, 3300005);
        const pb::CarrierBodyV3 c = carrier_on(a, tip, h_pos(rc.c_s), {r}, rc.c_s % 4, 1 + rc.c_s);
        check(admit_place(a, c).placed, "race chain: the carrier at 2,441 carrying a receipt on s placed");
    }
    grow(a, 4810 - rc.c_s, sh);
    return rc;
}

// A header and a body edited alike (the id, its blob, unchanged).
void edit_carrier(KatServer& s, const pb::Hash32& id, const std::function<void(pb::CarrierBodyV3&)>& edit) {
    const auto prev_h = s.on_headers;
    const auto prev_b = s.on_bodies;
    s.on_headers = [=](const pb::Hash32& stop, pb::ChainHeaders& out) {
        if (prev_h) prev_h(stop, out);
        for (pb::CarrierHeader& h : out.headers)
            if (pb::receipt_id(h.own) == id) {
                pb::CarrierBodyV3 c;
                c.own = h.own;
                c.carried.resize(h.n_carried);
                edit(c);
                h.own = c.own;
                h.n_carried = static_cast<std::uint8_t>(c.carried.size());
            }
    };
    s.on_bodies = [=](const std::vector<pb::Hash32>& ids, pb::CarrierFrames& out) {
        if (prev_b) prev_b(ids, out);
        for (pb::CarrierBodyV3& c : out.bodies)
            if (pb::receipt_id(c.own) == id) edit(c);
    };
}

// Runs J over the servers in order until it adopts (at most `rounds` attempts); the reports by server.
std::map<std::uint64_t, pb::AttemptReport> run_until(pb::Joiner& j, int rounds = 8) {
    std::map<std::uint64_t, pb::AttemptReport> reps;
    for (int i = 0; i < rounds && !j.adopted(); ++i)
        if (std::optional<pb::AttemptReport> r = j.run_next()) reps.insert_or_assign(r->server, std::move(*r));
    return reps;
}

// ruling 47 (RULED 47, E-84): the retarget-prefix headers [x0 - N_rt, x0 - 1] are claimed nodes of the joined tree, so
// a receipt carried by a span carrier whose tip lies on the carrier's own chain below x0 - 1 (a lost race at x0 - 1,
// or a late receipt) is walked and placed as a full node does, and the join completes (ruling 47, E-84).
void lost_race(const JoinNet& net) {
    const std::uint64_t L = 4700;
    KatNode a(net, kJ0);
    const pb::SpanResult sr = pb::span_bounds(pb::kRuledLaneParams, L, [](std::uint64_t x) -> std::optional<std::uint64_t> {
        return x == 0 ? kLaneB0 : h_pos(x); }, kLaneB0);
    const std::uint64_t x0 = sr.bounds.x0;  // 1,365 at 12 per height
    grow(a, x0 - 1);
    for (std::uint64_t k : {1, 5, 600, 1100}) {  // the share lost the race at x0 - 1 (tip x0 - 1 - k); late receipts
        const pb::Hash32 tip = at_pos(a, x0 - 1 - k);
        const std::uint64_t hr = std::min(h_pos(x0), a.node(tip).h + 1);  // fresh on its own tip, its bin open at x0
        const pb::ReceiptBodyV3 r = body_on(a, tip, hr, 7, 990000 + k);
        const pb::CarrierBodyV3 c = carrier_on(a, at_pos(a, x0 - 1), h_pos(x0), {r}, x0 % 4, 880000 + k);
        check(x0 - 1 - k >= a.node(at_pos(a, x0 - 1)).pos - kJ0, "lost race: the tip is within J_0 of the carrier");
        if (k == 1) {  // the control (tip x0 - 1, the root) and the lost-race tip x0 - 2 are placed by A
            check(admit_place(a, c).placed, "lost race: A places the carrier at x0 (its receipt's tip at x0 - 1 - k)");
            break;
        }
    }
    // one chain: the carrier at x0 carries the losing share whose tip is x0 - 2 (a PRE position, below the root)
    grow(a, L + 200 - a.store.tip_pos());
    for (std::uint64_t k : {2, 6, 601, 1101}) {
        KatNode b(net, kJ0);
        grow(b, x0 - 1);
        const pb::Hash32 tip = at_pos(b, x0 - 1 - k);
        const std::uint64_t hr = std::min(h_pos(x0), b.node(tip).h + 1);
        const pb::ReceiptBodyV3 r = body_on(b, tip, hr, 7, 970000 + k);
        const pb::CarrierBodyV3 c = carrier_on(b, at_pos(b, x0 - 1), h_pos(x0), {r}, x0 % 4, 860000 + k);
        check(admit_place(b, c).placed, "lost race k=" + std::to_string(k) + ": A places the carrier at x0");
        grow(b, L + 200 - b.store.tip_pos());
        const pb::Hash32 dL = digest_of(b, at_pos(b, L));
        KatServer s(b, 125 + static_cast<std::uint64_t>(k));
        OneJoin o = join_at(net, s, L);
        check(o.r && o.r->end == pb::AttemptEnd::Completed && o.j->adopted() &&
                      digest_of(*o.j->adopted(), at_pos(b, L)) == dL,
              "lost race k=" + std::to_string(k) + ": J places the receipt (tip x0 - 1 - k on the carrier's own chain) "
              "and completes" + (o.r ? ": " + rep_desc(*o.r) : ""));
    }
}

// ruling 47 (RULED 47, E-83): a receipt carried by a span carrier whose tip lies on a SIDE branch forking at a PRE
// node below x0 - 1 is judged with S(f), fetched from the attempt's server by FC_GETBUCKETS at the first side carrier.
// A forged variant of the side carrier served first -> the S(f) fold against the forged receipts_root mismatches: a
// local alarm + DEFER, no token, the attempt ends, the server excluded. The honest server: S(f) asked at the side
// carrier, the fold matches (no alarm, no token); lc(H(f)) > 0, so no young mark (the young path only at lc = 0,
// ruling 51); the honest attempt completes and J reaches A's digest at L (ruling 53: d below the root a claim, the
// claimed view at f).
void span_claims_iii(const JoinNet& net) {
    KatNode a(net, 6000);  // the server keeps side views deep enough to serve S(f) (P-51)
    const std::uint64_t L = 4600, x0 = 1265;
    grow(a, x0);
    const pb::Hash32 root = at_pos(a, x0 - 1), fork = at_pos(a, x0 - 3);
    const pb::CarrierBodyV3 s = carrier_on(a, fork, a.node(fork).h, {}, 5, 3400001);  // h(s) = h(fork): no new bin
    const pb::Hash32 sid = pb::receipt_id(s.own);
    const Admitted as = admit_place(a, s);
    const pb::ReceiptBodyV3 r = body_on(a, sid, a.node(sid).h, 7, 3400002);
    const pb::CarrierBodyV3 c = carrier_on(a, at_pos(a, x0), h_pos(x0 + 1), {r}, (x0 + 1) % 4, 3400003);
    const Admitted ac = admit_place(a, c);
    grow(a, 4810 - (x0 + 1));
    const pb::CarrierNode* sn = a.tree.find(sid);
    const std::uint64_t lcf = pb::bin_leaf_count(a.node(fork).H, kLaneB0, pb::kRuledLaneParams.open_bins);
    check(as.placed && ac.placed && sn != nullptr && a.store.best_at(sn->pos) != sid && a.node(fork).pos + 1 < x0 - 1 &&
                  a.node(at_pos(a, x0)).pos - a.node(fork).pos <= kJ0 && a.store.best_at(x0 + 1) == pb::receipt_id(c.own) &&
                  lcf > 0,
          "span claims (iii): A places c, whose receipt's tip lies on a side branch forking at x0 - 3 (within J_0), "
          "lc(H(f)) = " + std::to_string(lcf));
    const pb::Hash32 dL = digest_of(a, at_pos(a, L));
    {
        // (forged) a server serves a variant of s whose receipts_root is built on the root (not on S(f)): the S(f)
        // fold the joiner fetches at the side carrier mismatches it -> a ruling-42 claim mismatch
        const pb::CarrierBodyV3 on_root = carrier_on(a, root, a.node(sid).h, {}, 5, 3400004);
        pb::CarrierHeader forged = pb::header_of(s);
        forged.own.side = on_root.own.side;
        forged.own.side.tip = fork;  // keep the parent link at the fork, but the receipts_root is built on the root
        check(pb::receipt_id(forged.own) == sid && !(forged.own.side == s.own.side),
              "span claims (iii) forged: the variant keeps s's id and its fork link, but a receipts_root built on the root");
        KatServer f(a, 118), h(a, 119);
        f.top = L;
        h.top = L;
        f.on_headers = [&](const pb::Hash32&, pb::ChainHeaders& out) {
            for (pb::CarrierHeader& hh : out.headers)
                if (pb::receipt_id(hh.own) == sid) hh = forged;
        };
        std::set<pb::Hash32> h_ats;  // the at headers of the honest server's FC_GETBUCKETS
        h.on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames&) { h_ats.insert(q.at); };
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        j.offer(h.best_id(), h);
        std::vector<pb::AttemptReport> reps;
        for (int i = 0; i < 3 && !j.adopted(); ++i)
            if (std::optional<pb::AttemptReport> rr = j.run_next()) reps.push_back(std::move(*rr));
        check(!reps.empty() && reps[0].server == 118 && reps[0].end == pb::AttemptEnd::Alarm && reps[0].strike == 0 &&
                      reps[0].alarms > 0 && j.queue().excluded(118),
              "span claims (iii) forged: the S(f) fetch at the side carrier, its fold against the forged receipts_root "
              "-> a ruling-42 alarm + DEFER, 0 tokens, the server excluded" +
                      (reps.empty() ? std::string() : ": " + rep_desc(reps[0])));
        const pb::AttemptReport* hr = nullptr;
        for (const pb::AttemptReport& x : reps)
            if (x.server == 119 && hr == nullptr) hr = &x;
        check(hr != nullptr && h_ats.count(sid) != 0 && hr->end != pb::AttemptEnd::Alarm && hr->alarms == 0 &&
                      hr->strike == 0 && !hr->force_young &&
                      (j.adopted() == nullptr || digest_of(*j.adopted(), at_pos(a, L)) == dL),
              "span claims (iii) honest: S(f) asked at the side carrier and its fold matches (no alarm, no token); no "
              "young mark at lc(H(f)) > 0; J holds no state other than A's" +
                      (hr != nullptr ? ": " + rep_desc(*hr) : std::string()));
        check(hr != nullptr && hr->end == pb::AttemptEnd::Completed && j.adopted() &&
                      digest_of(*j.adopted(), at_pos(a, L)) == dL,
              "span claims (iii) honest: the attempt completes; J's digest == A's");
        check(hr != nullptr && hr->side_needs >= 1,
              "span claims (iii) honest: the report counts the side branch's state taken from the server (side needs " +
                      std::to_string(hr != nullptr ? hr->side_needs : 0) + ")");
    }
}

// The same shape with the side carrier s carrying one receipt (its n_carried = 1): the S(f) fold runs over s's carried
// list, so the joiner takes s's body set before it folds. The honest server: no alarm, no token; J holds no state
// other than A's; the honest attempt completes and J reaches A's digest at L (ruling 53).
void span_claims_iii_carried(const JoinNet& net) {
    KatNode a(net, 6000);
    const std::uint64_t L = 4600, x0 = 1265;
    grow(a, x0);
    const pb::Hash32 fork = at_pos(a, x0 - 3), below = at_pos(a, x0 - 4);
    const pb::ReceiptBodyV3 rs = body_on(a, below, a.node(below).h, 3, 3420011);  // carried by s (its tip below the fork)
    const pb::CarrierBodyV3 s = carrier_on(a, fork, a.node(fork).h, {rs}, 5, 3420001);
    const pb::Hash32 sid = pb::receipt_id(s.own);
    const Admitted as = admit_place(a, s);
    const pb::ReceiptBodyV3 r = body_on(a, sid, a.node(sid).h, 7, 3420002);
    const pb::CarrierBodyV3 c = carrier_on(a, at_pos(a, x0), h_pos(x0 + 1), {r}, (x0 + 1) % 4, 3420003);
    const Admitted ac = admit_place(a, c);
    grow(a, 4810 - (x0 + 1));
    const pb::CarrierNode* sn = a.tree.find(sid);
    check(as.placed && ac.placed && sn != nullptr && a.store.best_at(sn->pos) != sid && s.carried.size() == 1 &&
                  a.store.best_at(x0 + 1) == pb::receipt_id(c.own),
          "span claims (iii) carried: A places s (carrying one receipt) on a side branch forking at x0 - 3, and c");
    const pb::Hash32 dL = digest_of(a, at_pos(a, L));
    KatServer h(a, 120);
    h.top = L;
    std::set<pb::Hash32> h_ats;
    h.on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames&) { h_ats.insert(q.at); };
    JoinerEnv je(net);
    pb::Joiner j(je.in, kP53);
    j.offer(h.best_id(), h);
    const std::optional<pb::AttemptReport> hr = j.run_next();
    check(hr && h_ats.count(sid) != 0 && hr->end != pb::AttemptEnd::Alarm && hr->alarms == 0 && hr->strike == 0 &&
                  !hr->force_young && (j.adopted() == nullptr || digest_of(*j.adopted(), at_pos(a, L)) == dL),
          "span claims (iii) carried: the S(f) fold over s's carried list matches at the honest server (no alarm, no "
          "token, no young mark); J holds no state other than A's" + (hr ? ": " + rep_desc(*hr) : std::string()));
    check(hr && hr->end == pb::AttemptEnd::Completed && j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL,
          "span claims (iii) carried: the attempt completes; J's digest == A's");
}

// ruling 47 at lc(tip(at)) = 0 (RULED 47, E-83): a side branch whose first carrier forks at f with lc(H(f)) = 0 (no bin
// sealed at or before f), while lc(H(x0 - 1)) >= 1: the S(f) fetch finds no bin, so the attempt ends with no alarm, no
// token and no exclusion, and the pair's next attempt runs the young path at the same server and completes; J's
// digest == A's. Served by a server at P-51's default (its serving note keeps everything from position 1 while
// lc(H(x0(L') - J_0 - 1)) = 0) and by an archival one.
void span_fold_lc0(const JoinNet& net) {
    const std::uint64_t L = 4535;
    KatNode a(net, 6000);
    const pb::SpanResult sr = pb::span_bounds(pb::kRuledLaneParams, L, [](std::uint64_t x) -> std::optional<std::uint64_t> {
        return x == 0 ? kLaneB0 : h_pos(x); }, kLaneB0);
    const std::uint64_t x0 = sr.bounds.x0;  // ~1,200 at 12 per height (lc(H(x0 - 1)) >= 1)
    check(!sr.bounds.young && x0 > 1152, "span fold lc0: x0 = " + std::to_string(x0) + " (lc(H(x0-1)) >= 1)");
    grow(a, x0 + 1);
    const std::uint64_t ff = 200;  // the fork: lc(H(200)) = 0, within J_0 of the carrier at x0 + 1
    const pb::Hash32 fork = at_pos(a, ff);
    const pb::CarrierBodyV3 s = carrier_on(a, fork, a.node(fork).h, {}, 5, 3410001);  // h(s) = h(fork)
    const pb::Hash32 sid = pb::receipt_id(s.own);
    const Admitted as = admit_place(a, s);
    const pb::ReceiptBodyV3 r = body_on(a, sid, a.node(sid).h, 7, 3410002);
    const pb::CarrierBodyV3 c = carrier_on(a, at_pos(a, x0 + 1), h_pos(x0 + 2), {r}, (x0 + 2) % 4, 3410003);
    const Admitted ac = admit_place(a, c);
    grow(a, 4810 - a.store.tip_pos());
    const std::uint64_t lcf = pb::bin_leaf_count(a.node(fork).H, kLaneB0, pb::kRuledLaneParams.open_bins);
    check(as.placed && ac.placed && lcf == 0 && a.node(at_pos(a, x0 + 1)).pos - ff <= kJ0,
          "span fold lc0: A places c; the side branch forks at f = 200, lc(H(f)) = 0, within J_0");
    const pb::Hash32 dL = digest_of(a, at_pos(a, L));
    for (const bool retention : {true, false}) {
        const std::string tag = std::string("span fold lc0 (") + (retention ? "P-51 default" : "archival") + ")";
        const std::uint64_t peer = retention ? 126 : 127;
        KatServer s0(a, peer);
        s0.top = L;
        s0.retention = retention;
        if (retention) {
            const pb::JoinServeFloors fl = s0.floors_now();
            check(fl.bodies == 0 && fl.headers == 0,
                  tag + ": lc(H(x0(L') - J_0 - 1)) = 0, so the server keeps everything from position 1 (floors " +
                          std::to_string(fl.bodies) + ", " + std::to_string(fl.headers) + ")");
        }
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(s0.best_id(), s0);
        const std::optional<pb::AttemptReport> r1 = j.run_next();
        check(r1 && r1->end == pb::AttemptEnd::NotServed && r1->force_young && r1->strike == 0 && r1->alarms == 0 &&
                      !j.queue().excluded(peer),
              tag + ": the first attempt ends NotServed (no alarm, no token, no exclusion), the pair marked young" +
                      (r1 ? ": " + rep_desc(*r1) : ""));
        check(r1 && r1->side_needs >= 1, tag + ": the report counts the side branch it needed (side needs " +
                                                 std::to_string(r1 ? r1->side_needs : 0) + ")");
        check(j.queue().size() == 1 && j.queue().pairs().front().young,
              tag + ": the pair is re-queued with the young mark (the next attempt runs the young path)");
        const std::optional<pb::AttemptReport> r2 = j.run_next();
        check(r2 && r2->end == pb::AttemptEnd::Completed && r2->server == peer && r2->span.young && j.adopted() &&
                      digest_of(*j.adopted(), at_pos(a, L)) == dL,
              tag + ": the pair's next attempt runs the young path at the same server and completes; J's digest == A's" +
                      (r2 ? ": " + rep_desc(*r2) : ""));
        check(j.adopted() && j.adopted()->young && j.adopted()->span_claims == 0 && j.adopted()->claimed.empty(),
              tag + ": the young result holds no claim");
    }
}

void claims() {
    JoinNet net(900);
    KatNode a(net, kJ0);
    const RaceChain rc = grow_race(a);
    const std::uint64_t L = 4600, x0 = 1265, x1 = 2436;
    const pb::Hash32 dL = digest_of(a, at_pos(a, L));
    const auto honest = [&](std::uint64_t id) {
        auto s = std::make_unique<KatServer>(a, id);
        s->top = L;
        return s;
    };
    // (honest) the race chain joins, s placed as a claim, the side-block P_r fetched as at a full node
    {
        auto h = honest(100);
        JoinerEnv je(net);
        je.hidden.insert(rc.alt_pr);
        pb::Joiner j(je.in, kP53);
        j.offer(h->best_id(), *h);
        const auto reps = run_until(j);
        const auto it = reps.find(100);
        check(it != reps.end() && it->second.end == pb::AttemptEnd::Completed && it->second.span.x0 == x0 &&
                      it->second.span.x1 == x1,
              "claims: the race chain joins" + (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        check(j.adopted() && j.adopted()->tree->find(rc.s) != nullptr && digest_of(*j.adopted(), at_pos(a, L)) == dL,
              "claims: the side carrier s below x1 placed (a claim); J's digest == A's");
        check(je.ctx_fetches >= 1 && !j.queue().excluded(100),
              "forged Boundary (peer-served data): a span receipt's P_r on a Monero side block is fetched as at a full "
              "node, the attempt completes, its server not excluded");
    }
    // span claims (i): one span carrier's blob with substituted side_data (a carried receipt omitted, receipts_root
    // refolded): alarm at the first mismatching computed row, 0 tokens, the span from the next server
    {
        const std::uint64_t x = 2001;  // carries a receipt (x % 3 == 0 is 2001? 2001 = 3 x 667)
        const pb::Hash32 cx = at_pos(a, x);
        auto f = honest(101), h = honest(102);
        const pb::RatchetState s_prev = a.node(at_pos(a, x - 1)).rs;
        edit_carrier(*f, cx, [&](pb::CarrierBodyV3& c) {
            c.carried.clear();
            c.own.side.receipts_root = pb::carrier_receipts_root_over(std::vector<pb::Hash32>{}, s_prev);
        });
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f->best_id(), *f);
        j.offer(h->best_id(), *h);
        const auto reps = run_until(j);
        const auto it = reps.find(101);
        check(!a.bodies.get(cx)->carried.empty() && it != reps.end() && it->second.end == pb::AttemptEnd::Alarm &&
                      it->second.strike == 0 && it->second.at == x + 1 && j.queue().excluded(101),
              "span claims (i): alarm + DEFER at the first mismatching computed row (the fold at x + 1), 0 tokens, no BAN" +
                      (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        check(j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL, "span claims (i): J reaches A's digest from the next server");
    }
    // span claims (ii): a substituted mmr_root on c_L with fetch B's buckets proved against it (a forged leaf):
    // alarm inside the replay, 0 tokens; A's digest from the next server
    {
        auto f = honest(103), h = honest(104);
        const pb::Hash32 cl = at_pos(a, L);
        const std::uint64_t lc = lc_of(a.node(at_pos(a, L - 1)).H);
        const std::uint64_t bad_bin = a.node(at_pos(a, x0 - 1)).H;  // a fetch-B bin
        const pb::LaneView v = a.store.view_at(cl);
        const pb::SealedBin* hb = v.bucket(bad_bin);
        auto forged_sb = std::make_shared<pb::SealedBin>(*hb);
        {
            std::vector<pb::WinEntry> es;
            for (const pb::BucketRow& row : hb->bucket.rows) {
                pb::WinEntry e;
                e.miner = row.miner;
                e.work = 2 * pb::kRuledLaneParams.d_min;
                es.push_back(e);
            }
            forged_sb->bucket = pb::seal_from_entries(bad_bin, es);
            forged_sb->leaf = pb::mmr_leaf_of(forged_sb->bucket);
        }
        auto fm = std::make_shared<pb::BinMmr>();
        for (std::uint64_t i = 0; i < lc; ++i)
            fm->append(i == bad_bin - kLaneB0 ? forged_sb->leaf : a.store.best_mmr().leaf(i).value());
        const pb::Hash32 forged_root = fm->root();
        edit_carrier(*f, cl, [=](pb::CarrierBodyV3& c) { c.own.side.mmr_root = forged_root; });
        f->on_buckets = [&, fm, forged_sb, cl, lc, bad_bin](const pb::GetBuckets& q, pb::BucketFrames& out) {
            if (q.at != cl) return;
            pb::BucketServeSource src;
            src.b0 = kLaneB0;
            src.leaf_count = lc;
            src.mmr = fm.get();
            src.bucket = [&, forged_sb, bad_bin](std::uint64_t bin) -> const pb::SealedBin* {
                return bin == bad_bin ? forged_sb.get() : a.store.view_at(cl).bucket(bin);
            };
            src.s_parent = pb::encode_ratchet_state(a.node(at_pos(a, L - 1)).rs);
            out.frames = pb::serve_buckets_from(src, q, KatServer::frame_bytes(), UINT64_MAX / 4);
        };
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f->best_id(), *f);
        j.offer(h->best_id(), *h);
        const auto reps = run_until(j);
        const auto it = reps.find(103);
        check(it != reps.end() && it->second.end == pb::AttemptEnd::Alarm && it->second.strike == 0 && it->second.at > x0 &&
                      it->second.at <= x1 + 1 && j.queue().excluded(103),
              "span claims (ii): a forged leaf of fetch B -> alarm inside the replay at the first root that covers it "
              "(at or before x1 + 1), 0 tokens" + (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        check(j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL, "span claims (ii): J reaches A's digest from the next server");
    }
    // every mmr_root of the span: a substituted mmr_root at x0 + 1 (its #13 not run by the pipeline below x1)
    {
        auto f = honest(105), h = honest(106);
        edit_carrier(*f, at_pos(a, x0 + 1), [](pb::CarrierBodyV3& c) { c.own.side.mmr_root[0] ^= 1; });
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f->best_id(), *f);
        j.offer(h->best_id(), *h);
        const auto reps = run_until(j);
        const auto it = reps.find(105);
        check(it != reps.end() && it->second.end == pb::AttemptEnd::Alarm && it->second.at == x0 + 1 && it->second.strike == 0,
              "every span mmr_root: a wrong mmr_root at x0 + 1 -> alarm there" + (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        check(j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL, "every span mmr_root: J joins from the next server");
    }
    // ended attempt (it leaves nothing): attempt 1 from a forging server ends on an alarm; attempt 2 over the same tip ids joins
    {
        auto f = honest(107), h = honest(108);
        edit_carrier(*f, at_pos(a, x1 - 2), [&](pb::CarrierBodyV3& c) {
            c.own.side.payee = net.ids[21];
            c.own.payee = net.refs[21];
        });
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f->best_id(), *f);
        j.offer(h->best_id(), *h);
        const auto reps = run_until(j);
        const auto it = reps.find(107);
        check(it != reps.end() && it->second.end == pb::AttemptEnd::Alarm && it->second.at == x1 + 1,
              "ended attempt: a substituted payee below x1 -> alarm at the first computed #9" +
                      (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        const auto it2 = reps.find(108);
        check(it2 != reps.end() && it2->second.end == pb::AttemptEnd::Completed && j.adopted() &&
                      digest_of(*j.adopted(), at_pos(a, L)) == dL,
              "ended attempt: attempt 2 over the same tip ids reaches A's digest (nothing of attempt 1 kept)" +
                      (it2 != reps.end() ? ": " + rep_desc(it2->second) : ""));
    }
    // the PRE (RULED 43; E-75 (ii)): work moved between two PRE entries changes d_at at a computed position inside
    // the replay: alarm, 0 tokens, the next server; no template during the replay
    {
        auto f = honest(109), h = honest(110);
        const std::uint64_t delta = 18000;
        edit_carrier(*f, at_pos(a, x0 - 2), [&](pb::CarrierBodyV3& c) { c.own.side.t_origin -= delta; });
        edit_carrier(*f, at_pos(a, x0 - 1), [&](pb::CarrierBodyV3& c) { c.own.side.t_origin += delta; });
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        bool claims_during = true;
        j.set_on_step([&](pb::JoinedState&, std::uint64_t) { claims_during = claims_during && j.rests_on_claims(); });
        j.offer(f->best_id(), *f);
        j.offer(h->best_id(), *h);
        const auto reps = run_until(j);
        const auto it = reps.find(109);
        check(it != reps.end() && it->second.end == pb::AttemptEnd::Alarm && it->second.row == pb::RowId::R9 &&
                      it->second.at == x0 + kNrt - 1 && it->second.at > x1 + 1 && it->second.at < L && it->second.strike == 0,
              "PRE: a PRE shift -> alarm at the computed S1.3 #8 at x0 + N_rt - 1 (inside the replay, after the first "
              "computed #9), 0 tokens" + (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        check(claims_during, "PRE: no template during the first replay (rests_on_claims)");
        check(j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL, "PRE: J reaches A's digest from the next server");
    }
    // boundary in span: an adversarial chain whose span carrier carries a receipt forked J_0 + 1 below its parent
    // -> J DEFERs it as A does
    {
        KatNode& b = *rc.b;
        KatServer f(b, 111);
        f.top = L;
        auto h = honest(112);
        const pb::AdmitResult ra = pb::admit_carrier(b.env(), frame_of(*b.bodies.get(rc.deep)), pb::CarrierRole::Closure);
        check(ra.verdict == pb::AdmitVerdict::Defer && ra.missing == pb::Missing::Boundary,
              "boundary in span: a full node DEFERs the carrier (Boundary): " + desc(ra));
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        j.offer(h->best_id(), *h);
        const auto reps = run_until(j);
        const auto it = reps.find(111);
        check(it != reps.end() && it->second.end == pb::AttemptEnd::Unplaceable && it->second.at == rc.c_deep &&
                      it->second.missing == pb::Missing::Boundary && it->second.alarms == 0,
              "boundary in span: J DEFERs it as A does (Boundary), nothing to fetch: the attempt ends, no alarm" +
                      (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        check(j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL, "boundary in span: J joins from the next server");
    }
    // forged Boundary in the replay: the attempt's server serves s with its parent link J_0 + 1 below the
    // parent of the span carrier that carries a receipt on s -> unplaceable, the attempt ends (no alarm, 0 tokens),
    // the server not asked again; J joins from the next server
    {
        auto f = honest(113), h = honest(114);
        const std::uint64_t deep = rc.c_s - 1 - kJ0 - 1;
        const pb::Hash32 dp = at_pos(a, deep);
        const auto prev_h = f->on_headers;
        f->on_headers = [&, dp](const pb::Hash32& stop, pb::ChainHeaders& out) {
            for (pb::CarrierHeader& hh : out.headers)
                if (pb::receipt_id(hh.own) == rc.s) hh.own.side.tip = dp;
        };
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f->best_id(), *f);
        j.offer(h->best_id(), *h);
        const auto reps = run_until(j);
        const auto it = reps.find(113);
        check(deep >= x0 - 1 && it != reps.end() && it->second.end == pb::AttemptEnd::Unplaceable &&
                      it->second.at == rc.c_s && it->second.alarms == 0 && it->second.strike == 0 && j.queue().excluded(113),
              "forged Boundary: J DEFERs c, nothing left to fetch: the attempt ends (no alarm, 0 tokens), the server "
              "excluded" + (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        check(j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL &&
                      follow(*j.adopted(), a, L, L + 200) && digest_of(*j.adopted(), at_pos(a, L + 200)) == digest_of(a, at_pos(a, L + 200)),
              "forged Boundary: J reaches A_full's digest at L + 200 from the next server");
    }
    // one variant per id and attempt: a second, different variant of a side carrier id; a second body set
    {
        auto f1 = honest(115), f2 = honest(116), h = honest(117);
        f1->on_headers = [&](const pb::Hash32&, pb::ChainHeaders& out) {
            for (std::size_t i = 0; i < out.headers.size(); ++i)
                if (pb::receipt_id(out.headers[i].own) == rc.s) {
                    pb::CarrierHeader v2 = out.headers[i];
                    v2.own.side.ballot ^= 1;
                    out.headers.push_back(v2);
                    break;
                }
        };
        f2->on_bodies = [&](const std::vector<pb::Hash32>& ids, pb::CarrierFrames& out) {
            if (ids.size() == 1 && ids[0] == rc.s && !out.bodies.empty()) {
                pb::CarrierBodyV3 b2 = out.bodies[0];
                b2.carried.clear();
                out.bodies.push_back(b2);
            }
        };
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f1->best_id(), *f1);
        j.offer(f2->best_id(), *f2);
        j.offer(h->best_id(), *h);
        const auto reps = run_until(j);
        for (std::uint64_t sv : {115, 116}) {
            const auto it = reps.find(sv);
            check(it != reps.end() && it->second.end == pb::AttemptEnd::Contradiction && it->second.alarms == 0 &&
                          it->second.strike == 0 && j.queue().excluded(sv),
                  "one variant per id and attempt (server " + std::to_string(sv) +
                          "): a second variant / body set -> the attempt ends, no alarm, no token, excluded" +
                          (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        }
        check(j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL, "one variant per id: J joins from the next server");
        pb::HeaderIndex hi;
        pb::CarrierHeader v = pb::header_of(*a.bodies.get(rc.s)), w = v;
        w.own.side.ballot ^= 1;
        hi.add(1, v, a.node(rc.s).h);
        hi.add(2, w, a.node(rc.s).h);
        check(hi.variants(rc.s).size() == 2, "one variant per id: another peer's different variant is held by 1.6 (b)");
    }
    lost_race(net);        // ruling 47: the retarget-prefix headers as claimed nodes (E-84)
    span_claims_iii(net);  // ruling 47: S(f) for a side branch forking below x0 - 1 (E-83)
    span_claims_iii_carried(net);  // the same with a side carrier that carries a receipt (the fold over its carried list)
    span_fold_lc0(net);    // ruling 47 at lc(tip(at)) = 0: the young fallback (the record)
}

// ---------------------------------------------------------------------------
// attempts: what ends an attempt (ruling 44 item (3); E-78), the attempt's L and
// the server's held floor (3.3 step 2a, P-51), the attempt order (P-52)
// ---------------------------------------------------------------------------
// A chain whose carriers have the roots of their own windows and NO canonical
// coinbase (a fake: Monero blocks would not commit the canonical split),
// placed without admission.
void grow_fake(KatNode& n, std::uint64_t count, std::uint64_t nonce0) {
    pb::Hash32 prev = n.tree.best().id;
    const std::uint64_t base = n.node(prev).pos;
    for (std::uint64_t i = 1; i <= count; ++i) {
        const std::uint64_t x = base + i;
        pb::CarrierBodyV3 c;
        c.own = body_on(n, prev, h_pos(x), x % 4, nonce0 + x,
                        [&](pb::ReceiptBodyV3& r) { r.side.receipts_root = n.tree.next_receipts_root(prev, {}).value_or(pb::Hash32{}); },
                        {}, false);
        if (place_direct(n, c).outcome != pb::WriteOutcome::Extended) {
            check(false, "grow_fake: not placed at " + std::to_string(x));
            return;
        }
        prev = pb::receipt_id(c.own);
    }
}

void attempts() {
    JoinNet net(900);
    KatNode a(net, kJ0);
    grow(a, 4810);
    const std::uint64_t L = 4600, x0 = 1265;
    const pb::Hash32 dL = digest_of(a, at_pos(a, L));
    // the attempt's server withholds: no reply after x0 + 10; NotServed for fetch B; a short FC_HEADERS reply.
    // Each ends the attempt as non-service: no alarm, no token, the pair re-queued; FC_BUCKETS prefixes are continued.
    {
        KatServer w1(a, 121), w2(a, 122), sh(a, 123), sp(a, 124), h(a, 125);
        for (KatServer* x : {&w1, &w2, &sh, &sp, &h}) x->top = L;
        w1.carriers_withheld = [&](std::uint64_t pos) { return pos > x0 + 10 && pos < L; };
        w1.stall_after = 3000;
        const pb::Hash32 cl = at_pos(a, L);
        w2.on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames& out) {
            if (q.at == cl) {
                out.frames = {pb::encode_buckets_not_served(0, q.at)};
            }
        };
        sh.on_headers = [](const pb::Hash32&, pb::ChainHeaders& out) {
            const std::size_t cut = out.headers.size() / 2;
            if (cut > 0) {
                out.headers.erase(out.headers.begin(), out.headers.begin() + static_cast<std::ptrdiff_t>(cut));
                out.first_pos += cut;
            }
        };
        sp.on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames& out) {  // one bin per reply (a prefix)
            out.frames = pb::serve_buckets(a.store, pb::GetBuckets{0, q.at, q.bin_lo, q.bin_lo},
                                           pb::encode_ratchet_state(a.node(a.node(q.at).parent).rs), KatServer::frame_bytes(),
                                           UINT64_MAX / 4);
        };
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        for (KatServer* x : {&w1, &w2, &sh}) j.offer(x->best_id(), *x);
        std::map<std::uint64_t, pb::AttemptReport> reps;
        for (int i = 0; i < 3; ++i)
            if (std::optional<pb::AttemptReport> r = j.run_next()) reps.insert_or_assign(r->server, std::move(*r));
        const auto ns = [&](std::uint64_t sv, const std::string& what) {
            const auto it = reps.find(sv);
            check(it != reps.end() && it->second.end == pb::AttemptEnd::NotServed && it->second.alarms == 0 &&
                          it->second.strike == 0 && !j.queue().excluded(sv),
                  what + " -> the attempt ends NotServed, no alarm, no token, no exclusion" +
                          (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        };
        ns(121, "withholds: no reply after x0 + 10");
        check(reps.count(121) && reps.at(121).what == "bodies not served" && reps.at(121).at < x0 + 11 &&
                      w1.last_timeout == kP53,
              "withholds: the attempt ended at the abandon timeout of the body request past x0 + 10 (P-53 per request)");
        ns(122, "withholds: NotServed for fetch B");
        ns(123, "E-78: a short FC_HEADERS reply");
        bool requeued = true;
        for (std::uint64_t sv : {121, 122, 123}) {
            bool in = false;
            for (const auto& p : j.queue().pairs()) in = in || p.server == sv;
            requeued = requeued && in;
        }
        check(requeued, "withholds: each pair queued again at the end (P-52)");
        j.offer(sp.best_id(), sp);
        j.offer(h.best_id(), h);
        // the re-queued pairs come first again; then the prefix server completes
        std::optional<pb::AttemptReport> last;
        for (int i = 0; i < 6 && !j.adopted(); ++i) last = j.run_next();
        check(j.adopted() && last && last->server == 124 && sp.bucket_requests > 2,
              "an FC_BUCKETS prefix (one bin per reply) is continued at the same server: the attempt completes" +
                      (last ? ": " + rep_desc(*last) : ""));
        check(h.requests == 0 && j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL,
              "withholds: J reaches A's digest from the next server, with one server's data only");
    }
    // a header whose P_r the follower does not hold and no peer serves (FB_GETCTX not resolved within the abandon
    // timeout): the header phase ends the attempt as non-service, before any body (never read as height 0); with the
    // block served, the next attempt of the pair completes
    {
        KatServer s(a, 126);
        s.top = L;
        const pb::Hash32 pr = a.bodies.get(at_pos(a, L))->own.blob.prev_id;
        JoinerEnv je(net);
        je.hidden.insert(pr);
        je.unservable.insert(pr);
        pb::Joiner j(je.in, kP53);
        j.offer(s.best_id(), s);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::NotServed && r->what == "a header's P_r not resolved" && r->alarms == 0 &&
                      r->strike == 0 && !j.queue().excluded(126) && j.queue().size() == 1 && s.body_requests == 0 &&
                      s.bucket_requests == 0,
              "unresolved P_r: the header phase ends the attempt NotServed (no body asked, no alarm, no token, re-queued)" +
                      (r ? ": " + rep_desc(*r) : ""));
        je.unservable.erase(pr);
        // the pair waits on that P_r (named by the report): no attempt until its input moves
        const bool paced = r && r->unresolved_pr == std::optional<pb::Hash32>(pr) && j.queue().ready() == 0
                           && !j.run_next().has_value() && j.queue().size() == 1;
        const std::size_t released = j.release_waits(pr);
        const std::optional<pb::AttemptReport> r2 = j.run_next();
        check(paced && released == 1, "unresolved P_r: the pair waits on it (no attempt) until it is released");
        check(r2 && r2->end == pb::AttemptEnd::Completed && j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL,
              "unresolved P_r: with the block served, the pair's next attempt completes and reaches A's digest" +
                      (r2 ? ": " + rep_desc(*r2) : ""));
    }
    // the attempt's L from the server's reply; the server holds its P-51 floor for the open attempt. The chain
    // is long enough that the header floor (the prefix start, ruling 53) lies above position 1, so a floor taken at
    // the moved tip would cut the attempt's retarget prefix.
    {
        grow(a, 6100 - 4810);
        const std::uint64_t Lm = 6000;  // above the serving note's region (L >= 5,640 at 12 per height)
        KatServer m(a, 131);
        m.retention = true;
        m.top = Lm;
        const pb::Hash32 hello = m.best_id();
        const std::uint64_t floor_hello = m.floors_now().headers;
        m.top = Lm + 24;
        const std::uint64_t floor_moved = m.floors_now().headers;
        m.top = Lm;
        check(floor_hello > 1 && floor_moved > floor_hello,
              "moved tip: the header floor binds (" + std::to_string(floor_hello) + " at the HELLO tip, " +
                      std::to_string(floor_moved) + " after the moves)");
        m.before = [&](KatServer& k) {
            if (k.requests == 1) k.top = Lm + 12;       // the tip moved one Monero height since its HELLO
            else if (k.requests == 2) k.top = Lm + 24;  // and again after the attempt's first reply
        };
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(hello, m);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Completed && r->L == Lm + 12,
              "moved tip: the attempt takes L from the server's reply and completes while the tip moves" +
                      (r ? ": " + rep_desc(*r) : ""));
        check(j.adopted() && digest_of(*j.adopted(), at_pos(a, Lm + 12)) == digest_of(a, at_pos(a, Lm + 12)),
              "moved tip: J's digest == A's at the attempt's L");
    }
    // a fake candidate: a chain of >= 3,336 carriers with no canonical coinbase, offered by three servers
    // before the honest one: every attempt on it ends at its first computed #9; J joins the honest chain; a fourth
    // fake server joining after that changes nothing; P-52 (the pair queue): a server naming the honest tip that forges is
    // excluded, and the honest pair is next whatever stream of new candidates follows
    {
        KatNode fk(net, kJ0);
        grow_fake(fk, 4610, 600000);
        std::vector<std::unique_ptr<KatServer>> fakes;
        for (std::uint64_t k = 0; k < 8; ++k) {
            fakes.push_back(std::make_unique<KatServer>(fk, 140 + k));
            fakes.back()->top = 4600 - k;  // a new candidate each
        }
        KatServer h(a, 139);
        h.top = L;
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        const pb::U128 big{~std::uint64_t{0}, 1};
        for (std::uint64_t k = 0; k < 3; ++k) j.offer(fakes[0]->best_id(), *fakes[k], big);
        j.offer(h.best_id(), h, pb::U128{1, 0});
        std::vector<pb::AttemptReport> reps;
        for (int i = 0; i < 8 && !j.adopted(); ++i) {
            if (std::optional<pb::AttemptReport> r = j.run_next()) reps.push_back(std::move(*r));
            j.offer(fakes[3 + std::min<std::size_t>(i, 4)]->best_id(), *fakes[3 + std::min<std::size_t>(i, 4)], big);  // a stream
        }
        bool first9 = reps.size() >= 3;
        for (std::size_t i = 0; i < 3 && i < reps.size(); ++i)
            first9 = first9 && reps[i].end == pb::AttemptEnd::Alarm && reps[i].at == reps[i].span.x1 + 1 && reps[i].strike == 0;
        check(first9, "fake candidate: every attempt on it ends at its first computed #9 (x1 + 1), 0 tokens" +
                              (reps.empty() ? std::string() : ": " + rep_desc(reps[0])));
        check(reps.size() == 4 && j.adopted() && reps.back().server == 139 && digest_of(*j.adopted(), at_pos(a, L)) == dL,
              "fake candidate: J joins the honest chain after the three fake servers, whatever stream follows (claimed work orders nothing)");
        const pb::Hash32 tip0 = j.adopted() ? j.adopted()->tip() : pb::Hash32{};
        for (int i = 0; i < 2; ++i) (void)j.run_next();
        check(j.adopted() && j.adopted()->tip() == tip0, "fake candidate: a fake server joining after that changes nothing");
    }
    {
        // P-52: a P0 server names H first and the honest server names H next, both before the stream; the P0 server
        // forges (excluded); then one new candidate per attempt: H is attempted at the honest server next
        KatNode fk(net, kJ0);
        grow_fake(fk, 4610, 700000);
        KatServer p0(a, 151), h(a, 152);
        p0.top = L;
        h.top = L;
        edit_carrier(p0, at_pos(a, 2000), [&](pb::CarrierBodyV3& c) {
            c.own.side.payee = net.ids[22];
            c.own.payee = net.refs[22];
        });
        std::vector<std::unique_ptr<KatServer>> stream;
        for (std::uint64_t k = 0; k < 6; ++k) {
            stream.push_back(std::make_unique<KatServer>(fk, 160 + k));
            stream.back()->top = 4600 - k;
        }
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(p0.best_id(), p0);
        j.offer(h.best_id(), h);
        std::vector<pb::AttemptReport> reps;
        for (std::size_t i = 0; i < 6 && !j.adopted(); ++i) {
            j.offer(stream[i]->best_id(), *stream[i]);
            if (std::optional<pb::AttemptReport> r = j.run_next()) reps.push_back(std::move(*r));
        }
        check(reps.size() == 2 && reps[0].server == 151 && reps[0].end == pb::AttemptEnd::Alarm && j.queue().excluded(151) &&
                      reps[1].server == 152 && j.adopted(),
              "starved candidate: the forging P0 server excluded, H attempted at the honest server next, J joins");
    }
}

// ---------------------------------------------------------------------------
// candidates: the candidate rule (E-77 as ruling 45 amends it), the two states
// (3.3a), no re-pend on a switch by the joiner path, a joined node's own switch
// ---------------------------------------------------------------------------
// A full node's own chain as A (a deep switch): every carrier's #9 its own.
struct FullChain final : pb::AdoptedChain {
    KatNode* n;
    mutable pb::Hash32 profile_tip{};
    mutable std::shared_ptr<const pb::BoundWork> profile;
    const pb::EpochTable* release = nullptr;  // the node's full table (none: the one its chain was built with)
    std::optional<std::uint64_t> x1;          // a joined store after a restart: its count begins above this position
    bool from_start = true;                   // its count says that it begins at position 1 (without x1)
    explicit FullChain(KatNode& k) : n(&k) {}
    bool holds(const pb::Hash32& id) const override { return n->tree.find(id) != nullptr; }
    bool on_chain(const pb::Hash32& id) const override {
        const pb::CarrierNode* c = n->tree.find(id);
        return c != nullptr && n->store.best_at(c->pos) == id;
    }
    std::optional<std::uint64_t> pos_of(const pb::Hash32& id) const override {
        const pb::CarrierNode* c = n->tree.find(id);
        if (c == nullptr) return std::nullopt;
        return c->pos;
    }
    std::optional<std::uint64_t> joined_x1() const override { return x1; }
    std::uint64_t store_base() const override { return n->store.base_pos(); }
    std::optional<pb::ChainTip> best() const override { return pb::ChainTip{n->tree.best().cum_work, n->tree.best().id}; }
    std::optional<pb::U128> work_at(const pb::Hash32& id) const override { return pb::tree_work_at(n->tree, id); }
    // the KAT's profile: walked once per best tip
    std::shared_ptr<const pb::BoundWork> bound_work() const override {
        if (profile && profile_tip == n->store.best_tip()) return profile;
        auto w = std::make_shared<pb::BoundWork>();
        w->from_start = from_start && !x1;
        for (std::uint64_t x = n->store.tip_pos(); x > x1.value_or(0); --x) {
            const pb::CarrierNode* c = n->tree.find(*n->store.best_at(x));
            w->add(c->h, c->d);
        }
        profile = w;
        profile_tip = n->store.best_tip();
        return profile;
    }
    pb::Hash32 tip() const override { return n->store.best_tip(); }
    std::uint64_t open_placements() const override { return pb::open_bin_placements(n->store); }
    std::optional<pb::VoteSide> vote() const override {
        const pb::CarrierNode& b = n->tree.best();
        return pb::vote_side(n->RP, b.rs, b.pos, n->ar, release != nullptr ? *release : n->T);
    }
};

pb::Hash32 hid(std::uint8_t b) { pb::Hash32 h{}; h.fill(b); return h; }

void candidates() {
    // the rule on profiles: (b) a stale fake, (d) equal work, the U128 extreme
    {
        pb::BoundWork cur, stale;
        for (std::uint64_t h = 300; h <= 400; ++h) cur.add(h, 12 * 18180);
        for (std::uint64_t h = 100; h <= 200; ++h) stale.add(h, 40 * 18180);
        check(pb::candidate_replaces(cur, hid(9), stale, hid(1)) && !pb::candidate_replaces(stale, hid(1), cur, hid(9)),
              "candidates (b): a stale fake (its bound part below the honest one's) has 0 from h_f: the honest is followed");
        pb::BoundWork e1, e3;
        for (std::uint64_t h = 10; h <= 20; ++h) e1.add(h, 1000);
        for (std::uint64_t h = 15; h <= 20; ++h) e3.add(h, 1000);
        check(pb::candidate_replaces(e3, hid(2), e1, hid(3)) && !pb::candidate_replaces(e3, hid(4), e1, hid(3)),
              "candidates (d): equal bound work from h_f up -> the lower tip id");
        // 2^16 carriers at d = 2^64 - 1, one per height, against one such carrier at the same lowest height: the
        // sum 2^80 - 2^16 in U128 (a u64 sum would wrap below the single carrier's 2^64 - 1)
        pb::BoundWork big, one;
        for (std::uint64_t k = 0; k < (1u << 16); ++k) big.add(1000 + k, UINT64_MAX);
        one.add(1000, UINT64_MAX);
        const pb::U128 sum = big.from(1000);
        check(sum.hi == (1u << 16) - 1 && sum.lo == UINT64_MAX - ((1u << 16) - 1),
              "bound work in U128: 2^16 carriers at d = 2^64 - 1 sum to 2^80 - 2^16 (no wrap)");
        check(pb::candidate_replaces(big, hid(9), one, hid(1)) && !pb::candidate_replaces(one, hid(1), big, hid(9)),
              "bound work in U128: the 2^16 carriers outweigh one carrier at d = 2^64 - 1");
    }
    // (c) a stream of new candidates offered after the honest one (lower tip ids, more claimed work): the honest
    // pair is tried next (P-52)
    {
        pb::AttemptQueue q;
        q.offer(hid(0x80), 1, pb::U128{1, 0});
        for (std::uint8_t k = 1; k < 9; ++k) q.offer(hid(k), 10 + k, pb::U128{~std::uint64_t{0}, 7});
        const std::optional<pb::AttemptQueue::Pair> p = q.next();
        check(p && p->candidate == hid(0x80) && p->server == 1, "candidates (c): the honest pair is tried next (neither tip id nor claimed work orders)");
        q.offer(hid(0x80), 1);
        check(q.size() == 8, "P-52: each pair attempted once (an offer of an attempted pair is not queued again)");
        q.exclude(12);
        q.offer(hid(0x77), 12);
        bool none12 = true;
        for (const auto& x : q.pairs()) none12 = none12 && x.server != 12;
        check(none12 && q.size() == 7, "P-52: an excluded server's pairs and later offers are dropped");
        q.exclude(13);
        const bool both = q.excluded(12) && q.excluded(13);
        q.disconnect(12);
        check(both && !q.excluded(12) && q.excluded(13) && q.size() == 6,
              "P-52: an exclusion ends with its server's link, and no other one");
    }
    JoinNet net(900);
    KatNode a(net, kJ0);
    std::unique_ptr<KatNode> fork;
    grow(a, 2436);
    fork = std::make_unique<KatNode>(a);
    grow(a, 5410 - 2436);
    // (a) a P< fake (real PoW at d_min, 10 carriers per Monero height, one receipt per carrier) completes first and
    // is adopted; the honest candidate then completes and replaces it although the fake grew during the attempt
    {
        KatNode p(net, kJ0);
        ChainShape ps;
        ps.hof = [](std::uint64_t x) { return kLaneB0 + x / 10; };
        ps.carry_every = 1;
        ps.nonce0 = 400000;
        grow(p, 5100, ps);
        KatServer sp(p, 171), sh(a, 172);
        sp.top = 4500;
        sh.top = 5400;
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(sp.best_id(), sp, pb::U128{~std::uint64_t{0}, 9});
        j.offer(sh.best_id(), sh, pb::U128{1, 0});
        const std::optional<pb::AttemptReport> r1 = j.run_next();
        check(r1 && r1->end == pb::AttemptEnd::Completed && j.adopted() && j.last_switch().adopted && !j.rests_on_claims(),
              "candidates (a): the fake completes first and is adopted (J builds templates on it)" + (r1 ? ": " + rep_desc(*r1) : ""));
        if (!j.adopted()) return;
        check(digest_of(*j.adopted(), at_pos(p, 4500)) == digest_of(p, at_pos(p, 4500)), "candidates (a): J's state == the fake's");
        // the fake keeps growing while the honest attempt runs (A follows it as a full node)
        std::uint64_t next = 4500;
        pb::BoundWork a_end;  // A's profile at the end of the honest attempt (the test)
        pb::Hash32 a_end_tip{};
        j.set_on_step([&](pb::JoinedState&, std::uint64_t x) {
            if (x % 6 == 0 && next < 5100 && follow(*j.adopted(), p, next, next + 1, 9)) ++next;
            a_end = *j.adopted()->bound_work();
            a_end_tip = j.adopted()->tip();
        });
        const std::optional<pb::AttemptReport> r2 = j.run_next();
        j.set_on_step({});
        check(next >= 4900, "candidates (a): the fake grew by " + std::to_string(next - 4500) + " carriers during the honest attempt");
        if (r2 && j.adopted() && j.last_switch().replaced) {
            const pb::BoundWork hw = *j.adopted()->bound_work();
            const pb::Hash32 ht = j.adopted()->tip();
            check(!pb::candidate_replaces(hw, ht, a_end, a_end_tip),
                  "candidates (a): read at the test, A's grown profile would keep the fake (the growth flips the rule)");
        }
        check(r2 && r2->end == pb::AttemptEnd::Completed && r2->a_profile_read && j.last_switch().replaced,
              "candidates (a): the honest candidate completes and replaces the fake (A's profile read when the attempt took its L)" +
                      (r2 ? ": " + rep_desc(*r2) : ""));
        check(j.adopted() && j.adopted()->pending.empty() && j.last_switch().lost > 0,
              "no re-pend: the switch by the joiner path re-pends nothing (pending set empty); the abandoned open-bin "
              "placements are counted lost (" + std::to_string(j.last_switch().lost) + ")");
        check(j.adopted() && digest_of(*j.adopted(), at_pos(a, 5400)) == digest_of(a, at_pos(a, 5400)),
              "candidates (a): J's digest == A_full's after the replacement");
    }
    // the stale top (ruling 45): J adopts the honest chain at L_A; a P< server mines k carriers on x1_A at the
    // height h(x1_A + 1) until their work there exceeds A's there; J completes that attempt and keeps A
    {
        const std::uint64_t LA = 4600, x1a = 2436;
        KatServer sh(a, 181);
        sh.top = LA;
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(sh.best_id(), sh);
        (void)j.run_next();
        check(j.adopted() && j.adopted()->x1 == x1a, "stale top: J adopts the honest A at L_A");
        const std::uint64_t h1 = a.node(at_pos(a, x1a + 1)).h;
        std::uint64_t at_h1 = 0;
        for (std::uint64_t x = x1a + 1; a.node(at_pos(a, x)).h == h1; ++x) ++at_h1;
        const std::uint64_t k = at_h1 + 2;
        KatNode& f = *fork;
        for (std::uint64_t i = 0; i < k; ++i) {
            const pb::Hash32 tip = f.tree.best().id;
            const pb::CarrierBodyV3 c = carrier_on(f, tip, h1, {}, i % 4, 500000 + i);
            check(admit_place(f, c).placed, "stale top: the P< carrier " + std::to_string(i) + " placed");
        }
        KatServer sf(f, 182);
        j.offer(sf.best_id(), sf);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Completed && !j.last_switch().replaced && j.adopted()->tip() == at_pos(a, LA),
              "stale top: J completes the fork's attempt and keeps A" + (r ? ": " + rep_desc(*r) : ""));
        check(j.adopted() && follow(*j.adopted(), a, LA, LA + 600) &&
                      digest_of(*j.adopted(), at_pos(a, LA + 600)) == digest_of(a, at_pos(a, LA + 600)),
              "stale top: J's digest == A_full's at L_A + 600");
        // two states: while each attempt of a stream runs, A builds templates equal to A_full's, judges every peer's copy
        // and no attempt's cache is A's; a candidate whose tip A holds is no candidate
        KatNode fk(net, kJ0);
        grow_fake(fk, 4610, 800000);
        pb::JoinedState& A = *j.adopted();
        const pb::Hash32 atip = A.tip();
        const pb::TipWindow full_w = a.window(atip, 16);
        bool steps = false, ok_claims = true, ok_tpl = true, ok_copies = true, own_caches = true;
        j.set_on_step([&](pb::JoinedState& st, std::uint64_t) {
            steps = true;
            ok_claims = ok_claims && !j.rests_on_claims();
            const pb::TipWindow w = A.windows().get(atip, 16, [&] {
                return pb::evaluate_window_at(*A.store, atip, *A.prev_of(atip), *A.inputs().monero, 16, net.author_id);
            });
            ok_tpl = ok_tpl && w.ok() && full_w.ok() && w.window_root == full_w.window_root;
            ok_copies = ok_copies && A.claims().judge_copy(999, pb::Hash32{});
            own_caches = own_caches && &st.windows() != &A.windows() && &st.keys() != &A.keys();
        });
        std::vector<std::unique_ptr<KatServer>> stream;
        for (std::uint64_t i = 0; i < 2; ++i) {
            stream.push_back(std::make_unique<KatServer>(fk, 190 + i));
            stream.back()->top = 4600 - i;
            j.offer(stream.back()->best_id(), *stream.back());
        }
        KatServer same(a, 195);
        same.top = LA + 300;  // a tip A holds
        j.offer(same.best_id(), same);
        std::vector<pb::AttemptReport> reps;
        for (int i = 0; i < 3; ++i)
            if (std::optional<pb::AttemptReport> rr = j.run_next()) reps.push_back(std::move(*rr));
        j.set_on_step({});
        check(reps.size() == 3 && reps[0].end == pb::AttemptEnd::Alarm && reps[1].end == pb::AttemptEnd::Alarm &&
                      reps[2].end == pb::AttemptEnd::OutOfScope,
              "two states: the stream's attempts run and end; a tip A holds is no candidate");
        check(same.header_requests >= 1 && same.body_requests == 0 && same.bucket_requests == 0,
              "two states: the attempt on a tip A holds ends before any body or bucket is asked (the fork is known first)");
        check(steps && ok_claims, "two states: rests_on_claims stays false while later attempts run (A's answer)");
        check(steps && ok_tpl, "two states: A builds templates equal to A_full's while the attempts run");
        check(steps && ok_copies, "two states: A judges every peer's copy while the attempts run");
        check(steps && own_caches, "two states: each state owns its own window and key cache instances");
        check(j.adopted() && j.adopted()->tip() == atip, "two states: no attempt changes A");
    }
    // the cache level (one instance per state, both legs): an entry the attempt state computed at tip t (substituted side_data) is not
    // A's: the window leg (key {tip, v}) and the key leg (same payees, another key reference)
    {
        JoinerEnv je(net);
        pb::JoinedState A(je.in, 1), att(je.in, 2);
        // t: a tip id no state of this KAT has looked up (each leg starts from empty entries)
        pb::Hash32 t = at_pos(a, 4000);
        t[31] ^= 0x5a;
        pb::TipWindow honest = a.window(at_pos(a, 4000), 16);
        honest.tip = t;  // the cache stores an evaluation under its own (tip, v)
        pb::TipWindow forged = honest;
        forged.window_root[0] ^= 1;
        (void)att.windows().get(t, 16, [&] { return forged; });
        const pb::TipWindow got = A.windows().get(t, 16, [&] { return honest; });
        check(got.window_root == honest.window_root, "two states (window leg): A computes its own entry at t");
        const std::vector<pb::Hash32> payees{net.ids[1], net.ids[2]};
        const pb::Hash32 pr = mon_block(kAnchorH + 300);
        const auto ka = att.keys().get(net.pool_id, t, pr, kAnchorH + 301, payees, false,
                                       [&](std::size_t i) -> std::optional<pb::XmrKeyRef> { return net.refs[i == 0 ? 3 : 2]; });
        const auto kb = A.keys().get(net.pool_id, t, pr, kAnchorH + 301, payees, false,
                                     [&](std::size_t i) -> std::optional<pb::XmrKeyRef> { return net.refs[i == 0 ? 1 : 2]; });
        check(ka.keys && kb.keys && !(ka.keys->keys == kb.keys->keys), "two states (key leg): A derives its own keys at t");
    }
    // a full node whose deep-switch trigger fires keeps its chain until a completed candidate replaces it
    {
        FullChain full(a);
        KatNode fk(net, kJ0);
        grow_fake(fk, 4610, 900000);
        KatServer sf(fk, 201);
        sf.top = 4600;
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.set_own_chain(&full);
        check(!j.rests_on_claims() && j.a() == &full, "deep switch: the full node's own chain is A");
        j.offer(sf.best_id(), sf);
        check(!j.rests_on_claims() && j.a() == &full, "deep switch: a trigger never discards A (templates go on)");
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Alarm && j.a() == &full && !j.rests_on_claims(),
              "deep switch: the failed attempt leaves the full node's chain" + (r ? ": " + rep_desc(*r) : ""));
    }
    // a joined node's own switch at or below x1 takes the joiner path whatever its P-01
    {
        JoinerEnv je(net, 3000);  // P-01 raised above L - x1
        KatServer sh(a, 211);
        sh.top = 4600;
        pb::Joiner j(je.in, kP53);
        j.offer(sh.best_id(), sh);
        (void)j.run_next();
        check(j.adopted() != nullptr, "own switch: J joined with P-01 = 3,000");
        if (j.adopted()) {
            const pb::JoinedState& js = *j.adopted();
            check(js.store_base() < js.x1 && js.L - js.x1 < 3000, "own switch: the raised journal reaches below x1");
            check(pb::own_switch_path(js, js.x1 - 1) == pb::SwitchPath::Joiner,
                  "own switch: a heavier branch forking at x1 - 1 takes the joiner path, never a rewind");
            check(pb::own_switch_path(js, js.x1 + 100) == pb::SwitchPath::Rewind &&
                          pb::own_switch_path(js, js.store_base() - 1) == pb::SwitchPath::Joiner,
                  "own switch: above x1 and at or above the base a rewind; below the base the joiner path");
        }
    }
}

// ---------------------------------------------------------------------------
// scope: the fork of L with A's chain (3.3 step 2a, 3.3a (4)) when A holds a
// part of the candidate's branch as a side branch, for a full node's own chain
// and for a joined state; no body before the fork is known; A's bound-work
// profile kept along its chain; the lost count of a replaced own chain
// ---------------------------------------------------------------------------
void scope() {
    JoinNet net(900);
    ChainShape sb;
    sb.nonce0 = 7000000;
    // (full node) a and b share 3,000 carriers; a grows 2 per 1 of b while b's carriers are admitted into a's tree as
    // a side branch (the fork g = 3,000 at or above a's base); a grows to 4,200 (its base above g, the held side top at
    // or above the base) and b to 4,700 (heavier): b's tip at a's Joiner, a's own chain as A
    {
        KatNode a(net, kJ0);
        grow(a, 3000);
        KatNode b(a);
        std::uint64_t placed = 0;
        for (int i = 0; i < 560; ++i) {
            grow(a, 2);
            const std::vector<pb::Hash32> ids = grow(b, 1, sb);
            if (!ids.empty() && admit_place(a, *b.bodies.get(ids.back())).placed) ++placed;
        }
        const pb::Hash32 q = b.store.best_tip();  // the held side top
        // b's tip 40 carriers above it (not held by a) while g lies at or above a's base: out of scope at the first
        // reply, before any body
        grow(b, 40, sb);
        {
            FullChain full(a);
            KatServer s(b, 301);
            JoinerEnv je(net);
            pb::Joiner j(je.in, kP53);
            j.set_own_chain(&full);
            j.offer(s.best_id(), s);
            const std::optional<pb::AttemptReport> r = j.run_next();
            check(a.store.base_pos() <= 3000 && r && r->end == pb::AttemptEnd::OutOfScope && s.header_requests == 1 &&
                          s.body_requests == 0 && s.bucket_requests == 0 && !j.last_switch().replaced && j.a() == &full,
                  "scope (full node): a branch forking at or above A's base ends at its first reply (one FC_GETHEADERS), "
                  "before any body or bucket is asked; A kept (" + std::to_string(s.header_requests) + " header requests)" +
                          (r ? ": " + rep_desc(*r) : ""));
        }
        grow(a, 4200 - a.store.tip_pos());
        grow(b, 4700 - b.store.tip_pos(), sb);
        const pb::CarrierNode* qn = a.tree.find(q);
        const std::uint64_t base = a.store.base_pos();
        check(placed == 560 && qn != nullptr && a.store.best_at(qn->pos) != q && base > 3000 && qn->pos >= base &&
                      a.store.best_at(3000) == b.store.best_at(3000) && a.store.best_at(3001) != b.store.best_at(3001),
              "scope (full node): A holds b's carriers to " + std::to_string(qn ? qn->pos : 0) +
                      " as a side branch at or above its base " + std::to_string(base) + "; the fork 3,000 lies below it");
        FullChain full(a);
        KatServer s(b, 302);
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.set_own_chain(&full);
        j.offer(s.best_id(), s);
        const std::uint64_t lost = pb::open_bin_placements(a.store);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Completed && j.last_switch().replaced,
              "scope (full node): the fork with A's chain, not the held side top, decides: below A's base, the attempt "
              "completes and replaces A" + (r ? ": " + rep_desc(*r) : ""));
        check(lost > 0 && j.last_switch().lost == lost,
              "lost count: the replaced own chain's open-bin placements are counted (" +
                      std::to_string(j.last_switch().lost) + " of " + std::to_string(lost) + ")");
        check(j.adopted() && digest_of(*j.adopted(), b.store.best_tip()) == digest_of(b, b.store.best_tip()),
              "scope (full node): J's digest == b's at its tip");
    }
    // (joined state) J joins a at 4,600 (x1 = 2,436); b forks from a at g = 4,600; J's state follows a (2 per 1 of b)
    // and admits b's carriers as a side branch while g is at or above its base; a grows to 5,800 (J's base above g, the
    // held side top at or above it) and b to 6,300 (heavier): b's tip at J
    {
        KatNode a(net, kJ0);
        grow(a, 4600);
        KatServer sa(a, 311);
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(sa.best_id(), sa);
        (void)j.run_next();
        check(j.adopted() && j.adopted()->x1 == 2436 && j.adopted()->tip() == at_pos(a, 4600),
              "scope (joined state): J adopts a at 4,600");
        if (!j.adopted()) return;
        pb::JoinedState& A = *j.adopted();
        // the kept profile: one instance while A is unchanged, equal to a walk of its chain; a switch recounts it above
        // the fork; an instance a reader holds never changes
        const std::shared_ptr<const pb::BoundWork> p0 = A.bound_work();
        const pb::BoundWork ref0 = profile_walk(A);
        check(p0 && A.bound_work() == p0 && same_profile(*p0, ref0),
              "profile: one instance while A is unchanged, equal to a walk from x1 + 1");
        KatNode b(a);
        {
            // a switch to a branch one Monero height above a's (its profile differs), then back
            KatNode w(a);
            ChainShape sw;
            sw.nonce0 = 7100000;
            sw.hof = [](std::uint64_t x) { return h_pos(x) + 1; };
            bool ok = true;
            const std::vector<pb::Hash32> a1 = grow(a, 1);
            for (const pb::Hash32& id : a1) ok = admit_into(A, *a.bodies.get(id)) && ok;
            const std::shared_ptr<const pb::BoundWork> p1 = A.bound_work();
            check(ok && A.tip() == at_pos(a, 4601) && p1 != p0 && same_profile(*p1, profile_walk(A)),
                  "profile: after one placement on the best chain a new instance, equal to a walk");
            const std::vector<pb::Hash32> b2 = grow(w, 2, sw);
            for (const pb::Hash32& id : b2) ok = admit_into(A, *w.bodies.get(id)) && ok;
            check(ok && b2.size() == 2 && A.tip() == b2.back() && !same_profile(*A.bound_work(), *p1) &&
                          same_profile(*A.bound_work(), profile_walk(A)),
                  "profile: after a switch to another branch (2 over 1) it equals a walk of the new chain");
            const std::vector<pb::Hash32> a2 = grow(a, 2);
            for (const pb::Hash32& id : a2) ok = admit_into(A, *a.bodies.get(id)) && ok;
            check(ok && a2.size() == 2 && A.tip() == a2.back() && same_profile(*A.bound_work(), profile_walk(A)),
                  "profile: after a switch back to a's branch (3 over 2) it equals a walk of the new chain");
            check(same_profile(*p0, ref0), "profile: the instance a reader holds is unchanged by A's placements and switches");
        }
        bool follows = true;
        std::uint64_t placed = 0;
        for (int i = 0; i < 560; ++i) {
            for (const pb::Hash32& id : grow(a, 2)) follows = admit_into(A, *a.bodies.get(id)) && follows;
            const std::vector<pb::Hash32> ids = grow(b, 1, sb);
            if (!ids.empty() && admit_into(A, *b.bodies.get(ids.back()))) ++placed;
        }
        const pb::Hash32 q = b.store.best_tip();
        for (const pb::Hash32& id : grow(a, 5800 - a.store.tip_pos())) follows = admit_into(A, *a.bodies.get(id)) && follows;
        grow(b, 6300 - b.store.tip_pos(), sb);
        const std::optional<std::uint64_t> qp = A.pos_of(q);
        const std::uint64_t base = A.store_base();
        check(follows && A.tip() == at_pos(a, 5800) && placed == 560 && qp && !A.on_chain(q) && base > 4600 && *qp >= base &&
                      A.on_chain(at_pos(a, 4600)) && same_profile(*A.bound_work(), profile_walk(A)),
              "scope (joined state): A holds b's carriers to " + std::to_string(qp.value_or(0)) +
                      " as a side branch at or above its base " + std::to_string(base) + "; the fork 4,600 lies below it");
        const std::uint64_t lost = A.open_placements();
        KatServer s(b, 312);
        j.offer(s.best_id(), s);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Completed && j.last_switch().replaced,
              "scope (joined state): the fork with A's chain, not the held side top, decides: below A's base, the attempt "
              "completes and replaces A" + (r ? ": " + rep_desc(*r) : ""));
        check(lost > 0 && j.last_switch().lost == lost, "lost count: the replaced joined state's open-bin placements are counted");
        check(j.adopted() && digest_of(*j.adopted(), b.store.best_tip()) == digest_of(b, b.store.best_tip()),
              "scope (joined state): J's digest == b's at its tip");
    }
    // ruling 47 (RULED 47 (a), E-82): a fork below the candidate's retarget-prefix start, served by a server at the
    // default P-51 retention. The scope scan asks no header below x0(L') - N_rt; the links do not meet A's chain there,
    // so the candidate is in scope and rule (4) replaces A. (Round 1's probe_partition.)
    {
        KatNode a(net, kJ0);
        grow(a, 2000);
        KatNode b(a);                 // the fork g = 2,000
        grow(a, 2000);                // a to 4,000 (base > 2,000)
        ChainShape sb;
        sb.nonce0 = 6000000;
        grow(b, 7000, sb);            // b to 9,000, heavier
        FullChain full(a);
        KatServer s(b, 320);
        s.retention = true;           // the default P-51 floors (headers from the prefix start x_pre(L'))
        const pb::JoinServeFloors f = s.floors_now();
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.set_own_chain(&full);
        j.offer(s.best_id(), s);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(f.headers > a.store.base_pos() && a.store.base_pos() > 2000,
              "ruling 47: the fork 2,000 lies below A's base " + std::to_string(a.store.base_pos()) +
                      " and below the server's header floor " + std::to_string(f.headers));
        check(r && r->end == pb::AttemptEnd::Completed && j.last_switch().replaced,
              "ruling 47: the scan asks no header below x0(L') - N_rt; the fork is below it, the candidate in scope, A replaced" +
                      (r ? ": " + rep_desc(*r) : ""));
        check(j.adopted() && digest_of(*j.adopted(), b.store.best_tip()) == digest_of(b, b.store.best_tip()),
              "ruling 47: J's digest == b's at its tip");
    }
}

// ---------------------------------------------------------------------------
// d1: work moved between two span carriers (E-75 (i), E-76) of
// one bin with the retarget prefix and the receipts_roots forged to match
// (the forgery constructed in exact S1.4 integers)
// ---------------------------------------------------------------------------
// Monero heights with 10..14 carriers each (a deterministic walk), and an inherited window at d = 10^8: the d vary.
HOf jitter_heights(std::uint64_t n) {
    auto h = std::make_shared<std::vector<std::uint64_t>>(n + 1);
    Rng rng(4242);
    std::uint64_t height = kLaneB0, next = 0;
    for (std::uint64_t x = 0; x <= n; ++x) {
        while (x >= next) {
            if (x > 0) ++height;
            next += 10 + rng.below(5);
        }
        (*h)[x] = height;
    }
    (*h)[0] = kLaneB0;
    return [h](std::uint64_t x) { return (*h)[x]; };
}

struct D1Forgery {
    bool ok = false;
    std::string why;
    std::uint64_t a = 0, b = 0, delta = 0;
    std::map<std::uint64_t, std::uint64_t> t_origin;   // position -> the forged t_origin
    std::map<std::uint64_t, pb::Hash32> receipts_root; // position -> the refolded receipts_root
};

// The forgery against a joiner whose span starts at x0 (its retarget prefix [x0 - N_rt, x0) forged): a < b <= x1 of
// one bin with equal payee; delta from b to a.
D1Forgery solve_d1(KatNode& n, std::uint64_t x0, std::uint64_t x1, std::uint64_t L, std::uint64_t delta, std::uint64_t b_max) {
    D1Forgery out;
    out.delta = delta;
    const pb::LaneParams& P = pb::kRuledLaneParams;
    const std::uint64_t nrt = P.retarget_span, dmin = P.d_min;
    const auto d = [&](std::uint64_t p) { return n.node(at_pos(n, p)).d; };
    const auto H = [&](std::uint64_t p) { return n.node(at_pos(n, p)).H; };
    using u128 = unsigned __int128;
    for (std::uint64_t b = std::min(x1, b_max); b > x0 + 4 && !out.ok; --b) {
        const std::uint64_t a = b - 4;  // the same payee (payees cycle by 4)
        if (H(a) != H(b)) continue;
        std::uint64_t binmin = UINT64_MAX;
        for (std::uint64_t k = x0; k <= std::min(L, x1 + 2000); ++k)
            if (n.node(at_pos(n, k)).h == H(b)) binmin = std::min(binmin, d(k));
        if (d(b) < delta || d(b) - delta < binmin || d(b) - delta <= dmin) continue;
        std::map<std::uint64_t, std::uint64_t> tgt;
        for (std::uint64_t k = x0; k <= L; ++k) tgt[k] = d(k);
        tgt[a] += delta;
        tgt[b] -= delta;
        const std::uint64_t kmax = std::min(L, x0 + nrt - 1);
        const auto Sp = [&](std::uint64_t k) {
            u128 s = 0;
            for (std::uint64_t x = x0; x < k; ++x) s += tgt[x];
            return s;
        };
        const auto Pstar = [&](std::uint64_t k) {
            u128 s = 0;
            for (std::uint64_t p = k > nrt ? k - nrt : 0; p < x0; ++p) s += d(p);
            return s;
        };
        std::map<std::uint64_t, u128> Pk;
        Pk[kmax + 1] = kmax + 1 - nrt < x0 ? Pstar(kmax + 1) : 0;
        bool feasible = true;
        u128 s = Sp(kmax);
        for (std::uint64_t k = kmax; k >= x0 && feasible; --k) {
            if (k < kmax) s -= tgt[k];
            const std::uint64_t dh = H(k - 1) - H(k - nrt);
            const u128 u = static_cast<u128>(120) * std::max(dh, pb::retarget_min_span(P));
            const u128 lo = (static_cast<u128>(tgt[k]) * u + P.carrier_interval_s - 1) / P.carrier_interval_s;
            const u128 hi = (static_cast<u128>(tgt[k] + 1) * u + P.carrier_interval_s - 1) / P.carrier_interval_s - 1;
            u128 want = Pstar(k);
            if (want + s < lo) want = lo - s;
            if (want + s > hi) want = hi - s;
            const u128 need_min = Pk[k + 1] + dmin;
            if (want < need_min) {
                want = need_min;
                if (want + s > hi) feasible = false;
            }
            Pk[k] = want;
            if (k == x0) break;
        }
        if (!feasible) continue;
        std::map<std::uint64_t, std::uint64_t> pre;
        for (std::uint64_t k = x0; k <= kmax; ++k) pre[k - nrt] = static_cast<std::uint64_t>(Pk[k] - Pk[k + 1]);
        // the joiner's d_at over the forged prefix and the forged span equals the targets through kmax
        const auto jd = [&](std::uint64_t p) {
            if (p < x0) return pre.count(p) ? pre[p] : d(p);
            return tgt[p];
        };
        bool match = true;
        for (std::uint64_t k = x0; k <= kmax && match; ++k) {
            std::vector<pb::RetargetEntry> w;
            for (std::uint64_t p = k - nrt; p < k; ++p) w.push_back(pb::RetargetEntry{jd(p), H(p)});
            match = pb::retarget(P, w) == tgt[k];
        }
        if (!match) continue;
        // S: rs_step_at with the moved work from a; equal again at b
        pb::RatchetState S = n.node(at_pos(n, a - 1)).rs;
        bool s_back = true;
        std::map<std::uint64_t, pb::Hash32> roots;
        for (std::uint64_t x = a; x <= b; ++x) {
            const pb::CarrierNode& c = n.node(at_pos(n, x));
            if (x > a) roots[x] = pb::carrier_receipts_root_over(std::vector<pb::Hash32>{}, S);
            const std::vector<pb::RatchetPlacement> pl{pb::RatchetPlacement{tgt[x], c.ballot}};
            S = pb::rs_step_at(n.RP, S, x, pl, n.T).s;
        }
        s_back = S == n.node(at_pos(n, b)).rs;
        if (!s_back) continue;
        out.ok = true;
        out.a = a;
        out.b = b;
        for (const auto& [p, v] : pre)
            if (v != d(p)) out.t_origin[p] = v;
        out.t_origin[a] = tgt[a];
        out.t_origin[b] = tgt[b];
        out.receipts_root = roots;
    }
    if (!out.ok) out.why = "no feasible pair";
    return out;
}

void apply_d1(KatServer& f, KatNode& n, const D1Forgery& g) {
    for (const auto& [p, v] : g.t_origin) {
        const std::uint64_t vv = v;
        edit_carrier(f, at_pos(n, p), [vv](pb::CarrierBodyV3& c) { c.own.side.t_origin = vv; });
    }
    for (const auto& [p, r] : g.receipts_root) {
        const pb::Hash32 rr = r;
        edit_carrier(f, at_pos(n, p), [rr](pb::CarrierBodyV3& c) { c.own.side.receipts_root = rr; });
    }
}

void d1() {
    JoinNet net(1000);
    const std::uint64_t L = 5800;
    std::vector<pb::RetargetEntry> inherited;
    for (std::uint64_t i = 0; i < kNrt; ++i) inherited.push_back(pb::RetargetEntry{100000000, kLaneB0 - 180 + i * 180 / kNrt});
    KatNode a(net, kJ0, pb::kRuledRatchetParams, std::nullopt, inherited);
    ChainShape sh;
    sh.hof = jitter_heights(L + 1100);
    sh.carry_every = 0;
    grow(a, L + 1060, sh);
    const pb::SpanResult sr = pb::span_bounds(pb::kRuledLaneParams, L, [&](std::uint64_t x) -> std::optional<std::uint64_t> {
        return x == 0 ? kLaneB0 : a.node(at_pos(a, x)).H;
    });
    const std::uint64_t x0 = sr.bounds.x0, x1 = sr.bounds.x1;
    check(sr.status == pb::SpanStatus::Ok && !sr.bounds.young && x0 > kNrt, "moved work: the span at L' (x0 above N_rt)");
    const pb::Hash32 dL = digest_of(a, at_pos(a, L));
    // (i) at the joiner's span: the mismatch at a computed S1.3 #8 in (a + N_rt, b + N_rt], inside the replay
    {
        const D1Forgery g = solve_d1(a, x0, x1, L, 10000, x1);
        check(g.ok && g.b <= x1 && g.a < g.b, "moved work (i): a feasible forgery: a < b <= x1 of one bin, delta 10,000 (" + g.why + ")");
        KatServer f(a, 221), h(a, 222);
        f.top = h.top = L;
        apply_d1(f, a, g);
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        j.offer(h.best_id(), h);
        const auto reps = run_until(j);
        const auto it = reps.find(221);
        check(it != reps.end() && it->second.end == pb::AttemptEnd::Alarm && it->second.row == pb::RowId::R9 &&
                      it->second.at > g.a + kNrt && it->second.at <= g.b + kNrt && it->second.at <= L && it->second.strike == 0,
              "moved work (i): J raises a local alarm + DEFER at a computed S1.3 #8 in (a + N_rt, b + N_rt] inside the replay, 0 tokens" +
                      (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        check(j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL && follow(*j.adopted(), a, L, L + 200) &&
                      digest_of(*j.adopted(), at_pos(a, L + 200)) == digest_of(a, at_pos(a, L + 200)),
              "moved work (i): J reaches A's lane digest at L and at L + 200 from the next server");
    }
    // (i') the same shift built for E-16's span at L (the old rule): the prefix forgery lies inside the joiner's span
    // at L' and is refused there; never adopted
    {
        const pb::SpanResult e16 = pb::span_bounds(pb::kRuledLaneParams, L + kNrt, [&](std::uint64_t x) -> std::optional<std::uint64_t> {
            return x == 0 ? kLaneB0 : (x <= L ? a.node(at_pos(a, x)).H : a.node(at_pos(a, L)).H + 1000);
        });
        // E-16's x0 at L: min(L - 1,175, the first x with H(x) > H(L) - F - Fresh)
        std::uint64_t ex0 = L - 1175;
        while (ex0 > 0 && a.node(at_pos(a, ex0 - 1)).H > a.node(at_pos(a, L)).H - 98) --ex0;
        std::uint64_t ex1 = ex0;
        while (a.node(at_pos(a, ex1)).H < a.node(at_pos(a, ex0 - 1)).H + 98 && ex1 < L) ++ex1;
        (void)e16;
        const D1Forgery g = solve_d1(a, ex0, ex1, L, 10000, L + 1000 - kNrt);
        check(g.ok && g.a > ex0 && g.b + kNrt > L && g.b + kNrt <= L + 1000,
              "moved work (i'): a feasible forgery against E-16's span at L (its mismatch past L) (" + g.why + ")");
        KatServer f(a, 223), h(a, 224);
        f.top = h.top = L;
        apply_d1(f, a, g);
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        j.offer(h.best_id(), h);
        const auto reps = run_until(j);
        const auto it = reps.find(223);
        check(it != reps.end() && it->second.end == pb::AttemptEnd::Alarm && it->second.row == pb::RowId::R9 &&
                      it->second.at <= L && it->second.strike == 0,
              "moved work (i'): with the span at L' the forgery mismatches a computed S1.3 #8 inside the replay, 0 tokens" +
                      (it != reps.end() ? ": " + rep_desc(it->second) : ""));
        check(j.adopted() && j.adopted()->tip() == at_pos(a, L) && follow(*j.adopted(), a, L, L + 1050) &&
                      digest_of(*j.adopted(), at_pos(a, L + 1050)) == digest_of(a, at_pos(a, L + 1050)),
              "moved work (i'): J joins the honest chain and follows A past b + N_rt with A's digest");
    }
}

// ---------------------------------------------------------------------------
// fastpool: H(L) - H(L - N_rt) < F + Fresh (E-75 (iv))
// ---------------------------------------------------------------------------
void fastpool() {
    JoinNet net(900);
    const std::uint64_t L = 6000;
    KatNode a(net, kJ0);
    ChainShape fs;
    fs.hof = [](std::uint64_t x) { return x <= 3800 ? kLaneB0 + x / 12 : kLaneB0 + 3800 / 12 + (x - 3800) / 24; };
    grow(a, L + 200, fs);
    check(fs.hof(L) - fs.hof(L - kNrt) < 98, "fast pool: H(L) - H(L - N_rt) < F + Fresh");
    KatServer s(a, 231);
    OneJoin o = join_at(net, s, L);
    check(o.r && o.r->end == pb::AttemptEnd::Completed && o.r->span.l_prime < L - kNrt,
          "fast pool: L' is taken by height below L - N_rt; the join completes" + (o.r ? ": " + rep_desc(*o.r) : ""));
    if (!o.j->adopted()) return;
    pb::JoinedState& js = *o.j->adopted();
    // E-16's x1 at L' = L - N_rt (no height condition)
    const HOf hof = fs.hof;
    const std::uint64_t lp0 = L - kNrt;
    std::uint64_t ex0 = lp0 - 1175;
    while (ex0 > 0 && hof(ex0 - 1) > hof(lp0) - 98) --ex0;
    std::uint64_t ex1 = ex0;
    while (hof(ex1) < hof(ex0 - 1) + 98) ++ex1;
    check(ex1 > js.x1, "fast pool: x1 at L' (" + std::to_string(js.x1) + ") below x1 at L - N_rt (" + std::to_string(ex1) + ")");
    bool tips_above = true;
    for (std::uint64_t x = L + 1; x <= L + 200; ++x)
        for (const pb::ReceiptBodyV3& r : a.bodies.get(at_pos(a, x))->carried) tips_above = tips_above && a.node(r.side.tip).pos > js.x1;
    check(tips_above, "fast pool: no receipt carried after L has its tip at or below x1");
    // a receipt carried at L + 1 whose tip lies in (x1, x1(L - N_rt)] with a non-canonical coinbase: J and A refuse it
    const std::uint64_t tp = std::max(js.x1 + 1, ex1 - 20);
    const pb::Hash32 t = at_pos(a, tp);
    pb::ReceiptBodyV3 bad = body_on(a, t, a.node(t).h, 5, 6600001);
    bad.side.payee = net.ids[23];
    bad.payee = net.refs[23];
    const pb::Hash32 lt = at_pos(a, L);
    const pb::CarrierBodyV3 c = carrier_on(a, lt, a.node(at_pos(a, L + 1)).h, {bad}, 2, 6600002);
    const pb::AdmitResult ra = pb::admit_carrier(a.env(), frame_of(c), pb::CarrierRole::Frame);
    js.learn_refs(bad);
    pb::AdmitEnv env = js.env();
    const pb::AdmitResult rj = pb::admit_frame_from(env, 9, frame_of(c), pb::CarrierRole::Frame);
    check(tp <= ex1 && ra.verdict == pb::AdmitVerdict::Ban && rj.verdict == pb::AdmitVerdict::Ban && rj.row == pb::RowId::R26,
          "fast pool: a receipt at L + 1 on a tip in (x1, x1(L - N_rt)] with a substituted payee: J (#12 computed) and A refuse it (J " +
                  desc(rj) + ", A " + desc(ra) + ")");
    check(follow(js, a, L, L + 200) && digest_of(js, at_pos(a, L + 200)) == digest_of(a, at_pos(a, L + 200)),
          "fast pool: J's digest == A's at L + 200");
}

// ---------------------------------------------------------------------------
// ratchet: rs_step_at with the compiled table in the replay (S4.5 vector (i)):
// a join during GRACE activates at the follower's H_act
// ---------------------------------------------------------------------------
void ratchet() {
    JoinNet net(900);
    const pb::RatchetParams rp{1000, 500, 26000};
    const pb::Hash32 r1 = seq32(0xA1);
    pb::EpochTable T;
    T.compiled.push_back(pb::CompiledEpoch{0, net.rules_g, std::nullopt});
    T.compiled.push_back(pb::CompiledEpoch{1, r1, std::nullopt});
    T.attempts.push_back(pb::Deployment{1, r1, pb::kKindVote, 0, 26000, 0});
    const std::uint64_t h_act = pb::window_h_act(rp, 0);  // locked in window 0: GRACE ends at 1,499 (x0 = 1,265 inside)
    KatNode a(net, kJ0, rp, T);
    ChainShape sh;
    sh.tweak = [&](pb::ReceiptBodyV3& r, std::uint64_t x) {
        r.side.ballot = pb::make_ballot(1, false);
        if (x >= h_act) r.side.rules_epoch = 1;
    };
    grow(a, 4810, sh);
    check(a.ar.rows().size() == 1 && a.ar.rows()[0].h_act == h_act && a.ar.rows()[0].epoch == 1,
          "ratchet: the follower activates epoch 1 at H_act = " + std::to_string(h_act));
    KatServer s(a, 241);
    s.top = 4600;
    JoinerEnv je(net);
    je.in.rp = rp;
    je.in.T = T;
    pb::Joiner j(je.in, kP53);
    j.offer(s.best_id(), s);
    const std::optional<pb::AttemptReport> r = j.run_next();
    check(r && r->end == pb::AttemptEnd::Completed && r->span.x0 > rp.window && r->span.x0 < h_act,
          "ratchet: a join during GRACE (x0 between the lock-in and H_act) completes" + (r ? ": " + rep_desc(*r) : ""));
    if (!j.adopted()) return;
    const pb::JoinedState& js = *j.adopted();
    check(js.ar.rows().size() == 2 && js.ar.rows()[1] == a.ar.rows()[0],
          "ratchet: J activates at the follower's H_act (rs_step_at with the compiled table): the AR row matches");
    check(js.tree->find(at_pos(a, 4600))->rs == a.node(at_pos(a, 4600)).rs && digest_of(js, at_pos(a, 4600)) == digest_of(a, at_pos(a, 4600)),
          "ratchet: J's S and lane digest == A's at L");
}

// ---------------------------------------------------------------------------
// latejoin: the joiner's table lists a vote for epoch 1; the old chain's nodes run no attempt, its receipts voted for
// epoch 1 in some windows, so it went past the activation position without activating. L 1,000, GRACE 500, TIMEOUT
// 26,000: one kept window and the 26 before it; H_act(k) = 1,000 (k + 1) + 499. On this shape (12 positions per Monero
// height) span_bounds gives x0 = L - 3,335 and x1 = 12 (floor((x0 - 1) / 12) + 98).
// ---------------------------------------------------------------------------
void latejoin() {
    JoinNet net(900);
    const pb::RatchetParams rp{1000, 500, 26000};
    const pb::Hash32 r1 = seq32(0xA1);
    const pb::EpochTable none = kat_table(net);
    pb::EpochTable T = none;
    T.compiled.push_back(pb::CompiledEpoch{1, r1, std::nullopt});
    T.attempts.push_back(pb::Deployment{1, r1, pb::kKindVote, 0, 26000, 0});
    const std::uint64_t h0 = pb::window_h_act(rp, 0), h1 = pb::window_h_act(rp, 1);  // 1,499 and 2,499
    const auto voted = [&rp](std::vector<std::uint64_t> windows) {
        ChainShape sh;
        sh.tweak = [rp, windows](pb::ReceiptBodyV3& r, std::uint64_t x) {
            const bool yes = std::find(windows.begin(), windows.end(), x / rp.window) != windows.end();
            r.side.ballot = pb::make_ballot(yes ? 1 : 0, false);
        };
        return sh;
    };
    KatNode o(net, kJ0, rp), c(net, kJ0, rp), a(net, kJ0, rp, T);
    grow(o, 2999, voted({0, 4}));
    KatNode neither(o);  // o's chain to 2,999, then the new epoch at 3,000 and the old one again above it
    grow(o, 8500 - 2999, voted({0, 4}));
    ChainShape once = voted({0, 4});
    once.tweak = [old = once.tweak](pb::ReceiptBodyV3& r, std::uint64_t x) {
        old(r, x);
        if (x == 3000) r.side.rules_epoch = 1;
    };
    grow(neither, 4600 - 2999, once);
    grow(c, 4600, voted({1}));
    ChainShape up;  // the release's chain: activated at 1,499
    up.tweak = [h0](pb::ReceiptBodyV3& r, std::uint64_t x) {
        r.side.ballot = pb::make_ballot(1, false);
        if (x >= h0) r.side.rules_epoch = 1;
    };
    grow(a, 4900, up);
    {
        // at 8,501 the newest completed window is 7: window 4 in the oldest kept slot, window 0 eight back
        const pb::RatchetState& s = o.node(at_pos(o, 8500)).rs;
        check(o.ar.rows().empty() && s.epoch_cur == 0 && s.levels == std::array<std::uint8_t, 4>{1, 0, 0, 0} &&
                      s.remembered[30 - 8] == pb::kLevelNext && a.ar.rows().size() == 1 && a.ar.rows()[0].h_act == h0,
              "latejoin: the old chain went past its windows 0 and 4 without activating and remembers both; the release's "
              "chain activated at " + std::to_string(h0));
    }
    KatServer so(o, 251), sc(c, 252), sa(a, 253);
    const auto join_with = [&net, &rp](const pb::EpochTable& table, KatServer& s, std::uint64_t top) {
        OneJoin x;
        x.je = std::make_unique<JoinerEnv>(net);
        x.je->in.rp = rp;
        x.je->in.T = table;
        x.j = std::make_unique<pb::Joiner>(x.je->in, kP53);
        s.top = top;
        x.j->offer(s.best_id(), s);
        x.r = x.j->run_next();
        return x;
    };
    const auto tail = [](const OneJoin& x) { return x.r ? ": " + rep_desc(*x.r) : std::string(": no attempt"); };
    // the attempt ended on the hold: not served, no token, the server not excluded, its pair queued again
    const auto waits = [](const OneJoin& x, const KatServer& s) {
        return x.r && x.r->end == pb::AttemptEnd::NotServed && x.r->row == pb::RowId::R3 &&
               x.r->missing == std::optional<pb::Missing>(pb::Missing::Hold) && x.r->strike == 0 &&
               !x.j->queue().excluded(s.id) && x.j->queue().size() == 1 && !x.j->adopted();
    };
    // the activation position inside the claim span: x0 1,265, x1 2,436
    {
        const OneJoin x = join_with(T, so, 4600);
        check(waits(x, so) && x.r->span.x0 < h0 && h0 <= x.r->span.x1 + 1 && x.r->at == h0 && x.r->alarms == 0,
              "late_join_across_claim: the joiner activates in its own step at " + std::to_string(h0) +
                      ", the old carrier there states the other side's epoch: not served, no alarm, no token, the server kept "
                      "for the next try, nothing adopted" + tail(x));
    }
    // the activation position above the claim span (window 1: 2,499 > x1 + 1)
    {
        const OneJoin x = join_with(T, sc, 4600);
        check(waits(x, sc) && x.r->span.x1 + 1 < h1 && x.r->at == h1,
              "late_join_across_computed: the old carrier at " + std::to_string(h1) +
                      " on a computed row: not served, no token, the server kept for the next try, nothing adopted" + tail(x));
    }
    // the activation position at the first replayed position: L = 1,499 + 3,335
    {
        const OneJoin x = join_with(T, so, 4834);
        check(waits(x, so) && x.r->span.x0 == h0 && x.r->at == h0 + 1 && x.r->alarms == 0,
              "late_join_at_first_position: the carrier at x0 is judged on its claimed epoch; the end comes at the next "
              "position: not served, no alarm, no token, the server kept for the next try" + tail(x));
    }
    // the adopted S past the activation position, window 0 its one kept window: x0 1,565
    {
        OneJoin x = join_with(T, so, 4900);
        check(x.r && x.r->span.x0 == 1565 && x.r->end == pb::AttemptEnd::NotServed && x.r->at == x.r->span.x0 &&
                      x.r->row == pb::RowId::R3 && x.r->missing == std::optional<pb::Missing>(pb::Missing::Hold) &&
                      x.r->strike == 0 && !x.j->queue().excluded(so.id) && x.j->queue().size() == 1 && !x.j->adopted(),
              "late_join_old_server: a hold at the first replayed position: not served, no token, the server not excluded, "
              "nothing adopted" + tail(x));
        sa.top = 4900;
        x.j->offer(sa.best_id(), sa);
        for (int i = 0; i < 4 && !x.j->adopted(); ++i) (void)x.j->run_next();
        const pb::JoinedState* js = x.j->adopted();
        const pb::Hash32 t = at_pos(a, 4900);
        check(js != nullptr && js->tree->find(t) != nullptr && js->tree->find(t)->rs == a.node(t).rs &&
                      js->ar.rows().size() == 1 && js->ar.rows()[0].epoch == 1 && js->ar.rows()[0].rules_digest == r1 &&
                      digest_of(*js, t) == digest_of(a, t),
              "late_join_old_server: the same joiner from a server of the release's chain completes: epoch 1 in its "
              "activation record, S and the lane digest the server's");
    }
    // windows 0 and 4 at level 1, x0 5,165 between their activation positions 1,499 and 5,499: window 0 in the newest
    // remembered slot, window 4 the kept one
    {
        const OneJoin x = join_with(T, so, 8500);
        const pb::RatchetState root = x.r ? o.node(at_pos(o, x.r->span.x0 - 1)).rs : pb::RatchetState{};
        check(x.r && x.r->span.x0 == 5165 && root.remembered.back() == pb::kLevelNext && root.levels.back() == pb::kLevelNext &&
                      x.r->span.x0 <= pb::window_h_act(rp, 4) && x.r->end == pb::AttemptEnd::NotServed &&
                      x.r->at == x.r->span.x0 && x.r->missing == std::optional<pb::Missing>(pb::Missing::Hold) &&
                      x.r->strike == 0 && !x.j->adopted(),
              "late_join_no_late_activation: the hold at the first window's activation position ends the attempt at x0; "
              "nothing activates at the second window's" + tail(x));
    }
    // a joiner without the attempt: no hold; the adopted S holds the server's remembered levels
    {
        const OneJoin x = join_with(none, so, 8500);
        const pb::JoinedState* js = x.j->adopted();
        const pb::Hash32 t = at_pos(o, 8500);
        const pb::CarrierNode* root = js ? js->tree->find(at_pos(o, js->x0 - 1)) : nullptr;
        check(js != nullptr && x.r->end == pb::AttemptEnd::Completed && root != nullptr &&
                      root->rs == o.node(at_pos(o, js->x0 - 1)).rs && root->rs.remembered.back() == pb::kLevelNext &&
                      js->tree->find(t)->rs == o.node(t).rs && digest_of(*js, t) == digest_of(o, t),
              "remembered_fold: a joiner without the attempt adopts the old chain: its S, remembered levels included, is the "
              "server's at x0 - 1 and at L" + tail(x));
    }
    // a node that went on with the old chain, back after a time off: its own store past the activation position 1,499 on a
    // branch that left the old chain at 2,000 (its window 2 voted), below its journal base
    {
        KatNode mine(net, kJ0, rp);
        grow(mine, 3400, voted({0, 2}));
        FullChain own(mine);
        own.release = &T;
        const std::optional<pb::VoteSide> v = own.vote();
        check(v && v->older && v->h_act == h0 && v->epoch == 0 && mine.store.base_pos() > 2000 &&
                      at_pos(mine, 1999) == at_pos(o, 1999) && at_pos(mine, 2000) != at_pos(o, 2000),
              "cform_back: set-up: the node's own state says that its chain went past 1,499 with epoch 0");
        const auto back = [&](std::vector<KatServer*> servers) {
            OneJoin x;
            x.je = std::make_unique<JoinerEnv>(net);
            x.je->in.rp = rp;
            x.je->in.T = T;
            x.j = std::make_unique<pb::Joiner>(x.je->in, kP53);
            x.j->set_own_chain(&own);
            for (KatServer* s : servers) x.j->offer(s->best_id(), *s);
            return x;
        };
        so.top = 4600;
        OneJoin one = back({&so});
        one.r = one.j->run_next();
        const pb::JoinedState* js = one.j->adopted();
        const pb::Hash32 to = at_pos(o, 4600);
        check(js != nullptr && one.r->end == pb::AttemptEnd::Completed && one.r->span.x0 < h0 && js->tip() == to &&
                      js->tree->find(to)->rs == o.node(to).rs && digest_of(*js, to) == digest_of(o, to) &&
                      js->tree->epoch_table().attempts.empty() && js->tree->best().rs.epoch_cur == 0,
              "cform_back: only the old chain is there: the first attempt reads it with the older table and adopts it" +
                      tail(one));
        // the epoch never falls along a chain: one that states the new epoch at 3,000 and the old one above it keeps to neither
        // side. It is read with the older table; the full one says that 3,000 states the vote's other side
        KatServer sn(neither, 259);
        OneJoin mix = back({&sn});
        mix.r = mix.j->run_next();
        check(at_pos(neither, 2999) == at_pos(o, 2999) && at_pos(neither, 3000) != at_pos(o, 3000) && waits(mix, sn) &&
                      mix.r->span.x1 + 1 < 3000 && mix.r->at == 3000,
              "cform_back: a chain that takes the new epoch and leaves it again is not adopted: the attempt ends where it "
              "states the other side's epoch, not served, no token, the server kept" + tail(mix));
        so.top = 4600;
        sa.top = 4900;
        OneJoin two = back({&so, &sa});
        const pb::Hash32 ta = at_pos(a, 4900);
        for (int i = 0; i < 4 && !(two.j->adopted() && two.j->adopted()->tip() == ta); ++i) two.r = two.j->run_next();
        const pb::JoinedState* ja = two.j->adopted();
        check(ja != nullptr && ja->tip() == ta && ja->tree->find(ta)->rs == a.node(ta).rs &&
                      digest_of(*ja, ta) == digest_of(a, ta) && ja->tree->epoch_table().attempts.size() == T.attempts.size() &&
                      ja->tree->best().rs.epoch_cur == 1 && !two.j->queue().excluded(so.id) && !two.j->queue().excluded(sa.id),
              "cform_back: a heavier chain of the release is there as well: it states epoch 1, is read with the full table, "
              "and wins" + tail(two));
        // the old chain is the heavier of the two, and its server is offered last, with its work as the claim; between them
        // one that claims twice that work and serves no body
        so.top = 8500;
        const pb::Hash32 th = at_pos(o, 8500);
        KatServer sx(o, 254);
        sx.top = 8500;
        sx.carriers_withheld = [](std::uint64_t) { return true; };
        const pb::U128 old_work = o.node(th).cum_work, release_work = a.node(ta).cum_work;
        OneJoin three = back({});
        three.j->offer(sa.best_id(), sa, release_work);
        three.j->offer(sx.best_id(), sx, ::c2pool::xmr::native::u128_add(old_work, old_work));
        three.j->offer(so.best_id(), so, old_work);
        std::vector<std::uint64_t> tried;
        for (int i = 0; i < 3; ++i) {
            three.r = three.j->run_next();
            if (three.r) tried.push_back(three.r->server);
        }
        const pb::JoinedState* jo = three.j->adopted();
        check(::c2pool::xmr::native::u128_greater(old_work, release_work) &&
                      tried == std::vector<std::uint64_t>{sx.id, so.id, sa.id},
              "cform_back: three servers, the greatest claim first: one whose claim does not hold costs one turn, then the "
              "old chain's, the heavier one offered last, then the release's");
        check(three.r && three.r->end == pb::AttemptEnd::Completed && three.r->tip == ta && jo != nullptr &&
                      jo->tip() == th && digest_of(*jo, th) == digest_of(o, th) && jo->tree->epoch_table().attempts.empty() &&
                      jo->tree->best().rs.epoch_cur == 0 && !three.j->queue().excluded(so.id) &&
                      !three.j->queue().excluded(sa.id),
              "cform_back: the old chain is the heavier of the two: the release's chain is read to its end and does not win; "
              "the node stays with the old chain and the older table" + tail(three));
        // first_turns: who has a first turn by claim. The servers of these attempts serve no header, so each attempt ends at
        // once and its pair is queued again. The honest pair is s1's, with the smallest claim
        KatServer s1(o, 255), s2(o, 256), s3(o, 257);
        for (KatServer* s : {&s1, &s2, &s3}) {
            s->top = 4600;
            s->on_headers = [](const pb::Hash32&, pb::ChainHeaders& r) { r.status = pb::LinkStatus::NotServed; };
        }
        const auto offer = [](OneJoin& x, KatServer& s, std::uint64_t claim) {
            x.j->offer(s.best_id(), s, pb::U128{claim, 0});
        };
        const auto next = [](OneJoin& x) {  // the server of the next attempt (0: none)
            const std::optional<pb::AttemptReport> r = x.j->run_next();
            return r ? r->server : std::uint64_t{0};
        };
        OneJoin again = back({});
        offer(again, s1, 1);
        offer(again, s2, 2);
        const std::uint64_t again1 = next(again);
        again.j->disconnect(s2.id);
        offer(again, s2, 2);
        check(again1 == s2.id && next(again) == s1.id,
              "first_turns: a server that took its first turn and connects again has no second one: the honest pair is next");
        OneJoin later = back({});
        offer(later, s1, 1);
        offer(later, s2, 2);
        const std::uint64_t later1 = next(later);
        offer(later, s3, 3);
        check(later1 == s2.id && next(later) == s1.id,
              "first_turns: a server that comes later, with a greater claim, does not pass the honest pair");
        // the own chain leaves the old side (the node's table lists no vote any more) and is found there again
        own.release = &none;
        const std::uint64_t plain = next(later);  // the queue's order: s2, s3, s1
        own.release = &T;
        check(plain == s2.id && next(later) == s3.id && next(later) == s2.id && next(later) == s1.id,
              "first_turns: dropped when the own chain is on the old side no more; found there again, the servers queued then "
              "have one each, by their claims");
        OneJoin early = back({});
        const std::uint64_t nobody = next(early);
        offer(early, s1, 1);
        offer(early, s2, 2);
        check(nobody == 0 && next(early) == s2.id,
              "first_turns: an attempt with no pair queued fixes nobody: the servers offered after it have their first turns");
        // s4 serves its headers; the newest one's Monero block is one this node does not hold and nobody serves. Its first
        // attempt runs before the own chain is found on the old side, and its pair waits on that block from then on
        KatServer s4(o, 258);
        s4.top = 4600;
        OneJoin waits_on = back({});
        const pb::Hash32 missing = o.bodies.get(at_pos(o, 4600))->own.blob.prev_id;
        waits_on.je->hidden.insert(missing);
        waits_on.je->unservable.insert(missing);
        offer(waits_on, s4, 4);
        offer(waits_on, s1, 1);
        own.release = &none;
        const std::uint64_t before = next(waits_on);
        own.release = &T;
        const std::size_t ready = waits_on.j->queue().ready();
        offer(waits_on, s2, 2);
        const std::uint64_t passed_over = next(waits_on);
        (void)waits_on.j->release_waits(std::nullopt);
        check(before == s4.id && ready == 1 && passed_over == s2.id && next(waits_on) == s4.id,
              "first_turns: a pair that waits on a Monero block is passed over and keeps its server's turn: once the block may "
              "be there, the greatest claim is next");
    }
    // an activated node and a heavier old chain (8,500 to its 4,900, forking at 1,000, below its journal base)
    {
        const auto activated = [&](const pb::EpochTable& table) {
            OneJoin x;
            x.je = std::make_unique<JoinerEnv>(net);
            x.je->in.rp = rp;
            x.je->in.T = table;
            x.j = std::make_unique<pb::Joiner>(x.je->in, kP53);
            return x;
        };
        FullChain own(a), next(a);
        own.release = &T;
        next.release = &none;
        so.top = 8500;
        OneJoin x = activated(T);
        x.j->set_own_chain(&own);
        x.j->offer(so.best_id(), so);
        x.r = x.j->run_next();
        const std::optional<pb::VoteSide> v = own.vote();
        check(v && !v->older && v->h_act == h0 && v->epoch == 1 && waits(x, so),
              "outage_of_one_side: an activated node reads the heavier old chain with the full table: it ends at the hold, "
              "nothing is adopted, the server is kept" + tail(x));
        // the same node under a program without the attempt: the old chain is read plainly
        OneJoin y = activated(none);
        y.j->set_own_chain(&next);
        y.j->offer(so.best_id(), so);
        y.r = y.j->run_next();
        const pb::Hash32 t = at_pos(o, 8500);
        check(y.j->adopted() != nullptr && y.j->adopted()->tip() == t && digest_of(*y.j->adopted(), t) == digest_of(o, t),
              "next_program_reads_old_chain: an activated node under a program without the attempt: the heavier old chain is "
              "adopted" + tail(y));
    }
}

// ---------------------------------------------------------------------------
// header: the header phase of an attempt (RULED 47 (a), RULED 48 (a);
// E-81, E-87). A no-PoW server names a huge top position and serves full, prompt
// pages; the checks on arrival end the attempt at the first bad header and (for
// (4), (5)) exclude the server with all its pairs, no token. The server serves a
// finite number of pages then a short reply , so a mutant with the checks
// removed ends NotServed rather than at the CTest timeout. The honest pair queued
// behind it completes.
// ---------------------------------------------------------------------------
struct FakeHeaderServer final : pb::JoinLink {
    std::uint64_t id;
    std::uint64_t top_pos;
    std::uint64_t page_limit;
    std::vector<pb::CarrierHeader> chain;  // oldest first; chain.back() = the top
    std::uint64_t pages = 0;
    std::size_t served_lo = 0;

    // mode: 0 flat unique blobs (no PoW); 1 cycle (2 alternating blobs, real PoW); 2 h decreases inside the top page;
    // 3 h decreases at the top page's boundary (its lowest header one height below the header under it); 4 flat unique
    // blobs, one header of the top page claiming t_origin = d_min - 1. `edit`: on the k-th header before its id is taken
    FakeHeaderServer(const KatNet& net, std::uint64_t peer, std::uint64_t top, std::uint64_t n, std::uint64_t limit,
                     int mode, std::uint64_t page, const std::function<void(pb::CarrierHeader&, std::uint64_t k)>& edit = {})
        : id(peer), top_pos(top), page_limit(limit) {
        pb::Hash32 parent = seq32(0x33);
        chain.reserve(n);
        for (std::uint64_t k = 0; k < n; ++k) {
            pb::CarrierHeader h;
            pb::ReceiptBodyV3& r = h.own;
            r.blob.major = 16;
            r.blob.minor = 16;
            // mode 2: one dip near the top (inside the top page); mode 3: the top page one height below the rest (the
            // dip at its boundary); else one held P_r
            const std::uint64_t ph = mode == 2   ? (k + 5 == n ? kAnchorH + 750 : kAnchorH + 800)
                                     : mode == 3 ? (k + page >= n ? kAnchorH + 750 : kAnchorH + 800)
                                                 : kAnchorH + 500;
            r.blob.timestamp = mon_ts(ph) + 1;
            r.blob.prev_id = mon_block(ph);
            const std::uint64_t b = mode == 1 ? k % 2 : k;  // the cycle repeats 2 blobs; else unique
            r.blob.nonce = static_cast<std::uint32_t>(b);
            for (int i = 0; i < 8; ++i) r.blob.tree_root[i] = static_cast<std::uint8_t>(b >> (8 * i));
            r.payee = net.refs[0];
            r.side.pool_id = net.pool_id;
            r.side.payee = net.ids[0];
            r.side.t_origin = mode == 4 && k + 2 == n ? pb::kRuledLaneParams.d_min - 1 : pb::kRuledLaneParams.d_min;
            r.side.tip = parent;
            r.side.give_author_bp = 10;
            r.reward_total = kReward;
            r.side.ballot = static_cast<std::uint16_t>(k);
            if (edit) edit(h, k);
            chain.push_back(h);
            parent = pb::receipt_id(r);
        }
    }
    std::uint64_t peer() const override { return id; }
    pb::Hash32 best_id() const { return pb::receipt_id(chain.back().own); }
    pb::ChainHeaders headers(const pb::Hash32& stop, std::uint64_t max, std::uint64_t) override {
        ++pages;
        pb::ChainHeaders out;
        if (pages > page_limit) {  // a short reply : a mutant with the checks removed ends NotServed, not at timeout
            out.status = pb::LinkStatus::Served;
            return out;
        }
        out.status = pb::LinkStatus::Served;
        std::size_t end;
        if (stop == pb::Hash32{}) {
            end = chain.size() - 1;
        } else {
            if (served_lo == 0 || pb::receipt_id(chain[served_lo - 1].own) != stop) {
                out.status = pb::LinkStatus::NotServed;
                return out;
            }
            end = served_lo - 1;
        }
        const std::size_t n = std::min<std::size_t>(max, end + 1);
        const std::size_t lo = end + 1 - n;
        for (std::size_t i = lo; i <= end; ++i) out.headers.push_back(chain[i]);
        served_lo = lo;
        out.first_pos = top_pos - (chain.size() - 1 - lo);
        return out;
    }
    pb::CarrierFrames carriers(const std::vector<pb::Hash32>&, bool, std::uint64_t) override {
        return pb::CarrierFrames{pb::LinkStatus::NotServed, {}};
    }
    pb::BucketFrames buckets(const pb::GetBuckets&, std::uint64_t) override {
        return pb::BucketFrames{pb::LinkStatus::NotServed, {}};
    }
};

void header() {
    JoinNet net(900);
    KatNode a(net, kJ0);
    grow(a, 4810);
    const std::uint64_t L = 4600;
    const pb::Hash32 dL = digest_of(a, at_pos(a, L));
    const std::uint64_t page = std::min<std::uint64_t>(kJ0, kNrt);
    // (5) a no-PoW server: flat unique blobs at top position 10^12; the attempt ends at the first bad PoW, excluded
    {
        FakeHeaderServer f(net, 401, 1000000000000ull, page * 3, 100, 0, page);
        KatServer h(a, 402);
        h.top = L;
        JoinerEnv je(net);
        for (const pb::CarrierHeader& hd : f.chain) je.bad_pow.insert(pb::receipt_id(hd.own));  // no PoW
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        j.offer(h.best_id(), h);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Header && r->strike == 0 && f.pages <= 2 && j.queue().excluded(401),
              "header (5): a no-PoW server ends the attempt at the first bad-PoW header, excluded, 0 tokens" +
                      (r ? ": " + rep_desc(*r) : ""));
        const std::optional<pb::AttemptReport> r2 = j.run_next();
        check(r2 && r2->end == pb::AttemptEnd::Completed && j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL,
              "header (5): the honest pair queued behind it completes and reaches A's digest" +
                      (r2 ? ": " + rep_desc(*r2) : ""));
    }
    // (2) a server serving two alternating blobs (ids repeat), real PoW: the first repeated id is a contradiction
    {
        FakeHeaderServer f(net, 403, 1000000000000ull, page * 3, 100, 1, page);
        JoinerEnv je(net);  // the cycle blobs are NOT in bad_pow: they pass (5), so (2) fires first
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Contradiction && r->strike == 0 && f.pages == 1 && j.queue().excluded(403),
              "header (2): a repeated header id in the header phase is a contradiction, excluded, 0 tokens" +
                      (r ? ": " + rep_desc(*r) : ""));
    }
    // (4) a real-PoW server whose chain carries a header whose h is below its predecessor's (going up the chain):
    // the attempt ends, excluded, 0 tokens (the honest pair behind it completes)
    {
        FakeHeaderServer f(net, 404, 1000000000000ull, page * 3, 100, 2, page);
        KatServer h(a, 405);
        h.top = L;
        JoinerEnv je(net);  // real PoW (not in bad_pow); the dip in h triggers (4)
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        j.offer(h.best_id(), h);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Header && r->strike == 0 && r->what == "h decreases along the header chain" &&
                      j.queue().excluded(404),
              "header (4): h below its predecessor ends the attempt, excluded, 0 tokens" + (r ? ": " + rep_desc(*r) : ""));
        const std::optional<pb::AttemptReport> r2 = j.run_next();
        check(r2 && r2->end == pb::AttemptEnd::Completed && j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL,
              "header (4): the honest pair queued behind it completes" + (r2 ? ": " + rep_desc(*r2) : ""));
    }
    // (4) at a page boundary: every header of the top page one height below the header under it (real PoW, P_r
    // resolving): the second reply's top header is above the held lowest one -> the end, excluded, 0 tokens
    {
        FakeHeaderServer f(net, 406, 1000000000000ull, page * 3, 100, 3, page);
        KatServer h(a, 407);
        h.top = L;
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        j.offer(h.best_id(), h);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Header && r->strike == 0 && r->what == "h decreases at a page boundary" &&
                      f.pages == 2 && j.queue().excluded(406),
              "header (4) at a page boundary: the end at the second reply, excluded, 0 tokens" + (r ? ": " + rep_desc(*r) : ""));
        const std::optional<pb::AttemptReport> r2 = j.run_next();
        check(r2 && r2->end == pb::AttemptEnd::Completed && j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL,
              "header (4) at a page boundary: the honest pair queued behind it completes" + (r2 ? ": " + rep_desc(*r2) : ""));
    }
    // (5) t_origin >= d_min: a header whose PoW passes at its own claimed t_origin = d_min - 1 -> the end, excluded,
    // 0 tokens
    {
        FakeHeaderServer f(net, 408, 1000000000000ull, page * 3, 100, 4, page);
        KatServer h(a, 409);
        h.top = L;
        JoinerEnv je(net);  // every blob passes the PoW at its claimed t_origin (none in bad_pow)
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        j.offer(h.best_id(), h);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Header && r->strike == 0 && r->what == "a header's PoW at its own t_origin" &&
                      f.pages == 1 && j.queue().excluded(408),
              "header (5): t_origin = d_min - 1 with a passing PoW ends the attempt at the first reply, excluded, 0 tokens" +
                      (r ? ": " + rep_desc(*r) : ""));
        const std::optional<pb::AttemptReport> r2 = j.run_next();
        check(r2 && r2->end == pb::AttemptEnd::Completed && j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL,
              "header (5) t_origin: the honest pair queued behind it completes" + (r2 ? ": " + rep_desc(*r2) : ""));
    }
    // headers under rules that the table has not (epoch 1), each one at the least difficulty: the order of heights is not
    // asked of them. They climb a height in twelve shares, but 3,697 to 3,840 stand five below the share under them (at a
    // page's end) and 5,000 two below its neighbours (inside one). The span is read by the greatest height so far: 308 above
    // b0 at L' = 3,840, so x0 is the first share above 210, 2,532, and 3,697 to 6,000 count. Below 372: one a request
    {
        const std::uint64_t top = 6000;
        const auto height = [](std::uint64_t x) {
            return x > 3696 && x <= 3840 ? h_pos(3696) - 5 : x == 5000 ? h_pos(x) - 2 : h_pos(x);
        };
        const std::uint64_t least = pb::kRuledLaneParams.d_min;
        FakeHeaderServer f(net, 412, top, top, top, 4, page, [&](pb::CarrierHeader& c, std::uint64_t k) {
            c.own.blob.prev_id = mon_block(height(k + 1) - 1);
            c.own.side.rules_epoch = 1;
            c.own.side.t_origin = least;
        });
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::NotServed && r->other_rules && r->strike == 0 && r->span.x0 == 2532
                      && r->other_rules->from(0) == ::c2pool::xmr::native::U128{(top - 3696) * least, 0}
                      && !j.queue().excluded(412),
              "header (4): under rules that the table has not the order of heights is not asked; each share counts at the least "
              "difficulty that it states" + (r ? ": " + rep_desc(*r) : ""));
    }
    // the least difficulty is asked of them: a list without an end, each share a step below it, ends with its first page
    {
        FakeHeaderServer f(net, 413, 1000000000000ull, page * 6, 100, 0, page, [](pb::CarrierHeader& c, std::uint64_t) {
            c.own.side.rules_epoch = 1;
            c.own.side.t_origin = pb::kRuledLaneParams.d_min - 1;
        });
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Header && r->strike == 0 && !r->other_rules && f.pages == 1
                      && j.queue().excluded(413),
              "header (5): the least difficulty is asked under such rules too: a list a step below it ends with its first page, "
              "excluded, and shows no work (" + std::to_string(f.pages) + " pages)" + (r ? ": " + rep_desc(*r) : ""));
    }
    // a header in another form than its rules' (pathb_relay_wire.hpp, read_other_form) where the table has them: the page is
    // refused as one that does not decode
    {
        FakeHeaderServer f(net, 414, page, page, 100, 0, page,
                           [&](pb::CarrierHeader& c, std::uint64_t k) { c.other_form = k + 2 == page; });
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::NotServed && r->strike == 1 && !r->other_rules && f.pages == 1,
              "header: another form under rules that the table has: not served, a token" + (r ? ": " + rep_desc(*r) : ""));
    }
    // the same under the rules of epoch 1, where the table has those too
    {
        FakeHeaderServer f(net, 415, page, page, 100, 0, page, [&](pb::CarrierHeader& c, std::uint64_t k) {
            c.other_form = k + 2 == page;
            c.own.side.rules_epoch = c.other_form ? 1 : 0;
        });
        JoinerEnv je(net);
        const pb::Hash32 r1 = seq32(0xA1);
        je.in.T.compiled.push_back(pb::CompiledEpoch{1, r1, std::nullopt});
        je.in.T.attempts.push_back(pb::Deployment{1, r1, pb::kKindVote, 0, 26000, 0});
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::NotServed && r->strike == 1 && !r->other_rules && f.pages == 1,
              "header: another form under the rules of epoch 1 that the table has: not served, a token" +
                      (r ? ": " + rep_desc(*r) : ""));
    }
    // the young path's header phase (the pair's young mark): (5) on arrival, page by page; a server whose top page has
    // real PoW and every lower header none ends the attempt at its second reply, excluded, 0 tokens
    {
        FakeHeaderServer f(net, 410, 1000000000000ull, page * 3, 100, 0, page);
        JoinerEnv je(net);
        for (std::size_t k = 0; k + page < f.chain.size(); ++k) je.bad_pow.insert(pb::receipt_id(f.chain[k].own));
        pb::JoinAttempt att(je.in, f, kP53, nullptr);
        att.set_force_young(true);
        const pb::AttemptReport r = att.run(f.best_id());
        check(r.end == pb::AttemptEnd::Header && pb::attempt_excludes(r.end) && r.strike == 0 && f.pages == 2,
              "header (5) on the young path: checked page by page, the end at the second reply (" + std::to_string(f.pages) +
                      " pages), excluded, 0 tokens: " + rep_desc(r));
    }
    // the records of the header phase, kept page by page: each held header's P_r resolved once
    {
        KatServer h(a, 411);
        h.top = L;
        JoinerEnv je(net);
        std::uint64_t resolves = 0, at_body = 0, served = 0;
        bool bodies = false;
        const auto base = je.in.resolve_pr;
        je.in.resolve_pr = [&](const pb::Hash32& p_r) {
            ++resolves;
            return base(p_r);
        };
        h.on_headers = [&](const pb::Hash32&, pb::ChainHeaders& out) {
            if (!bodies) served += out.headers.size();
        };
        h.on_bodies = [&](const std::vector<pb::Hash32>&, pb::CarrierFrames&) {
            if (!bodies) at_body = resolves;
            bodies = true;
        };
        pb::Joiner j(je.in, kP53);
        j.offer(h.best_id(), h);
        const std::optional<pb::AttemptReport> r = j.run_next();
        check(r && r->end == pb::AttemptEnd::Completed && bodies && served > kNrt && at_body == served,
              "header records: the header phase resolves each held header's P_r once (" + std::to_string(at_body) +
                      " resolves for " + std::to_string(served) + " headers)" + (r ? ": " + rep_desc(*r) : ""));
    }
}

// ---------------------------------------------------------------------------
// jc: ruling 53 (JC-1ii-M (a); E-99..E-105): the claimed retarget
// prefix [x_pre, x0 - 1]; d at or below the root a claim; the claimed view at a
// prefix fork f, one S(f) fetch per walked branch forking at a prefix node (the
// closure's included), at the branch's first carrier; a bin sealed on such a
// branch from a served bucket of its next carrier; no node below the root the
// joined tree's best. Vectors V1-V16 and V2b (sections jc1-jc5).
// ---------------------------------------------------------------------------
const std::uint64_t kF = pb::kRuledLaneParams.open_bins;      // F
const std::uint64_t kFresh = pb::kRuledLaneParams.fresh_max;  // Fresh

HOf rate_of(std::uint64_t per_height) {
    return [per_height](std::uint64_t x) { return kLaneB0 + x / per_height; };
}

struct JcBounds {
    bool young = true;
    std::uint64_t x0 = 0, x1 = 0, x_pre = 0;
};
JcBounds jc_bounds(std::uint64_t L, const HOf& hof) {
    const auto rec = [&](std::uint64_t x) -> std::optional<std::uint64_t> {
        if (x > L) return std::nullopt;  // the chain ends at L
        return x == 0 ? kLaneB0 : hof(x);
    };
    const pb::SpanResult s = pb::span_bounds(pb::kRuledLaneParams, L, rec, kLaneB0);
    JcBounds o;
    o.young = s.bounds.young;
    o.x0 = s.bounds.x0;
    o.x1 = s.bounds.x1;
    if (!o.young) {
        const pb::PreStart ps = pb::pre_start(pb::kRuledLaneParams, o.x0, rec);
        o.x_pre = ps.status == pb::SpanStatus::Ok ? ps.x_pre : 0;
    }
    return o;
}

// x_pre by its definition (E-99), by brute force over a record function.
std::uint64_t x_pre_ref(std::uint64_t x0, const HOf& hof) {
    const auto H = [&](std::uint64_t x) { return x == 0 ? kLaneB0 : hof(x); };
    const std::uint64_t y = x0 >= 1 + kJ0 ? x0 - 1 - kJ0 : 0;
    const std::int64_t thr = static_cast<std::int64_t>(H(y)) - 98;
    std::uint64_t g = 0;
    while (static_cast<std::int64_t>(H(g)) <= thr) ++g;
    const std::int64_t m = std::min<std::int64_t>(static_cast<std::int64_t>(x0) - static_cast<std::int64_t>(kNrt),
                                                  static_cast<std::int64_t>(g));
    return static_cast<std::uint64_t>(std::max<std::int64_t>(1, m));
}

// One run of J's queue: the reports in order; at every replay step the store's and the tree's best is the replayed
// carrier of the candidate's chain (the candidate node `cand`).
struct JcRun {
    std::vector<pb::AttemptReport> reps;
    bool best_each_step = true;
    std::uint64_t steps = 0;
};
JcRun jc_run(pb::Joiner& j, KatNode& cand, int rounds) {
    JcRun o;
    j.set_on_step([&o, &cand](pb::JoinedState& s, std::uint64_t x) {
        ++o.steps;
        const pb::Hash32 cx = at_pos(cand, x);
        o.best_each_step = o.best_each_step && s.store->best_tip() == cx && s.tree->best().id == cx;
    });
    for (int i = 0; i < rounds && !j.adopted(); ++i) {
        std::optional<pb::AttemptReport> r = j.run_next();
        if (!r) break;
        o.reps.push_back(std::move(*r));
    }
    j.set_on_step({});
    return o;
}

// "J completes": the last attempt Completed at L, J's digest == A's, 0 alarms, 0 tokens, no server excluded; the
// best of the store and the tree is the replayed carrier at every step, and at L both are L.
void jc_completes(const std::string& tag, const pb::Joiner& j, const JcRun& run, KatNode& cand, std::uint64_t L) {
    const pb::AttemptReport* last = run.reps.empty() ? nullptr : &run.reps.back();
    bool clean = !run.reps.empty();
    for (const pb::AttemptReport& r : run.reps) clean = clean && r.alarms == 0 && r.strike == 0 && !j.queue().excluded(r.server);
    const pb::JoinedState* s = j.adopted();
    check(last != nullptr && last->end == pb::AttemptEnd::Completed && last->L == L && clean && s != nullptr &&
                  digest_of(*s, at_pos(cand, L)) == digest_of(cand, at_pos(cand, L)),
          tag + ": J completes at L; J's digest == A's; 0 alarms, 0 tokens, no server excluded" +
                  (last != nullptr ? ": " + rep_desc(*last) : std::string()));
    check(run.steps > 0 && run.best_each_step,
          tag + ": at every replay step store.best_tip() == tree.best() == the replayed carrier (" +
                  std::to_string(run.steps) + " steps)");
    check(s != nullptr && s->tree->best().id == s->store->best_tip() && s->store->best_tip() == at_pos(cand, L),
          tag + ": at L tree.best() == the store tip == L");
}

// h(r) for a receipt on a side carrier s carried by the span carrier at q: fresh on s, its bin open at q - 1, live at q.
std::uint64_t carried_h(KatNode& a, const pb::Hash32& s, std::uint64_t q) {
    const pb::CarrierNode& sn = a.node(s);
    const std::uint64_t open_lo = a.node(at_pos(a, q - 1)).H + 1 > kF ? a.node(at_pos(a, q - 1)).H + 1 - kF : 0;
    const std::uint64_t live_lo = a.node(at_pos(a, std::min(q - 1, sn.pos + 1))).H;
    return std::max({sn.h, open_lo, live_lo});
}

// A receipt on s (its h from carried_h) carried by a new carrier at q on A's best chain: placed; true when placed and
// the receipt live there.
struct Carried {
    pb::Hash32 cid{};
    bool placed = false;
    bool live = false;
};
Carried carry_on_side(KatNode& a, const pb::Hash32& s, std::uint64_t q, const HOf& hof, std::uint64_t nonce) {
    Carried o;
    const std::uint64_t hr = carried_h(a, s, q);
    const pb::ReceiptBodyV3 r = body_on(a, s, hr, 7, nonce);
    const pb::CarrierBodyV3 c = carrier_on(a, at_pos(a, q - 1), hof(q), {r}, q % 4, nonce + 1);
    o.cid = pb::receipt_id(c.own);
    const Admitted ac = admit_place(a, c);
    o.placed = ac.placed && a.store.best_at(q) == o.cid && hr <= a.node(s).h + kFresh;
    if (o.placed)
        if (const pb::LaneDelta* d = a.store.delta(o.cid))
            o.live = !d->placed.empty() && d->placed[0].live;
    return o;
}

// A side branch of `len` carriers on the carrier `on` at heights hs(i) (i = 1 .. len); carrying `first_carries` on
// its first carrier. The ids in branch order.
std::vector<pb::Hash32> side_branch(KatNode& a, const pb::Hash32& on, std::uint64_t len,
                                    const std::function<std::uint64_t(std::uint64_t)>& hs, std::uint64_t nonce,
                                    const std::vector<pb::ReceiptBodyV3>& first_carries = {}) {
    std::vector<pb::Hash32> out;
    pb::Hash32 p = on;
    for (std::uint64_t i = 1; i <= len; ++i) {
        const pb::CarrierBodyV3 s = carrier_on(a, p, hs(i), i == 1 ? first_carries : std::vector<pb::ReceiptBodyV3>{},
                                               5 + i % 3, nonce + i);
        const Admitted ad = admit_place(a, s);
        if (!ad.placed) {
            check(false, "side branch: carrier " + std::to_string(i) + " not placed: " + desc(ad.r));
            break;
        }
        p = pb::receipt_id(s.own);
        out.push_back(p);
    }
    return out;
}

std::unique_ptr<KatServer> jc_server(KatNode& a, std::uint64_t id, std::uint64_t L, bool retention) {
    auto s = std::make_unique<KatServer>(a, id);
    s->top = L;
    s->retention = retention;  // P-51's default floors (join_serve_floors)
    return s;
}

// V1's chain: a side carrier s on the prefix node f = x0 - 3 carrying one receipt (its tip at x0 - 4); a receipt r on
// s carried by the span carrier at x0 + 1.
struct V1Chain {
    std::unique_ptr<KatNode> a;
    JcBounds b;
    std::uint64_t L = 7000;
    pb::Hash32 sid{}, cid{};
};
V1Chain v1_chain(const JoinNet& net, std::uint64_t per_h, std::uint64_t nonce, std::uint64_t top = 210) {
    V1Chain v;
    const HOf hof = rate_of(per_h);
    v.b = jc_bounds(v.L, hof);
    v.a = std::make_unique<KatNode>(net, 9000);  // A keeps its side views (it serves S(f) and the side bodies)
    KatNode& a = *v.a;
    ChainShape sh;
    sh.hof = hof;
    const std::uint64_t x0 = v.b.x0;
    grow(a, x0, sh);
    const pb::Hash32 fork = at_pos(a, x0 - 3), below = at_pos(a, x0 - 4);
    const pb::ReceiptBodyV3 rs = body_on(a, below, a.node(below).h, 3, nonce + 1);
    const pb::CarrierBodyV3 s = carrier_on(a, fork, a.node(fork).h, {rs}, 5, nonce + 2);
    v.sid = pb::receipt_id(s.own);
    const Admitted as = admit_place(a, s);
    const Carried c = carry_on_side(a, v.sid, x0 + 1, hof, nonce + 3);
    v.cid = c.cid;
    grow(a, v.L + top - (x0 + 1), sh);
    check(!v.b.young && as.placed && c.placed && c.live && a.store.best_at(x0 - 2) != v.sid,
          "V1 chain (" + std::to_string(per_h) + " per height): A places s on f = x0 - 3 (a side branch), and the span "
          "carrier at x0 + 1 carrying a live receipt on s; x0 = " + std::to_string(x0) + ", x_pre = " +
                  std::to_string(v.b.x_pre));
    return v;
}

// V1 (5.3 (iii) honest; P1, P2; E-99 A (1), E-100 A (2), E-105) at a P-51-default server, and V5 (B6) on its
// joined state; a second leg at 10 positions per height, where x_pre = x0 - N_rt and the window at f leaves it.
void jc_v1_v5(const JoinNet& net) {
    for (const std::uint64_t per_h : {std::uint64_t{12}, std::uint64_t{10}}) {
        const std::string tag = "V1 (" + std::to_string(per_h) + " per height)";
        V1Chain v = v1_chain(net, per_h, 5100000 + per_h * 1000);
        KatNode& a = *v.a;
        auto s = jc_server(a, 501, v.L, true);
        std::set<pb::Hash32> ats;
        s->on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames&) { ats.insert(q.at); };
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(s->best_id(), *s);
        const JcRun run = jc_run(j, a, 1);  // the first attempt
        jc_completes(tag, j, run, a, v.L);
        const pb::JoinedState* js = j.adopted();
        check(js != nullptr && ats.count(v.sid) != 0 && js->tree->find(v.sid) != nullptr && !run.reps.empty() &&
                      !run.reps[0].force_young,
              tag + ": S(f) and the claimed view at f from FC_GETBUCKETS at s; s placed in J's tree; no young mark");
        const HOf hof = rate_of(per_h);
        check(js != nullptr && v.b.x_pre == x_pre_ref(v.b.x0, hof) && js->store->first_record_pos() == v.b.x_pre &&
                      js->tree->find(at_pos(a, v.b.x_pre)) != nullptr &&
                      (v.b.x_pre == 1 || js->tree->find(at_pos(a, v.b.x_pre - 1)) == nullptr),
              tag + ": the claimed prefix starts at x_pre = " + std::to_string(v.b.x_pre) + " (x0 - x_pre = " +
                      std::to_string(v.b.x0 - v.b.x_pre) + "): nodes from x_pre, none below");
        if (per_h == 12)
            check(v.b.x0 - v.b.x_pre >= 2317 && v.b.x0 - v.b.x_pre <= 2328, tag + ": x0 - x_pre in [2,317, 2,328]");
        else
            check(v.b.x_pre == v.b.x0 - kNrt, tag + ": below about 10.4 per height x_pre = x0 - N_rt");
        if (per_h != 12 || js == nullptr) continue;
        // V1, the S(f) fold over the first carrier's carried list (FX-5): J's header path of s fails (its PoW), so the
        // walk ends before it takes s's body set; the S(f) fetch takes it first and its fold matches: the attempt ends
        // as an unplaceable span carrier, no alarm
        {
            auto sp = jc_server(a, 502, v.L, true);
            JoinerEnv jp(net);
            jp.bad_pow.insert(v.sid);
            pb::Joiner jj(jp.in, kP53);
            jj.offer(sp->best_id(), *sp);
            const std::optional<pb::AttemptReport> rp = jj.run_next();
            check(rp && rp->end == pb::AttemptEnd::Unplaceable && rp->alarms == 0 && rp->strike == 0,
                  tag + ", s's header path failing at J: the S(f) fold runs over s's carried list (no alarm); the "
                  "attempt ends as an unplaceable span carrier" + (rp ? ": " + rep_desc(*rp) : std::string()));
        }
        // V5 (B6): no padded d below the root: after every prefix node at or below x0 - 2 the joined tree's d is
        // absent (its window leaves the held prefix) or equals A's (a held window)
        std::uint64_t absent = 0, equal = 0, differ = 0;
        for (std::uint64_t x = v.b.x_pre; x + 2 <= v.b.x0; ++x) {
            const pb::Hash32 id = at_pos(a, x);
            const std::optional<std::uint64_t> dj = js->tree->next_difficulty(id);
            if (!dj)
                ++absent;
            else if (dj == a.tree.next_difficulty(id))
                ++equal;
            else
                ++differ;
        }
        check(absent > 0 && equal > 0 && differ == 0,
              "V5 (B6): after a prefix node no padded d: " + std::to_string(absent) + " absent (window leaves the prefix), " +
                      std::to_string(equal) + " equal to A's, " + std::to_string(differ) + " differ");
        check(js->tree->find(v.sid) != nullptr && js->tree->find(v.sid)->d == a.node(v.sid).d,
              "V5 (B6): s's d in J's tree (its claimed t_origin, A (1)) == A's");
    }
}

// V16 (S(f) not served; card fact 5): V1's shape; the attempt's server answers the S(f) fetch NotServed (leg 1) or
// lets it run to the abandon timer (leg 2, no frame); an honest server queued second.
void jc_v16(const JoinNet& net) {
    V1Chain v = v1_chain(net, 12, 5160000);
    KatNode& a = *v.a;
    const pb::Hash32 dL = digest_of(a, at_pos(a, v.L));
    for (const int leg : {0, 1}) {
        const std::string tag = std::string("V16 (S(f) ") + (leg == 0 ? "not served" : "no reply, the abandon timer") + ")";
        auto f = jc_server(a, 510 + leg, v.L, true);
        auto h = jc_server(a, 520 + leg, v.L, true);
        f->on_buckets = [&, leg](const pb::GetBuckets& q, pb::BucketFrames& out) {
            if (q.at != v.sid) return;
            out.frames.clear();
            out.status = leg == 0 ? pb::LinkStatus::NotServed : pb::LinkStatus::NoReply;
        };
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f->best_id(), *f);
        j.offer(h->best_id(), *h);
        const std::optional<pb::AttemptReport> r1 = j.run_next();
        bool requeued = false;
        for (const pb::AttemptQueue::Pair& p : j.queue().pairs()) requeued = requeued || p.server == f->id;
        check(r1 && r1->server == f->id && r1->end == pb::AttemptEnd::NotServed && r1->alarms == 0 && r1->strike == 0 &&
                      !r1->force_young && !j.queue().excluded(f->id) && requeued && j.adopted() == nullptr,
              tag + ": the attempt ends as non-service: no alarm, no token, no exclusion, the pair re-queued, nothing "
              "placed" + (r1 ? ": " + rep_desc(*r1) : std::string()));
        const std::optional<pb::AttemptReport> r2 = j.run_next();
        check(r2 && r2->server == h->id && r2->end == pb::AttemptEnd::Completed && r2->alarms == 0 && j.adopted() &&
                      digest_of(*j.adopted(), at_pos(a, v.L)) == dL,
              tag + ": the next server's attempt completes; J's digest == A's" + (r2 ? ": " + rep_desc(*r2) : std::string()));
    }
}

// A nested shape (V2, V2b, V3): s on the carrier at f carrying b' whose tip t' lies on c's chain at t (h(b') =
// h(t') + 2); a receipt on s carried at q.
struct Nested {
    pb::Hash32 sid{}, tid{};
    bool placed = false;
};
Nested nested_shape(KatNode& a, std::uint64_t f, std::uint64_t t, std::uint64_t q, const HOf& hof, std::uint64_t nonce) {
    Nested o;
    const pb::Hash32 fork = at_pos(a, f);
    o.tid = at_pos(a, t);
    const pb::ReceiptBodyV3 bp = body_on(a, o.tid, a.node(o.tid).h + 2, 1, nonce + 1);
    const pb::CarrierBodyV3 s = carrier_on(a, fork, a.node(fork).h, {bp}, 5, nonce + 2);
    o.sid = pb::receipt_id(s.own);
    const Admitted as = admit_place(a, s);
    const Carried c = carry_on_side(a, o.sid, q, hof, nonce + 3);
    o.placed = as.placed && c.placed && c.live;
    if (!as.placed) std::printf("  nested shape: s not placed: %s\n", desc(as.r).c_str());
    return o;
}

// V2 (Q; E-99 A (3)): f = x0 - 1,100, the nested tip at x0 - 2,200 (between x_pre and x0 - N_rt); the boundary leg
// f = x0 - 1 - J_0 with the nested tip exactly at g(x0 - 1 - J_0) = x_pre (one position lower: refused by A).
// V2b (24 per height, L = 10,000): the nested tip between g(x0 - 1 - J_0) and x0 - N_rt - J_0.
// V3 (F-2; E-99 A (1)): a fork above the root (x0 + 1), the nested tip at x0 - 1,160.
void jc_nested(const JoinNet& net) {
    struct Leg {
        std::string name;
        std::uint64_t per_h, L;
        std::int64_t f, t, q;  // offsets from x0 (t: 0 with at_x_pre)
        bool at_x_pre;
        bool boundary;
    };
    const std::int64_t j0 = static_cast<std::int64_t>(kJ0);
    const std::vector<Leg> legs{
            {"V2 (Q)", 12, 7000, -1100, -2200, 1, false, false},
            {"V2 (boundary)", 12, 7000, -1 - j0, 0, 0, true, true},
            {"V2b (24 per height)", 24, 10000, -1 - j0, 0, 0, false, false},
            {"V3 (F-2)", 12, 7000, 1, -1160, 4, false, false},
    };
    std::uint64_t k = 0;
    for (const Leg& lg : legs) {
        ++k;
        const HOf hof = rate_of(lg.per_h);
        const JcBounds b = jc_bounds(lg.L, hof);
        const std::int64_t x0 = static_cast<std::int64_t>(b.x0);
        std::uint64_t t = static_cast<std::uint64_t>(x0 + lg.t);
        if (lg.at_x_pre) t = b.x_pre;
        if (lg.per_h == 24) t = (b.x_pre + (b.x0 - kNrt - kJ0)) / 2;  // between g(x0 - 1 - J_0) and x0 - N_rt - J_0
        const std::uint64_t f = static_cast<std::uint64_t>(x0 + lg.f), q = static_cast<std::uint64_t>(x0 + lg.q);
        const std::string tag = lg.name;
        check(!b.young && b.x_pre == x_pre_ref(b.x0, hof) && t >= b.x_pre && f + 1 + kJ0 >= q,
              tag + ": x0 = " + std::to_string(b.x0) + ", x_pre = " + std::to_string(b.x_pre) + ", fork " + std::to_string(f) +
                      ", nested tip " + std::to_string(t) + ", carried at " + std::to_string(q));
        if (lg.per_h == 24)
            check(t < b.x0 - kNrt - kJ0 && b.x_pre < b.x0 - kNrt - kJ0, tag + ": the nested tip lies below x0 - N_rt - J_0");
        if (lg.name == "V2 (Q)") check(t > b.x_pre && t < b.x0 - kNrt, tag + ": the nested tip lies in (x_pre, x0 - N_rt)");
        KatNode a(net, 9000);
        ChainShape sh;
        sh.hof = hof;
        grow(a, q - 1, sh);
        const Nested n = nested_shape(a, f, t, q, hof, 5200000 + k * 1000);
        check(n.placed, tag + ": A places s (carrying b' on the nested tip) and the span carrier carrying a live receipt on s");
        if (lg.boundary) {
            // one position lower: a full node refuses it (#7 / #6), so no honest server serves it
            const pb::Hash32 low = at_pos(a, t - 1);
            const pb::ReceiptBodyV3 bl = body_on(a, low, a.node(low).h + 2, 2, 5290001);
            const pb::CarrierBodyV3 sl = carrier_on(a, at_pos(a, f), a.node(at_pos(a, f)).h, {bl}, 6, 5290002);
            const pb::AdmitResult rl = pb::admit_carrier(a.env(), frame_of(sl), pb::CarrierRole::Frame);
            check(rl.verdict == pb::AdmitVerdict::Strike || rl.verdict == pb::AdmitVerdict::Refuse,
                  tag + ": a nested tip one position below g(x0 - 1 - J_0) is refused by a full node: " + desc(rl));
        }
        grow(a, lg.L + 210 - q, sh);
        auto s = jc_server(a, 530 + k, lg.L, true);
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(s->best_id(), *s);
        const JcRun run = jc_run(j, a, 1);
        jc_completes(tag, j, run, a, lg.L);
        check(j.adopted() && j.adopted()->tree->find(n.tid) != nullptr && j.adopted()->tree->find(n.sid) != nullptr,
              tag + ": the nested tip is a node of J's tree; s placed");
    }
}

// V15 (DF-6; the clamps of E-99): short mature spans with lc(H(x0 - 1)) > 0: leg 1 (12 per height, L = 5,000:
// x0 - N_rt <= 0), leg 2 (10 per height, x0 <= J_0: max(0, x0 - 1 - J_0) acts), leg 3 (12 per height, L = 5,650,
// x0 > N_rt with g(x0 - 1 - J_0) <= 1: the scan reaches position 0 and max(1, .) takes x_pre = 1); x_pre = 1, J
// completes.
void jc_v15(const JoinNet& net) {
    struct Leg {
        std::uint64_t per_h, L;
    };
    std::uint64_t k = 0;
    for (const Leg lg : {Leg{12, 5000}, Leg{10, 4435}, Leg{12, 5650}}) {
        ++k;
        const HOf hof = rate_of(lg.per_h);
        const JcBounds b = jc_bounds(lg.L, hof);
        const std::string tag = "V15 leg " + std::to_string(k) + " (" + std::to_string(lg.per_h) + " per height, L = " +
                                std::to_string(lg.L) + ", x0 = " + std::to_string(b.x0) + ")";
        const std::uint64_t lc = pb::bin_leaf_count(hof(b.x0 - 1), kLaneB0, kF);
        const bool shape = k == 1 ? (b.x0 <= kNrt && b.x0 > kJ0) : k == 2 ? b.x0 <= kJ0 : b.x0 > kNrt;
        check(!b.young && lc > 0 && shape && b.x_pre == 1 && x_pre_ref(b.x0, hof) == 1,
              tag + ": a mature span (lc(H(x0 - 1)) = " + std::to_string(lc) + "), x_pre = 1" +
                      (k == 1 ? " (x0 - N_rt <= 0)"
                              : k == 2 ? " (x0 - 1 - J_0 < 0 taken as 0)" : " (x0 > N_rt, the first x above the threshold is 0)"));
        KatNode a(net, 9000);
        ChainShape sh;
        sh.hof = hof;
        grow(a, lg.L + 210, sh);
        auto s = jc_server(a, 540 + k, lg.L, true);
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(s->best_id(), *s);
        const JcRun run = jc_run(j, a, 1);
        jc_completes(tag, j, run, a, lg.L);
        check(j.adopted() && j.adopted()->store->first_record_pos() == 1 && j.adopted()->tree->find(at_pos(a, 1)) != nullptr,
              tag + ": the claimed prefix starts at position 1");
    }
}

// V4 (P3; E-100, INV-31): a full node whose own chain A is lighter (a partition deeper than its journal); the heavier
// honest candidate carries V1's shape: the attempt completes and rule (4) replaces A; the lost count is logged.
void jc_v4(const JoinNet& net) {
    const std::uint64_t g = 1000;
    KatNode a(net, kJ0);
    grow(a, g);
    ChainShape sa;
    sa.nonce0 = 6200000;
    grow(a, 3000, sa);  // A: 4,000, its base above g
    V1Chain v = v1_chain(net, 12, 5400000);  // the candidate: the same first g carriers (one chain shape)
    KatNode& b = *v.a;
    check(a.store.best_at(g) == b.store.best_at(g) && a.store.best_at(g + 1) != b.store.best_at(g + 1) &&
                  a.store.base_pos() > g && g < v.b.x0 - kNrt,
          "V4: A and the candidate share positions to " + std::to_string(g) + "; the fork lies below A's base " +
                  std::to_string(a.store.base_pos()) + " and below x0(L') - N_rt");
    FullChain full(a);
    auto s = jc_server(b, 550, v.L, true);
    JoinerEnv je(net);
    pb::Joiner j(je.in, kP53);
    j.set_own_chain(&full);
    j.offer(s->best_id(), *s);
    const std::uint64_t lost = pb::open_bin_placements(a.store);
    const JcRun run = jc_run(j, b, 1);
    jc_completes("V4", j, run, b, v.L);
    check(j.last_switch().replaced && j.last_switch().lost == lost && lost > 0,
          "V4: rule (4) replaces A (the lighter own chain); the lost count " + std::to_string(j.last_switch().lost) +
                  " is A's open-bin placements");
}

// V6 (no claim after L; E-75, E-99, E-100): the attempt server serves a forged header in [x_pre, x0 - N_rt):
// (i) another blob (another id): its hash link (check (1)) ends the attempt at its arrival, before any body or
// bucket; (ii) the same blob with a forged t_origin (its d; the link is the receipt id, so it holds): a claim no row
// reads (A (1) takes the receipt's own t_origin below the root; no window of a position >= x0 reaches below
// x0 - N_rt): J reaches A's digest at L. Then, from L + 1 to L + J_0 + 200, J judges every peer's frame as A; a
// joined node's switch to a branch forking at or below x1 takes the joiner path at a raised P-01.
void jc_v6(const JoinNet& net) {
    V1Chain v = v1_chain(net, 12, 5500000, 210 + kJ0 + 200);
    KatNode& a = *v.a;
    const std::uint64_t p = v.b.x0 - 2200;  // in [x_pre, x0 - N_rt)
    auto f = jc_server(a, 560, v.L, true);
    auto h = jc_server(a, 561, v.L, true);
    const pb::Hash32 forged_id = at_pos(a, p);
    f->on_headers = [&](const pb::Hash32&, pb::ChainHeaders& out) {
        for (pb::CarrierHeader& hh : out.headers)
            if (pb::receipt_id(hh.own) == forged_id) hh.own.blob.nonce ^= 1;  // another blob: another id
    };
    {
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f->best_id(), *f);
        const std::optional<pb::AttemptReport> r1 = j.run_next();
        check(p >= v.b.x_pre && p < v.b.x0 - kNrt && r1 && r1->server == f->id && r1->end == pb::AttemptEnd::NotServed &&
                      r1->alarms == 0 && r1->strike == 0 && f->body_requests == 0 && f->bucket_requests == 0 &&
                      j.adopted() == nullptr,
              "V6 (i): a forged header (another blob) in [x_pre, x0 - N_rt) ends the attempt at its arrival (its hash "
              "link, check (1)), before any body or bucket, no alarm, no token" + (r1 ? ": " + rep_desc(*r1) : std::string()));
    }
    auto g = jc_server(a, 562, v.L, true);
    g->on_headers = [&](const pb::Hash32&, pb::ChainHeaders& out) {
        for (pb::CarrierHeader& hh : out.headers)
            if (pb::receipt_id(hh.own) == forged_id) hh.own.side.t_origin += 1;  // a forged d: the id unchanged
    };
    {
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(g->best_id(), *g);
        const std::optional<pb::AttemptReport> r = j.run_next();
        const pb::CarrierNode* fn = j.adopted() ? j.adopted()->tree->find(forged_id) : nullptr;
        check(r && r->end == pb::AttemptEnd::Completed && r->alarms == 0 && fn != nullptr && fn->d == a.node(forged_id).d + 1 &&
                      digest_of(*j.adopted(), at_pos(a, v.L)) == digest_of(a, at_pos(a, v.L)),
              "V6 (ii): a forged d in [x_pre, x0 - N_rt) (the id unchanged) is a claim no row reads: J reaches A's digest "
              "at L" + (r ? ": " + rep_desc(*r) : std::string()));
    }
    JoinerEnv je(net, 6000);  // a raised P-01
    pb::Joiner j(je.in, kP53);
    j.offer(h->best_id(), *h);
    JcRun run;
    if (std::optional<pb::AttemptReport> r2 = j.run_next()) run.reps.push_back(std::move(*r2));
    check(!run.reps.empty() && run.reps.back().end == pb::AttemptEnd::Completed && j.adopted() &&
                  digest_of(*j.adopted(), at_pos(a, v.L)) == digest_of(a, at_pos(a, v.L)),
          "V6: the honest server's attempt completes; J's digest == A's at L");
    if (!j.adopted()) return;
    pb::JoinedState& js = *j.adopted();
    const std::uint64_t to = v.L + kJ0 + 200;
    check(follow(js, a, v.L, to) && digest_of(js, at_pos(a, to)) == digest_of(a, at_pos(a, to)),
          "V6: from L + 1 to L + J_0 + 200 J admits every peer's frame as A does; J's digest == A's at L + J_0 + 200");
    check(js.store_base() <= js.x1 && pb::own_switch_path(js, js.x1 - 1) == pb::SwitchPath::Joiner &&
                  pb::own_switch_path(js, js.x1) == pb::SwitchPath::Joiner &&
                  pb::own_switch_path(js, js.x1 + 1) == pb::SwitchPath::Rewind,
          "V6: at a raised P-01 (base " + std::to_string(js.store_base()) + " <= x1 = " + std::to_string(js.x1) +
                  ") a switch to a branch forking at or below x1 takes the joiner path, above it the rewind");
}

// V14 (DF-5; E-104): A grew fewer than P-01 positions above a fork f in [x_pre, x0 - N_rt) of the candidate; the
// candidate grew >= 5,500 positions: the scope scan stops at x0(L') - N_rt without meeting A, the candidate is in
// scope, the attempt completes and rule (4) replaces A.
void jc_v14(const JoinNet& net) {
    const std::uint64_t L = 7000;
    const HOf hof = rate_of(12);
    const JcBounds b = jc_bounds(L, hof);
    const std::uint64_t g = (b.x_pre + b.x0 - kNrt) / 2;
    KatNode a(net, kJ0);
    grow(a, g);
    ChainShape sa;
    sa.nonce0 = 6300000;
    grow(a, 1000, sa);  // A: g + 1,000 (< P-01 above g)
    KatNode c(net, 9000);
    grow(c, L + 210);
    check(g >= b.x_pre && g < b.x0 - kNrt && a.store.best_at(g) == c.store.best_at(g) &&
                  a.store.best_at(g + 1) != c.store.best_at(g + 1) && a.store.base_pos() <= g && L - g >= 5500,
          "V14: the fork " + std::to_string(g) + " in [x_pre, x0 - N_rt) = [" + std::to_string(b.x_pre) + ", " +
                  std::to_string(b.x0 - kNrt) + "), at or above A's base " + std::to_string(a.store.base_pos()) +
                  "; the candidate grew " + std::to_string(L - g));
    FullChain full(a);
    auto s = jc_server(c, 570, L, true);
    JoinerEnv je(net);
    pb::Joiner j(je.in, kP53);
    j.set_own_chain(&full);
    j.offer(s->best_id(), *s);
    const JcRun run = jc_run(j, c, 1);
    jc_completes("V14", j, run, c, L);
    check(j.last_switch().replaced, "V14: the candidate is in scope (the scan never reads below x0(L') - N_rt); rule (4) "
                                    "replaces A");
}

// V7 (lc = 0, C-3; E-79, E-83): a side branch forking at f with lc(H(f)) = 0 while lc(H(x0 - 1)) >= 1, at a P-51
// default server: attempt 1 ends with no alarm, no token, no exclusion, the pair marked young; attempt 2 runs the
// young path at the same server and completes.
void jc_v7(const JoinNet& net) {
    const std::uint64_t L = 4535;
    const HOf hof = rate_of(12);
    const JcBounds b = jc_bounds(L, hof);
    KatNode a(net, 9000);
    ChainShape sh;
    grow(a, b.x0 + 1, sh);
    const std::uint64_t ff = 200;
    const pb::Hash32 fork = at_pos(a, ff);
    const pb::CarrierBodyV3 s = carrier_on(a, fork, a.node(fork).h, {}, 5, 5700001);
    const pb::Hash32 sid = pb::receipt_id(s.own);
    const Admitted as = admit_place(a, s);
    const Carried c = carry_on_side(a, sid, b.x0 + 2, hof, 5700002);
    grow(a, L + 210 - (b.x0 + 2), sh);
    const std::uint64_t lcf = pb::bin_leaf_count(a.node(fork).H, kLaneB0, kF);
    const std::uint64_t lcx = pb::bin_leaf_count(hof(b.x0 - 1), kLaneB0, kF);
    check(!b.young && as.placed && c.placed && lcf == 0 && lcx >= 1 && b.x0 >= 1155 && b.x0 <= 2304,
          "V7: the fork f = 200 (lc(H(f)) = 0), x0 = " + std::to_string(b.x0) + " (lc(H(x0 - 1)) = " + std::to_string(lcx) + ")");
    auto s0 = jc_server(a, 580, L, true);
    const pb::JoinServeFloors fl = s0->floors_now();
    JoinerEnv je(net);
    pb::Joiner j(je.in, kP53);
    j.offer(s0->best_id(), *s0);
    const std::optional<pb::AttemptReport> r1 = j.run_next();
    check(r1 && r1->end == pb::AttemptEnd::NotServed && r1->force_young && r1->strike == 0 && r1->alarms == 0 &&
                  !j.queue().excluded(580) && j.queue().size() == 1 && j.queue().pairs().front().young,
          "V7: attempt 1 ends with no alarm, no token, no exclusion; the pair re-queued with the young mark" +
                  (r1 ? ": " + rep_desc(*r1) : std::string()));
    const std::optional<pb::AttemptReport> r2 = j.run_next();
    check(fl.bodies == 0 && fl.headers == 0 && r2 && r2->end == pb::AttemptEnd::Completed && r2->server == 580 &&
                  r2->span.young && j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == digest_of(a, at_pos(a, L)),
          "V7: attempt 2 runs the young path [1, L] at the same default-retention server and completes; J's digest == A's" +
                  (r2 ? ": " + rep_desc(*r2) : std::string()));
}

// V8 (a fold mismatch; ruling 47's alarm, E-83): a forged S(f) served against the honest side carrier s; an honest
// server queued second.
void jc_v8(const JoinNet& net) {
    V1Chain v = v1_chain(net, 12, 5800000);
    KatNode& a = *v.a;
    auto f = jc_server(a, 590, v.L, true);
    auto h = jc_server(a, 591, v.L, true);
    f->on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames& out) {
        if (q.at == v.sid) edit_frames(out, [](pb::BucketsReply& r) { r.s_parent[2] ^= 1; });
    };
    JoinerEnv je(net);
    pb::Joiner j(je.in, kP53);
    j.offer(f->best_id(), *f);
    j.offer(h->best_id(), *h);
    const std::optional<pb::AttemptReport> r1 = j.run_next();
    check(r1 && r1->server == 590 && r1->end == pb::AttemptEnd::Alarm && r1->alarms > 0 && r1->strike == 0 &&
                  j.queue().excluded(590),
          "V8: a forged S(f) against the honest side carrier: an alarm, the server excluded, 0 tokens" +
                  (r1 ? ": " + rep_desc(*r1) : std::string()));
    const std::optional<pb::AttemptReport> r2 = j.run_next();
    check(r2 && r2->server == 591 && r2->end == pb::AttemptEnd::Completed && j.adopted() &&
                  digest_of(*j.adopted(), at_pos(a, v.L)) == digest_of(a, at_pos(a, v.L)),
          "V8: the next server's attempt completes; J's digest == A's" + (r2 ? ": " + rep_desc(*r2) : std::string()));
}

// V9 (B7; E-83), V10 (B8; E-100), V12 (N-W2; E-105): multi-carrier side branches on prefix nodes.
void jc_branches(const JoinNet& net) {
    const std::uint64_t L = 7000;
    const HOf hof = rate_of(12);
    const JcBounds b = jc_bounds(L, hof);
    const std::uint64_t x0 = b.x0;
    ChainShape sh;
    sh.hof = hof;
    // V9: a 2-carrier branch on x0 - 3 (its first carrier one Monero height up: it seals a bin, held from a served
    // bucket at the second carrier), the span receipt's tip on its second carrier
    {
        KatNode a(net, 9000);
        grow(a, x0, sh);
        const pb::Hash32 f = at_pos(a, x0 - 3);
        const std::uint64_t hf = a.node(f).h;
        const std::vector<pb::Hash32> br = side_branch(a, f, 2, [&](std::uint64_t) { return hf + 1; }, 5910000);
        const Carried c = br.size() == 2 ? carry_on_side(a, br[1], x0 + 1, hof, 5910100) : Carried{};
        grow(a, L + 210 - (x0 + 1), sh);
        const std::uint64_t sealed = br.size() == 2 && a.store.delta(br[0]) ? a.store.delta(br[0])->sealed.size() : 0;
        check(c.placed && c.live && sealed == 1, "V9: A places the 2-carrier branch on x0 - 3 (its first carrier seals " +
                                                         std::to_string(sealed) + " bin) and the span receipt on its second");
        auto s = jc_server(a, 600, L, true);
        std::vector<pb::Hash32> ats;
        s->on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames&) { ats.push_back(q.at); };
        JoinerEnv je(net, 9000);  // J's store keeps the side deltas to L (P-01 raised) so they can be read after it
        pb::Joiner j(je.in, kP53);
        j.offer(s->best_id(), *s);
        const JcRun run = jc_run(j, a, 1);
        jc_completes("V9", j, run, a, L);
        const auto has = [&](const pb::Hash32& id) { return std::find(ats.begin(), ats.end(), id) != ats.end(); };
        check(br.size() == 2 && has(br[0]) && has(br[1]),
              "V9: S(f) asked at the branch's first carrier (its fork = that carrier's parent), the bin sealed on it at "
              "its second carrier");
        const pb::LaneDelta* d = j.adopted() && br.size() == 2 ? j.adopted()->store->delta(br[0]) : nullptr;
        check(d != nullptr && d->pending.empty() && d->sealed.size() == 1 &&
                      d->sealed[0].leaf == a.store.delta(br[0])->sealed[0].leaf,
              "V9: the bin sealed on the branch held from the served bucket (its leaf equal to A's)");
    }
    // V10: s on x0 - 3 carries a receipt whose tip lies on a second branch forking at x0 - 5 (a closure branch)
    {
        KatNode a(net, 9000);
        grow(a, x0, sh);
        const pb::Hash32 f2 = at_pos(a, x0 - 5), f1 = at_pos(a, x0 - 3);
        const std::vector<pb::Hash32> b2 = side_branch(a, f2, 1, [&](std::uint64_t) { return a.node(f2).h; }, 5920000);
        const pb::ReceiptBodyV3 bp = body_on(a, b2.at(0), a.node(b2.at(0)).h, 2, 5920100);
        const std::vector<pb::Hash32> b1 =
                side_branch(a, f1, 1, [&](std::uint64_t) { return a.node(f1).h; }, 5920200, {bp});
        const Carried c = b1.size() == 1 ? carry_on_side(a, b1[0], x0 + 1, hof, 5920300) : Carried{};
        grow(a, L + 210 - (x0 + 1), sh);
        check(c.placed && c.live, "V10: A places the closure branch on x0 - 5, s on x0 - 3 carrying a receipt on it, and c");
        auto s = jc_server(a, 610, L, true);
        std::set<pb::Hash32> ats;
        s->on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames&) { ats.insert(q.at); };
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(s->best_id(), *s);
        const JcRun run = jc_run(j, a, 1);
        jc_completes("V10", j, run, a, L);
        check(b1.size() == 1 && ats.count(b1[0]) != 0 && ats.count(b2[0]) != 0,
              "V10: two S(f) fetches, one per branch forking at a prefix node (the closure branch's at its own first carrier)");
    }
    // V12: a 2-carrier branch on x0 - 3 carried at x0 + 1, and a 5-carrier branch on x0 - 10 carried at x0 + 2
    {
        KatNode a(net, 9000);
        grow(a, x0, sh);
        const pb::Hash32 fa = at_pos(a, x0 - 3), fb = at_pos(a, x0 - 10);
        const std::vector<pb::Hash32> ba = side_branch(a, fa, 2, [&](std::uint64_t) { return a.node(fa).h; }, 5930000);
        const std::vector<pb::Hash32> bb = side_branch(a, fb, 5, [&](std::uint64_t) { return a.node(fb).h; }, 5930100);
        const Carried ca = ba.size() == 2 ? carry_on_side(a, ba[1], x0 + 1, hof, 5930200) : Carried{};
        const Carried cb = bb.size() == 5 ? carry_on_side(a, bb[4], x0 + 2, hof, 5930300) : Carried{};
        grow(a, L + 210 - (x0 + 2), sh);
        check(ca.placed && ca.live && cb.placed && cb.live,
              "V12: A places the 2-carrier branch on x0 - 3 (carried at x0 + 1) and the 5-carrier branch on x0 - 10 "
              "(carried at x0 + 2)");
        auto s = jc_server(a, 620, L, true);
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(s->best_id(), *s);
        const JcRun run = jc_run(j, a, 1);
        jc_completes("V12", j, run, a, L);
        const pb::JoinedState* js = j.adopted();
        check(js != nullptr && ba.size() == 2 && bb.size() == 5 && js->tree->find(ba[1]) != nullptr &&
                      js->tree->find(bb[4]) != nullptr && js->store->best_tip() == at_pos(a, L),
              "V12: both below-root branches placed in J's tree, never its best; the store's best is L");
    }
}

// state_positions: each state the joiner takes from a server is asked at the position it stands after
// (ratchet_state_takeable). The vote's grid window is two positions long here, so that every even position is at once the
// first of a window and the last but one: a state from there, asked one position lower or higher, would stand after a
// window's end, where no tally is, and an honest server would be refused. The four places: the root's state (fetch A at
// c_x0), the state below c_L (fetch B; in a second join, one position on), S(f) of a side branch at its fork, and the
// bin sealed by the first carrier of a second branch, asked at its second carrier.
void state_positions() {
    const JoinNet net(900);
    const pb::RatchetParams rp{2, 8, 52};
    const HOf hof = rate_of(12);
    const std::uint64_t L = 7000, x0 = jc_bounds(L, hof).x0, f1 = x0 - 3, f2 = x0 - 6;
    ChainShape sh;
    sh.hof = hof;
    KatNode a(net, 9000, rp);
    grow(a, x0 + 1, sh);
    const std::uint64_t h1 = a.node(at_pos(a, f1)).h, h2 = a.node(at_pos(a, f2)).h;
    const std::vector<pb::Hash32> one = side_branch(a, at_pos(a, f1), 1, [&](std::uint64_t) { return h1; }, 5940000),
                                  two = side_branch(a, at_pos(a, f2), 2, [&](std::uint64_t) { return h2 + 1; }, 5940100);
    const Carried c1 = one.size() == 1 ? carry_on_side(a, one[0], x0 + 2, hof, 5940200) : Carried{};
    const Carried c2 = two.size() == 2 ? carry_on_side(a, two[1], x0 + 3, hof, 5940300) : Carried{};
    if (!c1.placed || !c2.placed) {
        check(false, "state_positions: set-up: the two side branches carried");
        return;
    }
    grow(a, L + 210 - (x0 + 3), sh);
    const std::uint64_t sealed = a.store.delta(two[0]) ? a.store.delta(two[0])->sealed.size() : 0;
    check(sealed == 1 && (x0 - 1) % 2 == 0 && L % 2 == 0 && f1 % 2 == 0 && a.node(two[0]).pos % 2 == 0
                  && jc_bounds(L + 1, hof).x0 == x0 + 1 && !a.node(at_pos(a, x0 - 1)).rs.all.is_zero()
                  && a.node(at_pos(a, x0)).rs.all.is_zero(),
          "state_positions: set-up: the four states stand after even positions, each between two window ends");
    for (const std::uint64_t top : {L, L + 1}) {
        auto s = jc_server(a, 640 + top - L, top, true);
        std::set<pb::Hash32> ats;
        s->on_buckets = [&](const pb::GetBuckets& q, pb::BucketFrames&) { ats.insert(q.at); };
        JoinerEnv je(net);
        je.in.rp = rp;
        pb::Joiner j(je.in, kP53);
        j.offer(s->best_id(), *s);
        const JcRun run = jc_run(j, a, 1);
        const std::string tag =
                std::string("state_positions, ") + (top == L ? "the root, the fork and the branch's bin" : "below L");
        jc_completes(tag, j, run, a, top);
        check(ats.count(one[0]) != 0 && ats.count(two[0]) != 0 && ats.count(two[1]) != 0,
              tag + ": the state at each fork and the bin at the second carrier were asked from the server");
    }
}

// V11 (N-W1; S2.3 #5): a nested body whose Monero P_r the follower lacks until FB_GETCTX (a block of the Monero
// side branch, no other receipt's P_r): inside the walk a DEFER MoneroBlock and a fetch; J completes.
void jc_v11(const JoinNet& net) {
    const std::uint64_t L = 4600;
    const HOf hof = rate_of(12);
    const JcBounds b = jc_bounds(L, hof);
    const std::uint64_t x0 = b.x0;
    KatNode a(net, 9000);
    ChainShape sh;
    grow(a, x0, sh);
    const pb::Hash32 fork = at_pos(a, x0 - 3), below = at_pos(a, x0 - 4);
    const std::uint64_t hr = a.node(below).h;
    const pb::Hash32 alt_pr = block_id(kAltTag, hr - 1);
    const pb::ReceiptBodyV3 rs = body_on(a, below, hr, 3, 5940001, [&](pb::ReceiptBodyV3& r) { r.blob.prev_id = alt_pr; });
    const pb::CarrierBodyV3 s = carrier_on(a, fork, a.node(fork).h, {rs}, 5, 5940002);
    const pb::Hash32 sid = pb::receipt_id(s.own);
    const Admitted as = admit_place(a, s);
    const Carried c = carry_on_side(a, sid, x0 + 1, hof, 5940003);
    grow(a, L + 210 - (x0 + 1), sh);
    check(hr - 1 > kAltFrom && hr - 1 <= kAltFrom + kAltLen && as.placed && c.placed && c.live,
          "V11: A places s carrying a receipt whose P_r is a Monero side block (" + desc(as.r) + ")");
    auto sv = jc_server(a, 630, L, true);
    JoinerEnv je(net);
    je.hidden.insert(alt_pr);
    pb::Joiner j(je.in, kP53);
    j.offer(sv->best_id(), *sv);
    const JcRun run = jc_run(j, a, 1);
    jc_completes("V11", j, run, a, L);
    check(je.ctx_fetches >= 1 && je.hidden.count(alt_pr) == 0,
          "V11: the walk DEFERs on the missing P_r and fetches it (FB_GETCTX); then it passes");
}

// V13 (DF-4; E-100, E-101): 10 positions per height (x1 - x0 <= J_0 - 2); a branch of >= x1 - x0 + 2 carriers on the
// prefix node f = x0 - 2, its records one to two Monero heights behind c's chain, its tip t at >= x1 with H(t) <
// H(f) + F + Fresh; Monero rows at difficulty 10^8, so the window at t reaches back past H(f) + Fresh and reads a bin
// open at f still open at t; a placement below x0 in such a bin (the carrier at f carries a receipt of bin H(f) + 1).
// J completes, 0 alarms: those rows are not computed.
void jc_v13(const JoinNet& net) {
    const std::uint64_t L = 7000;
    const HOf hof = rate_of(10);
    const JcBounds b = jc_bounds(L, hof);
    const std::uint64_t x0 = b.x0, x1 = b.x1;
    const std::uint64_t f = x0 - 2;
    KatNode a(net, 9000);
    ChainShape sh;
    sh.hof = hof;
    grow(a, f - 1, sh);
    {
        // the carrier at f carries a receipt of bin H(f) + 1 (on its parent; P-11: h(r) <= h(c) + Fresh)
        const pb::Hash32 p = at_pos(a, f - 1);
        const pb::ReceiptBodyV3 rb = body_on(a, p, a.node(p).h + 1, 2, 5950001);
        const pb::CarrierBodyV3 cf = carrier_on(a, p, hof(f), {rb}, f % 4, 5950002);
        check(admit_place(a, cf).placed, "V13: the carrier at f carries a receipt of bin H(f) + 1");
    }
    const std::uint64_t q = f + 1100;
    grow(a, q - 1 - f, sh);  // the best chain first: always heavier than the branch
    const std::uint64_t Hf = a.node(at_pos(a, f)).H;
    const std::uint64_t k = x1 - f + 3;  // the branch's tip at x1 + 3
    const std::uint64_t rise = kF;       // H(t) = H(f) + F (< H(f) + F + Fresh)
    const auto hs = [&](std::uint64_t i) { return Hf + std::min<std::uint64_t>(rise, rise * i / (k - 5)); };
    const std::vector<pb::Hash32> br = side_branch(a, at_pos(a, f), k, hs, 5950100);
    const Carried c = br.size() == k ? carry_on_side(a, br.back(), q, hof, 5950200) : Carried{};
    grow(a, L + 210 - q, sh);
    const pb::CarrierNode& tn = a.node(br.empty() ? pb::Hash32{} : br.back());
    const pb::TipWindow tw = br.empty() ? pb::TipWindow{} : a.window(br.back());
    check(tw.ok() && tw.oldest_bin != 0 && tw.oldest_bin <= Hf + kFresh,
          "V13: the window at t reads a bin open at f (its oldest bin " + std::to_string(tw.oldest_bin) + " <= H(f) + Fresh = " +
                  std::to_string(Hf + kFresh) + ")");
    check(!b.young && x1 - x0 + 2 <= kJ0 && br.size() == k && tn.pos >= x1 && tn.H < Hf + kF + kFresh && c.placed &&
                  c.live && q - 1 - f <= kJ0,
          "V13: x1 - x0 = " + std::to_string(x1 - x0) + "; a branch of " + std::to_string(br.size()) +
                  " carriers on f = x0 - 2, its tip at " + std::to_string(tn.pos) + " (x1 = " + std::to_string(x1) +
                  "), H(t) - H(f) = " + std::to_string(tn.H - Hf) + "; carried at " + std::to_string(q));
    auto s = jc_server(a, 640, L, true);
    JoinerEnv je(net);
    pb::Joiner j(je.in, kP53);
    j.offer(s->best_id(), *s);
    const JcRun run = jc_run(j, a, 1);
    jc_completes("V13", j, run, a, L);
    check(j.adopted() && j.adopted()->tree->find(br.back()) != nullptr, "V13: the branch's tip placed in J's tree");
}

// N-1 (the cards check; E-86): FC_HEADERS frames of B bytes holding headers at their maximum size, h_max with the length
// before each, with
// (B - 8) mod h_max < 8: an honest full frame holds (B - 16) / h_max headers after its v0x02 head (FH 6 | u64
// first_pos | u16 n); the attempt takes such replies as full and completes (a head of 8 B would expect one more header
// and end the attempt as a short reply).
void jc_n1(const JoinNet& net) {
    const std::uint64_t L = 4600;
    KatNode a(net, 9000);
    grow(a, L + 10);
    JoinerEnv je(net);
    const std::uint64_t h_max = pb::kHeaderLengthBytes + 1 + je.in.buffers.receipt + 1 + 2 * sizeof(std::uint64_t);
    const std::uint64_t n = 3, B = (n + 1) * h_max + 8 + 3;
    je.in.headers_frame_bytes = B;
    auto s = jc_server(a, 650, L, false);
    s->max_size_frame = B;
    pb::Joiner j(je.in, kP53);
    j.offer(s->best_id(), *s);
    const JcRun run = jc_run(j, a, 1);
    check((B - 8) % h_max < 8 && (B - 16) / h_max == n && (B - 8) / h_max == n + 1,
          "N-1: B = " + std::to_string(B) + ", h_max = " + std::to_string(h_max) + ": a full frame holds " +
                  std::to_string(n) + " headers after the 16 B head ((B - 8) mod h_max = " + std::to_string((B - 8) % h_max) + ")");
    jc_completes("N-1 (E-86)", j, run, a, L);
    check(s->header_requests >= L / n, "N-1: the header phase took full frames of " + std::to_string(n) + " headers (" +
                                               std::to_string(s->header_requests) + " requests)");
}

// N-3 (the review of the round-4 PR; E-102): P-51's header floor at the claimed prefix start x_pre(L') (with the
// record below it that fixes it), below x0(L') - N_rt at 12 per height; the body floor x0(L') - J_0 - 1 unchanged.
void jc_n3() {
    const pb::LaneParams& P = pb::kRuledLaneParams;
    const auto rec = [](std::uint64_t x) -> std::optional<std::uint64_t> { return x == 0 ? kLaneB0 : h_pos(x); };
    std::uint64_t n = 0, bad = 0, first_bad = 0, below = 0;
    for (std::uint64_t L = 5700; L <= 9000; ++L) {
        const JcBounds b = jc_bounds(L, h_pos);
        const pb::JoinServeFloors got = pb::join_serve_floors(P, L, rec, kLaneB0);
        const std::uint64_t want_h = header_floor_ref(b.x0, h_pos);
        ++n;
        if (got.headers != want_h || got.headers + 1 != b.x_pre || got.bodies != b.x0 - kJ0 - 1) {
            if (bad++ == 0) first_bad = L;
        }
        if (b.x_pre < b.x0 - kNrt) ++below;
    }
    check(bad == 0 && below == n,
          "N-3 (E-102): join_serve_floors keeps headers from x_pre(L') - 1 (the record that fixes x_pre) and bodies from "
          "x0(L') - J_0 - 1, for every L in [5,700, 9,000] at 12 per height (x_pre below x0 - N_rt at " +
                  std::to_string(below) + " of " + std::to_string(n) + "; " + std::to_string(bad) + " differ, the first " +
                  std::to_string(first_bad) + ")");
}

void jc1() {
    JoinNet net(900);
    jc_v1_v5(net);
    jc_v16(net);
}
void jc2() {
    JoinNet net(900);
    jc_nested(net);
    jc_v15(net);
}
void jc3() {
    JoinNet net(900);
    jc_v4(net);
    jc_v6(net);
    jc_v14(net);
}
void jc4() {
    JoinNet net(900);
    jc_v7(net);
    jc_v8(net);
    jc_branches(net);
    jc_v11(net);
}
void jc5() {
    JoinNet net(900, 100000000);  // D_net 10^8: the windows reach back past F bins
    jc_v13(net);
}
void jc6() {
    JoinNet net(900);
    jc_n1(net);
    jc_n3();
}

// deadspan (ruling 62, E-195): a chain whose span carries a dead receipt (S2.3 #17: h(r) < H(min(q - 1, p(r))), placed
// with weight 0 by the full node A), joined at L from two honest servers. Cases: "in" (the dead receipt read in the span
// replay, p(r) <= x1 + 1), "above" (p(r) > x1 + 1), "none" (no dead receipt). Every case: no alarm, 0 tokens, J adopts
// at A's digest at L.
void deadspan() {
    const JoinNet net(900);
    const std::uint64_t L = 4700;
    const pb::SpanResult sr = pb::span_bounds(pb::kRuledLaneParams, L, [](std::uint64_t x) -> std::optional<std::uint64_t> {
        return x == 0 ? kLaneB0 : h_pos(x); }, kLaneB0);
    const std::uint64_t x0 = sr.bounds.x0, x1 = sr.bounds.x1;
    std::uint64_t m_in = x0 + 400;
    while (m_in % 12 != 11) ++m_in;  // h(m + 1) = h(m) + 1 at 12 per height
    std::uint64_t m_above = x1 + 300;
    while (m_above % 12 != 11) ++m_above;
    check(!sr.bounds.young && m_in + 1 <= x1 + 1 && m_above + 1 > x1 + 1,
          "deadspan: x0 " + std::to_string(x0) + ", x1 " + std::to_string(x1) + "; p(r) " + std::to_string(m_in + 1) +
                  " (in) <= x1 + 1 < p(r) " + std::to_string(m_above + 1) + " (above)");
    struct Case {
        const char* tag;
        std::uint64_t m;
    };
    for (const Case cs : {Case{"in", m_in}, Case{"above", m_above}, Case{"none", 0}}) {
        const std::string tag = std::string("deadspan ") + cs.tag;
        KatNode a(net, kJ0);
        if (cs.m != 0) {
            grow(a, cs.m + 1);
            const pb::Hash32 tip = at_pos(a, cs.m);
            const std::uint64_t hr = a.node(tip).h;  // fresh 0 on its tip; the carrier at m + 1 has h = hr + 1
            const pb::ReceiptBodyV3 r = body_on(a, tip, hr, 7, 960000 + cs.m);
            const pb::CarrierBodyV3 c = carrier_on(a, at_pos(a, cs.m + 1), h_pos(cs.m + 2), {r}, (cs.m + 2) % 4,
                                                   850000 + cs.m);
            const Admitted ad = admit_place(a, c);
            check(ad.placed && ad.r.placements.size() == 1 && !ad.r.placements[0].live && ad.r.strike == 0 &&
                          !ad.r.alarm && hr < a.node(at_pos(a, cs.m + 1)).H,
                  tag + ": A places the receipt at q = " + std::to_string(cs.m + 2) + " with weight 0 (h(r) " +
                          std::to_string(hr) + " < H(m + 1)), 0 tokens, no alarm (" + desc(ad.r) + ")");
        }
        grow(a, L + 200 - a.store.tip_pos());
        const pb::Hash32 dL = digest_of(a, at_pos(a, L));
        KatServer s1(a, 301), s2(a, 302);
        s1.top = L;
        s2.top = L;
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(s1.best_id(), s1);
        j.offer(s2.best_id(), s2);
        const std::map<std::uint64_t, pb::AttemptReport> reps = run_until(j, 4);
        bool quiet = !reps.empty();
        std::string seen;
        for (const auto& [srv, rep] : reps) {
            quiet = quiet && rep.end != pb::AttemptEnd::Alarm && rep.alarms == 0 && rep.strike == 0;
            seen += " [" + std::to_string(srv) + ": " + rep_desc(rep) + "]";
        }
        check(quiet && j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL,
              tag + ": no alarm, 0 tokens; J adopts at A's digest at L" + seen);
    }
}

// forged liveness (ruling 62, E-195; E-73): A's span carries a dead receipt rd (tip m, h(rd) = h(m), carried at m + 2)
// and a live receipt rl (tip m - 1, h(rl) = h(m), carried at m + 3), p(r) <= x1 + 1. A server substitutes one
// receipt's tip in its carrier's body (with t_origin = d_at on the substituted tip; the ids unchanged): rd on m - 1
// reads live ("live"), rl on m reads dead ("dead"). J places it at the substituted liveness; the next carrier's S1.3
// #10 fold mismatches: alarm + DEFER, 0 tokens, no BAN, the server excluded; J adopts at A's digest at L from the
// honest server.
void forgedlive() {
    const JoinNet net(900);
    const std::uint64_t L = 4700;
    const pb::SpanResult sr = pb::span_bounds(pb::kRuledLaneParams, L, [](std::uint64_t x) -> std::optional<std::uint64_t> {
        return x == 0 ? kLaneB0 : h_pos(x); }, kLaneB0);
    const std::uint64_t x0 = sr.bounds.x0, x1 = sr.bounds.x1;
    std::uint64_t m = x0 + 400;
    while (m % 12 != 11) ++m;  // h(m - 1) = h(m), h(m + 1) = h(m) + 1 at 12 per height
    KatNode a(net, kJ0);
    grow(a, m + 1);
    const pb::Hash32 tm = at_pos(a, m), tm1 = at_pos(a, m - 1);
    const std::uint64_t h0 = a.node(tm).h;
    const pb::ReceiptBodyV3 rd = body_on(a, tm, h0, 7, 3600001);
    const pb::ReceiptBodyV3 rl = body_on(a, tm1, h0, 6, 3600002);
    const Admitted ad = admit_place(a, carrier_on(a, at_pos(a, m + 1), h_pos(m + 2), {rd}, (m + 2) % 4, 3600003));
    const Admitted al = admit_place(a, carrier_on(a, at_pos(a, m + 2), h_pos(m + 3), {rl}, (m + 3) % 4, 3600004));
    check(!sr.bounds.young && m + 3 <= x1 && a.node(tm1).h == h0 && ad.placed && al.placed &&
                  ad.r.placements.size() == 1 && !ad.r.placements[0].live && al.r.placements.size() == 1 &&
                  al.r.placements[0].live && ad.r.strike == 0 && al.r.strike == 0 && !ad.r.alarm && !al.r.alarm,
          "forged liveness: A places rd dead at q = " + std::to_string(m + 2) + " and rl live at q = " +
                  std::to_string(m + 3) + " (x1 " + std::to_string(x1) + ")");
    grow(a, L + 200 - a.store.tip_pos());
    const pb::Hash32 dL = digest_of(a, at_pos(a, L));
    struct Case {
        const char* tag;
        std::uint64_t q;
        pb::Hash32 id;
        pb::Hash32 tip;
        std::uint64_t peer;
    };
    for (const Case cs : {Case{"live", m + 2, pb::receipt_id(rd), tm1, 311}, Case{"dead", m + 3, pb::receipt_id(rl), tm, 313}}) {
        const std::string tag = std::string("forged liveness (") + cs.tag + ")";
        const std::uint64_t d_t = a.tree.next_difficulty(cs.tip).value_or(0);
        KatServer f(a, cs.peer), h(a, cs.peer + 1);
        f.top = L;
        h.top = L;
        std::uint64_t edited = 0;
        edit_carrier(f, at_pos(a, cs.q), [&](pb::CarrierBodyV3& c) {
            for (pb::ReceiptBodyV3& r : c.carried)
                if (pb::receipt_id(r) == cs.id) {
                    r.side.tip = cs.tip;
                    r.side.t_origin = d_t;
                    ++edited;
                }
        });
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.offer(f.best_id(), f);
        j.offer(h.best_id(), h);
        const std::map<std::uint64_t, pb::AttemptReport> reps = run_until(j, 4);
        const auto fi = reps.find(cs.peer), hi = reps.find(cs.peer + 1);
        check(edited > 0 && fi != reps.end() && fi->second.end == pb::AttemptEnd::Alarm && fi->second.at == cs.q + 1 &&
                      fi->second.row == pb::RowId::R11 && fi->second.strike == 0 && fi->second.alarms > 0 &&
                      j.queue().excluded(cs.peer),
              tag + ": the substituted tip at q = " + std::to_string(cs.q) + " -> alarm + DEFER at the fold at q + 1, 0 "
                    "tokens, no BAN, the server excluded" + (fi != reps.end() ? ": " + rep_desc(fi->second) : ""));
        check(hi != reps.end() && hi->second.end == pb::AttemptEnd::Completed && hi->second.alarms == 0 &&
                      hi->second.strike == 0 && j.adopted() && digest_of(*j.adopted(), at_pos(a, L)) == dL,
              tag + ": J adopts at A's digest at L from the honest server" +
                      (hi != reps.end() ? ": " + rep_desc(hi->second) : ""));
    }
}

}  // namespace
// ---------------------------------------------------------------------------
// wcond (W: E-78's condition at a root-evidence pair): A, a full node's own chain (journal depth 20) with A's work
// reads, and b share 200 carriers (the fork f = 200); a grows on to 230 (its base 210 above f) unless named; b's own
// branch from f; b's tip offered with the root-evidence mark.
//   heavier (b 40): in scope, Completed, A replaced;
//   lighter (b 25): OutOfScope, no token, the server not excluded; over-claimed (b 25, the HELLO claim x10 and every
//            t_origin above f x3): OutOfScope; equal (b 30, the same work, b's tip id above a's): OutOfScope;
//   base (a to 210: f not below its base 190; b 40): OutOfScope (the base test), no token;
//   forged (b 40; the header at f + 3 with t_origin d + 1): OutOfScope, no token, the server not excluded;
//   fields (b 40; the P_r of the header at f + 2 read at hf 17, its header at 16: a header-field fault): OutOfScope, no
//            token, the server not excluded;
//   median (b 40; the header row has no median of that P_r's 60 times, the seed comes with one): one second above the
//            headers' own time: OutOfScope, no token, the server not excluded, and W asked the seed once for the header, so
//            its PoW and its time go by one answer; equal to it: Completed (with a bad PoW too: wpre, low time);
//   no reads (A without its work reads; b 40): NotServed, no token;
//   queue: a marked offer marks a queued pair not yet attempted; a pair re-queued after its attempt is not marked; a
//          decided pair is not queued again; a mark is never cleared.
// ---------------------------------------------------------------------------
// A full node's own chain as A with its work reads (E-78's condition).
struct WChain final : pb::AdoptedChain {
    KatNode* n;
    explicit WChain(KatNode& k) : n(&k) {}
    bool holds(const pb::Hash32& id) const override { return n->tree.find(id) != nullptr; }
    bool on_chain(const pb::Hash32& id) const override {
        const pb::CarrierNode* c = n->tree.find(id);
        return c != nullptr && n->store.best_at(c->pos) == id;
    }
    std::optional<std::uint64_t> pos_of(const pb::Hash32& id) const override {
        const pb::CarrierNode* c = n->tree.find(id);
        if (c == nullptr) return std::nullopt;
        return c->pos;
    }
    std::optional<std::uint64_t> joined_x1() const override { return std::nullopt; }
    std::uint64_t store_base() const override { return n->store.base_pos(); }
    std::shared_ptr<const pb::BoundWork> bound_work() const override {
        auto w = std::make_shared<pb::BoundWork>();
        for (std::uint64_t x = n->store.tip_pos(); x >= 1; --x) {
            const pb::CarrierNode* c = n->tree.find(*n->store.best_at(x));
            w->add(c->h, c->d);
        }
        return w;
    }
    pb::Hash32 tip() const override { return n->store.best_tip(); }
    std::uint64_t open_placements() const override { return pb::open_bin_placements(n->store); }
    std::optional<pb::WorkSeed> seed_at(const pb::Hash32& id) const override {
        const pb::CarrierNode* c = n->tree.find(id);
        std::optional<pb::CarrierTree::SideFold> f = c ? n->tree.side_fold_at(id) : std::nullopt;
        if (!f) return std::nullopt;
        return pb::WorkSeed{std::move(*f), c->cum_work};
    }
    std::optional<pb::ChainTip> best() const override {
        const pb::CarrierNode& b = n->tree.best();
        return pb::ChainTip{b.cum_work, b.id};
    }
};
struct WOut {
    std::optional<pb::AttemptReport> r;
    bool replaced = false, excluded = false;
    std::string desc() const { return r ? rep_desc(*r) : std::string("none"); }
};
// b's tip offered with the root-evidence mark to a Joiner whose A is a's own chain (with its work reads, or not).
WOut w_attempt(const JoinNet& net, KatNode& a, KatNode& b, std::uint64_t peer, bool reads = true,
               const pb::U128& claimed = {}, const std::function<void(KatServer&)>& tweak = nullptr,
               const std::function<void(JoinerEnv&)>& env_tweak = nullptr) {
    WChain wa(a);
    FullChain fa(a);
    KatServer s(b, peer);
    if (tweak) tweak(s);
    JoinerEnv je(net);
    if (env_tweak) env_tweak(je);
    pb::Joiner j(je.in, kP53);
    j.set_own_chain(reads ? static_cast<const pb::AdoptedChain*>(&wa) : static_cast<const pb::AdoptedChain*>(&fa));
    j.offer(s.best_id(), s, claimed, /*root_evidence=*/true);
    WOut o;
    o.r = j.run_next();
    o.replaced = j.last_switch().replaced;
    o.excluded = j.queue().excluded(peer);
    return o;
}
void wcond() {
    JoinNet net(900);
    KatNode base(net, 20);
    grow(base, 200);
    KatNode a(base);
    grow(a, 30);
    const std::uint64_t f = 200;
    check(a.store.base_pos() == 210, "wcond: setup (A's base 210 above the fork 200)");
    const auto own = [&](std::uint64_t n, std::uint64_t nonce0) {
        ChainShape sb;
        sb.nonce0 = nonce0;
        auto b = std::make_unique<KatNode>(base);
        grow(*b, n, sb);
        return b;
    };
    {
        auto b = own(40, 8100000);
        const WOut o = w_attempt(net, a, *b, 401);
        std::printf("  wcond heavier: %s; replaced %d\n", o.desc().c_str(), o.replaced ? 1 : 0);
        check(o.r && o.r->end == pb::AttemptEnd::Completed && o.replaced && o.r->strike == 0,
              "wcond heavier: the branch's work from f wins: in scope, Completed, A replaced");
    }
    {
        auto b = own(25, 8200000);
        const WOut o = w_attempt(net, a, *b, 402);
        std::printf("  wcond lighter: %s; excluded %d\n", o.desc().c_str(), o.excluded ? 1 : 0);
        check(o.r && o.r->end == pb::AttemptEnd::OutOfScope && o.r->strike == 0 && !o.excluded && !o.replaced,
              "wcond lighter: the branch's work from f does not win: OutOfScope, no token, not excluded");
        const WOut c = w_attempt(net, a, *b, 403, true, pb::U128{0, 10}, [f](KatServer& s) {
            s.on_headers = [f](const pb::Hash32&, pb::ChainHeaders& out) {
                for (std::size_t i = 0; i < out.headers.size(); ++i)
                    if (out.first_pos + i > f) out.headers[i].own.side.t_origin *= 3;
            };
        });
        std::printf("  wcond over-claimed: %s; excluded %d\n", c.desc().c_str(), c.excluded ? 1 : 0);
        check(c.r && c.r->end == pb::AttemptEnd::OutOfScope && c.r->strike == 0 && !c.excluded && !c.replaced,
              "wcond over-claimed: the claimed work and t_origin read nothing: OutOfScope, no token, not excluded");
    }
    {
        std::unique_ptr<KatNode> b;
        for (std::uint64_t k = 0; k < 64 && !b; ++k) {
            auto t = own(30, 8300000 + 1000 * k);
            if (t->tree.best().cum_work.lo == a.tree.best().cum_work.lo && t->tree.best().cum_work.hi == a.tree.best().cum_work.hi
                && a.store.best_tip() < t->store.best_tip())
                b = std::move(t);
        }
        const WOut o = b ? w_attempt(net, a, *b, 404) : WOut{};
        std::printf("  wcond equal: found %d; %s\n", b ? 1 : 0, o.desc().c_str());
        check(b && o.r && o.r->end == pb::AttemptEnd::OutOfScope && o.r->strike == 0 && !o.excluded,
              "wcond equal: the same work, b's tip id above a's (the tie rule): OutOfScope, no token");
    }
    {
        KatNode a2(base);
        grow(a2, 10);
        auto b = own(40, 8400000);
        const WOut o = w_attempt(net, a2, *b, 405);
        std::printf("  wcond base: A's base %llu; %s\n", (unsigned long long)a2.store.base_pos(), o.desc().c_str());
        check(a2.store.base_pos() <= f && o.r && o.r->end == pb::AttemptEnd::OutOfScope && o.r->strike == 0 && !o.excluded &&
                      o.r->what.find("base") != std::string::npos,
              "wcond base: a fork not below A's base: OutOfScope by the base test, no token");
    }
    {
        auto b = own(40, 8100000);
        const WOut o = w_attempt(net, a, *b, 406, true, {}, [f](KatServer& s) {
            s.on_headers = [f](const pb::Hash32&, pb::ChainHeaders& out) {
                for (std::size_t i = 0; i < out.headers.size(); ++i)
                    if (out.first_pos + i == f + 3) out.headers[i].own.side.t_origin += 1;
            };
        });
        std::printf("  wcond forged: %s; excluded %d\n", o.desc().c_str(), o.excluded ? 1 : 0);
        check(o.r && o.r->end == pb::AttemptEnd::OutOfScope && o.r->strike == 0 && !o.excluded && !o.replaced &&
                      o.r->what.find("#8") != std::string::npos,
              "wcond forged: a header's t_origin not A's d: OutOfScope, no token, not excluded");
    }
    {
        auto b = own(40, 8100000);
        const pb::Hash32 pr2 = b->bodies.get(at_pos(*b, f + 2))->own.blob.prev_id;
        const WOut o = w_attempt(net, a, *b, 408, true, {}, nullptr, [pr2](JoinerEnv& je) {
            const auto rp = je.in.resolve_pr;
            je.in.resolve_pr = [rp, pr2](const pb::Hash32& p_r) {
                pb::PrInfo out = rp(p_r);
                if (p_r == pr2) out.in.hf = 17;
                return out;
            };
        });
        std::printf("  wcond fields: %s; excluded %d\n", o.desc().c_str(), o.excluded ? 1 : 0);
        check(o.r && o.r->end == pb::AttemptEnd::OutOfScope && o.r->strike == 0 && !o.excluded && !o.replaced &&
                      o.r->what.find("#7") != std::string::npos,
              "wcond fields: a header's fields fail against its P_r's branch: OutOfScope, no token, not excluded");
    }
    {
        auto b = own(40, 8100000);
        const pb::ReceiptBodyV3 x2 = b->bodies.get(at_pos(*b, f + 2))->own;
        const pb::Hash32 pr2 = x2.blob.prev_id;
        std::uint64_t on_pr2 = 0;  // the headers of b's chain on that P_r: one page holds them all, each hashed as it comes
        for (std::uint64_t x = 1; x <= b->tree.best().pos; ++x)
            on_pr2 += b->bodies.get(at_pos(*b, x))->own.blob.prev_id == pr2 ? 1 : 0;
        std::uint64_t judged = 0, asked = 0;
        const auto run = [&](std::uint64_t peer, std::uint64_t median) {
            judged = asked = 0;
            return w_attempt(net, a, *b, peer, true, {}, nullptr, [&, median](JoinerEnv& je) {
                const auto rp = je.in.resolve_pr;
                je.in.resolve_pr = [rp, pr2](const pb::Hash32& p_r) {
                    pb::PrInfo out = rp(p_r);
                    if (p_r == pr2) out.in.median60.reset();
                    return out;
                };
                const auto so = je.in.seed_of;
                je.in.seed_of = [so, pr2, median, &asked](const pb::Hash32& p_r) {
                    std::optional<pb::SeedAnswer> out = so(p_r);
                    if (out && p_r == pr2) {
                        out->median60 = median;
                        ++asked;
                    }
                    return out;
                };
                je.in.late_medians = &judged;
            });
        };
        const WOut o = run(409, x2.blob.timestamp + 1);
        std::printf("  wcond median: %s; excluded %d; judged %llu; the seed asked %llu (%llu headers on it)\n", o.desc().c_str(),
                    o.excluded ? 1 : 0, (unsigned long long)judged, (unsigned long long)asked, (unsigned long long)on_pr2);
        check(o.r && o.r->end == pb::AttemptEnd::OutOfScope && o.r->strike == 0 && !o.excluded && !o.replaced && judged == 1 &&
                      o.r->what.find("#7") != std::string::npos,
              "wcond median: a header's time below the median that came with its seed: OutOfScope, no token, not excluded");
        check(asked == on_pr2 + 1, "wcond median: W takes a header's seed and the median from one answer: one question for it");
        const WOut e = run(410, x2.blob.timestamp);
        std::printf("  wcond median equal: %s; replaced %d; judged %llu\n", e.desc().c_str(), e.replaced ? 1 : 0,
                    (unsigned long long)judged);
        check(e.r && e.r->end == pb::AttemptEnd::Completed && e.replaced && e.r->strike == 0 && judged > 1,
              "wcond median equal: the headers' and the bodies' time is the median that came with the seed: Completed");
    }
    {
        auto b = own(40, 8100000);
        const WOut o = w_attempt(net, a, *b, 407, false);
        std::printf("  wcond no reads: %s\n", o.desc().c_str());
        check(o.r && o.r->end == pb::AttemptEnd::NotServed && o.r->strike == 0 && !o.excluded && !o.replaced,
              "wcond no reads: A without its work reads: NotServed (an input W cannot decide), no token");
    }
    {
        pb::AttemptQueue q;
        const pb::Hash32 c1 = hid(0x61), c2 = hid(0x62), c3 = hid(0x63);
        q.offer(c1, 9);
        q.offer(c1, 9, {}, true);
        const bool marked = q.size() == 1 && q.pairs().front().root_evidence;
        q.offer(c2, 9);
        pb::AttemptQueue::Pair p = *q.next();  // c1 taken (attempted)
        p.attempted = true;
        q.requeue(p);                          // c1 re-queued after its attempt, still marked
        pb::AttemptQueue::Pair p2 = *q.next(); // c2 taken
        p2.attempted = true;
        q.requeue(p2);                         // c2 re-queued after its attempt, unmarked
        q.offer(c2, 9, {}, true);
        bool c2_marked = true, c1_kept = false;
        for (const pb::AttemptQueue::Pair& x : q.pairs()) {
            if (x.candidate == c2) c2_marked = x.root_evidence;
            if (x.candidate == c1) c1_kept = x.root_evidence;
        }
        q.offer(c3, 9);
        (void)q.next();
        (void)q.next();
        (void)q.next();                        // every pair taken: c3 decided
        q.offer(c3, 9, {}, true);
        const bool decided = q.size() == 0;
        std::printf("  wcond queue: marked %d; re-queued pair marked %d; mark kept %d; decided re-queued %d\n",
                    marked ? 1 : 0, c2_marked ? 1 : 0, c1_kept ? 1 : 0, decided ? 0 : 1);
        check(marked, "wcond queue: a marked offer marks the queued pair not yet attempted");
        check(!c2_marked && c1_kept, "wcond queue: a pair re-queued after its attempt is not marked; a mark is never cleared");
        check(decided, "wcond queue: a decided pair is not queued again");
    }
}

// wpre (W over the retarget prefix): A (journal depth 20) and b share 1,000 carriers (the fork f = 1,000); a grows on
// to 1,030 (its base 1,010 above f); b's own 3,600 (L = 4,600, x0 = 1,265: f in the prefix [x0 - N_rt, x0)); b's tip
// offered with the root-evidence mark.
//   honest   : in scope, Completed, A replaced; each prefix header above f hashed once (by W);
//   bad PoW  : b's header at f + 5 (in the prefix, its page after x0 is known) fails its PoW at d: OutOfScope (W), no
//              token, the server not excluded;
//   no seed  : the seed of that header's P_r not held: NotServed on it (the pair re-queued, waiting on it, its mark
//              kept); the seed held: the pair attempted again, Completed, A replaced;
//   low time : the first header above f on that P_r fails its PoW at d, and its time is one second below the median that
//              came with its seed (the header row has none): OutOfScope by the PoW, the time not judged. It stands in the
//              prefix: a header of the span is hashed as its page comes, before W.
void wpre() {
    JoinNet net(900);
    KatNode base(net, 20);
    grow(base, 1000);
    KatNode a(base);
    grow(a, 30);
    ChainShape sb;
    sb.nonce0 = 8500000;
    KatNode b(base);
    grow(b, 3600, sb);
    const std::uint64_t f = 1000;
    const pb::Hash32 h5 = at_pos(b, f + 5);
    const pb::Hash32 pr5 = b.bodies.get(h5)->own.blob.prev_id;
    std::uint64_t first5 = f + 1;  // the first header above f on that P_r
    while (b.bodies.get(at_pos(b, first5))->own.blob.prev_id != pr5) ++first5;
    const std::uint64_t time5 = b.bodies.get(at_pos(b, first5))->own.blob.timestamp;
    for (int mode = 0; mode < 4; ++mode) {
        WChain wa(a);
        KatServer s(b, 510 + static_cast<std::uint64_t>(mode));
        JoinerEnv je(net);
        std::map<pb::Hash32, int> hashed;
        const auto rx = je.in.randomx;
        je.in.randomx = [&hashed, rx](const pb::HashingBlob& blob, std::uint64_t d, const pb::Hash32& seed) {
            ++hashed[pb::receipt_id(blob)];
            return rx(blob, d, seed);
        };
        bool seed_held = mode != 2;
        if (mode == 1) je.bad_pow.insert(h5);
        const auto so = je.in.seed_of;
        je.in.seed_of = [&seed_held, so, pr5](const pb::Hash32& p_r) -> std::optional<pb::SeedAnswer> {
            if (p_r == pr5 && !seed_held) return std::nullopt;
            return so(p_r);
        };
        std::uint64_t judged = 0;
        if (mode == 3) {
            je.bad_pow.insert(at_pos(b, first5));
            const auto rp = je.in.resolve_pr;
            je.in.resolve_pr = [rp, pr5](const pb::Hash32& p_r) {
                pb::PrInfo out = rp(p_r);
                if (p_r == pr5) out.in.median60.reset();
                return out;
            };
            je.in.seed_of = [so, pr5, time5](const pb::Hash32& p_r) {
                std::optional<pb::SeedAnswer> out = so(p_r);
                if (out && p_r == pr5) out->median60 = time5 + 1;
                return out;
            };
            je.in.late_medians = &judged;
        }
        pb::Joiner j(je.in, kP53);
        j.set_own_chain(&wa);
        j.offer(s.best_id(), s, {}, /*root_evidence=*/true);
        const std::optional<pb::AttemptReport> r = j.run_next();
        const std::string tag =
                std::string("wpre ") + (mode == 0 ? "honest" : mode == 1 ? "bad PoW" : mode == 2 ? "no seed" : "low time");
        if (mode == 0) {
            int once = 0, pre = 0;
            for (std::uint64_t x = f + 1; r && x < r->span.x0; ++x) {
                ++pre;
                if (hashed[at_pos(b, x)] == 1) ++once;
            }
            std::printf("  %s: %s; prefix headers above f %d, hashed once %d\n", tag.c_str(), r ? rep_desc(*r).c_str() : "none",
                        pre, once);
            check(r && r->end == pb::AttemptEnd::Completed && j.last_switch().replaced && r->span.x0 > f &&
                          r->span.x0 <= f + pb::join_n_rt(pb::kRuledLaneParams),
                  tag + ": f in the prefix; the branch's work from f wins: Completed, A replaced");
            check(pre > 0 && once == pre, tag + ": each prefix header above f hashed once");
        } else if (mode == 1) {
            std::printf("  %s: %s; excluded %d\n", tag.c_str(), r ? rep_desc(*r).c_str() : "none",
                        j.queue().excluded(s.peer()) ? 1 : 0);
            check(r && r->end == pb::AttemptEnd::OutOfScope && r->strike == 0 && !j.queue().excluded(s.peer()) &&
                          r->what.find("#11") != std::string::npos,
                  tag + ": a prefix header's PoW at d fails: OutOfScope (W), no token, not excluded");
        } else if (mode == 3) {
            std::printf("  %s: %s; judged %llu\n", tag.c_str(), r ? rep_desc(*r).c_str() : "none", (unsigned long long)judged);
            check(r && r->end == pb::AttemptEnd::OutOfScope && r->strike == 0 && !j.queue().excluded(s.peer()) &&
                          r->what.find("#11") != std::string::npos && judged == 0,
                  "wpre low time: a prefix header with a time below the median that came with its seed and a PoW that fails: the "
                  "PoW is named, the time not judged");
        } else {
            const bool waits = r && r->end == pb::AttemptEnd::NotServed && r->unresolved_pr == pr5 &&
                               r->unresolved_cause == pb::Missing::Seed && j.queue().size() == 1 &&
                               j.queue().pairs().front().waits_on == pr5 && j.queue().pairs().front().root_evidence &&
                               j.queue().pairs().front().attempted;
            std::printf("  %s: %s; waits on it %d\n", tag.c_str(), r ? rep_desc(*r).c_str() : "none", waits ? 1 : 0);
            check(waits && r->strike == 0, tag + ": an input W cannot decide: NotServed, the pair waiting on it, its mark kept");
            seed_held = true;
            (void)j.release_waits(pr5, pb::Missing::Seed);
            const std::optional<pb::AttemptReport> r2 = j.run_next();
            std::printf("  %s again: %s\n", tag.c_str(), r2 ? rep_desc(*r2).c_str() : "none");
            check(r2 && r2->end == pb::AttemptEnd::Completed && j.last_switch().replaced,
                  tag + ": the seed held: attempted again, Completed, A replaced");
        }
    }
}

// ---------------------------------------------------------------------------
// cheap: receipts of the least difficulty beside a launch's climb. The pool climbs on eight Monero blocks, 100 shares on
// each, and the dust bound ends its window at the third of them (b0 + 4). Receipts of 18,180 on position 0, on an early
// share and on a side share of position 0 pass admission and are carried in the newest and in the oldest bin of that
// window. On the node that carries them, on a second one that takes every frame and on one that joins, the window is the
// one of a chain that carries none.
// ---------------------------------------------------------------------------
void cheap() {
    JoinNet net(900, 1000000000000ull);  // D_net far above the pool's work: the dust bound alone ends a window
    ChainShape shape;
    shape.hof = [](std::uint64_t x) { return kLaneB0 + 2 + (x - 1) / 100; };
    shape.carry_every = 0;
    const Tweak no_gift = [](pb::ReceiptBodyV3& r) { r.side.give_author_bp = 0; };
    KatNode a(net, kJ0), plain(net, kJ0), b(net, kJ0);
    const pb::Hash32 g = a.tree.genesis().id;
    grow(a, 2, shape);
    const pb::CarrierBodyV3 side = carrier_on(a, g, kLaneB0 + 8, {}, 5, 8800001);
    const pb::Hash32 y = pb::receipt_id(side.own);
    const Admitted ys = admit_place(a, side);
    check(ys.placed && ys.w.outcome == pb::WriteOutcome::SideBranch, "cheap: a side share on position 0: " + desc(ys.r));
    grow(a, 798, shape);
    grow(plain, 800, shape);
    const std::uint64_t top = kLaneB0 + 9;  // the height of share 800
    const pb::ReceiptBodyV3 r1 = body_on(a, g, top, 10, 8800010, no_gift);
    const pb::ReceiptBodyV3 r3 = body_on(a, at_pos(a, 5), kLaneB0 + 4, 11, 8800011, no_gift);
    const pb::ReceiptBodyV3 r2 = body_on(a, y, top, 12, 8800012, no_gift);
    check(r1.side.t_origin == pb::kDMin && r2.side.t_origin == pb::kDMin && r3.side.t_origin == pb::kDMin,
          "cheap: on position 0, on the side share and on share 5 the chain asks for 18,180");
    const pb::CarrierBodyV3 c1 = carrier_on(a, at_pos(a, 800), top, {r1, r3}, 1, 8800020);
    const Admitted a1 = admit_place(a, c1);
    const pb::CarrierBodyV3 c2 = carrier_on(a, pb::receipt_id(c1.own), top, {r2}, 2, 8800021);
    const Admitted a2 = admit_place(a, c2);
    check(a1.placed && a2.placed && a.tree.best().pos == 802,
          "cheap: shares 801 and 802 carry the three: " + desc(a1.r) + " / " + desc(a2.r));
    const bool p1 = admit_place(plain, carrier_on(plain, at_pos(plain, 800), top, {}, 1, 8800020)).placed;
    const bool p2 = p1 && admit_place(plain, carrier_on(plain, at_pos(plain, 801), top, {}, 2, 8800021)).placed;
    check(p2, "cheap: the chain that carries none");
    if (!a1.placed || !a2.placed || !p2) return;
    for (const std::uint64_t x : {std::uint64_t{801}, std::uint64_t{802}}) {
        const pb::TipWindow wa = a.window(at_pos(a, x)), wp = plain.window(at_pos(plain, x));
        check(wa.ok() && wp.ok() && wp.oldest_bin == kLaneB0 + 4 && wa.oldest_bin == wp.oldest_bin
                      && wa.window_root == wp.window_root && wa.window->weight.count(net.ids[10]) == 0
                      && wa.window->weight.count(net.ids[11]) == 0 && wa.window->weight.count(net.ids[12]) == 0,
              "cheap: the window at share " + std::to_string(x) + " is the one without them (oldest bin b0 + "
                      + std::to_string(wa.oldest_bin - kLaneB0) + "), their payees are left out");
    }
    // a second node judges every frame itself
    std::uint64_t placed = 0;
    for (std::uint64_t x = 1; x <= 802; ++x) {
        placed += admit_place(b, *a.bodies.get(at_pos(a, x))).placed ? 1 : 0;
        if (x == 2) placed += admit_place(b, side).placed ? 1 : 0;
    }
    const pb::Hash32 tip = a.tree.best().id;
    check(placed == 803 && digest_of(b, tip) == digest_of(a, tip) && b.window(tip).ok()
                  && b.window(tip).window_root == a.window(tip).window_root,
          "cheap: a second node takes every frame and has the same window (" + std::to_string(placed) + " placed)");
    // a node that joins at share 801, which carries two of them
    KatServer s(a, 241);
    OneJoin o = join_at(net, s, 801);
    check(o.r && o.r->end == pb::AttemptEnd::Completed, "cheap: the join completes" + (o.r ? ": " + rep_desc(*o.r) : ""));
    if (!o.j->adopted()) return;
    const pb::Hash32 t = at_pos(a, 801);
    pb::JoinedState& js = *o.j->adopted();
    const pb::TipWindow wj = pb::evaluate_window_at(*js.store, t, a.prev_of(t), *js.inputs().monero, 16, net.author_id);
    check(wj.ok() && wj.window_root == a.window(t).window_root && digest_of(js, t) == digest_of(a, t),
          "cheap: the joined node has the same window and lane digest");
}

// ---------------------------------------------------------------------------
// claimread: a bin that J took from its server, that its window reads and does not keep. c is the newest such bin; at
// its tip L J's window reads c and the two bins below it. A false claim of c whose rows add up moves J's window in two
// ways: with 3,748 more payees the count drops c, with 2 x 10^9 more work the reading ends at c. Either way only bins
// that J computed stay, and J's window is not the chain's by the claim alone: the honest next share is an alarm and a
// wait, never a ban. At L + 100 the window reads no claimed bin, and a share that pays its miner alone is a ban.
// ---------------------------------------------------------------------------
void claimread() {
    // 2 x D_net = 85,200,000. Above c stand 84,421,336 of work at L and 86,970,929 at L + 100; a bin has about 306,000.
    JoinNet net(900, 42600000);
    const std::uint64_t L = 4600, later = L + 100;
    const JcBounds b = jc_bounds(L, h_pos);
    const std::uint64_t c = h_pos(b.x0 - 1) + kFresh;
    KatNode a(net, 9000);
    ChainShape shape;
    shape.tweak = [&](pb::ReceiptBodyV3& r, std::uint64_t x) {  // c and below hold one miner's shares, none above
        if (h_pos(x) > c) return;
        r.payee = net.refs[9];
        r.side.payee = net.ids[9];
    };
    grow(a, later + 10, shape);
    const pb::Hash32 t = at_pos(a, L), u = at_pos(a, later);
    const pb::TipWindow wt = a.window(t), wu = a.window(u);
    check(!b.young && wt.ok() && wt.oldest_bin <= c && wt.window->weight.count(net.ids[9]) == 1 && wu.ok()
                  && wu.oldest_bin > c && wu.window->weight.count(net.ids[9]) == 0,
          "claimread: the chain's window keeps bin b0 + " + std::to_string(c - kLaneB0) + " at L (oldest b0 + "
                  + std::to_string(wt.oldest_bin - kLaneB0) + ") and does not read it at L + 100 (oldest b0 + "
                  + std::to_string(wu.oldest_bin - kLaneB0) + ")");
    auto s = jc_server(a, 660, L, true);
    JoinerEnv je(net);
    pb::Joiner j(je.in, kP53);
    j.offer(s->best_id(), *s);
    const JcRun run = jc_run(j, a, 1);
    jc_completes("claimread", j, run, a, L);
    if (!j.adopted()) return;
    pb::JoinedState& js = *j.adopted();
    const pb::SealedBin* held = js.store->view_at(t).bucket(c);
    check(held != nullptr && !held->bucket.rows.empty() && !js.claimed.empty() && js.claimed.rbegin()->first == c,
          "claimread: the newest bin that J took from its server is H(x0 - 1) + Fresh");
    if (held == nullptr || held->bucket.rows.empty()) return;

    // The store gives its buckets out to read only; the false claim is written over J's copy of this one.
    pb::L1Bucket& copy = const_cast<pb::SealedBin*>(held)->bucket;
    const pb::L1Bucket truth = copy;
    constexpr std::uint64_t kMany = 3748;  // N + 1
    const auto false_claim = [&](bool more_payees) {
        std::vector<pb::BucketRow> rows = truth.rows;
        pb::Work sum = truth.raw_sum;
        if (more_payees) {
            for (std::uint64_t i = 0; i < kMany; ++i) {
                pb::BucketRow r;
                r.miner.fill(0xEE);
                r.miner[30] = static_cast<std::uint8_t>(i >> 8);
                r.miner[31] = static_cast<std::uint8_t>(i);
                r.w_miner = pb::Work(pb::kDMin);
                sum += r.w_miner;
                rows.push_back(r);
            }
            std::sort(rows.begin(), rows.end(), pb::row_key_less);
        } else {
            rows[0].w_miner += pb::Work(2000000000);
            sum += pb::Work(2000000000);
        }
        return pb::seal_bucket(c, rows, sum, truth.miner_count + (more_payees ? kMany : 0), truth.d_min);
    };
    const pb::CarrierBodyV3* next = a.bodies.get(at_pos(a, L + 1));
    check(next != nullptr, "claimread: A holds the share at L + 1");
    if (next == nullptr) return;
    js.learn_refs(next->own);
    pb::WindowCache caches[3];  // a window evaluated before the copy changes is not read again
    for (const bool more_payees : {true, false}) {
        const std::string tag = more_payees ? "claimread, 3,748 more payees" : "claimread, 2 x 10^9 more work";
        copy = false_claim(more_payees);
        js.use_caches(caches[more_payees ? 0 : 1], js.keys());
        const pb::TipWindow w =
                pb::evaluate_window_at(*js.store, t, a.prev_of(t), *js.inputs().monero, 16, net.author_id);
        check(pb::bucket_consistent(copy) && w.ok() && w.oldest_bin == c + 1 && w.window->weight.count(net.ids[9]) == 0
                      && !(w.window_root == wt.window_root),
              tag + ": J's window ends above the claimed bin and is not the chain's");
        pb::AdmitEnv env = js.env();
        const pb::AdmitResult r = pb::admit_frame_from(env, 82, frame_of(*next), pb::CarrierRole::Frame);
        check(r.verdict == pb::AdmitVerdict::Defer && r.missing == pb::Missing::ClaimAlarm && r.alarm && r.strike == 0,
              tag + ": the honest next share is an alarm and a wait, no token, no ban (" + desc(r) + ")");
    }
    copy = truth;
    js.use_caches(caches[2], js.keys());
    check(follow(js, a, L, later) && digest_of(js, u) == digest_of(a, u),
          "claimread: with the true bucket J takes that share and follows A to L + 100");

    pb::CarrierBodyV3 lie = carrier_on(a, u, h_pos(later + 1), {}, 3, 9600001);
    pb::Window own_only;  // the whole reward to its miner
    own_only.weight[net.ids[3]] = pb::Work(1);
    own_only.W = pb::Work(1);
    const bool made =
            commit_miner_tx(lie.own, own_only, u, lie.own.blob.prev_id, h_pos(later + 1), net.book, net.author);
    pb::AdmitEnv env = js.env();
    const pb::AdmitResult rj = pb::admit_frame_from(env, 83, frame_of(lie), pb::CarrierRole::Frame);
    const pb::AdmitResult ra = pb::admit_carrier(a.env(), frame_of(lie), pb::CarrierRole::Frame);
    check(made && rj.verdict == pb::AdmitVerdict::Ban && ra.verdict == pb::AdmitVerdict::Ban && rj.row == ra.row,
          "claimread: a share that pays its miner alone, on a window without a claimed bin, is a ban at J as at A (J "
                  + desc(rj) + ", A " + desc(ra) + ")");
}

// ---------------------------------------------------------------------------
// chainrose: a node with no chain begins an attempt, and its own chain rises while the first FC_GETHEADERS is out, or
// later, while the bodies are asked. The attempt reads that chain where it records L: a tip it holds ends the attempt, and
// a lesser candidate does not replace it; one that rose later is read at the end. The chains are young: two and three body
// batches long.
// ---------------------------------------------------------------------------
const std::uint64_t kBatch = 1 + pb::kRuledLaneParams.r_max;  // one FC_GETCARRIER

void chainrose() {
    JoinNet net(rows_for(4 * kBatch));
    KatNode a(net, kJ0), o(net, kJ0);
    ChainShape other;
    other.nonce0 = 700000;
    grow(a, 2 * kBatch);
    grow(o, 3 * kBatch, other);
    enum class Rise { HoldsL, CountsMore, Later };
    for (const Rise rise : {Rise::HoldsL, Rise::CountsMore, Rise::Later}) {
        const bool same = rise == Rise::HoldsL, later = rise == Rise::Later;
        const std::string tag = same    ? "chainrose (the own chain holds L)"
                                : later ? "chainrose (the own chain counts more, risen while the bodies are asked)"
                                        : "chainrose (the own chain counts more)";
        FullChain own(same ? a : o);
        KatServer s(a, 301);
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        s.before = [&](KatServer& k) {
            if (later ? k.header_requests == 1 && k.body_requests == 0 : k.header_requests == 0) j.set_own_chain(&own);
        };
        j.offer(s.best_id(), s);
        check(j.a() == nullptr, tag + ": no chain when the attempt begins");
        const std::optional<pb::AttemptReport> r = j.run_next();
        const std::string what = r ? ": " + rep_desc(*r) : std::string(": no attempt");
        if (same) {
            check(r && r->end == pb::AttemptEnd::OutOfScope && r->what == "L held by A" && s.body_requests == 0,
                  tag + ": the attempt ends at the first reply, no body asked" + what);
        } else {
            if (later)
                check(r && r->end == pb::AttemptEnd::Completed && !r->a_profile_read,
                      tag + ": the attempt completes, that chain not read by it" + what);
            else
                check(r && r->end == pb::AttemptEnd::Completed && r->a_profile_read && r->a_profile
                              && same_profile(*r->a_profile, *own.bound_work()),
                      tag + ": the attempt completes with that chain's bound work read" + what);
            check(!j.last_switch().adopted && !j.last_switch().replaced,
                  tag + ": the lesser candidate does not replace it");
        }
        check(j.a() == &own && j.adopted() == nullptr, tag + ": the node keeps its own chain");
    }
}

// ---------------------------------------------------------------------------
// waitset: whose chains a node compares before it takes one, and each server's clock (JoinServers). A server is its
// address; S grows until each listed address was tried once; where none answered it is the servers linked then.
// ---------------------------------------------------------------------------
const std::uint64_t kFirst = pb::ceil_div(kNrt + kSpan, 621);  // 6: the smallest span's headers, 621 in the smallest frame

void waitset() {
    const std::uint64_t ms = kP53 * 1000;
    const auto member = [](const pb::JoinServers& s, std::uint64_t peer) { return s.of(peer) != nullptr && s.of(peer)->member; };
    // the links that make S: a listed address, whoever dialled; a learned one is not in it while a listed one answered
    {
        pb::JoinServers s;
        check(!s.told(), "waitset: nobody named a server: no comparison");
        s.set_tried(false);
        s.link(1, "10.0.0.1:18", true, true, 0);
        s.link(2, "10.0.0.2:18", true, false, 0);   // listed, and it dialled this node
        s.link(3, "10.0.0.3:18", false, true, 0);   // learned, and this node dialled it
        s.begin(kFirst);
        check(s.told() && member(s, 1) && member(s, 2) && !member(s, 3) && s.members() == 2 && s.incoming_only() == 1,
              "waitset: S is the listed addresses, whoever dialled whom; one of them known only by an incoming link");
        s.link(4, "10.0.0.4:18", true, true, 0);
        check(member(s, 4) && s.members() == 3, "waitset: an own dial that comes up while the comparison goes on joins S");
        s.set_tried(true);
        s.link(5, "10.0.0.5:18", true, true, 0);
        s.link(6, "10.0.0.6:18", false, false, 0);
        check(s.closed() && !member(s, 5) && !member(s, 6) && !member(s, 3) && s.members() == 3,
              "waitset: once each listed address was tried S does not grow");
        check(s.of(1)->clock.headers == kFirst && s.of(1)->clock.limit_ms(kP53) == kFirst * ms,
              "waitset: before its chain is known a server has the smallest span's requests");
    }
    // no listed address answered: the servers linked when the last one was tried, and no later one
    {
        pb::JoinServers s;
        s.set_tried(false);
        s.link(1, "10.0.1.1:18", false, false, 0);
        s.link(2, "", false, false, 0);  // no address known: a server of its own
        s.begin(kFirst);
        check(s.members() == 0 && !s.closed(), "waitset: while a listed address is not tried nobody else is in S");
        s.set_tried(true);
        s.link(3, "10.0.1.3:18", false, false, 0);
        check(s.closed() && member(s, 1) && member(s, 2) && !member(s, 3) && s.members() == 2 && s.incoming_only() == 2,
              "waitset: no listed address answers: S is the servers linked then, a later one is not in it");
    }
    // one clock by address: a new link id is the same server; the time without a link is on it; a verdict ends it
    {
        pb::JoinServers s;
        s.link(1, "10.0.2.1:18", true, true, 0);
        s.begin(kFirst);
        s.of(1)->clock.spent_ms = 3 * ms;
        s.unlink(1, 5 * ms);
        const auto at = s.all().find("10.0.2.1:18");
        const pb::JoinServers::Server* gone = at != s.all().end() ? &at->second : nullptr;
        check(gone != nullptr && s.of(1) == nullptr && gone->member && gone->away && pb::JoinServers::open(*gone, kP53, 5 * ms)
                      && pb::JoinServers::open(*gone, kP53, 7 * ms) && !pb::JoinServers::open(*gone, kP53, 8 * ms),
              "waitset: a server that left holds until its clock is spent, its absence counted");
        s.link(9, "10.0.2.1:18", true, false, 6 * ms);
        check(gone != nullptr && s.of(9) == gone && !gone->away && gone->clock.spent_ms == 4 * ms && gone->dialled
                      && s.members() == 1,
              "waitset: back under another link id it is the same server, with the time it spent");
        s.of(9)->done = true;
        check(gone != nullptr && !pb::JoinServers::open(*gone, kP53, 6 * ms),
              "waitset: a server with its verdict holds nothing");
        s.end();
        check(!s.begun() && s.members() == 0 && s.of(9) != nullptr && s.of(9)->clock.spent_ms == 0,
              "waitset: the end of the comparison leaves the links and no clock");
    }
    // a link named again under another address is a link of that server alone
    {
        pb::JoinServers s;
        s.link(1, "10.0.4.1:18", false, false, 0);
        s.link(1, "pool.name:18", true, false, 0);
        s.begin(kFirst);
        check(s.all().size() == 1 && s.of(1) != nullptr && s.of(1)->listed && s.of(1)->links.size() == 1 && s.members() == 1
                      && s.addr_of(1) == "pool.name:18",
              "waitset: a link named again under another address leaves its old server");
    }
    // the limit is the requests the server's own chain needs
    {
        pb::ServerClock c;
        c.headers = kFirst;
        c.header_page(kFirst);
        check(c.limit_ms(kP53) == (kFirst + 1) * ms, "waitset: a list that goes on past the first count has one request more");
        c.list(9, 201);
        check(c.limit_ms(kP53) == 210 * ms, "waitset: with its list held: 9 header requests and 201 more, 2,310 s");
        c.list(5, 100);
        c.needs(202);
        c.needs(202);
        check(c.limit_ms(kP53) == 211 * ms, "waitset: a later list lowers no limit; the same need again raises none");
        pb::JoinServers s;
        s.link(1, "10.0.4.1:18", true, true, 0);
        s.begin(kFirst);
        s.of(1)->clock.list(1, 1);
        check(s.of(1)->clock.limit_ms(kP53) == kFirst * ms && s.of(1)->clock.headers + s.of(1)->clock.rest == 2,
              "waitset: a short chain's list does not lower the limit under the one before it was held");
    }
}

// ---------------------------------------------------------------------------
// turns: an attempt in two turns (JoinAttempt::headers_turn, bodies_turn), each server on its own clock: the verdict on
// headers, the difficulty of each header, bodies from another server that showed the same headers.
// ---------------------------------------------------------------------------
// n's best chain at the positions from .. to, as a finished attempt counts it.
pb::BoundWork counted(const KatNode& n, std::uint64_t from, std::uint64_t to) {
    pb::BoundWork w;
    w.from_start = from == 1;
    for (std::uint64_t x = from; x <= to; ++x) {
        const pb::CarrierNode* c = n.tree.find(at_pos(n, x));
        w.add(c->h, c->d);
    }
    return w;
}
pb::JoinAttempt::Best best_of(const pb::BoundWork& w, const pb::AdoptedChain* state = nullptr,
                              const pb::JoinAttempt* list = nullptr) {
    pb::JoinAttempt::Best b;
    b.work = &w;
    b.list = list;
    b.state = state;
    return b;  // the tip id zero: an equal sum stays with it
}
std::string turn_desc(const std::optional<pb::AttemptReport>& r) {
    return r ? ": " + rep_desc(*r) : std::string(": the list is held");
}

void turns() {
    JoinNet net(900);
    KatNode a(net, kJ0);
    const std::uint64_t L = 3 * kBatch;
    grow(a, L);
    const std::uint64_t d = a.P.d_min;
    const auto clock = [] {
        pb::ServerClock c;
        c.headers = kFirst;
        return c;
    };
    // no best so far: no verdict, the list waits for its bodies; its limit is its own chain's requests
    {
        JoinerEnv je(net);
        KatServer s(a, 311);
        s.reply_ms = 1000;
        pb::ServerClock c = clock();
        pb::JoinAttempt att(je.in, s, kP53, nullptr);
        const std::optional<pb::AttemptReport> h = att.headers_turn(s.best_id(), c, {});
        check(!h && s.header_requests == 1 && s.body_requests == 0 && c.list_held && c.headers == 1 && c.rest == L / kBatch
                      && c.spent_ms == 1000 && att.top() == L && same_profile(att.stated(), counted(a, 1, L)),
              "turns: a header list with nothing to compare with is held: one page, then " + std::to_string(c.rest) +
                      " body requests; its stated work is the chain's" + turn_desc(h));
        const pb::AttemptReport r = att.bodies_turn({{&s, &c}});
        check(r.end == pb::AttemptEnd::Completed && r.state && r.state->tip() == at_pos(a, L) && r.L == L
                      && same_profile(*r.state->bound_work(), att.stated()) && c.spent_ms == 1000 * s.requests,
              "turns: its bodies' turn completes at L; the finished work is what the headers stated: " + rep_desc(r));
    }
    // a verdict on headers: lesser than the best so far, no body asked; the very sum is no more either
    for (const std::uint64_t more : {std::uint64_t{1}, std::uint64_t{0}}) {
        JoinerEnv je(net);
        KatServer s(a, 312);
        pb::ServerClock c = clock();
        pb::BoundWork best = counted(a, 1, L);
        if (more != 0) best.add(best.lowest().value_or(0), d);
        pb::JoinAttempt att(je.in, s, kP53, nullptr);
        const std::optional<pb::AttemptReport> h = att.headers_turn(s.best_id(), c, best_of(best));
        check(h && h->end == pb::AttemptEnd::Lesser && s.body_requests == 0 && s.bucket_requests == 0,
              "turns: a list that counts no more than the best is released on its headers, no body asked" + turn_desc(h));
    }
    // a young chain is judged when its position 1 is held, not on the pages above it: the best counts more than the top
    // page's heights and less than the chain
    {
        JoinerEnv je(net);
        const std::uint64_t header = pb::kHeaderLengthBytes + 1 + je.in.buffers.receipt + 1 + 2 * sizeof(std::uint64_t);
        je.in.headers_frame_bytes = pb::kJoinHeadersFrameHead + kBatch * header;  // a page: one batch of headers
        KatServer s(a, 313);
        s.max_size_frame = je.in.headers_frame_bytes;
        pb::ServerClock c = clock();
        pb::BoundWork best;
        best.add(kLaneB0, d);
        for (std::uint64_t i = 0; i < 2 * kBatch; ++i) best.add(a.node(at_pos(a, L)).h, d);
        const pb::BoundWork page = counted(a, 2 * kBatch + 1, L), whole = counted(a, 1, L);
        const pb::Hash32 tip = at_pos(a, L);
        check(!pb::candidate_replaces(page, tip, best, {}) && pb::candidate_replaces(whole, tip, best, {}),
              "turns (young): setup (the top page counts less than the best, the chain more)");
        pb::JoinAttempt att(je.in, s, kP53, nullptr);
        const std::optional<pb::AttemptReport> h = att.headers_turn(s.best_id(), c, best_of(best));
        check(!h && s.header_requests == 3 && c.headers == 3,
              "turns (young): no verdict before position 1 is held: the chain counts more, its list is held" + turn_desc(h));
    }
    // the next header page is named ahead of its use, never to a server whose clock ended inside the page before: that page
    // is heard to its end, and nothing more is asked
    for (const bool ends : {false, true}) {
        JoinerEnv je(net);
        const std::uint64_t header = pb::kHeaderLengthBytes + 1 + je.in.buffers.receipt + 1 + 2 * sizeof(std::uint64_t);
        je.in.headers_frame_bytes = pb::kJoinHeadersFrameHead + kBatch * header;  // three pages, one batch of headers each
        KatServer s(a, 315);
        s.max_size_frame = je.in.headers_frame_bytes;
        s.reply_ms = 2000;
        pb::ServerClock c = clock();
        if (ends) c.spent_ms = c.limit_ms(kP53) - 1000;  // the first page takes a second more than is left
        pb::JoinAttempt att(je.in, s, kP53, nullptr);
        const std::optional<pb::AttemptReport> h = att.headers_turn(s.best_id(), c, {});
        if (ends)
            check(h && h->end == pb::AttemptEnd::NotServed && h->clock_spent && s.header_requests == 1 && s.pages_ahead == 0,
                  "turns: no header page is named ahead to a server whose clock is over (" + std::to_string(s.pages_ahead) +
                          ")" + turn_desc(h));
        else
            check(!h && s.header_requests == 3 && s.pages_ahead == 2,
                  "turns: a server with time left has the next header page named ahead (" + std::to_string(s.pages_ahead) +
                          " of " + std::to_string(s.header_requests) + ")" + turn_desc(h));
    }
    // a header that states more than its window's difficulty: the hash at the stated one passes, the list does not
    {
        JoinerEnv je(net);
        KatServer s(a, 314);
        s.on_headers = [&](const pb::Hash32&, pb::ChainHeaders& out) { out.headers.back().own.side.t_origin += d; };
        pb::ServerClock c = clock();
        const pb::BoundWork best = counted(a, 1, L);
        pb::JoinAttempt att(je.in, s, kP53, nullptr);
        const std::optional<pb::AttemptReport> h = att.headers_turn(s.best_id(), c, best_of(best));
        check(h && h->end == pb::AttemptEnd::Header && h->row == pb::RowId::R8 && h->at == L && s.body_requests == 0,
              "turns: a list that counts more by a raised difficulty ends at that header, no body asked" + turn_desc(h));
    }
    // bodies from another server that showed the same headers: each request on the clock of the server it went to; a body
    // that is not its header is charged to the server that sent it
    {
        KatNode o(net, kJ0);
        ChainShape other;
        other.nonce0 = 710000;
        grow(o, L, other);
        JoinerEnv je(net);
        KatServer own(a, 321), bad(a, 322), good(a, 323), far(o, 324);
        pb::ServerClock c1 = clock(), c2 = clock(), c3 = clock(), c4 = clock();
        pb::JoinAttempt att(je.in, own, kP53, nullptr), at2(je.in, bad, kP53, nullptr), at3(je.in, good, kP53, nullptr),
                at4(je.in, far, kP53, nullptr);
        const bool held = !att.headers_turn(own.best_id(), c1, {}) && !at2.headers_turn(bad.best_id(), c2, {})
                          && !at3.headers_turn(good.best_id(), c3, {}) && !at4.headers_turn(far.best_id(), c4, {});
        check(held && at2.shows(att, att.bodies_from()) && at3.shows(att, att.bodies_from()) && !at4.shows(att, att.bodies_from()),
              "turns: two servers show the same headers, a third another chain's");
        own.reply_ms = 1000;
        bad.reply_ms = 2000;
        good.reply_ms = 3000;
        own.carriers_withheld = [](std::uint64_t pos) { return pos > kBatch; };
        bad.on_bodies = [](const std::vector<pb::Hash32>&, pb::CarrierFrames& out) {
            if (!out.bodies.empty()) ++out.bodies.back().own.side.t_origin;
        };
        const pb::AttemptReport r = att.bodies_turn({{&own, &c1}, {&bad, &c2}, {&good, &c3}});
        check(r.end == pb::AttemptEnd::Completed && r.what.empty() && r.at_fault == std::vector<std::uint64_t>{322},
              "turns: the bodies one server withholds come from another; the server that sent a wrong one is at fault: " +
                      rep_desc(r));
        check(own.body_requests == 2 && bad.body_requests == 1 && good.body_requests == 2 && c1.spent_ms == 2 * 1000
                      && c2.spent_ms == 2000 && c3.spent_ms == 2 * 3000,
              "turns: each server is charged its own requests (" + std::to_string(own.body_requests) + ", " +
                      std::to_string(bad.body_requests) + ", " + std::to_string(good.body_requests) + ")");
        const pb::AttemptReport q = att.bodies_turn({{&own, &c1}, {&bad, &c2}});
        check(q.end == pb::AttemptEnd::Contradiction && q.at_fault == std::vector<std::uint64_t>{322} && q.server == 321,
              "turns: with no other server left the end is charged to the sender, not to the chain's first server: " +
                      rep_desc(q));
    }
    // a server whose clock is spent is asked nothing; each request before that is told what the clock has left
    {
        JoinerEnv je(net);
        KatServer s(a, 331);
        s.reply_ms = kP53 * 1000;
        pb::ServerClock c = clock();
        std::uint64_t told = 0;
        s.before = [&](KatServer& k) { told += k.left_ms == std::optional<std::uint64_t>(c.limit_ms(kP53) - c.spent_ms) ? 1 : 0; };
        pb::JoinAttempt att(je.in, s, kP53, nullptr);
        const bool held = !att.headers_turn(s.best_id(), c, {});
        c.spent_ms = c.limit_ms(kP53) - kP53 * 1000;  // one request left
        const pb::AttemptReport r = att.bodies_turn({{&s, &c}});
        check(held && r.end == pb::AttemptEnd::NotServed && r.clock_spent && s.body_requests == 1,
              "turns: at its limit the server is asked nothing more: " + rep_desc(r));
        check(told == s.requests && s.requests == 2 && !s.left_ms,
              "turns: each request is told what its server's clock has left, and nothing stays told after it (" +
                      std::to_string(told) + " of " + std::to_string(s.requests) + ")");
    }
}

// spanverdict: the verdict on headers of a chain that is not young. It counts the positions above x1, and is read once it
// is sure that the attempt cannot turn to the young path, which counts others.
void spanverdict() {
    JoinNet net(900);
    KatNode a(net, kJ0);
    // the shortest pool in which the lowest prefix record has a sealed bin (12 carriers a height), by pre_start: H at
    // x0 - 1 - J_0 is F + (F + Fresh) - 1 above b0
    const std::uint64_t F = a.P.open_bins, fr = F + a.P.fresh_max;
    const std::uint64_t L = 12 * (F + fr - 1) + 1 + kJ0 + (kSpan - 1) + kNrt;
    const std::uint64_t f = span_of(L, h_pos).bounds.x0 - 1;  // the lowest share that the tree of an attempt at L holds
    grow(a, f);
    KatNode stem(a);  // the chain up to there
    grow(a, L - f);
    const auto run = [&](std::uint64_t top, bool young, const pb::BoundWork& best, KatServer& s,
                         const pb::AdoptedChain* state = nullptr, const pb::JoinAttempt* list = nullptr) {
        JoinerEnv je(net);
        s.top = top;
        pb::ServerClock c;
        c.headers = kFirst;
        pb::JoinAttempt att(je.in, s, kP53, nullptr);
        att.set_force_young(young);
        return att.headers_turn(s.best_id(), c, best_of(best, state, list));
    };
    // L of the chain: the fallback is closed
    {
        const pb::SpanBounds b = span_of(L, h_pos).bounds;
        pb::BoundWork best = counted(a, b.x1 + 1, L);
        best.add(best.lowest().value_or(0), a.P.d_min);
        KatServer s(a, 341);
        const std::optional<pb::AttemptReport> h = run(L, false, best, s);
        const std::uint64_t pages = pb::ceil_div(L + 1 - (b.x0 - kNrt), kJ0);
        check(!b.young && h && h->end == pb::AttemptEnd::Lesser && s.header_requests == pages && s.body_requests == 0,
              "spanverdict: lesser over the positions above x1: released after the pages down to x0 - N_rt (" +
                      std::to_string(s.header_requests) + ")" + turn_desc(h));
    }
    // with nothing to compare with, its list is held after the same pages. The prefix below them is read at the bodies' turn,
    // each of its requests beside the counted ones, and the attempt completes on it
    {
        const pb::SpanBounds b = span_of(L, h_pos).bounds;
        const pb::PreStart ps = pb::pre_start(
                a.P, b.x0, [](std::uint64_t x) -> std::optional<std::uint64_t> { return h_pos(x); });
        const std::uint64_t pages = pb::ceil_div(L + 1 - (b.x0 - kNrt), kJ0), below = b.x0 - kNrt - ps.read_lo;
        JoinerEnv je(net);
        KatServer s(a, 344);
        pb::ServerClock c;
        c.headers = kFirst;
        pb::JoinAttempt att(je.in, s, kP53, nullptr);
        const std::optional<pb::AttemptReport> h = att.headers_turn(s.best_id(), c, {});
        const std::uint64_t read = s.header_requests, rest = c.rest;
        check(!h && below != 0 && read == pages && c.headers == pages,
              "spanverdict: a list with nothing to compare with is held without the " + std::to_string(below) +
                      " headers below x0 - N_rt (" + std::to_string(read) + " requests)" + turn_desc(h));
        const pb::AttemptReport r = att.bodies_turn({{&s, &c}});
        check(r.end == pb::AttemptEnd::Completed && r.state && r.state->tip() == at_pos(a, L)
                      && same_profile(*r.state->bound_work(), att.stated()) && s.header_requests == read + below
                      && c.headers == pages && c.rest >= rest + below,
              "spanverdict: the bodies' turn reads that prefix, one request a header, and completes (" +
                      std::to_string(s.header_requests - read) + "): " + rep_desc(r));
    }
    // a pool below that length: its attempt can turn to the young path and count [1, L]: the span's sum releases nobody.
    // The best: the span's own sum, and one carrier at b0, where only [1, L] is compared
    {
        const std::uint64_t T = 4600;
        const pb::SpanBounds b = span_of(T, h_pos).bounds;
        pb::BoundWork best = counted(a, b.x1 + 1, T);
        best.add(kLaneB0, a.P.d_min);
        KatServer s(a, 342), y(a, 343);
        const std::optional<pb::AttemptReport> h = run(T, false, best, s);
        check(!b.young && !h, "spanverdict: where the young path can follow, the span's sum releases nobody" + turn_desc(h));
        const std::optional<pb::AttemptReport> w = run(T, true, best, y);
        check(!w, "spanverdict: a pair marked for the young path counts [1, L]: more than that best" + turn_desc(w));
    }
    // the best chain ends at f, a share of the list, with headers counted above it: the list's work above f decides, not the
    // work at the heights that both count. At the list's newest height the best has a little more than the list counts above
    // x1, at f's own height a little more than the list has above f: rule (4) would release the first list and hold the second.
    // One share further the list's x0 - 1 stands above f: rule (4)
    {
        FullChain state(stem);
        const auto raised = [&](std::uint64_t h, const pb::U128& w) {
            pb::BoundWork r = *state.bound_work();
            r.add(h, w.lo + a.P.d_min);
            return r;
        };
        grow(a, 1);
        const pb::SpanBounds b = span_of(L, h_pos).bounds, b1 = span_of(L + 1, h_pos).bounds;
        const pb::U128 above = pb::bound_work_minus(a.node(at_pos(a, L)).cum_work, a.node(at_pos(a, f)).cum_work);
        const pb::BoundWork counts = counted(a, b.x1 + 1, L), counts1 = counted(a, b1.x1 + 1, L + 1);
        const pb::BoundWork late = raised(h_pos(L), counts.from(0)), early = raised(h_pos(f), above),
                            late1 = raised(h_pos(L + 1), counts1.from(0));
        check(b.x0 - 1 == f && b1.x0 - 1 == f + 1 && f < b.x1 && stem.store.best_tip() == at_pos(a, f)
                      && !pb::candidate_replaces(counts, hid(1), late, hid(9)) && pb::candidate_replaces(counts, hid(9), early, hid(1))
                      && !pb::candidate_replaces(counts1, hid(1), late1, hid(9)),
              "spanverdict (a common share): setup (by the heights the first and the third list count less, the second more)");
        KatServer s1(a, 345), s2(a, 346), s3(a, 347);
        const std::optional<pb::AttemptReport> more = run(L, false, late, s1, &state), less = run(L, false, early, s2, &state),
                                               past = run(L + 1, false, late1, s3, &state);
        check(!more, "spanverdict: more work above the last common share: the list waits for its bodies" + turn_desc(more));
        check(less && less->end == pb::AttemptEnd::Lesser && s2.body_requests == 0,
              "spanverdict: less work above the last common share: released on its headers" + turn_desc(less));
        check(past && past->end == pb::AttemptEnd::Lesser,
              "spanverdict: the common share below the list's x0 - 1: rule (4), as before" + turn_desc(past));
        // the first list again, with another difficulty beside the same blob at f than the best chain's own list shows: the
        // id is the same, the share is not one of both
        JoinerEnv je(net);
        KatServer s4(stem, 348), s5(a, 349);
        pb::ServerClock c4;
        c4.headers = kFirst;
        pb::JoinAttempt shown(je.in, s4, kP53, nullptr);
        shown.set_force_young(true);
        const bool held = !shown.headers_turn(s4.best_id(), c4, {});
        bool changed = false;
        s5.on_headers = [&](const pb::Hash32&, pb::ChainHeaders& out) {
            for (pb::CarrierHeader& h : out.headers)
                if (pb::receipt_id(h.own) == at_pos(a, f)) {
                    ++h.own.side.t_origin;
                    changed = true;
                }
        };
        const std::optional<pb::AttemptReport> other = run(L, false, late, s5, &state, &shown);
        check(held && changed && other && other->end == pb::AttemptEnd::Lesser && s5.body_requests == 0
                      && other->what.find("count no more") != std::string::npos,
              "spanverdict: another difficulty beside the blob of the last common share: rule (4), released, no body asked" +
                      turn_desc(other));
    }
}

// ---------------------------------------------------------------------------
// compare: a node without a chain compares the chains of its servers before it takes one (Joiner, JoinServers), stepped
// as the node steps it. The chains are young; one of more carriers counts more. F and F2 are false chains, H the honest.
// ---------------------------------------------------------------------------
struct Comparing {
    JoinerEnv je;
    pb::Joiner j;
    std::vector<std::pair<std::uint64_t, pb::AttemptEnd>> ends;  // the ends, in order: the server, how it ended
    std::vector<std::pair<std::uint64_t, bool>> asked;  // requests: the server, and whether it was one after its first

    explicit Comparing(const JoinNet& net) : je(net), j(je.in, kP53) {}
    static std::string addr(std::uint64_t n) { return "10.0.3." + std::to_string(n) + ":18"; }
    // The server passes HELLO on a link of its id and offers its tip.
    void up(KatServer& s, bool listed = true) {
        s.time = &je.ms;
        j.server_up(s.id, addr(s.id), listed, true);
        j.offer(s.best_id(), s);
    }
    // Steps until the comparison is over (true) or the time passes `until_ms`: the pauses are kept, a second goes by where
    // nobody is asked.
    bool run(std::uint64_t until_ms) {
        while (je.ms <= until_ms && ends.size() < 1000) {
            if (j.pause_ms() != 0) {
                je.ms += 1000;
                continue;
            }
            std::optional<pb::Joiner::Attempted> t = j.attempt_next();
            const bool ran = t.has_value();
            if (t) {
                const pb::AttemptReport r = j.apply(std::move(*t));
                ends.emplace_back(r.server, r.end);
            }
            if (j.hand_over()) return true;
            if (!ran) je.ms += 1000;
        }
        return false;
    }
    std::size_t count(std::uint64_t server, pb::AttemptEnd e) const {
        return static_cast<std::size_t>(std::count(ends.begin(), ends.end(), std::make_pair(server, e)));
    }
    std::string str() const {
        std::string s = " (" + std::to_string(je.ms / 1000) + " s:";
        for (std::size_t i = 0; i < ends.size() && i < 12; ++i)
            s += " " + std::to_string(ends[i].first) + " " + end_name(ends[i].second);
        return s + ")";
    }
    bool took(const KatNode& n) const { return j.adopted() != nullptr && j.adopted()->tip() == n.store.best_tip(); }
};
// Longer than any clock of a young chain's server here: a wait without an end shows.
const std::uint64_t kLong = 1000 * 1000 * kP53;

std::unique_ptr<KatNode> young_chain(const JoinNet& net, std::uint64_t count, std::uint64_t nonce0, HOf hof = h_pos) {
    auto n = std::make_unique<KatNode>(net, kJ0);
    ChainShape s;
    s.nonce0 = nonce0;
    s.hof = std::move(hof);
    grow(*n, count, s);
    return n;
}

// No reply to a header request.
void silent(const pb::Hash32&, pb::ChainHeaders& out) { out = pb::ChainHeaders{}; }

void compare() {
    JoinNet net(900);
    const std::uint64_t k = kBatch;
    const std::unique_ptr<KatNode> F = young_chain(net, 2 * k, 720000), H = young_chain(net, 3 * k, 730000);
    // the first completed chain is kept, not taken; a server that shows the honest tip's id over another chain is
    // released on its headers; the honest one, dialled late, is still compared, and taken once
    {
        Comparing c(net);
        KatServer f(*F, 401), x(*H, 402), h(*H, 403);
        c.j.listed_tried(false);
        c.up(f);
        const bool early = c.run(5000);
        check(!early && c.count(401, pb::AttemptEnd::Completed) == 1 && c.j.waits() && c.j.a() == nullptr
                      && c.j.adopted() == nullptr && c.j.wait_state().best_L == std::optional<std::uint64_t>(2 * k)
                      && !c.j.compared(),
              "compare: the first completed chain is kept in memory while a listed address is not tried" + c.str());
        // x: F's first carriers, and on them the honest tip's header with its parent changed: the same id
        x.on_headers = [&](const pb::Hash32&, pb::ChainHeaders& out) {
            const pb::CarrierHeader top = out.headers.back();
            out.first_pos = 1;
            out.headers.clear();
            for (std::uint64_t p = 1; p < k; ++p) out.headers.push_back(pb::header_of(*F->bodies.get(at_pos(*F, p))));
            out.headers.push_back(top);
            out.headers.back().own.side.tip = at_pos(*F, k - 1);
        };
        c.up(x);
        c.up(h);
        c.j.listed_tried(true);
        const bool over = c.run(kLong);
        check(over && c.count(402, pb::AttemptEnd::Lesser) == 1 && x.body_requests == 0 && c.took(*H)
                      && c.j.last_switch().compared && c.j.last_switch().adopted && !c.j.waits(),
              "compare: a lesser list is released, no body asked; its tip id marks nothing: the honest chain with that id "
              "is taken" + c.str());
        const bool again = c.j.hand_over() || c.j.attempt_next().has_value();
        check(!again, "compare: it is taken once, nothing is left to do");
    }
    // every headers' turn before the first bodies' turn, both in the order of offer
    {
        Comparing c(net);
        KatServer f(*F, 411), h(*H, 412);
        for (KatServer* s : {&f, &h})
            s->before = [&c](KatServer& me) { c.asked.emplace_back(me.id, me.header_requests != 0); };
        c.up(f);
        c.up(h);
        const bool over = c.run(kLong);
        // the headers of each, F's two batches of bodies, H's three, and F's top page before H replaces it
        const std::vector<std::pair<std::uint64_t, bool>> want = {{411, false}, {412, false}, {411, true}, {411, true},
                                                                  {412, true},  {412, true},  {412, true}, {411, true}};
        check(over && c.took(*H) && c.asked == want,
              "compare: two headers' turns, then the bodies of the first, then those of the greater one" + c.str());
    }
    // one unserved request does not release a server: before the first completion, and after it
    for (const bool before : {true, false}) {
        Comparing c(net);
        KatServer f(*F, 421), h(*H, 422);
        bool missed = false;
        if (before) {
            h.on_headers = [&](const pb::Hash32& stop, pb::ChainHeaders& out) {
                if (!missed) silent(stop, out);
                missed = true;
            };
            c.up(h);
            c.up(f);
        } else {
            h.on_bodies = [&](const std::vector<pb::Hash32>&, pb::CarrierFrames& out) {
                if (!missed) out = pb::CarrierFrames{};
                missed = true;
            };
            c.up(f);
            c.up(h);
        }
        const bool over = c.run(kLong);
        check(over && missed && c.count(422, pb::AttemptEnd::NotServed) == 1 && c.took(*H),
              std::string("compare: one unserved request ") + (before ? "before" : "after") +
                      " the first completion: the server still holds the node, and its chain is taken" + c.str());
    }
    // the replies a server missed before its list was held cost it no more than its first count allows: its short chain needs
    // two requests, and two missed ones with their pauses took that long
    {
        Comparing c(net);
        const std::unique_ptr<KatNode> S = young_chain(net, k - 4, 735000), G = young_chain(net, k, 736000);
        KatServer f(*S, 423), h(*G, 424);
        std::uint64_t missed = 0;
        h.on_headers = [&](const pb::Hash32& stop, pb::ChainHeaders& out) {
            if (missed == 2) return;
            silent(stop, out);
            ++missed;
        };
        c.up(f);
        c.up(h);
        const bool over = c.run(kLong);
        check(over && missed == 2 && c.count(424, pb::AttemptEnd::NotServed) == 2 && h.requests == 2 + 2
                      && c.j.last_switch().uncompared == 0 && c.took(*G),
              "compare: a server that missed two replies and shows a chain of two requests then is compared, and its chain is "
              "taken" + c.str());
    }
    // no idle turn: after an unserved end the next server is asked at once
    {
        Comparing c(net);
        KatServer m(*F, 431), h(*H, 432);
        m.on_headers = silent;
        std::optional<std::uint64_t> at;
        h.before = [&](KatServer&) {
            if (!at) at = c.je.ms;
        };
        c.up(m);
        c.up(h);
        const bool over = c.run(kLong);
        check(over && at == std::optional<std::uint64_t>(0) && c.took(*H),
              "compare: no pause after an unserved end while another server can be asked" + c.str());
    }
    // the limit is the candidate's own: a short first chain sets nothing; the honest server answers each request at the
    // abandon timeout, and its chain needs more requests than the first count allows
    {
        Comparing c(net);
        const std::unique_ptr<KatNode> S = young_chain(net, k, 740000), L = young_chain(net, 7 * k, 741000);
        KatServer f(*S, 441), h(*L, 442);
        h.reply_ms = kP53 * 1000;
        c.up(f);
        c.up(h);
        const bool over = c.run(kLong);
        check(over && h.requests == 1 + 7 && 1 + 7 > kFirst && c.took(*L),
              "compare: a short first chain does not limit a longer one: the honest server has its own requests" + c.str());
    }
    // a chain whose span names two side branches: each attempt asks for both, and its limit is what one attempt needs. The
    // server answers all of it at once and holds back the bodies after them, again and again: it is released at that limit
    {
        KatNode a(net, kJ0);
        ChainShape sh;
        sh.nonce0 = 900000;
        grow(a, 10, sh);
        std::vector<pb::ReceiptBodyV3> named;
        bool placed = true;
        for (const std::uint64_t x : {std::uint64_t{7}, std::uint64_t{6}}) {  // a side carrier on each, a receipt on it
            const pb::Hash32 fork = at_pos(a, x);
            const pb::CarrierBodyV3 s = carrier_on(a, fork, a.node(fork).h, {}, x % 4, 901000 + x);
            placed = placed && admit_place(a, s).placed;
            const pb::Hash32 sid = pb::receipt_id(s.own);
            named.push_back(body_on(a, sid, a.node(sid).h, 7, 902000 + x));
        }
        placed = placed && admit_place(a, carrier_on(a, a.store.best_tip(), h_pos(11), named, 3, 903000)).placed;
        grow(a, 3 * k - 11, sh);
        check(placed && a.store.tip_pos() == 3 * k && a.bodies.get(at_pos(a, 11))->carried.size() == 2,
              "compare (side branches): setup (a carrier with two receipts, each on a side branch of its own)");
        Comparing c(net);
        KatServer m(a, 443), f(*F, 444);
        m.carriers_withheld = [k](std::uint64_t pos) { return pos > k; };
        c.up(m);
        c.up(f);
        const bool over = c.run(kLong);
        // one page, the three body batches, the two side branches; each attempt costs its pause
        const std::uint64_t need = 1 + 3 + 2;
        check(over && c.count(443, pb::AttemptEnd::NotServed) == need && m.header_requests == need * (1 + 2) && c.took(*F),
              "compare: the side branches an attempt names again raise no limit: released after " + std::to_string(need) +
                      " attempts (" + std::to_string(m.header_requests) + " header requests)" + c.str());
    }
    // replies without content that come at once: the pause is on the clock, the server is released at its limit
    {
        Comparing c(net);
        KatServer m(*H, 451), f(*F, 452);
        m.on_headers = silent;
        c.up(m);
        c.up(f);
        const bool over = c.run(kLong);
        check(over && c.count(451, pb::AttemptEnd::NotServed) == kFirst && c.je.ms == (kFirst - 1) * kP53 * 1000
                      && c.took(*F) && c.j.last_switch().uncompared == 1,
              "compare: empty replies at once: released after six attempts, 6 x P-53 on its clock" + c.str());
    }
    // one limit a server, whatever tip each of its attempts shows; its pair is attempted after the hand-over
    {
        Comparing c(net);
        KatServer m(*H, 461), f(*F, 462);
        m.top = 2 * k + 1;
        m.reply_ms = kP53 * 1000;
        bool honest_now = false;
        m.on_bodies = [&](const std::vector<pb::Hash32>&, pb::CarrierFrames& out) {
            if (honest_now) return;
            out = pb::CarrierFrames{};
            m.top = std::min<std::uint64_t>(*m.top + 1, 3 * k);  // another tip at its next attempt
        };
        c.up(m);
        c.up(f);
        const bool over = c.run(kLong);
        // an attempt: the headers, one missed body request, the pause; its need: one page and its three body batches
        const std::uint64_t need = 1 + pb::ceil_div(3 * k, k), most = pb::ceil_div(need, 3);
        check(over && c.count(461, pb::AttemptEnd::NotServed) <= most && c.took(*F) && c.j.last_switch().uncompared == 1,
              "compare: a new tip at each attempt renews no clock" + c.str());
        honest_now = true;
        m.reply_ms = 0;
        m.top.reset();
        const std::optional<pb::AttemptReport> r = c.j.run_next();
        check(r && r->server == 461 && r->end == pb::AttemptEnd::Completed && c.j.last_switch().replaced && c.took(*H),
              "compare: a server released by its clock is attempted after the hand-over; rule (4) decides" +
                      (r ? ": " + rep_desc(*r) : std::string(": no attempt")));
    }
    // a server that leaves and comes back under another link id has the time it spent
    {
        Comparing c(net);
        KatServer m(*H, 471), again(*H, 472), f(*F, 473);
        m.on_headers = silent;
        again.on_headers = silent;
        c.up(f);
        c.up(m);
        const bool early = c.run(2 * kP53 * 1000);
        const std::size_t first = c.count(471, pb::AttemptEnd::NotServed);
        c.j.disconnect(471);
        again.time = &c.je.ms;
        c.j.server_up(472, Comparing::addr(471), true, false);
        c.j.offer(again.best_id(), again);
        const bool over = c.run(kLong);
        check(!early && first == 3 && over && first + c.count(472, pb::AttemptEnd::NotServed) == kFirst && c.took(*F),
              "compare: a server back under another link id goes on with the time it spent" + c.str());
    }
    // a server that is away: its absence is on its clock, so the wait ends without it
    {
        Comparing c(net);
        KatServer m(*H, 481), f(*F, 482);
        m.on_headers = silent;
        c.up(m);
        c.up(f);
        const bool early = c.run(1000);
        c.j.disconnect(481);
        const bool over = c.run(kLong);
        check(!early && over && c.je.ms <= (kFirst + 1) * kP53 * 1000 && c.took(*F),
              "compare: a server that left for good holds the node to its limit, no longer" + c.str());
    }
    // three young chains, each counted from its first share: one order. The honest chain has most of its work below b0 + Fresh,
    // where F has none; it counts more than both, so what completes after F is the honest chain, and F2 is released unread
    {
        const std::uint64_t up = F->P.fresh_max;
        const HOf high = [up](std::uint64_t) { return kLaneB0 + up; };
        const HOf honest = [up, k](std::uint64_t x) { return x <= 3 * k ? kLaneB0 : kLaneB0 + up; };
        const HOf low = [up](std::uint64_t x) { return x <= 1 ? kLaneB0 : kLaneB0 + up; };
        const std::unique_ptr<KatNode> f1 = young_chain(net, 2 * k, 750000, high),
                                       hh = young_chain(net, 4 * k, 760000, honest),
                                       f2 = young_chain(net, 2 * k + 2, 770000, low);
        const auto beats = [](const KatNode& a, const KatNode& b) {
            return pb::candidate_replaces(counted(a, 1, a.store.tip_pos()), a.store.best_tip(),
                                          counted(b, 1, b.store.tip_pos()), b.store.best_tip());
        };
        const auto by_height = [](pb::BoundWork a, pb::BoundWork b) {  // the same two by rule (4)
            a.from_start = b.from_start = false;
            return pb::candidate_replaces(a, hid(9), b, hid(1));
        };
        check(beats(*hh, *f1) && beats(*f2, *f1) && beats(*hh, *f2) && !beats(*f1, *hh) && !beats(*f1, *f2) && !beats(*f2, *hh)
                      && by_height(counted(*f1, 1, f1->store.tip_pos()), counted(*hh, 1, hh->store.tip_pos())),
              "compare (one order): setup (the honest chain counts more than F2, F2 more than F; by the heights that both "
              "count F would stand above the honest one)");
        Comparing c(net);
        KatServer sf(*f1, 491), sh(*hh, 492), s2(*f2, 493);
        c.up(sf);
        c.up(sh);
        c.up(s2);
        const bool over = c.run(kLong);
        check(over && c.count(491, pb::AttemptEnd::Completed) == 1 && c.count(492, pb::AttemptEnd::Completed) == 1
                      && c.count(493, pb::AttemptEnd::Completed) == 0 && s2.body_requests == 0 && c.took(*hh),
              "compare: the chain with more work from its first share is taken whatever the heights the others begin at" + c.str());
        // the same at a completed attempt: the node's own chain is F, the honest one comes later
        {
            FullChain f_own(*f1);
            JoinerEnv je(net);
            pb::Joiner j(je.in, kP53);
            KatServer later(*hh, 496);
            j.set_own_chain(&f_own);
            j.offer(later.best_id(), later);
            const std::optional<pb::AttemptReport> r = j.run_next();
            const pb::Weighed w = j.last_switch().weighed;
            check(r && r->end == pb::AttemptEnd::Completed && j.last_switch().replaced && w.by == pb::WeighedBy::Start && w.takes
                          && w.theirs == hh->tree.best().cum_work && w.ours == f1->tree.best().cum_work,
                  "compare: a completed attempt weighs two chains counted from their first share by all their work" +
                          (r ? ": " + rep_desc(*r) : std::string(": no attempt")));
        }
        // a chain of the node's own that holds the best chain's tip on a side branch, its count not from the first share:
        // the pair's work would take the best (its lowest height is above most of the own work), the node's own tree has
        // judged both and prefers its own
        KatNode own(*hh);
        for (std::uint64_t x = 1; x <= f1->store.tip_pos(); ++x) (void)place_direct(own, *f1->bodies.get(at_pos(*f1, x)));
        FullChain full(own);
        full.from_start = false;
        check(full.holds(f1->store.best_tip()) && full.tip() == hh->store.best_tip()
                      && pb::candidate_replaces(counted(*f1, 1, f1->store.tip_pos()), f1->store.best_tip(), *full.bound_work(),
                                                full.tip()),
              "compare (own chain holds): setup (the own tree holds F on a side branch; by the pair F counts more)");
        Comparing d(net);
        KatServer s1(*f1, 494), m(*H, 495);
        m.on_headers = silent;
        d.up(s1);
        d.up(m);
        const bool early = d.run(1000);
        d.j.set_own_chain(&full);
        const bool end = d.run(kLong);
        check(!early && end && d.j.last_switch().compared && d.j.last_switch().kept && d.j.a() == &full,
              "compare: an own chain that holds the best chain's tip stays" + d.str());
    }
    // the best chain is brought up before a later one replaces it: it stands at 3 k while its server moves on to 5 k. The
    // later one's first attempt can end on a Monero block that the node's view gets a little later
    for (const bool waited : {false, true}) {
        const std::unique_ptr<KatNode> G = young_chain(net, 5 * k, 780000), C = young_chain(net, 4 * k, 790000);
        Comparing c(net);
        KatServer g(*G, 501), l(*C, 502);
        const pb::Hash32 pr = C->bodies.get(C->store.best_tip())->own.blob.prev_id;
        if (waited) {
            c.je.hidden.insert(pr);
            c.je.unservable.insert(pr);
            c.je.level = false;
        }
        g.top = 3 * k;
        g.on_headers = [&](const pb::Hash32&, pb::ChainHeaders&) { g.top.reset(); };
        c.up(g);
        c.up(l);
        if (waited) {
            const bool early = c.run(1000);
            check(!early && c.count(502, pb::AttemptEnd::NotServed) == 1 && c.count(501, pb::AttemptEnd::Completed) == 1,
                  "compare: setup (the later chain waits for a Monero block)" + c.str());
            c.je.level = true;
            c.je.hidden.clear();
            c.je.unservable.clear();
        }
        const bool over = c.run(kLong);
        check(over && c.count(502, pb::AttemptEnd::Completed) == 1 && g.header_requests == 2 && c.j.adopted() != nullptr
                      && c.j.adopted()->tip() == at_pos(*G, 3 * k),
              "compare: a later chain that counts the wait's time does not replace the best one: its new headers are "
              "counted first" + c.str());
        // the later chain completed, and only headers without bodies stood against it: rule (4) meets it after the hand-over
        const std::optional<pb::AttemptReport> r = c.j.run_next();
        check(r && r->server == 502 && r->end == pb::AttemptEnd::Completed && c.j.last_switch().replaced && c.took(*C),
              "compare: a completed chain that lost to headers alone is attempted again after the hand-over" +
                      (r ? ": " + rep_desc(*r) : std::string(": no attempt")));
    }
    // the best chain's server moved on by more than a page shows: its pages are read down to the last header counted, so the
    // later chain does not replace it. Where no page comes the later one replaces it as it stands, and its server is asked
    // again after the hand-over: rule (4) meets it at its tip of then
    for (const bool answers : {true, false}) {
        const std::unique_ptr<KatNode> G = young_chain(net, 5 * k, 780000), C = young_chain(net, 4 * k, 790000);
        Comparing c(net);
        c.je.in.headers_frame_bytes =  // a page: one batch of headers
                pb::kJoinHeadersFrameHead
                + k * (pb::kHeaderLengthBytes + 1 + c.je.in.buffers.receipt + 1 + 2 * sizeof(std::uint64_t));
        const std::uint64_t id = answers ? 503 : 505;
        KatServer g(*G, id), l(*C, id + 1);
        g.max_size_frame = l.max_size_frame = c.je.in.headers_frame_bytes;
        g.top = 3 * k;
        std::uint64_t pages = 0;
        bool quiet = !answers;
        g.on_headers = [&](const pb::Hash32& stop, pb::ChainHeaders& out) {
            if (++pages == 3) g.top.reset();  // the list is read: up to 5 k from now on
            if (pages > 3 && quiet) silent(stop, out);
        };
        c.up(g);
        c.up(l);
        const bool over = c.run(kLong);
        if (answers) {
            check(over && c.count(id, pb::AttemptEnd::Completed) == 1 && c.count(id + 1, pb::AttemptEnd::Completed) == 1
                          && g.header_requests == 3 + 2 && c.j.adopted() != nullptr
                          && c.j.adopted()->tip() == at_pos(*G, 3 * k),
                  "compare: the best chain's server moved on by two pages: both are counted, the later chain does not replace "
                  "it (" + std::to_string(g.header_requests) + " header requests)" + c.str());
            continue;
        }
        check(over && c.count(id, pb::AttemptEnd::Completed) == 1 && c.took(*C),
              "compare: the best chain is replaced as it stands where its server's pages do not come" + c.str());
        quiet = false;
        const std::optional<pb::AttemptReport> r = c.j.run_next();
        check(r && r->server == id && r->end == pb::AttemptEnd::Completed && c.j.last_switch().replaced && c.took(*G),
              "compare: a best chain replaced as it stood is attempted again after the hand-over" +
                      (r ? ": " + rep_desc(*r) : std::string(": no attempt")));
    }
    // the best chain's server left its last counted header meanwhile: another share came at a position the best counts. What
    // stands above the highest header the best's own state holds is counted, on the state's work up to there alone. `leaves`:
    // the last position both chains have; `to`: the server's new tip; `page`: the headers a page of it holds. The later
    // chain has 4 k. (1) 5 k against it: it waits. (2) 3 k + 1: it replaces the best; with the state's work above k left in
    // the sum, two branches at the same heights, the best would count 5 k + 1. (3) that branch is not reached in the pages
    // the best's list allows: the best is compared as it stands
    struct Left {
        std::uint64_t leaves, to, page;
        bool stays;
    };
    for (const Left& w : {Left{3 * k - 1, 5 * k, UINT64_MAX, true}, Left{k, 3 * k + 1, UINT64_MAX, false},
                          Left{k, 5 * k, 1, false}}) {
        const std::unique_ptr<KatNode> G = young_chain(net, w.leaves, 781000), C = young_chain(net, 4 * k, 790000);
        auto moved = std::make_unique<KatNode>(*G);
        ChainShape first, other;
        first.nonce0 = 782000;
        other.nonce0 = 783000;
        grow(*G, 3 * k - w.leaves, first);
        grow(*moved, w.to - w.leaves, other);
        Comparing c(net);
        KatServer g(*G, 507), now(*moved, 507), l(*C, 508);
        g.on_headers = [&](const pb::Hash32& stop, pb::ChainHeaders& out) {
            if (g.header_requests == 1) return;
            g.n = moved.get();  // it holds the new branch from now on: a later page ends at a header of it
            out = now.headers(stop, w.page, kP53);
        };
        c.up(g);
        c.up(l);
        const bool over = c.run(kLong);
        const std::string at = " (left at " + std::to_string(w.leaves) + ", " + std::to_string(w.to) + " now, " +
                               std::to_string(now.header_requests) + " pages)" + c.str();
        check(over && c.count(507, pb::AttemptEnd::Completed) == 1 && c.count(508, pb::AttemptEnd::Completed) == 1
                      && now.header_requests == (w.page == 1 ? kFirst : 1) && c.took(w.stays ? *G : *C),
              std::string("compare: the best chain's server left its last header: ") +
                      (w.stays ? "its branch counts more than the later chain, which waits"
                               : w.page == 1 ? "no more pages than its list allows, and the best as it stands"
                                             : "the state's work above that header is not in the sum") + at);
        if (!w.stays) continue;
        const std::optional<pb::AttemptReport> r = c.j.run_next();
        check(r && r->server == 508 && r->end == pb::AttemptEnd::Completed && c.j.last_switch().replaced && c.took(*C),
              "compare: a completed chain that lost to such a branch is attempted again after the hand-over" +
                      (r ? ": " + rep_desc(*r) : std::string(": no attempt")));
    }
    // the same where the later chain begins two heights above the best one, all of whose work stands at the lower height: the
    // branch is counted from the first share on, as the chain it leaves
    {
        const std::uint64_t up = F->P.fresh_max;
        const HOf low = [](std::uint64_t) { return kLaneB0; }, high = [up](std::uint64_t) { return kLaneB0 + up; };
        const std::unique_ptr<KatNode> G = young_chain(net, 3 * k, 783000, low), C = young_chain(net, 3 * k + 2, 793000, high),
                                       moved = young_chain(net, 3 * k - 1, 783000, low);
        ChainShape on;
        on.nonce0 = 784000;
        on.hof = low;
        grow(*moved, 5, on);
        Comparing c(net);
        KatServer g(*G, 513), now(*moved, 513), l(*C, 514);
        g.on_headers = [&](const pb::Hash32& stop, pb::ChainHeaders& out) {
            if (g.header_requests > 1) out = now.headers(stop, kJ0, kP53);
        };
        c.up(g);
        c.up(l);
        const bool over = c.run(kLong);
        check(over && at_pos(*moved, 3 * k - 1) == at_pos(*G, 3 * k - 1) && now.header_requests == 1
                      && c.count(513, pb::AttemptEnd::Completed) == 1 && c.count(514, pb::AttemptEnd::Completed) == 1
                      && c.took(*G),
              "compare: a branch of the best chain keeps its count from the first share against a chain that begins higher" +
                      c.str());
    }
    // a chain that forks above the best one's x1, its server linked after the best completed: no node holds that best yet,
    // so the two sums decide
    {
        auto fork = std::make_unique<KatNode>(*F), base = std::make_unique<KatNode>(*F);
        ChainShape more, other;
        more.nonce0 = 800000;
        other.nonce0 = 810000;
        grow(*fork, k, more);
        grow(*base, 1, other);
        Comparing c(net);
        KatServer b(*base, 511), l(*fork, 512);
        c.j.listed_tried(false);
        c.up(b);
        const bool early = c.run(1000);
        c.up(l);
        c.j.listed_tried(true);
        const bool over = c.run(kLong);
        check(!early && over && c.count(512, pb::AttemptEnd::Completed) == 1 && c.took(*fork),
              "compare: a fork above the best chain's x1 is decided by the sums" + c.str());
    }
    // two servers of one chain, one a carrier further: the second is the best one further on, no body is asked of it
    {
        Comparing c(net);
        KatServer s(*H, 521), t(*H, 522);
        s.top = 3 * k - 1;
        c.up(s);
        c.up(t);
        const bool over = c.run(kLong);
        check(over && t.body_requests == 0 && c.j.adopted() != nullptr && c.j.adopted()->tip() == at_pos(*H, 3 * k - 1),
              "compare: a server that shows the best chain further on is released, no body asked" + c.str());
    }
    // a Monero block the node's own view does not have yet: the server holds while that view is not level, off its clock,
    // and is asked again when the block is held; at a level view a block nobody brings releases it
    {
        Comparing c(net);
        KatServer f(*F, 531), h(*H, 532);
        const pb::Hash32 pr = H->bodies.get(H->store.best_tip())->own.blob.prev_id;
        c.je.hidden.insert(pr);
        c.je.unservable.insert(pr);
        c.je.level = false;
        c.up(f);
        c.up(h);
        const std::uint64_t past = 2 * kFirst * kP53 * 1000;
        const bool early = c.run(past);
        const pb::JoinServers::Server* s = c.j.servers().of(532);
        check(!early && c.j.waits() && c.count(531, pb::AttemptEnd::Completed) == 1
                      && c.count(532, pb::AttemptEnd::NotServed) == 1 && s != nullptr && s->clock.spent_ms == 0,
              "compare: an end on a block the node's own view lacks releases nobody while that view is not level" + c.str());
        c.je.level = true;
        c.je.hidden.clear();
        c.je.unservable.clear();
        const bool over = c.run(past + kLong);
        check(over && c.took(*H), "compare: the view is level: that server is asked again and wins" + c.str());
    }
    {
        Comparing c(net);
        KatServer f(*F, 533), m(*H, 534);
        const pb::Hash32 pr = H->bodies.get(H->store.best_tip())->own.blob.prev_id;
        c.je.hidden.insert(pr);
        c.je.unservable.insert(pr);
        c.up(f);
        c.up(m);
        const bool over = c.run(kLong);
        check(over && c.je.ms == 0 && c.took(*F), "compare: at a level view a block that nobody brings holds nobody" + c.str());
    }
    // a chain of the node's own that rose meanwhile is weighed by its bound work, never by an empty one
    for (const bool heavier : {true, false}) {
        const std::unique_ptr<KatNode> own = young_chain(net, heavier ? 4 * k : k, heavier ? 820000 : 830000);
        FullChain full(*own);
        Comparing c(net);
        KatServer f(*F, 541), m(*H, 542);
        m.on_headers = silent;
        c.up(f);
        c.up(m);
        const bool early = c.run(1000);
        c.j.set_own_chain(&full);
        check(c.j.own_leads() == heavier, std::string("compare: the best chain counts ") + (heavier ? "less" : "more") +
                                                  " than the own chain that rose: " +
                                                  (heavier ? "that one leads" : "it does not lead"));
        const bool over = c.run(kLong);
        const pb::SwitchReport& sw = c.j.last_switch();
        check(!early && over && sw.compared
                      && (heavier ? sw.kept && !sw.replaced && c.j.a() == &full && c.j.adopted() == nullptr
                                  : sw.replaced && !sw.kept && c.took(*F)),
              std::string("compare: the own chain that rose meanwhile counts ") + (heavier ? "more: it stays" : "less: replaced") +
                      c.str());
    }
    // that own chain leads beside a server that shows nothing, and no more once that server's headers count more
    {
        const std::unique_ptr<KatNode> own = young_chain(net, k, 830000);
        FullChain full(*own);
        Comparing c(net);
        KatServer m(*H, 545);
        bool quiet = true;
        std::optional<bool> at_bodies;
        m.on_headers = [&](const pb::Hash32& stop, pb::ChainHeaders& out) {
            if (quiet) silent(stop, out);
        };
        m.on_bodies = [&](const std::vector<pb::Hash32>&, pb::CarrierFrames&) {
            if (!at_bodies) at_bodies = c.j.own_leads();
        };
        c.up(m);
        const bool early = c.run(1000);
        const bool none = c.j.own_leads();
        c.j.set_own_chain(&full);
        const bool leads = c.j.own_leads();
        quiet = false;
        const bool over = c.run(kLong);
        check(!early && !none && leads && at_bodies == std::optional<bool>(false) && over && c.j.last_switch().replaced
                      && c.took(*H),
              "compare: an own chain leads while a server shows nothing, not while its headers count more" + c.str());
    }
    // the headers a server shows above the best chain's L decide nothing against a chain of the node's own, whose carriers
    // the node holds: that chain is the best one further on, or another one that counts more than the best at its L
    for (const bool same : {true, false}) {
        const std::unique_ptr<KatNode> G = young_chain(net, 5 * k, 780000),
                                       own = young_chain(net, 4 * k, same ? 780000 : 830000);
        FullChain full(*own);
        Comparing c(net);
        KatServer g(*G, 543), m(*H, 544);
        m.on_headers = silent;
        g.top = 3 * k;
        g.on_headers = [&](const pb::Hash32&, pb::ChainHeaders&) { g.top.reset(); };  // its next page: up to 5 k
        c.up(g);
        c.up(m);
        const bool early = c.run(1000);
        c.j.set_own_chain(&full);
        const bool over = c.run(kLong);
        check(!early && over && full.holds(at_pos(*G, 3 * k)) == same && c.j.last_switch().kept && !c.j.last_switch().replaced
                      && c.j.a() == &full && g.header_requests == 1,
              std::string("compare: headers above the best chain's tip replace no chain the node holds (") +
                      (same ? "the best one further on" : "another one") + ")" + c.str());
        // m's pair stays, uncompared; g's comes back where another chain stood against its old tip
        check(c.j.queue().size() == (same ? 1u : 2u),
              std::string("compare: ") + (same ? "the best chain, held by the own one, is not offered again"
                                               : "the best chain that an own chain outgrew meanwhile is offered again"));
    }
    // nobody listed: S is the servers linked when the comparison begins; a later link is not waited for
    {
        Comparing c(net);
        KatServer f(*F, 551), late(*H, 552);
        c.up(f, false);
        f.before = [&](KatServer& me) {
            if (me.header_requests == 0) c.up(late, false);
        };
        const bool over = c.run(kLong);
        check(over && c.je.ms == 0 && late.requests == 0 && c.took(*F) && c.j.last_switch().servers == 1,
              "compare: nobody listed: a link that comes while the comparison goes on is not waited for" + c.str());
    }
}

// comparevote: the comparison across a passed vote (ratchet's: window 1,000, GRACE 500, activation at 1,499), the chains
// young and a body batch longer than that position. The old side's chain, offered first, is a carrier longer: it counts more
// on its headers, and its attempt ends at the activation position with nothing fetched wrong. That end is its verdict: it is
// not asked again, and the chain with the voted rules is taken.
void comparevote() {
    JoinNet net(900);
    const pb::RatchetParams rp{1000, 500, 26000};
    const pb::Hash32 r1 = seq32(0xA1);
    pb::EpochTable T = kat_table(net);
    T.compiled.push_back(pb::CompiledEpoch{1, r1, std::nullopt});
    T.attempts.push_back(pb::Deployment{1, r1, pb::kKindVote, 0, 26000, 0});
    const std::uint64_t h_act = pb::window_h_act(rp, 0);
    ChainShape old_side, new_side;
    old_side.nonce0 = 840000;
    old_side.tweak = [](pb::ReceiptBodyV3& r, std::uint64_t) { r.side.ballot = pb::make_ballot(1, false); };
    new_side.nonce0 = 850000;
    new_side.tweak = [h_act](pb::ReceiptBodyV3& r, std::uint64_t x) {
        r.side.ballot = pb::make_ballot(1, false);
        if (x >= h_act) r.side.rules_epoch = 1;
    };
    KatNode o(net, kJ0, rp), a(net, kJ0, rp, T);
    grow(o, h_act + kBatch + 1, old_side);
    grow(a, h_act + kBatch, new_side);
    check(o.ar.rows().empty() && a.ar.rows().size() == 1 && a.ar.rows()[0].h_act == h_act,
          "comparevote: setup (one chain went past " + std::to_string(h_act) + " with the old rules, one with the new)");
    Comparing c(net);
    c.je.in.rp = rp;
    c.je.in.T = T;
    KatServer so(o, 561), sa(a, 562);
    c.up(so);
    c.up(sa);
    const bool over = c.run(kLong);
    check(over && c.je.ms == 0 && c.count(561, pb::AttemptEnd::NotServed) == 1 && c.ends.size() == 2 && c.took(a)
                  && c.j.last_switch().uncompared == 0,
          "comparevote: the end at a passed vote's hold is that server's verdict: asked once, the other chain is taken" +
                  c.str());
    // the old side alone: no chain is taken, and the caller learns where that chain stood
    Comparing d(net);
    d.je.in.rp = rp;
    d.je.in.T = T;
    KatServer s1(o, 563);
    d.up(s1);
    std::optional<pb::Joiner::Attempted> t = d.j.attempt_next();
    if (t) (void)d.j.apply(std::move(*t));
    const std::optional<pb::Joiner::VoteEnd> v = d.j.take_vote_end();
    check(!d.j.waits() && !d.j.hand_over() && d.j.a() == nullptr && v && v->at == h_act && v->h == h_pos(o.store.tip_pos())
                  && !d.j.take_vote_end(),
          "comparevote: with that server alone the comparison ends with no chain, its end at the vote handed on once");
}

// ---------------------------------------------------------------------------
// weighing: two whole chains against each other (weigh, Joiner::weigh_completed): from their first share, above their last
// common share, else rule (4). The feed: 2,400 common shares, twelve a height; then A: 80 heights of two shares, 230 of
// twelve; B: 80 of twelve, 238 of ten. B has more work above the fork, A more at the heights that both count. The
// difficulties are the retarget's own (they do not all stay at the least).
// ---------------------------------------------------------------------------
// `n` shares of difficulty d at each height lo .. hi.
pb::BoundWork flat(std::uint64_t lo, std::uint64_t hi, std::uint64_t n, std::uint64_t d, bool from_start) {
    pb::BoundWork w;
    w.from_start = from_start;
    for (std::uint64_t h = lo; h <= hi; ++h) w.add(h, n * d);
    return w;
}
bool sums(const pb::Weighed& w, pb::WeighedBy by, const pb::U128& theirs, const pb::U128& ours) {
    return w.by == by && w.theirs == theirs && w.ours == ours;
}
// Rule (4) by its text, for the sums a report must show: C's and A's work from the greater of the two lowest heights up.
std::pair<pb::U128, pb::U128> by_heights(const pb::BoundWork& c, const pb::BoundWork& a) {
    const std::uint64_t h = std::max(c.lowest().value_or(0), a.lowest().value_or(0));
    return {c.from(h), a.from(h)};
}

void weighing() {
    // two beginnings, 60 and 95 heights above the start: the older one has more work in all, the later one from its first
    // height up. Both counted from their first share: the whole sums. One of them joined: rule (4), as ever
    {
        const pb::BoundWork older = flat(60, 159, 12, 50, true), later = flat(95, 159, 12, 60, true);
        const pb::Weighed w = pb::weigh(older, hid(9), later, hid(1)), back = pb::weigh(later, hid(1), older, hid(9));
        check(sums(w, pb::WeighedBy::Start, pb::U128{60000, 0}, pb::U128{46800, 0}) && w.takes
                      && sums(back, pb::WeighedBy::Start, pb::U128{46800, 0}, pb::U128{60000, 0}) && !back.takes,
              "weighing: two chains counted from their first share: all their work decides, whichever is the candidate");
        for (const bool older_joined : {true, false}) {
            pb::BoundWork a = older, b = later;
            (older_joined ? a : b).from_start = false;
            const pb::Weighed j = pb::weigh(a, hid(9), b, hid(1));
            check(sums(j, pb::WeighedBy::Height, pb::U128{39000, 0}, pb::U128{46800, 0}) && !j.takes
                          && pb::candidate_replaces(b, hid(1), a, hid(9)),
                  "weighing: one of the two joined: the work at the heights that both count, as before");
        }
        const pb::BoundWork e1 = flat(60, 109, 12, 60, true), e2 = flat(95, 154, 12, 50, true);
        check(pb::weigh(e1, hid(2), e2, hid(3)).takes && !pb::weigh(e1, hid(4), e2, hid(3)).takes
                      && pb::weigh(e1, hid(2), e2, hid(3)).theirs == pb::weigh(e1, hid(2), e2, hid(3)).ours,
              "weighing: the same work from the first share: the lower tip id");
        pb::BoundWork none;
        none.from_start = true;
        check(!pb::weigh(none, hid(1), later, hid(9)).takes && pb::weigh(later, hid(9), none, hid(1)).takes
                      && !pb::weigh(none, hid(1), none, hid(9)).takes,
              "weighing: a chain that counts nothing replaces none and stays before none");
        check(std::string(pb::weighed_by_name(pb::WeighedBy::Start)) == "start"
                      && std::string(pb::weighed_by_name(pb::WeighedBy::Fork)) == "fork"
                      && std::string(pb::weighed_by_name(pb::WeighedBy::Height)) == "height"
                      && std::string(pb::weighed_by_name(pb::WeighedBy::None)) == "-",
              "weighing: the words of the status line");
    }
    const std::uint64_t f = 2400, La = f + 80 * 2 + 230 * 12;  // 5,320
    const std::uint64_t edge = 5736;  // the last L of B whose tree begins at the fork (x0 - 1 = f)
    JoinNet net(900);
    // the same work above the last common share, at a joined node (its count from 13 on): the lower tip id, whichever of the
    // two chains is the node's own
    {
        KatNode p(net, kJ0);
        grow(p, 10);
        KatNode q(p);
        ChainShape sp, sq;
        sp.nonce0 = 861000;
        sq.nonce0 = 871000;
        grow(p, 5, sp);
        grow(q, 5, sq);
        const bool p_low = p.store.best_tip() < q.store.best_tip();
        for (const bool at_p : {true, false}) {
            KatNode &mine = at_p ? p : q, &other = at_p ? q : p;
            FullChain full(mine);
            full.x1 = 12;
            KatServer s(other, at_p ? 605 : 606);
            JoinerEnv je(net);
            pb::Joiner j(je.in, kP53);
            j.set_own_chain(&full);
            j.offer(s.best_id(), s);
            const std::optional<pb::AttemptReport> r = j.run_next();
            const pb::SwitchReport w = j.last_switch();
            const bool lower = at_p != p_low;  // the other's tip id is the lower one
            check(r && r->end == pb::AttemptEnd::Completed && w.weighed.by == pb::WeighedBy::Fork
                          && w.weighed.theirs == w.weighed.ours && w.replaced == lower && w.kept != lower,
                  std::string("weighing: the same work above the last common share: the lower tip id ") +
                          (lower ? "is the other's, taken" : "is the node's own, kept") + (r ? ": " + rep_desc(*r) : ""));
        }
    }
    KatNode a(net, kJ0);
    grow(a, f);
    KatNode b(a);
    ChainShape sa, sb;
    sa.nonce0 = 860000;
    sa.hof = phases(f, {{80, 2}, {230, 12}});
    sb.nonce0 = 870000;
    sb.hof = phases(f, {{80, 12}, {238, 10}});
    grow(a, La - f, sa);
    grow(b, 80 * 12 + 238 * 10, sb);
    const pb::SpanBounds ba = span_of(La, sa.hof).bounds, be = span_of(edge, sb.hof).bounds, bt = span_of(edge + 1, sb.hof).bounds;
    const pb::U128 all_a = a.tree.best().cum_work, all_b = b.node(at_pos(b, edge)).cum_work;
    const auto b_joined = by_heights(counted(b, be.x1 + 1, edge), counted(a, 1, La));
    check(a.store.tip_pos() == La && b.store.tip_pos() > edge && !ba.young && ba.x0 - 1 < f && be.x0 - 1 == f && bt.x0 - 1 == f + 1
                  && at_pos(a, f) == at_pos(b, f) && at_pos(a, f + 1) != at_pos(b, f + 1)
                  && ::c2pool::xmr::native::u128_greater(all_b, all_a)
                  && ::c2pool::xmr::native::u128_greater(b_joined.second, b_joined.first)
                  && pb::candidate_replaces(counted(a, ba.x1 + 1, La), hid(9), counted(b, be.x1 + 1, edge), hid(1)),
          "weighing: setup (B has more work above the fork, A more at the heights that both count: by rule (4) alone a full "
          "node at A stays, and a joined one at B would go to A)");
    const auto tail = [](const std::optional<pb::AttemptReport>& r, const pb::Weighed& w) {
        return std::string(" (") + pb::weighed_by_name(w.by) + ", theirs " + std::to_string(w.theirs.lo) + ", ours " +
               std::to_string(w.ours.lo) + ")" + (r ? ": " + rep_desc(*r) : std::string(": no attempt"));
    };
    {
        FullChain full(a);
        KatServer s(b, 601), sa_(a, 602);
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.set_own_chain(&full);
        // one share further the candidate's tree begins above the fork: it cannot say what it counts from there, rule (4)
        s.top = edge + 1;
        j.offer(s.best_id(), s);
        const std::optional<pb::AttemptReport> r0 = j.run_next();
        const pb::SwitchReport w0 = j.last_switch();
        const auto ref = by_heights(counted(b, bt.x1 + 1, edge + 1), counted(a, 1, La));
        check(r0 && r0->end == pb::AttemptEnd::Completed && same(r0->span, bt) && w0.kept && !w0.replaced && j.a() == &full
                      && sums(w0.weighed, pb::WeighedBy::Height, ref.first, ref.second) && !w0.weighed.takes,
              "weighing: the fork one share below the candidate's tree: rule (4) as before, the full node stays" +
                      tail(r0, w0.weighed));
        // at A's node, B with its fork at the lowest share of B's tree: the work above it, the sum of a tree that holds both
        s.top = edge;
        j.offer(s.best_id(), s);
        const std::optional<pb::AttemptReport> r1 = j.run_next();
        const pb::SwitchReport w1 = j.last_switch();
        check(r1 && r1->end == pb::AttemptEnd::Completed && same(r1->span, be) && w1.replaced && !w1.kept
                      && sums(w1.weighed, pb::WeighedBy::Fork, all_b, all_a) && w1.weighed.takes && j.adopted() != nullptr
                      && j.adopted()->tip() == at_pos(b, edge),
              "weighing: a full node at A goes to B, which has more work above the last common share" + tail(r1, w1.weighed));
        if (j.adopted() == nullptr) return;
        // the node, joined at B now, is offered A: the same measure from the other side, it does not turn back
        j.offer(sa_.best_id(), sa_);
        const std::optional<pb::AttemptReport> r2 = j.run_next();
        const pb::SwitchReport w2 = j.last_switch();
        const pb::U128 above_a = pb::bound_work_minus(all_a, a.node(at_pos(a, f)).cum_work),
                       above_b = pb::bound_work_minus(all_b, a.node(at_pos(a, f)).cum_work);
        check(r2 && r2->end == pb::AttemptEnd::Completed && w2.kept && !w2.replaced
                      && sums(w2.weighed, pb::WeighedBy::Fork, above_a, above_b) && !w2.weighed.takes
                      && j.adopted()->tip() == at_pos(b, edge),
              "weighing: joined at B and offered A back, the node stays at B" + tail(r2, w2.weighed));
    }
    // a joined store at B after a restart: its tree from x0 - 1 with the sums it stored, its count from x1 + 1
    {
        KatNode kept(b);
        const bool rooted = kept.tree.reroot(f, 0).has_value();
        FullChain full(kept);
        full.x1 = be.x1;
        KatServer s(a, 603);
        JoinerEnv je(net);
        pb::Joiner j(je.in, kP53);
        j.set_own_chain(&full);
        j.offer(s.best_id(), s);
        const std::optional<pb::AttemptReport> r = j.run_next();
        const pb::SwitchReport w = j.last_switch();
        check(rooted && kept.tree.genesis().pos == f && r && r->end == pb::AttemptEnd::Completed && w.kept && !w.replaced
                      && sums(w.weighed, pb::WeighedBy::Fork, all_a, b.tree.best().cum_work) && j.a() == &full,
              "weighing: joined at B, restarted and offered A, the node stays at B" + tail(r, w.weighed));
    }
    // a node without a chain, two servers at A and one at B: its first choice goes by the work above the last common share as
    // well. The second server at A is released with the first; when B replaces A it counts less than B and is not asked again
    {
        Comparing c(net);
        KatServer s1(a, 607), s2(a, 608), s3(b, 609);
        s3.top = edge;
        c.up(s1);
        c.up(s2);
        c.up(s3);
        const bool over = c.run(kLong);
        check(over && c.count(607, pb::AttemptEnd::Completed) == 1 && c.count(608, pb::AttemptEnd::Completed) == 0
                      && c.count(609, pb::AttemptEnd::Completed) == 1 && c.j.queue().size() == 0 && c.j.adopted() != nullptr
                      && c.j.adopted()->tip() == at_pos(b, edge),
              "weighing: a new node between servers at A and at B takes B, which has more work above the last common share" +
                      c.str());
    }
    // A's server moved on meanwhile and has more work than B now: its headers above the kept tip count in the same measure,
    // and B, which has more than A had at that tip, does not replace it. Nobody holds the bodies of those headers: B is
    // offered again after the comparison
    {
        KatNode on(a);
        ChainShape more;
        more.nonce0 = 865000;
        more.hof = phases(f, {{80, 2}, {230 + 45, 12}});
        grow(on, 45 * 12, more);
        Comparing c(net);
        KatServer s1(on, 617), s3(b, 618);
        s1.top = La;
        s1.on_headers = [&](const pb::Hash32&, pb::ChainHeaders&) { s1.top.reset(); };
        s3.top = edge;
        c.up(s1);
        c.up(s3);
        const bool over = c.run(kLong);
        check(::c2pool::xmr::native::u128_greater(on.tree.best().cum_work, all_b),
              "weighing (A moves on): setup (A has more work than B at its new tip)");
        check(over && c.count(617, pb::AttemptEnd::Completed) == 1 && c.count(618, pb::AttemptEnd::Completed) == 1
                      && c.j.adopted() != nullptr && c.j.adopted()->tip() == at_pos(a, La) && c.j.queue().size() == 1,
              "weighing: B does not replace A, whose server has more work than B by now, and is offered again" + c.str());
    }
    // a chain of the node's own that it read from A's first share on while the comparison went on: the last common share is
    // in its tree, and B, the only chain compared, has more work above it. B's headers say so while its bodies come, and B
    // is taken at the end; by the heights that both count A would lead and stay
    {
        FullChain full(a);
        Comparing c(net);
        KatServer s3(b, 619);
        s3.top = edge;
        std::optional<bool> leads;
        s3.on_bodies = [&](const std::vector<pb::Hash32>&, pb::CarrierFrames&) {
            if (leads) return;
            c.j.set_own_chain(&full);
            leads = c.j.own_leads();
        };
        c.up(s3);
        const bool over = c.run(kLong);
        const pb::SwitchReport& w = c.j.last_switch();
        check(leads == std::optional<bool>(false),
              "weighing: an own chain read from A's first share does not lead while B's headers count more" + c.str());
        check(over && w.compared && w.replaced && !w.kept && sums(w.weighed, pb::WeighedBy::Fork, all_b, all_a)
                      && w.weighed.takes && c.j.adopted() != nullptr && c.j.adopted()->tip() == at_pos(b, edge),
              "weighing: at the end of the comparison B replaces an own chain read from A's first share (" +
                      std::string(pb::weighed_by_name(w.weighed.by)) + ")" + c.str());
    }
    // the best chain of a comparison changes: a server released against the old one is asked again. Rule (4) still stands
    // between a joined chain and one counted from its first share, so three chains can go round: J (A up to 4,600) counts
    // more than H, Y more than J, H more than Y. Each server ends once with a chain, and the comparison ends
    {
        const std::uint64_t Lj = 4600, climb = 54;
        const HOf high = [climb](std::uint64_t x) {
            const std::uint64_t most = pb::kRuledLaneParams.open_bins - 1, two = pb::kRuledLaneParams.fresh_max;
            const std::uint64_t top = kLaneB0 + most + two * (climb - 1);
            return x <= climb ? kLaneB0 + most + two * (x - 1) : top + 1 + pb::ceil_div(x - climb, 10);
        };
        const std::unique_ptr<KatNode> h = young_chain(net, 1200 + 103 * 4 + 90 * 10, 880000, phases(1200, {{103, 4}, {90, 10}})),
                                       y = young_chain(net, climb + 226 * 10, 890000, high);
        const pb::SpanBounds bj = span_of(Lj, sa.hof).bounds;
        const std::uint64_t Lh = h->store.tip_pos(), Ly = y->store.tip_pos();
        const pb::BoundWork wj = counted(a, bj.x1 + 1, Lj), wh = counted(*h, 1, Lh), wy = counted(*y, 1, Ly);
        check(!bj.young && pb::candidate_replaces(wj, hid(9), wh, hid(1)) && pb::candidate_replaces(wy, hid(9), wj, hid(1))
                      && pb::candidate_replaces(wh, hid(9), wy, hid(1)),
              "weighing (a ring): setup (J counts more than H, Y more than J, H more than Y)");
        Comparing c(net);
        KatServer sj(a, 611), sh(*h, 612), sy(*y, 613);
        sj.top = Lj;
        c.up(sj);
        c.up(sh);
        c.up(sy);
        const bool over = c.run(kLong);
        const std::uint64_t once = pb::ceil_div(Lh, pb::join_header_page(c.je.in));
        check(over && c.count(611, pb::AttemptEnd::Completed) == 1 && c.count(613, pb::AttemptEnd::Completed) == 1
                      && c.count(612, pb::AttemptEnd::Completed) == 1 && sh.header_requests > once && c.took(*h),
              "weighing (a ring): when the best chain changes, a server released against the old one is asked again" + c.str());
    }
}

// weighvote: the two chains are the two sides of a passed vote (comparevote's), a share of both held by both trees. Rule (4)
// stands there: the node, joined on the old side (its count from 1,301 on), parted from the new side at 1,200, before the
// activation at 1,499. The new side has more work above the fork, the old one more at the heights that both count.
void weighvote() {
    JoinNet net(900);
    const pb::RatchetParams rp{1000, 500, 26000};
    const pb::Hash32 r1 = seq32(0xA1);
    pb::EpochTable T = kat_table(net);
    T.compiled.push_back(pb::CompiledEpoch{1, r1, std::nullopt});
    T.attempts.push_back(pb::Deployment{1, r1, pb::kKindVote, 0, 26000, 0});
    const std::uint64_t h_act = pb::window_h_act(rp, 0), f = 1200, x1 = 1300;
    ChainShape both, old_side, new_side;
    both.nonce0 = 910000;
    both.tweak = [](pb::ReceiptBodyV3& r, std::uint64_t) { r.side.ballot = pb::make_ballot(1, false); };
    old_side = new_side = both;
    old_side.nonce0 = 920000;
    old_side.hof = phases(f, {{50, 2}, {19, 12}});
    new_side.nonce0 = 930000;
    new_side.hof = phases(f, {{50, 12}, {19, 10}});
    new_side.tweak = [h_act](pb::ReceiptBodyV3& r, std::uint64_t x) {
        r.side.ballot = pb::make_ballot(1, false);
        if (x >= h_act) r.side.rules_epoch = 1;
    };
    KatNode o(net, kJ0, rp), c(net, kJ0, rp, T);
    grow(o, f, both);
    for (std::uint64_t x = 1; x <= f; ++x) (void)place_direct(c, *o.bodies.get(at_pos(o, x)));
    grow(o, 50 * 2 + 19 * 12, old_side);
    grow(c, 50 * 12 + 19 * 10, new_side);
    FullChain own(o);
    own.release = &T;
    own.x1 = x1;
    const std::optional<pb::VoteSide> v = own.vote();
    const auto ref = by_heights(counted(c, 1, c.store.tip_pos()), *own.bound_work());
    check(v && v->older && v->h_act == h_act && o.store.tip_pos() > h_act && c.store.tip_pos() > h_act
                  && c.ar.rows().size() == 1 && at_pos(o, f) == at_pos(c, f) && at_pos(o, f + 1) != at_pos(c, f + 1)
                  && own.work_at(at_pos(c, f)).has_value()
                  && ::c2pool::xmr::native::u128_greater(c.tree.best().cum_work, o.tree.best().cum_work)
                  && ::c2pool::xmr::native::u128_greater(ref.second, ref.first),
          "weighvote: setup (the two sides of the vote, one share of both in both trees; all the work says the new side, the "
          "heights that both count say the old one)");
    KatServer s(c, 621);
    JoinerEnv je(net);
    je.in.rp = rp;
    je.in.T = T;
    pb::Joiner j(je.in, kP53);
    j.set_own_chain(&own);
    j.offer(s.best_id(), s);
    const std::optional<pb::AttemptReport> r = j.run_next();
    const pb::SwitchReport w = j.last_switch();
    check(r && r->end == pb::AttemptEnd::Completed && !r->common && w.kept && !w.replaced
                  && sums(w.weighed, pb::WeighedBy::Height, ref.first, ref.second) && j.a() == &own,
          "weighvote: between the two sides of a vote rule (4) decides, as before" + (r ? ": " + rep_desc(*r) : std::string()));
    // the same on headers, were the old side the best chain of a comparison
    KatServer s2(c, 622);
    pb::ServerClock clock;
    clock.headers = kFirst;
    pb::JoinAttempt att(je.in, s2, kP53, nullptr);
    const std::optional<pb::AttemptReport> l = att.headers_turn(s2.best_id(), clock, best_of(*own.bound_work(), &own));
    check(l && l->end == pb::AttemptEnd::Lesser,
          "weighvote: a list on the other side of the best chain's vote is judged by rule (4)" + turn_desc(l));
}

int main(int argc, char** argv) {
    return run_sections("v37_xmr_joiner_kat",
                        {
                                {"span", span, 173},
                                {"young", young, 194},
                                {"buckets", buckets, 60},
                                {"afterl", afterl, 23},
                                {"claims", claims, 307},
                                {"attempts", attempts, 82},
                                {"candidates", candidates, 102},
                                {"scope", scope, 101},
                                {"header", header, 47},
                                {"d1", d1, 41},
                                {"fastpool", fastpool, 22},
                                {"ratchet", ratchet, 24},
                                {"latejoin", latejoin, 125},  // an estimate from ratchet: 19,600 positions grown, 3 joins replayed
                                {"jc1", jc1, 156},  // ruling 53: V1, V5, V16
                                {"jc2", jc2, 281},  // ruling 53: V2, V2b, V3, V15
                                {"jc3", jc3, 183},  // ruling 53: V4, V6, V14
                                {"jc4", jc4, 253},  // ruling 53: V7, V8, V9, V10, V11, V12
                                {"state_positions", state_positions, 80},  // an estimate from jc4: one chain, two joins
                                {"jc5", jc5, 94},   // ruling 53: V13
                                {"jc6", jc6, 31},   // N-1 (E-86): the FC_HEADERS v0x02 frame head; N-3 (E-102): the header floor
                                {"deadspan", deadspan, 60},      // ruling 62 (E-195): a dead receipt in the span
                                {"forgedlive", forgedlive, 60},  // ruling 62 (E-195), E-73: a substituted tip, both liveness values
                                {"wcond", wcond, 10},            // W: E-78's condition at a root-evidence pair
                                {"wpre", wpre, 30},              // W over the retarget prefix; an input W cannot decide
                                {"cheap", cheap, 60},            // C38: receipts of the least difficulty end no window
                                {"claimread", claimread, 60},    // C43: a claimed bin that the window read and dropped
                                {"chainrose", chainrose, 1},     // an estimate: two young chains, two attempts
                                {"waitset", waitset, 1},         // an estimate: no chain
                                {"turns", turns, 2},             // an estimate: two young chains, some twelve turns
                                {"spanverdict", spanverdict, 115},  // an estimate: 6,805 positions grown, nine lists, a replay
                                {"compare", compare, 8},         // an estimate: some sixteen young chains, forty attempts
                                {"comparevote", comparevote, 40},  // an estimate: 3,033 positions grown, three replays
                                {"weighing", weighing, 120},     // an estimate: 14,026 positions grown, twelve replays
                                {"weighvote", weighvote, 30},    // an estimate: 3,518 positions placed, one replay
                        },
                        argc, argv);
}
