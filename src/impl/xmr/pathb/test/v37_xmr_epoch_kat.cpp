// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// v37_xmr_epoch_kat (C23; pathb_ratchet_activation.hpp): the activation machine
// at L 34,881, GRACE 120,960, TIMEOUT 941,760.
//   1  genesis epoch 0; rules_epoch != epoch_at refused; a carried receipt from
//      before H_act admitted after it; HELLO trailer only (no table); equal
//      epoch_cur + other lane rules -> LANE_RULES_MISMATCH; other epoch_cur accepted
//   2  lock-in on the node's own chain: no own attempt, no HOLD (a strike at
//      H_act); one unit below 3/4: no HOLD, no strike; the chain stays a prefix
//   3  no HOLD on a frame: rules_epoch 65535, a known epoch before H_act, an
//      epoch not locked in: STRIKE, no HOLD, jobs keep advancing
//   4  deferral cap: H_hold .. H_hold + 3,335 stored, the next dropped, no strike
//   5  lock-in at the end of the range (F1) and in an early window
//   6  act exactly at H_act; rs_step_at == rs_step(act); AR row at H_act only
//   7  epoch_at: AR == S-derived on a two-activation chain; journal depths
//      64 / 1,152 / 4,608 give one verdict (orphaned branch, header-only,
//      activation 2,100 back); (i) == (ii) at the best tip; a longer side
//      branch with a window end inside (pos(best), y); x > f + GRACE DEFERs;
//      rewind across H_act; joiner claimed below p0
//   8  fold only for carriers
//   9  HELLO diagnostics; the 59-byte descriptor preimage golden
//   10 kind 2 on regtest
//   11 ratchet-state commitment (i)-(iii); converged after an upgrade
//   12 own-attempt hold: no hold on kept levels without an own attempt for
//      epoch_cur + 1; with one as before (need 2 open or locked, its lock
//      window's activation position at or above x; N1-x need 1);
//      a later attempt in the table; ~base and kind 2 unchanged;
//      the need-2 branch matches no window stepped by rs_step
//   13 the remembered windows: the lock window among the kept and the
//      remembered ones; the hold at an activation position the chain went past
//      without activating, open or after the timeout, until the window has left
//      S; a late node activates at no later window; a node that steps from
//      genesis activates and holds as with the kept windows alone; the HELLO
//      trailer of such a state
//   14 the activation position of a passed vote that the table does not know,
//      read from S alone: none, before it and past it, of several windows the
//      earliest, until the window has left S
// ---------------------------------------------------------------------------
#include <array>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

#include "impl/xmr/pathb/pathb_hello.hpp"
#include "impl/xmr/pathb/pathb_lane_rules.hpp"
#include "impl/xmr/pathb/pathb_ratchet_activation.hpp"
#include "pathb_kat_check.hpp"
#include "pathb_ratchet_sim.hpp"

using namespace pathb_kat;
using namespace ratchet_sim;

namespace {

const pb::RatchetParams P = pb::kRuledRatchetParams;
const std::uint64_t L = P.window;
const std::uint64_t GRACE = P.grace;
const std::uint64_t NW = pb::ratchet_vote_windows(P);
// 3/4 of one window of unit carriers rounded up: 26,161 locks in, 26,160 does not.
const std::uint64_t kYesLock = (3 * L + 3) / 4;

std::string hx(const Hash32& h) { return hex(h.data(), h.size()); }

// yes on the first `n` positions of grid window k only.
std::function<bool(std::uint64_t)> yes_in(std::uint64_t k, std::uint64_t n) {
    return [k, n](std::uint64_t x) { return x / L == k && x % L < n; };
}

void genesis_and_frames() {
    const pb::EpochTable T = release({});
    const pb::RatchetState s0 = pb::genesis_ratchet_state(kG);
    check(s0.epoch_cur == 0 && s0.rules_cur == kG, "1 genesis: epoch_cur 0, rules_cur G");
    check(pb::base(s0, T) && !pb::open(P, s0, 0, T) && pb::e_impl(P, s0, 0, T).value == 0, "1 genesis: base, nothing open");
    check(pb::frame_epoch_verdict(5, 0, pb::kNoHold, 0) == pb::FrameVerdict::Judge, "1 rules_epoch == epoch_at: JUDGE");
    check(pb::frame_epoch_verdict(5, 1, pb::kNoHold, 0) == pb::FrameVerdict::Strike, "1 rules_epoch != epoch_at: STRIKE");
    // a carried receipt whose tip is before H_act keeps its epoch (0) and is judged after H_act
    const std::uint64_t h_act = 1000;
    check(pb::frame_epoch_verdict(h_act - 5, 0, pb::kNoHold, 0) == pb::FrameVerdict::Judge,
          "1 carried receipt with a tip before H_act: rules_epoch 0 JUDGE after H_act");
    check(pb::frame_epoch_verdict(h_act + 1, 0, pb::kNoHold, 1) == pb::FrameVerdict::Strike,
          "1 a tip after H_act claiming epoch 0: STRIKE");
    // HELLO: only the 68-byte trailer (epoch_cur + diagnostics), no table
    check(pb::kHelloTrailerBytes == 68, "1 HELLO trailer 68 B, no deployment table");
    const pb::PathbLaneRules a = pb::epoch0_lane_rules(pb::LaneNet::Mainnet);
    pb::PathbLaneRules b = a;
    b.r_max = 17;
    const auto ba = pb::rules_block(a), bb = pb::rules_block(b);
    const pb::LaneRulesCompare c = pb::hello_rules_compare(0, ba, 0, bb);
    check(c.verdict == pb::LaneRulesVerdict::Mismatch && c.id == 0x08
              && c.text.rfind("LANE_RULES_MISMATCH field=r_max", 0) == 0,
          "1 equal epoch_cur, other r_max: " + c.text);
    check(pb::hello_rules_compare(0, ba, 1, bb).verdict == pb::LaneRulesVerdict::Equal,
          "1 a peer at another epoch_cur is accepted, rules not compared");
}

// 2 + 5 + 6: one upgraded release (start 0) and one release without the epoch.
struct HoldRun {
    std::uint64_t h_act = 0;
    std::uint64_t n_first_hold = 0;
    std::uint64_t n_strikes = 0, u_strikes = 0;
    std::uint16_t u_epoch_after = 0;
    std::uint64_t jobs_before = 0;
    bool u_built_at_hact = false;
    bool prefix = false;
    bool ar_row_ok = false;
};

HoldRun hold_run(std::uint64_t lock_window, std::uint64_t yes_count, std::uint64_t until) {
    Sim sim(P);
    Node U("U", release({vote(P, 1, kR1, 0)}));
    Node N("N", release({}));
    sim.nodes = {&U, &N};
    HoldRun r;
    r.h_act = pb::window_h_act(P, lock_window);
    sim.run(U, std::min(until, r.h_act), yes_in(lock_window, yes_count));
    r.prefix = N.h == U.h && N.S == U.S;
    r.jobs_before = N.jobs;
    if (until > r.h_act) {
        r.u_built_at_hact = !U.held(P) && U.h == r.h_act;
        sim.run(U, until, yes_in(lock_window, yes_count));
    }
    r.n_first_hold = N.first_hold.value_or(0);
    r.n_strikes = N.strikes;
    r.u_strikes = U.strikes;
    r.u_epoch_after = U.S.epoch_cur;
    r.ar_row_ok = U.ar.rows().size() == 1 && U.ar.rows()[0] == pb::ActivationRow{1, r.h_act, kR1};
    return r;
}

void hold_from_own_chain() {
    // window 0 locks in: h_L = L - 1, H_act = L - 1 + GRACE = 155,840
    const HoldRun r = hold_run(0, kYesLock, pb::window_h_act(P, 0) + 3);
    check(r.h_act == 155840, "2 H_act = (k+1)L - 1 + GRACE = 155,840");
    check(r.prefix, "2 one position earlier the node without the epoch still builds (S equal at H_act - 1)");
    check(r.n_first_hold == 0, "2 the node without the epoch and without a descriptor has no own attempt: no HOLD (0)");
    check(r.n_strikes == 1 && r.u_strikes == 0, "2 the node with no own attempt strikes the activation carrier at H_act once; the upgraded node none");
    check(r.u_built_at_hact && r.u_epoch_after == 1 && r.ar_row_ok, "5 early window: activation at H_act, AR row (1, H_act, digest)");
    const HoldRun below = hold_run(0, kYesLock - 1, pb::window_h_act(P, 0) + 3);
    check(below.n_first_hold == 0 && below.u_epoch_after == 0 && below.n_strikes == 0,
          "2 one credited unit below 3/4: no lock-in, no HOLD, no activation");
}

void end_of_range() {
    // lock-in in window 22, one of the last 4 of 26: H_act after timeout_D
    const std::uint64_t k = NW - 4;
    const std::uint64_t h_act = pb::window_h_act(P, k);
    check(h_act > NW * L, "5 F1: H_act " + std::to_string(h_act) + " after timeout " + std::to_string(NW * L));
    const HoldRun r = hold_run(k, kYesLock, h_act + 2);
    check(r.u_built_at_hact, "5 F1: the upgraded node is LOCKED_IN at x = H_act and builds there");
    check(r.u_epoch_after == 1 && r.ar_row_ok, "5 F1: activation at H_act");
    check(r.n_first_hold == 0 && r.n_strikes == 1, "5 F1: the node without e (no own attempt) does not hold; it strikes the activation carrier once");
}

void act_predicate() {
    Sim sim(P);
    Node U("U", release({vote(P, 1, kR1, 0)}));
    sim.nodes = {&U};
    const std::uint64_t h_act = pb::window_h_act(P, 0);
    sim.run(U, h_act - 1, yes_in(0, kYesLock));
    const pb::RatchetState s_m2 = U.S;  // S_{H_act - 2}
    check(!pb::act(P, s_m2, h_act - 1, U.T).has_value(), "6 act false at H_act - 1");
    sim.run(U, h_act, yes_in(0, kYesLock));
    const pb::RatchetState s_m1 = U.S;  // S_{H_act - 1}
    check(pb::act(P, s_m1, h_act, U.T) == std::optional<Hash32>(kR1), "6 act true exactly at H_act");
    check(!pb::act(P, s_m1, h_act + 1, U.T).has_value() && !pb::act(P, s_m1, h_act - 1, U.T).has_value(),
          "6 act false off H_act on the same S");
    // level-1 window outside [S_D, timeout_D): a table whose attempt starts at 2L
    const pb::EpochTable late = release({vote(P, 1, kR1, 2 * L)});
    check(!pb::act(P, s_m1, h_act, late).has_value() && !pb::locked(P, s_m1, h_act, late),
          "6 act false for a level-1 window outside the attempt's range");
    pb::RatchetState nb = s_m1;
    nb.rules_cur = dg(0x99);
    check(!pb::act(P, nb, h_act, U.T).has_value(), "6 act false when ~base");
    // rs_step_at == rs_step(.., act(..), ..) and the AR row only at H_act
    const pb::RatchetPlacement pl{1, 1};
    bool eq = true, rows = true;
    for (std::uint64_t x : {h_act - 2, h_act - 1, h_act, h_act + 1}) {
        const pb::RatchetState& s = x <= h_act - 1 ? s_m2 : s_m1;
        const std::optional<Hash32> a = pb::act(P, s, x, U.T);
        const pb::StepAt st = pb::rs_step_at(P, s, x, std::span<const pb::RatchetPlacement>(&pl, 1), U.T);
        eq = eq && st.s == pb::rs_step(P, s, x, std::span<const pb::RatchetPlacement>(&pl, 1), a.has_value(), a.value_or(Hash32{}));
        rows = rows && st.row.has_value() == (x == h_act && &s == &s_m1);
    }
    check(eq, "6 rs_step_at equals rs_step(act(...)) on every vector");
    check(rows, "6 rs_step_at emits the AR row at H_act only");
    // h_act - 1 mutation probe: at x = H_act - 1 with S_{H_act - 2} the attempt is locked but act is false
    check(pb::locked(P, s_m2, h_act - 1, U.T), "6 LOCKED_IN before H_act");
}

void no_hold_on_frame() {
    Sim sim(P);
    Node U("U", release({vote(P, 1, kR1, 0)}));
    Node N("N", release({}));
    sim.nodes = {&U, &N};
    sim.run(U, 2 * L, yes_in(0, kYesLock));  // window 0 locked in, H_act = 155,840 not reached
    const std::uint64_t x = sim.pos;
    const std::uint64_t jobs0 = N.jobs + U.jobs;
    for (std::uint32_t forged : {65535u, 1u, 7u}) {
        for (Node* n : {&U, &N}) {
            const std::uint64_t hh = pb::h_hold(P, n->S, x, n->T);
            const pb::FrameVerdict v = pb::frame_epoch_verdict(x, forged, hh, pb::epoch_at_held(P, n->S, x, n->T));
            check(v == pb::FrameVerdict::Strike,
                  "3 " + n->name + ": forged rules_epoch " + std::to_string(forged) + " (with or without PoW) STRIKE");
            check(!n->held(P), "3 " + n->name + ": no HOLD after the forged frame");
        }
    }
    sim.run(U, 2 * L + 100, [](std::uint64_t) { return true; });
    check(N.jobs + U.jobs > jobs0 && N.strikes == 0 && U.strikes == 0, "3 template production / jobs keep advancing on every node");
}

void deferral_cap() {
    const std::uint64_t hh = 155840;
    const std::uint64_t span = pb::deferred_frame_span_default();
    check(span == 3336, "4 P-34 default = one joiner span at its minimum, N_rt + 1,176 = 3,336 positions");
    check(pb::defer_frame(hh, hh, true, span) == pb::DeferVerdict::Stored
              && pb::defer_frame(hh + 1176, hh, true, span) == pb::DeferVerdict::Stored
              && pb::defer_frame(hh + 3335, hh, true, span) == pb::DeferVerdict::Stored,
          "4 frames of H_hold .. H_hold + 3,335 stored without a verdict (H_hold + 1,176 among them)");
    check(pb::defer_frame(hh + 3336, hh, true, span) == pb::DeferVerdict::Drop, "4 the next frame beyond P-34 DROPPED");
    check(pb::defer_frame(hh + 3, hh, false, span) == pb::DeferVerdict::Drop, "4 a deferred frame failing the old header checks DROPPED");
    const std::uint64_t cap = pb::deferred_receipt_cap_default();
    check(cap == 18432 && pb::defer_receipt(cap - 1, cap, true) == pb::DeferVerdict::Stored
              && pb::defer_receipt(cap, cap, true) == pb::DeferVerdict::Drop,
          "4 deferred receipts beyond P-09 (18,432) DROPPED");
    // no strike / ban path exists for a deferred frame: the verdict under a HOLD is DEFER for every r in [epoch_at, 2^15 - 1]
    bool all_defer = true;
    for (std::uint32_t r = 0; r <= pb::kEpochMax; r += 97) all_defer = all_defer && pb::frame_epoch_verdict(hh, r, hh, 0) == pb::FrameVerdict::Defer;
    check(all_defer && pb::frame_epoch_verdict(hh, pb::kEpochMax, hh, 0) == pb::FrameVerdict::Defer
              && pb::frame_epoch_verdict(hh, pb::kEpochMax + 1, hh, 0) == pb::FrameVerdict::Strike,
          "4 DEFER guard epoch_at <= r <= 2^15 - 1; 32768 STRIKE");
    check(pb::frame_epoch_verdict(hh, 0, hh, 1) == pb::FrameVerdict::Strike, "4 DEFER guard: r below epoch_at STRIKE");
}

// 7: epoch_at
void epoch_at_chain() {
    // two activations: epoch 1 from start 0 (window 0), epoch 2 from 30 L (window 30)
    const std::uint64_t s2 = 30 * L;
    Sim sim(P);
    Node U("U", release({vote(P, 1, kR1, 0), vote(P, 2, kQ2, s2)}));
    sim.nodes = {&U};
    const std::uint64_t h1 = pb::window_h_act(P, 0), h2 = pb::window_h_act(P, 30);
    bool same = true;
    std::uint64_t checked = 0;
    while (sim.pos < h2 + 10) {
        const std::uint64_t x = sim.pos;
        const bool yes = (x / L == 0 || x / L == 30) && x % L < kYesLock;
        const std::uint16_t want = pb::epoch_at_held(P, U.S, x, U.T);
        sim.extend(U, yes ? std::nullopt : std::optional<std::uint16_t>(pb::make_ballot(U.S.epoch_cur, false)));
        same = same && U.ar.epoch_at(x) == want && want == U.S.epoch_cur;
        ++checked;
    }
    check(same && checked == h2 + 10, "7 AR epoch_at == S-derived epoch at every position of a two-activation chain");
    check(U.ar.rows().size() == 2 && U.ar.rows()[0].h_act == h1 && U.ar.rows()[1].h_act == h2 && U.S.epoch_cur == 2,
          "7 two activations recorded");
    // rewind across H_act(2) drops the row, a replay restores it
    U.J = 4608;
    Sim sim2(P);
    Node V("V", U.T, 4608);
    sim2.nodes = {&V};
    sim2.run_ballots(V, h2 + 20, [&](std::uint64_t x) -> std::optional<std::uint16_t> {
        const bool yes = (x / L == 0 || x / L == 30) && x % L < kYesLock;
        return yes ? std::nullopt : std::optional<std::uint16_t>(pb::make_ballot(V.S.epoch_cur, false));
    });
    check(sim2.rewind(h2 - 5) && V.ar.rows().size() == 1 && V.S.epoch_cur == 1, "7 a rewind across H_act drops the AR row");
    sim2.run_ballots(V, h2 + 20, [&](std::uint64_t) -> std::optional<std::uint16_t> { return std::nullopt; });
    check(V.ar.rows().size() == 2 && V.ar.rows()[1].h_act == h2 && V.S.epoch_cur == 2, "7 a replay restores the AR row");
}

void epoch_at_journal_depths() {
    // A (P-01 1,152), B (4 x 1,152), C (64): one release; activation of 1 at H_act
    const pb::EpochTable T = release({vote(P, 1, kR1, 0)});
    Sim sim(P);
    Node A("A", T, 1152), B("B", T, 4608), C("C", T, 64);
    sim.nodes = {&A, &B, &C};
    const std::uint64_t h1 = pb::window_h_act(P, 0);
    const std::uint64_t best = h1 + 2100;
    check(sim.run(A, best + 1, yes_in(0, kYesLock)), "7 chain to H_act + 2,100");
    // a carried receipt whose tip is on the best chain at H_act + 100, carried at the best tip
    const std::uint64_t t = h1 + 100, x = t + 1;
    std::vector<pb::FrameVerdict> v;
    std::vector<std::uint16_t> e;
    for (Node* n : {&A, &B, &C}) {
        const pb::EpochAt ea = pb::epoch_at(P, n->T, n->journal_state(t), n->ar, n->h - 1, n->S, t, x);
        e.push_back(ea.epoch);
        v.push_back(pb::frame_verdict(x, 1, pb::h_hold(P, n->S, n->h, n->T), ea));
    }
    check(B.journal_state(t).has_value() && !A.journal_state(t).has_value() && !C.journal_state(t).has_value(),
          "7 B holds S of the tip in its journal, A and C do not");
    check(e[0] == 1 && e[1] == 1 && e[2] == 1, "7 activation 2,100 back, tip at H_act + 100: epoch_at = 1 on A, B and C");
    check(v[0] == pb::FrameVerdict::Judge && v[1] == v[0] && v[2] == v[0], "7 one #4 verdict on A, B and C");

    // orphaned branch: X and Y fork at f; an activation inside (f, f + GRACE] on both;
    // the receipt's tip is on X 11 positions below the carrier on Y
    const std::uint64_t f = h1 - 500;
    Sim sx(P), sy(P);
    Node Ax("A", T, 1152), Bx("B", T, 4608), Cx("C", T, 64);
    sx.nodes = {&Ax, &Bx, &Cx};
    sx.run(Ax, f + 1, yes_in(0, kYesLock));
    Node Bside = Bx;  // B also follows branch X (held side branch)
    // branch X: f + 1 .. f + 1999 with other carrier works
    Sim bx(P);
    bx.pos = f + 1;
    bx.nodes = {&Bside};
    while (bx.pos < f + 2000) bx.extend(Bside, std::nullopt, 3);
    // branch Y wins: f + 1 .. f + 2010
    sy.pos = f + 1;
    sy.nodes = {&Ax, &Bx, &Cx};
    while (sy.pos < f + 2011) sy.extend(Ax);
    const std::uint64_t tX = f + 1999, xX = tX + 1;
    const pb::EpochAt ea_a = pb::epoch_at(P, T, std::nullopt, Ax.ar, Ax.h - 1, Ax.S, f, xX);
    const pb::EpochAt ea_b = pb::epoch_at(P, T, Bside.journal_state(tX), Bx.ar, Bx.h - 1, Bx.S, f, xX);
    const pb::EpochAt ea_c = pb::epoch_at(P, T, std::nullopt, Cx.ar, Cx.h - 1, Cx.S, f, xX);
    const pb::EpochAt ea_hdr = pb::epoch_at_fork_local(P, T, Bx.ar, Bx.h - 1, Bx.S, f, xX);
    check(Bside.journal_state(tX).has_value() && Bside.S.epoch_cur == 1, "7 B holds the orphaned branch with S (activation on it)");
    check(ea_a.epoch == 1 && ea_b.epoch == 1 && ea_c.epoch == 1 && ea_hdr.epoch == 1,
          "7 reorg of 2,000: a tip on the orphaned branch gets epoch 1 on A, B, C and header-only");
    // (i) == (ii) on every position of branch X that B holds
    bool agree = true;
    for (const auto& [px, s] : Bside.journal) {
        if (px < f || px + 1 > f + GRACE) continue;
        const std::uint64_t xx = px + 1;
        // (i) needs S_{px}: the journal entry at px is S_px
        const std::uint16_t i_val = pb::epoch_at_held(P, s, xx, T);
        const pb::EpochAt ii = pb::epoch_at_fork_local(P, T, Bx.ar, Bx.h - 1, Bx.S, f, xx);
        agree = agree && ii.kind == pb::EpochAtKind::Epoch && ii.epoch == i_val;
    }
    check(agree, "7 (i) == (ii) on every held position of the orphaned branch");
}

void epoch_at_branches() {
    const pb::EpochTable T = release({vote(P, 1, kR1, 0)});
    const std::uint64_t h1 = pb::window_h_act(P, 0);
    // (a) the best tip at H_act - 1: act fires at pos(best) + 1
    Sim sim(P);
    Node U("U", T, 4608);
    sim.nodes = {&U};
    sim.run(U, h1, yes_in(0, kYesLock));  // positions 0 .. H_act - 1
    const std::uint64_t pos_best = U.h - 1;
    const std::uint16_t i_val = pb::epoch_at_held(P, U.S, pos_best + 1, T);
    const pb::EpochAt ii = pb::epoch_at_fork_local(P, T, U.ar, pos_best, U.S, pos_best, pos_best + 1);
    check(pos_best + 1 == h1 && i_val == 1 && ii.epoch == 1, "7 (i) == (ii) = 1 at the best tip when act fires at pos(best) + 1");
    // (b) a longer side branch with a grid window end inside (pos(best), y)
    Sim s2(P);
    Node W("W", T, 4608);
    s2.nodes = {&W};
    const std::uint64_t pb_tip = 4 * L - 10;  // window 3; window 3 ends at 4L - 1 < y = H_act
    s2.run(W, pb_tip + 1, yes_in(0, kYesLock));
    const pb::RatchetState s_best = W.S;
    const pb::ActivationRecord ar_best = W.ar;
    const std::uint64_t f = pb_tip - 5;
    Node side = W;
    s2.nodes = {&side};
    s2.run(side, h1 + 1, [](std::uint64_t) { return true; });  // the side branch runs past y = H_act
    const std::uint64_t t = h1, x = t + 1;
    const std::uint16_t i2 = side.S.epoch_cur;  // S_t on the side branch, t = H_act
    const pb::EpochAt ii2 = pb::epoch_at_fork_local(P, T, ar_best, pb_tip, s_best, f, x);
    check(4 * L - 1 > pb_tip && 4 * L - 1 < h1, "7 a grid window end lies inside (pos(best), y)");
    check(i2 == 1 && ii2.epoch == 1, "7 a longer side branch: (ii) reads the lock-in at pos(best) + 1 and agrees with (i)");
    // (iii) x > f + GRACE: DEFER
    check(pb::epoch_at_fork_local(P, T, ar_best, pb_tip, s_best, f, f + GRACE + 1).kind == pb::EpochAtKind::Defer
              && pb::epoch_at_fork_local(P, T, ar_best, pb_tip, s_best, f, f + GRACE).kind == pb::EpochAtKind::Epoch,
          "7 x > f + GRACE DEFERs on every node (ruling 33 EP-4); x = f + GRACE judged");
    // a joiner: tips below p0 claimed; at or above p0 as a follower
    pb::ActivationRecord jar;
    jar.seed_joiner(s_best, pb_tip + 1);
    check(pb::epoch_at_fork_local(P, T, jar, pb_tip, s_best, pb_tip - 10, pb_tip - 9).kind == pb::EpochAtKind::Claimed,
          "7 joiner: a tip below p0 is claimed");
    check(pb::epoch_at_fork_local(P, T, jar, pb_tip + 1, s_best, pb_tip + 1, pb_tip + 2).kind == pb::EpochAtKind::Epoch,
          "7 joiner: a tip at p0 is judged like a follower");
    // (iii) before (i): a node that holds S on t's branch DEFERs too when x > f + GRACE
    const pb::EpochAt held_far = pb::epoch_at(P, T, side.S, ar_best, pb_tip, s_best, f, f + GRACE + 1);
    check(held_far.kind == pb::EpochAtKind::Defer
              && pb::frame_verdict(f + GRACE + 1, 7, pb::kNoHold, held_far) == pb::FrameVerdict::Defer
              && pb::frame_verdict(f + GRACE + 1, 7, 0, held_far) == pb::FrameVerdict::Defer,
          "7 x > f + GRACE: DEFER even where the node holds t's branch, whatever H_hold");
    // a joiner (adopted epoch 1) whose first reorg replaces p0 keeps its first row
    {
        Sim sj(P);
        Node V("V", T, 4608);
        sj.nodes = {&V};
        sj.run(V, h1 + 400, yes_in(0, kYesLock));
        const std::uint64_t p0 = h1 + 200;
        pb::ActivationRecord j;
        j.seed_joiner(*V.journal_state(p0 - 1), p0);
        const pb::ArRewind rw = j.rewind(p0 - 1);  // the first reorg replaces positions from p0 on
        const pb::ArRewind below = j.rewind(p0 - 2);
        check(rw == pb::ArRewind::Rewound && below == pb::ArRewind::BelowJoinerSeed && j.rows().size() == 1
                  && j.rows()[0] == pb::ActivationRow{1, p0 - 1, V.journal_state(p0 - 1)->rules_cur}
                  && j.joiner_p0() == std::optional<std::uint64_t>(p0),
              "7 a rewind below a joiner's p0 - 1 is refused and leaves its activation record unchanged");
        const pb::EpochAt ej = pb::epoch_at(P, T, std::nullopt, j, h1 + 399, V.S, p0 + 5, p0 + 6);
        check(j.rows().size() == 1 && j.joiner_p0() == std::optional<std::uint64_t>(p0) && ej.kind == pb::EpochAtKind::Epoch && ej.epoch == 1,
              "7 a joiner whose first reorg replaces p0 keeps its first row and judges a tip above p0 like a follower");
        check(pb::frame_verdict(p0 + 6, 3, pb::kNoHold, pb::EpochAt{pb::EpochAtKind::Claimed, 0}) == pb::FrameVerdict::Judge
                  && pb::frame_verdict(p0 + 6, 65535, pb::kNoHold, pb::EpochAt{pb::EpochAtKind::Claimed, 0}) == pb::FrameVerdict::Strike,
              "7 claimed: the receipt's rules_epoch is taken as claimed; 65535 still STRIKE");
    }
}

void fold_only_for_carriers() {
    // a carried receipt with a tip 2,000 behind its carrier: #4 from epoch_at, the fold is not compared
    const pb::EpochTable T = release({});
    Sim sim(P);
    Node U("U", T, 1152);
    sim.nodes = {&U};
    sim.run(U, 3000, [](std::uint64_t) { return false; });
    const pb::EpochAt e = pb::epoch_at(P, T, U.journal_state(999), U.ar, U.h - 1, U.S, 999, 1000);
    check(e.kind == pb::EpochAtKind::Epoch && e.epoch == 0
              && pb::frame_epoch_verdict(3000, 0, pb::kNoHold, e.epoch) == pb::FrameVerdict::Judge,
          "8 a carried receipt 2,000 behind its carrier (beyond the journal) admitted at #4");
    pb::RatchetState wrong = U.S;
    wrong.all += pb::RsWork(1);
    const Hash32 rr = pb::carrier_receipts_root(pb::kNoCarriedRoot, wrong);
    check(pb::check_carrier_fold(rr, pb::kNoCarriedRoot, U.S) == pb::FoldVerdict::Strike
              && pb::check_carrier_fold(pb::carrier_receipts_root(pb::kNoCarriedRoot, U.S), pb::kNoCarriedRoot, U.S)
                         == pb::FoldVerdict::Match,
          "8 a carrier with a wrong fold is STRIKE");
}

void hello_diagnostics() {
    const pb::Deployment d{1, pb::genesis_rules_digest(pb::LaneNet::Mainnet), pb::kKindVote, 30 * L, 56 * L, 0};
    const pb::DescriptorBytes b = pb::encode_descriptor(d);
    check(b.size() == 59, "9 descriptor preimage 59 B");
    // The descriptor names mainnet's epoch-0 rules: this golden moves with every change of that list's digest.
    check(hx(pb::descriptor_digest(d)) == "3ac4f76f80a98c135cac1e68255663f13fae2ca8abc0049ab046ffdfbd28cf93",
          "9 descriptor digest golden: " + hx(pb::descriptor_digest(d)));
    // The same descriptor over a digest written out here: this one moves only with the 59 bytes themselves.
    pb::Deployment fixed = d;
    fixed.rules_digest = pb::hash_from_hex("31ac3ccf21f4aa825bb1ef657fe418b9f58861c1698bbfe357649176fac54e55");
    check(hx(pb::descriptor_digest(fixed)) == "6a8afa719755c4dd46419a4ca5a511ed079a956b133a1c83e33f5a771d20b34a",
          "9 descriptor digest golden over a fixed rules digest: " + hx(pb::descriptor_digest(fixed)));
    check(pb::decode_descriptor(b) == std::optional<pb::Deployment>(d), "9 descriptor record round trip");
    pb::HelloTrailer a{0, 1, dg(1), dg(2)}, c = a;
    check(!pb::trailer_alarm(a, c), "9 equal trailers: no alarm");
    c.deploy_digest = dg(3);
    check(pb::trailer_alarm(a, c), "9 equal epoch_cur / deploy_top, other deploy_digest: local alarm");
    c = a;
    c.next_digest = dg(4);
    check(pb::trailer_alarm(a, c), "9 two different nonzero next_digest: local alarm");
    c.next_digest = Hash32{};
    check(!pb::trailer_alarm(a, c), "9 a zero next_digest: no alarm");
    c = a;
    c.deploy_top = 0;
    c.deploy_digest = Hash32{};
    check(!pb::trailer_alarm(a, c), "9 other deploy_top: no alarm");
    // the alarm is not a verdict: lane rules at equal epoch_cur still compare Equal
    const auto blk = pb::rules_block(pb::epoch0_lane_rules(pb::LaneNet::Mainnet));
    check(pb::hello_rules_compare(0, blk, 0, blk).verdict == pb::LaneRulesVerdict::Equal, "9 links kept, no STRIKE");
    // trailer values from a node: E_impl below -> deploy_top = epoch_cur, digest zero
    pb::RatchetState s = pb::genesis_ratchet_state(dg(0x55));
    const pb::HelloTrailer t = pb::hello_trailer(P, s, 10, release({vote(P, 1, kR1, 0)}));
    check(t.deploy_top == 0 && t.deploy_digest == Hash32{}, "9 below: deploy_top = epoch_cur, deploy_digest zero");
    const pb::HelloTrailer t2 = pb::hello_trailer(P, pb::genesis_ratchet_state(kG), 10, release({vote(P, 1, kR1, 0)}));
    check(t2.deploy_top == 1 && t2.deploy_digest == pb::descriptor_digest(vote(P, 1, kR1, 0))
              && t2.next_digest == t2.deploy_digest,
          "9 open attempt: deploy_top = E_impl, deploy_digest = next_digest = its descriptor digest");
}

void kind2() {
    const pb::RatchetParams R = P;  // regtest default set
    const pb::Deployment k2 = fixed2(1, kR1, 0, GRACE);
    pb::EpochTable up = release({});
    up.compiled.push_back(pb::CompiledEpoch{1, kR1, std::nullopt});
    pb::EpochTable lacks = release({});
    const std::vector<pb::Deployment> file{k2};
    check(pb::merge_configured_deployments(pb::LaneNet::Regtest, up, file).ok
              && pb::merge_configured_deployments(pb::LaneNet::Regtest, lacks, file).ok,
          "10 the configured file merges into T on regtest");
    pb::EpochTable main_t = release({});
    check(!pb::merge_configured_deployments(pb::LaneNet::Mainnet, main_t, file).ok, "10 the configured file is refused on mainnet");
    // a vote in the file is refused on every network and not taken; the file of a fixed position above still merges
    {
        bool refused = true, untouched = true;
        const std::vector<pb::Deployment> votes{vote(R, 1, kR1, 0)};
        for (const pb::LaneNet net : pb::kLaneNets) {
            pb::EpochTable t = release({});
            const pb::StartupCheck c = pb::merge_configured_deployments(net, t, votes);
            refused = refused && !c.ok;
            untouched = untouched && t.attempts.empty();
        }
        pb::EpochTable t = release({});
        const pb::StartupCheck c = pb::merge_configured_deployments(pb::LaneNet::Regtest, t, votes);
        check(refused && untouched && c.why.find("kind 2 only") != std::string::npos,
              "10 file_refuses_vote: a vote in the configured file is refused, the table takes nothing of it: " + c.why);
        check(up.attempts.size() == 1 && up.attempts[0] == k2,
              "10 file_refuses_vote: a file of a fixed position is taken as before");
    }
    check(!pb::deployment_table_valid(R, pb::LaneNet::Mainnet, up).ok && pb::deployment_table_valid(R, pb::LaneNet::Regtest, up).ok,
          "10 a table with a kind-2 descriptor: refused at start-up on mainnet, accepted on regtest");
    check(pb::implements2(up, k2) && !pb::implements2(lacks, k2), "10 implements2: compiled digest == descriptor digest");
    Sim sim(R);
    Node U("U", up), N("N", lacks);
    sim.nodes = {&U, &N};
    // labels before start / within
    check(pb::step(R, U.S, 0, U.T, *pb::own_attempt(U.T, 1)) == pb::DeploymentState::LockedIn, "10 LOCKED_IN from start");
    check(sim.run(U, GRACE + 50, [](std::uint64_t) { return false; }), "10 the upgraded node builds through fixed");
    check(U.S.epoch_cur == 1 && U.ar.rows().size() == 1 && U.ar.rows()[0].h_act == GRACE, "10 the upgraded node activates at fixed");
    check(N.first_hold == std::optional<std::uint64_t>(GRACE) && N.h == GRACE, "10 the node whose build lacks rules_of(e) holds at fixed - 1");
    check(N.strikes == 0 && N.defers == 50, "10 the held node strikes no upgraded frame at x >= fixed (all DEFERRED)");
    check(N.S.epoch_cur == 0, "10 it never activates");
    {
        const pb::RatchetState g1 = pb::genesis_ratchet_state(kG);
        check(!pb::locked(R, g1, 10, N.T) && !pb::act(R, g1, GRACE, N.T).has_value()
                  && pb::step(R, g1, 10, N.T, *pb::own_attempt(N.T, 1)) == pb::DeploymentState::Failed
                  && pb::step(R, g1, 10, U.T, *pb::own_attempt(U.T, 1)) == pb::DeploymentState::LockedIn,
              "10 implements2 gates locked / act: the lacking build is never LOCKED_IN (reads FAILED), the upgraded one is");
    }
    // a joiner of the lacking build starting after fixed adopts epoch 1 / kR1: never base, HOLDs at once, strikes nothing
    Node Nj("Nj", N.T);
    Nj.S = U.S;
    Nj.h = U.h;
    check(!pb::base(Nj.S, Nj.T) && pb::e_impl(R, Nj.S, Nj.h, Nj.T).below && Nj.held(R),
          "10 a joiner of a build lacking rules_of(e) starting after fixed HOLDs at once");
    // after fixed without the activation the kind-2 hold is gone (a node at x > fixed does not hold for it)
    pb::RatchetState g0 = pb::genesis_ratchet_state(kG);
    check(pb::h_hold(R, g0, GRACE, N.T) == GRACE && pb::h_hold(R, g0, GRACE + 1, N.T) == pb::kNoHold,
          "10 the kind-2 H_hold = fixed only while x <= fixed");
    check(pb::step(R, U.S, GRACE + 50, U.T, *pb::own_attempt(U.T, 1)) == pb::DeploymentState::Active, "10 ACTIVE");
    check(pb::step(R, N.S, GRACE + 1, N.T, *pb::own_attempt(N.T, 1)) == pb::DeploymentState::Failed,
          "10 FAILED: x > fixed without the activation");
    pb::EpochTable later = release({});
    later.compiled.push_back(pb::CompiledEpoch{1, kR1, std::nullopt});
    std::vector<pb::Deployment> f2{fixed2(1, kR1, 100, 100 + GRACE)};
    pb::merge_configured_deployments(pb::LaneNet::Regtest, later, f2);
    check(pb::step(R, pb::genesis_ratchet_state(kG), 50, later, later.attempts[0]) == pb::DeploymentState::Defined, "10 DEFINED before start");
    pb::RatchetState nb = pb::genesis_ratchet_state(dg(0x77));
    check(pb::step(R, nb, 150, later, later.attempts[0]) == pb::DeploymentState::Waiting, "10 WAITING: ~base inside start..fixed");
    // spacing: kind 2 of e then kind 1 of e + 1 starting at or before fixed(e): refused
    pb::EpochTable sp = release({fixed2(1, kR1, 0, GRACE), vote(R, 2, kQ2, 0)});
    check(!pb::deployment_table_valid(R, pb::LaneNet::Regtest, sp).ok, "10 kind 1 of e+1 starting before fixed(e) + 1 refused");
    const std::uint64_t ok_start = ((GRACE + 1 + L - 1) / L) * L;
    pb::EpochTable sp2 = release({fixed2(1, kR1, 0, GRACE), vote(R, 2, kQ2, ok_start)});
    check(pb::deployment_table_valid(R, pb::LaneNet::Regtest, sp2).ok, "10 kind 1 of e+1 at the first multiple of L after fixed(e) accepted");
    // decode a configured descriptor record
    const pb::DescriptorBytes rec = pb::encode_descriptor(k2);
    check(pb::decode_descriptor(rec) == std::optional<pb::Deployment>(k2), "10 configured record in the C-DEP field order");
}

void commitment_and_paid() {
    const pb::EpochTable Tu = release({vote(P, 1, kR1, 0)});
    const pb::EpochTable Tn = release({});
    const std::uint64_t h1 = pb::window_h_act(P, 0);
    Sim sim(P);
    sim.keep_chain = true;
    Node U("U", Tu, 4608), N("N", Tn, 4608);
    sim.nodes = {&U, &N};
    sim.run(U, L + 100, yes_in(0, kYesLock));  // past h_L = L - 1
    // (i) joiners during GRACE adopt S from the first span carrier (p0 between h_L and H_act)
    Node Ju("Ju", Tu, 4608), Jn("Jn", Tn, 4608);
    Ju.S = U.S;
    Ju.h = U.h;
    Ju.ar.seed_joiner(U.S, U.h);
    Jn.S = U.S;
    Jn.h = U.h;
    Jn.ar.seed_joiner(U.S, U.h);
    sim.nodes = {&U, &N, &Ju, &Jn};
    sim.run(U, h1 + 5, [](std::uint64_t) { return true; });
    check(Ju.S == U.S && Ju.S.epoch_cur == 1, "11(i) an upgraded joiner during GRACE activates at the follower's H_act");
    check(Jn.first_hold == std::nullopt && N.first_hold == std::nullopt && Jn.strikes == 1 && N.strikes == 1,
          "11(i) a lagging joiner and the follower with no own attempt hold nowhere; each strikes the activation carrier once");
    // a lagging joiner after H_act: adopted epoch_cur 1 above its E_impl -> HOLD at once
    Node Jlate("Jlate", Tn);
    Jlate.S = U.S;
    Jlate.h = U.h;
    check(pb::e_impl(P, Jlate.S, Jlate.h, Jlate.T).below && Jlate.held(P), "11(i) a lagging joiner whose adopted epoch_cur exceeds E_impl HOLDs at once");
    // (ii) a carrier whose receipts_root folds a different rs_root; a served S failing the fold
    pb::RatchetState other = U.S;
    other.all += pb::RsWork(1);
    check(pb::check_carrier_fold(pb::carrier_receipts_root(pb::kNoCarriedRoot, other), pb::kNoCarriedRoot, U.S) == pb::FoldVerdict::Strike,
          "11(ii) a carrier folding another rs_root is STRIKE");
    check(pb::check_carrier_fold(pb::carrier_receipts_root(pb::kNoCarriedRoot, U.S), pb::kNoCarriedRoot, other) == pb::FoldVerdict::Strike,
          "11(ii) a served S that fails the first span carrier's fold is refused");
    // (iii) two honest branches diverging across a grid window end, reorged within the journal
    sim.nodes = {&U};
    const std::uint64_t wend = 5 * L - 1;
    sim.run(U, wend - 3, [](std::uint64_t) { return false; });
    const std::uint64_t f = sim.pos - 1;
    const pb::RatchetState s_f = U.S;
    while (sim.pos < wend + 10) sim.extend(U, pb::make_ballot(2, false), 3);  // branch 1: other ballots and works across the window end
    const pb::RatchetState s_branch1 = U.S;
    check(sim.rewind(f) && U.S == s_f, "11(iii) reorg within the journal");
    sim.run(U, wend + 20, [](std::uint64_t) { return false; });  // branch 2 wins
    const std::vector<pb::RatchetState> re = sim.replay(Tu);
    bool every = re.size() == sim.pos && !(s_branch1 == U.S);
    for (const auto& [x, sx] : U.journal) every = every && re[x] == sx && pb::rs_root(re[x]) == pb::rs_root(sx);
    check(every && re.back() == U.S, "11(iii) rs_root of every carrier on the winning branch equals the value recomputed from genesis");
    // converged: the node with no own attempt (stopped at H_act by its strike) upgrades, restarts, judges the frames from
    // H_act and reaches the majority's S
    N.T = Tu;
    const std::uint64_t from = N.h;
    bool judged = true;
    for (std::uint64_t x = from; x < sim.pos; ++x)
        judged = judged && sim.judge(N, x, re[x].epoch_cur, re[x - 1], sim.chain[x]) == pb::FrameVerdict::Judge;
    check(from == h1 && judged && N.S == U.S && N.strikes == 1,
          "11 converged: after upgrade + restart the node with no attempt (one strike at H_act, no hold) judges every frame "
          "from H_act and equals the majority");
}

// 12: the own-attempt condition. With no own attempt for epoch_cur + 1 the
// kept levels set no hold; with one the hold is as before (need 2 while it is
// open or locked at x, need 1 otherwise); ~base and kind 2 unchanged.
void own_attempt_hold() {
    const pb::EpochTable none = release({});
    const pb::EpochTable T1 = release({vote(P, 1, kR1, 0)});
    const pb::RatchetState g = pb::genesis_ratchet_state(kG);
    const std::uint64_t h0 = pb::window_h_act(P, 0);
    // at x = H_act(0) the slots are windows 0 .. 3 (floor((GRACE - 1) / L) = 3)
    pb::RatchetState w0 = g;
    w0.levels = {1, 0, 0, 0};
    pb::RatchetState w0l2 = g;
    w0l2.levels = {2, 2, 2, 2};
    check(pb::h_hold(P, w0, h0, none) == pb::kNoHold && !pb::hold(P, w0, h0 - 1, none),
          "12 H3-1a: no own attempt for epoch_cur + 1: a kept level-1 window sets no H_hold at its H_act");
    check(pb::h_hold(P, w0l2, h0, none) == pb::kNoHold,
          "12 H3-1b: no own attempt: kept level-2 slots of a constructed S (no node takes one at join adoption or store "
          "load) set no H_hold either");
    // the lane runs on: 3/4 of window 0 names epoch 1, no node has an attempt
    {
        Sim sim(P);
        Node A("A", none), B("B", none);
        sim.nodes = {&A, &B};
        bool lvl1 = false;
        const bool ran = sim.run_ballots(A, h0 + L, [&](std::uint64_t x) -> std::optional<std::uint16_t> {
            if (x == L) lvl1 = A.S.levels.back() == pb::kLevelNext;
            return pb::make_ballot(x / L == 0 && x % L < kYesLock ? 1 : 0, false);
        });
        check(ran && lvl1 && A.first_hold == std::nullopt && B.first_hold == std::nullopt && A.strikes + B.strikes == 0
                  && A.h == h0 + L && B.h == A.h && A.S.epoch_cur == 0 && B.jobs == h0 + L,
              "12 H3-2: empty attempt tables: window 0 reaches level 1, no node holds, the lane runs on past H_act");
    }
    // a next attempt open or locked at x: as before (need 2)
    {
        check(pb::locked(P, w0, 4 * L, T1) && pb::h_hold(P, w0, 4 * L, T1) == pb::kNoHold,
              "12 H3-3: own attempt locked at x (need 2), its lock window's activation position at or above x: its level-1 "
              "lock window sets no H_hold");
        pb::RatchetState l2 = g;
        l2.levels = {2, 0, 0, 0};
        check(pb::locked(P, l2, 4 * L, T1) && pb::h_hold(P, l2, 4 * L, T1) == h0,
              "12 H3-3: own attempt locked at x (need 2), its lock window's activation position at or above x: a level-2 slot "
              "of a constructed S (no node takes one at join adoption or store load) sets H_hold at its H_act, as before");
        const pb::EpochTable late = release({vote(P, 1, kR1, 2 * L)});
        pb::RatchetState o1 = g;
        o1.levels = {0, 1, 0, 0};
        pb::RatchetState o2 = g;
        o2.levels = {0, 2, 0, 0};
        check(pb::open(P, o1, 4 * L, late) && !pb::locked(P, o1, 4 * L, late) && pb::h_hold(P, o1, 4 * L, late) == pb::kNoHold
                  && pb::h_hold(P, o2, 4 * L, late) == pb::window_h_act(P, 1),
              "12 H3-3: own attempt open at x (need 2), no lock window in its range: a level-1 window outside its range sets "
              "no H_hold, a level-2 slot of a constructed S (no node takes one at join adoption or store load) does, as before");
    }
    // N1-x: an own attempt neither open nor locked at x holds on kept levels as before (need 1)
    {
        // a start after H_act(0): 5 L is the first multiple of L above (k + 1) L - 1 + GRACE for k = 0 (GRACE < 4 L)
        const pb::EpochTable later = release({vote(P, 1, kR1, 5 * L)});
        check(!pb::open(P, w0, h0, later) && !pb::locked(P, w0, h0, later) && pb::h_hold(P, w0, h0, later) == h0,
              "12 H3-4: N1-x before its attempt's start: a kept level-1 window holds it at that window's H_act");
        // after the timeout without a lock-in: window N_W ([26 L, 27 L)) lies outside [0, 26 L)
        const std::uint64_t ht = pb::window_h_act(P, NW);
        check(!pb::open(P, w0, ht, T1) && !pb::locked(P, w0, ht, T1) && pb::h_hold(P, w0, ht, T1) == ht,
              "12 H3-4: N1-x after its attempt's timeout without a lock-in: a kept level-1 window holds it at that window's H_act");
    }
    // one chain, three releases at an activation
    {
        Sim sim(P);
        Node U("U", T1), X("X", release({vote(P, 1, kR1, 5 * L)})), N("N", none);
        sim.nodes = {&U, &X, &N};
        const bool ran = sim.run(U, h0 + 3, yes_in(0, kYesLock));
        check(ran && U.S.epoch_cur == 1 && U.ar.rows().size() == 1 && U.ar.rows()[0].h_act == h0,
              "12 H3-5: the node whose attempt locked in activates at H_act");
        check(X.first_hold == std::optional<std::uint64_t>(h0) && X.h == h0 && X.strikes == 0,
              "12 H3-5: N1-x (its attempt not open yet) holds at H_act - 1 on the level-1 window");
        check(N.first_hold == std::nullopt && N.strikes == 1 && N.h == h0 && N.S.epoch_cur == 0,
              "12 H3-5: the node with no attempt holds nowhere; at H_act it judges the activated carrier (rules_epoch 1, epoch_at 0): STRIKE, it stays on epoch 0");
    }
    // a table that also lists a later attempt of the epoch (the last one is the own attempt)
    {
        // 30 L: the first multiple of L at or after timeout + GRACE of the attempt at 0
        const pb::EpochTable two = release({vote(P, 1, kR1, 0), vote(P, 1, kR2, 30 * L)});
        const std::uint64_t hl = pb::window_h_act(P, NW - 1);
        pb::RatchetState s = g;
        s.levels = {1, 0, 0, 0};  // at x = H_act(25) the slots are windows 25 .. 28
        check(pb::locked(P, s, hl, T1) && pb::h_hold(P, s, hl, T1) == pb::kNoHold && pb::act(P, s, hl, T1) == std::optional<Hash32>(kR1)
                  && pb::h_hold(P, s, hl, two) == hl,
              "12 H3-6: a level-1 window ending at the timeout, at x = H_act: not passed, a table with only that attempt "
              "activates, a table that also lists a later attempt holds there");
    }
    // ~base: a hold at once, with or without an own attempt
    {
        pb::RatchetState nb = g;
        nb.rules_cur = dg(0x99);
        const std::uint64_t x4 = 4 * L;
        check(pb::h_hold(P, nb, x4, none) == x4 && pb::hold(P, nb, x4 - 1, none) && pb::h_hold(P, nb, x4, T1) == x4,
              "12 H3-7: ~base (rules_cur not the table's): H_hold = x, with or without an own attempt");
        const pb::RatchetState e1 = pb::rs_step(P, g, 0, {}, true, kR1);
        check(pb::h_hold(P, e1, x4, none) == x4, "12 H3-7: an adopted epoch_cur 1 the table does not run: H_hold = x");
    }
    // kind 2: H_hold = fixed while x <= fixed for a build without its rules
    {
        const pb::EpochTable lacks = release({fixed2(1, kR1, 0, GRACE)});
        pb::RatchetState s = g;
        s.levels = {0, 0, 0, 1};  // at x = GRACE the slots 1 .. 3 are windows 0 .. 2: window 2 kept with level 1
        check(pb::h_hold(P, g, GRACE, lacks) == GRACE && pb::h_hold(P, g, GRACE + 1, lacks) == pb::kNoHold
                  && pb::h_hold(P, s, GRACE, lacks) == GRACE,
              "12 H3-8: the kind-2 rule stays: H_hold = fixed while x <= fixed, also below a kept level-1 window's H_act");
    }
    // the need-2 branch matches no window: every carrier names epoch_cur + 2 while the own attempt is open
    {
        Sim sim(P);
        Node U("U", T1), N("N", none);
        sim.nodes = {&U, &N};
        bool below2 = true;
        const bool ran = sim.run_ballots(U, 5 * L, [&](std::uint64_t x) -> std::optional<std::uint16_t> {
            const pb::KeptWindows kw = pb::kept_windows(P, U.S, x);
            for (std::size_t i = 0; i < kw.n; ++i) below2 = below2 && kw.w[i].level < pb::kLevelNextButOne;
            below2 = below2 && pb::h_hold(P, U.S, x, U.T) == pb::kNoHold;
            return pb::make_ballot(2, false);
        });
        check(ran && below2 && U.first_hold == std::nullopt && N.first_hold == std::nullopt && U.strikes + N.strikes == 0,
              "12 H3-9: every carrier names epoch_cur + 2 while the own attempt is open: no kept window stepped by rs_step reaches level 2, h_hold's need-2 branch matches none, no hold");
    }
}

// S at x with level 1 at the grid windows ks: levels[i] is window floor(x / L) - 4 + i, remembered[j] is window
// floor(x / L) - 30 + j.
pb::RatchetState with_windows(const pb::RatchetParams& p, std::uint64_t x, const std::vector<std::uint64_t>& ks) {
    pb::RatchetState s = pb::genesis_ratchet_state(kG);
    for (std::uint64_t k : ks) {
        const std::uint64_t back = x / p.window - k;  // 1: the newest completed window
        if (back <= s.levels.size())
            s.levels[s.levels.size() - back] = pb::kLevelNext;
        else
            s.remembered[s.levels.size() + s.remembered.size() - back] = pb::kLevelNext;
    }
    return s;
}

// The activation position of the earliest level-1 window of the own range among the kept windows alone, and the hold
// that reads the kept windows alone (base holds): the reference for a node that steps the chain from genesis.
std::optional<std::uint64_t> kept_only_h_act(const pb::RatchetParams& p, const pb::RatchetState& s, std::uint64_t x,
                                             const pb::EpochTable& T) {
    const pb::Deployment* d = pb::next_attempt(s, T);
    if (d == nullptr || d->kind != pb::kKindVote) return std::nullopt;
    const pb::KeptWindows kw = pb::kept_windows(p, s, x);
    for (std::size_t i = 0; i < kw.n; ++i)
        if (kw.w[i].level >= pb::kLevelNext && pb::window_in_range(p, *d, kw.w[i].k)) return pb::window_h_act(p, kw.w[i].k);
    return std::nullopt;
}
std::uint64_t kept_only_hold(const pb::RatchetParams& p, const pb::RatchetState& s, std::uint64_t x, const pb::EpochTable& T) {
    if (pb::next_attempt(s, T) == nullptr) return pb::kNoHold;
    const std::optional<std::uint64_t> y = kept_only_h_act(p, s, x, T);
    const std::uint8_t need = pb::open(p, s, x, T) || (y && x <= *y) ? pb::kLevelNextButOne : pb::kLevelNext;
    std::uint64_t h = pb::kNoHold;
    const pb::KeptWindows kw = pb::kept_windows(p, s, x);
    for (std::size_t i = 0; i < kw.n; ++i)
        if (kw.w[i].level >= need) h = std::min(h, pb::window_h_act(p, kw.w[i].k));
    return h;
}

// 13: the remembered windows, the passed activation position.
void passed_position() {
    const pb::EpochTable none = release({});
    const pb::EpochTable T1 = release({vote(P, 1, kR1, 0)});
    const std::uint64_t h0 = pb::window_h_act(P, 0);
    // the lock window among the remembered and the kept windows
    {
        // at x = H_act(6) = 10 L + 16,316 the kept windows are 6 .. 9, window 5 is the newest remembered one
        const std::uint64_t x = pb::window_h_act(P, 6);
        const pb::RatchetState both = with_windows(P, x, {5, 6}), later = with_windows(P, x, {6});
        check(both.remembered.back() == pb::kLevelNext && both.levels.front() == pb::kLevelNext
                  && !pb::locked(P, both, x, T1) && !pb::act(P, both, x, T1)
                  && pb::h_act(P, both, x, T1) == std::optional<std::uint64_t>(pb::window_h_act(P, 5)),
              "13 lock_remembered: the earliest level-1 window of the range is remembered, a later one is kept with its "
              "activation position at x: the lock window is the remembered one, not locked, no activation at x");
        check(pb::locked(P, later, x, T1) && pb::act(P, later, x, T1) == std::optional<Hash32>(kR1)
                  && pb::h_act(P, later, x, T1) == std::optional<std::uint64_t>(x),
              "13 lock_remembered: without the remembered level-1 window the kept one activates at x");
        // a range from 8 L: at 14 L the kept windows are 10 .. 13, windows 7 and 8 are remembered
        const pb::EpochTable from8 = release({vote(P, 1, kR1, 8 * L)});
        const std::uint64_t y = 14 * L;
        const pb::RatchetState w7 = with_windows(P, y, {7}), w8 = with_windows(P, y, {7, 8});
        check(pb::open(P, w7, y, from8) && !pb::h_act(P, w7, y, from8) && pb::h_hold(P, w7, y, from8) == pb::kNoHold
                  && pb::h_act(P, w8, y, from8) == std::optional<std::uint64_t>(pb::window_h_act(P, 8)),
              "13 lock_outside_range: a remembered level-1 window before the own range is no lock window and sets no hold; "
              "the first window of the range is");
    }
    // the hold at a passed activation position
    {
        const pb::RatchetState k = with_windows(P, h0 + 1, {0}), r = with_windows(P, 5 * L, {0});
        check(pb::open(P, k, h0 + 1, T1) && k.levels.front() == pb::kLevelNext && pb::h_hold(P, k, h0 + 1, T1) == h0
                  && pb::hold(P, k, h0, T1) && pb::open(P, r, 5 * L, T1) && r.remembered.back() == pb::kLevelNext
                  && pb::h_hold(P, r, 5 * L, T1) == h0 && pb::hold(P, r, 5 * L - 1, T1),
              "13 hold_open_passed: the own attempt open at x, its lock window's activation position below x: H_hold is "
              "that position, the window kept (one position after it) or remembered (at 5 L)");
        check(pb::h_hold(P, with_windows(P, h0, {0}), h0, T1) == pb::kNoHold && !pb::hold(P, with_windows(P, h0, {0}), h0 - 1, T1),
              "13 hold_open_passed: at x = H_act the position is not passed: no hold, the node activates there");
        const pb::RatchetState t = with_windows(P, 27 * L, {20});
        check(!pb::open(P, t, 27 * L, T1) && !pb::locked(P, t, 27 * L, T1) && t.levels == std::array<std::uint8_t, 4>{}
                  && pb::h_hold(P, t, 27 * L, T1) == pb::window_h_act(P, 20) && pb::hold(P, t, 27 * L - 1, T1),
              "13 hold_after_timeout_remembered: after the timeout with the lock window remembered and no kept level-1 "
              "window: H_hold is its activation position");
        // window 25, the range's last, is the oldest remembered one up to x = 56 L - 1 and leaves S there
        const std::uint64_t e = 56 * L;
        const pb::RatchetState s1 = with_windows(P, e - 1, {25});
        const pb::RatchetState s2 = pb::rs_step(P, s1, e - 1, {});
        check(s1.remembered.front() == pb::kLevelNext && pb::h_hold(P, s1, e - 1, T1) == pb::window_h_act(P, 25)
                  && pb::h_hold(P, s2, e, T1) == pb::kNoHold && !pb::hold(P, s2, e - 1, T1)
                  && pb::frame_epoch_verdict(e, 0, pb::h_hold(P, s2, e, T1), pb::epoch_at_held(P, s2, e, T1)) == pb::FrameVerdict::Judge,
              "13 hold_ends: at x = (k + 31) L, k the range's last level-1 window, no hold: the node builds and judges a "
              "carrier of the epoch before the attempt");
        // a deferred frame, never a strike, at and above the hold
        const std::uint16_t ea = pb::epoch_at_held(P, r, 5 * L, T1);
        check(ea == 0 && pb::frame_epoch_verdict(5 * L, 0, h0, ea) == pb::FrameVerdict::Defer
                  && pb::frame_epoch_verdict(5 * L, 1, h0, ea) == pb::FrameVerdict::Defer,
              "13 hold_unchanged_elsewhere: a frame above a passed-position hold is deferred, of either epoch, never struck");
    }
    // no own attempt, no level-1 window in the range, a window before the range: as with the kept windows alone
    {
        std::vector<std::uint64_t> all30;
        for (std::uint64_t k = 10; k < 40; ++k) all30.push_back(k);
        const pb::RatchetState full = with_windows(P, 40 * L, all30), zero = with_windows(P, 27 * L, {});
        const pb::EpochTable far = release({vote(P, 1, kR1, 12 * L)});
        const std::uint64_t x = 8 * L + 10;  // the kept windows are 4 .. 7
        const pb::RatchetState a = with_windows(P, x, {0, 1, 5}), b = with_windows(P, x, {5});
        check(full.levels.front() == pb::kLevelNext && full.remembered.front() == pb::kLevelNext
                  && pb::h_hold(P, full, 40 * L, none) == pb::kNoHold && pb::h_hold(P, zero, 27 * L, T1) == pb::kNoHold
                  && pb::h_hold(P, zero, 4 * L, T1) == pb::kNoHold,
              "13 hold_unchanged_elsewhere: no own attempt: 30 level-1 windows set no hold; a range without a level-1 "
              "window: no hold, open or after the timeout");
        check(pb::h_hold(P, a, x, far) == pb::window_h_act(P, 5) && pb::h_hold(P, b, x, far) == pb::window_h_act(P, 5),
              "13 hold_unchanged_elsewhere: before the attempt's start the kept level-1 window sets the hold (need 1), "
              "remembered windows before the range set none");
    }
    // chains at L 5, GRACE 20, TIMEOUT 130 (W_R 4, N_W 26)
    const pb::RatchetParams Q{5, 20, 130};
    const pb::EpochTable Tq = release({vote(Q, 1, kR1, 0)});
    const std::uint64_t hq = pb::window_h_act(Q, 0);  // 24
    // a chain of a release without the attempt goes past the activation position of window 0; a node of the release
    // with the attempt comes at every later position and takes the chain's S there
    {
        Sim sim(Q);
        Node O("O", none), F("F", Tq);
        const std::uint64_t gone = 31 * Q.window;  // the first x whose S holds no level of window 0
        bool held = true, deferred = true, builds = true;
        while (sim.pos < gone + 4 * Q.window) {
            const std::uint64_t x = sim.pos;
            Node N("N", Tq);
            N.S = O.S;
            N.h = x;
            const std::uint64_t hh = N.hold_at(Q);
            sim.nodes = {&O, &F, &N};
            const Verdicts v = sim.extend(O, pb::make_ballot(x < Q.window ? 1 : 0, false));
            if (x > hq && x < gone) {
                held = held && hh == hq;
                deferred = deferred && v.v[2] == pb::FrameVerdict::Defer && N.strikes == 0 && N.ar.rows().empty();
            }
            if (x >= gone) builds = builds && hh == pb::kNoHold && v.v[2] == pb::FrameVerdict::Judge && N.S == O.S;
        }
        check(O.strikes == 0 && O.first_hold == std::nullopt && O.h == gone + 4 * Q.window,
              "13 late node, the old chain: the nodes without the attempt run on past the activation position");
        check(F.h == hq && F.strikes == 1 && F.first_hold == std::nullopt && F.S.epoch_cur == 0,
              "13 late node: a node of the release that stepped the chain from genesis strikes the carrier at the activation position");
        check(held && deferred,
              "13 late node: at every position past the activation position, while S shows window 0, a node that takes the "
              "chain's S holds at that position: the next carrier is deferred, never struck, nothing activates");
        check(builds, "13 hold_ends: from x = 31 L on S shows window 0 no more: the node judges the chain's carriers, no strike");
    }
    // the two sides of that vote: the table a chain is read with, its side, and which other epoch is the other side's
    {
        Sim so(Q), sn(Q);
        Node O("O", none), U("U", Tq);
        so.nodes = {&O};
        sn.nodes = {&U};
        const std::uint64_t gone = 31 * Q.window;
        bool table = true, side = true, old_side = true;
        while (so.pos <= gone + Q.window) {
            const std::uint64_t x = so.pos;  // O.S is the state at x - 1
            const bool passed = x > hq && x < gone;
            const pb::EpochTable t = pb::table_of_chain(Q, O.S, x, Tq);
            table = table && t.attempts.size() == (passed ? 0u : 1u) && t.compiled.size() == Tq.compiled.size();
            const std::optional<pb::VoteSide> v = pb::vote_side(Q, O.S, x - 1, O.ar, Tq);
            side = side && v.has_value() == passed && (!passed || (v->h_act == hq && v->epoch == 0 && v->older));
            // from the activation position on, while S shows the window: the epoch after, and no other number
            old_side = old_side && pb::other_side_of_vote(Q, O.S, x, 1, 0, Tq) == (x >= hq && x < gone)
                       && !pb::other_side_of_vote(Q, O.S, x, 0, 0, Tq) && !pb::other_side_of_vote(Q, O.S, x, 2, 0, Tq);
            (void)so.extend(O, pb::make_ballot(x < Q.window ? 1 : 0, false));
        }
        check(table, "13 table_of_chain: past the activation position, while S shows the window, the older table (its attempt "
                     "left out, the compiled rules kept); before and after it the full one");
        check(side, "13 vote_side: the old chain holds position 24 with epoch 0 exactly as long");
        bool new_side = true, named = true, asked = true;
        pb::EpochTable at_height = Tq;  // the same rules at a fixed position, the vote's activation position
        at_height.attempts[0].kind = pb::kKindFixed;
        at_height.attempts[0].fixed = hq;
        while (sn.pos <= hq + 2 * Q.window) {
            const std::uint64_t x = sn.pos;
            const std::uint16_t e = pb::epoch_at_held(Q, U.S, x, Tq);
            new_side = new_side && e == (x >= hq ? 1 : 0)
                       && pb::other_side_of_vote(Q, U.S, x, 0, e, Tq) == (x >= hq) && !pb::other_side_of_vote(Q, U.S, x, 2, e, Tq);
            const std::optional<pb::VoteSide> v = pb::vote_side(Q, U.S, x - 1, U.ar, Tq);
            named = named && v.has_value() == (x > hq) && (!v || (v->h_act == hq && v->epoch == 1 && !v->older));
            asked = asked && pb::vote_acts(Q, U.S, x, Tq) == (x == hq)
                    && (x != hq || (pb::act(Q, U.S, x, at_height).has_value() && !pb::vote_acts(Q, U.S, x, at_height)));
            (void)sn.extend(U, pb::make_ballot(x < Q.window || x >= hq ? 1 : 0, false));
        }
        check(asked, "13 vote_acts: the question before a job is asked at a vote's activation position alone; rules that come at "
                     "a fixed position are taken without it");
        check(U.ar.rows().size() == 1 && old_side && new_side && named,
              "13 other_epoch_deferred: at the activation position and above, the other side's epoch is the other one of the "
              "two the vote names, on both chains; below it, and for any other number, it is none");
        pb::EpochTable fixed = Tq;
        fixed.attempts[0].kind = pb::kKindFixed;
        check(!pb::other_side_of_vote(Q, U.S, sn.pos, 0, 1, fixed) && !pb::vote_side(Q, U.S, sn.pos - 1, U.ar, fixed),
              "13 other_epoch_deferred: an epoch that a fixed position brought has no other side");
        const pb::EpochTable twice = release({vote(Q, 1, kR1, 0), vote(Q, 2, kQ2, 150)});
        pb::RatchetState second = U.S;  // a chain that took the second vote's rules as well
        second.epoch_cur = 2;
        const std::uint64_t h2 = pb::window_h_act(Q, twice.attempts[1].start / Q.window);
        check(pb::other_side_of_vote(Q, second, h2, 1, 2, twice) && !pb::other_side_of_vote(Q, second, h2, 0, 2, twice),
              "13 other_epoch_deferred: at the second vote's position the epoch before it is the other side's, a number two "
              "below is none");
    }
    // two level-1 windows: a node that comes after the first one's activation position and before the second one's
    {
        Sim sim(Q);
        Node O("O", none);
        sim.nodes = {&O};
        const std::uint64_t h6 = pb::window_h_act(Q, 6);  // 54
        bool one = true, kept_activates = false;
        while (sim.pos <= h6 + 1) {
            const std::uint64_t x = sim.pos;
            if (x >= 7 * Q.window) {  // both windows complete
                one = one && pb::h_act(Q, O.S, x, Tq) == std::optional<std::uint64_t>(hq) && !pb::act(Q, O.S, x, Tq)
                      && pb::h_hold(Q, O.S, x, Tq) == hq;
                pb::RatchetState forgot = O.S;
                forgot.remembered = {};
                if (x == h6) kept_activates = pb::act(Q, forgot, x, Tq) == std::optional<Hash32>(kR1);
            }
            sim.extend(O, pb::make_ballot(x / Q.window == 0 || x / Q.window == 6 ? 1 : 0, false));
        }
        check(one && kept_activates,
              "13 late_join_no_late_activation: windows 0 and 6 at level 1, a node that comes between their activation "
              "positions: the hold is at window 0's, nothing activates at window 6's (an S without the remembered "
              "levels would activate there)");
    }
    // a node that steps from genesis: the same activations, levels and holds as with the kept windows alone
    {
        // 150 = the first multiple of L at or after timeout + GRACE of the attempt at 0
        const pb::EpochTable two = release({vote(Q, 1, kR1, 0), vote(Q, 2, kQ2, 150)});
        Rng rng(43);
        bool same = pb::deployment_table_valid(Q, pb::LaneNet::Regtest, two).ok;
        std::uint64_t acts = 0, holds = 0;
        for (std::uint64_t c = 0; c < 240 && same; ++c) {
            pb::RatchetState s = pb::genesis_ratchet_state(kG), o = s;
            bool yes = false;
            for (std::uint64_t x = 0; x < 300; ++x) {
                const std::uint64_t hh = pb::h_hold(Q, s, x, two);
                const std::optional<Hash32> a = pb::act(Q, s, x, two);
                const std::optional<std::uint64_t> y = kept_only_h_act(Q, o, x, two);
                const bool ao = y && x == *y;
                same = same && s == o && pb::base(o, two) && hh == kept_only_hold(Q, o, x, two) && a.has_value() == ao;
                if (!same) break;
                if (hh <= x) {
                    ++holds;
                    break;
                }
                // a window of yes ballots (every one, 1 in 4 or 1 in 16 by the chain), 4 of its 5 positions at least;
                // one chain in 8 also names the next epoch outside its attempt's range
                if (x % Q.window == 0) yes = rng.below(c % 3 == 0 ? 1 : c % 3 == 1 ? 4 : 16) == 0;
                const bool name = yes && (pb::open(Q, s, x, two) || c % 8 == 0) && (x % Q.window != 2 || rng.below(2) == 0);
                const pb::RatchetPlacement pl{1, pb::make_ballot(static_cast<std::uint16_t>(s.epoch_cur + (name ? 1 : 0)), false)};
                const std::span<const pb::RatchetPlacement> placed(&pl, 1);
                const Hash32 digest = ao ? pb::next_attempt(o, two)->rules_digest : Hash32{};
                const pb::StepAt st = pb::rs_step_at(Q, s, x, placed, two);
                same = same && st.row.has_value() == ao && (!st.row || (st.row->h_act == x && st.row->rules_digest == digest));
                if (st.row) ++acts;
                s = st.s;
                o = pb::rs_step(Q, o, x, placed, ao, digest);
            }
        }
        check(same && acts > 0 && holds > 0,
              "13 follower_same: 240 chains stepped from genesis: at every position the activation, its AR row, the state "
              "and the hold are those of the kept windows alone");
    }
    // the HELLO trailer of an S past the timeout with the earliest level-1 window remembered, a later one kept
    {
        // at x = 29 L the kept windows are 25 .. 28 and window 24 is the newest remembered one; the activation position
        // of 24 is below x, the one of 25 above it
        const std::uint64_t x = 29 * L;
        const pb::RatchetState with = with_windows(P, x, {24, 25}), without = with_windows(P, x, {25});
        const pb::HelloTrailer tw = pb::hello_trailer(P, with, x, T1), to = pb::hello_trailer(P, without, x, T1);
        const Hash32 dd = pb::descriptor_digest(vote(P, 1, kR1, 0));
        check(pb::window_h_act(P, 24) < x && x <= pb::window_h_act(P, 25) && tw.epoch_cur == 0 && tw.deploy_top == 0
                  && tw.deploy_digest == Hash32{} && tw.next_digest == Hash32{},
              "13 hello_passed_window: the lock window passed: deploy_top = epoch_cur, deploy_digest and next_digest zero");
        check(to.epoch_cur == 0 && to.deploy_top == 1 && to.deploy_digest == dd && to.next_digest == dd,
              "13 hello_passed_window: without the remembered level: deploy_top = epoch_cur + 1, the attempt's digests");
        pb::PathbHello ours;
        ours.node_nonce = 1;
        ours.tail.rules = pb::rules_block(pb::epoch0_lane_rules(pb::LaneNet::Mainnet));
        ours.trailer = pb::hello_trailer(P, with, x, none);
        bool accepted = true;
        for (const pb::HelloTrailer& t : {tw, to}) {
            pb::PathbHello theirs = ours;
            theirs.node_nonce = 2;
            theirs.trailer = t;
            const pb::HelloCheck hc = pb::pathb_hello_check(ours, theirs, std::nullopt, 0, pb::kRuledLaneParams.open_bins);
            accepted = accepted && hc.verdict == pb::HelloVerdict::Accept && hc.strike == 0 && !hc.trailer_alarm && !hc.other_epoch;
        }
        check(accepted, "13 hello_passed_window: a peer's HELLO check accepts either trailer, strike 0, no trailer alarm");
    }
}

// 14: the activation position of a passed vote that a table does not know (unknown_vote_at).
void unknown_vote() {
    const pb::EpochTable none = release({});
    const pb::EpochTable T1 = release({vote(P, 1, kR1, 0)});
    const std::uint64_t h0 = pb::window_h_act(P, 0);
    const auto at = [&](const std::vector<std::uint64_t>& ks, std::uint64_t x, const pb::EpochTable& T) {
        return pb::unknown_vote_at(P, with_windows(P, x, ks), x, T);
    };
    {  // a chain whose window 0 passes: a program without an attempt, by its own count at each position; one that has it
        Sim sim(P);
        Node A("A", none), U("U", T1);
        sim.nodes = {&A};
        std::uint64_t first = 0, wrong = 0;
        const bool ran = sim.run_ballots(A, h0 + L, [&](std::uint64_t x) -> std::optional<std::uint16_t> {
            const std::optional<std::uint64_t> y = pb::unknown_vote_at(P, A.S, x, A.T);
            if (y && first == 0) first = x;
            if (y != (x >= L ? std::optional<std::uint64_t>(h0) : std::nullopt) || pb::unknown_vote_at(P, A.S, x, U.T)) ++wrong;
            return pb::make_ballot(x / L == 0 && x % L < kYesLock ? 1 : 0, false);
        });
        check(ran && first == L && wrong == 0,
              "14 U1: a program without an attempt has the activation position from the first position after the window on, "
              "before it and past it; one with the attempt has none (first at " + std::to_string(first) + ")");
    }
    check(!at({}, 3 * L, none) && !at({}, 40 * L, none), "14 U2: no window passed: none");
    check(at({2, 3, 4}, 5 * L, none) == std::optional<std::uint64_t>(pb::window_h_act(P, 2)),
          "14 U3: of several passed windows the earliest counts");
    check(at({0}, 31 * L - 1, none) == std::optional<std::uint64_t>(h0),
          "14 U4: as long as the state remembers the window, 30 windows on");
    // an attempt whose range does not hold the window: another program's vote
    const pb::EpochTable later = release({vote(P, 1, kR1, 5 * L)});
    check(at({0}, 5 * L, later) == std::optional<std::uint64_t>(h0) && !at({5}, 6 * L, later),
          "14 U5: an attempt that starts after the window does not know this vote; one that holds the window does");
    check(!at({0}, 4 * L, release({fixed2(1, kR1, 0, GRACE)})), "14 U6: a table with a fixed position for the epoch: none");
    // a release that proposes the epoch again lists the earlier attempt too (windows 0 to 25; its own from 30 on)
    const pb::EpochTable again = release({vote(P, 1, kR1, 0), vote(P, 1, kR1, 30 * L)});
    check(at({0}, h0, again) == std::optional<std::uint64_t>(h0) && !at({0}, h0 + 1, again) && !at({0}, 29 * L, again)
                  && at({24, 27}, 32 * L, again) == std::optional<std::uint64_t>(pb::window_h_act(P, 27)),
          "14 U7: a window of an earlier attempt that the table lists is an unknown vote up to its position and none past it; "
          "one between the two attempts is one");
    check(!at({24, 27}, 29 * L, T1),
          "14 U8: a program whose own attempt passed has none, whatever passes after the attempt's last window");
}

}  // namespace

int main() {
    genesis_and_frames();
    hold_from_own_chain();
    end_of_range();
    act_predicate();
    no_hold_on_frame();
    deferral_cap();
    epoch_at_chain();
    epoch_at_journal_depths();
    epoch_at_branches();
    fold_only_for_carriers();
    hello_diagnostics();
    kind2();
    commitment_and_paid();
    own_attempt_hold();
    passed_position();
    unknown_vote();
    return finish("v37_xmr_epoch_kat");
}
