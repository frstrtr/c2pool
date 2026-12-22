// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_serve_decision.hpp
// The serve loop's decisions of one pass (pure: no clock, no node state, no
// pending-set input):
//   serve_due           the due decision, before the template step: an attempt
//                       (make_template), a check (the list tick on the held
//                       template) or none, at most one; the refresh clock is
//                       reset on an attempt or a check. Attempt: the best tip
//                       moved, the Monero tip moved, the source's prev_id moved,
//                       no state yet, the last pass dropped its template, or
//                       (the source's epoch moved or no template held) with the
//                       refresh throttle passed. Check: no attempt, the
//                       throttle passed and a template held.
//   serve_tick_subject  the tick decision: whether the list tick runs this
//                       pass and on which template: the one made this pass
//                       (make_template returned Ok on an attempt), or the held
//                       one (an attempt whose make_template returned
//                       NoTemplate, or a check, with a template held). Never on
//                       a pass that is neither, never after the template step
//                       cleared the job source.
//   serve_tick_action   the tick decision: the outcome of the tick's node-lock
//                       hold. The subject's tip is not the best tip: the list
//                       voided, and a template made this pass dropped (the next
//                       pass attempts). Else the made template set with the
//                       tick's list, or the held one re-issued when the list
//                       changed (nothing when it did not).
//   lane_fresh_preview  the lane gate's `fresh` this pass, before the gate runs
//   lane_gate_preview   (apply_lane_gate, xmr_lane_resume_fresh.hpp):
//                       closed = suspended || (listener gate closed && !fresh),
//                       fresh evaluated only when !suspended && listener gate
//                       closed. fresh: make_template ran this pass and returned
//                       Ok, and its tip is the view's best tip; make_template
//                       did not run this pass or returned NoTemplate, and the
//                       held template (read after the template step) is on the
//                       view's best tip; false on a status that cleared the job
//                       source.
//   serve_rest          the rest between this pass and the next: --poll-ms, or
//                       less while the Monero follower catches up. A move of the
//                       best tip ends it (pathb_serve_wake.hpp), never before
//                       its least.
//   poll_pace_warning   the line for an owner's --poll-ms under that least: it
//                       is the whole rest then.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <cstdint>
#include <string>
#include <utility>

namespace c2pool::xmr::pathb {

// ---- the due decision ----
struct ServeDueIn {
    bool best_moved = false;   // the view's best tip is not the last pass's (or no state yet)
    bool tip_moved = false;    // the Monero tip moved (a follower event)
    bool prev_moved = false;   // the source's epoch moved with a new prev_id
    bool have_state = false;   // a pass ran before
    bool epoch_moved = false;  // the source's epoch moved (height, prev_id, backlog)
    bool held = false;         // the job source holds a template
    bool thr = false;          // the refresh throttle passed: now >= last refresh + refresh_every_s
    bool redo = false;         // the last pass dropped the template it made
};

enum class ServeDue : std::uint8_t { None, Attempt, Check };

struct ServeDueOut {
    ServeDue due = ServeDue::None;
    bool reset_clock = false;
};

constexpr ServeDueOut serve_due(const ServeDueIn& in) {
    const bool attempt = in.best_moved || in.tip_moved || in.prev_moved || !in.have_state || in.redo ||
                         ((in.epoch_moved || !in.held) && in.thr);
    const bool check = !attempt && in.thr && in.held;
    return ServeDueOut{attempt ? ServeDue::Attempt : check ? ServeDue::Check : ServeDue::None, attempt || check};
}

// ---- the rest between two passes ----
inline constexpr std::uint32_t kServeRestLeastMs = 50;    // the least --poll-ms
inline constexpr std::uint32_t kServeRestFollowMs = 200;  // the least rest that a new share ends; at most this while the
                                                          // Monero follower catches up

// A share is a carrier only on a job of the best tip (PathbNode::on_own_share), and only a pass makes a job on a new one:
// until then this node's miners work for receipts, of which a carrier takes only a few along. So a new best tip ends the
// rest. Its least bounds the passes of a node that is given many carriers at once: they end one rest together. And it
// bounds the new shares that a node with much of the pool's hashrate makes: one a rest, which by itself is no more than a
// peer's frame meter refills (relay_frame_meter_default; what the node passes on takes from it too). What goes faster is
// dropped there, and a young pool splits.
struct ServeRest {
    std::uint32_t least_ms = kServeRestFollowMs;
    std::uint32_t most_ms = kServeRestFollowMs;
};

constexpr ServeRest serve_rest(std::uint32_t poll_ms, bool follower_catching_up) {
    const std::uint32_t most = follower_catching_up ? std::min(poll_ms, kServeRestFollowMs) : poll_ms;
    return ServeRest{std::min(most, kServeRestFollowMs), most};
}

// An owner's --poll-ms under the least rest is his: it is the whole rest, and no share ends it sooner. The line that says
// what it can do; empty from the least rest on.
inline std::string poll_pace_warning(std::uint32_t poll_ms) {
    if (poll_ms >= kServeRestFollowMs) return {};
    return "WARNING: --poll-ms " + std::to_string(poll_ms) + ": under " + std::to_string(kServeRestFollowMs) +
           " ms a node with much of the pool's hashrate can make new shares faster than its peers take them from one node; "
           "in a young pool of several nodes the chain can then split for minutes";
}

// ---- the template step's outcome on this pass ----
enum class PassTemplate : std::uint8_t {
    None,        // make_template did not run this pass
    Ok,          // it returned Ok
    NoTemplate,  // it returned NoTemplate (the held template stays)
    Cleared,     // any other status, or no source snapshot: the job source cleared
};

// ---- the tick decision ----
enum class TickSubject : std::uint8_t {
    None,   // no tick this pass
    Fresh,  // the template made this pass
    Kept,   // the held template
};

constexpr TickSubject serve_tick_subject(ServeDue due, PassTemplate a, bool held) {
    if (due == ServeDue::Attempt) {
        if (a == PassTemplate::Ok) return TickSubject::Fresh;
        if (a == PassTemplate::NoTemplate && held) return TickSubject::Kept;
        return TickSubject::None;
    }
    if (due == ServeDue::Check && held) return TickSubject::Kept;
    return TickSubject::None;
}

enum class TickAction : std::uint8_t {
    None,         // no tick this pass
    SetTemplate,  // the made template set with the tick's list
    Reissue,      // the held template re-issued with the tick's list (it changed)
    Nothing,      // the held template's list did not change
    Void,         // the held template's tip is not the best tip: the list voided
    VoidDrop,     // the made template's tip is not the best tip: the list voided, the template dropped, redo
};

constexpr TickAction serve_tick_action(TickSubject s, bool tip_is_best, bool changed) {
    if (s == TickSubject::None) return TickAction::None;
    if (!tip_is_best) return s == TickSubject::Fresh ? TickAction::VoidDrop : TickAction::Void;
    if (s == TickSubject::Fresh) return TickAction::SetTemplate;
    return changed ? TickAction::Reissue : TickAction::Nothing;
}

// ---- the lane gate's preview ----
// t_on_best: the template made this pass is on the view's best tip (read only when `a` is Ok); cur_on_best(): the held
// template is on the view's best tip (called only when `a` is None or NoTemplate).
template <class CurOnBest>
bool lane_fresh_preview(PassTemplate a, bool t_on_best, CurOnBest&& cur_on_best) {
    switch (a) {
        case PassTemplate::Ok: return t_on_best;
        case PassTemplate::None:
        case PassTemplate::NoTemplate: return std::forward<CurOnBest>(cur_on_best)();
        case PassTemplate::Cleared: return false;
    }
    return false;
}

// true: closed. `fresh` is called only when !suspended && listener_suspended.
template <class Fresh>
bool lane_gate_preview(bool suspended, bool listener_suspended, Fresh&& fresh) {
    if (suspended) return true;
    if (!listener_suspended) return false;
    return !std::forward<Fresh>(fresh)();
}

}  // namespace c2pool::xmr::pathb
