// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_serve_pass.hpp
// The template, list and lane-gate steps of one serve-loop pass, in order:
//   due  serve_due (pathb_serve_decision.hpp); the refresh clock reset on an
//        attempt or a check
//   3a   an attempt: make_template (no carried list); a status other than Ok
//        and NoTemplate (or no source snapshot) clears the job source here,
//        before the drain; LateCheck, a reason that passes, only pauses it
//        (the issued jobs stay good for own shares)
//   3a'  the lane state updated once from this pass's HOLD / FORK-FUSE
//   drain  the --mine hits queued so far, told the gate this pass computes
//        (lane_gate_preview, the held template read after 3a). The serve loop
//        hands every hit on whatever the gate says: they were found on jobs of
//        before, and the job source says what counts
//   3b   serve_tick_subject: one node-lock hold on the subject's tip:
//        the best tip: the list tick (carried_step, one build); else the list
//        voided, no build. After the hold (no job-source call under the node
//        lock): the made template set with the tick's list, or the held one
//        re-issued under a new id when the list changed, then the new-template
//        notify; a made template off the best tip is dropped and the next pass
//        attempts. Before the tick, a held template (subject Kept) with no
//        seed is given its parent's seed when found (late_seed); a seed given
//        on a pass whose tick ends Nothing or Void sends one notify (a
//        re-issue notifies by itself). So does a hold that filled the last
//        hole of the held template's keys (keys_whole): the same template,
//        its list too, under a new id, for a miner that found no job under
//        the old one is served at another id only
//   4    apply_lane_gate (the ops' apply_gate); the preview against its
//        return: a mismatch on a pass that dropped its template is counted
//        apart (drop_mismatch), any other is counted as a gate mismatch
// The --mine job push and the hits found after the drain (step 5) follow the
// pass in the caller. One build per pass at most; none on a pass that clears,
// drops or is neither an attempt nor a check.
//
// Ops (members or callables of that name):
//   reset_clock(ServeDue)                   the refresh clock taken (an
//                                           attempt: also the source's epoch)
//   make_template(JobNetwork&) -> PathbTemplate   3a; its network values
//   clear()                                 the job source withdrawn
//   pause()                                 optional: the job source paused
//                                           at LateCheck (unset: clear())
//   lane_update(), lane_suspended() -> bool the lane state
//   listener_suspended() -> bool            the listener's gate before step 4
//   view_best() -> Hash32                   the pass's node view's best tip
//   has_template() -> bool, current() -> std::optional<PathbTemplate>
//   drain(bool closed)                      the --mine hits queued; the gate
//   tick(tip, h) -> PathbNode::CarriedStep  one node-lock hold
//   set_template(t, net) -> id, reissue(set) -> id, notify()
//   late_seed(template) -> bool             optional: the held template's
//                                           seed given (true) when it had none
//   apply_gate() -> bool                    true: closed
//
// prune_step: the prune's hold, which the serve loop makes before the pass.
// tick_step: what the tick's hold does (the ops' tick): the output keys of the
// jobs' template given to the node's cache, then the carried step.
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "c2pool/v37/xmr/pathb/pathb_job_source.hpp"
#include "c2pool/v37/xmr/pathb/pathb_serve_decision.hpp"

namespace c2pool::xmr::pathb {

// Kept across passes.
struct ServePassState {
    bool redo = false;                       // the last pass dropped the template it made
    PassTemplate last = PassTemplate::None;  // the outcome of the last pass whose make_template ran (sticky); nothing
                                             // reads it (the drain's gate reads this pass's outcome); kept for mutation
                                             // tests
    std::uint64_t gate_mismatch = 0;         // preview != gate on a pass that dropped no template
    std::uint64_t drop_mismatch = 0;         // preview != gate on a pass that dropped its template
    std::uint64_t drops = 0;                 // templates dropped (their tip not the best tip at the tick)
    std::uint64_t voids = 0;                 // lists voided at the tick (drops included)
    std::uint64_t reissues = 0;              // held templates re-issued
};

struct ServePassOut {
    ServeDue due = ServeDue::None;
    PassTemplate tmpl = PassTemplate::None;
    TickSubject subject = TickSubject::None;
    TickAction action = TickAction::None;
    bool changed = false;         // the tick's list changed
    bool preview_closed = false;  // the drain's gate
    bool gate_closed = false;     // apply_gate's return
    bool mismatch = false;
    std::uint32_t tid = 0;        // the template id set or re-issued, with the list as it was too (0: none)
    bool late_seed = false;       // the held template was given its seed on this pass (late_seed)
};

// The caller's ops as callables (the serve loop's; a KAT may pass its own type).
struct ServePassOps {
    std::function<void(ServeDue)> reset_clock;
    std::function<PathbTemplate(JobNetwork&)> make_template;
    std::function<void()> clear;
    std::function<void()> pause;  // optional
    std::function<void()> lane_update;
    std::function<bool()> lane_suspended;
    std::function<bool()> listener_suspended;
    std::function<Hash32()> view_best;
    std::function<bool()> has_template;
    std::function<std::optional<PathbTemplate>()> current;
    std::function<void(bool)> drain;
    std::function<PathbNode::CarriedStep(const Hash32&, std::uint64_t)> tick;
    std::function<std::uint32_t(const PathbTemplate&, const JobNetwork&)> set_template;
    std::function<std::uint32_t(const std::shared_ptr<const CarriedSet>&)> reissue;
    std::function<void()> notify;
    std::function<bool()> apply_gate;
    std::function<bool(const PathbTemplate&)> late_seed;  // optional
};

// The prune in one hold of the node lock (`with_node`: the caller's, called with a function of the node). The tip of the
// template that the job source holds goes with it, not the last one made: a pass that made none keeps the one before.
template <class WithNode>
PathbNode::PruneReport prune_step(WithNode&& with_node, const PathbJobSource& jobs, std::uint64_t now_s) {
    const std::optional<PathbTemplate> held = jobs.current();
    const std::optional<Hash32> tip = held ? std::optional<Hash32>(held->tip) : std::nullopt;
    return with_node([&](PathbNode& n) { return n.prune(now_s, tip); });
}

// Under the node lock: the keys that the jobs of a template were or will be made from (`work`, none: no template) given to
// the node's cache, so that the first share judged on that tip does not derive them again; then the carried step at `tip`.
// The held template's keys too: one whose window lacked a payee's key can have it since, and the step says so once
// (keys_whole).
inline PathbNode::CarriedStep tick_step(PathbNode& n, const TemplateWork* work, const Hash32& tip, std::uint64_t h) {
    const bool whole = work != nullptr && n.hold_keys(*work);
    PathbNode::CarriedStep step = n.carried_step(tip, h);
    step.keys_whole = whole;
    return step;
}

template <class Ops>
ServePassOut serve_pass(Ops& ops, ServePassState& st, ServeDueIn in) {
    ServePassOut out;
    in.redo = st.redo;
    st.redo = false;
    const ServeDueOut d1 = serve_due(in);
    out.due = d1.due;
    if (d1.reset_clock) ops.reset_clock(d1.due);

    // 3a: the template without the list; the clearing statuses clear the job source before the drain
    std::optional<PathbTemplate> made;
    JobNetwork net;
    if (d1.due == ServeDue::Attempt) {
        made = ops.make_template(net);
        out.tmpl = made->status == TemplateStatus::Ok           ? PassTemplate::Ok
                   : made->status == TemplateStatus::NoTemplate ? PassTemplate::NoTemplate
                                                                : PassTemplate::Cleared;
        st.last = out.tmpl;
        if (out.tmpl == PassTemplate::Cleared) {
            if (made->status == TemplateStatus::LateCheck && ops.pause)  // a reason that passes: the jobs stay good
                ops.pause();
            else
                ops.clear();
        }
    }

    // 3a': the lane state, once per pass
    ops.lane_update();
    const bool suspended = ops.lane_suspended();

    // the drain, under the gate this pass computes (the held template read after 3a)
    const Hash32 best = ops.view_best();
    out.preview_closed = lane_gate_preview(suspended, ops.listener_suspended(), [&] {
        return lane_fresh_preview(out.tmpl, out.tmpl == PassTemplate::Ok && made->tip == best, [&] {
            const std::optional<PathbTemplate> c = ops.current();
            return c && c->tip == best;
        });
    });
    ops.drain(out.preview_closed);

    // 3b: one node-lock hold on the subject's tip; the job source after the hold
    out.subject = serve_tick_subject(d1.due, out.tmpl, ops.has_template());
    std::optional<PathbTemplate> cur;
    if (out.subject == TickSubject::Kept) {
        cur = ops.current();
        if (!cur) out.subject = TickSubject::None;
    }
    // a held template with no seed: its seed asked before the tick, so a re-issue of this pass carries it
    if (out.subject == TickSubject::Kept && ops.late_seed) out.late_seed = ops.late_seed(*cur);
    if (out.subject != TickSubject::None) {
        const PathbTemplate& s = out.subject == TickSubject::Fresh ? *made : *cur;
        const PathbNode::CarriedStep step = ops.tick(s.tip, s.h);
        out.changed = step.changed;
        out.action = serve_tick_action(out.subject, step.tip_is_best, step.changed);
        // The held template stays as it is: told when its keys became whole in this hold or when its seed was given on this
        // pass. The first under a new id: up to that hold no session had a job of it, and each that asked did so under the
        // old one.
        const auto told_again = [&] {
            if (step.keys_whole) {
                out.tid = ops.reissue(cur->carried);
                ++st.reissues;
            }
            if (out.tid != 0 || out.late_seed) ops.notify();
        };
        switch (out.action) {
            case TickAction::SetTemplate:
                made->carried = step.set;
                out.tid = ops.set_template(*made, net);
                ops.notify();
                break;
            case TickAction::Reissue:
                out.tid = ops.reissue(step.set);
                ++st.reissues;
                if (out.tid != 0) ops.notify();
                break;
            case TickAction::VoidDrop:
                st.redo = true;
                ++st.drops;
                ++st.voids;
                break;
            case TickAction::Void:
                ++st.voids;
                told_again();
                break;
            case TickAction::None:
            case TickAction::Nothing:
                told_again();
                break;
        }
    }

    // 4: the lane gate; the preview against it
    out.gate_closed = ops.apply_gate();
    if (out.gate_closed != out.preview_closed) {
        out.mismatch = true;
        if (out.action == TickAction::VoidDrop)
            ++st.drop_mismatch;
        else
            ++st.gate_mismatch;
    }
    return out;
}

// THE ORDERED STOP of the serve loop (main's teardown), in this order:
//   1 intake    the listener's intake stop: the listening socket closed first, then for every miner's connection one
//               last read and its close; the queued submits stay queued, still verified by the listener, with no reply
//   2 hits      the lane gate read ONCE, from the listener (lane_suspended(): the gate the last pass applied); the CPU
//               miner halted, its queued hits handed back and each run through withdraw_miner_job to the hit function
//               (main's on_hit), the gate open or closed
//   3 kept      one run_kept() pass over the kept own shares
//   4 listener  its loop joined and the queued submits taken over (take_over). --arm-order p2p-first: the parked Monero
//               blocks re-announced, as in 5: a block found before the stop waits neither for the write nor for the claims
//               that follow. Then every own share that waits, those submits with it, written to its file (keep,
//               WaitingSharesFile). Only then the queued submits that claim a
//               Monero block are hashed (run_claims), so that a block goes out now: nobody believes a claim, so all that is
//               queued can be one, and the service that runs the node ends it 120 s after the signal
//               (scripts/xmr-node/c2pool-xmr.service). What is on the disk by then is kept. Then the listener stopped: from
//               here on nobody finds a Monero block, so none can be parked
//   5 announce  --arm-order p2p-first only: the parked Monero blocks re-announced once more, for one found among those
//               claims (P2pBlockPublisher::reannounce_parked), before the saves of 8 and 10. It reads the native
//               index and the parked set, and
//               changes nothing that a later step reads. It ends no block: what reaches nobody stays parked for 9. For
//               each parked block it waits for the network thread to take the frame, and everything below waits behind
//               it: the time of a write, or, when that thread hangs, the bound in the peer pool's broadcast_notify
//               (5 s a block). Nothing parked: no wait
//   6 kept      one run_kept() pass more: an own share found between 3 and 4 and kept there has no other one. After 5,
//               so no found block waits for it; before 7, because a share is judged and sent on by what 7 stops
//   7 stop      the keyer, the relay: the own shares that wait stand still from here on
//   8 save      their file replaced by what waits now (keep, the last: it gives the stop's line, how many are kept and how
//               many are not), then the row weights' last save (after a running one), the listener's log printed. Neither
//               write goes through the pool's store, and one that fails leaves the stop to go on
//   9 announce  as 5, with the same wait: a peer that came since then gets the blocks still parked; nothing is sent
//               when none is. The last one: a block out of attempts or window, or not on our own best chain, ends here
//  10 backend   the native node stopped (its clean-stop snapshot)
// The queued submits are not drained: they are kept, whatever their number, and the next start hashes them. One step is
// written and NOT RUN here, because the policy number it needs has no value yet: the send-queue wait before the relay's
// links stop (wait_send_queues, its cap). The result names it in `not_run`, and the teardown prints it at every stop.
struct OrderedStop {
    bool gate_closed = false;               // the gate read at step 2
    std::optional<MinerWithdraw> hits;      // step 2's withdraw; none: no CPU miner
    bool reannounced = false;               // the re-announces of steps 4, 5 and 9 ran
    std::vector<std::string> not_run;       // the written steps not run, by name
};

// The teardown's ops as callables (main's; a KAT passes its own).
struct OrderedStopOps {
    std::function<void()> stop_intake;
    std::function<bool()> gate_closed;                                   // the listener's lane gate
    std::function<std::optional<MinerWithdraw>(bool closed)> run_hits;   // halt + hand back + withdraw_miner_job
    std::function<void()> run_kept;
    std::function<void()> take_over;                                     // the listener's loop joined, its queue handed over
    std::function<void(bool last)> keep;                                 // the own shares that wait written to their file
    std::function<void()> run_claims;                                    // the queued claims of a Monero block hashed
    std::function<void()> stop_listener;
    std::function<void()> stop_keyer;
    std::function<void()> stop_relay;
    std::function<void()> save;
    bool p2p_first = false;                                              // --arm-order p2p-first
    std::function<void(bool last)> reannounce;                           // false: 4's and 5's, they end no block; true: 9's
    std::function<void()> stop_backend;
};

template <class Ops>
OrderedStop ordered_stop(Ops& ops) {
    OrderedStop s;
    ops.stop_intake();
    s.gate_closed = ops.gate_closed();
    s.hits = ops.run_hits(s.gate_closed);
    ops.run_kept();
    ops.take_over();
    if (ops.p2p_first) ops.reannounce(/*last=*/false);  // the blocks found before the stop: nothing below may delay them
    ops.keep(/*last=*/false);
    ops.run_claims();
    ops.stop_listener();
    if (ops.p2p_first) ops.reannounce(/*last=*/false);
    ops.run_kept();
    ops.stop_keyer();
    s.not_run.push_back("the relay send-queue wait (wait_send_queues): its cap has no value");
    ops.stop_relay();
    ops.keep(/*last=*/true);
    ops.save();
    if (ops.p2p_first) ops.reannounce(/*last=*/true);
    s.reannounced = ops.p2p_first;
    ops.stop_backend();
    return s;
}

}  // namespace c2pool::xmr::pathb
