// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ===========================================================================
// src/c2pool/v37/xmr/xmr_lane_suspend_state.hpp
//
// THE LANE-SUSPEND STATE MACHINE: the causes that close the stratum gate (the
// listener's job withdrawal and login park), read from the node at its best
// tip, with per-cause edge counters:
//   hold       hold(node) (E13): the chain activated an epoch whose rules this
//              build does not implement; no template, ingestion continues;
//   fork_fuse  FORK-FUSE: the Monero hf of the next block is above the amount
//              rule this build implements; no template;
//   launch     the pool's first node: its launch order stopped counting for a
//              reason that does not pass, while a job at the first position is
//              out (launch_jobs); no template until the pool's chain is here;
//   late       the pool this node found went past a passed vote with the old
//              rules: no template until a pool with the new rules is found;
//   outdated   the pool's miners voted in rules this program does not know, and
//              the next position is under them, or a heavier chain under them was
//              seen: no template; the node goes on relaying and judging by the
//              rules it has;
//   no_room    too little free disk to take over the pool's chain with the old
//              shares that this node keeps: no template; nothing is broken, and
//              the cause falls by itself when there is room;
//   broken     this node's data is broken: a write of its store failed, or a
//              placement in memory did not hold together. It judges and builds
//              nothing more, and nothing mends it while it runs: this cause
//              never falls, only the next start opens the lane.
// Each closes the lane at the pass that sees it; none of them waits.
// Every cause is counted on its own rising edge, whether or not the lane was
// already suspended, and the active cause set is reported with the edge.
// ===========================================================================
#pragma once

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>

namespace c2pool::v37n::xmr {

// What becomes of the jobs this process gave out at the pool's first position.
enum class LaunchJobs : std::uint8_t {
    Stand,      // nothing: the order counts, no such job is out, or the node is above the first position
    Withdrawn,  // the order waits: the jobs are withdrawn (a share on one places nothing), every session stays
    Over,       // the order cannot count again: the launch cause, the lane suspends and the sessions close
};

// The whole rule for them, in this one function: a rule for every withdrawn
// job can take its place.
//   was      its answer at the last pass
//   first    the node's best tip is the first position
//   counts   the launch order counts now
//   again    an order that does not count now can count again (its reason passes)
//   job_out  this process gave out a job at the first position
//   works    the last template step built a template
//   late     the node waits for a pool with the new rules (the late cause), or
//            it saw a pool whose rules this program does not know (outdated)
// Over stays until the order counts. Above the first position it stays until
// there is work to give out again; withdrawn jobs need nothing more there. A
// node that waits for the pool's chain and never gave a job suspends nothing:
// its miners stay connected. Such a node found a pool, so there is no chain to
// begin: that cause alone suspends the lane and says why, its template step
// withdraws the jobs.
constexpr LaunchJobs launch_jobs(LaunchJobs was, bool first, bool counts, bool again, bool job_out, bool works,
                                 bool late = false) {
    if (late) return LaunchJobs::Stand;
    if (!first) return was == LaunchJobs::Over && !works ? LaunchJobs::Over : LaunchJobs::Stand;
    if (!job_out || counts) return LaunchJobs::Stand;
    return again && was != LaunchJobs::Over ? LaunchJobs::Withdrawn : LaunchJobs::Over;
}
// For both answers the job source gives the jobs back, at the pass that says
// so: a share on one is stale from then on.
constexpr bool launch_jobs_gone(LaunchJobs s) { return s != LaunchJobs::Stand; }

struct LaneSuspendState {
    enum Cause : unsigned {
        kHold = 1u, kForkFuse = 2u, kLaunchOver = 4u, kLate = 8u, kOutdated = 16u, kNoRoom = 32u, kBroken = 64u
    };

    struct Edge {
        bool     suspend_edge = false;   // the lane went from served to suspended
        bool     resume_edge  = false;   // every cause cleared
        unsigned added   = 0;            // causes that rose this update
        unsigned cleared = 0;            // causes that fell this update
        unsigned causes  = 0;            // the active set after the update
    };

    unsigned      causes = 0;
    std::uint64_t n_hold = 0, n_fork_fuse = 0, n_launch_over = 0, n_late = 0, n_outdated = 0, n_no_room = 0, n_broken = 0;
    std::uint64_t n_resume = 0, n_suspend = 0;
    std::uint64_t late_since = 0;   // the wait of the late cause began (unix seconds; 0: no wait)
    std::uint64_t late_from = 0;    // ... at this second of the node's clock

    bool suspended() const { return causes != 0; }

    Edge update(bool hold, bool fork_fuse, bool launch_over = false, bool late = false, bool outdated = false,
                bool no_room = false, bool broken = false) {
        unsigned now = 0;
        if (hold)      now |= kHold;
        if (fork_fuse) now |= kForkFuse;
        if (launch_over) now |= kLaunchOver;
        if (late)      now |= kLate;
        if (outdated)  now |= kOutdated;
        if (no_room)   now |= kNoRoom;
        if (broken || (causes & kBroken) != 0) now |= kBroken;  // once there, until the program ends
        Edge e;
        e.added   = now & ~causes;
        e.cleared = causes & ~now;
        e.suspend_edge = (causes == 0 && now != 0);
        e.resume_edge  = (causes != 0 && now == 0);
        if (e.added & kHold)     ++n_hold;
        if (e.added & kForkFuse) ++n_fork_fuse;
        if (e.added & kLaunchOver) ++n_launch_over;
        if (e.added & kLate)     ++n_late;
        if (e.added & kOutdated) ++n_outdated;
        if (e.added & kNoRoom)   ++n_no_room;
        if (e.added & kBroken)   ++n_broken;
        if (e.suspend_edge) ++n_suspend;
        if (e.resume_edge)  ++n_resume;
        causes = now;
        e.causes = now;
        return e;
    }

    static std::string names(unsigned c) {
        std::string s;
        auto add = [&](const char* n) { if (!s.empty()) s += "+"; s += n; };
        if (c & kHold)     add("hold");
        if (c & kForkFuse) add("fork-fuse");
        if (c & kLaunchOver) add("launch-order-over");
        if (c & kLate)     add("late");
        if (c & kOutdated) add("outdated-program");
        if (c & kNoRoom)   add("no-room");
        if (c & kBroken)   add("broken-data");
        return s.empty() ? "-" : s;
    }

    // What the stratum door says for a reason that needs the owner: the pool's rules are not this program's (hold,
    // outdated: the owner's new program ends it), the disk has no room to take over the pool's chain (it ends with the
    // room), or this node's data is broken (his restart ends it). With these words a miner is refused and its connection
    // closed (apply_lane_gate), so one with another pool in its list goes there. Empty for every other set of causes: a
    // login waits for the next job. Broken data goes first: without a restart neither room nor a new program helps then.
    // Its words promise nothing about the shares that this node has not judged: a clean stop keeps them for the next
    // start, a kill does not.
    static std::string door_words(unsigned c) {
        if ((c & kBroken) != 0)
            return "This node has stopped: its data is broken, and it gives no work until its owner starts it again. "
                   "Go to your next pool";
        if ((c & (kHold | kOutdated)) == 0)
            return (c & kNoRoom) == 0 ? std::string()
                                      : "This pool node has too little free disk to go on with the pool's chain: it gives no "
                                        "work until its owner makes room. Go to your next pool";
        return "This pool has new rules, and this node runs an old program: it gives no work until its owner updates it. "
               "Go to your next pool. The shares you found before the change still count";
    }

    // The owner's line of the broken cause, once, at its edge; every status block has the alarm after it.
    static std::string broken_line() {
        return "THIS NODE HAS STOPPED: its data is broken (a write to its store failed, or a share did not fit into the chain "
               "it holds). It gives no work, and the miners' connections are closed with the reason. Look at the disk first "
               "(free space, errors), then stop the program and start it again: the next start takes the pool's chain from "
               "another pool node. A clean stop keeps the shares that wait here, if the disk can take their "
               "file; a kill does not.";
    }

    // The late node's wait as the node counts it, once per pass: `from` the second of the node's clock it began at,
    // `waited` its seconds so far, `now` unix seconds. True: a wait began, its line is due. A wait that ended and began
    // again between two passes has another `from`: its time is taken anew.
    bool late_wait(bool late, std::uint64_t from, std::uint64_t waited, std::uint64_t now) {
        if (!late) {
            late_since = 0;
            return false;
        }
        if (late_since != 0 && from == late_from) return false;
        late_from = from;
        late_since = now - waited;
        return true;
    }

    // The owner's line of the late cause; `since`: the time the wait began, unix seconds.
    static std::string late_line(std::uint64_t since) {
        using namespace std::chrono;
        const sys_seconds t{seconds(static_cast<std::int64_t>(since))};
        const sys_days day = floor<days>(t);
        const year_month_day date(day);
        const std::uint64_t minute = static_cast<std::uint64_t>(duration_cast<minutes>(t - day).count());
        char when[64];
        std::snprintf(when, sizeof when, "%04d-%02u-%02u %02llu:%02llu UTC", static_cast<int>(date.year()),
                      static_cast<unsigned>(date.month()), static_cast<unsigned>(date.day()),
                      static_cast<unsigned long long>(minute / minutes(hours(1)).count()),
                      static_cast<unsigned long long>(minute % minutes(hours(1)).count()));
        return "Waiting since " + std::string(when) +
               ", miners get no jobs: new pool rules were due, and the pool this node found went on with the old ones. "
               "Work starts by itself when a pool with the new rules is found. If the pool stays with the old rules, "
               "install the next program.";
    }
};

} // namespace c2pool::v37n::xmr
