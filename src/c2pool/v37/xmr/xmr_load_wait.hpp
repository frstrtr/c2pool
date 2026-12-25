// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/xmr_load_wait.hpp
//
// HOW LONG A START WAITS FOR ITS MONERO CHAIN.
//
// A start waits until the embedded Monero node can serve templates. It goes on
// for as long as that node comes nearer to Monero's newest block, and ends when
// it came no nearer for --native-ready-timeout.
//   The distance: the height the peers tell less the height of the node's
// connected tip. The clock begins anew each time the distance is smaller than
// ever before in this start and our own height rose since the last time. So a
// block that only keeps pace with the chain does not begin it anew, nor does a
// told height alone, whether it rises or falls.
//   The peers tell one past their tip, and the index answers with our own next
// height when every peer is level with us or behind us. A told height that is
// not above our own next one therefore names nothing that is still to be
// loaded: it sets no distance, and the clock runs on.
//   Two waits have a clock that never begins anew: the one of a start whose own
// shares waited at the last stop (they are open for a bounded number of Monero
// heights, and such a node has little to load), and the second one, for the
// weights of the tip's block (they are written as a block connects, so new
// blocks without them are no progress).
//
// The clock and the loop take the time and the looks from their caller. No
// frame, file or verdict changes by this file. Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <system_error>

namespace c2pool::v37n::xmr::o2 {

inline constexpr std::uint32_t kLoadRestMs = 500;         // the rest between two looks of a wait
inline constexpr std::uint64_t kLoadLineEveryMs = 10'000;  // a line of progress, at the most one in this time (the log only)

// The clock of a wait. The time is the caller's, in milliseconds, and never goes back.
class LoadWait {
public:
    // `limit_ms`: how long the wait goes on without a step nearer. `anew`: a step nearer begins the clock anew; false: the
    // wait ends `limit_ms` after `begun_ms`, whatever comes.
    LoadWait(std::uint64_t begun_ms, std::uint64_t limit_ms, bool anew) noexcept
        : step_ms_(begun_ms), limit_ms_(limit_ms), anew_(anew) {}

    // The told height names a block above our own next one.
    static constexpr bool above(std::uint64_t height, std::uint64_t told) noexcept {
        return told > height && told - height > 1;
    }

    // One look: our connected tip and the height the peers tell.
    void at(std::uint64_t height, std::uint64_t told, std::uint64_t now_ms) noexcept {
        if (!anew_ || !above(height, told)) return;
        const std::uint64_t left = told - height;
        if (least_ && (left >= *least_ || height <= step_height_)) return;
        least_ = left;
        step_height_ = height;
        step_ms_ = now_ms;
    }

    bool over(std::uint64_t now_ms) const noexcept { return now_ms - step_ms_ >= limit_ms_; }

private:
    std::optional<std::uint64_t> least_;  // the least distance of this start; none: no peer above us yet
    std::uint64_t step_height_ = 0;       // our own height when it became so
    std::uint64_t step_ms_;               // when it became so, or when the wait began
    std::uint64_t limit_ms_;
    bool anew_;
};

// What a wait sees at one look.
struct LoadLook {
    bool ready = false;        // what is waited for is there
    std::string why;           // else: what is missing
    std::string go_on;         // else, and only the serve loop can bring it: the start goes on, for this reason
    std::uint64_t height = 0;  // the follower's connected tip
    std::uint64_t told = 0;    // the height the peers tell, one past their tip
};

// One look at the native node: its index, the readiness of the arm that serves, and whether its queue of chain events
// holds the download.
template <class Index>
LoadLook load_look(const Index& index, bool ready, const std::string& why, bool queue_full) {
    const auto sync = index.sync_state();
    LoadLook l;
    l.ready = ready;
    l.why = why;
    l.height = sync.header_frontier;
    l.told = sync.cohort_height;
    if (ready) return l;
    if (index.consumer_held()) {
        // COLD-BOOT-2: the catch-up download is paused at the follower's
        // ceiling (anchor + window before the follower records a row): the
        // index cannot sync until the follower records, and it records from
        // the serve loop. Proceed; the arm becomes ready as the gap is
        // recorded (the serve loop parks miners until the first template).
        l.go_on = "catch-up held at the settlement ceiling h=" + std::to_string(index.consumer_ceiling()) + " (tip " +
                  std::to_string(l.height) + "; " + why + ")";
    } else if (queue_full) {
        // COLD-BOOT-3: the download waits for the serve loop to drain the
        // event queue (backpressure); only the serve loop drains it.
        l.go_on = "catch-up waiting for the serve loop to drain the chain-event queue (tip " + std::to_string(l.height) +
                  "; " + why + ")";
    }
    return l;
}

// "height H of about N"; N, the told height, only while it names a block above our own next one.
inline std::string height_words(const LoadLook& l) {
    std::string s = "height " + std::to_string(l.height);
    if (LoadWait::above(l.height, l.told)) s += " of about " + std::to_string(l.told);
    return s;
}

// The caller's half of a wait.
struct LoadIo {
    std::function<LoadLook()> look;
    std::function<bool()> stopped;                 // the program is to end; unset: never
    std::function<std::uint64_t()> now_ms;         // monotonic
    std::function<void()> rest;                    // between two looks
    std::function<void(const std::string&)> say;   // a line for the log; unset: none
};

enum class LoadEnd : std::uint8_t {
    GoOn,     // it is there, or the start goes on without it (LoadLook::go_on)
    Over,     // the limit
    Stopped,  // the program is to end
};

// Looks until what is waited for is there, the clock is over or the program is to end. A limit of 0 looks once. `last`: the
// last look.
inline LoadEnd wait_while_loading(const LoadIo& io, std::uint32_t limit_s, bool anew, LoadLook& last) {
    const std::uint64_t begun = io.now_ms();
    LoadWait clock(begun, std::uint64_t{limit_s} * 1000, anew);
    std::uint64_t line_at = begun;
    std::string missing;
    for (;;) {
        last = io.look();
        if (io.stopped && io.stopped()) return LoadEnd::Stopped;
        if (last.ready || !last.go_on.empty()) return LoadEnd::GoOn;
        const std::uint64_t now = io.now_ms();
        clock.at(last.height, last.told, now);
        if (clock.over(now)) return LoadEnd::Over;
        if (io.say) {
            if (last.why != missing) {
                missing = last.why;
                io.say("not ready yet -- " + missing);
            }
            if (now - line_at >= kLoadLineEveryMs) {
                line_at = now;
                io.say("at Monero " + height_words(last));
            }
        }
        io.rest();
    }
}

// The second wait of a start, for the weights of the tip's block: a clock of its own, which no new block begins anew.
inline LoadEnd wait_for_weights(const LoadIo& io, std::uint32_t limit_s) {
    LoadLook last;
    return wait_while_loading(io, limit_s, false, last);
}

// Own shares of this node wait for this start: the file its last ordered stop wrote at `path` is larger than `empty` bytes,
// such a file that lists none. The file is not read here. One that cannot be asked about counts as one that holds some.
inline bool own_shares_wait(const std::string& path, std::uintmax_t empty) {
    std::error_code ec;
    const std::uintmax_t size = std::filesystem::file_size(path, ec);
    if (ec) return ec != std::errc::no_such_file_or_directory;
    return size > empty;
}

// What became of the blocks a start loaded, for its last words: said after its node has stopped. `path`: the snapshot,
// empty when none is set. `saved`: the stop wrote it. `before`: an earlier save of this start stands in it. `other`: the
// snapshot of an earlier run stays in its place (NativeNode::keeps_a_snapshot).
inline std::string loaded_words(const std::string& path, bool saved, bool before, bool other) {
    if (path.empty()) return "What was loaded is not kept (no snapshot is set).";
    if (saved) return "What was loaded is kept in " + path + ".";
    return std::string(before ? "What was loaded since the last save" : "What was loaded") + " is not kept (" +
           (other ? "an earlier snapshot stays at " + path : std::string("the save failed")) + ").";
}

// The last words of a start that ends at its limit, and of one that is stopped while it waits.
inline std::string load_over_words(const LoadLook& last, std::uint32_t limit_s, bool anew, const std::string& loaded) {
    const std::string limit = std::to_string(limit_s) + " s";
    return (anew ? "the node came no nearer to Monero's newest block in " + limit
                 : "the node was not ready in " + limit + ", and a start whose own shares wait goes on no longer") +
           " (at " + height_words(last) + (last.why.empty() ? "" : "; ") + last.why + "). " + loaded +
           " Look at the peers and the line, or give a longer --native-ready-timeout.";
}
inline std::string load_stopped_words(const LoadLook& last, const std::string& loaded) {
    return "stopped while the start waited for its Monero chain, at " + height_words(last) + ". " + loaded;
}

}  // namespace c2pool::v37n::xmr::o2
