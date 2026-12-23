// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_status.hpp
// The status lines serve_pathb and serve_follow_only share, formatted from
// injected values (one line each, no newline):
//   good-citizen:            the selector's pool, its choice, the violations
//   txpool:                  the relay gate, the warm latch, the complement
//                            rounds, the pool's counters
//   wire RPC to monerod:     TOTAL = node + tip-poll + pool-other, the
//                            template path's daemon pumps, the failures
//   rpc_on_find_path=        template pumps + pool transport; off-path parity
// An absent pool transport reports 0 for its counters.
// serve_pathb's status block also prints
//   time: t=                 the wall time at the block's print, unix ms
//   roots: tip=              the tip of the current template (16 hex digits; -:
//                            no template), the tip of window_root= and
//                            mmr_root= on status: up=
//   behind Monero:           while the newest share held here stands too far
//                            below the Monero tip for the next one to reach it
//   memory:                  what the heap uses and holds, and the bytes of the two
//                            caches
//   receipts:                what waits for a carrier here, and what the peers'
//                            door dropped, by its places
//   comparing:               while a node without a chain compares the chains
//                            of its servers before it takes one
//   new pool rules           while the pool has voted in rules that this
//                            program does not know; the log says it too
//
// Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <array>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <vector>

#if defined(__GLIBC__)
#include <malloc.h>  // mallinfo2
#endif

namespace c2pool::xmr::pathb {

struct KeptStatusValues {
    // good-citizen
    bool good_citizen_on = false;
    std::size_t citizen_pool_n = 0;
    std::size_t citizen_chosen_n = 0;
    std::uint64_t good_citizen_violations = 0;
    // txpool
    bool txpool_gate_open = false;
    bool txpool_tip_known = false;
    bool txpool_warm = false;
    std::string txpool_warm_why;  // "complement" / "timeout" / ""
    bool txpool_rings_off = false;  // the node's output set resolves no ring: no relayed transaction with rings is taken
    std::size_t txpool_damaged_parts = 0;  // of its parts, those that are damaged: none with a ring member in them is taken
    std::uint64_t txpool_warm_after_ms = 0;
    std::uint64_t complement_requests_out = 0;
    std::uint64_t complement_answers_in = 0;
    std::uint64_t complement_rounds = 0;
    std::uint64_t complement_txs = 0;
    std::uint64_t pool_count = 0;
    std::uint64_t pool_accepted = 0;
    std::uint64_t pool_duplicates = 0;
    std::uint64_t pool_rejected = 0;
    std::uint64_t pool_rejected_not_synced = 0;
    std::uint64_t pool_rejected_member_locked = 0;
    std::uint64_t pool_unresolved_ring = 0;
    std::uint64_t pool_rejected_key_image_spent = 0;
    std::uint64_t pool_rejected_already_mined = 0;
    std::uint64_t pool_tip_seated = 0;
    // wire RPC
    std::uint64_t node_rpc = 0;             // the native node's own monerod client
    std::uint64_t template_daemon_pumps = 0;  // the template path's daemon resolves
    std::uint64_t pool_tip_poll_rpc = 0;    // the pool transport's tip poll (0: no transport)
    std::uint64_t pool_other_rpc = 0;       // the pool transport's other calls (0: no transport)
    std::uint64_t pool_transport_rpc = 0;   // the pool transport's calls (0: no transport)
    std::uint64_t node_rpc_failures = 0;
    std::uint64_t pool_rpc_failures = 0;
    // find path
    std::string arm_order;  // "daemon-first" / "p2p-first"
};

namespace status_detail {
[[gnu::format(printf, 1, 2)]] inline std::string fmt(const char* f, ...) {
    va_list ap;
    va_start(ap, f);
    va_list ap2;
    va_copy(ap2, ap);
    const int n = std::vsnprintf(nullptr, 0, f, ap);
    va_end(ap);
    std::string s;
    if (n > 0) {
        std::vector<char> b(static_cast<std::size_t>(n) + 1);
        std::vsnprintf(b.data(), b.size(), f, ap2);
        s.assign(b.data(), static_cast<std::size_t>(n));
    }
    va_end(ap2);
    return s;
}
inline unsigned long long u(std::uint64_t v) { return static_cast<unsigned long long>(v); }
}  // namespace status_detail

inline std::string good_citizen_line(const KeptStatusValues& v) {
    using status_detail::u;
    return status_detail::fmt("  good-citizen: %s pool=%zu chosen=%zu violations=%llu", v.good_citizen_on ? "on" : "off",
                              v.citizen_pool_n, v.citizen_chosen_n, u(v.good_citizen_violations));
}

inline std::string txpool_line(const KeptStatusValues& v) {
    using status_detail::u;
    const std::string damaged = v.txpool_damaged_parts == 0 ? std::string()
                                                            : " damaged_parts=" + std::to_string(v.txpool_damaged_parts);
    return status_detail::fmt(
            "  txpool: gate=%d tip_known=%d warm=%d(%s %llums) complement req=%llu ans=%llu "
            "admitted_rounds=%llu txs=%llu | count=%llu accepted=%llu dup=%llu rejected=%llu "
            "not_synced=%llu member_locked=%llu unresolved=%llu ki_spent=%llu already_mined=%llu "
            "tip_seated=%llu%s%s",
            v.txpool_gate_open ? 1 : 0, v.txpool_tip_known ? 1 : 0, v.txpool_warm ? 1 : 0,
            v.txpool_warm_why.empty() ? "-" : v.txpool_warm_why.c_str(), u(v.txpool_warm_after_ms),
            u(v.complement_requests_out), u(v.complement_answers_in), u(v.complement_rounds), u(v.complement_txs),
            u(v.pool_count), u(v.pool_accepted), u(v.pool_duplicates), u(v.pool_rejected), u(v.pool_rejected_not_synced),
            u(v.pool_rejected_member_locked), u(v.pool_unresolved_ring), u(v.pool_rejected_key_image_spent),
            u(v.pool_rejected_already_mined), u(v.pool_tip_seated), v.txpool_rings_off ? " rings=OFF" : "", damaged.c_str());
}

inline std::string wire_rpc_line(const KeptStatusValues& v) {
    using status_detail::u;
    return status_detail::fmt(
            "  wire RPC to monerod: TOTAL=%llu = template-path %llu "
            "+ node(parity+submit) %llu + tip-poll %llu + pool-other %llu"
            " [failures node=%llu pool=%llu]",
            u(v.node_rpc + v.pool_tip_poll_rpc + v.pool_other_rpc), u(v.template_daemon_pumps), u(v.node_rpc),
            u(v.pool_tip_poll_rpc), u(v.pool_other_rpc), u(v.node_rpc_failures), u(v.pool_rpc_failures));
}

inline std::string find_path_line(const KeptStatusValues& v) {
    using status_detail::u;
    return status_detail::fmt("  arm-order=%s rpc_on_find_path=%llu "
                              "(template %llu + pool-transport %llu) | off-path parity=%llu",
                              v.arm_order.c_str(), u(v.template_daemon_pumps + v.pool_transport_rpc),
                              u(v.template_daemon_pumps), u(v.pool_transport_rpc), u(v.node_rpc));
}

// serve_pathb's status block: the line after `status: up=`.
inline std::string status_time_line(std::uint64_t unix_ms) {
    return status_detail::fmt("  time: t=%llu", status_detail::u(unix_ms));
}

// The C library's own count of this process's memory, in bytes. in_use and held are sums over the heap's arenas (held: what
// the arenas took from the system); big: the blocks it mapped one by one, which stand in neither of the two. Memory that is
// not from the C library (RandomX with large pages, files mapped into memory) stands in none of them.
struct HeapFigures {
    std::uint64_t in_use = 0;
    std::uint64_t held = 0;
    std::uint64_t big = 0;
};
// None where the C library has no mallinfo2 (glibc before 2.33, or another library): the older mallinfo counts in int, which
// is wrong above 2 GB. The call takes each arena's lock and walks its free blocks: once a status block, not under a lock.
inline std::optional<HeapFigures> heap_figures() {
    std::optional<HeapFigures> f;
#if defined(__GLIBC__)
#if __GLIBC_PREREQ(2, 33)
    const struct mallinfo2 m = ::mallinfo2();
    f = HeapFigures{m.uordblks, m.arena, m.hblkhd};
#endif
#endif
    return f;
}

// serve_pathb's status block: the line after `open-state:`. windows, keys: the bytes the window cache and the coinbase key
// cache charge.
inline std::string memory_line(const std::optional<HeapFigures>& heap, std::uint64_t windows, std::uint64_t keys) {
    const auto n = [&heap](std::uint64_t HeapFigures::*v) { return heap ? std::to_string((*heap).*v) : std::string("-"); };
    return "  memory: in-use=" + n(&HeapFigures::in_use) + " held=" + n(&HeapFigures::held) + " big=" + n(&HeapFigures::big)
           + " windows=" + std::to_string(windows) + " keys=" + std::to_string(keys);
}

// serve_pathb's status block, while the newest share held here is behind Monero. share_on: the height of the Monero block
// that share was made on; monero: this node's Monero tip; fresh: the blocks one share climbs at most (LaneParams::
// fresh_max). Within that reach the next template stands on the Monero tip (catchup_template) and there is no line; past it
// the template's parent is an older block, and no share made on it can be a Monero block. The node alone cannot tell a pool
// that stands from newer shares it has not been given: the line names both.
inline std::optional<std::string> status_behind_line(std::uint64_t share_on, std::uint64_t monero, std::uint64_t fresh) {
    using status_detail::u;
    if (monero <= share_on || monero - share_on <= fresh) return std::nullopt;
    return status_detail::fmt(
            "  behind Monero: the newest share this node holds is on Monero block %llu, Monero is at %llu: %llu blocks behind. "
            "The pool stood still or is slow, or this node has not taken its newer shares yet. A share climbs %llu blocks at "
            "most, and no work here can find a Monero block before it is level again; the recorded shares are paid by the "
            "blocks found after that",
            u(share_on), u(monero), u(monero - share_on), u(fresh));
}

// serve_pathb's status block: the receipts that wait here for a place in a carrier, and those that went without one or at
// the peers' door. A receipt dropped at the door is no end while a neighbour holds it: that one gives it again once a
// carrier shows it missing here.
struct ReceiptsStatus {
    std::uint64_t own = 0;                   // this node's own miners', outside the cap
    std::uint64_t others = 0, cap = 0;       // the other nodes', at most cap
    std::optional<std::uint64_t> oldest_bin; // the Monero block of the oldest one (none: none waits)
    std::uint64_t record = 0;                // the Monero block of the pool's newest share here
    std::uint64_t evicted = 0;               // others' receipts that went over the cap
    // dropped at the peers' door: frames over the frame meter, objects over the peer's rate of valid ones, jobs over a full
    // verify queue, jobs that waited too many for a token or for RandomX, for a missing input, for a RandomX key
    std::uint64_t frames = 0, objects = 0, queue = 0, parked = 0, input = 0, key = 0;
};
inline std::string receipts_line(const ReceiptsStatus& v) {
    using status_detail::u;
    const std::string age = !v.oldest_bin ? std::string("-")
                                          : std::to_string(v.record > *v.oldest_bin ? v.record - *v.oldest_bin : 0);
    return status_detail::fmt(
            "  receipts: waiting own=%llu others=%llu (at most %llu) oldest=%s blocks old, others over the cap=%llu | dropped at "
            "the peers' door: frames=%llu objects=%llu queue=%llu parked=%llu input=%llu key=%llu",
            u(v.own), u(v.others), u(v.cap), age.c_str(), u(v.evicted), u(v.frames), u(v.objects), u(v.queue), u(v.parked),
            u(v.input), u(v.key));
}

// serve_pathb's status block, while a node without a chain compares its servers' chains (Joiner::WaitState): how many, how
// many are left, the greatest chain so far, and the time that is left at most: each server's own limit less what it used,
// one after another. A limit is known as far as the server showed its chain. Not in it: this node's own hashing, the
// addresses not tried yet, and the headers asked again of a server that has its verdict (Joiner::raise_best), on its clock.
struct ComparisonStatus {
    bool stands = false;
    bool tries = false;  // an address of the lists was not tried yet
    bool level = true;   // the Monero view is level
    std::size_t servers = 0;
    std::size_t open = 0;
    std::optional<std::uint64_t> best_pos;
    std::uint64_t at_most_s = 0;
    bool own_leads = false;  // a chain it verified itself from the first position on; no server showed more
    bool own = false;        // such a chain, whatever a server showed
};
inline std::optional<std::string> status_comparison_line(const ComparisonStatus& c) {
    using status_detail::u;
    if (!c.stands) return std::nullopt;
    std::string s = c.own_leads
            ? "  comparing: this node works on a chain it verified itself from the first position, no server showed more so far"
            : c.own ? "  comparing: this node works on a chain it verified itself from the first position; a server showed more, "
                      "and that server's chain can replace it at the end"
                    : "  comparing: this node has not taken a chain of the pool yet and gives no job";
    s += status_detail::fmt(": it compares the chains of %zu server(s) first, %zu of them still to go", c.servers, c.open);
    if (c.best_pos) s += status_detail::fmt("; the greatest chain so far ends at position %llu", u(*c.best_pos));
    if (c.tries)
        s += "; an address of its lists is not tried yet";
    else if (!c.level)
        s += "; its Monero view is not level, and a server's chain that waits for that has no limit";
    else
        s += status_detail::fmt("; %llu s more at most, as far as those servers showed their chains; this node's own checks and "
                                "a last look at the newest shares of those already compared come on top",
                                u(c.at_most_s));
    return s;
}

// The pool's miners voted in rules that this program does not know (unknown_vote_at): they take effect at position `at`,
// the node's best tip is `pos`; interval_s: the seconds between two positions the pool aims at. In every status block, and
// in the log when the vote is seen, once a day from then on, and when the change is there. This node's best tip stays at the
// position before `at`: it gives no work for that one, for the nodes that have the rules would never place it. `there`: the
// change is there wherever this node's own chain stands (PathbNode::outdated); a node whose chain ends before the vote, or
// that has none, knows no position (no `at`).
inline std::string unknown_rules_line(const std::optional<std::uint64_t>& at_or_none, std::uint64_t pos, std::uint64_t interval_s,
                                      bool there = false) {
    using status_detail::u;
    const std::uint64_t at = at_or_none.value_or(0);
    if (there || pos + 1 >= at)
        return "new pool rules are in force" + (at_or_none ? status_detail::fmt(" from position %llu on", u(at)) : std::string())
               + ", and this program does not know them. This node gives no work and closes its miners' connections, so that "
                 "nobody works for nothing; the shares found before the change count as usual. Install the new program now.";
    return status_detail::fmt(
            "new pool rules were voted in, and this program does not know them. They take effect at position %llu, %llu positions "
            "after this node's newest share, about %llu hours of the pool's work. From that position on this node gives no work "
            "and closes its miners' connections. Install the new program before then.",
            u(at), u(at - pos), u((at - pos) * interval_s / 3600));
}
// When the log says it: at the first sight of the vote, then once a day, and once when the change is there (`now_there`),
// with a position or without one.
// The position is remembered while the vote is out of sight (a switch back below its last share): the same one again is no
// first sight, and its change is said once.
inline constexpr std::uint64_t kUnknownRulesEveryS = 24 * 3600;  // this node's own choice: a day
struct UnknownRulesClock {
    std::optional<std::uint64_t> at;
    bool there = false;  // the change at `at` was said
    std::uint64_t said_s = 0;
    // `now_at`: the position now (none: the node's own chain shows no such vote), now_s: the node's clock, now_there: the
    // change is there (PathbNode::outdated). True: the line is due.
    bool due(const std::optional<std::uint64_t>& now_at, std::uint64_t now_s, bool now_there = false) {
        if (!now_at && !now_there) return false;
        const bool same = at == now_at;
        if (same && (there || !now_there) && now_s < said_s + kUnknownRulesEveryS) return false;
        there = now_there || (same && there);
        at = now_at;
        said_s = now_s;
        return true;
    }
};

// serve_pathb's status block: the line after `  time: t=`: the first 16 hex digits of the current template's tip, the
// tip of the window_root= and mmr_root= that `status: up=` prints; "-": no template.
inline std::string status_roots_line(const std::array<std::uint8_t, 32>* tip) {
    std::string s = "  roots: tip=";
    if (tip == nullptr) return s + "-";
    static const char* const k = "0123456789abcdef";
    for (std::size_t i = 0; i < 8; ++i) {
        s.push_back(k[(*tip)[i] >> 4]);
        s.push_back(k[(*tip)[i] & 0x0f]);
    }
    return s;
}

// serve_pathb's status block: the end of the `window:` line: how many payees of the current template's split the spend
// floor leaves without an output, and the work they would have been paid for together: their weights after shares and
// merge-back (decimal).
inline std::string status_left_out_text(std::uint64_t payees, const std::string& work) {
    return status_detail::fmt(" floor-left-out=%llu floor-left-out-work=%s", status_detail::u(payees), work.c_str());
}

// The four lines in the order master prints them.
inline std::vector<std::string> kept_status_lines(const KeptStatusValues& v) {
    return {good_citizen_line(v), txpool_line(v), wire_rpc_line(v), find_path_line(v)};
}

}  // namespace c2pool::xmr::pathb
