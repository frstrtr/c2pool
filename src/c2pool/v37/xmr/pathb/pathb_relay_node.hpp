// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
// ---------------------------------------------------------------------------
// src/c2pool/v37/xmr/pathb/pathb_relay_node.hpp
// PathbRelayNode: the Path B relay node of one PathbNode over a link layer
// (RelayLinks; the shared carrier transport is pathb_relay_links.hpp).
//
//   dispatch     FB_HELLO 0x40 (ours on link up and in reply; nothing but
//                HELLO before a HELLO is accepted; a HELLO the node refuses
//                or closes: the link closed, no strike), FB_RECEIPTS 0x41,
//                FC_CARRIER 0x50, FC_GETCARRIER 0x51 / FC_GETHEADERS 0x52 /
//                FC_GETBUCKETS 0x54 (the reply frames sent), FC_HEADERS 0x53,
//                FC_BUCKETS 0x55; kept: FB_GETCTX / FB_CTX 0x43 / 0x44,
//                FB_PING / FB_PONG 0x48 / 0x49, FB_GETADDR / FB_ADDR
//                0x4c / 0x4d; every other opcode is counted as unknown and the
//                link kept (0x4a / 0x4b are not used here)
//   tokens       STRIKE: one token of the sender's invalid-object budget (the
//                CarrierDosBudget of its source: its bucket and the global
//                one); BAN: the source address banned for ban_seconds (a
//                source with no address: the link dropped); DROP, DEFER and
//                the HELLO outcomes: no token
//   threading    one node lock serializes every PathbNode call. The owner
//                thread runs the posted events (HELLO, family C requests and
//                replies, complete_carrier, apply_join). The verify workers
//                take the sender's token, then run begin_carrier and the
//                FB_RECEIPTS admission under the node lock (no token: the
//                parked list, retried; never a penalty). The join worker runs
//                attempt_join holding the node lock and releases it at every
//                wait (FC_* replies, wait_until, FB_GETCTX), around each
//                RandomX hash of the attempt and between its replay steps, so
//                the attempt's reads of the adopted state run under the lock
//   signs of     a thread of their own (live_loop): the PINGs, the silent
//   life         links' drops and the words about a long hold of the node
//                lock. It never takes the node lock, so they go on while the
//                owner and the maintenance thread wait for it; a link whose
//                reader waits for the owner is marked and is not silent
//   joiner       JoinTransport over the links: the reply frames of a request
//                reach its ticket (FC_HEADERS in request order, FC_CARRIER by
//                the asked ids, FC_BUCKETS by (peer, at)); a ticket of a
//                disconnected peer gets no frame
//   after HELLO  headers first from the best tip when the peer's HELLO tip is
//                not held (the node's own header work at the reply fetches or
//                keeps; best_cum_work is not read), again while it is not held
//                and no reply ended it; the pending set re-offered (FB_RECEIPTS,
//                at most 1 + R_MAX bodies a frame); a store (not joined, not
//                load-failed) whose catch-up got a reply with no header to a
//                request from position 0 offers the peer's HELLO tip to the
//                joiner
//   buckets      a DEFER naming a missing bucket: FC_GETBUCKETS at the named
//                carrier, one peer at a time (one assembly per (peer, at)); the
//                parked frames run again when a bin arrives, when a request
//                ends unserved, refused or abandoned, and when the best tip
//                moves after every peer was closed for the named carrier
//   transport    liveness (FB_PING / FB_PONG, LINK SILENT), discovery and the
//                peer book, the node nonce (self-connection, one link per node
//                pair), address bans, inbound and outbound links counted apart,
//                the async send queue, the verify pool, the parked cap,
//                partition_for, the dial targets and the seeds
//
// Every clock read goes through RelayClock. Header-only.
// ---------------------------------------------------------------------------
#pragma once

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#include "c2pool/v37/net_addr_ban.hpp"                  // is_addr_key
#include "c2pool/v37/xmr/relay/xmr_relay_native_ctx.hpp"  // verify_block_ctx, judge_block_ctx
#include "c2pool/v37/xmr/relay/xmr_relay_peerbook.hpp"  // PeerBook, dup_link_rule
#include "c2pool/v37/xmr/relay/xmr_relay_wire.hpp"      // FB_GETCTX / FB_CTX, FB_PING / FB_PONG, FB_GETADDR / FB_ADDR
#include "impl/xmr/wire/xmr_carrier_dos_budget.hpp"     // CarrierDosBudget
#include "c2pool/v37/xmr/pathb/pathb_ask_meter.hpp"     // FrameMeter, AskedRecord, RelayRecord

#include "c2pool/v37/xmr/pathb/pathb_join_link.hpp"
#include "c2pool/v37/xmr/pathb/pathb_node.hpp"
#include "c2pool/v37/xmr/pathb/pathb_waiting_shares.hpp"  // the own shares that wait, across a stop and a start

namespace c2pool::xmr::pathb {

namespace rly = ::c2pool::v37n::xmr::relay;

// ---------------------------------------------------------------------------
// The relay's clock: the transport timers only (keepalive, silence, HELLO
// timeout, bans, the parked retry, the join waits, the peer book's times) and
// the log lines' wall time.
// ---------------------------------------------------------------------------
struct RelayClock {
    std::function<std::uint64_t()> mono_ms;  // monotonic, milliseconds
    std::function<std::uint64_t()> wall_s;   // unix seconds (the peer book)
    std::function<std::uint64_t()> wall_ms;  // unix milliseconds, log lines only (t=); unset: wall_s() * 1000
    static RelayClock system() {
        RelayClock c;
        c.mono_ms = [] {
            return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                      std::chrono::steady_clock::now().time_since_epoch())
                                                      .count());
        };
        c.wall_s = [] {
            return static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
                            .count());
        };
        c.wall_ms = [] {
            return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                      std::chrono::system_clock::now().time_since_epoch())
                                                      .count());
        };
        return c;
    }
};

// A sum of work, decimal.
inline std::string work_dec(const U128& w) {
    unsigned __int128 v = (static_cast<unsigned __int128>(w.hi) << 64) | w.lo;
    std::string s;
    do {
        s.push_back(static_cast<char>('0' + static_cast<int>(v % 10)));
        v /= 10;
    } while (v != 0);
    std::reverse(s.begin(), s.end());
    return s;
}
// The log line of a peer's whole chain weighed against this node's (SwitchReport::weighed): what decided, and both sums.
inline std::string weighed_line(const Weighed& w) {
    const char* const how = w.by == WeighedBy::Start  ? "all their work"
                            : w.by == WeighedBy::Fork ? "their work above the last share they have in common"
                                                      : "their work at the Monero heights that both count";
    return std::string("relay: two chains weighed by ") + how + " (weighed=" + weighed_by_name(w.by) + "): this node's " +
           work_dec(w.ours) + ", the peer's " + work_dec(w.theirs) + ": " +
           (w.takes ? "the peer's is taken" : "this node's stays");
}

// P-40 (policy, ruling 23): the peers whose HELLO tails name the candidates before a join (two independent best-tip
// claims); flag --join-min-peers.
inline constexpr std::size_t kJoinMinPeersDefault = 2;
// --relay-park-retry-ms: its bounds (ms)
inline constexpr std::uint32_t kParkRetryMsMin = 100;
inline constexpr std::uint32_t kParkRetryMsMax = 2000;

// ---------------------------------------------------------------------------
// Options (the generic transport values of the old relay node, kept)
// ---------------------------------------------------------------------------
// The class of a Monero context want: an unsolicited receipt's (P-06), a relayed carrier's (P-07) or a join
// attempt's (P-07); each class has its own cap (PathbRelayOptions).
enum class CtxClass : std::uint8_t { Receipt = 0, Carrier = 1, Join = 2 };
// What of the node's own a Monero context want is for, when nothing else waits for it (drive_own_want): the oldest receipt
// that its lists leave out, or its template.
enum class OwnNeed : std::uint8_t { None, List, Template };

struct PathbRelayOptions {
    // links
    bool listen = false;
    std::string listen_host = "127.0.0.1";
    std::uint16_t listen_port = 0;                               // 0: an ephemeral port, read back by listen_port()
    std::vector<std::pair<std::string, std::uint16_t>> peers;    // permanent dial targets
    std::vector<std::pair<std::string, std::uint16_t>> seeds;    // discovery candidates (the caller's bootstrap list)
    std::size_t max_inbound = 101;                               // accepted links
    std::size_t max_inbound_per_addr = 1;
    std::size_t max_outbound = 12;                               // dialed links kept up
    std::size_t send_queue_bytes = 16u << 20;                    // per link (at least two FC_HEADERS frames + prefixes, P-14)
    std::uint32_t connect_timeout_ms = 3000;                     // discovery dials
    std::uint32_t hello_timeout_ms = 10000;
    // the invalid-object budget and the ban (unset: relay_budget_default at verify_threads and max_inbound +
    // max_outbound links)
    std::optional<::c2pool::xmr::DosPolicy> dos;
    std::optional<std::uint32_t> ban_seconds;
    // the frames that answer this node's own FC_GETCARRIER: verified under a credit of their own (P-21)
    std::uint32_t solicited_credits = 256;
    // P-15, the per-peer valid-object budget (unset: rate (1 + R_MAX) / T objects/s, capacity P-09 of the node)
    std::optional<double> peer_valid_rate;
    std::optional<double> peer_valid_capacity;
    // P-50, the claim-leaf alarm budget per peer (unset: (1 + R_MAX) / T alarms/s, burst 1 + R_MAX)
    std::optional<std::uint64_t> claim_alarm_rate_milli;  // P-50 refill, milli-alarms per second
    // P-40: the HELLO tails (connected peers past HELLO) a join attempt waits for
    std::size_t join_min_peers = kJoinMinPeersDefault;
    // the verify pool; verify_queue_max: of the peers' carriers that wait, and of their receipts, each (JobLines)
    std::size_t verify_threads = 1;
    std::size_t verify_queue_max = 4096;
    std::size_t parked_max = kRuledLaneParams.open_bins * (1 + kRuledLaneParams.r_max);  // --relay-parked-max
    std::uint32_t park_retry_ms = 500;  // --relay-park-retry-ms: a parked job's wait before its next try
    // the least time between two Monero tip events that count a failed keying for the jobs held on the seed (main:
    // --poll-ms, however fast the passes follow one another; 0: every event counts)
    std::uint32_t seed_fail_ms = 0;
    // the frame meter (0: relay_frame_meter_default): --relay-frame-rate-x (the multiple of the live rate),
    // --relay-frame-burst, --relay-frame-start, --relay-frame-keys
    std::uint64_t frame_rate_x = 0;
    std::uint64_t frame_burst = 0;
    std::uint64_t frame_start = 0;
    std::size_t frame_keys = 0;
    // the relay's own asks kept per peer (--relay-own-asks-max; 0: master's own bound, kAskedMax)
    std::size_t relay_own_asks_max = 0;
    // liveness (0: no PING sent or answered, no silence timeout)
    std::uint32_t keepalive_ms = 5000;
    std::uint32_t silence_timeout_ms = 25000;
    // discovery
    bool discovery = false;
    std::vector<std::string> self_hosts;
    std::vector<rly::PeerRecord> book_load;
    std::function<void(const std::vector<rly::PeerRecord>&)> book_save;
    rly::PeerBook::Limits book_limits{};
    std::uint32_t book_save_ms = 15000;
    std::uint32_t addr_reask_ms = 20000;
    std::uint32_t addr_answer_min_ms = 5000;
    std::uint16_t addr_want = 64;
    std::size_t addr_answer_max = 64;
    std::size_t addr_learn_per_answer = 64;
    std::size_t addr_learn_per_peer = 256;
    // Monero contexts (FB_GETCTX / FB_CTX)
    std::uint32_t ctx_retry_ms = 2000;
    std::uint32_t ctx_max_rounds = 30;
    // context blocks climbed per want: P-06 (Fresh + 1) for an unsolicited receipt, P-07 (k_alt) for a carrier
    // under verification (a relayed carrier's admission, a join's FB_GETCTX). Three classes of wants, each with its
    // own cap: unsolicited receipts ctx_want_max, relayed carriers ctx_join_depth, join attempts ctx_join_depth.
    std::uint32_t ctx_max_depth = static_cast<std::uint32_t>(relay_horizons(kRuledLaneParams).ctx_max_depth);
    std::uint32_t ctx_join_depth = static_cast<std::uint32_t>(kAltDepth);
    std::size_t ctx_want_max = 128;  // wants of unsolicited receipts held at once
    // P-13 (--relay-ctx-block-cap, raise only): a context block's cap above blob_cap_ctx(hf, Z); 0: blob_cap_ctx alone.
    // The cap is max(this, blob_cap_ctx(hf, Z) of the block's newest known ancestor) when its work is judged; FB_CTX
    // frames are read and served up to max(this, blob_cap_ctx at the node's view).
    std::uint64_t ctx_block_cap = 0;
    // false: no thread; the caller runs pump(), tick() and join_step()
    bool threads = true;
};

// The invalid-object budget at its Appendix P defaults: P-16 refill G = (1 + R_MAX) / (2 T) tokens/s (before the
// first upgrade epoch), P-17 per-address burst C = N verify workers, P-18 global burst G_b = n x C over n links
// (P-23 + P-24), P-19 ban B = ceil(G_b / G) s; the per-address refill G / n.
struct RelayBudget {
    ::c2pool::xmr::DosPolicy dos;
    std::uint32_t ban_seconds = 0;
};
inline RelayBudget relay_budget_default(std::size_t verify_workers, std::size_t links, const LaneParams& p = kRuledLaneParams) {
    const std::uint64_t num = 1 + p.r_max;  // G = num / den tokens/s
    const std::uint64_t den = 2 * p.carrier_interval_s;
    const std::uint64_t n = std::max<std::size_t>(links, 1);
    const std::uint64_t c = std::max<std::size_t>(verify_workers, 1);
    const double g = static_cast<double>(num) / static_cast<double>(den);
    RelayBudget b;
    b.dos.per_peer_capacity = static_cast<double>(c);
    b.dos.per_peer_refill = g / static_cast<double>(n);
    b.dos.global_capacity = static_cast<double>(n * c);
    b.dos.global_refill = g;
    b.ban_seconds = static_cast<std::uint32_t>((n * c * den + num - 1) / num);
    return b;
}
// P-21: the solicited credit's refill.
inline constexpr std::uint32_t kSolicitedRefillPerS = 8;

// The frame meter's multiple of the live rate (--relay-frame-rate-x).
inline constexpr std::uint64_t kFrameRateX = 3;
// The frame meter's defaults: rate = rate_x x (1 + R_MAX) / T; start = ceil(P-09 / (1 + R_MAX));
// burst = 2 x start + J_0 + P-47; keys = the RandomX budget's retention.
inline FrameMeterPolicy relay_frame_meter_default(std::uint64_t rate_x = kFrameRateX, const LaneParams& p = kRuledLaneParams) {
    const std::uint64_t per = 1 + p.r_max;
    const std::uint64_t start = (relay_horizons(p).pending_cap + per - 1) / per;
    FrameMeterPolicy f;
    f.rate = static_cast<double>(rate_x * per) / static_cast<double>(p.carrier_interval_s);
    f.start = static_cast<double>(start);
    f.burst = static_cast<double>(2 * start + journal_j0(p, kSealDepth) + waiting_cap_default());
    f.keys = ::c2pool::xmr::DosPolicy{}.retain_max;
    return f;
}

struct PathbRelayStats {
    std::atomic<std::uint64_t> hello_sent{0}, hello_ok{0}, hello_rejected{0}, hello_closed{0}, hello_timeout{0};
    std::atomic<std::uint64_t> hello_tag_mismatch{0}, hello_rules_mismatch{0}, hello_old_version{0};
    std::atomic<std::uint64_t> pre_hello_dropped{0}, unknown_opcodes{0}, malformed{0}, wrong_chain{0};
    std::atomic<std::uint64_t> strikes{0}, bans{0}, drops{0}, addr_bans{0}, banned_src_dropped{0};
    std::atomic<std::uint64_t> queue_dropped{0}, rx_deferred{0}, verify_threads{0};
    // queue_dropped by its places: a full verify queue, the full list of jobs that wait for a token or for RandomX, of each
    // a job of the longest line (JobLines; the jobs held for a key: seed_held_evicted, seed_held_expired)
    std::atomic<std::uint64_t> verify_queue_drops{0}, rx_park_drops{0};
    std::atomic<std::uint64_t> flood_frames{0}, reoffer_frames{0}, catchup_requests{0}, empty_store_offers{0};
    std::atomic<std::uint64_t> root_evidence_offers{0};  // root-evidence pairs queued (a pruned full node's root reply)
    std::atomic<std::uint64_t> bucket_requests{0}, parked_reruns{0}, rewalks{0}, solicited_jobs{0};
    std::atomic<std::uint64_t> owner_queue_hwm{0}, owner_waits{0};  // the owner's event queue: high-water mark; reader waits
    std::atomic<std::uint64_t> stale_events{0}, reoffer_paused{0}, p15_drops{0}, p15_counted{0}, rx_failures{0};
    // the frame meter: unsolicited carrier frames charged; frames over a bucket (dropped and counted); the relay's own
    // asks not sent again while they run; the asks of the next peer in turn after one ended unanswered
    std::atomic<std::uint64_t> frame_carrier_charged{0}, frame_dropped{0}, relay_asks_withheld{0};
    std::atomic<std::uint64_t> relay_turn_asks{0};
    // RandomX on a seed not keyed (no alarm): the jobs held by seed, run again when it is keyed, evicted at the cap
    std::atomic<std::uint64_t> rx_not_keyed{0}, seed_held_released{0}, seed_held_evicted{0}, seed_key_failed{0};
    // held jobs dropped at their second tip event with their seed's keying failed and the seed not keyed (no strike, no
    // ban); the steps of the keying releases (one pass over the sources' lists each)
    std::atomic<std::uint64_t> seed_held_expired{0}, seed_release_steps{0};
    std::atomic<std::uint64_t> tip_header_requests{0}, body_set_requests{0}, body_sets{0}, walk_placed{0};
    std::atomic<std::uint64_t> headers_ctx_deferred{0}, headers_ctx_reasks{0};  // header replies deferred on a P_r; asked again
    // replies to header requests retired at P-53, DROPped; header requests merged with an equal one in flight or waiting
    std::atomic<std::uint64_t> headers_retired_dropped{0}, header_wants_merged{0};
    // tip-header requests waiting or deferred that left at their peer's bound (P-47): their objects gone; the oldest
    std::atomic<std::uint64_t> header_wants_reclaimed{0}, header_wants_dropped{0};
    std::atomic<std::uint64_t> join_tickets{0}, join_attempts{0}, join_strikes{0}, join_waits{0};
    // join attempts that took a side branch's state from the server (a span on a side branch forking at a prefix node
    // below the root); of them: completed, not served
    std::atomic<std::uint64_t> join_side_attempts{0}, join_side_completed{0}, join_side_not_served{0};
    std::atomic<std::uint64_t> claim_alarms{0}, claim_alarm_drops{0};  // P-50: relayed frames' claim-leaf alarms; drops
    std::atomic<std::uint64_t> reoffer_done{0}, reoffer_last_ms{0}, reoffer_max_ms{0};  // re-offers finished; their time
    std::atomic<std::uint64_t> repend_offers{0}, repend_offered{0};  // switches whose re-pended receipts were relayed; receipts
    // peers' carriers that showed receipts missing which this node holds: the times they were given again; receipts
    std::atomic<std::uint64_t> gap_offers{0}, gap_offered{0};
    std::atomic<std::uint64_t> parked_receipts_sealed{0};  // parked receipts dropped (no strike) as their origin bin sealed
    std::atomic<std::uint64_t> parked_frames_sealed{0};    // parked carrier frames dropped (no strike) at their own bin's seal
    std::atomic<std::uint64_t> ctx_held{0};  // Monero-input DEFERs on a block the follower holds: no context asked
    // the catch-up's locator steps; a store not caught up: its peers' tips offered to the joiner after a catch-up step
    // stayed deferred on a P_r past kCtxTtlMs; join pairs released (their P_r resolved, a new peer, a want re-made);
    // when it caught up (ms; 0: not since start)
    std::atomic<std::uint64_t> catchup_steps{0}, catchup_join_offers{0}, join_releases{0}, caught_up_at_ms{0};
    std::atomic<std::uint64_t> receipts_parked{0}, parked_receipt_drops{0};  // DEFERred receipts parked; dropped over P-09
    // links dropped for a full send queue at a relay send: while the peer's re-offer pages; otherwise (live traffic)
    std::atomic<std::uint64_t> reoffer_queue_full{0}, live_queue_full{0};
    std::atomic<std::uint64_t> reoffer_cap_drops{0};  // receipts left out over the cap of a peer's re-offer queue (P-09)
    std::atomic<std::uint64_t> ping_tx{0}, ping_rx{0}, pong_tx{0}, pong_rx{0}, silent_drops{0}, ka_legacy{0}, ka_rearm{0};
    std::atomic<std::uint64_t> ctx_wanted{0}, ctx_asked{0}, ctx_rx{0}, ctx_resolved{0}, ctx_bad{0}, ctx_unknown_rx{0};
    std::atomic<std::uint64_t> ctx_over_cap{0};  // context blocks over P-13, dropped before hashing
    std::atomic<std::uint64_t> parked_index_pruned{0};  // prunes of the park index (frames that left the deferred store)
    std::atomic<std::uint64_t> ctx_gave_up{0}, ctx_served{0}, ctx_unknown_tx{0}, ctx_forged{0}, ctx_deferred{0}, ctx_unchecked{0};
    // a context want not made because there was no place for it (the times: an own need and a join's fetch ask again); join
    // attempts that ended NotServed after a block did not come, with no block named (the pair waits for none)
    std::atomic<std::uint64_t> ctx_refused{0}, join_fetch_unnamed{0};
    std::atomic<std::uint64_t> getaddr_tx{0}, getaddr_rx{0}, getaddr_throttled{0}, addr_tx{0}, addr_rx{0}, addr_unsolicited{0};
    std::atomic<std::uint64_t> addr_learned{0}, addr_ignored{0}, disc_dialed{0}, disc_dial_ok{0}, disc_dup_dropped{0};
    std::atomic<std::uint64_t> disc_bad{0}, disc_self{0}, disc_saves{0}, disc_expired{0};
    std::atomic<std::uint64_t> self_conn{0}, self_skipped{0}, dup_deferred{0};
    std::atomic<std::uint64_t> dials{0}, dial_fail{0}, over_cap{0};
};

// For the status line alone: how long the node held a template without a RandomX seed, of which no job is given. Added up
// over the passes of the serve loop, each with its own time; it reads no clock.
struct NoSeedTime {
    std::uint64_t all_ms = 0;   // since start
    std::uint64_t this_ms = 0;  // without a break up to the last pass (0: the template has its seed, or none is held)

    // A pass at t_ms, with the job source: the time since the pass before goes by what that one found.
    template <class Jobs>
    void at(std::uint64_t t_ms, const Jobs& jobs) {
        const std::uint64_t gone = without_ ? t_ms - std::min(t_ms, at_ms_) : 0;
        without_ = jobs.has_template() && !jobs.has_template_seed();
        all_ms += gone;
        this_ms = without_ ? this_ms + gone : 0;
        at_ms_ = t_ms;
    }

private:
    bool without_ = false;
    std::uint64_t at_ms_ = 0;
};

// ---------------------------------------------------------------------------
// The link layer the relay node runs on (pathb_relay_links.hpp binds it to
// the shared carrier transport; a KAT binds a fake).
// ---------------------------------------------------------------------------
class RelayLinks {
public:
    using FrameFn = std::function<void(std::uint64_t peer, const std::vector<std::uint8_t>& frame)>;
    using EventFn = std::function<void(std::uint64_t peer, bool up)>;
    virtual ~RelayLinks() = default;
    // frame: a frame with frame[0] < 0x80; control: frame[0] >= 0x80; event: a link up / down
    virtual void bind(FrameFn frame, FrameFn control, EventFn event) = 0;
    virtual void configure(const PathbRelayOptions& o) = 0;
    virtual bool listen(const std::string& host, std::uint16_t port) = 0;
    virtual std::uint16_t listen_port() const = 0;
    virtual std::uint64_t dial(const std::string& host, std::uint16_t port) = 0;  // the new link; 0: failed
    virtual bool send_to(std::uint64_t peer, const std::vector<std::uint8_t>& frame) = 0;
    virtual void disconnect(std::uint64_t peer) = 0;
    virtual void ban_key(std::uint64_t key, std::uint32_t seconds) = 0;  // every link from key dropped
    virtual bool is_banned_key(std::uint64_t key) = 0;
    virtual std::uint64_t addr_key(std::uint64_t peer) const = 0;  // 0: none (127.0.0.1, ::1, gone)
    virtual bool is_inbound(std::uint64_t peer) const = 0;
    virtual bool has_peer(std::uint64_t peer) const = 0;
    virtual std::vector<std::uint64_t> peer_ids() const = 0;
    virtual std::size_t conns_from(std::uint64_t key) const = 0;
    virtual std::string remote_ip(std::uint64_t peer) const = 0;
    virtual std::size_t n_peers() const = 0;
    virtual void stop() = 0;
    // the bytes queued on a link and the per-link bound (0: not known)
    virtual std::size_t queued_bytes(std::uint64_t) const { return 0; }
    virtual std::size_t send_queue_limit() const { return 0; }
    // the links the transport dropped because a send would have passed the bound (cumulative)
    virtual std::uint64_t queue_full_drops() const { return 0; }
};

// The node's Monero contexts for FB_GETCTX / FB_CTX (the caller binds them to
// its native node and its follower).
struct PathbCtxSource {
    // a block body the node holds (served for FB_GETCTX; tried first for its own wants)
    std::function<bool(const Hash32& id, std::vector<std::uint8_t>& blob)> block_blob;
    // the node's own verified chain index (the work behind a served block)
    rly::CtxChainSource chain;
    // RandomX of a served block's hashing blob
    rly::CtxHashFn rx;
    // a served block judged usable: into the follower
    std::function<void(const rly::BlockCtx& b, const std::vector<std::uint8_t>& blob)> accept;
    // P-13 at the node's view (its index tip): blob_cap_ctx(hf, Z) of a child of the tip; unset or 0: hf 16, Z = zone(16)
    std::function<std::uint64_t()> view_cap;
};

// ---------------------------------------------------------------------------
// What one hold of the node lock works on, for the words about the long ones.
// Words and counters only: nothing decides by it.
// ---------------------------------------------------------------------------
enum class HoldKind : std::uint8_t {
    Headers,   // a header page (FC_HEADERS)
    Held,      // a placed carrier with the held ones that waited for it, all of them in one hold
    Walk,      // a walked branch bound and placed
    TakeOver,  // a peer's chain taken over
    Prune,     // the prune step
    Own,       // an own share, with the held ones that waited for it: these are not told apart here, and the next hold
               // that asks for them (the tick, a placed carrier) takes over their results
    Else
};
inline constexpr std::size_t kHoldKinds = static_cast<std::size_t>(HoldKind::Else) + 1;
inline const char* hold_kind_name(HoldKind k) noexcept {
    switch (k) {
        case HoldKind::Headers: return "header-page";
        case HoldKind::Held: return "held-chain";
        case HoldKind::Walk: return "walked-branch";
        case HoldKind::TakeOver: return "take-over";
        case HoldKind::Prune: return "prune";
        case HoldKind::Own: return "own-share";
        case HoldKind::Else: break;
    }
    return "else";
}
// A hold longer than this (ms) is long: it is said while it lasts, and counted (policy, words only).
inline constexpr std::uint64_t kLongHoldMs = 1000;

// ---------------------------------------------------------------------------
// The node lock: FIFO order, so a waiting owner event runs as soon as the
// join worker or a verify worker lets the lock go.
// ---------------------------------------------------------------------------
class RelayNodeLock {
public:
    struct Hold {
        std::uint64_t ms = 0;
        HoldKind kind = HoldKind::Else;
    };
    struct LongHolds {
        std::uint64_t n = 0;
        std::uint64_t max_ms = 0;
    };
    // The clock (ms) of the busy total (unset: none kept).
    void set_clock(std::function<std::uint64_t()> c) { clock_ = std::move(c); }
    void lock(HoldKind kind = HoldKind::Else) {
        std::unique_lock<std::mutex> l(m_);
        const std::uint64_t t = next_++;
        cv_.wait(l, [&] { return serving_ == t; });
        held_ = true;
        kind_ = kind;
        if (clock_) since_ = clock_();
    }
    void unlock() {
        {
            std::lock_guard<std::mutex> l(m_);
            if (held_ && clock_) {
                const std::uint64_t n = clock_();
                const std::uint64_t ms = n > since_ ? n - since_ : 0;
                busy_ += ms;
                if (ms > kLongHoldMs) {
                    LongHolds& k = long_[static_cast<std::size_t>(kind_)];
                    ++k.n;
                    k.max_ms = std::max(k.max_ms, ms);
                }
                if (said_) ended_ = Hold{ms, kind_};
            }
            said_ = false;
            held_ = false;
            ++serving_;
        }
        cv_.notify_all();
    }
    // The node's own processing: the time the lock was held (ms), the hold in progress included (the template gate's
    // delivery clock leaves it out, E-194).
    std::uint64_t busy_ms() {
        std::lock_guard<std::mutex> l(m_);
        if (!held_ || !clock_) return busy_;
        const std::uint64_t n = clock_();
        return busy_ + (n > since_ ? n - since_ : 0);
    }
    // The holder: this hold works on `k` from now on.
    void set_kind(HoldKind k) {
        std::lock_guard<std::mutex> l(m_);
        kind_ = k;
    }
    // The holder: there was no `k` in this hold after all.
    void not_kind(HoldKind k) {
        std::lock_guard<std::mutex> l(m_);
        if (kind_ == k) kind_ = HoldKind::Else;
    }
    // The hold in progress, once, as soon as it is long; said_end: the end of the one given here last, once. One caller
    // (the thread that says them), said_end first: so no end is lost between two holds.
    std::optional<Hold> say_long() {
        std::lock_guard<std::mutex> l(m_);
        if (!held_ || !clock_ || said_) return std::nullopt;
        const std::uint64_t n = clock_();
        if (n <= since_ || n - since_ <= kLongHoldMs) return std::nullopt;
        said_ = true;
        return Hold{n - since_, kind_};
    }
    std::optional<Hold> said_end() {
        std::lock_guard<std::mutex> l(m_);
        return std::exchange(ended_, std::nullopt);
    }
    // The long holds since the start, by HoldKind.
    std::array<LongHolds, kHoldKinds> long_holds() {
        std::lock_guard<std::mutex> l(m_);
        return long_;
    }

private:
    std::mutex m_;
    std::condition_variable cv_;
    std::uint64_t next_ = 0;
    std::uint64_t serving_ = 0;
    std::function<std::uint64_t()> clock_;
    bool held_ = false;
    std::uint64_t since_ = 0;
    std::uint64_t busy_ = 0;
    HoldKind kind_ = HoldKind::Else;  // of the hold in progress
    bool said_ = false;               // ... and whether say_long gave it
    std::optional<Hold> ended_;       // the end of a hold that say_long gave
    std::array<LongHolds, kHoldKinds> long_{};
};

// ---------------------------------------------------------------------------
// PathbRelayNode
// ---------------------------------------------------------------------------
class PathbRelayNode {
public:
    using LogFn = std::function<void(const std::string&)>;
    static constexpr std::size_t kMaxVerifyThreads = 16;

    PathbRelayNode(PathbRelayOptions o, RelayLinks& links, RelayClock clock = RelayClock::system(), LogFn log = {})
        : o_(std::move(o)), links_(links), clock_(std::move(clock)), log_(std::move(log)), budget_(budget_of(o_)),
          dos_(budget_.dos), port_(*this) {
        lock_.set_clock([this] { return now_ms(); });
        solicited_ = static_cast<double>(o_.solicited_credits);
        std::random_device rd;
        do {
            nonce_ = ((static_cast<std::uint64_t>(rd()) << 32) | rd()) ^ clock_.mono_ms();
        } while (nonce_ == 0);
    }
    ~PathbRelayNode() { stop(); }
    PathbRelayNode(const PathbRelayNode&) = delete;
    PathbRelayNode& operator=(const PathbRelayNode&) = delete;

    // ---- binding ----
    // The node's I/O: send, flood and fetch_context go through this relay; the
    // join worker's RandomX runs with the node lock released.
    PathbNodeIo bind_io(PathbNodeIo io) {
        PathbNodeIo out = std::move(io);
        out.send = [this](std::uint64_t peer, const std::vector<std::uint8_t>& f) { node_send(peer, f); };
        out.ask_room = [this](std::uint64_t peer) { return ask_room(peer); };
        out.given_again = [this](std::uint64_t peer, const Hash32& id, std::uint64_t h) {
            std::lock_guard<std::mutex> lk(omtx_);
            const auto it = given_.find(peer);
            return it != given_.end() && it->second.since(id, h);
        };
        out.given_enough = [this](std::uint64_t peer, std::uint64_t h) {
            std::lock_guard<std::mutex> lk(omtx_);
            const auto it = given_.find(peer);
            return it != given_.end() && it->second.enough(h, gap_frames_most(p_));
        };
        out.flood = [this](const std::vector<std::uint8_t>& f, std::optional<std::uint64_t> except) { node_flood(f, except); };
        out.fetch_context = [this](const Hash32& id, std::uint64_t timeout_s) {
            const bool came = fetch_context(id, timeout_s);
            join_unfetched_ = !came;
            return came;
        };
        auto rx = std::move(out.verify);
        out.verify = [this, rx = std::move(rx)](const HashingBlob& b, std::uint64_t d, const Hash32& seed) {
            if (!rx) return false;
            const JoinRelease r(*this);
            const bool ok = rx(b, d, seed);
            rx_ok_++;  // a hash computed (the RandomX alarm's recovery)
            return ok;
        };
        return out;
    }
    // The node this relay serves, built with bind_io's I/O. Before start().
    void attach(PathbNode& n) {
        node_ = &n;
        n.set_key_clock(clock_.mono_ms);
        {
            std::lock_guard<std::mutex> lk(kmtx_);
            // 2 x the node's deferred cap (2 x P-47 by default)
            asked_.set_max(2 * static_cast<std::size_t>(n.deferred_cap()));
        }
        n.set_join_transport(&port_);
        n.set_join_step([this] { const JoinRelease r(*this); });
        n.set_inbound_idle([this] { return inbound_idle(); });
        n.set_catchup_claim([this] { return catchup_claim_open(); });
        const PathbNodeConfig& c = n.config();
        chain_id_ = c.identity.chain_id;
        p_ = c.p;
        buffers_ = c.buffers;
        headers_frame_ = n.frame_bytes_headers();
        bucket_frame_ = c.bucket_policy.frame_bytes;
        abandon_s_ = c.abandon_timeout_s;
        header_max_ = static_cast<std::uint16_t>(std::clamp<std::uint64_t>(c.journal_depth, 1, UINT16_MAX));
        valid_rate_ = o_.peer_valid_rate.value_or(static_cast<double>(1 + p_.r_max) / static_cast<double>(p_.carrier_interval_s));
        valid_cap_ = o_.peer_valid_capacity.value_or(
                static_cast<double>(c.pending_cap != 0 ? c.pending_cap : relay_horizons(c.p).pending_cap));
        claim_budget_ = ClaimAlarmBudget(p_, o_.claim_alarm_rate_milli.value_or(0));
    }
    // Before start(): called after every hold of the node lock that moved the best tip, whatever moved it: a carrier
    // placed, a switch, an adoption, an own share; and after one that found the template gate open where the hold before
    // it left it shut (PathbNode::gate_shut), though no tip moved: a job can be given from then on; and after one that
    // raised the node's work mark (PathbNode::work_mark): the held template gives no job any more. Once a hold, on the
    // thread that held it, the node lock let go before; that thread can hold locks of its own, so the hook may take none
    // but its own. The serve loop's wake (pathb_serve_wake.hpp).
    void set_on_best_moved(std::function<void()> f) {
        const NodeGuard g(*this);
        if (node_ != nullptr) {
            best_told_ = node_->tree().best().id;
            mark_told_ = node_->work_mark();
        }
        on_best_moved_ = std::move(f);
    }
    // How often the gate opened since then: the serve loop asks for a template at each.
    std::uint64_t gate_opens() const noexcept { return gate_opens_.load(); }
    // This thread holds the node lock (the KATs).
    bool holds_node() const noexcept { return t_node_held == this; }
    // The context source; its RandomX call leaves every exception as RandomxFailure (node-internal).
    void set_ctx_source(PathbCtxSource s) {
        if (s.rx)
            s.rx = [this, rx = std::move(s.rx)](const std::vector<std::uint8_t>& blob, const Hash32& seed, Hash32& pow) {
                bool ok = false;
                try {
                    ok = rx(blob, seed, pow);
                } catch (const RandomxFailure&) {
                    throw;
                } catch (const std::exception& e) {
                    throw RandomxFailure(e.what());
                } catch (...) {
                    throw RandomxFailure("RandomX: unknown failure");
                }
                rx_ok_++;
                return ok;
            };
        ctx_ = std::move(s);
    }
    // Manual mode: called while a ticket or a wait has nothing to read (deliver one message; false: nothing moved).
    void set_drive(std::function<bool()> f) { drive_ = std::move(f); }

    // ---- lifecycle ----
    bool start(std::string& why) {
        if (node_ == nullptr) {
            why = "relay: no node attached";
            return false;
        }
        if (o_.park_retry_ms < kParkRetryMsMin || o_.park_retry_ms > kParkRetryMsMax) {
            why = "relay: park retry " + std::to_string(o_.park_retry_ms) + " ms outside " + std::to_string(kParkRetryMsMin) +
                  " .. " + std::to_string(kParkRetryMsMax) + " ms";
            return false;
        }
        {
            FrameMeterPolicy f = relay_frame_meter_default(o_.frame_rate_x != 0 ? o_.frame_rate_x : kFrameRateX);
            if (o_.frame_burst != 0) f.burst = static_cast<double>(o_.frame_burst);
            if (o_.frame_start != 0) f.start = static_cast<double>(o_.frame_start);
            if (o_.frame_keys != 0) f.keys = o_.frame_keys;
            meter_.set_policy(f);
            std::lock_guard<std::mutex> lk(kmtx_);
            relay_asked_.set_max(o_.relay_own_asks_max != 0 ? o_.relay_own_asks_max : kAskedMax);
        }
        if (o_.send_queue_bytes < 2 * (headers_frame_ + 4)) {
            why = "relay: send queue " + std::to_string(o_.send_queue_bytes) + " B below two FC_HEADERS frames with their "
                  "length prefixes (2 x " + std::to_string(headers_frame_ + 4) + " B)";
            return false;
        }
        running_ = true;
        links_.configure(o_);
        links_.bind([this](std::uint64_t p, const std::vector<std::uint8_t>& f) { receive(p, f); },
                    [this](std::uint64_t p, const std::vector<std::uint8_t>& f) { on_control(p, f); },
                    [this](std::uint64_t p, bool up) { peer_event(p, up); });
        if (o_.listen) {
            if (!links_.listen(o_.listen_host, o_.listen_port)) {
                why = "relay: cannot listen on " + o_.listen_host + ":" + std::to_string(o_.listen_port);
                return false;
            }
            const std::uint16_t lp = links_.listen_port();
            const bool wild = o_.listen_host.empty() || o_.listen_host == "0.0.0.0";
            if (!wild) self_keys_.insert(rly::peer_key(o_.listen_host, lp));
            if (wild || o_.listen_host == "127.0.0.1") self_keys_.insert(rly::peer_key("127.0.0.1", lp));
            if (wild)
                for (const std::string& h : o_.self_hosts) self_keys_.insert(rly::peer_key(h, lp));
        }
        {
            std::lock_guard<std::mutex> lk(tmtx_);
            for (const auto& [h, pt] : o_.peers) {
                if (self_keys_.count(rly::peer_key(h, pt)) != 0) {
                    st_.self_skipped++;
                    log("relay: peer " + rly::peer_key(h, pt) + " is THIS node (our listen address) -> never dialed");
                    continue;
                }
                Target t;
                t.host = h;
                t.port = pt;
                targets_.push_back(t);
                listed_[rly::peer_key(h, pt)] = Listed{h, pt};
            }
        }
        if (o_.discovery) {
            book_.set_limits(o_.book_limits);
            const std::uint64_t now = clock_.wall_s();
            for (const std::string& k : self_keys_) {
                const auto c = k.rfind(':');
                book_.mark_self(k.substr(0, c), static_cast<std::uint16_t>(std::stoul(k.substr(c + 1))));
            }
            book_.load(o_.book_load, now);
            for (const auto& [h, pt] : o_.seeds) book_.learn(h, pt, now, now);
            book_.take_dirty();
            std::lock_guard<std::mutex> lk(tmtx_);
            for (const auto& [h, pt] : o_.seeds)
                if (const std::string k = rly::peer_key(h, pt); self_keys_.count(k) == 0)
                    listed_.emplace(k, Listed{h, pt});
        }
        disc_slow_ms_ = disc_saved_ms_ = live_tick_ms_ = upkeep_ms_ = now_ms();
        if (o_.threads) {
            const std::size_t n = std::clamp<std::size_t>(o_.verify_threads, 1, kMaxVerifyThreads);
            st_.verify_threads = n;
            owner_ = std::thread([this] { owner_loop(); });
            for (std::size_t i = 0; i < n; ++i) verify_.emplace_back([this] { verify_loop(); });
            join_ = std::thread([this] { join_loop(); });
            maint_ = std::thread([this] { maint_loop(); });
            live_ = std::thread([this] { live_loop(); });
        } else {
            st_.verify_threads = 1;
        }
        return true;
    }

    void stop() {
        if (!running_.exchange(false)) return;
        { const std::lock_guard<std::mutex> lk(emtx_); }  // a waiter on ecv_ / fcv_ sees running_ false
        { const std::lock_guard<std::mutex> lk(lmtx_); }  // ... and the one on lcv_
        ecv_.notify_all();
        fcv_.notify_all();
        vcv_.notify_all();
        jcv_.notify_all();
        kcv_.notify_all();
        ccv_.notify_all();
        mcv_.notify_all();
        lcv_.notify_all();
        if (join_.joinable()) join_.join();
        for (std::thread& t : verify_)
            if (t.joinable()) t.join();
        verify_.clear();
        if (owner_.joinable()) owner_.join();
        if (maint_.joinable()) maint_.join();
        if (live_.joinable()) live_.join();  // before the links end: it sends on them and drops them
        links_.stop();
        if (o_.discovery) save_book(true);
    }

    // Runs fn(node) under the node lock (the stratum, the miner, the template routine, a status line).
    template <class F>
    auto with_node(F&& fn) {
        // its caller names no kind; the prune step is known by what it returns
        using R = std::decay_t<std::invoke_result_t<F&, PathbNode&>>;
        const NodeGuard g(*this, false, std::is_same_v<R, PathbNode::PruneReport> ? HoldKind::Prune : HoldKind::Else);
        return fn(*node_);
    }
    // The two that take no node lock, on any thread: a job, which is made from the template alone (PathbNode::make_job),
    // and the node's work mark, which says whether that template still stands. The job source's two functions.
    std::optional<PathbJob> make_job(const PathbTemplate& t, const PathbSession& s) {
        return PathbNode::make_job(t, s);
    }
    std::uint64_t work_mark() const noexcept { return node_ != nullptr ? node_->work_mark() : 0; }
    // The counts of the templates' keys, for the status block: they take none either.
    KeySets key_sets() const noexcept { return node_ != nullptr ? node_->key_sets() : KeySets{}; }
    // ---- the node's own shares (a miner's, the CPU miner's; the caller's thread) ----
    // One share judged under the node lock (PathbNode::on_own_share). One that waits for an input is no end: it takes a
    // peer's object's way: a receipt into the receipt park, a carrier into the deferred store, indexed under its cause,
    // the input asked of a peer (never of this node), run again when the input is held. It is outside the caps of both
    // (P-09, P-47): the hashes this node can make while its bin is open bound it (PendingReceipt::own), not the miners'
    // submit budget. A RandomxFailure leaves to the caller, as before (the own-share runner keeps the share).
    NodeEventResult own_share(const PathbJob& job, std::uint32_t nonce, const Hash32& pow_hash, std::uint64_t tag = 0) {
        NodeEventResult r;
        Effects fx;
        {
            const NodeGuard g(*this, false, HoldKind::Own);
            r = node_->on_own_share(job, nonce, pow_hash, tag);
            if (r.action != NodeAction::Parked && r.action != NodeAction::NodeInternal) return r;
            ReceiptBodyV3 body = job.body;
            body.blob.nonce = nonce;
            Job j{Job::Kind::Receipt, PathbNode::kOwnPeer, PathbNode::kOwnPeer,
                  encode_fb_receipts(chain_id_, std::vector<ReceiptBodyV3>{body}, p_).value_or(std::vector<std::uint8_t>{}), 0,
                  false, true};
            j.own_id = r.own_id;
            j.tag = tag;
            j.origin_h = job.h;
            own_settled_locked(j, r, fx);
            if (r.action == NodeAction::NodeInternal && parked_receipts_.count(receipt_key(j.frame)) != 0) {  // it waits
                r.action = NodeAction::Parked;
                r.own_refused.clear();
            }
        }
        run_effects(fx);
        return r;
    }
    // The own shares whose end came after their submit, since the last call: why each does not count (empty: it counts).
    std::vector<PathbNode::OwnEnd> take_own_ends() {
        const NodeGuard g(*this);
        std::vector<PathbNode::OwnEnd> out = node_->take_own_ends();
        out.insert(out.end(), own_ends_.begin(), own_ends_.end());
        own_ends_.clear();
        return out;
    }
    // The own shares that wait for an input now (in memory: an ordered stop writes them, own_unplaced).
    std::size_t own_waiting() {
        std::size_t n = 0;
        {
            const NodeGuard g(*this);
            n = node_->own_deferred();
            for (const auto& [key, e] : parked_receipts_) n += e.second.own() ? 1 : 0;
        }
        std::lock_guard<std::mutex> lk(vmtx_);
        for (const auto* q : {&own_q_, &own_retry_})
            for (const Job& j : *q) n += j.own() ? 1 : 0;
        return n;
    }
    // ---- ... across a stop and a start (pathb_waiting_shares.hpp) ----
    // Every own share that waits here and has no place on the pool's chain yet, a row each: what the node holds
    // (PathbNode::own_unplaced), the receipt park, the own queues and the jobs under way. After stop() nothing of it moves.
    std::vector<WaitingShare> own_unplaced() {
        std::vector<WaitingShare> out;
        const NodeGuard g(*this);
        for (const PathbNode::Unheld& u : node_->own_unplaced())
            if (std::optional<WaitingShare> w = waiting_share(chain_id_, p_, u.body, u.h)) out.push_back(std::move(*w));
        const auto add = [&](const Job& j) {
            if (std::vector<std::uint8_t> f = j.own() ? receipt_frame(j) : std::vector<std::uint8_t>{}; !f.empty())
                out.push_back(WaitingShare{j.own_id, j.origin_h, std::move(f)});
        };
        for (const auto& [key, e] : parked_receipts_) add(e.second);
        std::lock_guard<std::mutex> lk(vmtx_);
        for (const auto* q : {&own_q_, &own_retry_, &own_run_})
            for (const Job& j : *q) add(j);
        return out;
    }
    // Before start(), so before a link can come up: the rows that the last ordered stop wrote. Each is this node's own from
    // now on, so a peer's copy that comes first is no other's share; then it is judged as any receipt, its RandomX included,
    // by the own queue (run_own), the oldest bin first, one hash a hold of the node lock: a miner's job waits for one of them
    // at the most. It comes back as a receipt, never as the pool's next share. No connection has it: the miner that found it
    // is gone, and a connection of the same number is another one's. One whose bin the pool's chain has closed ends here.
    struct TakenBack {
        std::size_t judged = 0;
        std::size_t closed = 0;
    };
    TakenBack take_back(std::vector<WaitingShare> rows) {
        TakenBack out;
        std::stable_sort(rows.begin(), rows.end(), [](const WaitingShare& a, const WaitingShare& b) { return a.h < b.h; });
        std::vector<Job> jobs;
        {
            const NodeGuard g(*this);
            const std::optional<std::uint64_t> H = node_->best_record();
            for (WaitingShare& w : rows) {
                if (H && !open_at(*H, w.h, p_.open_bins)) {
                    ++out.closed;
                    continue;
                }
                node_->note_own(w.id, w.h);
                Job j{Job::Kind::Receipt, PathbNode::kOwnPeer, PathbNode::kOwnPeer, std::move(w.frame), 0, false, true};
                j.own_id = w.id;
                j.origin_h = w.h;
                jobs.push_back(std::move(j));
            }
        }
        out.judged = jobs.size();
        for (Job& j : jobs) enqueue_job(std::move(j));
        return out;
    }

    // ---- the link layer's handlers ----
    // A frame from `peer` (a reader thread, or the KAT).
    void receive(std::uint64_t p, const std::vector<std::uint8_t>& f) {
        note_rx(p);
        if (f.empty()) {
            st_.malformed++;
            return;
        }
        const std::uint8_t op = f[0];
        if (op == kOpFbHello) {
            wait_up_gate(p);
            HelloLink link;  // the link's addresses as the HELLO arrives (its down event may run before the owner)
            {
                std::lock_guard<std::mutex> lk(pmtx_);
                const auto it = peers_.find(p);
                if (it != peers_.end()) {
                    it->second.hello_posted = true;
                    link.out_host = it->second.out_host;
                    link.out_port = it->second.out_port;
                }
            }
            if (link.out_host.empty()) link.remote_ip = links_.remote_ip(p);
            else if (o_.discovery) link.good = book_.answered(link.out_host, link.out_port);
            post_from(p, [this, p, f, link] { handle_hello(p, f, link); }, [this, p, f, link] { hello_gone(p, f, link); });
            return;
        }
        bool ok = false, posted = false;
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            const auto it = peers_.find(p);
            ok = it != peers_.end() && it->second.hello_ok;
            posted = it != peers_.end() && it->second.hello_posted;
        }
        if (!ok && posted) {  // its HELLO waits on the owner: the frame goes after it
            post_from(p, [this, p, f] {
                if (!hello_ok(p)) {
                    st_.pre_hello_dropped++;
                    return;
                }
                dispatch(p, f, true);
            });
            return;
        }
        if (!ok) {
            st_.pre_hello_dropped++;
            return;
        }
        dispatch(p, f, false);
    }
    // A frame from a HELLO-ok link (`owner`: run on the owner thread, after the link's HELLO).
    void dispatch(std::uint64_t p, const std::vector<std::uint8_t>& f, bool owner) {
        const auto run = [&](std::function<void()> fn) {
            if (owner)
                fn();
            else
                post_from(p, std::move(fn));
        };
        // a frame the node judges: received and not judged until its event runs (E-193)
        const auto judge = [&](std::function<void()> fn) {
            if (owner) {
                fn();
                return;
            }
            ++rx_events_;
            post_from(p, [this, fn = std::move(fn)] {
                --rx_events_;
                fn();
            }, [this] { --rx_events_; });
        };
        const std::uint8_t op = f[0];
        switch (op) {
            case kOpFbPing:
            case kOpFbPong:
                if (o_.keepalive_ms == 0) break;
                on_ping(p, f);
                return;
            case kOpFbGetAddr:
                if (!o_.discovery) break;
                on_getaddr(p, f);
                return;
            case kOpFbAddr:
                if (!o_.discovery) break;
                on_addr(p, f);
                return;
            case kOpFbGetCtx: run([this, p, f] { serve_getctx(p, f); }); return;
            case kOpFbCtx: judge([this, p, f] { on_ctx(p, f); }); return;
            case kOpFbReceipts:
                if (f.size() > 1 && f[1] != kFrameVersion2) break;  // the old receipts v2 frame: unknown
                if (!meter_take(p)) return;  // the frame meter: one unit per wire frame, over the bucket dropped
                on_receipts_frame(p, f);
                return;
            case kOpFcCarrier: {
                if (route_reply(p, f)) return;
                if (f.size() > buffers_.frame) {  // above the frame buffer (P-11): DROP, before parsing
                    token(p, FrameToken::Drop);
                    return;
                }
                const CarrierReply k = carrier_reply(p, f);
                if (k == CarrierReply::BodySet) {
                    judge([this, p, f] { handle_body_set(p, f); });
                    return;
                }
                if (k == CarrierReply::None) {  // the frame meter: an unsolicited carrier frame, one unit
                    st_.frame_carrier_charged++;
                    if (!meter_take(p)) return;
                }
                Job j{Job::Kind::Carrier, p, src_of(p), f, 0, k == CarrierReply::Solicited};
                j.arrival = arrival_now();  // the template gate's clock for a reply (E-194); an unasked one: sent now
                enqueue_job(std::move(j));
                return;
            }
            case kOpFcHeaders: {
                bool node_reply = false;  // the frame answers this node's own request in link order
                if (route_reply(p, f, &node_reply)) return;
                ++rx_events_;  // not judged until handle_headers has the node lock: its hashes come before
                if (owner)
                    page_in(p, f, node_reply);
                else
                    post_from(p, [this, p, f, node_reply] { page_in(p, f, node_reply); }, [this] { --rx_events_; });
                return;
            }
            case kOpFcBuckets:
                if (route_reply(p, f)) return;
                judge([this, p, f] { handle_buckets(p, f); });
                return;
            case kOpFcGetCarrier:
            case kOpFcGetHeaders:
            case kOpFcGetBuckets: run([this, p, f] { serve_request(p, f); }); return;
            default: break;
        }
        st_.unknown_opcodes++;  // FB_BLOCK_WON 0x42, 0x45-0x47, 0x4a / 0x4b, receipts v2, any other: counted, the link kept
    }
    // A frame with frame[0] >= 0x80: not handled here (counted, the link kept).
    void on_control(std::uint64_t p, const std::vector<std::uint8_t>&) {
        note_rx(p);
        st_.unknown_opcodes++;
    }
    // A link up (the accepting / dialing thread) or down (its reader thread).
    void peer_event(std::uint64_t p, bool up) {
        if (up) {
            on_peer_up(p);
            open_up_gate(p);
            return;
        }
        std::uint64_t src = 0;
        bool had = false;
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            const auto it = peers_.find(p);
            if (it != peers_.end()) {  // the record's remover counts the link down (and releases its source below)
                src = it->second.src;
                had = true;
                peers_.erase(it);
                meter_.link_down(src, static_cast<std::uint64_t>(now_ns()));
            }
            up_done_.erase(p);
        }
        {
            std::lock_guard<std::mutex> lk(nkmtx_);
            fold_wait_.erase(p);
        }
        on_peer_down(p, had ? src : p, had);
    }

    // ---- manual mode (o_.threads false; the KATs) ----
    // Runs every queued net action, event and verify job until none is left; the count run.
    std::size_t pump() {
        std::size_t n = 0;
        for (;;) {
            bool any = false;
            n += run_net_actions();
            std::deque<std::function<void()>> ev;
            {
                std::lock_guard<std::mutex> lk(emtx_);
                ev.swap(events_);
            }
            for (std::function<void()>& e : ev) {
                e();
                ++n;
                any = true;
            }
            std::deque<Job> jobs;
            {
                std::lock_guard<std::mutex> lk(vmtx_);
                due_parked_locked();
                while (queued_locked()) jobs.push_back(next_job_locked());
                vbusy_ += jobs.size();
            }
            for (Job& j : jobs) {
                run_job(std::move(j));
                --vbusy_;
                ++n;
                any = true;
            }
            if (!any) break;
        }
        recheck_caught_up();
        return n;
    }
    // One join step: the next pair's attempt (the node lock held, released at its waits), then its outcome applied.
    std::optional<JoinStep> join_step() { return run_one_join(); }
    // The maintenance tick (the maintenance thread every 250 ms; manual mode: the caller).
    void tick() {
        run_net_actions();
        hello_timeouts();
        if (partitioned_ && now_ms() >= partition_until_ms_) {
            partitioned_ = false;
            dialing_ = true;
            log("relay: partition over -- redialing");
        }
        dial_targets();
        if (o_.threads)
            upkeep_paused();  // the signs of life have a thread of their own (live_loop)
        else
            drive_liveness();
        if (o_.discovery) disc_tick();
        drive_own_want();
        drive_ctx();
        node_tick();
        drive_bin_want();
        sweep_sealed_receipts();
        sweep_sealed_frames();
        unjudged_due();
        rerun_due_receipts();
        reoffer_pump_all();
        rx_tick();
    }

    // ---- the rig and the status ----
    // A network partition of `secs` seconds: every link dropped, inbound links refused and nothing dialed until it ends.
    void partition_for(std::chrono::seconds secs) {
        partition_until_ms_ = now_ms() + static_cast<std::uint64_t>(secs.count()) * 1000;
        partitioned_ = true;
        dialing_ = false;
        for (std::uint64_t p : links_.peer_ids()) links_.disconnect(p);
        log("relay: PARTITION for " + std::to_string(secs.count()) + " s (all relay links dropped)");
    }
    void set_dialing(bool on) { dialing_ = on; }
    void drop_peer(std::uint64_t p) { links_.disconnect(p); }
    void ask_addrs_now() {
        for (std::uint64_t p : ready_peers()) send_getaddr(p);
    }
    void save_book(bool force) {
        if (!o_.discovery || !o_.book_save) return;
        if (!book_.take_dirty() && !force) return;
        o_.book_save(book_.records());
        st_.disc_saves++;
    }
    // The node lock held while `during` runs (the KATs: a pass of the node's own, its frames arriving meanwhile).
    void test_hold_node(const std::function<void()>& during) {
        const NodeGuard g(*this);
        during();
    }
    // The node lock's busy total (ms).
    std::uint64_t node_busy_ms() { return lock_.busy_ms(); }
    // Before start(): the two lines about a long hold of the node lock (say_long_hold) go to `f`, not to the log. It is
    // called on the thread of the signs of life while the hold lasts, so it may wait for nothing that such a hold keeps, and
    // it brings the line out itself: whoever empties the log can be waiting for that hold. While `f` stands still, so do the
    // PINGs and the drops of silent links: they come from the same thread.
    void set_on_long_hold(LogFn f) { on_long_hold_ = std::move(f); }
    // The status line of the long holds of the node lock since the start, by what they worked on (HoldKind): how many, and
    // the longest of them in ms. Without the node lock.
    std::string holds_line() {
        const auto held = lock_.long_holds();
        std::string s = "node lock: holds over " + std::to_string(kLongHoldMs) + " ms (count/longest):";
        for (std::size_t k = 0; k < held.size(); ++k)
            s += std::string(" ") + hold_kind_name(static_cast<HoldKind>(k)) + "=" + std::to_string(held[k].n) + "/" +
                 std::to_string(held[k].max_ms);
        return s;
    }
    // The KATs: every parked frame runs again at `not_before_ms` (a time counted from an event of the section).
    void test_repark(std::uint64_t not_before_ms) {
        std::lock_guard<std::mutex> lk(vmtx_);
        for (std::size_t n = parked_.size(); n > 0; --n) {  // each to the end once: the order stays
            Job j = parked_.take(parked_.begin());
            j.not_before_ms = not_before_ms;
            parked_.push_back(j.line, std::move(j));
        }
    }
    // The KATs: a due K_CAUGHT is tried only at the tick (the window between the last judged frame and its end).
    void test_defer_ends(bool on) { defer_ends_ = on; }
    // Parks a frame of `peer` in the verify parked list, run again at `not_before_ms` (default: never; the parked-cap
    // KAT); `key_fails`: the job's count.
    std::size_t test_park(std::uint64_t peer, const std::vector<std::uint8_t>& frame,
                          std::uint64_t not_before_ms = UINT64_MAX, std::uint8_t key_fails = 0) {
        Job j = test_job(peer, peer, frame);
        j.key_fails = key_fails;
        park_job(std::move(j), not_before_ms);
        return parked_size();
    }
    bool parked_has(const std::vector<std::uint8_t>& frame) const {
        std::lock_guard<std::mutex> lk(vmtx_);
        return parked_.find(frame) != nullptr;
    }
    // The jobs held for a seed's keying (`seed`: for that seed only).
    std::size_t seed_held(const std::optional<Hash32>& seed = std::nullopt) const {
        std::lock_guard<std::mutex> lk(vmtx_);
        if (!seed) return seed_held_n_;
        const auto it = seed_held_.find(*seed);
        return it == seed_held_.end() ? 0 : it->second.size();
    }
    // Whether the node verifier holds a seed keyed now (main: the node verifier's residency). Before start().
    void set_seed_resident(std::function<bool(const Hash32&)> f) { seed_resident_ = std::move(f); }
    // The node verifier keyed `seed` (the keying worker, any thread): the jobs held for it run again now; a join
    // attempt and a catch-up comparison that stopped on it go on (on the owner).
    void on_seed_keyed(const Hash32& seed) {
        std::size_t n = 0;
        {
            std::lock_guard<std::mutex> lk(vmtx_);
            n = release_seed_held_locked(seed);
        }
        st_.seed_held_released += n;
        if (n > 0) vcv_.notify_all();
        post([this, seed] { resume_on_seed(seed); });
    }
    // The keying of `seed` failed (the keying worker, any thread): the RandomX alarm; the seed recorded until the next
    // Monero tip event (on_monero_tip), whose release counts it for the jobs held on it and asks for the seed again.
    void on_seed_key_failed(const Hash32& seed) {
        st_.seed_key_failed++;
        {
            std::lock_guard<std::mutex> lk(vmtx_);
            key_failed_.insert(seed);
        }
        rx_alarm("keying", "the seed " + hex_short(seed) + " could not be keyed");
    }
    // KATs (the recorded source): the run_effects sites fed with stored frames of the node (rx_retry, rx_rerun,
    // rx_not_keyed) and drained results; the placement re-hold; re-run of parked digests; the source recorded with a
    // queued, parked or held job of `frame` (none: no such job); a source's RandomX tokens now.
    void test_effects(std::vector<ParkedFrame> retry, std::vector<ParkedFrame> rerun,
                      std::vector<std::pair<ParkedFrame, Hash32>> not_keyed, std::vector<PathbNode::DrainedResult> pens) {
        Effects fx;
        {
            const NodeGuard g(*this);
            for (ParkedFrame& f : retry) fx.rx_retry.push_back(taken_locked(std::move(f)));
            for (ParkedFrame& f : rerun) fx.rx_rerun.push_back(taken_locked(std::move(f)));
            for (auto& [f, seed] : not_keyed) fx.rx_not_keyed.emplace_back(taken_locked(std::move(f)), seed);
        }
        fx.penalties = std::move(pens);
        run_effects(fx);
    }
    void test_rehold_placement(std::uint64_t peer, std::uint64_t src, const std::vector<std::uint8_t>& frame,
                               const std::optional<Hash32>& nk, std::uint8_t key_fails = 0) {
        rehold_placement_(peer, src, frame, false, PathbNode::Arrival{}, nk, key_fails);
    }
    void test_rerun_digests(const std::vector<Hash32>& ds) { rerun_digests(ds, false); }
    bool test_apply_result(std::uint64_t peer, const NodeEventResult& r, bool token_taken, std::uint64_t src) {
        return apply_result(peer, r, token_taken, src);
    }
    std::optional<std::uint64_t> test_job_src(const std::vector<std::uint8_t>& frame) const {
        std::lock_guard<std::mutex> lk(vmtx_);
        for (const JobLines* q : {&carrier_q_, &receipt_q_, &parked_})
            if (const Job* j = q->find(frame)) return j->src;
        for (const auto& [s, dq] : seed_held_)
            for (const SeedHeld& h : dq)
                if (h.job.frame == frame) return h.job.src;
        return std::nullopt;
    }
    double test_src_tokens(std::uint64_t src) {
        std::lock_guard<std::mutex> lk(vmtx_);
        ::c2pool::xmr::TokenBucket b = dos_.state(src).rx;  // a copy: level() refills
        return b.level(now_ns());
    }
    bool test_src_known(std::uint64_t src) const {
        std::lock_guard<std::mutex> lk(vmtx_);
        return dos_.known(src);
    }
    // KATs: a frame of `peer` held for `seed` as a job failed on it (`key_fails`: its count); whether a frame
    // is held.
    void test_hold(std::uint64_t peer, const std::vector<std::uint8_t>& frame, const Hash32& seed,
                   std::uint8_t key_fails = 0) {
        Job j = test_job(peer, src_of(peer), frame);
        j.key_fails = key_fails;
        hold_by_seed(std::move(j), seed);
    }
    bool seed_held_has(const std::vector<std::uint8_t>& frame) const {
        std::lock_guard<std::mutex> lk(vmtx_);
        for (const auto& [s, dq] : seed_held_)
            for (const SeedHeld& h : dq)
                if (h.job.frame == frame) return true;
        return false;
    }
    // KATs: the join gate (the next attempt allowed now).
    bool join_gate_open() const { return now_ms() >= join_not_before_ms_.load(); }
    // KATs: the catch-up comparisons stopped on a seed not keyed (one per link).
    std::size_t fold_waits() {
        std::lock_guard<std::mutex> lk(nkmtx_);
        return fold_wait_.size();
    }
    void resume_on_seed(const Hash32& seed) {
        bool join = false;
        std::vector<std::uint64_t> peers;
        {
            std::lock_guard<std::mutex> lk(nkmtx_);
            if (join_wait_seed_ && *join_wait_seed_ == seed) {
                join_wait_seed_.reset();
                join = true;
            }
            for (auto it = fold_wait_.begin(); it != fold_wait_.end();) {
                if (it->second != seed) {
                    ++it;
                    continue;
                }
                peers.push_back(it->first);
                it = fold_wait_.erase(it);
            }
        }
        if (!peers.empty()) {
            const NodeGuard g(*this);
            std::lock_guard<std::mutex> lk(cumtx_);
            for (const std::uint64_t p : peers) {
                const auto it = catchup_.find(p);
                if (it == catchup_.end()) continue;
                it->second.asked_ms = 0;  // a page in flight or a request still open: the tick asks once they end
                if (it->second.fetch_tip == Hash32{}) catchup_ask_locked(p, it->second);
            }
        }
        if (join) {
            join_not_before_ms_ = 0;
            signal_join();
        }
    }
    // After a wait on `seed` was recorded: the seed keyed meanwhile resumes it now.
    void resume_if_keyed(const Hash32& seed) {
        if (seed_resident_ && seed_resident_(seed)) post([this, seed] { resume_on_seed(seed); });
    }

    const PathbRelayStats& stats() const noexcept { return st_; }
    // The budget in force (relay_budget_default, or the options' values).
    const RelayBudget& budget() const noexcept { return budget_; }
    static RelayBudget budget_of(const PathbRelayOptions& o) {
        RelayBudget b = relay_budget_default(std::clamp<std::size_t>(o.verify_threads, 1, kMaxVerifyThreads),
                                             o.max_inbound + o.max_outbound);
        if (o.dos) b.dos = *o.dos;
        if (o.ban_seconds) b.ban_seconds = *o.ban_seconds;
        return b;
    }
    const PathbRelayOptions& options() const noexcept { return o_; }
    // The context of an unsolicited receipt wanted (P-06), as a relayed frame's admission asks.
    void want_context(const Hash32& id, std::uint64_t from) { want_ctx(id, from, 0, CtxClass::Receipt); }
    // The context wants held now: all, and those of a join's climb (P-07).
    std::pair<std::size_t, std::size_t> ctx_wants_held() const {
        const std::array<std::size_t, 3> n = ctx_wants_by_class();
        return {n[0] + n[1] + n[2], n[2]};
    }
    // The context wants held now by class (Receipt, Carrier, Join).
    std::array<std::size_t, 3> ctx_wants_by_class() const {
        std::lock_guard<std::mutex> lk(cmtx_);
        std::array<std::size_t, 3> n{};
        for (const auto& kv : ctx_want_) ++n[static_cast<std::size_t>(kv.second.cls)];
        return n;
    }
    // A held want's climb bound (P-06 or P-07); none when not held.
    std::optional<std::uint32_t> ctx_want_bound(const Hash32& id) const {
        std::lock_guard<std::mutex> lk(cmtx_);
        const auto it = ctx_want_.find(id);
        if (it == ctx_want_.end()) return std::nullopt;
        return it->second.bound;
    }
    // The carrier ids of this node's own FC_GETCARRIER kept for `peer` (its replies count as solicited).
    std::size_t asked_carriers_of(std::uint64_t peer) const {
        std::lock_guard<std::mutex> lk(kmtx_);
        return asked_.size(peer);
    }
    // The relay's own asks kept for `peer`, ended or not; the clears of that record; the node's asks recorded past the
    // bound; the ids in turn, and those that left at the turn's cap.
    std::size_t relay_asked_of(std::uint64_t peer) const {
        std::lock_guard<std::mutex> lk(kmtx_);
        return relay_asked_.size(peer);
    }
    std::uint64_t relay_clears() const {
        std::lock_guard<std::mutex> lk(kmtx_);
        return relay_asked_.clears();
    }
    std::size_t relay_turns() const {
        std::lock_guard<std::mutex> lk(kmtx_);
        return turns_.size();
    }
    std::uint64_t relay_turns_over() const {
        std::lock_guard<std::mutex> lk(kmtx_);
        return turns_.over();
    }
    std::uint64_t asked_over() const {
        std::lock_guard<std::mutex> lk(kmtx_);
        return asked_.over();
    }
    std::size_t asked_max() const {  // the asked record's capacity (2 x the node's deferred cap)
        std::lock_guard<std::mutex> lk(kmtx_);
        return asked_.max();
    }
    // The frame meter: its counts; a key's level now.
    FrameMeter::Stats frame_stats() const { return meter_.stats(); }
    std::optional<double> frame_level(std::uint64_t key) const {
        return meter_.level(key, static_cast<std::uint64_t>(now_ns()));
    }
    std::size_t frame_keys() const { return meter_.keys(); }
    std::uint32_t frame_live(std::uint64_t key) const { return meter_.live_links(key); }
    void set_test_up_mid(std::function<void(std::uint64_t)> f) { test_up_mid_ = std::move(f); }
    // KATs: the HELLO `f` of link `p`, which this node dialed to host:port, arrives; it is judged while the link is open
    // and the link's end is booked after it, or, `gone`, the other way round.
    void test_dialed_hello(std::uint64_t p, const std::vector<std::uint8_t>& f, const std::string& host,
                           std::uint16_t port, bool gone) {
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            PeerSt& s = peers_[p];
            s.out_host = host;
            s.out_port = port;
        }
        const auto end = [&] {
            {
                std::lock_guard<std::mutex> lk(pmtx_);
                peers_.erase(p);
            }
            book_.mark_failed(host, port, clock_.wall_s());
        };
        receive(p, f);
        if (gone) end();
        pump();
        if (!gone) end();
    }
    // KATs: false: an ended relay ask is not asked of the next peer (a leg that pins every frame on the wire).
    void set_test_turns(bool on) { test_turns_ = on; }
    // KATs: a node ask of `ids` to `peer` (through node_send); the relay's own asks; the class of a carrier frame of
    // `peer` (0 none, 1 solicited, 2 body set); the asked record's room for `peer`; a parked receipt's asks (`key`,
    // parked on `m` and `fetch` as the relay parks a receipt job, then its asks: the same path a run of it takes).
    void test_node_ask(std::uint64_t peer, const std::vector<Hash32>& ids) {
        GetCarrier q;
        q.chain_id = chain_id_;
        q.ids = ids;
        q.want_bodies = true;
        const std::optional<std::vector<std::uint8_t>> f = encode_fc_getcarrier(q, p_);
        if (!f) return;
        const NodeGuard g(*this);
        node_send(peer, *f);
    }
    void test_request_carrier(std::uint64_t peer, const Hash32& id) {
        const NodeGuard g(*this);
        request_carrier(peer, id);
    }
    void test_request_body_set(std::uint64_t peer, const Hash32& id) {
        const NodeGuard g(*this);
        request_body_set(peer, id, std::nullopt);
    }
    int test_carrier_reply(std::uint64_t peer, const std::vector<std::uint8_t>& f) {
        const CarrierReply k = carrier_reply(peer, f);
        return k == CarrierReply::None ? 0 : k == CarrierReply::Solicited ? 1 : 2;
    }
    void test_asked_add(std::uint64_t peer, const std::vector<Hash32>& ids) {  // recorded at the node's time, not sent
        const NodeGuard g(*this);
        const std::uint64_t now = node_->clock_now_s();
        std::lock_guard<std::mutex> lk(kmtx_);
        (void)asked_.record(peer, ids, now, now, abandon_s_);
    }
    std::size_t test_ask_room(std::uint64_t peer) {
        const NodeGuard g(*this);
        return ask_room(peer);
    }
    void test_receipt_asks(std::uint64_t peer, const Hash32& key, const std::vector<std::uint8_t>& frame, Missing m,
                           const Hash32& fetch, std::uint8_t key_fails = 0) {
        NodeEventResult r;
        r.action = NodeAction::Parked;
        r.admit.missing = m;
        r.admit.fetch = fetch;
        Effects fx;
        {
            const NodeGuard g(*this);
            if (parked_receipts_.count(key) == 0) {
                Job j{Job::Kind::Receipt, peer, src_of(peer), frame, 0, false, false};
                j.key_fails = key_fails;
                park_receipt_locked(key, {}, j);
            }
            after_result_locked(peer, r, std::nullopt, fx, true, false, key);
        }
        run_effects(fx);
    }
    std::uint64_t node_nonce() const noexcept { return nonce_; }
    const std::set<std::string>& self_keys() const noexcept { return self_keys_; }
    RelayLinks& links() noexcept { return links_; }
    const rly::PeerBook& book() const noexcept { return book_; }
    std::uint64_t now_s() const { return now_ms() / 1000; }
    bool peer_known(std::uint64_t p) const {
        std::lock_guard<std::mutex> lk(pmtx_);
        return peers_.count(p) != 0;
    }
    bool hello_ok(std::uint64_t p) const {
        std::lock_guard<std::mutex> lk(pmtx_);
        const auto it = peers_.find(p);
        return it != peers_.end() && it->second.hello_ok;
    }
    std::vector<std::uint64_t> ready_peers() const {
        std::lock_guard<std::mutex> lk(pmtx_);
        std::vector<std::uint64_t> v;
        for (const auto& [p, s] : peers_)
            if (s.hello_ok) v.push_back(p);
        return v;
    }
    std::size_t peers_in() const {
        std::lock_guard<std::mutex> lk(pmtx_);
        std::size_t n = 0;
        for (const auto& [p, s] : peers_) n += s.inbound ? 1 : 0;
        return n;
    }
    std::size_t peers_out() const {
        std::lock_guard<std::mutex> lk(pmtx_);
        std::size_t n = 0;
        for (const auto& [p, s] : peers_) n += s.inbound ? 0 : 1;
        return n;
    }
    // The follower's main chain moved, or a RowWeights record was written: the frames parked on a Monero input (P_r,
    // its weights, its seed) whose input the follower holds now run again (each (cause, id) checked once).
    void on_monero_tip() {
        if (t_node_held == this) {  // the node lock is not re-entrant: run it after the holder lets go
            post([this] { on_monero_tip(); });
            return;
        }
        std::size_t n = 0, expired = 0;
        {  // every job held for a seed runs once: keyed now, it runs; not keyed, it is held again and its seed asked; a
           // job at its second tip event with its seed's keying failed and the seed not keyed is dropped
            std::lock_guard<std::mutex> lk(vmtx_);
            n = release_all_seed_held_locked(expired);
        }
        st_.seed_held_released += n;
        if (expired > 0)
            log("relay: tip event: " + std::to_string(expired) +
                " held job(s) dropped: their seed's keying failed at 2 tip events (no strike, no ban)");
        if (n > 0) vcv_.notify_all();
        rerun_ready_ctx(std::nullopt);
    }
    // A peer's re-offer queue: the receipts queued, and whether each is queued once.
    std::size_t reoffer_queued(std::uint64_t p) {
        std::lock_guard<std::mutex> lk(rmtx_);
        const auto it = reoffer_.find(p);
        return it == reoffer_.end() ? 0 : it->second.size();
    }
    bool reoffer_distinct(std::uint64_t p) {
        std::lock_guard<std::mutex> lk(rmtx_);
        const auto it = reoffer_.find(p);
        if (it == reoffer_.end()) return true;
        std::set<Hash32> ids;
        for (const Offer& o : it->second) ids.insert(o.id);
        return ids.size() == it->second.size();
    }
    // The DEFERred receipts parked (P-09 at most).
    std::size_t parked_receipts() {
        const NodeGuard g(*this);
        return parked_receipts_.size();
    }
    // The asks recorded for parked receipts (they leave with their receipt), and the parked receipts due to run again.
    std::size_t parked_receipt_asks() {
        const NodeGuard g(*this);
        std::size_t n = 0;
        for (const auto& [key, e] : parked_receipts_) n += e.second.asked.size();
        return n;
    }
    std::size_t parked_receipts_due() {
        const NodeGuard g(*this);
        return receipt_due_.size();
    }
    // A receipt's one-body FB_RECEIPTS frame parked (by its key).
    bool receipt_parked(const std::vector<std::uint8_t>& frame) {
        const NodeGuard g(*this);
        return parked_receipts_.count(receipt_key(frame)) != 0;
    }
    // The digests indexed for a re-run, every cause.
    std::size_t parked_index_size() {
        const NodeGuard g(*this);
        std::size_t n = 0;
        for (const auto& [cause, ds] : parked_by_cause_) n += ds.size();
        for (const auto& [key, ds] : parked_ctx_) n += ds.size();
        return n;
    }
    // The digests indexed on a Monero input (cause, id).
    std::size_t parked_ctx_size(Missing m, const Hash32& id) { return parked_ctx_digests(m, id).size(); }
    std::set<Hash32> parked_ctx_digests(Missing m, const Hash32& id) {
        const NodeGuard g(*this);
        const auto it = parked_ctx_.find(std::make_pair(m, id));
        return it == parked_ctx_.end() ? std::set<Hash32>{} : it->second;
    }
    std::size_t strike_entries() const {
        std::lock_guard<std::mutex> lk(vmtx_);
        return strikes_by_peer_.size();
    }
    // KAT hooks: an admission outcome of `peer` parked on `m` (the relay's index and fetch), a strike on `peer`.
    void test_parked(std::uint64_t peer, Missing m, const Hash32& digest, const Hash32& fetch, bool relayed = true,
                     bool carrier = true) {
        NodeEventResult r;
        r.action = NodeAction::Parked;
        r.admit.missing = m;
        r.admit.digest = digest;
        r.admit.fetch = fetch;
        Effects fx;
        {
            const NodeGuard g(*this);
            after_result_locked(peer, r, digest, fx, relayed, carrier);
        }
        run_effects(fx);
    }
    // KAT hook: the frames parked for `m` run again, as when the cause resolves.
    void test_rerun(Missing m) { rerun_parked(m); }
    // KAT hooks: a tip-header request to `peer` as a TipUnknown admission asks it (from zero: the best chain at
    // pos(best) - J_0); the peers with a catch-up entry; the header requests waiting for `peer`'s slot.
    void test_tip_headers(std::uint64_t peer, const Hash32& from, const Hash32& stop) {
        const NodeGuard g(*this);
        request_tip_headers(peer, from, stop, std::nullopt);
    }
    std::size_t catchup_peers() const {
        std::lock_guard<std::mutex> lk(cumtx_);
        return catchup_.size();
    }
    std::size_t header_waiting(std::uint64_t peer) const {
        std::lock_guard<std::mutex> lk(cumtx_);
        const auto it = header_wants_.find(peer);
        return it == header_wants_.end() ? 0 : it->second.size();
    }
    // KAT hook: the waiting header requests of `peer` under `owner`.
    std::size_t header_waiting(std::uint64_t peer, PathbNode::HeaderOwner owner) const {
        std::lock_guard<std::mutex> lk(cumtx_);
        const auto it = header_wants_.find(peer);
        if (it == header_wants_.end()) return 0;
        return static_cast<std::size_t>(
                std::count_if(it->second.begin(), it->second.end(), [&](const HdrWant& w) { return w.owner == owner; }));
    }
    // KAT hook: the parked objects the waiting header requests of `peer` carry.
    std::size_t header_waiting_objects(std::uint64_t peer) const {
        std::lock_guard<std::mutex> lk(cumtx_);
        const auto it = header_wants_.find(peer);
        std::size_t n = 0;
        if (it != header_wants_.end())
            for (const HdrWant& w : it->second) n += w.objs.ids.size();
        return n;
    }
    // KAT hooks: a header request of `peer` deferred on the P_r `fetch` (under `owner`, for `object`); the deferrals of
    // `peer` (of `owner`).
    void test_defer_headers(std::uint64_t peer, PathbNode::HeaderOwner owner, const Hash32& from, const Hash32& stop,
                            const Hash32& fetch, const std::optional<Hash32>& object = std::nullopt) {
        const NodeGuard g(*this);
        std::lock_guard<std::mutex> lk(cumtx_);
        HdrOnCtx w;
        w.owner = owner;
        w.from = from;
        w.stop = stop;
        w.fetch = fetch;
        if (object) w.objs.add(*object);
        note_ctx_locked(peer, w);
    }
    std::size_t header_deferred(std::uint64_t peer, PathbNode::HeaderOwner owner) const {
        std::lock_guard<std::mutex> lk(cumtx_);
        const auto it = headers_on_ctx_.find(peer);
        if (it == headers_on_ctx_.end()) return 0;
        return static_cast<std::size_t>(
                std::count_if(it->second.begin(), it->second.end(), [&](const HdrOnCtx& e) { return e.owner == owner; }));
    }
    // KAT hook: the header records held for `peer`, one for each kind it has: its waiting requests, its deferrals, its tip
    // request in flight.
    std::size_t header_records(std::uint64_t peer) const {
        std::lock_guard<std::mutex> lk(cumtx_);
        return header_wants_.count(peer) + headers_on_ctx_.count(peer) + hdr_sent_.count(peer);
    }
    // KAT hooks: the catch-up entry of `peer` (its page in flight and its last ask); the join attempts' transport.
    struct CatchupView {
        bool look = false;
        Hash32 fetch_tip{};
        std::uint64_t fetch_ms = 0;
        std::uint64_t asked_ms = 0;
        std::uint32_t step = 0;
    };
    std::optional<CatchupView> catchup_view(std::uint64_t peer) const {
        std::lock_guard<std::mutex> lk(cumtx_);
        const auto it = catchup_.find(peer);
        if (it == catchup_.end()) return std::nullopt;
        return CatchupView{it->second.look, it->second.fetch_tip, it->second.fetch_ms, it->second.asked_ms,
                           it->second.step};
    }
    // The owner's lines on the node's links, for the status block, as the last tick left them: a split from a linked peer's
    // chain, and at a node without a chain fewer links than it needs to begin (none: nothing to say).
    std::vector<std::string> link_lines() const {
        std::lock_guard<std::mutex> lk(cumtx_);
        return link_lines_;
    }
    JoinTransport& test_join_transport() { return port_; }
    // P-50: the claim-leaf alarm buckets held.
    std::size_t claim_entries() const {
        std::lock_guard<std::mutex> lk(vmtx_);
        return claim_budget_.entries();
    }
    void test_strike(std::uint64_t peer) { strike(peer, 1, false); }
    // P-15: the objects left in `peer`'s valid-object budget; the per-peer buckets held.
    double peer_valid_left(std::uint64_t peer) { return valid_left(peer); }
    std::size_t valid_entries() const {
        std::lock_guard<std::mutex> lk(vmtx_);
        return valid_.size();
    }
    // The strike tokens applied to `peer` while its link is up.
    std::uint64_t strikes_of(std::uint64_t p) const {
        std::lock_guard<std::mutex> lk(vmtx_);
        const auto it = strikes_by_peer_.find(p);
        return it == strikes_by_peer_.end() ? 0 : it->second;
    }
    std::size_t parked_size() const {
        std::lock_guard<std::mutex> lk(vmtx_);
        return parked_.size();
    }
    std::size_t verify_queue_size() const {
        std::lock_guard<std::mutex> lk(vmtx_);
        return carrier_q_.size() + receipt_q_.size();
    }
    std::size_t open_tickets() const {
        std::lock_guard<std::mutex> lk(kmtx_);
        return tickets_.size();
    }
    // The relay address of every HELLO-ok link ("?": an inbound peer that announced no listen port) and its direction.
    std::vector<std::pair<std::string, bool>> ready_links() const {
        std::lock_guard<std::mutex> lk(pmtx_);
        std::vector<std::pair<std::string, bool>> v;
        for (const auto& [p, s] : peers_)
            if (s.hello_ok) v.emplace_back(s.addr_key.empty() ? std::string("?") : s.addr_key, !s.out_host.empty());
        return v;
    }
    // The Monero contexts wanted now (FB_GETCTX).
    std::size_t ctx_wants() const {
        std::lock_guard<std::mutex> lk(cmtx_);
        return ctx_want_.size();
    }
    // The bytes of the context blocks the wanted contexts hold now (their verified blobs).
    std::size_t ctx_want_bytes() const {
        std::lock_guard<std::mutex> lk(cmtx_);
        std::size_t n = 0;
        for (const auto& kv : ctx_want_) n += kv.second.blob.size();
        return n;
    }
    // The per-peer omission log: link id -> the receipts its placed carriers left out that this node held pending (an
    // entry leaves at link down), and the total since start.
    std::map<std::uint64_t, std::uint64_t> omission_counts() const {
        std::lock_guard<std::mutex> lk(omtx_);
        return omissions_;
    }
    std::uint64_t omitted_total() const {
        std::lock_guard<std::mutex> lk(omtx_);
        return omitted_total_;
    }
    // KATs: how many receipts this node remembers to have given a link again, all links (given_).
    std::size_t given_size() const {
        std::lock_guard<std::mutex> lk(omtx_);
        std::size_t n = 0;
        for (const auto& [link, g] : given_) n += g.at.size();
        return n;
    }
    std::size_t given_links() const {
        std::lock_guard<std::mutex> lk(omtx_);
        return given_.size();
    }
    // The admission verdicts of peers' objects since start, by row (RowId, 0 = none) and verdict (AdmitVerdict).
    static constexpr std::size_t kRowKinds = static_cast<std::size_t>(RowId::R31) + 1;
    static constexpr std::size_t kVerdictKinds = static_cast<std::size_t>(AdmitVerdict::Drop) + 1;
    using VerdictCounts = std::array<std::array<std::uint64_t, kVerdictKinds>, kRowKinds>;
    VerdictCounts verdict_counts() const {
        std::lock_guard<std::mutex> lk(omtx_);
        return verdicts_;
    }
    // The most bytes the wanted contexts held at once (taken at every blob that enters a want).
    std::size_t ctx_want_bytes_peak() const {
        std::lock_guard<std::mutex> lk(cmtx_);
        return ctx_want_bytes_peak_;
    }
    // ---- what waits for a Monero input now, and how long ----
    // For the status line alone: nothing reads it to decide.
    struct Waiting {
        std::size_t ids = 0;       // the blocks waited for, each once
        std::uint64_t age_ms = 0;  // the longest wait among them
        Hash32 oldest{};           // the block of that wait
        // ... and how it stands: "wanted" (a want for it lives and the block has not come), "came" (it came and cannot be
        // judged yet, for one below it is missing or a key is not made: nobody is asked for it), "held" (the block is here;
        // for what it lacks nobody is asked), "gave-up" (its want ended and the block is not taken in), "unasked" (none of
        // these); "-": nothing waits
        const char* word = "-";
        std::uint64_t begun = 0;   // the waits since start; one that ended and began again is a new one
    };
    struct Waits {
        Waiting block;    // parked objects: the Monero block they were mined on
        Waiting window;   // ... another block that their check reads
        Waiting weights;  // ... the weights of a block
        Waiting seed;     // ... the RandomX seed of a block
        Waiting page;     // header replies that stopped at a block (begun: the replies)
        Waiting pair;     // chains to compare that wait for a block
        std::size_t own = 0;        // own shares that wait for any input
        std::uint64_t refused = 0;  // PathbRelayStats::ctx_refused
        std::uint64_t unnamed = 0;  // PathbRelayStats::join_fetch_unnamed
        std::array<Waiting*, 6> kinds() { return {&block, &window, &weights, &seed, &page, &pair}; }
    };
    Waits waits() {
        Waits w;
        w.own = own_waiting();
        w.refused = st_.ctx_refused;
        w.unnamed = st_.join_fetch_unnamed;
        const NodeGuard g(*this);
        const std::uint64_t now = now_ms();
        const auto seen = [now](Waiting& s, const Hash32& id, std::uint64_t since) {
            const std::uint64_t age = now - std::min(now, since);
            if (s.ids++ != 0 && age <= s.age_ms) return;
            s.age_ms = age;
            s.oldest = id;
        };
        const auto kind = [&w](Missing m) -> Waiting& {
            switch (m) {
                case Missing::MoneroBlock: return w.block;
                case Missing::MissingBlock: return w.window;
                case Missing::MissingWeights: return w.weights;
                default: return w.seed;  // Missing::Seed (ctx_cause)
            }
        };
        for (const auto& [m, n] : ctx_keys_begun_) kind(m).begun = n;
        for (const auto& [key, ds] : parked_ctx_)  // a key whose objects are all gone waits for nothing
            if (std::any_of(ds.begin(), ds.end(), [this](const Hash32& d) { return object_waits_locked(d); }))
                seen(kind(key.first), key.second, ds.since_ms);
        {
            std::map<Hash32, std::uint64_t> first;  // each block once, from the first reply that stopped at it
            std::lock_guard<std::mutex> lk(cumtx_);
            for (const auto& [p, v] : headers_on_ctx_)
                for (const HdrOnCtx& e : v) {
                    if (objects_gone_locked(e)) continue;
                    const auto [it, made] = first.emplace(e.fetch, e.since_ms);
                    if (!made) it->second = std::min(it->second, e.since_ms);
                }
            for (const auto& [id, since] : first) seen(w.page, id, since);
        }
        w.page.begun = st_.headers_ctx_deferred;
        for (const auto& key : node_->join_waits()) {
            const auto at = pair_since_.find(key);
            seen(w.pair, key.second, at != pair_since_.end() ? at->second : now);
        }
        w.pair.begun = pair_waits_begun_;
        const std::array<Waiting*, 6> ks = w.kinds();
        std::array<bool, 6> held{};  // asked of the Monero view before cmtx_ is taken
        for (std::size_t i = 0; i < ks.size(); ++i) held[i] = ks[i]->ids != 0 && node_->monero_block_held(ks[i]->oldest);
        std::lock_guard<std::mutex> lk(cmtx_);
        for (std::size_t i = 0; i < ks.size(); ++i) {
            if (ks[i]->ids == 0) continue;
            const Hash32& id = ks[i]->oldest;
            const bool ended = std::find(ctx_gave_up_ids_.begin(), ctx_gave_up_ids_.end(), id) != ctx_gave_up_ids_.end();
            const auto want = ctx_want_.find(id);
            if (want != ctx_want_.end()) ks[i]->word = want->second.have_proof ? "came" : "wanted";
            else ks[i]->word = held[i] ? "held" : ended ? "gave-up" : "unasked";
        }
        return w;
    }
    // The line: "<kind>=<blocks>/<longest wait>s/<that block, 12 hex digits>/<its word>/<waits since start>" for each kind,
    // then the counts, and the seconds without a seed: all since start, and the wait that goes on now.
    static std::string waits_line(const Waits& w, const NoSeedTime& t) {
        const auto kind = [](const char* name, const Waiting& s) {
            return std::string(" ") + name + "=" + std::to_string(s.ids) + "/" + std::to_string(s.age_ms / 1000) + "s/" +
                   (s.ids != 0 ? hex_short(s.oldest) : std::string("-")) + "/" + s.word + "/" + std::to_string(s.begun);
        };
        return "  waits:" + kind("block", w.block) + kind("window", w.window) + kind("weights", w.weights) +
               kind("seed", w.seed) + kind("page", w.page) + kind("pair", w.pair) + " own-waiting=" + std::to_string(w.own) +
               " want-no-place=" + std::to_string(w.refused) + " join-unnamed=" + std::to_string(w.unnamed) +
               " seedless=" + std::to_string(t.all_ms / 1000) + "s seedless-now=" + std::to_string(t.this_ms / 1000) +
               "s";
    }
    std::string describe() const {
        char b[768];
        std::snprintf(b, sizeof b,
                      "relay: peers in=%zu out=%zu ready=%zu | hello ok=%llu rej=%llu old=%llu closed=%llu tmo=%llu | "
                      "strikes=%llu bans=%llu drops=%llu unknown=%llu pre_hello=%llu | parked=%zu dropped=%llu q=%zu | "
                      "silent_drops=%llu legacy=%llu | join tickets=%zu attempts=%llu strikes=%llu | "
                      "flood=%llu reoffer=%llu catchup=%llu buckets=%llu",
                      peers_in(), peers_out(), ready_peers().size(), ull(st_.hello_ok), ull(st_.hello_rejected),
                      ull(st_.hello_old_version), ull(st_.hello_closed), ull(st_.hello_timeout), ull(st_.strikes),
                      ull(st_.bans), ull(st_.drops), ull(st_.unknown_opcodes), ull(st_.pre_hello_dropped), parked_size(),
                      ull(st_.queue_dropped), verify_queue_size(), ull(st_.silent_drops), ull(st_.ka_legacy),
                      open_tickets(), ull(st_.join_attempts), ull(st_.join_strikes), ull(st_.flood_frames),
                      ull(st_.reoffer_frames), ull(st_.catchup_requests), ull(st_.bucket_requests));
        return b;
    }
    std::string disc_describe() const {
        std::size_t out = 0, in = 0;
        std::string links;
        for (const auto& [k, o] : ready_links()) {
            (o ? out : in)++;
            links += (links.empty() ? "" : ",") + k + (o ? ">" : "<");
        }
        char b[640];
        std::snprintf(b, sizeof b,
                      "relay-disc: %s known=%zu good=%zu bad=%zu | links out=%zu/%zu in=%zu/%zu | dialed=%llu "
                      "dial_ok=%llu learned=%llu | getaddr tx=%llu rx=%llu throttled=%llu | addr tx=%llu rx=%llu "
                      "unsolicited=%llu ignored=%llu | dup_dropped=%llu refused=%llu self=%llu saves=%llu "
                      "expired=%llu | nonce=%016llx self_conn=%llu self_skipped=%llu dup_deferred=%llu | peers=[",
                      o_.discovery ? "on" : "off", book_.size(), book_.good(), book_.bad_size(), out, o_.max_outbound, in,
                      o_.max_inbound, ull(st_.disc_dialed), ull(st_.disc_dial_ok), ull(st_.addr_learned),
                      ull(st_.getaddr_tx), ull(st_.getaddr_rx), ull(st_.getaddr_throttled), ull(st_.addr_tx),
                      ull(st_.addr_rx), ull(st_.addr_unsolicited), ull(st_.addr_ignored), ull(st_.disc_dup_dropped),
                      ull(st_.disc_bad), ull(st_.disc_self), ull(st_.disc_saves), ull(st_.disc_expired),
                      static_cast<unsigned long long>(nonce_), ull(st_.self_conn), ull(st_.self_skipped),
                      ull(st_.dup_deferred));
        return std::string(b) + links + "]";
    }

private:
    struct Effects;  // below: what follows an admission outcome outside the node lock
    // ---- state ----
    struct PeerSt {
        bool hello_ok = false;
        bool hello_sent = false;
        bool hello_posted = false;       // a HELLO of the link waits on the owner
        std::uint64_t connected_ms = 0;
        std::uint64_t last_rx_ms = 0;
        std::uint64_t last_ping_ms = 0;  // 0: ping at once
        bool ka = false;                 // the peer answered or sent a PING on this link
        std::uint32_t unanswered = 0;    // PINGs sent while !ka
        bool legacy_noted = false;
        std::string out_host;            // set iff this node dialed the link
        std::uint16_t out_port = 0;
        std::string addr_key;            // the peer's relay address (dialed, or remote ip : HELLO listen port)
        std::string remote_ip;           // inbound: the socket's remote address
        std::uint64_t getaddr_tx_ms = 0;
        std::uint64_t getaddr_rx_ms = 0;
        bool addr_pending = false;
        std::size_t addr_learned = 0;
        std::uint64_t src = 0;           // the budget source: the address key, or the link id with none
        bool inbound = false;
        std::uint64_t remote_nonce = 0;
        std::uint16_t remote_listen = 0;
    };
    // A link's addresses as its HELLO arrives: the dialed address, or the socket's remote ip of an accepted link.
    struct HelloLink {
        std::string out_host;
        std::uint16_t out_port = 0;
        std::string remote_ip;
        std::optional<rly::PeerBook::Answered> good;  // the dialed address as the book has it then, if it was good
    };
    static constexpr std::uint32_t kLegacyProbes = 3;
    struct Target {
        std::string host;
        std::uint16_t port = 0;
        std::uint64_t pid = 0;
        std::uint64_t gone_ms = 0;  // its link left the link table before its down event ran (0: not seen)
        std::uint64_t next_try_ms = 0;
        int backoff_s = 1;
        std::uint32_t prehello_fails = 0;
        bool hello_seen = false;
        bool hello_timed_out = false;
        bool learned = false;  // from the book: one link, then retired
        bool used = false;
        bool self = false;     // its HELLO carried this node's nonce: never dialed again
    };
    static constexpr int kRefusedBackoffCapS = 16;
    static constexpr int kSilentBackoffCapS = 60;
    static int prehello_delay_s(Target& t) {
        if (t.hello_seen) {
            t.prehello_fails = 0;
            return 1;
        }
        t.prehello_fails += t.hello_timed_out ? 2u : 1u;
        const int cap = t.hello_timed_out ? kSilentBackoffCapS : kRefusedBackoffCapS;
        if (t.prehello_fails <= 1) return 1;
        const std::uint32_t sh = std::min<std::uint32_t>(t.prehello_fails - 1, 6);
        return std::min(cap, 1 << sh);
    }
    // A dial target whose link is gone: redialed after the pre-HELLO backoff (tmtx_ held).
    void release_target_locked(Target& t) {
        t.pid = 0;
        t.gone_ms = 0;
        if (o_.discovery && !t.hello_seen) book_.mark_failed(t.host, t.port, clock_.wall_s());
        t.next_try_ms = now_ms() + static_cast<std::uint64_t>(prehello_delay_s(t)) * 1000;
        t.hello_seen = false;
        t.hello_timed_out = false;
        note_tried_locked(rly::peer_key(t.host, t.port));
    }
    // An address of the owner's list or of the bootstrap list. A node without a chain waits, before it takes one, until
    // each was tried once (JoinServers).
    struct Listed {
        std::string host;
        std::uint16_t port = 0;
        bool tried = false;  // its server passed HELLO, on whoever's link; or a dial failed, a link to it ended, or it is
                             // this node itself
    };
    void note_tried_locked(const std::string& key) {
        if (const auto it = listed_.find(key); it != listed_.end()) it->second.tried = true;
    }
    // The node behind link `p` is the one at the listed address `key`, known under another address: its link counts as the
    // listed server's. Not under tmtx_ or pmtx_ (it takes the node lock).
    void name_listed(const std::string& key, std::uint64_t p) {
        {
            std::lock_guard<std::mutex> lk(tmtx_);
            if (listed_.count(key) == 0) return;
        }
        const NodeGuard g(*this);
        node_->join_server_is(p, key);
    }
    // A node that dials nobody (set_dialing) tries none.
    bool all_listed_tried() const {
        if (!dialing_ && !partitioned_) return true;
        std::lock_guard<std::mutex> lk(tmtx_);
        return std::all_of(listed_.begin(), listed_.end(), [](const auto& kv) { return kv.second.tried; });
    }
    // The address of a link's server: the one this node dialled, or an accepted link's host with the port its HELLO
    // announces. That port is a claim; the server counts as a listed one where host and port are both the listed ones.
    static std::string server_addr(const HelloLink& l, std::uint16_t listen) {
        if (!l.out_host.empty()) return rly::peer_key(l.out_host, l.out_port);
        return l.remote_ip.empty() || listen == 0 ? std::string() : rly::peer_key(l.remote_ip, listen);
    }
    // The line of a link: whether it has gone, and its id (an id is not used again).
    using Line = std::pair<bool, std::uint64_t>;
    // What waits under one cap that all links share, by line: per line its turns, in order. A link that is up has a line of
    // its own, on the accept side one at each place, and those that have gone count as one line together. So there is one
    // line more than there are links, whoever comes and goes. With too many waiting the longest line gives one: a sender
    // pushes out its own first, and nobody's while their line is the shorter one. When those gone have the most together,
    // the longest among them gives: one that left little does not pay for one that left much. At a tie between them and a
    // link that is up that link gives: it can send again. Of equal lines the one whose first turn stands before the others'.
    // Every step is a search in a tree; none passes over the lines.
    template <class Turn>
    class Lines {
    public:
        std::size_t size() const { return n_[0] + n_[1]; }
        void add(const Line& l, const Turn& t) {
            change(l, [&t](std::set<Turn>& s) { s.insert(t); });
        }
        void remove(const Line& l, const Turn& t) {
            change(l, [&t](std::set<Turn>& s) { s.erase(t); });
        }
        // The turns of the line that gives; null: nothing waits.
        const std::set<Turn>* longest() const {
            const std::size_t most = ranks_[0].empty() ? 0 : ~std::get<0>(*ranks_[0].begin());
            const bool gone = n_[1] > most;
            if (ranks_[gone].empty()) return nullptr;
            return &lines_.at(Line{gone, std::get<2>(*ranks_[gone].begin())});
        }
        // A link has gone: its turns, now a line of those gone. One step for each, once in its life.
        std::set<Turn> link_gone(std::uint64_t link) {
            std::set<Turn> left;
            const auto l = lines_.find(Line{false, link});
            if (l == lines_.end()) return left;
            left = l->second;
            change(Line{false, link}, [](std::set<Turn>& s) { s.clear(); });
            change(Line{true, link}, [&left](std::set<Turn>& s) { s.insert(left.begin(), left.end()); });
            return left;
        }

    private:
        using Rank = std::tuple<std::size_t, Turn, std::uint64_t>;  // (~ its length, its first turn, its link)
        template <class F>
        void change(const Line& l, F&& f) {
            std::set<Turn>& s = lines_[l];
            std::set<Rank>& ranks = ranks_[l.first];
            if (!s.empty()) ranks.erase(Rank{~s.size(), *s.begin(), l.second});
            n_[l.first] -= s.size();
            f(s);
            n_[l.first] += s.size();
            if (s.empty())
                lines_.erase(l);
            else
                ranks.insert(Rank{~s.size(), *s.begin(), l.second});
        }
        std::map<Line, std::set<Turn>> lines_;  // no empty line
        std::set<Rank> ranks_[2];               // of the links that are up, of those gone: the first is the longest line
        std::size_t n_[2] = {0, 0};             // ... and how many turns they have
    };
    struct Job {
        enum class Kind : std::uint8_t { Carrier, Receipt } kind = Kind::Carrier;
        std::uint64_t peer = 0;
        std::uint64_t src = 0;
        std::vector<std::uint8_t> frame;
        std::uint64_t not_before_ms = 0;
        bool solicited = false;  // a reply to this node's own FC_GETCARRIER: the solicited credit (P-21)
        bool rerun = false;      // a frame run again (P-15 gated at its first arrival only; counted once, at its first placement)
        // a parked receipt's asks: (peer, cause, object), each made once while the receipt is parked or runs again
        std::set<std::tuple<std::uint64_t, Missing, Hash32>> asked;
        std::uint64_t origin_h = 0;  // a parked receipt's origin height h(r) (0: its P_r not held yet)
        PathbNode::Arrival arrival{};  // of a frame that came over a link; one run again has none
        std::uint8_t key_fails = 0;    // tip events that found it held with its seed's keying failed, the seed not keyed
        // an own share that waited for an input (the node itself as its sender): its receipt id, and its caller's tag. It
        // is outside the caps of the parks and the queues. No id: any other job
        Hash32 own_id{};
        std::uint64_t tag = 0;
        // the line it stands on, or stood on last (line_of): a receipt that is parked stays on the line of the link that gave
        // it first, also when another link gives it again and when it runs again
        Line line{};
        std::int64_t turn = 0;  // a receipt's place in the order in which they first came, its own for life (JobLines)
        bool dry = false;       // a parked receipt from the full list without a token: due only while its source has one
        bool own() const { return own_id != Hash32{}; }
    };
    // A receipt that waits here, as it stands in the re-offer to a peer: the oldest origin bin first.
    struct Offer {
        std::uint64_t h = 0;  // its origin bin
        Hash32 id{};
        bool own = false;     // this node's own
        bool operator<(const Offer& o) const { return h != o.h ? h < o.h : id < o.id; }
    };
    // Which of a line's jobs, in their order, goes when the line gives: its last receipt. A peer offers its receipts
    // oldest origin bin first (after_hello) and what it sends live is of the newest bins, so the last has the most time
    // left, and it is given again (gap_locked). A peer that sends in another order loses by it on its own line alone.
    // With a carrier at both ends the oldest carrier goes. It steps over the carriers behind the last receipt.
    template <class It, class IsReceipt>
    static It line_gives(It first, It end, IsReceipt&& receipt) {
        It last = std::prev(end);
        if (!receipt(*first) && !receipt(*last)) return first;
        while (!receipt(*last)) --last;
        return last;
    }
    // The first and the last turn given out, for all lists of the peers' jobs (vmtx_).
    struct TurnCount {
        std::int64_t first = 0, last = 0;
    };
    // Peers' jobs in the order they run, each on the line of its link (line_of). With too many the line that gives
    // (Lines) loses one (line_gives). A receipt keeps the turn it got when it first came: one that waited for a token, a
    // key or an input comes back to its place, before all that came after it. A carrier goes to the end or to the front,
    // as it is put.
    class JobLines {
    public:
        explicit JobLines(TurnCount& count) : count_(count) {}
        using Turns = std::map<std::int64_t, Job>;
        bool empty() const { return jobs_.empty(); }
        std::size_t size() const { return jobs_.size(); }
        Turns::const_iterator begin() const { return jobs_.begin(); }
        Turns::const_iterator end() const { return jobs_.end(); }
        const Job* find(const std::vector<std::uint8_t>& frame) const {
            for (const auto& [turn, j] : jobs_)
                if (j.frame == frame) return &j;
            return nullptr;
        }
        void push_back(Line line, Job&& j) { put(j.turn != 0 ? j.turn : ++count_.last, line, std::move(j)); }
        void push_front(Line line, Job&& j) { put(j.turn != 0 ? j.turn : --count_.first, line, std::move(j)); }
        // Every way out of here: the job leaves its line too.
        Job take(Turns::const_iterator it) {
            lines_.remove(it->second.line, it->first);
            auto node = jobs_.extract(it);
            return std::move(node.mapped());
        }
        // The one that goes when too many wait, off its line.
        std::optional<Job> drop_from_longest() {
            const std::set<std::int64_t>* l = lines_.longest();
            if (l == nullptr) return std::nullopt;
            const auto receipt = [this](std::int64_t turn) { return jobs_.at(turn).kind == Job::Kind::Receipt; };
            return take(jobs_.find(*line_gives(l->begin(), l->end(), receipt)));
        }
        // A link has gone: its jobs keep their turns.
        void link_gone(std::uint64_t link) {
            for (const std::int64_t turn : lines_.link_gone(link)) jobs_.at(turn).line.first = true;
        }

    private:
        void put(std::int64_t turn, Line line, Job&& j) {
            j.line = line;
            if (j.kind == Job::Kind::Receipt) j.turn = turn;
            lines_.add(line, turn);
            jobs_.emplace(turn, std::move(j));
        }
        Turns jobs_;                 // by turn
        Lines<std::int64_t> lines_;  // the turns by line
        TurnCount& count_;
    };
    static constexpr std::size_t kRependLogIds = 16;  // the re-pended ids named on one re-pend offer line
    static constexpr std::uint8_t kSeedKeyFailsMax = 2;  // a held job's count at which it is dropped
    static constexpr std::size_t kAskedMax = 256;       // the relay record's size (master's bound for the relay's asks)
    struct Ticket {
        std::uint64_t peer = 0;
        std::uint8_t op = 0;             // the reply opcode
        std::set<Hash32> ids;            // FC_CARRIER: the asked ids not received yet
        std::size_t n = 0;               // FC_CARRIER: frames read at most
        Hash32 at{};                     // FC_BUCKETS
        std::vector<std::vector<std::uint8_t>> frames;
        std::uint64_t sent_ms = 0;
        std::uint64_t last_ms = 0;       // the send, then each frame
        bool closed = false;             // the peer disconnected
    };
    struct HdrWait {
        bool node = true;                // a request of the node (else a ticket's)
        std::uint64_t ticket = 0;
        bool dead = false;               // the ticket ended: its reply is dropped
    };
    struct Catchup {
        Hash32 tip{};
        bool from_pos0 = false;          // the last request asked from position 0
        bool from_root = false;          // ... from the lowest position the node holds (no step below it)
        std::uint32_t step = 0;          // the locator step of `from`: the best tip, then pos - 1, pos - 2, pos - 4, ...
        Hash32 asked_best{};
        std::uint64_t asked_ms = 0;
        Hash32 fetch_tip{};              // the last FetchBodies page's tip, while its bodies are in flight
        Hash32 fetch_best{};             // the best tip at the page's last progress
        std::uint64_t fetch_ms = 0;      // ... and its time
        bool look = false;               // a look (PathbNode::next_look), no greeting's catch-up
        Hash32 from{};                   // ... the held share its first request starts at (none: the best tip)
        std::uint16_t max = 0;           // the headers of each of its requests (0: header_max_)
    };
    // A header request waiting for its peer's slot (one in flight per peer), served oldest first when the slot frees.
    // The parked objects (frame digests, receipt keys) waiting on a tip-header entry, in the order they came.
    struct TipObjects {
        std::set<Hash32> ids;
        std::deque<Hash32> order;
        bool tied = false;  // an object came (an entry made with none is not tied)
        void add(const Hash32& o) {
            tied = true;
            if (ids.insert(o).second) order.push_back(o);
        }
        void add(const TipObjects& t) {
            tied = tied || t.tied;
            for (const Hash32& o : t.order) add(o);
        }
    };
    struct HdrWant {
        PathbNode::HeaderOwner owner = PathbNode::HeaderOwner::Tip;
        Hash32 from{};
        Hash32 stop{};
        TipObjects objs;  // the parked objects waiting on it
    };
    // The tip-header request in flight to a peer and the objects it serves (its deferral takes them).
    struct HdrSent {
        Hash32 from{};
        Hash32 stop{};
        TipObjects objs;
    };
    // A catch-up or headers-first request deferred on a P_r: asked again once that P_r resolves, under its owner.
    struct HdrOnCtx {
        PathbNode::HeaderOwner owner = PathbNode::HeaderOwner::CatchUp;
        Hash32 from{};
        Hash32 stop{};
        Hash32 fetch{};               // the P_r
        Missing cause = Missing::MoneroBlock;  // its input: the block resolved, or (the floor reading) its weights
        std::uint64_t since_ms = 0;   // the first DEFER on this P_r
        bool offered = false;         // the peer's tip offered to the joiner for it (a store not caught up)
        TipObjects objs;              // a tip request's: the parked objects waiting on it
    };
    // The parked objects that wait for one Monero input (cause, id), and since when: the time is for the status line alone.
    // A key that runs again is gone; one parked on that input after it is a new key, and its age begins anew, as it does for
    // an object parked on an input whose objects are all gone (that line's `begun` counts both waits).
    struct CtxParked : std::set<Hash32> {
        std::uint64_t since_ms = 0;
    };
    struct CtxWant {
        std::uint64_t from = 0;
        std::uint32_t depth = 0;
        std::uint32_t bound = 0;  // the climb's bound: ctx_max_depth (Receipt), ctx_join_depth (Carrier, Join)
        CtxClass cls = CtxClass::Receipt;
        std::set<std::uint64_t> asked;
        std::uint32_t rounds = 0;
        std::uint64_t since_ms = 0;
        std::uint64_t last_ask_ms = 0;
        bool have_proof = false;
        rly::BlockCtx proof{};
        std::vector<std::uint8_t> blob;
        std::uint64_t proof_from = 0;
        bool defer_noted = false;
        OwnNeed own = OwnNeed::None;  // the node's own need alone waits for it (drive_own_want)
    };
    static constexpr std::uint64_t kCtxTtlMs = 10 * 60 * 1000;  // a want is given up after this
    static constexpr std::uint64_t kCtxLocalMs = 10 * 1000;     // an own-source lookup per id at most this often
    static constexpr std::size_t kCtxPowKeep = 256;
    static constexpr int kUpGateWaitMs = 2000;

    // The node lock as a scope; join: the join worker's hold (released at its waits); kind: what it works on (words only).
    struct NodeGuard {
        PathbRelayNode& r;
        const PathbRelayNode* prev;
        const PathbRelayNode* prev_held;
        explicit NodeGuard(PathbRelayNode& rr, bool join = false, HoldKind kind = HoldKind::Else)
            : r(rr), prev(t_join_relay), prev_held(t_node_held) {
            r.lock_.lock(kind);
            t_join_relay = join ? &r : nullptr;
            t_node_held = &r;
            r.gate_clock_locked();
        }
        ~NodeGuard() {
            const bool moved = r.best_moved_locked();
            t_join_relay = prev;
            t_node_held = prev_held;
            r.lock_.unlock();
            if (moved) r.on_best_moved_();
        }
        NodeGuard(const NodeGuard&) = delete;
        NodeGuard& operator=(const NodeGuard&) = delete;
    };
    // Under the node lock, as a hold of it begins: the template gate's clock (E-194), so that its one wait ends by the clock
    // also where no tick came.
    void gate_clock_locked() {
        if (node_ != nullptr) node_->gate_clock(now_ms(), own_ms());
    }
    // The node's own processing, for that clock (ms): the time the node lock was held, and the time in which it was free
    // while the owner made a page's hashes.
    std::uint64_t own_ms() { return lock_.busy_ms() + ahead_ms_.load(); }
    // Under the node lock, as a hold of it ends: the best tip or the work mark is not the one told last, or the template
    // gate opened (set_on_best_moved). Every hold ends here, so no way of moving it is left out; what a join's hold moved
    // before one of its pauses (JoinRelease) is told by the next hold that ends.
    bool best_moved_locked() noexcept {
        if (!on_best_moved_ || node_ == nullptr) return false;
        const bool shut = node_->gate_shut();
        const bool opened = gate_shut_told_ && !shut;
        const bool whole = std::exchange(bins_whole_, false);  // the template's window has the bins it waited for
        gate_shut_told_ = shut;
        if (opened) ++gate_opens_;
        const std::uint64_t mark = node_->work_mark();
        const bool raised = std::exchange(mark_told_, mark) != mark;
        const Hash32& id = node_->tree().best().id;
        if (id == best_told_) return opened || whole || raised;
        best_told_ = id;
        return true;
    }
    // Lets the node lock go while the join worker waits or hashes; takes it again after. Only where this thread holds it:
    // without threads the worker's wait runs the owner's events itself (the caller's drive), and one of them that hashes
    // still finds the worker's mark, with the lock let go already.
    struct JoinRelease {
        PathbRelayNode& r;
        bool held;
        explicit JoinRelease(PathbRelayNode& rr) : r(rr), held(t_join_relay == &rr && t_node_held == &rr) {
            if (held) {
                t_node_held = nullptr;
                r.lock_.unlock();
            }
        }
        ~JoinRelease() {
            if (held) {
                r.lock_.lock();
                t_node_held = &r;
            }
        }
        JoinRelease(const JoinRelease&) = delete;
        JoinRelease& operator=(const JoinRelease&) = delete;
    };

    // The JoinTransport of the node's join attempts.
    class JoinPort final : public JoinTransport {
    public:
        explicit JoinPort(PathbRelayNode& r) : r_(r) {}
        std::uint64_t send(std::uint64_t peer, const std::vector<std::uint8_t>& request) override {
            return r_.ticket_send(peer, request);
        }
        std::vector<std::vector<std::uint8_t>> collect(std::uint64_t ticket, std::uint64_t timeout_s,
                                                       std::optional<std::uint64_t> left_ms) override {
            return r_.ticket_collect(ticket, timeout_s, left_ms);
        }
        void drop(std::uint64_t ticket) override { r_.ticket_drop(ticket); }
        std::uint64_t took_ms() const override { return r_.took_ms_; }
        std::uint64_t now_s() const override { return r_.now_s(); }
        std::uint64_t now_ms() const override { return r_.now_ms(); }
        void wait_until(std::uint64_t t_s) override { r_.wait_until_s(t_s); }

    private:
        PathbRelayNode& r_;
    };

    static unsigned long long ull(const std::atomic<std::uint64_t>& a) { return static_cast<unsigned long long>(a.load()); }
    std::uint64_t now_ms() const { return clock_.mono_ms(); }
    std::int64_t now_ns() const { return static_cast<std::int64_t>(now_ms()) * 1000000; }
    std::uint64_t wall_ms() const { return clock_.wall_ms ? clock_.wall_ms() : clock_.wall_s() * 1000; }
    // Under the node lock: the caught-up lines' end, " at pos <best position> t=<unix ms>".
    std::string at_pos_t_locked() const {
        return " at pos " + std::to_string(node_->tree().best().pos) + " t=" + std::to_string(wall_ms());
    }
    void log(const std::string& s) const {
        if (log_) log_(s);
    }
    static std::string hex_short(const Hash32& h) {
        static const char* d = "0123456789abcdef";
        std::string s;
        for (int i = 0; i < 6; ++i) {
            s.push_back(d[h[i] >> 4]);
            s.push_back(d[h[i] & 15]);
        }
        return s;
    }

    // ---- the executor ----
    void post(std::function<void()> fn) {
        {
            std::lock_guard<std::mutex> lk(emtx_);
            if (!running_) return;
            events_.push_back(std::move(fn));
            note_queue_locked();
        }
        ecv_.notify_one();
    }
    // The mark of a link whose reader waits in post_from, as long as this stands: set and taken back under emtx_, on every
    // way out. The pass of the signs of life reads the marks (drive_liveness).
    struct ReaderWaits {
        std::multiset<std::uint64_t>& marks;
        std::multiset<std::uint64_t>::iterator at;
        ReaderWaits(std::multiset<std::uint64_t>& m, std::uint64_t p) : marks(m), at(m.insert(p)) {}
        ~ReaderWaits() { marks.erase(at); }
        ReaderWaits(const ReaderWaits&) = delete;
        ReaderWaits& operator=(const ReaderWaits&) = delete;
    };
    // A reader thread's event for peer `p`: one posted event per peer in flight; the reader waits until the
    // previous one has run (the link's TCP flow control engages). The readers' events are bounded by the link
    // count; the workers' posts (a carrier's completion, the join outcome, a link's down, our HELLO) are outside
    // this gate, bounded by the verify queue and the link count. An event whose peer is gone when it runs is
    // skipped (`gone` runs instead, when given).
    void post_from(std::uint64_t p, std::function<void()> fn, std::function<void()> gone = {}) {
        if (!o_.threads) {
            post([this, p, f = std::move(fn), g = std::move(gone)] {
                if (!peer_known(p)) {  // its link went down while the event waited
                    st_.stale_events++;
                    if (g) g();
                    return;
                }
                f();
            });
            return;
        }
        {
            std::unique_lock<std::mutex> lk(emtx_);
            if (inflight_.count(p) != 0) {
                st_.owner_waits++;
                const ReaderWaits mark(waiting_, p);
                fcv_.wait(lk, [&] { return !running_ || inflight_.count(p) == 0; });
            }
            if (!running_) return;
            inflight_.insert(p);
            events_.push_back([this, p, f = std::move(fn), g = std::move(gone)] {
                struct Done {
                    PathbRelayNode* r;
                    std::uint64_t p;
                    ~Done() {
                        {
                            std::lock_guard<std::mutex> l2(r->emtx_);
                            r->inflight_.erase(p);
                        }
                        r->fcv_.notify_all();
                    }
                } done{this, p};
                if (!peer_known(p)) {  // its link went down while the event waited
                    st_.stale_events++;
                    if (g) g();
                    return;
                }
                f();
            });
            note_queue_locked();
        }
        ecv_.notify_one();
    }
    void note_queue_locked() {
        const std::uint64_t n = events_.size();
        if (n > st_.owner_queue_hwm.load()) st_.owner_queue_hwm = n;
    }
    void owner_loop() {
        while (running_) {
            std::function<void()> fn;
            {
                std::unique_lock<std::mutex> lk(emtx_);
                ecv_.wait(lk, [&] { return !events_.empty() || !running_; });
                if (!running_) break;
                fn = std::move(events_.front());
                events_.pop_front();
            }
            fn();
            fn = nullptr;
            recheck_caught_up();
        }
    }
    // The pace of the upkeep and of the signs of life (ms).
    static constexpr int kUpkeepMs = 250;
    void maint_loop() {
        while (running_) {
            {
                std::unique_lock<std::mutex> lk(mmtx_);
                mcv_.wait_for(lk, std::chrono::milliseconds(kUpkeepMs), [&] { return !running_ || maint_wake_; });
                maint_wake_ = false;
            }
            if (!running_) break;
            tick();
        }
    }
    void wake_maint() {
        {
            std::lock_guard<std::mutex> lk(mmtx_);
            maint_wake_ = true;
        }
        mcv_.notify_one();
    }
    // The signs of life, on a thread of their own: they wait for nobody who holds the node lock. It has a condition
    // variable of its own, for a wake of the upkeep wakes one waiter. It ends before the links do (stop).
    // Its locks, one after the other, none taken while another one is held but where it says so:
    //   the words     the small mutex inside the node lock (never the node lock itself)
    //   the pass      emtx_ (the marks), then pmtx_ (the links and their clocks)
    //   a PING        rmtx_, the transport's list of links, the link's queue: it only stands in line there. A queue that is
    //                 full ends the link: then as a drop
    //   a drop        the transport's list and the link's queue (up to kDisconnectFlushMs for what is queued), the link's
    //                 descriptor; then its down event on this thread: pmtx_ (in it the frame meter's), nkmtx_, vmtx_, kmtx_,
    //                 rmtx_, tmtx_ (in it the peer book's) and emtx_ for the rest, which the owner runs later (on_peer_down)
    // A drop can last as long as the flush of its queue, so the PINGs go first.
    // The drops of one pass begin within kUpkeepMs, and a stop ends them.
    // What these PINGs do not change: a neighbour also ends a link when a write of its own makes no progress for the
    // transport's limit (carrier_net.hpp, m_send_timeout_ms). While a reader here waits, nothing empties its socket, so
    // that comes once the buffers of both systems are full. The neighbour dials again, and what was asked is asked again.
    void live_loop() {
        while (running_) {
            {
                std::unique_lock<std::mutex> lk(lmtx_);
                lcv_.wait_for(lk, std::chrono::milliseconds(kUpkeepMs), [&] { return !running_; });
            }
            if (!running_) break;
            say_long_hold();
            drive_liveness();
        }
    }
    // One line as soon as a hold of the node lock is long, while it lasts, and one at its end.
    void say_long_hold() {
        const auto say = [this](const std::string& l) {
            if (on_long_hold_) on_long_hold_(l);
            else log(l);
        };
        if (const std::optional<RelayNodeLock::Hold> e = lock_.said_end())
            say("relay: node lock: free after " + std::to_string(e->ms) + " ms, kind=" + hold_kind_name(e->kind));
        if (const std::optional<RelayNodeLock::Hold> h = lock_.say_long())
            say("relay: node lock: held " + std::to_string(h->ms) + " ms so far, kind=" + hold_kind_name(h->kind) +
                "; this node judges nothing else meanwhile");
    }

    // ---- links ----
    void note_rx(std::uint64_t p) {
        std::lock_guard<std::mutex> lk(pmtx_);
        const auto it = peers_.find(p);
        if (it != peers_.end()) it->second.last_rx_ms = now_ms();
    }
    std::uint64_t src_of(std::uint64_t p) const {
        std::lock_guard<std::mutex> lk(pmtx_);
        const auto it = peers_.find(p);
        return it != peers_.end() && it->second.src != 0 ? it->second.src : p;
    }
    // The source recorded with a job or a stored frame (`src`); 0 (none recorded): the link's source now.
    std::uint64_t recorded_src(std::uint64_t p, std::uint64_t src) const { return src != 0 ? src : src_of(p); }
    bool src_banned(std::uint64_t src) {
        {
            std::lock_guard<std::mutex> lk(vmtx_);
            if (dos_.is_banned(src)) return true;
        }
        return ::c2pool::v37n::net::is_addr_key(src) && links_.is_banned_key(src);
    }
    void open_up_gate(std::uint64_t p) {
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            up_done_.insert(p);
        }
        upcv_.notify_all();
        if (!links_.has_peer(p)) {
            std::lock_guard<std::mutex> lk(pmtx_);
            up_done_.erase(p);
        }
    }
    // A HELLO read before this node's up event ran for the link waits for it (bounded), so our HELLO goes out first.
    void wait_up_gate(std::uint64_t p) {
        if (!o_.threads) return;
        std::unique_lock<std::mutex> lk(pmtx_);
        for (int waited = 0; up_done_.count(p) == 0 && waited < kUpGateWaitMs; waited += 20) {
            upcv_.wait_for(lk, std::chrono::milliseconds(20));
            if (up_done_.count(p) != 0) break;
            lk.unlock();
            const bool gone = !links_.has_peer(p);
            lk.lock();
            if (gone) break;
        }
    }
    void on_peer_up(std::uint64_t p) {
        if (partitioned_) {
            links_.disconnect(p);
            return;
        }
        bool over = false;
        const std::uint64_t akey = links_.addr_key(p);
        const bool inbound = links_.is_inbound(p);
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            PeerSt s;
            s.src = akey != 0 ? akey : p;
            s.inbound = inbound;
            s.connected_ms = s.last_rx_ms = now_ms();
            if (t_dialing_relay == this) {
                s.out_host = dial_host_;
                s.out_port = dial_port_;
            }
            peers_[p] = s;
            meter_.link_up(s.src, static_cast<std::uint64_t>(now_ns()));
            if (inbound) {
                std::size_t n_in = 0;
                for (const auto& [q, ps] : peers_) n_in += ps.inbound ? 1 : 0;
                over = n_in > o_.max_inbound;
            }
        }
        if (test_up_mid_) test_up_mid_(p);  // KATs: a down event between this record and the link test below
        if (!links_.has_peer(p)) {  // the link ended: its down event ran already, or none follows
            bool had = false;
            std::uint64_t src = 0;
            {
                std::lock_guard<std::mutex> lk(pmtx_);
                // the record's remover counts the link down: a down event that ran meanwhile removed it and did so
                const auto it = peers_.find(p);
                had = it != peers_.end();
                if (had) {
                    src = it->second.src;
                    peers_.erase(it);
                    meter_.link_down(src, static_cast<std::uint64_t>(now_ns()));
                }
            }
            if (had) {
                release_src_(src);
                lines_gone_(p);
                post([this, p] {
                    const NodeGuard g(*this);
                    park_peer_gone_locked(p);
                });
            }
            return;
        }
        if (over) {
            st_.over_cap++;
            links_.disconnect(p);
            return;
        }
        post([this, p] { send_our_hello(p); });
    }
    // A removed record's source: its budget state forgotten (a link id) or released (an address key's last link).
    void release_src_(std::uint64_t src) {
        const bool addr = ::c2pool::v37n::net::is_addr_key(src);
        const bool last = !addr || links_.conns_from(src) == 0;
        std::lock_guard<std::mutex> lk(vmtx_);
        if (!addr)
            dos_.forget(src);
        else if (last)
            dos_.release(src, now_ns());
    }
    // A link has gone, its record removed before (line_of): what it left in the queues stands among the lines of those gone.
    void lines_gone_(std::uint64_t p) {
        std::lock_guard<std::mutex> lk(vmtx_);
        for (JobLines* q : {&carrier_q_, &receipt_q_, &parked_}) q->link_gone(p);
    }
    // `had`: this down event removed the peer's record (the meter counted the link down there).
    // The event runs on whatever thread ended the link, also inside a send. So what stands before the post waits for no node
    // work and takes no lock under which a send stands. The node lock and cumtx_ (the header asks are sent under both) are
    // taken in the posted part alone. Until it has run, the link's waiting and deferred header requests are skipped, for its
    // peer record is gone; its catch-up or its comparison may still ask: the transport, which has ended the link, refuses.
    void on_peer_down(std::uint64_t p, std::uint64_t src, bool had) {
        if (had) release_src_(src);
        {
            std::lock_guard<std::mutex> lk(vmtx_);
            strikes_by_peer_.erase(p);
            valid_.erase(p);
            claim_budget_.forget(p);
        }
        lines_gone_(p);
        tickets_peer_gone(p);
        {
            std::lock_guard<std::mutex> lk(rmtx_);
            reoffer_.erase(p);
            reoffer_t0_.erase(p);
        }
        {
            std::lock_guard<std::mutex> lk(tmtx_);
            for (Target& t : targets_)
                if (t.pid == p) release_target_locked(t);
        }
        post([this, p] {
            const NodeGuard g(*this);
            node_->disconnect(p);
            {   // the places of its header asks in the order of replies: no reply comes. Every header ask is sent under the
                // node lock, and from here on none is made of this link
                std::lock_guard<std::mutex> lk(kmtx_);
                hdr_fifo_.erase(p);
                hdr_arrived_.erase(p);
                hdr_at_.erase(p);
            }
            park_peer_gone_locked(p);
            // a departure: the peer's catch-up and hand-over leave the count together with its HELLO, and the catch-up's end
            // is evaluated (E-193)
            {
                std::lock_guard<std::mutex> lk(cumtx_);
                header_wants_.erase(p);  // its header requests: waiting, deferred, in flight
                headers_on_ctx_.erase(p);
                hdr_sent_.erase(p);
                catchup_.erase(p);
                last_ask_ms_.erase(p);
                handed_over_.erase(p);
                caught_up_locked();
            }
            std::lock_guard<std::mutex> lk(omtx_);
            omissions_.erase(p);
            given_.erase(p);
        });
    }
    // Under the node lock: a gone link's ask records leave every parked receipt (link ids are not reused, so they
    // gate nothing; one pass over the park, at most P-09 receipts), and its line there goes to those of the links gone.
    void park_peer_gone_locked(std::uint64_t p) {
        for (const ParkTurn& t : receipt_lines_.link_gone(p)) parked_receipts_.at(std::get<2>(t)).second.line.first = true;
        for (auto& [key, e] : parked_receipts_) {
            auto& asked = e.second.asked;
            const auto lo = asked.lower_bound(std::make_tuple(p, static_cast<Missing>(0), Hash32{}));
            auto hi = lo;
            while (hi != asked.end() && std::get<0>(*hi) == p) ++hi;
            asked.erase(lo, hi);
        }
    }
    // Disconnects and bans run on the maintenance thread (never under the node lock).
    void defer_drop(std::uint64_t p, std::uint64_t src, bool ban) {
        {
            std::lock_guard<std::mutex> lk(tmtx_);
            to_drop_.push_back(NetDrop{p, src, ban});
        }
        wake_maint();
    }
    std::size_t run_net_actions() {
        std::vector<NetDrop> drops;
        {
            std::lock_guard<std::mutex> lk(tmtx_);
            drops.swap(to_drop_);
        }
        for (const NetDrop& d : drops) {
            const bool addr = ::c2pool::v37n::net::is_addr_key(d.src);
            if (d.ban && addr && budget_.ban_seconds) {
                const bool fresh = !links_.is_banned_key(d.src);
                links_.ban_key(d.src, budget_.ban_seconds);  // every link from src dropped, p included
                if (fresh) {
                    st_.addr_bans++;
                    log("relay: address " + ::c2pool::v37n::net::addr_key_str(d.src) + " (peer " + std::to_string(d.peer) +
                        ") BANNED for " + std::to_string(budget_.ban_seconds) + " s");
                }
            } else {
                links_.disconnect(d.peer);
            }
            if (d.ban && addr) {
                std::lock_guard<std::mutex> lk(vmtx_);
                dos_.forget(d.src);
            }
        }
        return drops.size();
    }

    // ---- tokens ----
    void token(std::uint64_t p, FrameToken t, std::uint32_t n = 1) {
        if (t == FrameToken::Strike) strike(p, n, false);
        if (t == FrameToken::Drop) st_.drops++;
    }
    // STRIKE: `n` tokens of the sender's budget (`taken`: one of them was taken already, before RandomX).
    void strike(std::uint64_t p, std::uint32_t n, bool taken) { strike(p, src_of(p), n, taken); }
    // ... with the source recorded with a job (a job's verdict): the tokens come from the sender's source after its
    // link is gone.
    void strike(std::uint64_t p, std::uint64_t src, std::uint32_t n, bool taken) {
        if (n == 0) return;
        st_.strikes += n;
        const bool known = peer_known(p);
        std::lock_guard<std::mutex> lk(vmtx_);
        if (known) strikes_by_peer_[p] += n;  // a peer whose link is gone keeps no entry
        for (std::uint32_t k = taken ? 1 : 0; k < n; ++k) (void)dos_.grant_randomx(src, now_ns());
    }
    // BAN: the sender's address banned for ban_seconds (no address: the link dropped); the line names the check.
    void ban(std::uint64_t p, const std::string& why) { ban(p, src_of(p), why); }
    // ... with the source recorded with a job (a job's verdict): it names the sender's address after its link is gone.
    void ban(std::uint64_t p, std::uint64_t src, const std::string& why) {
        st_.bans++;
        log("relay: peer " + std::to_string(p) + " BANNED: " + (why.empty() ? std::string("(no reason given)") : why));
        defer_drop(p, src, true);
    }
    // The job's token back: the solicited credit, or the source's token (a valid object, or no RandomX spent).
    void refund(const Job& j) {
        std::lock_guard<std::mutex> lk(vmtx_);
        if (j.solicited)
            solicited_ = std::min<double>(o_.solicited_credits, solicited_ + 1.0);
        else
            dos_.on_valid_pow(j.src, now_ns());
    }
    void refill_solicited_locked() {
        const std::uint64_t now = now_ms();
        if (solicited_ms_ != 0 && now > solicited_ms_)
            solicited_ = std::min<double>(o_.solicited_credits,
                                          solicited_ + static_cast<double>(now - solicited_ms_) * kSolicitedRefillPerS / 1000.0);
        solicited_ms_ = now;
    }

    // ---- the verify pool ----
    // The KATs' job of a frame: the kind its opcode names, a receipt with its turn.
    Job test_job(std::uint64_t peer, std::uint64_t src, const std::vector<std::uint8_t>& frame) {
        const bool receipt = !frame.empty() && frame[0] == kOpFbReceipts;
        Job j{receipt ? Job::Kind::Receipt : Job::Kind::Carrier, peer, src, frame, 0};
        std::lock_guard<std::mutex> lk(vmtx_);
        if (receipt) j.turn = ++job_turns_.last;
        return j;
    }
    void enqueue_job(Job j) {
        if (j.peer == PathbNode::kOwnPeer) {  // the node's own: its own queue, no budget, never dropped (run_own)
            {
                std::lock_guard<std::mutex> lk(vmtx_);
                own_q_.push_back(std::move(j));
            }
            vcv_.notify_one();
            return;
        }
        // P-15 at arrival: above the peer's valid-object budget an unsolicited frame is DROPPED (counted; no token)
        if (!j.solicited && !j.rerun && !valid_has(j.peer)) {
            st_.p15_drops++;
            return;
        }
        std::optional<Job> out;
        {
            std::lock_guard<std::mutex> lk(vmtx_);
            JobLines& q = queue_of(j);
            q.push_back(line_of(j), std::move(j));  // it counts on its line before one goes
            if (q.size() > o_.verify_queue_max) out = q.drop_from_longest();  // no penalty
        }
        vcv_.notify_one();
        if (!out) return;
        if (out->kind == Job::Kind::Receipt && (out->rerun || out->line.first)) {
            post([this, kept = std::move(*out)] { back_to_park(kept, false); });
            return;
        }
        st_.queue_dropped++;
        st_.verify_queue_drops++;
    }
    // A receipt that a full list pushes out is not dropped when its link has gone and cannot send it again (out of the
    // verify queue, or out of the list without a token: `dry`), nor, out of the queue, when it waited here before (for an
    // input or a key). It goes among those that wait for an input, on its line there, and is due: it runs again with room,
    // a `dry` one once its source has a token. One event for each; a link that has gone adds none.
    void back_to_park(const Job& j, bool dry) {
        const NodeGuard g(*this);
        const Hash32 key = receipt_key(j.frame);
        park_receipt_locked(key, j.asked, j);
        const auto it = parked_receipts_.find(key);
        if (it == parked_receipts_.end()) return;
        it->second.second.dry = dry;
        receipt_due_[it->second.first] = key;
    }
    // Under vmtx_: the peers' carriers and their receipts wait apart, each kind up to verify_queue_max: neither pushes the
    // other out.
    JobLines& queue_of(const Job& j) { return j.kind == Job::Kind::Carrier ? carrier_q_ : receipt_q_; }
    // Under vmtx_ or the node lock (pmtx_ is taken inside them, never the other way round): the line a job is put on,
    // that of the link that gave it first (Job::line) while that one is up, else its sender's. A link's record leaves
    // peers_ before what it left goes to the lines of those gone (lines_gone_, park_peer_gone_locked), so nothing stays
    // on a line as if its link were up. What waits when its line's link goes stands among those gone, also when a link
    // that is up gave it too, until it is put on a line again.
    Line line_of(const Job& j) const {
        const std::uint64_t link = j.line.second != 0 && peer_known(j.line.second) ? j.line.second : j.peer;
        return Line{!peer_known(link), link};
    }
    bool queued_locked() const { return !carrier_q_.empty() || !receipt_q_.empty() || !own_q_.empty(); }
    void park_job(Job j, std::uint64_t not_before_ms) {
        std::optional<Job> out;
        {
            std::lock_guard<std::mutex> lk(vmtx_);
            j.not_before_ms = not_before_ms;
            if (j.peer == PathbNode::kOwnPeer) {  // outside parked_max
                own_retry_.push_back(std::move(j));
                return;
            }
            if (o_.parked_max == 0) return;
            parked_.push_back(line_of(j), std::move(j));
            if (parked_.size() > o_.parked_max) out = parked_.drop_from_longest();  // no penalty
        }
        if (!out) return;
        if (out->kind == Job::Kind::Receipt && out->line.first) {
            post([this, kept = std::move(*out)] { back_to_park(kept, true); });
            return;
        }
        st_.queue_dropped++;
        st_.rx_park_drops++;
    }
    void due_parked_locked() {
        const std::uint64_t t = now_ms();
        for (auto it = parked_.begin(); it != parked_.end();) {
            const auto at = it++;
            if (at->second.not_before_ms > t) continue;
            Job due = parked_.take(at);
            queue_of(due).push_front(due.line, std::move(due));
        }
        for (auto it = own_retry_.begin(); it != own_retry_.end();) {
            if (it->not_before_ms <= t) {
                own_q_.push_back(std::move(*it));
                it = own_retry_.erase(it);
            } else {
                ++it;
            }
        }
    }
    // Under vmtx_, with a job queued: the next one. While the node's own work and the peers' both have one, one of each in
    // turn; of the peers', while a carrier and a receipt wait, one of each in turn.
    Job next_job_locked() {
        own_turn_ = !own_turn_;
        const bool peers = !carrier_q_.empty() || !receipt_q_.empty();
        if (!own_q_.empty() && (!peers || own_turn_)) {
            Job j = std::move(own_q_.front());
            own_q_.pop_front();
            own_run_.push_back(j);  // until run_own has settled it: no moment in which own_unplaced misses it
            return j;
        }
        carrier_turn_ = !carrier_q_.empty() && (receipt_q_.empty() || !carrier_turn_);
        JobLines& q = carrier_turn_ ? carrier_q_ : receipt_q_;
        return q.take(q.begin());
    }
    void verify_loop() {
        while (running_) {
            Job j;
            {
                std::unique_lock<std::mutex> lk(vmtx_);
                vcv_.wait_for(lk, std::chrono::milliseconds(200),
                              [&] { return queued_locked() || !running_; });
                if (!running_) break;
                due_parked_locked();
                if (!queued_locked()) continue;
                j = next_job_locked();
                ++vbusy_;
            }
            run_job(std::move(j));
            --vbusy_;
            recheck_caught_up();
        }
    }
    // One job: the sender's token, then the admission under the node lock; the token goes back unless the outcome
    // costs one (STRIKE) or bans.
    void run_job(Job j) {
        if (j.peer == PathbNode::kOwnPeer) {
            run_own(std::move(j));
            return;
        }
        if (src_banned(j.src)) {
            st_.banned_src_dropped++;
            return;
        }
        bool granted = false;
        {
            std::lock_guard<std::mutex> lk(vmtx_);
            if (j.solicited) {
                refill_solicited_locked();
                if (solicited_ >= 1.0) {
                    solicited_ -= 1.0;
                    granted = true;
                }
            } else {
                granted = dos_.grant_randomx(j.src, now_ns());
            }
        }
        if (granted && j.solicited) st_.solicited_jobs++;
        if (!granted) {
            st_.rx_deferred++;
            park_job(std::move(j), now_ms() + o_.park_retry_ms);
            return;
        }
        if (j.kind == Job::Kind::Carrier) {
            PathbNode::CarrierTicket t;
            std::uint64_t fresh = 0;
            bool rx_fail = false;
            std::string rx_why;
            std::optional<Hash32> nk;
            {
                const NodeGuard g(*this);
                if (!running_) {
                    refund(j);
                    return;
                }
                if (!j.solicited) fresh = new_carried(j.frame);
                try {
                    t = node_->begin_carrier(j.peer, j.frame, true, j.solicited, j.arrival, j.src, j.key_fails);
                } catch (const RandomxFailure& e) {
                    rx_fail = true;
                    rx_why = e.what();
                    nk = not_keyed_seed(e);
                }
            }
            if (rx_fail) {
                if (nk) not_keyed(std::move(j), *nk);
                else rx_failed(std::move(j), "carrier", rx_why);
                return;
            }
            // the token stays spent for a STRIKE or a BAN (begin_carrier's verdict is final for both); a solicited
            // frame's STRIKE takes its token from the source as well
            const bool kept = t.admit.verdict == AdmitVerdict::Strike || t.admit.verdict == AdmitVerdict::Ban;
            if (!kept) refund(j);
            const bool taken = kept && !j.solicited;
            const bool solicited = j.solicited;
            ++rx_events_;  // not judged until its placement runs (E-193)
            post([this, t = std::move(t), src = j.src, taken, solicited, fresh]() mutable {
                --rx_events_;
                complete_job(std::move(t), src, taken, solicited, fresh);
            });
            return;
        }
        std::vector<NodeEventResult> rs;
        Effects fx;
        bool rx_fail = false;
        std::string rx_why;
        std::optional<Hash32> nk;
        std::uint64_t fresh = 0;
        {
            const NodeGuard g(*this);
            if (!running_) {
                refund(j);
                return;
            }
            try {
                rs = node_->on_receipts(j.peer, j.frame);
            } catch (const RandomxFailure& e) {
                rx_fail = true;
                rx_why = e.what();
                nk = not_keyed_seed(e);
            }
            if (!rx_fail)
                for (const NodeEventResult& r : rs) {
                    const bool park = r.action == NodeAction::Parked && r.admit.missing && rerun_cause(*r.admit.missing);
                    const Hash32 key = park ? receipt_key(j.frame) : Hash32{};
                    if (park) park_receipt_locked(key, std::move(j.asked), j);
                    after_result_locked(j.peer, r, std::nullopt, fx, !j.solicited, /*carrier=*/false,
                                        park ? std::optional<Hash32>(key) : std::nullopt);
                    // a first-seen receipt (held now, or evicted at once by P-09; a copy held before is a duplicate),
                    // or a #7 refusal
                    if ((r.admit.verdict == AdmitVerdict::AdmitPending &&
                         (r.action == NodeAction::Pending || !node_->pending().holds(r.admit.id))) ||
                        (r.admit.verdict == AdmitVerdict::Refuse && r.admit.row == RowId::R21))
                        ++fresh;
                }
        }
        if (rx_fail) {
            if (nk) not_keyed(std::move(j), *nk);
            else rx_failed(std::move(j), "receipt", rx_why);
            return;
        }
        if (!j.solicited && fresh > 0) valid_count(j.peer, fresh);  // its first placement, a re-run or not
        bool kept = false;
        for (const NodeEventResult& r : rs) kept = apply_result(j.peer, r, !kept, j.src) || kept;
        if (!kept) refund(j);
        run_effects(fx);
    }
    // The second run of the node's own work: an own share that waited for an input, or a receipt a switch could not put
    // back (park_unheld_locked). Judged as any object is, its RandomX computed here; no token is taken and nobody is
    // charged. A RandomX failure runs it again after park_retry_ms, however often (a seed not keyed: no alarm).
    void run_own(Job j) {
        struct Settled {
            PathbRelayNode& r;
            Hash32 id;
            ~Settled() {
                std::lock_guard<std::mutex> lk(r.vmtx_);
                const auto it = std::find_if(r.own_run_.begin(), r.own_run_.end(), [&](const Job& x) { return x.own_id == id; });
                if (it != r.own_run_.end()) r.own_run_.erase(it);
            }
        } settled{*this, j.own_id};
        NodeEventResult r;
        Effects fx;
        bool later = false, alarm = false;  // run again: a RandomX failure, or the relay stops (own_waiting counts it)
        std::string why;
        {
            const NodeGuard g(*this, false, HoldKind::Own);
            try {
                if (!running_) {
                    later = true;
                } else if (j.kind == Job::Kind::Carrier) {
                    r = node_->own_carrier_again(j.frame);
                } else if (std::vector<NodeEventResult> rs = node_->on_receipts(PathbNode::kOwnPeer, j.frame); rs.size() == 1) {
                    r = std::move(rs[0]);
                    if (r.action == NodeAction::Parked) r.own_receipt = j.frame;
                }
            } catch (const RandomxFailure& e) {
                later = true;
                alarm = !not_keyed_seed(e);
                why = e.what();
            }
            if (!later) {
                own_settled_locked(j, r, fx);
                take_rx_failed_locked(fx);
            }
        }
        if (later) {
            if (alarm) rx_alarm("own share", why);
            park_job(std::move(j), now_ms() + o_.park_retry_ms);
            return;
        }
        run_effects(fx);
    }
    // Under the node lock: what follows a run of the node's own work `j` with the result `r`. One that waits for an input
    // goes to the park of its kind with the asks it made; one that the node cannot judge now waits too
    // (wait_unjudged_locked); anything else ends an own share: it counts, or `own_end_locked` keeps why not.
    void own_settled_locked(const Job& j, const NodeEventResult& r, Effects& fx) {
        const bool runs_again = r.action == NodeAction::Parked && r.admit.missing && rerun_cause(*r.admit.missing);
        if (r.own_parked && node_->parked_held(*r.own_parked)) {  // in the deferred store until its cause or its bin's end
            if (runs_again) {
                after_result_locked(PathbNode::kOwnPeer, r, *r.own_parked, fx, false, true);
                return;
            }
            (void)node_->take_parked(*r.own_parked);  // no input ends its cause: it waits as a receipt (wait_unjudged_locked)
        }
        if (runs_again && !r.own_receipt.empty()) {
            const Hash32 key = receipt_key(r.own_receipt);
            Job k = j;
            k.kind = Job::Kind::Receipt;
            k.frame = r.own_receipt;
            park_receipt_locked(key, k.asked, k);
            after_result_locked(PathbNode::kOwnPeer, r, std::nullopt, fx, false, false, key);
            return;
        }
        if (r.action != NodeAction::Parked)
            after_result_locked(PathbNode::kOwnPeer, r, std::nullopt, fx, false, j.kind == Job::Kind::Carrier);
        if (!j.own()) return;
        if ((r.action == NodeAction::Parked || r.action == NodeAction::NodeInternal) && wait_unjudged_locked(j)) return;
        own_end_locked(j, r.action == NodeAction::Parked ? std::string(node_->cannot_judge()) : node_->own_refusal(r));
    }
    // Under the node lock: an own share that the node cannot judge NOW, for a cause that no input ends: a takeover runs, a
    // vote passes, its own chain or its data does not answer. That is no end of a share: it ends when it has its place, when
    // its bin closes, or when a rule refuses it. So it waits in the receipt park, as a receipt, and is judged again when the
    // best tip or the node's own flags have changed (unjudged_due); a node that is broken or stops writes it at its stop.
    // False: its frame does not encode.
    bool wait_unjudged_locked(const Job& j) {
        Job k = j;
        k.frame = receipt_frame(j);
        k.kind = Job::Kind::Receipt;
        if (k.frame.empty()) return false;
        node_->note_own(j.own_id, j.origin_h, j.tag);
        const Hash32 key = receipt_key(k.frame);
        park_receipt_locked(key, k.asked, k);
        own_unjudged_.insert(key);
        return true;
    }
    // At the tick: the own shares that the node could not judge are due when what kept it from it can have changed.
    void unjudged_due() {
        const NodeGuard g(*this);
        const std::pair<Hash32, bool> now{node_->tree().best().id, node_->can_judge_own()};
        if (own_unjudged_.empty() || now == own_unjudged_at_) return;
        own_unjudged_at_ = now;
        for (const Hash32& key : own_unjudged_)
            if (const auto it = parked_receipts_.find(key); it != parked_receipts_.end()) receipt_due_[it->second.first] = key;
        own_unjudged_.clear();
    }
    // The FB_RECEIPTS frame of the one share that a job of the node itself holds: a receipt's own frame, a carrier's own body
    // in one. Empty: it does not decode.
    std::vector<std::uint8_t> receipt_frame(const Job& j) const {
        if (j.kind == Job::Kind::Receipt) return j.frame;
        CarrierBodyV3 c;
        if (j.frame.size() <= kFrameHeaderBytes ||
            decode_carrier_body_v3(j.frame.data() + kFrameHeaderBytes, j.frame.size() - kFrameHeaderBytes,
                                   CarrierLimits{buffers_.receipt, p_.r_max}, c) != WireError::None)
            return {};
        return encode_fb_receipts(chain_id_, std::vector<ReceiptBodyV3>{c.own}, p_).value_or(std::vector<std::uint8_t>{});
    }
    // A link is ready: what the node itself has parked for an input that no peer ready now was asked for is due, so its next
    // run asks one (own_ask_peer_locked). With no peer at all nobody can be asked: it waits, and ends with its bin.
    void own_asks_again() {
        const NodeGuard g(*this);
        const std::vector<std::uint64_t> ready = ready_peers();
        for (const auto& [key, e] : parked_receipts_) {
            if (e.second.peer != PathbNode::kOwnPeer) continue;
            const bool asked = std::any_of(e.second.asked.begin(), e.second.asked.end(), [&](const auto& a) {
                return std::find(ready.begin(), ready.end(), std::get<0>(a)) != ready.end();
            });
            if (!asked) receipt_due_[e.first] = key;
        }
    }
    // Under the node lock: an own share that waited is at its end: `why` it does not count; empty: it counts.
    void own_end_locked(const Job& j, const std::string& why) {
        if (node_->own_note(j.own_id))
            node_->own_ended(j.own_id, why);
        else
            own_ends_.push_back(PathbNode::OwnEnd{j.own_id, j.tag, why});
    }
    // Under the node lock: the receipts a switch could not put back into the pending set because their Monero parent was
    // not held at that moment: into the receipt park, indexed under that parent, its context asked of a peer. They had
    // their place on the pool's chain: whoever's they are, they are outside the park's cap. What bounds them is what the
    // chain can place while a bin is open: each leaves with its origin bin, which its place names.
    void park_unheld_locked(Effects& fx) {
        for (const PathbNode::Unheld& u : node_->take_unheld()) {
            const ReceiptBodyV3& b = u.body;
            const std::optional<std::vector<std::uint8_t>> f =
                    encode_fb_receipts(chain_id_, std::vector<ReceiptBodyV3>{b}, p_);
            if (!f) continue;
            Job j{Job::Kind::Receipt, PathbNode::kOwnPeer, PathbNode::kOwnPeer, *f, 0, false, true};
            j.origin_h = u.h;
            if (const std::optional<PathbNode::OwnNote> n = node_->own_note(receipt_id(b))) {
                j.own_id = receipt_id(b);
                j.tag = n->tag;
                j.origin_h = n->h;
            }
            const Hash32 key = receipt_key(*f);
            park_receipt_locked(key, {}, j);
            NodeEventResult r;
            r.action = NodeAction::Parked;
            r.admit.missing = Missing::MoneroBlock;
            r.admit.fetch = b.blob.prev_id;
            after_result_locked(PathbNode::kOwnPeer, r, std::nullopt, fx, false, false, key);
        }
    }
    // Under the node lock: the peer that an object of the node itself is asked for: the first ready one its record
    // `asked` does not name for this cause and object; with no record, the ready ones in turn. 0: none.
    std::uint64_t own_ask_peer_locked(const std::set<std::tuple<std::uint64_t, Missing, Hash32>>* asked, Missing m,
                                      const Hash32& object) {
        const std::vector<std::uint64_t> ready = ready_peers();
        if (ready.empty()) return 0;
        if (asked == nullptr) return ready[own_ask_turn_++ % ready.size()];
        for (const std::uint64_t p : ready)
            if (asked->count(std::make_tuple(p, m, object)) == 0) return p;
        return 0;
    }
    // The placement on the owner. The carriers it releases whose admission fails with a RandomX failure come back
    // from the node (take_rx_failed) and are parked and run again; the placed carrier keeps its result and effects.
    // A RandomX failure of this frame's own re-admission parks this frame (its solicited state kept). src: the source
    // recorded with the job (its verdict's BAN).
    void complete_job(PathbNode::CarrierTicket t, std::uint64_t src, bool token_kept, bool solicited = false,
                      std::uint64_t fresh = 0) {
        const std::uint64_t peer = t.peer;
        const Hash32 digest = ::v37::sha256d(t.frame);
        std::vector<std::uint8_t> frame = t.frame;
        const PathbNode::Arrival arrival = t.arrival;
        const std::uint8_t key_fails = t.key_fails;
        NodeEventResult r;
        Effects fx;
        bool rx_fail = false;
        std::string rx_why;
        std::optional<Hash32> nk;
        {
            const NodeGuard g(*this, false, HoldKind::Held);
            try {
                r = node_->complete_carrier(std::move(t));
            } catch (const RandomxFailure& e) {
                rx_fail = true;
                rx_why = e.what();
                nk = not_keyed_seed(e);
            }
            if (!rx_fail) after_result_locked(peer, r, digest, fx, !solicited);
            if (!take_rx_failed_locked(fx)) lock_.not_kind(HoldKind::Held);
        }
        if (rx_fail) {
            if (!nk) rx_alarm("carrier placement", rx_why);
            rehold_placement_(peer, src, std::move(frame), solicited, arrival, nk, key_fails);
            run_effects(fx);
            return;
        }
        if (!solicited && (r.action == NodeAction::Placed || r.action == NodeAction::SideBranch ||
                           r.action == NodeAction::Switched || r.action == NodeAction::JoinerPath))
            valid_count(peer, 1 + fresh);  // its first placement, a re-run or not: its own body and its new carried ones
        (void)apply_result(peer, r, token_kept, src);
        run_effects(fx);
    }
    // A carrier whose placement failed with a RandomX failure: held by its seed (not keyed) or parked, with the source
    // recorded with its job and its count.
    void rehold_placement_(std::uint64_t peer, std::uint64_t src, std::vector<std::uint8_t> frame, bool solicited,
                           const PathbNode::Arrival& arrival, const std::optional<Hash32>& nk, std::uint8_t key_fails) {
        Job j{Job::Kind::Carrier, peer, src, std::move(frame), 0, solicited, true};
        j.arrival = arrival;
        j.key_fails = key_fails;
        if (nk) hold_by_seed(std::move(j), *nk);
        else park_job(std::move(j), now_ms() + o_.park_retry_ms);
    }
    // A RandomX failure (RandomxFailure from the hash) inside an admission: node-internal, a local alarm; the token
    // goes back and the frame is parked and run again; no strike, no ban.
    // P-50: a claim-leaf alarm on a frame `p` relayed (not a reply to this node's own request); the bucket empty:
    // the link dropped, no ban, no token, no verdict changed (the frame is DEFERred either way).
    void claim_charge(std::uint64_t p) {
        st_.claim_alarms++;
        bool ok = true;
        {
            std::lock_guard<std::mutex> lk(vmtx_);
            ok = claim_budget_.charge(p, now_ms() / 1000, true);
        }
        if (ok) return;
        st_.claim_alarm_drops++;
        log("relay: peer " + std::to_string(p) + ": claim-leaf alarm budget empty (P-50) -> link dropped, no ban");
        defer_drop(p, src_of(p), false);
    }
    void rx_failed(Job j, const char* where, const std::string& why) {
        rx_alarm(where, why);
        refund(j);
        j.rerun = true;  // run again (not gated again; counted at its first placement)
        park_job(std::move(j), now_ms() + o_.park_retry_ms);
    }
    // ... on a seed not keyed: no alarm; the token goes back; the job held by its seed.
    void not_keyed(Job j, const Hash32& seed) {
        refund(j);
        j.rerun = true;
        hold_by_seed(std::move(j), seed);
    }
    static std::optional<Hash32> not_keyed_seed(const RandomxFailure& e) {
        if (const auto* nk = dynamic_cast<const RandomxNotKeyed*>(&e)) return nk->seed;
        return std::nullopt;
    }
    // The jobs waiting for a seed's keying, by seed, under one cap for the whole set (parked_max); over it the source
    // with the most jobs loses one (line_gives, by the receipts' own turns), the new one counted. They run again when
    // their seed is keyed (on_seed_keyed), at once when it is keyed already (read under vmtx_, which on_seed_keyed takes
    // after the keying is installed), and all of them at each Monero tip event (on_monero_tip); a job is dropped at the
    // second tip event in its life that finds its seed's keying failed since the previous event and the seed not keyed
    // (no strike, no ban). Two events that count so lie seed_fail_ms apart at the least; one between them runs the jobs
    // again and leaves the count.
    void hold_by_seed(Job j, const Hash32& seed) {
        if (j.peer == PathbNode::kOwnPeer) {  // the node's own work: no cap, no drop; tried again
            park_job(std::move(j), now_ms() + o_.park_retry_ms);
            return;
        }
        st_.rx_not_keyed++;
        {
            std::lock_guard<std::mutex> lk(vmtx_);
            if (seed_resident_ && seed_resident_(seed)) {  // keyed meanwhile: runs now
                queue_of(j).push_back(line_of(j), std::move(j));
            } else if (o_.parked_max == 0) {
                st_.queue_dropped++;
                return;
            } else {
                const std::uint64_t q = ++seed_seq_;
                seed_src_[j.src].push_back(SeedTurn{q, seed, j.turn});
                seed_held_[seed].push_back(SeedHeld{q, std::move(j)});
                if (++seed_held_n_ > o_.parked_max) evict_seed_held_locked();
                return;
            }
        }
        vcv_.notify_one();
    }
    void evict_seed_held_locked() {
        auto top = seed_src_.end();
        for (auto it = seed_src_.begin(); it != seed_src_.end(); ++it)
            if (top == seed_src_.end() || it->second.size() > top->second.size()) top = it;
        if (top == seed_src_.end()) return;
        std::deque<SeedTurn>& line = top->second;
        auto goes = line_gives(line.begin(), line.end(), [](const SeedTurn& e) { return e.turn != 0; });
        if (goes->turn != 0)  // one that waited elsewhere first came here late: the last by its own turn goes, not that one
            goes = std::max_element(line.begin(), line.end(), [](const SeedTurn& a, const SeedTurn& b) { return a.turn < b.turn; });
        const std::uint64_t q = goes->seq;
        const Hash32 seed = goes->seed;
        line.erase(goes);
        if (top->second.empty()) seed_src_.erase(top);
        const auto s = seed_held_.find(seed);
        if (s != seed_held_.end()) {
            for (auto it = s->second.begin(); it != s->second.end(); ++it)
                if (it->seq == q) {
                    s->second.erase(it);
                    break;
                }
            if (s->second.empty()) seed_held_.erase(s);
        }
        --seed_held_n_;
        st_.seed_held_evicted++;
        st_.queue_dropped++;
    }
    // Into the verify queue: every job held for any seed. A seed in key_failed_ (its keying failed since the last tip
    // event) that is not keyed now counts one for each of its jobs; a job at kSeedKeyFailsMax is dropped (`expired`;
    // no strike, no ban). key_failed_ is cleared, but by an event too soon after the last one that counted: it counts
    // nothing and leaves key_failed_ to the next.
    std::size_t release_all_seed_held_locked(std::size_t& expired) {
        const std::uint64_t now = now_ms();
        const bool counts = !seed_counted_ms_ || now - *seed_counted_ms_ >= o_.seed_fail_ms;
        if (counts && !key_failed_.empty()) seed_counted_ms_ = now;
        std::size_t n = 0;
        for (auto& [s, dq] : seed_held_) {
            const bool counted = counts && key_failed_.count(s) != 0 && !(seed_resident_ && seed_resident_(s));
            for (SeedHeld& h : dq) {
                if (counted && ++h.job.key_fails >= kSeedKeyFailsMax) {
                    ++expired;
                    continue;
                }
                queue_of(h.job).push_front(line_of(h.job), std::move(h.job));
                ++n;
            }
        }
        seed_held_.clear();
        seed_src_.clear();
        seed_held_n_ = 0;
        if (counts) key_failed_.clear();
        st_.seed_held_expired += expired;
        st_.queue_dropped += expired;
        return n;
    }
    // Into the verify queue: every job held for `seed`; then one pass over the sources' lists takes out the
    // entries of `seed` (a source left with none is erased); its steps counted in seed_release_steps.
    std::size_t release_seed_held_locked(const Hash32& seed) {
        const auto s = seed_held_.find(seed);
        if (s == seed_held_.end()) return 0;
        std::size_t n = 0;
        for (SeedHeld& h : s->second) {
            queue_of(h.job).push_front(line_of(h.job), std::move(h.job));
            ++n;
        }
        seed_held_.erase(s);
        seed_held_n_ -= n;
        std::uint64_t steps = 0;
        for (auto src = seed_src_.begin(); src != seed_src_.end();) {
            auto& l = src->second;
            steps += 1 + l.size();
            l.erase(std::remove_if(l.begin(), l.end(),
                                   [&seed](const SeedTurn& e) { return e.seed == seed; }),
                    l.end());
            src = l.empty() ? seed_src_.erase(src) : std::next(src);
        }
        st_.seed_release_steps += steps;
        return n;
    }
    // The alarm: every failure counted; a log line when RandomX starts failing (where, and the failure's reason) and
    // one when a hash is computed again (rx_tick).
    void rx_alarm(const std::string& where, const std::string& why = {}) {
        st_.rx_failures++;
        rx_mark_ = rx_ok_.load();
        if (!rx_failing_.exchange(true))
            log("relay: RandomX failing (" + where + (why.empty() ? "" : ": " + why) + "): frames parked and run again");
    }
    void rx_tick() {
        if (rx_failing_.load() && rx_ok_.load() > rx_mark_.load() && rx_failing_.exchange(false))
            log("relay: RandomX hashes again");
    }
    // Under the node lock: the carried bodies of a carrier frame this node holds no pending copy of.
    std::uint64_t new_carried(const std::vector<std::uint8_t>& f) {
        if (f.size() < kFrameHeaderBytes) return 0;
        CarrierBodyV3 c;
        if (decode_carrier_body_v3(f.data() + kFrameHeaderBytes, f.size() - kFrameHeaderBytes,
                                   CarrierLimits{buffers_.receipt, p_.r_max}, c) != WireError::None)
            return 0;
        std::uint64_t n = 0;
        for (const ReceiptBodyV3& b : c.carried) n += node_->pending().holds(receipt_id(b)) ? 0 : 1;
        return n;
    }
    // P-15: one bucket per peer, `valid_rate_` objects/s up to `valid_cap_`; a frame arrives only while one object is
    // left; the objects are counted after their verdict.
    bool valid_has(std::uint64_t p) {
        bool ok = false;
        {
            std::lock_guard<std::mutex> lk(vmtx_);
            ok = valid_bucket_locked(p).tokens >= 1.0;
        }
        valid_gone(p);
        return ok;
    }
    void valid_count(std::uint64_t p, std::uint64_t n) {
        {
            std::lock_guard<std::mutex> lk(vmtx_);
            valid_bucket_locked(p).tokens -= static_cast<double>(n);
            st_.p15_counted += n;
        }
        valid_gone(p);
    }
    // A bucket made for a peer whose link went down meanwhile does not stay (on_peer_down erases the others).
    void valid_gone(std::uint64_t p) {
        if (peer_known(p)) return;
        std::lock_guard<std::mutex> lk(vmtx_);
        valid_.erase(p);
    }
    // A catch-up wait recorded for a link that went down meanwhile does not stay (the link-down handler erases the
    // others).
    void fold_wait_gone(std::uint64_t p) {
        if (peer_known(p)) return;
        std::lock_guard<std::mutex> lk(nkmtx_);
        fold_wait_.erase(p);
    }
    // An omission entry made for a link that went down meanwhile does not stay (a carrier run again after its link's
    // down: a RandomX park, a parked frame's re-run, a queued verify job); the total keeps the count. The link-down
    // handler erases the others, so the log holds only links that are up.
    void omission_gone(std::uint64_t p) {
        if (peer_known(p)) return;
        std::lock_guard<std::mutex> lk(omtx_);
        omissions_.erase(p);
    }
    struct ValidBucket {
        double tokens = 0;
        std::uint64_t ms = 0;
    };
    ValidBucket& valid_bucket_locked(std::uint64_t p) {
        const std::uint64_t now = now_ms();
        const auto [it, fresh] = valid_.try_emplace(p);
        ValidBucket& b = it->second;
        if (fresh) {
            b.tokens = valid_cap_;
        } else if (now > b.ms) {
            b.tokens = std::min(valid_cap_, b.tokens + static_cast<double>(now - b.ms) * valid_rate_ / 1000.0);
        }
        b.ms = now;
        return b;
    }
    double valid_left(std::uint64_t p) {
        std::lock_guard<std::mutex> lk(vmtx_);
        return valid_bucket_locked(p).tokens;
    }

    // A frame taken out of the node to be run again, with the note of its own share (none: a peer's frame).
    struct Taken {
        ParkedFrame f;
        std::optional<PathbNode::OwnNote> own;
    };
    // Under the node lock, in the hold that takes the frame out: its bin may close before its job is made, and the note
    // goes with the bin.
    Taken taken_locked(ParkedFrame f) const {
        Taken t{std::move(f), std::nullopt};
        if (t.f.peer == PathbNode::kOwnPeer) t.own = node_->own_note(t.f.id);
        return t;
    }
    // What follows an admission outcome outside the node lock.
    struct Effects {
        bool join = false;
        std::set<Missing> rerun;                            // causes whose parked frames run again
        // (a Monero block, the peer that sent the object, the want's class: Carrier for a carrier, Receipt for a receipt)
        std::vector<std::tuple<Hash32, std::uint64_t, CtxClass>> ctx;
        std::vector<std::uint64_t> bans;                    // servers of refuted walked variants or body sets
        std::vector<std::string> bans_why;                  // one per entry of bans
        std::vector<std::uint64_t> strikes;                 // servers of walked body sets struck once
        std::vector<Taken> rx_retry;                        // frames whose admission failed with a RandomX failure
        std::vector<Taken> rx_rerun;                        // frames to run again after a counted RandomX failure
        std::vector<Taken> again;                           // released carriers that wait again: they run again at once
        std::vector<std::pair<Taken, Hash32>> rx_not_keyed;  // ... failed on a seed not keyed: (frame, seed)
        std::vector<std::pair<std::uint64_t, std::uint64_t>> p15;  // released carriers placed: (peer, objects)
        std::vector<std::string> lines;                     // the STRIKE / REFUSE lines of the drained carriers
        std::vector<std::pair<std::uint64_t, std::vector<Offer>>> gaps;  // receipts to give again: (peer, receipts)
        std::size_t gap_cap = 0;                            // ... the cap of a peer's re-offer queue (P-09)
        std::vector<PathbNode::DrainedResult> penalties;    // the STRIKE and BAN verdicts of the drained carriers
    };
    // Under the node lock: the released carriers whose admission failed with a RandomX failure, to park; the carriers
    // the node placed on its own (a drain's released carriers, a bind's walked carriers), counted as received frames are,
    // and their STRIKE and BAN verdicts charged to their senders as a received frame's are (run_effects).
    // A released carrier that waits again, for a cause that a later event ends (rerun_cause), leaves the deferred store
    // here and runs once more as a frame of its sender: that run asks for what it waits for, indexes it and counts it, so
    // it is not counted here. Its parent is placed, so no drain has it again.
    // True: the node judged carriers on its own (words only: the kind of the hold).
    bool take_rx_failed_locked(Effects& fx) {
        for (auto& [f, nk] : node_->take_rx_failed_seeded()) {
            if (nk) fx.rx_not_keyed.emplace_back(taken_locked(std::move(f)), *nk);
            else fx.rx_retry.push_back(taken_locked(std::move(f)));
        }
        for (const PathbNode::PlacedRelease& c : node_->take_placed_released()) fx.p15.emplace_back(c.peer, c.objects);
        bool ran = false;
        for (const PathbNode::DrainedResult& d : node_->take_drained()) {
            ran = true;
            std::optional<ParkedFrame> f;
            if (d.cause && rerun_cause(*d.cause)) f = node_->take_parked(d.digest);
            if (f) {
                fx.again.push_back(taken_locked(std::move(*f)));
                continue;
            }
            account_locked(d.peer, d.action, d.row, d.verdict, d.omitted, d.repended, d.lost, d.no_body);
            gap_locked(d.peer, d.gap, d.gap_h, fx);
            placed_locked(d.action, fx);
            if (d.verdict == AdmitVerdict::Strike || d.verdict == AdmitVerdict::Refuse)
                fx.lines.push_back("relay: peer " + std::to_string(d.peer) +
                                   (d.verdict == AdmitVerdict::Strike ? " STRIKE: " : " REFUSE: ") +
                                   admission_text(d.row, d.object));
            if (d.peer != 0 && d.peer != PathbNode::kOwnPeer &&
                (d.verdict == AdmitVerdict::Strike || d.verdict == AdmitVerdict::Ban))
                fx.penalties.push_back(d);
        }
        park_unheld_locked(fx);  // the receipts of a switch that wait for their Monero parent
        return ran;
    }
    // After the node lock: a drained carrier's STRIKE costs its sender the verdict's tokens and its BAN bans the sender
    // with its reason, as for a received frame (apply_result), by the source recorded with the frame. A sender whose
    // link is gone by then and whose recorded source is no address: one line, nothing applied.
    void apply_drained(const PathbNode::DrainedResult& d) {
        const bool ban_v = d.verdict == AdmitVerdict::Ban;
        const std::string why = "admission row R" + std::to_string(static_cast<int>(d.row)) + " of " + hex_short(d.object != Hash32{} ? d.object : d.id);
        const std::uint64_t src = recorded_src(d.peer, d.src);
        if (!peer_known(d.peer) && !::c2pool::v37n::net::is_addr_key(src)) {
            log("relay: peer " + std::to_string(d.peer) + " gone: drained " + (ban_v ? "BAN" : "STRIKE") +
                " not applied: " + why);
            return;
        }
        if (ban_v)
            ban(d.peer, src, why);
        else
            strike(d.peer, src, std::max<std::uint32_t>(d.strike, 1), false);
    }
    // Under the node lock: the counts of one admission outcome of a peer's object, a received frame's or a carrier's the
    // node placed on its own (drained or walk-bound): the verdict by row, the per-peer omission log, the line of a switch
    // by the journal.
    void account_locked(std::uint64_t peer, NodeAction action, RowId row, AdmitVerdict verdict, std::uint64_t omitted,
                        std::uint64_t repended, std::uint64_t lost, std::uint64_t no_body) {
        const bool from_peer = peer != 0 && peer != PathbNode::kOwnPeer;
        if (from_peer && action != NodeAction::None && action != NodeAction::NodeInternal) {  // verdicts by row
            std::lock_guard<std::mutex> lk(omtx_);
            ++verdicts_[static_cast<std::size_t>(row)][static_cast<std::size_t>(verdict)];
        }
        if (omitted != 0 && from_peer) {  // the per-peer omission log (relay policy; erased at link down)
            {
                std::lock_guard<std::mutex> lk(omtx_);
                omissions_[peer] += omitted;
                omitted_total_ += omitted;
            }
            omission_gone(peer);
        }
        if (action == NodeAction::Switched) {
            const PathbNode::SwitchCounts& sc = node_->switch_counts();
            log("relay: switch by the journal: re-pended " + std::to_string(repended) + ", lost " + std::to_string(lost) +
                ", no body " + std::to_string(no_body) + " (re-pended since start " + std::to_string(sc.repended) +
                ", carried " + std::to_string(sc.carried) + ", sealed pending " + std::to_string(sc.sealed_pending) +
                ", put aside for a Monero parent " + std::to_string(sc.repend_waits) + ")" +
                (no_body == 0 ? std::string()
                              : "; what a carrier without its body carried is not put back, receipts of this node's own "
                                "miners may be among it"));
        }
    }
    // The FB_RECEIPTS frames that a gap may bring one link in one Monero block: (1 + R_MAX) receipts each, together what
    // the peer's budget of valid objects (P-15, (1 + R_MAX) / T a second) refills in the time of a block. What goes over
    // that budget the peer drops at its door, and with it what the pool's newest shares need.
    static constexpr std::uint64_t gap_frames_most(const LaneParams& p) noexcept { return positions_for_heights(p, 1); }
    // What one link was given again (gap_locked).
    struct Given {
        std::map<Hash32, std::uint64_t> at;  // receipt -> the Monero block it was given at
        std::uint64_t h = 0, frames = 0;     // the newest such block, and how many times at it
        bool since(const Hash32& id, std::uint64_t block) const {
            const auto it = at.find(id);
            return it != at.end() && it->second >= block;
        }
        bool enough(std::uint64_t block, std::uint64_t most) const { return h >= block && frames >= most; }
    };
    // Under the node lock: a peer's carrier of Monero block `h` shows receipts missing there that this node holds
    // (NodeEventResult::gap): that peer gets them again (run_effects), each at most once a Monero block, and at most
    // gap_frames_most frames a block, one a carrier: the others wait for the next block. Every way a receipt is dropped at
    // a peer's door says nothing, so this is where it is seen; the carrier is proven work, so one frame answers it. Relay
    // policy, never a verdict on the peer. given_ keeps what a link got and at which block, for receipts that wait here: at
    // each gap those that wait no more leave it, so it is no larger than the pending set is at that moment; between two
    // gaps it may name some that left. It goes with the link.
    void gap_locked(std::uint64_t peer, const std::vector<Hash32>& gap, std::uint64_t h, Effects& fx) {
        if (gap.empty() || peer == PathbNode::kOwnPeer || !peer_known(peer)) return;
        const PendingSet& pending = node_->pending();
        std::vector<Offer> offers;
        {
            std::lock_guard<std::mutex> lk(omtx_);
            Given& given = given_[peer];
            for (auto it = given.at.begin(); it != given.at.end();) {
                if (pending.holds(it->first))
                    ++it;
                else
                    it = given.at.erase(it);
            }
            // seen by omissions_of already, but for another carrier that this event placed
            if (given.enough(h, gap_frames_most(p_))) return;
            for (const Hash32& id : gap) {
                // placed or sealed by this very carrier; given for another one that this event placed
                const PendingReceipt* r = pending.get(id);
                if (r == nullptr || given.since(id, h)) continue;
                given.at[id] = h;
                offers.push_back(Offer{r->h, id, r->own});
            }
            if (offers.empty()) return;
            if (h > given.h) given.frames = 0;
            given.h = std::max(given.h, h);
            ++given.frames;
        }
        fx.gaps.emplace_back(peer, std::move(offers));
        fx.gap_cap = static_cast<std::size_t>(node_->pending_cap());
    }
    // Under the node lock: what follows the action of a carrier, received or placed by the node on its own.
    void placed_locked(NodeAction action, Effects& fx) {
        switch (action) {
            case NodeAction::JoinerPath: fx.join = true; break;
            case NodeAction::Placed:
            case NodeAction::Switched:
                if (action == NodeAction::Switched && node_->reask_pending()) {
                    reask_due_ = true;  // a joined store (its session or a restart): its claimed leaves from the first leaf on again
                    fx.join = true;
                }
                if (bucket_stalled_) {  // every peer was closed for the named carrier: a later carrier of the chain
                    bucket_stalled_ = false;
                    fx.rerun.insert(Missing::MissingBucket);
                }
                // a placed carrier may be the tip, a walked carrier or a reference a parked frame waits on
                for (const Missing m : {Missing::TipUnknown, Missing::TipHeaders, Missing::TipBodies, Missing::ClosureBodies,
                                        Missing::Bodies, Missing::MissingRef})
                    if (!parked_by_cause_[m].empty()) fx.rerun.insert(m);
                break;
            default: break;
        }
    }
    // Under the node lock: the requests a DEFER names, sent to the object's sender (FC_GETHEADERS of t's branch,
    // FC_GETCARRIER of a walked carrier's bodies or of a carrier, FB_GETCTX, FC_GETBUCKETS), the walked branch of a
    // TipBodies DEFER bound and placed, the joiner's signal.
    // carrier: the object is a carrier (its Monero context climbs to P-07), else a receipt (P-06).
    // receipt: a DEFERred receipt this node parked (park_receipt_locked): indexed under its cause by its key; each peer
    // is asked for one cause and object at most once per parked receipt; a TipBodies bind runs on every re-run.
    // An object of the node itself: its requests go to a peer (own_ask_peer_locked).
    void after_result_locked(std::uint64_t peer, const NodeEventResult& r, std::optional<Hash32> digest, Effects& fx,
                             bool relayed = true, bool carrier = true, std::optional<Hash32> receipt = std::nullopt) {
        if (relayed && r.admit.missing == Missing::ClaimAlarm) claim_charge(peer);
        account_locked(peer, r.action, r.admit.row, r.admit.verdict, r.omitted, r.repended, r.lost, r.no_body);
        gap_locked(peer, r.gap, r.gap_h, fx);
        placed_locked(r.action, fx);
        const std::optional<Hash32> d =
                digest ? std::optional<Hash32>(r.admit.digest != Hash32{} ? r.admit.digest : *digest) : std::nullopt;
        const std::optional<Hash32> object = receipt ? receipt : d;  // what is parked, or was
        if (r.action != NodeAction::Parked || !r.admit.missing) {
            relay_wait_locked(object, std::nullopt, RelayAsk::Fetch, peer);
            return;
        }
        const Missing m = *r.admit.missing;
        std::optional<Hash32> body;  // the carrier or the body set it waits for, and that ask's kind
        RelayAsk body_kind = RelayAsk::BodySet;
        if (d && rerun_cause(m)) index_parked_locked(m, r.admit.fetch, *d);
        std::set<std::tuple<std::uint64_t, Missing, Hash32>>* asked = nullptr;
        bool kept = true;
        if (receipt) {
            const auto it = parked_receipts_.find(*receipt);
            kept = it != parked_receipts_.end();  // not kept (over the cap at once): nothing asked for it
            if (kept) {
                index_parked_locked(m, r.admit.fetch, *receipt);
                asked = &it->second.second.asked;
            }
        }
        // a parked receipt asks each peer for one cause and object at most once; its TipBodies bind runs every time;
        // a gone link (a re-run of a receipt it sent) is neither asked nor recorded
        const bool own = peer == PathbNode::kOwnPeer;
        const std::uint64_t to = own ? own_ask_peer_locked(asked, m, r.admit.fetch) : peer;
        const bool gone = (own || asked != nullptr) && !peer_known(to);
        const auto may = [&](const Hash32& object) {
            return kept && !gone && (asked == nullptr || asked->emplace(to, m, object).second);
        };
        switch (m) {
            case Missing::TipUnknown:
            case Missing::TipHeaders:
                if (may(r.admit.fetch)) request_tip_headers(to, r.admit.fetch_from, r.admit.fetch, d, receipt ? receipt : d);
                break;
            case Missing::ClosureBodies:  // the relay record first: an id in flight to that peer is not asked again
                body = r.admit.fetch;
                if (!relay_withheld(to, r.admit.fetch) && may(r.admit.fetch)) request_body_set(to, r.admit.fetch, d);
                break;
            case Missing::Bodies:
                body = r.admit.fetch;
                body_kind = RelayAsk::Fetch;
                if (!relay_withheld(to, r.admit.fetch) && may(r.admit.fetch)) request_carrier(to, r.admit.fetch);
                break;
            case Missing::TipBodies: {
                lock_.set_kind(HoldKind::Walk);
                const PathbNode::WalkBind wb = node_->bind_walked_branch(r.admit.bind);
                if (wb.rx_failed) {
                    // node-internal (the walk stopped at a RandomX failure; what it found stays): the alarm; the
                    // parked frame runs again after park_retry_ms (no token); a seed not keyed: no alarm, held by seed
                    if (!wb.rx_not_keyed) rx_alarm("walked carrier");
                    if (d) {
                        parked_by_cause_[m].erase(*d);
                        if (std::optional<ParkedFrame> f = node_->take_parked(*d)) {
                            if (wb.rx_not_keyed) fx.rx_not_keyed.emplace_back(taken_locked(std::move(*f)), *wb.rx_not_keyed);
                            else fx.rx_rerun.push_back(taken_locked(std::move(*f)));
                        }
                    }
                }
                st_.walk_placed += wb.placed.size();
                fx.bans.insert(fx.bans.end(), wb.banned.begin(), wb.banned.end());
                fx.bans_why.insert(fx.bans_why.end(), wb.banned_why.begin(), wb.banned_why.end());
                fx.bans_why.resize(fx.bans.size());
                fx.strikes.insert(fx.strikes.end(), wb.struck.begin(), wb.struck.end());
                if (!wb.need_bodies.empty()) {  // the relay record before the node's C-6 record and `may`
                    body = wb.need_bodies.front();  // the lowest: the ones above it wait for it
                    std::vector<Hash32> todo;
                    for (const Hash32& id : wb.need_bodies)
                        if (!relay_withheld(to, id)) todo.push_back(id);
                    if (!todo.empty() && (!d || node_->may_ask(*d, to)))
                        for (const Hash32& id : todo)
                            if (may(id)) request_body_set(to, id, std::nullopt);
                }
                if (!wb.placed.empty()) fx.rerun.insert(Missing::TipBodies);
                break;
            }
            case Missing::MoneroBlock:
            case Missing::MissingBlock:
            case Missing::MissingWeights:
                if (r.admit.fetch == Hash32{}) break;
                if (m == Missing::MissingWeights && node_->monero_block_held(r.admit.fetch)) {
                    st_.ctx_held++;  // the block is held: a context brings no weights (the frame waits for its input)
                    break;
                }
                if (may(r.admit.fetch)) fx.ctx.emplace_back(r.admit.fetch, to, carrier ? CtxClass::Carrier : CtxClass::Receipt);
                break;
            case Missing::MissingBucket:
                if (may(r.admit.fetch)) bucket_fetch(r.admit.fetch, r.admit.fetch_bin, to);
                break;
            default: break;  // ParentUnknown: the node's own FC_GETCARRIER; MissingRef: a served bucket's references
        }
        relay_wait_locked(object, kept ? body : std::nullopt, body_kind, to);
        take_rx_failed_locked(fx);
    }
    // Under the node lock: from now on a parked object (`object`: a frame's digest or a receipt's key) waits for
    // `body`, a carrier or a body set the relay asked for; none: for nothing of the kind. An id with no ask on record (its
    // sender has no link, or an object of the node itself found no peer to ask) starts its clock now.
    void relay_wait_locked(const std::optional<Hash32>& object, const std::optional<Hash32>& body, RelayAsk kind,
                           std::uint64_t peer) {
        if (!object) return;
        std::lock_guard<std::mutex> lk(kmtx_);
        if (!body || *body == Hash32{}) {
            turns_.leave(*object);
            return;
        }
        const auto [t, last] = relay_asked_.last(*body).value_or(std::make_pair(ask_now_s(), peer));
        turns_.wait(*object, *body, kind, t, last);
    }
    // Under the node lock: the time of the relay's asks, the clock the tick gives the node (a node that has not ticked
    // yet has none).
    std::uint64_t ask_now_s() const { return std::max(node_->clock_now_s(), now_s()); }
    // Under the node lock, at the tick. A relay ask ends P-53 after the last ask of its id, to any peer: it withholds
    // no more, and an answer that still comes is read as before. An id that a parked object still waits for is then
    // asked of the next connected peer in turn, the same one again when it is the only one. This one ask goes past the
    // two rules that ask a peer once for a parked object (the frame's record in the deferred store, a receipt's
    // `asked`); every other ask keeps them. At most one ask per id per P-53, at most as many ids as the deferred store
    // holds frames (P-47): the bound of reask_parents. No strike, no drop: a silent peer is only passed over.
    void relay_turns_locked() {
        if (node_->poisoned() || node_->sign_refused()) return;
        const std::uint64_t now = ask_now_s();
        std::vector<RelayTurns::Due> due;
        {
            std::lock_guard<std::mutex> lk(kmtx_);
            relay_asked_.sweep(now, abandon_s_);
            turns_.set_cap(static_cast<std::size_t>(node_->deferred_cap()));
            due = turns_.due(now, abandon_s_, [this](const Hash32& o) { return object_waits_locked(o); });
        }
        if (due.empty() || !test_turns_) return;
        const std::vector<std::uint64_t> peers = ready_peers();
        for (const RelayTurns::Due& u : due) {
            if (node_->tree().find(u.id) != nullptr) {  // placed meanwhile
                std::lock_guard<std::mutex> lk(kmtx_);
                turns_.drop(u.id);
                continue;
            }
            const std::optional<std::uint64_t> to = next_in_turn(peers, u);
            if (!to || !relay_ask(*to, u.id, u.kind)) continue;  // no peer with room, or its link refused: later
            st_.relay_turn_asks++;
        }
    }
    // The connected peer after the one asked last, in the order of the links, whose record has room; none while the
    // node's own ask of the id runs.
    std::optional<std::uint64_t> next_in_turn(const std::vector<std::uint64_t>& peers, const RelayTurns::Due& u) const {
        std::lock_guard<std::mutex> lk(kmtx_);
        if (asked_.holders(u.id) != 0) return std::nullopt;
        auto at = std::upper_bound(peers.begin(), peers.end(), u.peer);
        for (std::size_t i = 0; i < peers.size(); ++i) {
            if (at == peers.end()) at = peers.begin();
            const std::uint64_t p = *at++;
            if (relay_asked_.room(p, u.id)) return p;
        }
        return std::nullopt;
    }
    // A DEFER on a Monero input: indexed by (cause, id), run again when that input is held.
    static bool ctx_cause(Missing m) { return PathbNode::monero_input(m); }
    // Under the node lock: a parked digest indexed for its re-run (a Monero input by (cause, id), else by cause). Past
    // the deferred store's cap (J_0) of digests indexed since the last prune, the index is pruned: it holds at most the
    // objects that wait (the frames the store holds, the parked receipts) and J_0 more.
    void index_parked_locked(Missing m, const Hash32& fetch, const Hash32& d) {
        if (ctx_cause(m) && fetch != Hash32{}) {
            CtxParked& k = parked_ctx_[std::make_pair(m, fetch)];
            if (std::none_of(k.begin(), k.end(), [this](const Hash32& o) { return object_waits_locked(o); })) {
                k.since_ms = now_ms();
                ++ctx_keys_begun_[m];
            }
            k.insert(d);
        } else {
            parked_by_cause_[m].insert(d);
        }
        if (++index_adds_ >= node_->deferred_cap()) prune_parked_index_locked();
    }
    // Under the node lock: a digest whose object no longer waits (its frame left the deferred store: an eviction past
    // J_0, a purge, a release or a take; not a parked receipt) leaves the index, and an emptied key with it. A peer's
    // disconnect drops no frame (forget_peer clears its ask records only).
    void prune_parked_index_locked() {
        index_adds_ = 0;
        const auto gone = [this](const Hash32& d) { return !node_->parked_held(d) && parked_receipts_.count(d) == 0; };
        for (auto it = parked_ctx_.begin(); it != parked_ctx_.end();) {
            for (auto d = it->second.begin(); d != it->second.end();) d = gone(*d) ? it->second.erase(d) : std::next(d);
            it = it->second.empty() ? parked_ctx_.erase(it) : std::next(it);
        }
        for (auto& [cause, ds] : parked_by_cause_)
            for (auto d = ds.begin(); d != ds.end();) d = gone(*d) ? ds.erase(d) : std::next(d);
        st_.parked_index_pruned++;
    }
    static bool rerun_cause(Missing m) {
        switch (m) {
            case Missing::TipUnknown:
            case Missing::TipHeaders:
            case Missing::ClosureBodies:
            case Missing::Bodies:
            case Missing::TipBodies:
            case Missing::MoneroBlock:
            case Missing::MissingBlock:
            case Missing::MissingWeights:
            case Missing::MissingBucket:
            case Missing::MissingRef:
            case Missing::Seed: return true;
            default: return false;
        }
    }
    // FC_GETHEADERS of t's branch to the sender (one in flight per peer: else it waits in the peer's queue): from c's
    // chain at pos(parent(c)) - J_0 (the admission's fetch_from; with none, the best chain at pos(best) - J_0) to t.
    // `object`: the parked frame (digest) or receipt (key) waiting on it.
    void request_tip_headers(std::uint64_t peer, Hash32 from, const Hash32& stop, const std::optional<Hash32>& digest,
                             const std::optional<Hash32>& object = std::nullopt) {
        if (peer == PathbNode::kOwnPeer || !hello_ok(peer)) return;
        if (digest && !node_->may_ask(*digest, peer)) return;
        if (from == Hash32{}) {
            const CarrierNode& b = node_->tree().best();
            const std::uint64_t j0 = admit_j0(p_);
            from = node_->store().best_at(b.pos > j0 ? b.pos - j0 : 0).value_or(b.id);
        }
        if (node_->tree().find(from) == nullptr) return;
        TipObjects objs;
        if (object) objs.add(*object);
        std::lock_guard<std::mutex> lk(cumtx_);
        want_headers_locked(peer, PathbNode::HeaderOwner::Tip, from, stop, objs);
    }
    // Under the node lock: a parked frame (digest) or receipt (key) still waits.
    bool object_waits_locked(const Hash32& o) const { return node_->parked_held(o) || parked_receipts_.count(o) != 0; }
    // Under the node lock: an entry tied to objects none of which still waits (an entry with none is not tied).
    template <class E>
    bool objects_gone_locked(const E& e) const {
        if (!e.objs.tied) return false;
        for (const Hash32& o : e.objs.order)
            if (object_waits_locked(o)) return false;
        return true;
    }
    // Under the node lock: the objects of `t` that no longer wait leave, the oldest first while they are gone, and all
    // of them when more remain than the node holds parked (its deferred frames and parked receipts).
    void prune_objects_locked(TipObjects& t) const {
        while (!t.order.empty() && !object_waits_locked(t.order.front())) {
            t.ids.erase(t.order.front());
            t.order.pop_front();
        }
        if (t.ids.size() <= node_->deferred().size() + parked_receipts_.size()) return;
        std::deque<Hash32> keep;
        for (const Hash32& o : t.order)
            if (object_waits_locked(o))
                keep.push_back(o);
            else
                t.ids.erase(o);
        t.order.swap(keep);
    }
    // Under the node lock and cumtx_: room for one more tip-header entry of a peer (its waiting requests or its
    // deferrals): at P-47 (the deferred store's cap) the tip entries whose objects no longer wait leave, then the
    // oldest tip entry; the catch-up's entry stays.
    template <class C>
    void tip_room_locked(C& v) {
        const auto tip = [](const auto& e) { return e.owner == PathbNode::HeaderOwner::Tip; };
        const std::size_t bound = static_cast<std::size_t>(std::max<std::uint64_t>(node_->deferred_cap(), 1));
        if (static_cast<std::size_t>(std::count_if(v.begin(), v.end(), tip)) < bound) return;
        const auto gone = std::remove_if(v.begin(), v.end(), [&](const auto& e) { return tip(e) && objects_gone_locked(e); });
        st_.header_wants_reclaimed += static_cast<std::uint64_t>(std::distance(gone, v.end()));
        v.erase(gone, v.end());
        while (static_cast<std::size_t>(std::count_if(v.begin(), v.end(), tip)) >= bound) {
            const auto oldest = std::find_if(v.begin(), v.end(), tip);
            if (oldest == v.end()) break;
            v.erase(oldest);
            st_.header_wants_dropped++;
        }
    }
    // Under the node lock and cumtx_: a header request of `owner` to `peer` for `objs`. An equal request (owner, from,
    // stop) open or waiting takes it (merged, its objects added); else it waits in the peer's queue (the catch-up keeps
    // only its latest; the tip requests within the peer's bound; no other request's entry replaced), served oldest
    // first while the peer's slot is free. True: sent now.
    bool want_headers_locked(std::uint64_t peer, PathbNode::HeaderOwner owner, const Hash32& from, const Hash32& stop) {
        return want_headers_locked(peer, owner, from, stop, TipObjects{});
    }
    bool want_headers_locked(std::uint64_t peer, PathbNode::HeaderOwner owner, const Hash32& from, const Hash32& stop,
                             const TipObjects& objs) {
        const std::optional<PathbNode::HeaderSlot> s = node_->header_slot(peer);
        if (s && !s->retired && s->owner == owner && s->from == from && s->stop == stop) {
            st_.header_wants_merged++;
            const auto sent = hdr_sent_.find(peer);
            if (sent != hdr_sent_.end() && sent->second.from == from && sent->second.stop == stop) {
                sent->second.objs.add(objs);
                prune_objects_locked(sent->second.objs);
            }
            return false;
        }
        std::deque<HdrWant>& q = header_wants_[peer];
        for (HdrWant& w : q)
            if (w.owner == owner && w.from == from && w.stop == stop) {
                st_.header_wants_merged++;
                w.objs.add(objs);
                prune_objects_locked(w.objs);
                return false;
            }
        if (owner == PathbNode::HeaderOwner::CatchUp)
            q.erase(std::remove_if(q.begin(), q.end(), [](const HdrWant& w) { return w.owner == PathbNode::HeaderOwner::CatchUp; }),
                    q.end());
        else
            tip_room_locked(q);
        q.push_back(HdrWant{owner, from, stop, objs});
        serve_header_wants_locked(peer);
        const auto it = header_wants_.find(peer);
        if (it == header_wants_.end()) return true;
        for (const HdrWant& w : it->second)
            if (w.owner == owner && w.from == from && w.stop == stop) return false;
        return true;
    }
    // Under the node lock and cumtx_: the waiting header requests of `peer` (every peer: 0), the oldest first, while
    // its slot is free (one in flight per peer).
    void serve_header_wants_locked(std::uint64_t only) {
        for (auto it = header_wants_.begin(); it != header_wants_.end();) {
            if (only != 0 && it->first != only) {
                ++it;
                continue;
            }
            std::deque<HdrWant>& q = it->second;
            while (!q.empty()) {
                const HdrWant& w = q.front();
                if (!hello_ok(it->first) || node_->tree().find(w.from) == nullptr
                    || (w.owner == PathbNode::HeaderOwner::CatchUp && catchup_.count(it->first) == 0)) {  // its catch-up ended
                    q.pop_front();
                    continue;
                }
                const auto cu = w.owner == PathbNode::HeaderOwner::CatchUp ? catchup_.find(it->first) : catchup_.end();
                if (!node_->request_headers(it->first, w.from, w.stop,
                                            cu != catchup_.end() ? headers_of(cu->second) : header_max_, now_s(), w.owner,
                                            cu != catchup_.end() && cu->second.look))
                    break;
                if (w.owner == PathbNode::HeaderOwner::Tip) {
                    st_.tip_header_requests++;
                    hdr_sent_[it->first] = HdrSent{w.from, w.stop, w.objs};
                } else {
                    hdr_sent_.erase(it->first);
                    if (const auto c = catchup_.find(it->first); c != catchup_.end()) c->second.asked_ms = now_ms();
                }
                q.pop_front();
                break;  // one in flight per peer
            }
            it = q.empty() ? header_wants_.erase(it) : std::next(it);
        }
    }
    // FC_GETCARRIER (want_bodies 1) of a walked carrier to the sender: its reply is that peer's body set.
    // The relay record (the relay's own asks, per peer): `id` is in flight to `peer`, asked and not ended (counted: not
    // asked again).
    bool relay_withheld(std::uint64_t peer, const Hash32& id) {
        std::lock_guard<std::mutex> lk(kmtx_);
        if (!relay_asked_.holds(peer, id)) return false;
        st_.relay_asks_withheld++;
        return true;
    }
    // Under the node lock: one relay ask of `id` to `peer`, recorded before the send and taken back if the link does
    // not take the frame (a turn goes on past that peer, its clock as before).
    bool relay_ask(std::uint64_t peer, const Hash32& id, RelayAsk kind) {
        GetCarrier q;
        q.chain_id = chain_id_;
        q.ids = {id};
        q.want_bodies = true;
        const std::optional<std::vector<std::uint8_t>> f = encode_fc_getcarrier(q, p_);
        if (!f) return false;
        bool added = false;
        std::optional<std::uint64_t> was;
        {
            const std::uint64_t now = ask_now_s();
            std::lock_guard<std::mutex> lk(kmtx_);
            added = relay_asked_.record(peer, id, kind, now);
            was = turns_.asked(id, peer, now);
        }
        if (send_link(peer, *f)) return true;
        {
            std::lock_guard<std::mutex> lk(kmtx_);
            if (added) relay_asked_.unrecord(peer, id);
            if (was) (void)turns_.asked(id, peer, *was);
        }
        return false;
    }
    void request_body_set(std::uint64_t peer, const Hash32& id, const std::optional<Hash32>& digest) {
        if (peer == PathbNode::kOwnPeer || !hello_ok(peer)) return;
        if (relay_withheld(peer, id)) return;  // before the node's C-6 record
        if (digest && !node_->may_ask(*digest, peer)) return;
        if (relay_ask(peer, id, RelayAsk::BodySet)) st_.body_set_requests++;
    }
    // FC_GETCARRIER (want_bodies 1) of a carrier to the sender: its reply is admitted as a frame.
    void request_carrier(std::uint64_t peer, const Hash32& id) {
        if (peer == PathbNode::kOwnPeer || !hello_ok(peer)) return;
        if (relay_withheld(peer, id)) return;
        (void)relay_ask(peer, id, RelayAsk::Fetch);
    }
    // The text of an admission line: its row and the id of the body it names.
    static std::string admission_text(RowId row, const Hash32& id) {
        return "admission row R" + std::to_string(static_cast<int>(row)) + " of " + hex_short(id);
    }
    // The tokens of an outcome; true: the job's token is kept (STRIKE or BAN). A STRIKE, REFUSE or BAN logs its row and
    // the id of the body it names. A BAN names `src`, the source recorded with the job (its link may be gone by now).
    bool apply_result(std::uint64_t peer, const NodeEventResult& r, bool token_taken, std::uint64_t src) {
        for (const auto& [q, n] : r.admit.peer_tokens) strike(q, n, false);
        const auto named = [&]() { return admission_text(r.admit.row, r.admit.id != Hash32{} ? r.admit.id : r.object); };
        switch (r.admit.verdict) {
            case AdmitVerdict::Strike:
                log("relay: peer " + std::to_string(peer) + " STRIKE: " + named());
                strike(peer, src, std::max<std::uint32_t>(r.admit.strike, 1), token_taken);
                return true;
            case AdmitVerdict::Ban: ban(peer, src, named()); return true;
            case AdmitVerdict::Refuse: log("relay: peer " + std::to_string(peer) + " REFUSE: " + named()); return false;
            case AdmitVerdict::Drop: st_.drops++; return false;
            default: return false;
        }
    }
    // A frame of the deferred store as a job again: with its sender, its source and its count; an own share's with its
    // id, its tag and its bin.
    Job again_job(Taken& t) {
        ParkedFrame& f = t.f;
        Job j{Job::Kind::Carrier, f.peer, recorded_src(f.peer, f.src), std::move(f.frame), 0, f.solicited, true};
        j.key_fails = f.key_fails;
        if (t.own) {
            j.own_id = f.id;
            j.tag = t.own->tag;
            j.origin_h = t.own->h;
        }
        return j;
    }
    void run_effects(Effects& fx) {
        for (const std::string& l : fx.lines) log(l);  // after the node lock
        fx.lines.clear();
        for (Taken& f : fx.rx_retry) {  // parked and run again (no token)
            rx_alarm("released carrier");
            park_job(again_job(f), now_ms() + o_.park_retry_ms);
        }
        for (Taken& f : fx.rx_rerun) {
            park_job(again_job(f), now_ms() + o_.park_retry_ms);
        }
        for (Taken& f : fx.again) {  // at once: nothing it waits for is asked before this run
            st_.parked_reruns++;
            enqueue_job(again_job(f));
        }
        fx.again.clear();
        for (auto& [f, seed] : fx.rx_not_keyed) {  // no alarm: held by seed (no token)
            hold_by_seed(again_job(f), seed);
        }
        fx.rx_not_keyed.clear();
        for (const auto& [peer, n] : fx.p15) valid_count(peer, n);  // a released carrier's first placement (P-15)
        fx.rx_retry.clear();
        fx.rx_rerun.clear();
        fx.p15.clear();
        for (const PathbNode::DrainedResult& d : fx.penalties) apply_drained(d);
        fx.penalties.clear();
        for (std::size_t i = 0; i < fx.bans.size(); ++i) ban(fx.bans[i], i < fx.bans_why.size() ? fx.bans_why[i] : std::string());
        for (std::uint64_t q : fx.strikes) strike(q, 1, false);
        for (const auto& [id, from, cls] : fx.ctx) want_ctx(id, from, 0, cls);
        if (!fx.rerun.empty()) rerun_parked(std::vector<Missing>(fx.rerun.begin(), fx.rerun.end()));
        if (fx.join) signal_join();
        repend_offer();
        for (const auto& [peer, offers] : fx.gaps) give_again(peer, offers, fx.gap_cap);
        fx.gaps.clear();
    }
    // FC_GETBUCKETS at the named carrier (one assembly per (peer, at)): the object's sender first, then every other
    // ready peer, at the best tip too for an old bin; none: a later carrier of the same chain (the parked frames run again
    // when the best tip moves).
    // Nobody can be asked now: the frames run again as well when a peer's time for that carrier, or its window, is over.
    void bucket_fetch(const Hash32& at, std::uint64_t bin, std::uint64_t prefer) {
        if (bins_want_ && !bins_want_->asked.empty() && bin >= bins_want_->lo && bin <= bins_want_->hi)
            return;  // the template's own want has asked for it, at whatever carrier; its answer runs these frames again
        std::vector<std::uint64_t> order;
        const std::vector<std::uint64_t> ready = ready_peers();
        if (std::find(ready.begin(), ready.end(), prefer) != ready.end()) order.push_back(prefer);
        for (std::uint64_t q : ready)
            if (q != prefer) order.push_back(q);
        std::vector<Hash32> where{at};
        // a bin below a joined store's first leaf is the same one at the best tip, and a peer may have only that carrier
        if (const Hash32 tip = node_->store().best_tip(); node_->store().below_first_leaf(bin) && tip != at) where.push_back(tip);
        for (const Hash32& c : where) {
            for (std::uint64_t q : order)
                if (node_->request_buckets(q, c, bin, bin, now_s())) {
                    st_.bucket_requests++;
                    return;
                }
            if (node_->buckets_open(c)) break;
        }
        bucket_stalled_ = true;
        const std::uint64_t now = now_s();
        bucket_wake_s_ = now + kSecondsPerMinute;
        for (std::uint64_t q : order) bucket_wake_s_ = std::min(bucket_wake_s_, node_->buckets_ready_s(q, at, now));
    }
    // The sealed bins that the node's own template waits for (PathbNode::template_bins): shares of the time before its own
    // first one, which its pay window reads. One want at a time, for a run of bins back from the newest one missing: one bin
    // first, and twice the last run once that has come, so that no more bins are asked beyond the last one the window reads
    // than came before. The peer that served the last run is asked first; while it is silent another one is asked beside it
    // at the pace of the node's other wants (ctx_retry_ms), and one whose answer came later than another's goes to the end.
    // A run that nobody served whole is halved: a peer may hold its newer bins only; one bin that nobody served is asked at
    // the other of two carriers, the deep one and the newest (PathbNode::bins_elsewhere). A peer without the bins, or silent
    // for P-53, is asked again after one window of the bucket requests, and one whose window is used up when that ends; none
    // of it is a fault. The want ends when the window has its bins or the best tip needs them no more; as long as nobody has
    // them, it asks each peer once a window at each of the two carriers. The parked frames that wait for the same bins run
    // again as these come.
    // `from`: the peer whose frame was just read.
    void drive_bin_want(std::optional<std::uint64_t> from = std::nullopt) {
        const std::vector<std::uint64_t> ready = ready_peers();
        const NodeGuard g(*this);
        const std::optional<PathbNode::BinsWanted> need = node_->template_bins();
        const BinStore& store = node_->store();
        if (old_want_ && old_want_->store != &store) old_want_.reset();  // another chain, by the joiner path
        if (need && !old_want_) {
            old_want_ = OldWant{&store, store.below_count(), now_s()};
            log("relay: old shares: asked for: those of Monero block " + std::to_string(need->bin) +
                " and of older ones, which the next pay window reads");
        } else if (old_want_ && !node_->bins_missing()) {
            log("relay: old shares: complete: those of " + std::to_string(store.below_count() - old_want_->held) +
                " Monero block(s) came in " + std::to_string(now_s() - old_want_->since_s) + " second(s)");
            old_want_.reset();
        }
        if (!need) {
            bins_whole_ = bins_whole_ || bins_want_.has_value();  // the next template can stand: the serve loop looks at once
            bins_want_.reset();
            bins_run_ = 1;
            return;
        }
        std::vector<std::uint64_t> order;
        for (const std::uint64_t p : bins_order_)
            if (std::find(ready.begin(), ready.end(), p) != ready.end()) order.push_back(p);
        for (const std::uint64_t p : ready)
            if (std::find(order.begin(), order.end(), p) == order.end()) order.push_back(p);
        if (!bins_want_ || bins_want_->at != need->at || bins_want_->hi != need->bin) {
            if (bins_want_ && bins_want_->at == need->at && !bins_want_->asked.empty()) {  // the run came
                bins_run_ = 2 * (bins_want_->hi - bins_want_->lo + 1);
                const std::vector<std::uint64_t>& asked = bins_want_->asked;
                const auto rank = [&](std::uint64_t p) {
                    if (from && p == *from) return 0;
                    return std::find(asked.begin(), asked.end(), p) == asked.end() ? 1 : 2;
                };
                std::stable_sort(order.begin(), order.end(),
                                 [&](std::uint64_t a, std::uint64_t b) { return rank(a) < rank(b); });
            }
            // a parked frame has just asked for the first one there: that ask has its time too
            const bool asked_there = (!bins_want_ || bins_want_->at != need->at) && node_->buckets_open(need->at);
            bins_want_ = BinsWant{need->at, need->bin, need->bin, asked_there ? now_ms() : 0, {}};
        }
        bins_order_ = order;
        BinsWant& w = *bins_want_;
        const bool open = node_->buckets_open(w.at);
        if (open && now_ms() < w.asked_ms + o_.ctx_retry_ms) return;
        if (!open && !w.asked.empty()) {  // every ask of this run has ended without its newest bin
            bins_run_ = std::max<std::uint64_t>(1, (w.hi - w.lo + 1) / 2);
            if (w.lo == w.hi) w.at = node_->bins_elsewhere();
            w.asked.clear();
        }
        if (w.asked.empty()) w.lo = node_->bins_from(w.hi, bins_run_);
        for (const std::uint64_t p : order)
            if (node_->request_buckets(p, w.at, w.lo, w.hi, now_s())) {
                st_.bucket_requests++;
                w.asked.push_back(p);
                w.asked_ms = now_ms();
                return;
            }
    }
    // A peer that does not serve a run of more than one bin may hold the newer of them: it can be asked for less at once.
    void bins_not_served(std::uint64_t p, const Hash32& at) {
        const NodeGuard g(*this);
        if (!bins_want_ || bins_want_->at != at || bins_want_->lo >= bins_want_->hi) return;
        BinsWant& w = *bins_want_;
        if (std::find(w.asked.begin(), w.asked.end(), p) == w.asked.end()) return;
        node_->reopen_buckets(p, at);
        if (!node_->buckets_open(at)) return;  // no other peer has the run: drive_bin_want halves it
        bins_run_ = (w.hi - w.lo + 1) / 2;
        w.lo = node_->bins_from(w.hi, bins_run_);
        w.asked_ms = 0;
    }
    // The frames parked for these causes, and those marked for a re-walk, run again (each a new job of its sender).
    // A parked receipt whose cause resolved is due; the due receipts run again, the oldest first, at most the free room of
    // the receipts' verify queue at a time (no queued job dropped for them); the rest stay parked and due for the next tick.
    // A Monero input's cause: every (cause, id) key runs again whatever the input (the KAT hook; the follower's events
    // and a resolved context take rerun_ready_ctx).
    void rerun_parked(const std::vector<Missing>& causes) {
        std::vector<Hash32> ds;
        {
            const NodeGuard g(*this);
            for (const Missing cause : causes) {
                std::set<Hash32> s;
                s.swap(parked_by_cause_[cause]);
                ds.insert(ds.end(), s.begin(), s.end());
                if (!ctx_cause(cause)) continue;
                for (auto it = parked_ctx_.begin(); it != parked_ctx_.end();) {
                    if (it->first.first != cause) {
                        ++it;
                        continue;
                    }
                    ds.insert(ds.end(), it->second.begin(), it->second.end());
                    it = parked_ctx_.erase(it);
                }
            }
        }
        rerun_digests(ds, true);
        if (std::find(causes.begin(), causes.end(), Missing::MoneroBlock) != causes.end()) reask_headers_on_ctx(std::nullopt, false);
    }
    // The frames parked on a Monero input (cause, id) whose input the follower holds now run again: every key, or the
    // keys of `only` (a context of that id resolved). The header requests deferred on a P_r follow their input. A key
    // whose input is not held stays parked (no re-run, no new context).
    void rerun_ready_ctx(const std::optional<Hash32>& only) {
        std::vector<Hash32> ds;
        std::size_t released = 0;
        {
            const NodeGuard g(*this);
            for (auto it = parked_ctx_.begin(); it != parked_ctx_.end();) {
                const auto& [cause, id] = it->first;
                if ((only && id != *only) || !node_->monero_input_held(cause, id)) {
                    ++it;
                    continue;
                }
                ds.insert(ds.end(), it->second.begin(), it->second.end());
                it = parked_ctx_.erase(it);
            }
            // the join pairs waiting on a Monero input held now (a P_r resolved, a held block's weights recorded) are
            // tried again
            for (const auto& [cause, id] : node_->join_waits())
                if ((!only || id == *only) && node_->monero_input_held(cause, id))
                    released += node_->release_join_waits(id, cause);
        }
        rerun_digests(ds, false);
        reask_headers_on_ctx(only, true);
        if (released > 0) {
            st_.join_releases += released;
            signal_join();
        }
    }
    // The parked digests run again (each a new job of its sender; a parked receipt is due), with the frames marked for a
    // re-walk when `rewalk`.
    void rerun_digests(const std::vector<Hash32>& ds, bool rewalk) {
        std::vector<Taken> again;
        std::vector<Job> again_receipts;
        std::size_t rewalked = 0;
        const std::size_t room = verify_room();
        {
            const NodeGuard g(*this);
            for (const Hash32& d : ds) {
                if (std::optional<ParkedFrame> f = node_->take_parked(d)) {
                    again.push_back(taken_locked(std::move(*f)));
                } else {
                    const auto it = parked_receipts_.find(d);
                    if (it != parked_receipts_.end()) receipt_due_[it->second.first] = d;
                }
            }
            if (rewalk) {
                std::vector<ParkedFrame> rw = node_->take_rewalk_frames();
                rewalked = rw.size();
                for (ParkedFrame& f : rw) again.push_back(taken_locked(std::move(f)));
            }
            take_due_receipts_locked(room, again_receipts);
        }
        st_.rewalks += rewalked;
        for (Taken& f : again) {
            st_.parked_reruns++;
            enqueue_job(again_job(f));
        }
        for (Job& j : again_receipts) {
            st_.parked_reruns++;
            enqueue_job(std::move(j));
        }
    }
    // The due receipts left by a re-run (the tick): the next ones, at most the free room of their verify queue.
    void rerun_due_receipts() {
        std::vector<Job> again_receipts;
        const std::size_t room = verify_room();
        {
            const NodeGuard g(*this);
            if (receipt_due_.empty()) return;
            take_due_receipts_locked(room, again_receipts);
        }
        for (Job& j : again_receipts) {
            st_.parked_reruns++;
            enqueue_job(std::move(j));
        }
    }
    std::size_t verify_room() const {
        std::lock_guard<std::mutex> lk(vmtx_);
        return receipt_q_.size() < o_.verify_queue_max ? o_.verify_queue_max - receipt_q_.size() : 0;
    }
    // ---- DEFERred receipts (SPEC DEFER: parked, run again when the missing data arrive) ----
    // A parked receipt's key: its one-body frame's digest (the park, its asks, its index and its due entry).
    static Hash32 receipt_key(const std::vector<std::uint8_t>& frame) { return ::v37::sha256d(frame); }
    // A parked receipt's turn on its line, the least goes first: one whose origin bin is not known, then the bin that ends
    // last (it has the most time left), of one bin the oldest here. (~ its origin height, its seq, its key)
    using ParkTurn = std::tuple<std::uint64_t, std::uint64_t, Hash32>;
    static ParkTurn park_turn(const Hash32& key, std::uint64_t seq, const Job& j) {
        return ParkTurn{j.origin_h == 0 ? 0 : ~j.origin_h, seq, key};
    }
    // Under the node lock: the one-body FB_RECEIPTS job of a DEFERred receipt kept by its key with its asks (run again as
    // a re-run: the sender's RandomX token taken and given back like any job's, no P-15 gate at its arrival, P-15 counted
    // at its first admission). What the peers gave is at most the pending set's cap (P-09), each receipt on a line
    // (line_of): over it one of the longest line goes (Lines, park_turn), with its asks. The same receipt parked again
    // keeps the asks made for it, its line, its turn and the larger count of the two copies. What the node itself brought
    // here, an own share's receipt (Job::own) or one that a switch could not put back, neither counts in the cap nor goes
    // for it, and a peer's copy of it leaves it the node's.
    void park_receipt_locked(const Hash32& key, std::set<std::tuple<std::uint64_t, Missing, Hash32>> asked, const Job& j) {
        std::uint8_t key_fails = j.key_fails;
        Line line = j.line;
        std::int64_t turn = j.turn;
        const Job* ours = j.peer == PathbNode::kOwnPeer ? &j : nullptr;
        const auto it = parked_receipts_.find(key);
        if (it != parked_receipts_.end()) {
            const Job& had = it->second.second;
            asked.insert(had.asked.begin(), had.asked.end());
            key_fails = std::max(key_fails, had.key_fails);
            line = had.line;
            turn = had.turn;
            leave_line_locked(key, it->second.first, had);
            receipt_due_.erase(it->second.first);
            if (had.peer == PathbNode::kOwnPeer && !j.own()) ours = &had;
        }
        const Job& from = ours != nullptr ? *ours : j;
        Job k{j.kind, from.peer, from.src, j.frame, 0, j.solicited, true, std::move(asked),
              from.origin_h != 0 ? from.origin_h : receipt_origin_locked(j.frame)};
        k.key_fails = key_fails;
        k.own_id = from.own_id;
        k.tag = from.tag;
        k.line = line;
        k.turn = turn;
        const std::uint64_t seq = ++parked_receipt_seq_;
        if (k.peer != PathbNode::kOwnPeer) {
            k.line = line_of(k);
            receipt_lines_.add(k.line, park_turn(key, seq, k));
        }
        parked_receipts_[key] = std::make_pair(seq, std::move(k));
        st_.receipts_parked++;
        while (receipt_lines_.size() > node_->pending_cap()) {
            const Hash32 goes = std::get<2>(*receipt_lines_.longest()->begin());
            (void)take_parked_receipt_locked(goes);
            st_.parked_receipt_drops++;
        }
    }
    // Under the node lock: a parked receipt off its line; the node's own stand on none.
    void leave_line_locked(const Hash32& key, std::uint64_t seq, const Job& j) {
        if (j.peer != PathbNode::kOwnPeer) receipt_lines_.remove(j.line, park_turn(key, seq, j));
    }
    // Under the node lock: a parked receipt out of the park with its asks (they leave with the job).
    std::optional<Job> take_parked_receipt_locked(const Hash32& key) {
        const auto it = parked_receipts_.find(key);
        if (it == parked_receipts_.end()) return std::nullopt;
        leave_line_locked(key, it->second.first, it->second.second);
        receipt_due_.erase(it->second.first);
        Job j = std::move(it->second.second);
        parked_receipts_.erase(it);
        unindex_receipt_locked(key);
        return j;
    }
    // Under the node lock: the origin height of a one-body FB_RECEIPTS frame's receipt by its own P_r, held with or
    // without its weights (0: not known).
    std::uint64_t receipt_origin_locked(const std::vector<std::uint8_t>& frame) const {
        const std::size_t at = kFrameHeaderBytes + 1;
        if (frame.size() <= at) return 0;
        ReceiptBodyV3 r;
        if (decode_receipt_body_v3(frame.data() + at, frame.size() - at, ReceiptLimits{buffers_.receipt}, r) != WireError::None)
            return 0;
        return node_->held_origin(r.blob.prev_id).value_or(0);
    }
    // SPEC DEFER: a parked receipt is dropped without strike when its origin bin seals on the best chain (with its asks
    // and index entries); once per move of the best chain's record H(L) (the tick). An own share's: its end (its bin is
    // known from its job, also while its Monero parent is not held).
    void sweep_sealed_receipts() {
        const NodeGuard g(*this);
        if (parked_receipts_.empty()) return;
        const std::optional<std::uint64_t> H = node_->best_record();
        if (!H || *H == swept_record_) return;
        swept_record_ = *H;
        std::vector<Hash32> sealed;
        for (const auto& [key, e] : parked_receipts_)
            if (e.second.origin_h != 0 && !open_at(*H, e.second.origin_h, p_.open_bins)) sealed.push_back(key);
        for (const Hash32& key : sealed) {
            const std::optional<Job> j = take_parked_receipt_locked(key);
            st_.parked_receipts_sealed++;
            if (j && j->own()) own_end_locked(*j, PathbNode::kOwnSealed);
        }
    }
    void unindex_receipt_locked(const Hash32& key) {
        for (auto& [cause, ds] : parked_by_cause_) ds.erase(key);
        for (auto it = parked_ctx_.begin(); it != parked_ctx_.end();) {
            it->second.erase(key);
            it = it->second.empty() ? parked_ctx_.erase(it) : std::next(it);
        }
    }
    // SPEC DEFER for parked carrier frames: every frame of the deferred store, whatever its cause (indexed for a re-run
    // or not), is dropped without strike when the origin bin of its OWN receipt (its body's own P_r, held with or
    // without its weights: h = height + 1) seals on the best chain; a frame whose own P_r is not held stays (the
    // deferred store's cap bounds it). Once per move of H(L) (the tick).
    void sweep_sealed_frames() {
        const NodeGuard g(*this);
        const std::optional<std::uint64_t> H = node_->best_record();
        if (!H || *H == swept_frames_record_) return;
        swept_frames_record_ = *H;
        for (const Hash32& d : node_->parked_digests()) {
            // the object's OWN P_r keys its bin; the DEFER's id (a carried receipt's or a walked body's P_r) does not
            const std::optional<Hash32> own = node_->parked_own_pr(d);
            if (!own) continue;
            const std::optional<std::uint64_t> h = node_->held_origin(*own);
            if (!h || open_at(*H, *h, p_.open_bins)) continue;
            if (node_->take_parked(d)) st_.parked_frames_sealed++;
            unindex_receipt_locked(d);
        }
    }
    // Under the node lock: the next due receipts, at most `room`. A `dry` one whose source has no token now stays: it would
    // go round for nothing, through the queue and the list without a token.
    void take_due_receipts_locked(std::size_t room, std::vector<Job>& out) {
        for (auto due = receipt_due_.begin(); due != receipt_due_.end() && out.size() < room;) {
            const auto [seq, key] = *due++;  // its entry goes with it
            const auto it = parked_receipts_.find(key);
            if (it == parked_receipts_.end() || it->second.first != seq) {
                receipt_due_.erase(seq);
                continue;
            }
            if (it->second.second.dry && !token_there(it->second.second.src)) continue;
            if (std::optional<Job> j = take_parked_receipt_locked(key)) out.push_back(std::move(*j));
        }
    }
    // Whether a job of `src` would get its token now (run_job).
    bool token_there(std::uint64_t src) {
        std::lock_guard<std::mutex> lk(vmtx_);
        if (dos_.global_level(now_ns()) < 1.0) return false;
        if (!dos_.known(src)) return true;  // no record: a full bucket
        ::c2pool::xmr::TokenBucket b = dos_.state(src).rx;  // a copy: level() refills
        return b.level(now_ns()) >= 1.0;
    }
    void rerun_parked(Missing cause) { rerun_parked(std::vector<Missing>{cause}); }

    // ---- the node's sends ----
    void node_send(std::uint64_t peer, const std::vector<std::uint8_t>& f) {
        if (!f.empty() && f[0] == kOpFcGetHeaders) {
            std::lock_guard<std::mutex> lk(kmtx_);
            hdr_fifo_[peer].push_back(HdrWait{true, 0, false});
        }
        if (!f.empty() && f[0] == kOpFcGetCarrier) {  // the node's own asks: the asked record (no clear)
            GetCarrier q;
            if (decode_fc_getcarrier(f, chain_id_, p_, q).ok()) {
                const std::uint64_t now = node_->clock_now_s();  // under the node lock (the node's send)
                std::vector<Hash32> added;
                {
                    std::lock_guard<std::mutex> lk(kmtx_);
                    added = asked_.record(peer, q.ids, now, now, abandon_s_);
                }
                if (!send_link(peer, f)) {  // not taken: the ids this call added go
                    std::lock_guard<std::mutex> lk(kmtx_);
                    asked_.unrecord(peer, added);
                }
                return;
            }
        }
        (void)send_link(peer, f);
    }
    // The frame meter: one unit of `p`'s key (its address key; the link where it has none).
    bool meter_take(std::uint64_t p) {
        if (meter_.take(src_of(p), static_cast<std::uint64_t>(now_ns()))) return true;
        st_.frame_dropped++;
        return false;
    }
    // The carrier ids this node may still ask of `peer` before its asked record (2 x the node's deferred cap) is full.
    std::size_t ask_room(std::uint64_t peer) {
        const std::uint64_t now = node_->clock_now_s();  // under the node lock (its callers)
        std::lock_guard<std::mutex> lk(kmtx_);
        return asked_.room(peer, now, abandon_s_);
    }
    // An FC_CARRIER of `peer` that answers this node's own request: a body set it asked for, or a carrier.
    enum class CarrierReply : std::uint8_t { None, Solicited, BodySet };
    CarrierReply carrier_reply(std::uint64_t peer, const std::vector<std::uint8_t>& f) {
        {
            std::lock_guard<std::mutex> lk(kmtx_);
            if (asked_.empty(peer) && relay_asked_.empty(peer)) return CarrierReply::None;
        }
        CarrierBodyV3 c;
        if (!check_fc_carrier(f, chain_id_, buffers_).ok()
            || decode_carrier_body_v3(f.data() + kFrameHeaderBytes, f.size() - kFrameHeaderBytes,
                                      CarrierLimits{buffers_.receipt, p_.r_max}, c)
                       != WireError::None)
            return CarrierReply::None;
        const Hash32 id = receipt_id(c.own);
        std::lock_guard<std::mutex> lk(kmtx_);
        const std::optional<RelayAsk> rk = relay_asked_.take(peer, id);  // the relay record first
        const bool node_ask = asked_.erase(peer, id);                     // an id in both records leaves both
        if (rk || node_ask) turns_.answered(id);
        if (rk) return *rk == RelayAsk::BodySet ? CarrierReply::BodySet : CarrierReply::Solicited;
        if (node_ask) return CarrierReply::Solicited;
        return CarrierReply::None;
    }
    // A walked carrier's body set from `peer`: the parked frames that need it run again.
    void handle_body_set(std::uint64_t p, const std::vector<std::uint8_t>& f) {
        bool ok = false;
        {
            const NodeGuard g(*this);
            ok = node_->on_body_set(p, f);
        }
        if (!ok) return;
        st_.body_sets++;
        rerun_parked(std::vector<Missing>{Missing::ClosureBodies, Missing::TipBodies});
    }
    // Relay policy: every HELLO-ok link but the sender's.
    void node_flood(const std::vector<std::uint8_t>& f, std::optional<std::uint64_t> except) {
        for (std::uint64_t p : ready_peers()) {
            if (except && *except == p) continue;
            if (send_link(p, f)) st_.flood_frames++;
        }
    }

    // ---- HELLO ----
    void send_our_hello(std::uint64_t p) {
        PathbHello ours;
        {
            const NodeGuard g(*this);
            ours = node_->our_hello(nonce_, links_.listen_port());
        }
        send_hello(p, ours);
    }
    void send_hello(std::uint64_t p, const PathbHello& ours) {
        const std::optional<std::vector<std::uint8_t>> f = encode_pathb_hello(ours);
        if (!f || !send_link(p, *f)) return;
        st_.hello_sent++;
        std::lock_guard<std::mutex> lk(pmtx_);
        const auto it = peers_.find(p);
        if (it != peers_.end()) it->second.hello_sent = true;
    }
    void handle_hello(std::uint64_t p, const std::vector<std::uint8_t>& f, const HelloLink& link) {
        PathbHello ours;
        HelloCheck c;
        bool join = false;
        const bool again = hello_ok(p);  // a second HELLO on the link: its tail changes nothing (PathbNode::on_hello)
        const PathbHelloDecode d = decode_pathb_hello(f);
        {
            const NodeGuard g(*this);
            ours = node_->our_hello(nonce_, links_.listen_port());
            c = node_->on_hello(p, f, ours, again);
            if (c.verdict == HelloVerdict::Accept && d.error == HelloError::None && !again) {
                const std::string addr = server_addr(link, d.hello.listen_port);
                bool listed = false;
                {
                    std::lock_guard<std::mutex> lk(tmtx_);
                    listed = listed_.count(addr) != 0;
                    note_tried_locked(addr);
                }
                node_->join_server(p, addr, listed, !link.out_host.empty());
            }
            join = node_->joiner().queue().ready() > 0;
        }
        if (join) signal_join();
        if (c.verdict != HelloVerdict::Accept || d.error != HelloError::None) {
            hello_refused(p, f, c, d, link);
            return;
        }
        bool first = false, need_send = false;
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            const auto it = peers_.find(p);
            if (it == peers_.end()) return;
            first = !it->second.hello_ok;
            it->second.hello_ok = true;
            it->second.remote_nonce = d.hello.node_nonce;
            it->second.remote_listen = d.hello.listen_port;
            need_send = !it->second.hello_sent;
            it->second.hello_sent = true;
        }
        if (need_send) send_hello(p, ours);
        if (!first) return;
        st_.hello_ok++;
        {
            std::lock_guard<std::mutex> lk(tmtx_);
            for (Target& t : targets_)
                if (t.pid == p) {
                    t.hello_seen = true;
                    t.prehello_fails = 0;
                }
        }
        log("relay: peer " + std::to_string(p) + " HELLO ok (listen=" + std::to_string(d.hello.listen_port) + ")");
        if (o_.discovery && !disc_hello_ok(p, d.hello.node_nonce, d.hello.listen_port)) return;
        own_asks_again();
        after_hello(p, d.hello.tail);
    }
    // A HELLO the node refuses (TAG_MISMATCH, LANE_RULES_MISMATCH, K22 (frame version 0x01 or codec 1), malformed),
    // closes (mmr_leaf_count) or names this node: the link closed, no strike.
    void hello_refused(std::uint64_t p, const std::vector<std::uint8_t>& f, const HelloCheck& c, const PathbHelloDecode& d,
                       const HelloLink& link) {
        hello_turned_away(p, f, c, d.error == HelloError::None ? d.hello.listen_port : 0, link, "", " -> drop");
        defer_drop(p, src_of(p), false);
    }
    // What such a HELLO leaves, whether it is judged while its link is open or after the link went down: one count, one
    // line, and the book. `listen`: the listen port it states (0: not read).
    void hello_turned_away(std::uint64_t p, const std::vector<std::uint8_t>& f, const HelloCheck& c,
                           std::uint16_t listen, const HelloLink& link, const char* when, const char* then) {
        const bool self = c.verdict == HelloVerdict::SelfConnection;
        if (c.verdict == HelloVerdict::Close) {
            st_.hello_closed++;
        } else if (!self) {
            st_.hello_rejected++;
            if (c.reason == HelloReason::K22 && f.size() > 1 && f[1] != kHelloFrameVersion) st_.hello_old_version++;
            if (c.reason == HelloReason::Network || c.reason == HelloReason::ChainId || c.reason == HelloReason::PoolId)
                st_.hello_tag_mismatch++;
            if (c.reason == HelloReason::LaneRules) st_.hello_rules_mismatch++;
        }
        log("relay: peer " + std::to_string(p) + " HELLO REFUSED" + when + ": " + c.text + then);
        if (self) {
            st_.self_conn++;
            on_self_hello(p, link);
        }
        if (o_.discovery) disc_refused(c, listen, link);
    }
    // A HELLO whose link went down before it ran: a refusal and a self-connection are applied as if it had run first
    // (they read the frame and this node's own HELLO only); an accepted one leaves nothing, and neither does one the
    // leaf count would close (it needs this node's tree, and leaves no mark in the other order either).
    void hello_gone(std::uint64_t p, const std::vector<std::uint8_t>& f, const HelloLink& link) {
        PathbHello ours;
        {
            const NodeGuard g(*this);
            ours = node_->our_hello(nonce_, links_.listen_port());
        }
        PathbHello theirs;
        const HelloCheck c = pathb_hello_receive(
                ours, f, [](const Hash32&) -> std::optional<std::uint64_t> { return std::nullopt; }, 0, 0, &theirs);
        if (c.verdict == HelloVerdict::Accept) return;
        hello_turned_away(p, f, c, theirs.listen_port, link, " (link gone)", "");
    }
    // After an accepted HELLO: headers first when the peer's HELLO tip is not held, then the pending re-offer (taken under
    // the node lock; the frames paged by reoffer_pump): the oldest origin bin first, own and others' in one order. A peer
    // whose receipts' queue is full lets the last of this link go (JobLines): those with the most time left, which are
    // given again (gap_locked). More than the cap can be pending, for own ones are outside it: reoffer_append_locked says
    // which stay out.
    void after_hello(std::uint64_t p, const HelloTail& tail) {
        std::vector<Offer> offers;
        std::size_t cap = 0;
        {
            const NodeGuard g(*this);
            if (node_->rests_on_claims() || node_->poisoned()) return;
            catchup_start(p, tail);
            for (const PendingReceipt* r : node_->pending().all()) offers.push_back(Offer{r->h, r->id, r->own});
            cap = static_cast<std::size_t>(node_->pending_cap());
        }
        {
            std::lock_guard<std::mutex> lk(rmtx_);
            reoffer_[p].clear();
            reoffer_append_locked(p, offers, cap);
            reoffer_t0_[p] = now_ms();
        }
        reoffer_pump(p);
    }
    // The re-offer of one peer, paged: a frame is queued only while the link's queued bytes with it (and its u32 length
    // prefix) stay within the link's bound less one FC_HEADERS frame with its prefix (P-14: room for a serve reply
    // and live traffic);
    // the rest waits for the queue to drain (the maintenance tick). Bodies no longer pending are skipped. One pump per
    // peer at a time (HELLO and the tick).
    void reoffer_pump(std::uint64_t p) {
        {
            std::lock_guard<std::mutex> lk(rmtx_);
            if (reoffer_.count(p) == 0 || !pumping_.insert(p).second) return;
        }
        struct Done {
            PathbRelayNode* r;
            std::uint64_t p;
            ~Done() {
                std::lock_guard<std::mutex> lk(r->rmtx_);
                r->pumping_.erase(p);
            }
        } done{this, p};
        const std::size_t per = static_cast<std::size_t>(fc_ids_max(p_));
        for (;;) {
            std::vector<Offer> next;
            {
                std::lock_guard<std::mutex> lk(rmtx_);
                const auto it = reoffer_.find(p);
                if (it == reoffer_.end()) return;
                if (it->second.empty()) {
                    reoffer_.erase(it);
                    reoffer_finished_locked(p);
                    return;
                }
                for (auto o = it->second.begin(); o != it->second.end() && next.size() < per; ++o) next.push_back(*o);
            }
            std::vector<ReceiptBodyV3> chunk;
            {
                const NodeGuard g(*this);
                for (const Offer& o : next)
                    if (const PendingReceipt* r = node_->pending().get(o.id)) chunk.push_back(r->body);
            }
            std::optional<std::vector<std::uint8_t>> fr;
            if (!chunk.empty()) fr = encode_fb_receipts(chain_id_, chunk, p_);
            if (fr) {
                const std::size_t bound = links_.send_queue_limit();
                if (bound != 0 && links_.queued_bytes(p) + fr->size() + 4 + headers_frame_ + 4 > bound) {
                    st_.reoffer_paused++;
                    return;
                }
                if (!send_link(p, *fr)) {
                    std::lock_guard<std::mutex> lk(rmtx_);
                    reoffer_.erase(p);
                    reoffer_t0_.erase(p);
                    return;
                }
                st_.reoffer_frames++;
            }
            std::lock_guard<std::mutex> lk(rmtx_);
            const auto it = reoffer_.find(p);
            if (it == reoffer_.end()) return;
            for (const Offer& o : next) it->second.erase(o);  // an older one may stand in front of them meanwhile
        }
    }
    // Under rmtx_: receipts into a peer's re-offer queue, each once and at the place of its origin bin, at most `cap` of
    // them (the pending set's cap, P-09: no peer needs more distinct re-offers). Over it the last stay out, others' before
    // the node's own: another node's receipt is offered by its own node too, an own one here alone.
    void reoffer_append_locked(std::uint64_t p, const std::vector<Offer>& offers, std::size_t cap) {
        std::set<Offer>& q = reoffer_[p];
        q.insert(offers.begin(), offers.end());
        for (const bool own : {false, true})
            for (auto it = q.end(); q.size() > cap && it != q.begin();) {
                --it;
                if (it->own != own) continue;
                it = q.erase(it);
                st_.reoffer_cap_drops++;
            }
    }
    // Under rmtx_: a re-offer sent to its end (soak: the time it took).
    void reoffer_finished_locked(std::uint64_t p) {
        const auto t = reoffer_t0_.find(p);
        if (t == reoffer_t0_.end()) return;
        const std::uint64_t now = now_ms();
        const std::uint64_t d = now > t->second ? now - t->second : 0;
        reoffer_t0_.erase(t);
        st_.reoffer_done++;
        st_.reoffer_last_ms = d;
        if (d > st_.reoffer_max_ms.load()) st_.reoffer_max_ms = d;
    }
    // Every relay send. A send at which the transport drops the link for a full queue (its count moved during the
    // send) is counted: a re-offer drop when the peer's re-offer was paging as the send began (the drop's link-down
    // ends it), else a live-traffic drop. The link's down event can run inside the send: never call it under a lock that
    // on_peer_down takes before its post.
    bool send_link(std::uint64_t p, const std::vector<std::uint8_t>& f) {
        bool paging = false;
        {
            std::lock_guard<std::mutex> lk(rmtx_);
            paging = reoffer_.count(p) != 0;
        }
        const std::uint64_t q0 = links_.queue_full_drops();
        const bool ok = links_.send_to(p, f);
        if (!ok && links_.queue_full_drops() > q0) (paging ? st_.reoffer_queue_full : st_.live_queue_full)++;
        return ok;
    }
    void reoffer_pump_all() {
        std::vector<std::uint64_t> ps;
        {
            std::lock_guard<std::mutex> lk(rmtx_);
            for (const auto& [p, q] : reoffer_) ps.push_back(p);
        }
        for (const std::uint64_t p : ps) reoffer_pump(p);
    }
    // E11: the receipts a switch by the journal re-pended (either switch path: a placement or the drain of the
    // carriers it released), or an adoption, relayed as FB_RECEIPTS v3 to every ready peer, paged as the re-offer: put
    // into each peer's re-offer queue, which reoffer_pump sends within the link's bound (P-67), skipping bodies no longer
    // pending. Run after each admission outcome's effects (run_effects; an own share extends the best tip and
    // never switches) and after an adoption (join_step); never under the node lock (the ids then wait for the next call).
    void repend_offer() {
        if (t_node_held == this) return;
        std::vector<Hash32> ids;
        std::vector<Offer> offers;
        std::size_t cap = 0;
        {
            const NodeGuard g(*this);
            ids = node_->take_repended();
            if (ids.empty() || node_->rests_on_claims() || node_->poisoned()) return;
            for (const Hash32& id : ids)
                if (const PendingReceipt* r = node_->pending().get(id)) offers.push_back(Offer{r->h, id, r->own});
            cap = static_cast<std::size_t>(node_->pending_cap());
        }
        const std::vector<std::uint64_t> ready = ready_peers();
        st_.repend_offers++;
        st_.repend_offered += ids.size();
        std::string line = "relay: re-pend offer " + std::to_string(ids.size()) + " receipt(s) to " +
                           std::to_string(ready.size()) + " peer(s):";
        for (std::size_t i = 0; i < ids.size() && i < kRependLogIds; ++i) line += " " + hex_short(ids[i]);
        log(line);
        if (ready.empty()) return;  // a peer's HELLO re-offers the pending set
        {
            std::lock_guard<std::mutex> lk(rmtx_);
            for (const std::uint64_t p : ready) {
                if (reoffer_t0_.count(p) == 0) reoffer_t0_[p] = now_ms();
                reoffer_append_locked(p, offers, cap);
            }
        }
        for (const std::uint64_t p : ready) reoffer_pump(p);
    }
    // Receipts one peer's carrier showed missing there (gap_locked), as FB_RECEIPTS v3 to that peer through its re-offer
    // queue: within the link's bound, each queued one once, bodies no longer pending skipped. A link that went down
    // meanwhile gets nothing. Never under the node lock: called so, they wait for the maintenance tick.
    void give_again(std::uint64_t p, const std::vector<Offer>& offers, std::size_t cap) {
        if (!peer_known(p)) return;
        st_.gap_offers++;
        st_.gap_offered += offers.size();
        {
            std::lock_guard<std::mutex> lk(rmtx_);
            if (reoffer_t0_.count(p) == 0) reoffer_t0_[p] = now_ms();
            reoffer_append_locked(p, offers, cap);
        }
        if (t_node_held != this) reoffer_pump(p);
    }

    // ---- headers first (the caller's catch-up loop) ----
    // Under the node lock. A catch-up starts when the peer's HELLO tip is not held; the node's own header work at the
    // reply decides fetch or keep (the tail's best_cum_work is not read).
    void catchup_start(std::uint64_t p, const HelloTail& tail) {
        std::lock_guard<std::mutex> lk(cumtx_);
        handed_over_.erase(p);  // a new HELLO: its catch-up starts again
        if (const auto l = catchup_.find(p); l != catchup_.end() && l->second.look) end_look_locked(p);
        if (node_->holds_tip(tail.best_tip)) {
            caught_up_locked();  // nothing to catch up from this peer (the done test at the start)
            return;
        }
        Catchup& c = catchup_[p];
        c.tip = tail.best_tip;
        c.step = 0;
        caught_due_ = false;  // a catch-up open again
        catchup_ask_locked(p, c);
    }
    // Under the node lock and cumtx_: a store not caught up whose catch-ups all ended (those of peers whose connection
    // is open: each HELLO tip held, or a reply that ended its catch-up by the node's own decision; a hand-over to the
    // joiner whose pair lives is no end, E-166 (v)) is caught up (the store gets its mark) once the node waits for no
    // frame in hand any more (E-193, PathbNode::drain_done); until then the end is due and is tried again after each
    // judged frame and at each tick. Evaluated also at a departure and at an attempt's end.
    void caught_up_locked() {
        if (node_->caught_up()) handed_over_.clear();
        if (node_->attempt_server_gone()) return;  // an attempt open with a server that left: its own end first
        // a kept attempt or an adoption ends the catch-up itself (kept_locked); with no peer left NoPathbPeer governs, and a
        // due end keeps its first conjunct when the peers leave meanwhile
        if (node_->caught_up() || node_->kept_due() || node_->adopt_due() || !catchup_.empty() || handed_over_locked()
            || (!node_->has_pathb_peer() && !caught_due_.load())) {
            caught_due_ = false;
            return;
        }
        if (!node_->drain_done()) {
            caught_due_ = true;
            return;
        }
        caught_due_ = false;
        node_->note_caught_up();
        st_.caught_up_at_ms = now_ms();
        log("relay: caught up (the catch-up from every HELLO peer ended by its done test)" + at_pos_t_locked());
    }
    // Under the node lock and cumtx_: a completed join attempt that rule (4) did not take (E-178), or an adoption, at
    // a store not caught up: it gets K_CAUGHT once the drain is done (E-193), and the caught-up line is printed.
    void kept_locked() {
        if (node_->kept_due()) {
            if (!node_->finish_kept()) return;
            kept_due_ = false;
            handed_over_.clear();
            st_.caught_up_at_ms = now_ms();
            log("relay: caught up (a join attempt completed; the node's chain stays)" + at_pos_t_locked());
            return;
        }
        if (node_->adopt_due()) {
            if (!node_->finish_adopted()) return;
            kept_due_ = false;
            handed_over_.clear();
            st_.caught_up_at_ms = now_ms();
            log("relay: caught up (the catch-up from every HELLO peer ended by its done test)" + at_pos_t_locked());
            return;
        }
        kept_due_ = false;
    }
    // A due K_CAUGHT tried again (not under the node lock: after a judged frame, a job, a pump).
    void recheck_caught_up() {
        if ((!caught_due_.load() && !kept_due_.load()) || t_node_held == this || defer_ends_.load()) return;
        const NodeGuard g(*this);
        std::lock_guard<std::mutex> lk(cumtx_);
        if (caught_due_.load()) caught_up_locked();
        if (kept_due_.load()) kept_locked();
    }
    // E-193: the node holds no frame this relay received and has not given it to judge (an owner event of a frame,
    // a verify job queued, parked for a token, held for a seed's keying or running).
    bool inbound_idle() const {
        if (rx_events_.load() != 0) return false;
        std::lock_guard<std::mutex> lk(vmtx_);
        return carrier_q_.empty() && receipt_q_.empty() && parked_.empty() && seed_held_n_ == 0 && vbusy_.load() == 0;
    }
    // Under the node lock and cumtx_: a catch-up handed to the joiner (an empty reply from position 0, JoinerPath)
    // whose tip is still not held and whose (tip, server) pair lives; a held one ended by its done test, one whose pair
    // no longer lives (its server excluded or gone, its attempt ended) holds nothing.
    bool handed_over_locked() {
        for (auto it = handed_over_.begin(); it != handed_over_.end();)
            it = node_->holds_tip(it->second) || !node_->pair_lives(it->second, it->first) ? handed_over_.erase(it)
                                                                                          : std::next(it);
        return !handed_over_.empty();
    }
    // Under the node lock and cumtx_: a catch-up handed to the joiner is recorded while its (tip, server) pair lives
    // (P-52; no end, E-166 (v)); an offer that leaves no pair: the catch-up ended by its reply.
    void hand_over_locked(std::uint64_t p, const Hash32& tip) {
        if (node_->pair_lives(tip, p)) {
            handed_over_[p] = tip;
            return;
        }
        caught_up_locked();
    }
    // Under the node lock: a HELLO catch-up not ended toward a tip the node does not hold, open or handed to the
    // joiner (the template gate's claim case, E-194 (vi)).
    bool catchup_claim_open() const {
        std::lock_guard<std::mutex> lk(cumtx_);
        for (const auto& [p, c] : catchup_)
            if (!node_->holds_tip(c.tip)) return true;
        for (const auto& [p, tip] : handed_over_)
            if (!node_->holds_tip(tip) && node_->pair_lives(tip, p)) return true;
        return false;
    }
    // A reply frame's arrival at its link (E-194): the relay clock and the node's own processing now.
    PathbNode::Arrival arrival_now() { return PathbNode::Arrival{now_ms(), own_ms(), true}; }
    // The most headers that a request of this catch-up asks for. A look asks for as many as a frame holds receipts: such a
    // page is judged in a short hold, and its body asks are as long.
    std::uint16_t headers_of(const Catchup& c) const { return c.max != 0 ? c.max : header_max_; }
    std::uint16_t look_max() const {
        return static_cast<std::uint16_t>(std::min<std::uint64_t>(max_receipts_per_frame(p_.r_max), header_max_));
    }
    // The node is linked to as many pool nodes as a join attempt needs.
    bool enough_links() const { return ready_peers().size() >= o_.join_min_peers; }

    // ---- a look (PathbNode::next_look): the catch-up of a greeting, opened again on a living link ----
    // Under the node lock and cumtx_, at the tick: one at most.
    void open_look_locked() {
        const std::optional<PathbNode::Look> l = node_->next_look(
                enough_links(), [this](std::uint64_t p) { return catchup_.count(p) != 0 || !hello_ok(p); });
        if (!l) return;
        Catchup& c = catchup_[l->peer];
        c.tip = l->tip;
        c.look = true;
        c.from = l->from;
        c.max = look_max();
        c.asked_ms = now_ms();  // where no request goes out: the look ends by this clock
        catchup_ask_locked(l->peer, c);
    }
    // Under the node lock and cumtx_: it is over, whatever ended it. A caught-up node's state is not asked: no catch-up of a
    // greeting ended.
    void end_look_locked(std::uint64_t p) {
        node_->end_look(p);
        drop_catchup_asks_locked(p);
        catchup_.erase(p);
    }
    // Under the node lock and cumtx_: what a page of the look at `p` leaves. It goes on after a page that decides nothing, a
    // page put off until its input is held, and an answer without a header from above the lowest share held: the next one
    // starts further down. Everything else ends it. True: a pair for the joiner was queued, and `line` says it.
    bool look_page_locked(std::uint64_t p, const PathbNode::HeadersOutcome& o, std::string& line) {
        using K = PathbNode::HeadersOutcome::Kind;
        Catchup& c = catchup_.at(p);
        const bool nothing = o.kind == K::Keep && o.ids.empty();
        if (o.kind == K::Continue) c.asked_ms = now_ms();
        if (o.kind == K::Continue || (o.kind == K::Defer && o.fetch != Hash32{})) return false;
        if (nothing && !c.from_root) {
            ++c.step;
            catchup_ask_locked(p, c);
            return false;
        }
        const Hash32 tip = c.tip;
        end_look_locked(p);
        if (!nothing || !node_->offer_look_tip(p, tip)) return false;
        const bool pruned = node_->pruned_full_node();
        if (pruned) st_.root_evidence_offers++;
        line = "relay: catch-up from peer " + std::to_string(p) + ": no header from the lowest held position " +
               std::to_string(node_->tree().genesis().pos) + ": its tip offered to the joiner" +
               (pruned ? " (root evidence)" : "");
        return true;
    }
    // ... at the tick: over by the clock of its request, once that is retired or where none is in flight, or where its page
    // is put off by that of a context; or the node is no longer one that looks.
    bool look_over_locked(std::uint64_t p, const Catchup& c, const HdrOnCtx* put_off) const {
        if (!node_->may_look()) return true;
        if (put_off != nullptr) return now_ms() >= put_off->since_ms + kCtxTtlMs;
        if (const std::optional<PathbNode::HeaderSlot> s = node_->header_slot(p)) return s->retired;
        return now_ms() >= c.asked_ms + abandon_s_ * 1000;
    }
    // Under the node lock and cumtx_, at the tick: the owner's lines (link_lines). A split goes to the log as well, once at
    // each change of its state: the fork seen, the fork below the journal, which chain counts more, a pair that waits for
    // links; and once when it is over.
    void say_links_locked() {
        link_lines_.clear();
        const std::size_t links = ready_peers().size(), need = o_.join_min_peers;
        // no chain: its store began empty, or did not load (the node owes no catch-up then, and counts as caught up). A node
        // whose launch order can count begins by that, with or without a link
        if (links < need && (!node_->caught_up() || node_->rests_on_claims()) && node_->tree().best().pos == 0
            && !launch_can_count_again(node_->launch_reason()))
            link_lines_.push_back("linked to " + std::to_string(links) + (links == 1 ? " pool node" : " pool nodes") +
                                  ", begins at " + std::to_string(need) + " (--join-min-peers)");
        const std::optional<PathbNode::Split> s = node_->split();
        const PathbNode::SwitchCounts& c = node_->switch_counts();
        const std::uint64_t taken = c.joiner_switches + c.joiner_adopted;
        std::string state;
        if (s) {
            const AttemptQueue& q = node_->joiner().queue();
            const bool waits = !s->spent && links < need && q.ready() != 0 && q.ready(true) == 0;
            std::string line = "split: this node's chain left the chain of peer " + std::to_string(s->peer);
            if (s->spent)
                line += std::string(node_->counts_more_than(s->peer) ? "; this node's chain counted more when they were compared"
                                                                     : "")
                        + "; this link does not compare them again, a new link does";
            else
                line += s->past ? " " + std::to_string(*s->past) + " positions ago; " +
                                          (s->heavier ? "that chain is heavier" : "which of the two is heavier is not known yet")
                                : std::string("; how many positions ago is not known yet");
            if (s->deep) line += "; the shares above the fork will not come back if this node goes over";
            if (waits)
                line += need == 2 ? std::string("; waits for a second pool node (--join-min-peers)")
                                  : "; waits for " + std::to_string(need) + " linked pool nodes (--join-min-peers)";
            for (const bool b : {s->past.has_value(), s->heavier, s->deep, waits, s->spent}) state += b ? '1' : '0';
            if (state != split_said_) log(line);
            link_lines_.push_back(std::move(line));
            split_peer_ = s->peer;
        } else if (!split_said_.empty()) {
            if (taken == split_taken_ && hello_ok(split_peer_) && node_->counts_more_than(split_peer_))
                log("split: this node's chain counts more than that of peer " + std::to_string(split_peer_) + "; nothing to do");
            else
                log(std::string("the split is over: ") +
                    (taken != split_taken_       ? "this node went over to the other chain"
                     : !hello_ok(split_peer_)    ? "the link to that peer ended"
                                                 : "the two chains are one again"));
        }
        split_said_ = state;
        split_taken_ = taken;
    }
    // Under the node lock and cumtx_: FC_GETHEADERS to the peer's tip (one in flight per peer), from the best tip,
    // then, after empty replies, a locator step down the best chain: pos - 1, pos - 2, pos - 4, ..., then the lowest
    // position held (position 0 on an unpruned store): at most floor(log2 pos) + 2 requests per round.
    void catchup_ask_locked(std::uint64_t p, Catchup& c) {
        const CarrierNode& b = node_->tree().best();
        const CarrierNode& root = node_->tree().genesis();
        Hash32 from = c.from != Hash32{} ? c.from : b.id;
        if (c.step > 0) {
            const std::uint64_t back = c.step - 1 < 63 ? std::uint64_t{1} << (c.step - 1) : UINT64_MAX;
            const std::uint64_t pos = b.pos > root.pos && b.pos - root.pos > back ? b.pos - back : root.pos;
            from = pos == root.pos ? root.id : node_->store().best_at(pos).value_or(root.id);
        }
        if (!node_->request_headers(p, from, c.tip, headers_of(c), now_s(), PathbNode::HeaderOwner::CatchUp, c.look)) {
            return;
        }
        hdr_sent_.erase(p);
        const auto q = header_wants_.find(p);  // the catch-up keeps only its latest request
        if (q != header_wants_.end()) {
            q->second.erase(std::remove_if(q->second.begin(), q->second.end(),
                                           [](const HdrWant& w) { return w.owner == PathbNode::HeaderOwner::CatchUp; }),
                            q->second.end());
            if (q->second.empty()) header_wants_.erase(q);
        }
        const CarrierNode* fn = node_->tree().find(from);
        c.from_root = fn == nullptr || fn->pos <= root.pos;
        c.from_pos0 = fn != nullptr && fn->pos == 0;
        c.asked_best = b.id;
        c.asked_ms = now_ms();
        last_ask_ms_[p] = c.asked_ms;
        st_.catchup_requests++;
        if (c.step > 0) st_.catchup_steps++;
    }
    // ---- a header page (the owner thread) ----
    // Its hashes are made before it is judged, one an event, without the node lock: whoever waits for that lock or for the
    // owner waits for one of them. The first event names them (PathbNode::page_hashes); after each of the next a short hold
    // keeps the result. That hold is also what lets the others in: the node has one RandomX machine, and a verify worker
    // asks for it under the node lock. The last event runs handle_headers, whole and in one hold. One page at a time, the
    // others in the order they came, so its results are the memo's newest.
    struct HeaderPage {
        std::uint64_t peer = 0;
        std::vector<std::uint8_t> f;
        bool node_reply = false;
        bool looked = false;                   // its hashes are named
        std::deque<PathbNode::PageHash> todo;  // ... those still to make
    };
    // A page is in hand (rx_events_) and its mark of arrival stands (hdr_arrived_) until handle_headers begins. Its link's
    // reader goes on after this event. The node has one header request open per link, so a frame that answered none in link
    // order while a page of its link is here is dropped at once: the pages that wait here are bounded by the links.
    void page_in(std::uint64_t p, const std::vector<std::uint8_t>& f, bool node_reply) {
        if (!node_reply && std::any_of(pages_.begin(), pages_.end(), [p](const HeaderPage& g) { return g.peer == p; })) {
            --rx_events_;
            token(p, FrameToken::Drop);
            return;
        }
        pages_.push_back(HeaderPage{p, f, node_reply, false, {}});
        if (pages_.size() == 1) page_turn();
    }
    void page_turn() {
        HeaderPage& g = pages_.front();
        std::optional<PathbNode::PageHash> unmade;
        if (!g.looked) {
            const NodeGuard n(*this);
            g.todo = node_->page_hashes(g.peer, g.f);
            g.looked = true;
        } else {
            const std::uint64_t t0 = now_ms(), busy0 = lock_.busy_ms();
            bool ok = false;
            try {
                ok = node_->make_page_hash(g.todo.front());
            } catch (const RandomxFailure&) {  // on_headers meets it at that header, and asks for no hash after it
                unmade = std::move(g.todo.front());
                unmade->failed = std::current_exception();
                g.todo.clear();
            }
            const std::uint64_t took = now_ms() - t0, held = lock_.busy_ms() - busy0;
            if (took > held) ahead_ms_ += took - held;
            if (!running_) return;  // the node stops: no more hashes, and the page is not judged
            if (!unmade) {
                const NodeGuard n(*this);
                node_->keep_page_hash(g.peer, g.todo, ok);
            }
        }
        if (!g.todo.empty()) {
            post([this] { page_turn(); });
            return;
        }
        const HeaderPage page = std::move(g);
        pages_.pop_front();
        if (peer_known(page.peer)) {
            handle_headers(page.peer, page.f, page.node_reply, unmade ? &*unmade : nullptr);
        } else {  // its link went down meanwhile
            --rx_events_;
            st_.stale_events++;
        }
        if (!pages_.empty()) post([this] { page_turn(); });
    }
    // `node_reply`: the frame answered the node's own request in link order (its arrival was counted).
    // `unmade`: its hash that was asked for ahead and not computed.
    void handle_headers(std::uint64_t p, const std::vector<std::uint8_t>& f, bool node_reply,
                        const PathbNode::PageHash* unmade) {
        using K = PathbNode::HeadersOutcome::Kind;
        PathbNode::HeadersOutcome o;
        bool join = false;
        std::string jp_line, re_line;
        {
            const NodeGuard g(*this, false, HoldKind::Headers);
            PathbNode::Arrival arrival;  // a reply to the node's own request: its arrival in link order (E-194)
            --rx_events_;  // judged now
            if (node_reply) {  // handled now: no longer waiting for the owner
                std::lock_guard<std::mutex> lk(kmtx_);
                const auto a = hdr_arrived_.find(p);
                if (a != hdr_arrived_.end() && --a->second == 0) hdr_arrived_.erase(a);
                const auto at = hdr_at_.find(p);
                if (at != hdr_at_.end() && !at->second.empty()) {
                    arrival = at->second.front();
                    at->second.pop_front();
                    if (at->second.empty()) hdr_at_.erase(at);
                }
            }
            try {
                o = node_->on_headers(p, f, now_s(), arrival, unmade);
            } catch (const RandomxFailure& e) {  // node-internal, a local alarm; no token, no ban; a comparison
                                                 // past its first checked header pauses (its next request resumes it)
                if (const std::optional<Hash32> nk = not_keyed_seed(e)) {  // no alarm: resumed when the seed is keyed
                    st_.rx_not_keyed++;
                    {
                        std::lock_guard<std::mutex> lk(nkmtx_);
                        fold_wait_[p] = *nk;
                    }
                    fold_wait_gone(p);
                    resume_if_keyed(*nk);
                } else {
                    rx_alarm("headers of peer " + std::to_string(p), e.what());
                }
                log("relay: peer " + std::to_string(p) + " FC_HEADERS not judged: " + e.what() + " (no token, no ban)");
                return;
            }
            {
                std::lock_guard<std::mutex> lk(cumtx_);
                // the request this frame answered (a continuation page goes on): a tip request's objects go with its
                // deferral
                TipObjects objs;
                if (o.owner != PathbNode::HeaderOwner::None && o.kind != K::Continue) {
                    const auto sn = hdr_sent_.find(p);
                    if (sn != hdr_sent_.end()) {
                        if (o.owner == PathbNode::HeaderOwner::Tip && sn->second.from == o.from && sn->second.stop == o.stop)
                            objs = std::move(sn->second.objs);
                        hdr_sent_.erase(sn);
                    }
                }
                if (o.kind == K::Defer && o.fetch != Hash32{}) {  // asked again once its input is held
                    HdrOnCtx w;
                    w.owner = o.owner;
                    w.from = o.from;
                    w.stop = o.stop;
                    w.fetch = o.fetch;
                    w.cause = o.cause;
                    w.objs = std::move(objs);
                    note_ctx_locked(p, w);
                }
                // only the catch-up's own outcomes act on the catch-up (a tip request's outcome leaves it as it is)
                const auto it = o.owner == PathbNode::HeaderOwner::CatchUp ? catchup_.find(p) : catchup_.end();
                if (it != catchup_.end() && it->second.look) {
                    join = look_page_locked(p, o, re_line);
                } else if (it != catchup_.end()) {
                    switch (o.kind) {
                        case K::Keep:
                            // an empty reply to a request from above the lowest position held: the server's chain does
                            // not hold that `from`; the next locator step down the best chain
                            if (o.ids.empty() && !it->second.from_root) {
                                ++it->second.step;
                                catchup_ask_locked(p, it->second);
                                break;
                            }
                            // the reply to a request from position 0 carried no header: the peer serves none of this
                            // node's chain (the joiner path: its tip a join candidate; a root-evidence pair where the
                            // node pruned meanwhile)
                            if (o.ids.empty() && it->second.from_pos0) {
                                if (node_->offer_empty_store_tip(p, node_->pruned_full_node())) {
                                    st_.empty_store_offers++;
                                    join = true;
                                }
                                const Hash32 tip = it->second.tip;
                                catchup_.erase(it);
                                hand_over_locked(p, tip);
                                break;
                            }
                            // the reply to a request from a pruned full node's lowest held position (its root) carried
                            // no header: the peer's tip a root-evidence pair (the joiner path), the hand-over recorded
                            // while that pair lives
                            if (o.ids.empty() && node_->pruned_full_node()) {
                                if (node_->offer_empty_store_tip(p, /*root_evidence=*/true)) st_.root_evidence_offers++;
                                const Hash32 tip = it->second.tip;
                                if (node_->pair_lives(tip, p)) {
                                    join = true;
                                    re_line = "relay: catch-up from peer " + std::to_string(p) +
                                              ": no header from the lowest held position " +
                                              std::to_string(node_->tree().genesis().pos) +
                                              ": its tip offered to the joiner (root evidence)";
                                }
                                catchup_.erase(it);
                                hand_over_locked(p, tip);
                                break;
                            }
                            // the node's own header work kept its chain: this catch-up ended by its reply
                            catchup_.erase(it);
                            caught_up_locked();
                            break;
                        case K::JoinerPath: {
                            const Hash32 tip = it->second.tip;
                            catchup_.erase(it);
                            hand_over_locked(p, tip);
                            break;
                        }
                        case K::Ban:
                        case K::Strike:
                        case K::Undecodable:  // the catch-up ended by its reply
                            catchup_.erase(it);
                            caught_up_locked();
                            break;
                        case K::Continue:  // the next page of the comparison went out
                            it->second.asked_ms = now_ms();
                            break;
                        case K::FetchBodies:  // one page in flight: no new ask until its last asked body is placed or
                                              // the page lapses
                            if (o.fetch_last != Hash32{}) {
                                it->second.fetch_tip = o.fetch_last;
                                it->second.fetch_best = node_->tree().best().id;
                                it->second.fetch_ms = now_ms();
                            }
                            break;
                        default: break;
                    }
                }
                serve_header_wants_locked(p);  // the peer's slot may be free: its waiting requests, the oldest first
            }
            if (o.kind == K::JoinerPath) join = true;
            if (o.kind == K::JoinerPath && o.offered) {  // the line where the offer left a live pair
                const std::uint64_t base = node_->store().base_pos();
                const std::optional<std::uint64_t> x1 = node_->switch_x1();
                const std::string test = o.other_side             ? " on the other side of a passed vote"
                                         : o.fork_pos < base || !x1 ? " below the journal base " + std::to_string(base)
                                                                    : " at or below x1 " + std::to_string(*x1);
                jp_line = "relay: headers from peer " + std::to_string(p) + " win; fork at " + std::to_string(o.fork_pos) +
                          test + ": offered to the joiner";
            }
        }
        if (!jp_line.empty()) log(jp_line);
        if (!re_line.empty()) log(re_line);
        if ((o.kind == K::Unsolicited || o.kind == K::Retired) && !o.why.empty())
            log("relay: peer " + std::to_string(p) + " DROP: " + o.why);
        switch (o.kind) {
            case K::Retired: st_.headers_retired_dropped++; [[fallthrough]];
            case K::OverBuffer:   // above the FC_HEADERS buffer: DROP (the request ends)
            case K::Unsolicited: token(p, FrameToken::Drop); break;
            case K::Undecodable: token(p, FrameToken::Strike); break;
            case K::Ban: ban(p, o.why); break;
            case K::Strike:
                log("relay: peer " + std::to_string(p) + " STRIKE: " + o.why);
                token(p, FrameToken::Strike);
                break;
            default: break;
        }
        if (o.kind == K::Defer && o.fetch != Hash32{}) {
            // a header's P_r not resolved: fetched (FB_GETCTX, the carrier class); a header waiting for the weights of a
            // block the follower holds asks no context (the request was noted above)
            st_.headers_ctx_deferred++;
            bool held = false;
            {
                const NodeGuard g(*this);
                held = o.cause == Missing::MissingWeights && node_->monero_block_held(o.fetch);
            }
            if (o.cause == Missing::Seed) {
                // the seed cache: no context brings it; the request is asked again once the seed is held
            } else if (held) {
                st_.ctx_held++;
            } else {
                want_ctx(o.fetch, p, 0, CtxClass::Carrier);
            }
        }
        if (o.indexed > 0) rerun_parked(std::vector<Missing>{Missing::TipUnknown, Missing::TipHeaders});
        if (join) signal_join();
    }
    // Under the node lock and cumtx_: a header request of `p` deferred on a P_r. The catch-up keeps one deferral (its
    // latest request); a tip request's are kept per (from, stop) within the peer's bound (P-47; its objects added to an
    // equal one); an updated one's since restarts only for another P_r; nothing of another request replaced.
    void note_ctx_locked(std::uint64_t p, const HdrOnCtx& w) {
        std::vector<HdrOnCtx>& v = headers_on_ctx_[p];
        for (HdrOnCtx& e : v)
            if (e.owner == w.owner && (w.owner == PathbNode::HeaderOwner::CatchUp || (e.from == w.from && e.stop == w.stop))) {
                if (e.fetch != w.fetch || e.since_ms == 0) e.since_ms = w.since_ms != 0 ? w.since_ms : now_ms();
                e.from = w.from;
                e.stop = w.stop;
                e.fetch = w.fetch;
                e.cause = w.cause;
                e.objs.add(w.objs);
                prune_objects_locked(e.objs);
                return;
            }
        if (w.owner == PathbNode::HeaderOwner::Tip) tip_room_locked(v);
        v.push_back(w);
        if (v.back().since_ms == 0) v.back().since_ms = now_ms();
    }
    // Under cumtx_: the catch-up of `p` ended: its deferral and its waiting request go.
    void drop_catchup_asks_locked(std::uint64_t p) {
        const auto cu = [](const auto& e) { return e.owner == PathbNode::HeaderOwner::CatchUp; };
        if (const auto d = headers_on_ctx_.find(p); d != headers_on_ctx_.end()) {
            d->second.erase(std::remove_if(d->second.begin(), d->second.end(), cu), d->second.end());
            if (d->second.empty()) headers_on_ctx_.erase(d);
        }
        if (const auto q = header_wants_.find(p); q != header_wants_.end()) {
            q->second.erase(std::remove_if(q->second.begin(), q->second.end(), cu), q->second.end());
            if (q->second.empty()) header_wants_.erase(q);
        }
    }
    // Under cumtx_: an adoption; every catch-up's comparison restarts against the adopted chain: the catch-ups'
    // deferrals and waiting requests go (a tip request's stay).
    void drop_all_catchup_asks_locked() {
        std::set<std::uint64_t> ps;
        for (const auto& [p, v] : headers_on_ctx_) ps.insert(p);
        for (const auto& [p, q] : header_wants_) ps.insert(p);
        for (const std::uint64_t p : ps) drop_catchup_asks_locked(p);
    }
    // Under cumtx_: the catch-up's own deferral of peer `p` (none: nullptr).
    HdrOnCtx* catchup_ctx_locked(std::uint64_t p) {
        const auto it = headers_on_ctx_.find(p);
        if (it == headers_on_ctx_.end()) return nullptr;
        for (HdrOnCtx& e : it->second)
            if (e.owner == PathbNode::HeaderOwner::CatchUp) return &e;
        return nullptr;
    }
    // The header requests deferred on a P_r (per peer and request), asked again under their owners once that P_r
    // resolves (gated: a context of that id resolved (`only`), or the follower's chain moved); ungated: the KAT hook's
    // re-run.
    void reask_headers_on_ctx(const std::optional<Hash32>& only, bool gated) {
        const NodeGuard g(*this);
        std::lock_guard<std::mutex> lk(cumtx_);
        for (auto it = headers_on_ctx_.begin(); it != headers_on_ctx_.end();) {
            const std::uint64_t p = it->first;
            std::vector<HdrOnCtx>& v = it->second;
            // the ones not due (another P_r, or its input not held yet) stay in place, in their order
            const auto due = std::stable_partition(v.begin(), v.end(), [&](const HdrOnCtx& e) {
                return (only && e.fetch != *only) || (gated && !node_->monero_input_held(e.cause, e.fetch));
            });
            std::vector<HdrOnCtx> asks(std::make_move_iterator(due), std::make_move_iterator(v.end()));
            v.erase(due, v.end());
            it = v.empty() ? headers_on_ctx_.erase(it) : std::next(it);
            for (const HdrOnCtx& w : asks) {
                if (!hello_ok(p) || node_->tree().find(w.from) == nullptr) continue;
                if (w.owner == PathbNode::HeaderOwner::CatchUp && catchup_.count(p) == 0) continue;  // its catch-up ended
                want_headers_locked(p, w.owner, w.from, w.stop, w.objs);
                st_.headers_ctx_reasks++;
            }
        }
    }
    // Under the node lock: the waiting header requests of `peer` (every peer: 0), while that peer has none in flight.
    void header_wants_locked(std::uint64_t only) {
        std::lock_guard<std::mutex> lk(cumtx_);
        serve_header_wants_locked(only);
    }

    // ---- FC_BUCKETS (the node's own requests) ----
    void handle_buckets(std::uint64_t p, const std::vector<std::uint8_t>& f) {
        BucketsEventResult r;
        {
            const NodeGuard g(*this);
            r = node_->on_buckets(p, f, now_s());
        }
        if (r.action == NodeAction::NodeInternal) return;
        // the template's want first: the parked frames below wait for the same bins, and ask for none that it asked for
        if (r.frame.verdict == BucketsFrameVerdict::NotServed) bins_not_served(p, r.at);
        drive_bin_want(p);
        switch (r.frame.verdict) {
            case BucketsFrameVerdict::Refused:
                token(p, FrameToken::Strike, std::max<std::uint32_t>(r.frame.strike, 1));
                rerun_parked(Missing::MissingBucket);  // another peer for that carrier
                break;
            case BucketsFrameVerdict::NotServed: rerun_parked(Missing::MissingBucket); break;
            case BucketsFrameVerdict::Drop: token(p, FrameToken::Drop); break;
            case BucketsFrameVerdict::Accepted:  // the bins and their references
                if (r.frame.bins_completed > 0) rerun_parked(std::vector<Missing>{Missing::MissingBucket, Missing::MissingRef});
                break;
            default: break;
        }
    }

    // Under the node lock: one line a minute at most about the shares given to peers that ask for them by Monero block; what
    // is given between two lines stands in the next one.
    void say_served_locked() {
        if (old_served_ == 0 || (served_said_s_ && now_s() < *served_said_s_ + kSecondsPerMinute)) return;
        served_said_s_ = now_s();
        log("relay: old shares: served: those of " + std::to_string(std::exchange(old_served_, 0)) +
            " Monero block(s) since the last such line");
    }

    // ---- family C requests ----
    void serve_request(std::uint64_t p, const std::vector<std::uint8_t>& f) {
        ServeResult s;
        {
            const NodeGuard g(*this);
            switch (f[0]) {
                case kOpFcGetCarrier: s = node_->serve_getcarrier(p, f, now_s()); break;
                case kOpFcGetHeaders: s = node_->serve_getheaders(p, f, now_s()); break;
                case kOpFcGetBuckets:
                    s = node_->serve_getbuckets(p, f, now_s());
                    old_served_ += s.bins;
                    say_served_locked();
                    break;
                default: return;
            }
        }
        token(p, s.token);
        for (const std::vector<std::uint8_t>& fr : s.frames) (void)send_link(p, fr);
    }

    // ---- FB_RECEIPTS ----
    // The frame checked as a whole (above the buffer: DROP; does not decode: refuse + 1 strike), then one job per body.
    void on_receipts_frame(std::uint64_t p, const std::vector<std::uint8_t>& f) {
        ReceiptsFrame rf;
        const FrameDecode d = decode_fb_receipts(f, chain_id_, buffers_, p_, rf);
        if (!d.ok()) {
            token(p, d.error == FrameWireError::OverBuffer ? FrameToken::Drop : FrameToken::Strike);
            return;
        }
        const std::uint64_t src = src_of(p);
        for (const std::vector<std::uint8_t>& body : rf.bodies) {
            std::vector<std::uint8_t> one;
            one.reserve(kFrameHeaderBytes + 1 + body.size());
            one.push_back(kOpFbReceipts);
            one.push_back(kFrameVersion2);
            for (int i = 0; i < 4; ++i) one.push_back(static_cast<std::uint8_t>(chain_id_ >> (8 * i)));
            one.push_back(1);
            one.insert(one.end(), body.begin(), body.end());
            enqueue_job(Job{Job::Kind::Receipt, p, src, std::move(one), 0});
        }
    }

    // ---- the join worker ----
    void signal_join() {
        {
            std::lock_guard<std::mutex> lk(jmtx_);
            join_due_ = true;
        }
        jcv_.notify_one();
    }
    void join_loop() {
        while (running_) {
            {
                std::unique_lock<std::mutex> lk(jmtx_);
                jcv_.wait(lk, [&] { return join_due_ || !running_; });
                if (!running_) break;
                join_due_ = false;
            }
            if (now_ms() < join_not_before_ms_) continue;  // the tick signals again
            (void)run_one_join();
        }
    }
    std::map<std::uint64_t, std::uint32_t> link_strikes_locked() const {
        std::map<std::uint64_t, std::uint32_t> m;
        for (std::uint64_t p : ready_peers())
            if (const PathbJoinLink* l = node_->join_link(p)) m[p] = l->strikes();
        return m;
    }
    std::optional<JoinStep> run_one_join() {
        JoinAttempted t;
        bool unfetched = false;  // the attempt's last fetch of a block did not bring it
        std::map<std::uint64_t, std::uint32_t> before, after;
        std::string begins;
        {
            const NodeGuard g(*this, true);
            if (!running_ || node_->poisoned()) return std::nullopt;
            node_->join_listed_tried(all_listed_tried());
            const bool queued = node_->joiner().queue().ready() != 0;  // pairs waiting on a P_r are not attempted
            const bool compares = node_->comparing();  // a turn of the comparison may be due, or its end
            if (!queued && !reask_due_ && !compares) return std::nullopt;
            // P-40: a queued pair is attempted once HELLO tails of at least join_min_peers peers name the candidates, and at
            // a node on the old side of a passed vote once its Monero view is level. The count is asked until the first
            // chain completed: the pairs named then are attempted whatever it is later. It guards a chain that the node knows
            // by its servers' word; one that its own comparison by headers proved needs one server
            const bool few = !enough_links() && !node_->comparison().best_L.has_value();
            const bool tails = (!few || node_->joiner().queue().ready(true) != 0)
                               && !node_->join_waits_for_monero() && !node_->lacks_room();
            if (queued && !tails) st_.join_waits++;
            if (!reask_due_ && !tails) return std::nullopt;
            reask_due_ = false;
            before = link_strikes_locked();
            if (queued && tails && !compares) st_.join_attempts++;
            if (tails && node_->begin_comparison()) {
                dial_listed_ = true;
                begins = comparison_begins_locked();
            }
            note_pair_waits_locked();
            join_unfetched_ = false;
            t = node_->attempt_join(tails, few);
            unfetched = join_unfetched_;
            if (compares && t.attempt) st_.join_attempts++;
            after = link_strikes_locked();
        }
        if (!begins.empty()) log(begins);
        // an undecodable reply frame of the attempt's server: one strike each (the link counted it)
        for (const auto& [p, n] : after) {
            const auto b = before.find(p);
            const std::uint32_t was = b == before.end() ? 0 : b->second;
            if (n > was) {
                strike(p, n - was, false);
                st_.join_strikes += n - was;
            }
        }
        std::optional<JoinStep> s;
        if (o_.threads) {
            struct Shared {
                std::mutex m;
                std::condition_variable cv;
                bool done = false;
                JoinAttempted t;
                JoinStep s;
            };
            auto sh = std::make_shared<Shared>();
            sh->t = std::move(t);
            post([this, sh] {
                JoinStep r;
                {
                    const NodeGuard g(*this, false, HoldKind::TakeOver);
                    r = node_->apply_join(std::move(sh->t));
                    if (!r.switched) lock_.not_kind(HoldKind::TakeOver);
                    applied_locked(r);
                }
                std::lock_guard<std::mutex> lk(sh->m);
                sh->s = std::move(r);
                sh->done = true;
                sh->cv.notify_all();
            });
            std::unique_lock<std::mutex> lk(sh->m);
            while (!sh->done && running_) sh->cv.wait_for(lk, std::chrono::milliseconds(200));
            if (!sh->done) return std::nullopt;
            s = std::move(sh->s);
        } else {
            const NodeGuard g(*this, false, HoldKind::TakeOver);
            s = node_->apply_join(std::move(t));
            if (!s->switched) lock_.not_kind(HoldKind::TakeOver);
            applied_locked(*s);
        }
        if (s->switched) repend_offer();
        const std::string lost = "lost " + std::to_string(s->sw.lost - std::min(s->sw.lost, s->put_back)) + "; " +
                                 std::to_string(s->still_wait) + " receipt(s) that waited here wait on, " +
                                 std::to_string(s->put_back) + " that the old chain had placed wait again, " +
                                 std::to_string(s->wait_over) + " that waited here go: they count on the old chain alone";
        if (s->report) {
            const AttemptReport& rep = *s->report;
            log("relay: join attempt at peer " + std::to_string(rep.server) + ": " + attempt_end_name(rep.end) + " (L " +
                std::to_string(rep.L) + ", at " + std::to_string(rep.at) + ", row " + std::to_string(static_cast<int>(rep.row)) +
                ", tokens " + std::to_string(rep.strike) +
                (rep.side_needs > 0 ? ", side branches " + std::to_string(rep.side_needs) : std::string()) +
                (rep.what.empty() ? "" : ": " + rep.what) + ")" +
                (s->switched && !s->sw.compared ? " -> adopted, " + lost : ""));
        }
        if (s->sw.compared)
            log("relay: the comparison is over: " + std::to_string(s->sw.servers) + " server(s), " +
                std::to_string(s->sw.uncompared) + " of them without a verdict; " +
                (s->switched ? "the chain up to position " + std::to_string(s->sw.L) + " is taken, " + lost
                             : "this node's own chain counts more than the one up to position " + std::to_string(s->sw.L) + " and stays"));
        if (s->old_kept + s->old_left > 0)
            log("relay: of the shares this node held of the time before that chain's own first one, those of " +
                std::to_string(s->old_kept) + " Monero block(s) stay in use; those of " + std::to_string(s->old_left) +
                " are not of that chain, or cannot be shown to be, and only stay on its disk");
        if (s->room) log(store_room_line(*s->room));
        if (s->sw.weighed.by != WeighedBy::None) log(weighed_line(s->sw.weighed));
        // the end of a comparison can come with no attempt in the step: a server that was away spent its clock
        if (s->report || s->sw.compared) {
            if (s->caught_up) {
                st_.caught_up_at_ms = now_ms();
                std::string at;
                {
                    const NodeGuard g(*this);
                    at = at_pos_t_locked();
                }
                log("relay: caught up (a join attempt completed; the node's chain stays)" + at);
            } else if (s->adopt_caught_up) {  // the adoption wrote K_CAUGHT (E-193): the line
                st_.caught_up_at_ms = now_ms();
                std::string at;
                {
                    const NodeGuard g(*this);
                    at = at_pos_t_locked();
                }
                log("relay: caught up (the catch-up from every HELLO peer ended by its done test)" + at);
            } else {
                const NodeGuard g(*this);
                if (node_->kept_due() || node_->adopt_due()) kept_due_ = true;  // its drain first (E-193)
            }
        }
        if (s->report) {
            const AttemptReport& rep = *s->report;
            if (unfetched && rep.end == AttemptEnd::NotServed && !rep.unresolved_pr) st_.join_fetch_unnamed++;
            if (rep.side_needs > 0) {
                st_.join_side_attempts++;
                if (rep.end == AttemptEnd::Completed) st_.join_side_completed++;
                if (rep.end == AttemptEnd::NotServed) st_.join_side_not_served++;
            }
            if (s->report->strike > 0) {
                strike(rep.at_fault.empty() ? rep.server : rep.at_fault.back(), s->report->strike, false);
                st_.join_strikes += s->report->strike;
            }
            // a RandomX failure in the attempt: node-internal, the alarm; no token; the pair re-queued, tried again as
            // after a non-service. In a comparison the pause is the server's: none while another one can be asked
            if (s->comparing)
                join_not_before_ms_ = now_ms() + s->pause_ms;
            else if (s->report->end == AttemptEnd::NotServed || s->report->end == AttemptEnd::NodeInternal)
                join_not_before_ms_ = now_ms() + abandon_s_ * 1000;
            if (s->report->end == AttemptEnd::NodeInternal) {
                if (s->report->not_keyed) {  // no alarm: the next attempt when the seed is keyed
                    st_.rx_not_keyed++;
                    {
                        std::lock_guard<std::mutex> lk(nkmtx_);
                        join_wait_seed_ = s->report->not_keyed;
                    }
                    resume_if_keyed(*s->report->not_keyed);
                } else {
                    rx_alarm("join attempt", s->report->what);
                }
            }
        }
        if (s->comparing && s->report) signal_join();  // the next turn
        {  // the attempt's end: a hand-over whose pair it ended (excluded, gone, not queued again) holds nothing
            const NodeGuard g(*this);
            std::lock_guard<std::mutex> lk(cumtx_);
            caught_up_locked();
        }
        return s;
    }
    // Under the node lock: the line at the start of a comparison (PathbNode::begin_comparison).
    std::string comparison_begins_locked() const {
        const Joiner::WaitState w = node_->comparison();
        return "relay: this node has no chain yet: it compares the chains of its servers before it takes one, and gives no "
               "job meanwhile: " + std::to_string(w.servers) + " server(s)" +
               (w.tries ? " so far, listed addresses not tried yet," : ",") + " " + std::to_string(w.incoming_only) +
               " of them known only by an incoming link";
    }
    // Under the node lock: the time each input that a pair waits for has been waited for (the status line). Looked at
    // before an attempt and after its outcome, so that a pair let go and waiting again is a new wait.
    void note_pair_waits_locked() {
        const std::vector<std::pair<Missing, Hash32>> v = node_->join_waits();
        for (auto it = pair_since_.begin(); it != pair_since_.end();)
            it = std::find(v.begin(), v.end(), it->first) == v.end() ? pair_since_.erase(it) : std::next(it);
        for (const std::pair<Missing, Hash32>& k : v)
            if (pair_since_.emplace(k, now_ms()).second) ++pair_waits_begun_;
    }
    // Under the node lock, in the hold that applied a join step: an adoption drops the catch-ups' deferrals and waiting
    // requests; the end of a comparison starts a catch-up toward each tip the peers name now, as a HELLO does. In the same
    // hold, so that nothing finds the store without a catch-up open and calls it caught up.
    void applied_locked(const JoinStep& r) {
        note_pair_waits_locked();
        std::lock_guard<std::mutex> lk(cumtx_);
        if (r.switched) {
            drop_all_catchup_asks_locked();
            for (auto it = catchup_.begin(); it != catchup_.end();)  // a look was a comparison against the chain that went
                if (const std::uint64_t p = (it++)->first; catchup_.at(p).look) end_look_locked(p);
        }
        for (const auto& [p, tip] : r.named) {
            handed_over_.erase(p);
            Catchup& c = catchup_[p];
            c = Catchup{};
            c.tip = tip;
            caught_due_ = false;
            catchup_ask_locked(p, c);
        }
    }

    // ---- the tickets (JoinTransport) ----
    std::uint64_t ticket_send(std::uint64_t peer, const std::vector<std::uint8_t>& req) {
        Ticket t;
        t.peer = peer;
        t.sent_ms = t.last_ms = now_ms();
        const std::uint8_t op = req.empty() ? 0 : req[0];
        if (op == kOpFcGetHeaders) {
            t.op = kOpFcHeaders;
        } else if (op == kOpFcGetCarrier) {
            t.op = kOpFcCarrier;
            GetCarrier q;
            if (decode_fc_getcarrier(req, chain_id_, p_, q).ok()) {
                t.ids.insert(q.ids.begin(), q.ids.end());
                t.n = q.ids.size();
            }
        } else if (op == kOpFcGetBuckets) {
            t.op = kOpFcBuckets;
            GetBuckets q;
            if (decode_getbuckets(req, chain_id_, q) == BucketsWireError::None) t.at = q.at;
        }
        const bool live = links_.has_peer(peer);
        std::uint64_t id = 0;
        {
            std::lock_guard<std::mutex> lk(kmtx_);
            id = ++next_ticket_;
            t.closed = !live;
            if (t.op == kOpFcHeaders && live) hdr_fifo_[peer].push_back(HdrWait{false, id, false});
            tickets_.emplace(id, std::move(t));
        }
        st_.join_tickets++;
        if (live && !send_link(peer, req)) {
            std::lock_guard<std::mutex> lk(kmtx_);
            const auto it = tickets_.find(id);
            if (it != tickets_.end()) it->second.closed = true;
        }
        return id;
    }
    // The reply frames of a ticket: FC_HEADERS one frame; FC_CARRIER at most n frames; each within timeout_s of the
    // one before (the first of the send); FC_BUCKETS until timeout_s passes with no frame. The first two end by their count
    // of frames. FC_BUCKETS has none: left_ms, where set, ends it too, however its frames come; it runs from the send. A
    // closed ticket: none.
    // took_ms_: how long its server took, from the send to its last frame; no frame, fewer than asked, or FC_BUCKETS, whose
    // end only the timeout shows: to the end of the timeout or of left_ms, whenever that is seen.
    std::vector<std::vector<std::uint8_t>> ticket_collect(std::uint64_t id, std::uint64_t timeout_s,
                                                          std::optional<std::uint64_t> left_ms) {
        const JoinRelease rel(*this);
        std::vector<std::vector<std::uint8_t>> out;
        std::unique_lock<std::mutex> lk(kmtx_);
        took_ms_ = 0;
        const auto due = [&](const Ticket& t) {
            const std::uint64_t quiet = t.last_ms + timeout_s * 1000;
            return left_ms && t.op == kOpFcBuckets ? std::min(quiet, t.sent_ms + *left_ms) : quiet;
        };
        const auto took = [&](const Ticket& t, bool whole) {
            const std::uint64_t to = due(t);
            const std::uint64_t end = whole ? t.last_ms : t.closed ? std::min(now_ms(), to) : to;
            took_ms_ = end > t.sent_ms ? end - t.sent_ms : 0;
        };
        const auto whole = [this](const Ticket& t) {
            return (t.op == kOpFcHeaders && std::any_of(t.frames.begin(), t.frames.end(),
                                                        [&](const auto& fr) { return fr.size() <= headers_frame_; }))
                   || (t.op == kOpFcCarrier && t.n > 0 && t.frames.size() >= t.n);
        };
        for (;;) {
            const auto it = tickets_.find(id);
            if (it == tickets_.end()) return out;
            Ticket& t = it->second;
            const bool full = whole(t);
            const std::uint64_t now = now_ms();
            const std::uint64_t deadline = due(t);
            if (t.closed || full || now >= deadline || !running_) {
                took(t, full && !t.closed);
                if (!t.closed) out = std::move(t.frames);
                finish_ticket_locked(it);
                return out;
            }
            if (!o_.threads) {
                lk.unlock();
                const bool moved = drive_ && drive_();
                lk.lock();
                if (moved) continue;
                const auto jt = tickets_.find(id);
                if (jt == tickets_.end()) return out;
                took(jt->second, whole(jt->second) && !jt->second.closed);
                if (!jt->second.closed) out = std::move(jt->second.frames);
                finish_ticket_locked(jt);
                return out;
            }
            kcv_.wait_for(lk, std::chrono::milliseconds(deadline - now));
        }
    }
    void ticket_drop(std::uint64_t id) {
        std::lock_guard<std::mutex> lk(kmtx_);
        const auto it = tickets_.find(id);
        if (it != tickets_.end()) finish_ticket_locked(it);
    }
    void finish_ticket_locked(std::map<std::uint64_t, Ticket>::iterator it) {
        const auto q = hdr_fifo_.find(it->second.peer);
        if (q != hdr_fifo_.end())
            for (HdrWait& h : q->second)
                if (!h.node && h.ticket == it->first) h.dead = true;
        tickets_.erase(it);
    }
    void tickets_peer_gone(std::uint64_t p) {
        {
            std::lock_guard<std::mutex> lk(kmtx_);
            for (auto& [id, t] : tickets_)
                if (t.peer == p) t.closed = true;
            hdr_fifo_.erase(p);
            hdr_arrived_.erase(p);
            hdr_at_.erase(p);
            asked_.forget_peer(p);
            relay_asked_.forget_peer(p);
        }
        kcv_.notify_all();
    }
    void wait_until_s(std::uint64_t t_s) {
        const JoinRelease rel(*this);
        if (!o_.threads) {
            while (now_s() < t_s && drive_ && drive_()) {
            }
            return;
        }
        std::unique_lock<std::mutex> lk(kmtx_);
        for (;;) {
            const std::uint64_t now = now_ms();
            if (!running_ || now >= t_s * 1000) return;
            kcv_.wait_for(lk, std::chrono::milliseconds(t_s * 1000 - now));
        }
    }
    // A reply frame of an open ticket goes to it (true); any other frame to the node (false).
    bool open_ticket(std::uint64_t peer, std::uint8_t op) const {
        std::lock_guard<std::mutex> lk(kmtx_);
        for (const auto& [k, t] : tickets_)
            if (t.peer == peer && t.op == op && !t.closed) return true;
        return false;
    }
    // `node_reply`: an FC_HEADERS frame that answers the node's own request (its arrival recorded for its P-53 clock).
    bool route_reply(std::uint64_t peer, const std::vector<std::uint8_t>& f, bool* node_reply = nullptr) {
        const std::uint8_t op = f[0];
        if (op == kOpFcHeaders) {  // one FC_HEADERS frame answers one FC_GETHEADERS, in request order
            std::lock_guard<std::mutex> lk(kmtx_);
            const auto q = hdr_fifo_.find(peer);
            if (q == hdr_fifo_.end() || q->second.empty()) return false;
            const HdrWait h = q->second.front();
            q->second.pop_front();
            if (h.node) {
                ++hdr_arrived_[peer];  // node_tick stops the request's P-53 clock while the frame waits for the owner
                hdr_at_[peer].push_back(arrival_now());
                if (node_reply != nullptr) *node_reply = true;
                return false;
            }
            const auto it = tickets_.find(h.ticket);
            if (h.dead || it == tickets_.end()) {
                st_.drops++;  // the reply of an ended request: DROP
                return true;
            }
            it->second.frames.push_back(f);
            it->second.last_ms = now_ms();
            kcv_.notify_all();
            return true;
        }
        if (op == kOpFcCarrier) {
            if (f.size() > buffers_.frame || !open_ticket(peer, kOpFcCarrier)) return false;
            std::optional<Hash32> id;
            CarrierBodyV3 c;
            if (check_fc_carrier(f, chain_id_, buffers_).ok()
                && decode_carrier_body_v3(f.data() + kFrameHeaderBytes, f.size() - kFrameHeaderBytes,
                                          CarrierLimits{buffers_.receipt, p_.r_max}, c)
                           == WireError::None)
                id = receipt_id(c.own);
            std::lock_guard<std::mutex> lk(kmtx_);
            Ticket* oldest = nullptr;
            for (auto& [k, t] : tickets_) {
                if (t.peer != peer || t.op != kOpFcCarrier || t.closed || t.frames.size() >= t.n) continue;
                if (oldest == nullptr) oldest = &t;
                if (id && t.ids.erase(*id) != 0) {
                    t.frames.push_back(f);
                    t.last_ms = now_ms();
                    kcv_.notify_all();
                    return true;
                }
            }
            if (!id && oldest != nullptr) {  // does not decode: the asked server's reply (its link strikes it)
                oldest->frames.push_back(f);
                oldest->last_ms = now_ms();
                kcv_.notify_all();
                return true;
            }
            return false;
        }
        if (op == kOpFcBuckets) {
            if (f.size() > bucket_frame_ || !open_ticket(peer, kOpFcBuckets)) return false;
            BucketsFrameView v;
            const bool ok = decode_buckets_view(f, chain_id_, v) == BucketsWireError::None;
            std::lock_guard<std::mutex> lk(kmtx_);
            Ticket* oldest = nullptr;
            for (auto& [k, t] : tickets_) {
                if (t.peer != peer || t.op != kOpFcBuckets || t.closed) continue;
                if (oldest == nullptr) oldest = &t;
                if (ok && t.at == v.at) {
                    t.frames.push_back(f);
                    t.last_ms = now_ms();
                    kcv_.notify_all();
                    return true;
                }
            }
            if (!ok && oldest != nullptr) {
                oldest->frames.push_back(f);
                oldest->last_ms = now_ms();
                kcv_.notify_all();
                return true;
            }
            return false;
        }
        return false;
    }

    // ---- the maintenance work ----
    void hello_timeouts() {
        std::vector<std::uint64_t> stale;
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            const std::uint64_t now = now_ms();
            for (const auto& [p, s] : peers_)
                if (!s.hello_ok && now - s.connected_ms > o_.hello_timeout_ms) stale.push_back(p);
        }
        for (std::uint64_t p : stale) {
            {
                std::lock_guard<std::mutex> lk(tmtx_);
                for (Target& t : targets_)
                    if (t.pid == p) t.hello_timed_out = true;
            }
            if (links_.has_peer(p)) {
                st_.hello_timeout++;
                links_.disconnect(p);
                continue;
            }
            // the link's drop is in flight (the transport removed it before its down event): this remover counts the
            // link down and releases its source; the down event that follows finds no record
            std::uint64_t src = 0;
            {
                std::lock_guard<std::mutex> lk(pmtx_);
                const auto it = peers_.find(p);
                if (it == peers_.end()) continue;  // the down event took it: no timeout counted
                st_.hello_timeout++;
                src = it->second.src;
                peers_.erase(it);
                meter_.link_down(src, static_cast<std::uint64_t>(now_ns()));
            }
            release_src_(src);
        }
    }
    std::set<std::string> linked_keys() const {
        std::lock_guard<std::mutex> lk(pmtx_);
        std::set<std::string> k;
        for (const auto& [p, s] : peers_) {
            if (!s.addr_key.empty()) k.insert(s.addr_key);
            if (!s.out_host.empty()) k.insert(rly::peer_key(s.out_host, s.out_port));
        }
        return k;
    }
    static constexpr std::size_t kAddrNonceMax = 4096;
    // The addresses whose node is linked now, by its nonce, each with that link.
    std::map<std::string, std::uint64_t> linked_node_keys() const {
        std::lock_guard<std::mutex> lk(pmtx_);
        std::map<std::uint64_t, std::uint64_t> live;
        for (const auto& [p, s] : peers_)
            if (s.hello_ok) live.emplace(s.remote_nonce, p);
        std::map<std::string, std::uint64_t> v;
        for (const auto& [k, n] : addr_nonce_)
            if (const auto l = live.find(n); l != live.end()) v.emplace(k, l->second);
        return v;
    }
    void dial_targets() {
        if (!dialing_) {
            std::vector<std::uint64_t> out;
            {
                std::lock_guard<std::mutex> lk(tmtx_);
                for (Target& t : targets_)
                    if (t.pid != 0) {
                        out.push_back(t.pid);
                        t.pid = 0;
                        t.gone_ms = 0;
                    }
            }
            for (std::uint64_t p : out) links_.disconnect(p);
            return;
        }
        std::vector<std::size_t> due;
        const std::vector<std::uint64_t> live = links_.peer_ids();
        const std::set<std::string> linked = o_.discovery ? linked_keys() : std::set<std::string>{};
        const std::map<std::string, std::uint64_t> aliased =
                o_.discovery ? linked_node_keys() : std::map<std::string, std::uint64_t>{};
        std::vector<std::pair<std::string, std::uint64_t>> named;
        {
            std::lock_guard<std::mutex> lk(tmtx_);
            // a comparison began: a bootstrap address not tried yet is dialled now (one link, as a learned one); the book
            // dials it only while places are free
            if (dial_listed_.exchange(false))
                for (const auto& kv : listed_) {
                    const Listed& l = kv.second;
                    bool held = l.tried;
                    for (const Target& t : targets_) held = held || (t.host == l.host && t.port == l.port);
                    if (held) continue;
                    Target t;
                    t.host = l.host;
                    t.port = l.port;
                    t.learned = true;
                    targets_.push_back(t);
                }
            const std::uint64_t now = now_ms();
            for (std::size_t i = 0; i < targets_.size(); ++i) {
                Target& t = targets_[i];
                if (t.pid != 0 && std::find(live.begin(), live.end(), t.pid) == live.end()) {
                    // its down event releases it; one not run within hello_timeout_ms releases it here
                    if (t.gone_ms == 0) t.gone_ms = now;
                    if (now - t.gone_ms < o_.hello_timeout_ms) continue;
                    release_target_locked(t);
                }
                if (t.self) continue;
                if (t.pid == 0 && now >= t.next_try_ms) {
                    const std::string k = rly::peer_key(t.host, t.port);
                    if (linked.count(k) != 0 || aliased.count(k) != 0) {
                        if (const auto a = aliased.find(k); a != aliased.end()) named.push_back(*a);
                        t.next_try_ms = now + 5000;
                        if (t.learned) t.used = true;
                        continue;
                    }
                    due.push_back(i);
                }
            }
        }
        for (const auto& [k, p] : named) {  // its node is linked under another address: named first, then tried
            name_listed(k, p);
            std::lock_guard<std::mutex> lk(tmtx_);
            note_tried_locked(k);
        }
        for (std::size_t i : due) {
            std::string host;
            std::uint16_t port = 0;
            {
                std::lock_guard<std::mutex> lk(tmtx_);
                if (i >= targets_.size()) continue;
                host = targets_[i].host;
                port = targets_[i].port;
            }
            st_.dials++;
            dial_host_ = host;
            dial_port_ = port;
            t_dialing_relay = this;
            const std::uint64_t pid = links_.dial(host, port);
            t_dialing_relay = nullptr;
            dial_host_.clear();
            dial_port_ = 0;
            const bool hello_now = pid != 0 && hello_ok(pid);
            std::lock_guard<std::mutex> lk(tmtx_);
            if (pid == 0 || !links_.has_peer(pid)) note_tried_locked(rly::peer_key(host, port));
            if (i >= targets_.size()) continue;
            Target& t = targets_[i];
            if (pid != 0) {
                t.backoff_s = 1;
                t.hello_seen = hello_now;
                t.hello_timed_out = false;
                if (links_.has_peer(pid)) {
                    t.pid = pid;
                    t.gone_ms = 0;
                    if (hello_now) t.prehello_fails = 0;
                } else {
                    t.next_try_ms = now_ms() + static_cast<std::uint64_t>(prehello_delay_s(t)) * 1000;
                    t.hello_seen = false;
                    if (o_.discovery && !hello_now) book_.mark_failed(host, port, clock_.wall_s());
                }
                if (t.learned) t.used = true;
            } else {
                st_.dial_fail++;
                if (o_.discovery) book_.mark_failed(t.host, t.port, clock_.wall_s());
                if (t.learned) t.used = true;
                t.next_try_ms = now_ms() + static_cast<std::uint64_t>(t.backoff_s) * 1000;
                t.backoff_s = std::min(60, t.backoff_s * 2);
            }
        }
    }
    void node_tick() {
        bool rerun = false, join = false;
        Effects rfx;  // released carriers whose admission failed with a RandomX failure (an own share's placement)
        {
            const NodeGuard g(*this);
            take_rx_failed_locked(rfx);
            {  // a header request whose reply frame arrived and waits for the owner is answered: its P-53 clock stops
                std::vector<std::uint64_t> arrived;
                {
                    std::lock_guard<std::mutex> lk(kmtx_);
                    for (const auto& [p, n] : hdr_arrived_)
                        if (n > 0) arrived.push_back(p);
                }
                for (const std::uint64_t p : arrived) node_->headers_arrived(p);
            }
            gate_clock_locked();
            say_served_locked();
            if (node_->tick(now_s()) > 0) rerun = true;  // a request abandoned (P-53): another peer
            if (bucket_stalled_ && now_s() >= bucket_wake_s_) {  // a peer can be asked for the named carrier again
                bucket_stalled_ = false;
                rerun = true;
            }
            {  // the asked record: the ids whose node record ended go
                std::lock_guard<std::mutex> lk(kmtx_);
                asked_.sweep(node_->clock_now_s(), abandon_s_);
            }
            meter_.sweep(static_cast<std::uint64_t>(now_ns()));  // the kept keys full again
            // the lowest frame of a parked chain: its parent, once per P-53, within each peer's asked-carrier record
            node_->reask_parents([this](std::uint64_t p) { return ask_room(p); });
            relay_turns_locked();  // the relay's asks past P-53 end; what still waits is asked of the next peer
            {  // the wants re-made for an id a join pair waits on (it gave up before): the pairs are tried again
                std::vector<Hash32> again;
                {
                    std::lock_guard<std::mutex> lk(cmtx_);
                    again.swap(ctx_remade_);
                }
                for (const Hash32& id : again)
                    if (const std::size_t n = node_->release_join_waits(id, Missing::MoneroBlock); n > 0) st_.join_releases += n;
            }
            std::lock_guard<std::mutex> lk(cumtx_);
            bool done_any = false;
            // a late node follows the chains its linked peers move to: the newest carrier of each is the stop of the
            // comparison with it; a peer with none open gets one, asked a full abandon timeout after its last ask. A pair
            // at the joiner needs none: each of its attempts asks for the server's chain of that moment, and one asleep
            // behind rules that this program has not wakes at such a carrier under rules that it has (server_moved)
            for (const auto& [p, tip] : node_->moved_to()) {
                const auto ho = handed_over_.find(p);
                if (node_->holds_tip(tip) || (ho != handed_over_.end() && node_->pair_lives(ho->second, p))) continue;
                const auto [c, fresh] = catchup_.try_emplace(p);
                c->second.tip = tip;
                if (!fresh) continue;
                c->second.asked_best = node_->tree().best().id;
                const auto a = last_ask_ms_.find(p);
                c->second.asked_ms = a != last_ask_ms_.end() ? a->second : 0;
            }
            open_look_locked();
            for (auto it = catchup_.begin(); it != catchup_.end();) {
                const CarrierNode& b = node_->tree().best();
                const bool done = node_->holds_tip(it->second.tip) || node_->rests_on_claims();
                if (done) {
                    done_any = done_any || !node_->rests_on_claims();
                    node_->end_comparison(it->first);  // no next page of its comparison
                    if (it->second.look) node_->end_look(it->first);
                    drop_catchup_asks_locked(it->first);  // nor a deferred or waiting request of it
                    it = catchup_.erase(it);
                    continue;
                }
                HdrOnCtx* const hd = catchup_ctx_locked(it->first);  // the catch-up's own deferral only
                if (it->second.look) {
                    const std::uint64_t p = (it++)->first;
                    if (look_over_locked(p, catchup_.at(p), hd)) end_look_locked(p);
                    continue;
                }
                const bool deferred = hd != nullptr;
                // a store not caught up whose catch-up step stays deferred on a P_r its context did not bring within
                // kCtxTtlMs: while its link is open, the peer's tip becomes a join candidate (the joiner path; paced on that P_r)
                if (deferred && !node_->caught_up() && !hd->offered && hd->since_ms != 0 && hello_ok(it->first)
                    && now_ms() >= hd->since_ms + kCtxTtlMs && !node_->monero_input_held(hd->cause, hd->fetch)) {
                    hd->offered = true;
                    // at a pruned full node a root-evidence pair
                    if (node_->offer_empty_store_tip(it->first, node_->pruned_full_node())) {
                        st_.catchup_join_offers++;
                        log("relay: catch-up from peer " + std::to_string(it->first) + " deferred on P_r " +
                            hex_short(hd->fetch) + " past its context's time: its tip offered to the joiner");
                    }
                }
                // a page whose bodies are in flight: no new ask until its tip is placed, or the best did not move within
                // P-53 (the page lapsed)
                Catchup& c = it->second;
                if (c.fetch_tip != Hash32{}) {
                    // placed; or the rest of the page is past a vote this node takes and the page did not: the headers
                    // again at once
                    if (node_->tree().find(c.fetch_tip) != nullptr || node_->shows_other_side(it->first)) {
                        c.fetch_tip = Hash32{};
                    } else if (b.id != c.fetch_best) {
                        c.fetch_best = b.id;
                        c.fetch_ms = now_ms();
                    } else if (now_ms() >= c.fetch_ms + abandon_s_ * 1000) {
                        c.fetch_tip = Hash32{};
                    }
                }
                // again from the new best tip (the locator from its step 0), or after a request that got no reply
                // within P-53 (a request deferred on a P_r is asked again when that P_r resolves)
                if (c.fetch_tip == Hash32{} && c.asked_best != b.id && !node_->comparison_paused(it->first)) {
                    c.step = 0;
                    catchup_ask_locked(it->first, c);
                } else if (c.fetch_tip == Hash32{} && !deferred && now_ms() >= c.asked_ms + abandon_s_ * 1000) {
                    catchup_ask_locked(it->first, c);
                }
                ++it;
            }
            if (!handed_over_.empty()) {  // a handed-over catch-up whose tip is held now: ended by its done test
                const std::size_t n = handed_over_.size();
                if (!handed_over_locked() && n > 0) done_any = done_any || !node_->rests_on_claims();
            }
            if (done_any || caught_due_.load()) caught_up_locked();
            if (kept_due_.load()) kept_locked();
            say_links_locked();
            node_->wake_join_pairs();
            join = (node_->joiner().queue().ready() > 0 || reask_due_ || node_->comparing())
                   && now_ms() >= join_not_before_ms_;
        }
        {
            const NodeGuard g(*this);
            header_wants_locked(0);
        }
        if (rerun) rerun_parked(Missing::MissingBucket);
        if (join) signal_join();
        run_effects(rfx);
    }

    // ---- liveness (FB_PING / FB_PONG) ----
    void on_ping(std::uint64_t p, const std::vector<std::uint8_t>& f) {
        std::uint8_t op = 0;
        std::uint64_t n = 0;
        if (!rly::decode_ping(f, op, n)) {
            st_.malformed++;
            return;
        }
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            const auto it = peers_.find(p);
            if (it != peers_.end()) {
                it->second.ka = true;
                it->second.unanswered = 0;
            }
        }
        if (op == kOpFbPong) {
            st_.pong_rx++;
            return;
        }
        st_.ping_rx++;
        if (send_link(p, rly::encode_ping(kOpFbPong, n))) st_.pong_tx++;
    }
    // A gap far over the pace of the passes and of the ticks.
    bool long_gap(std::uint64_t gap) const { return gap > std::max<std::uint64_t>(2000, o_.keepalive_ms); }
    // At the tick, words only: how long the upkeep stood still. The clocks of the links are left alone: the signs of life
    // went on meanwhile.
    void upkeep_paused() {
        if (o_.keepalive_ms == 0) return;
        const std::uint64_t now = now_ms();
        const std::uint64_t gap = now - std::exchange(upkeep_ms_, now);
        if (!long_gap(gap)) return;
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            if (peers_.empty()) return;
        }
        log("relay: liveness: maintenance paused " + std::to_string(gap) + " ms");
    }
    // One pass: the PINGs, then the links that were silent for too long. On a thread of its own (live_loop has its locks);
    // manual mode: the tick.
    void drive_liveness() {
        if (o_.keepalive_ms == 0) return;
        std::set<std::uint64_t> waits;  // the links whose reader waits for the owner now
        {
            std::lock_guard<std::mutex> lk(emtx_);
            waits.insert(waiting_.begin(), waiting_.end());
        }
        std::vector<std::uint64_t> ping;
        std::vector<std::pair<std::uint64_t, std::string>> silent;  // with the line of its drop
        std::vector<std::string> msgs;
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            const std::uint64_t now = now_ms();  // under the lock, as every stamp of a link: none is later
            const std::uint64_t gap = now - std::exchange(live_tick_ms_, now);
            // no pass for long, as when this process was not running; the peers' frames wait unread, so re-arm
            if (long_gap(gap) && !peers_.empty()) {
                st_.ka_rearm++;
                msgs.push_back("relay: liveness: no pass for " + std::to_string(gap) +
                               " ms -- every link's silence clock re-armed");
                for (auto& [p, s] : peers_) s.last_rx_ms = now;
            }
            for (auto& [p, s] : peers_) {
                // while its reader waits, a link is not read: its silence is this node's own, and an answer to a PING may
                // lie there. Its clock stands, also while its HELLO waits; its PINGs go out so that the peer hears this
                // node, and none is counted
                const bool read = waits.count(p) == 0;
                if (!read) s.last_rx_ms = now;
                if (!s.hello_ok) continue;
                const std::uint64_t quiet = now - s.last_rx_ms;
                if (s.ka && o_.silence_timeout_ms && quiet > o_.silence_timeout_ms) {
                    silent.emplace_back(p, "relay: LINK SILENT -- peer " + std::to_string(p) + " sent NOTHING for " +
                                                   std::to_string(quiet) + " ms (silence timeout " +
                                                   std::to_string(o_.silence_timeout_ms) +
                                                   " ms) while the link is up: dropping the link and redialing");
                    continue;
                }
                if (read && !s.ka && s.unanswered >= kLegacyProbes) {
                    if (!s.legacy_noted) {
                        s.legacy_noted = true;
                        st_.ka_legacy++;
                        msgs.push_back("relay: liveness: peer " + std::to_string(p) + " answered none of " +
                                       std::to_string(kLegacyProbes) + " PINGs: its silence is not timed out");
                    }
                    continue;
                }
                if (s.last_ping_ms == 0 || now - s.last_ping_ms >= o_.keepalive_ms) {
                    s.last_ping_ms = now;
                    if (read && !s.ka) ++s.unanswered;
                    ping.push_back(p);
                }
            }
        }
        for (std::uint64_t p : ping)
            if (send_link(p, rly::encode_ping(kOpFbPing, ++ping_nonce_))) st_.ping_tx++;
        for (const std::string& m : msgs) log(m);
        // one drop can take kDisconnectFlushMs, and the next PINGs wait for them: a link left here goes with the next pass,
        // if it is silent then
        const std::uint64_t t0 = now_ms();
        for (const auto& [p, line] : silent) {
            if (!running_ || now_ms() - t0 >= static_cast<std::uint64_t>(kUpkeepMs)) break;
            log(line);
            st_.silent_drops++;
            links_.disconnect(p);
        }
    }

    // ---- discovery (FB_GETADDR / FB_ADDR) and the node nonce ----
    static bool dialable_v4(const rly::AddrEntry& e) { return e.family == rly::kAddrFamV4 && e.ip[0] != 0 && e.port != 0; }
    static bool is_public_host(const std::string& ip) {
        rly::AddrEntry e;
        return rly::addr_entry_of(ip, 1, 0, e) && rly::addr_routable(e);
    }
    void send_getaddr(std::uint64_t p) {
        const std::vector<std::uint8_t> f = rly::encode_getaddr(chain_id_, o_.addr_want);
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            const auto it = peers_.find(p);
            if (it == peers_.end() || !it->second.hello_ok) return;
            it->second.addr_pending = true;
            it->second.getaddr_tx_ms = now_ms();
        }
        if (send_link(p, f)) st_.getaddr_tx++;
    }
    // A HELLO refused on a link this node dialed. Another network, chain or pool, or a frame that cannot be read: that
    // address is never good and never learned again. Other lane rules, or an older frame version or codec: an update of
    // either node ends it, so the book keeps an address that was good and asks it again (mark_refused). The leaf count:
    // no mark. The dial's own end is booked as a failed dial in every case.
    void disc_refused(const HelloCheck& c, std::uint16_t their_listen, const HelloLink& link) {
        const bool self = c.verdict == HelloVerdict::SelfConnection;
        const std::string& h = link.out_host;
        const std::uint16_t port = link.out_port;
        if (h.empty()) {
            // the accepting end of a self-dial: the announced address (socket ip : HELLO listen port) is ours
            if (self && their_listen != 0 && !link.remote_ip.empty()) book_.mark_self(link.remote_ip, their_listen);
            return;
        }
        if (self) {
            st_.disc_self++;
            book_.mark_self(h, port);
            log("relay-disc: " + rly::peer_key(h, port) + " is THIS node (HELLO node nonce equal) -> marked self");
            return;
        }
        if (c.verdict == HelloVerdict::Close) return;
        if (c.reason == HelloReason::LaneRules || c.reason == HelloReason::K22) {
            if (link.good) book_.mark_refused(*link.good, clock_.wall_s());
            log("relay-disc: " + rly::peer_key(h, port) + " refused at HELLO -> asked again later (" + c.text + ")");
            return;
        }
        st_.disc_bad++;
        book_.mark_bad(h, port);
        log("relay-disc: " + rly::peer_key(h, port) + " refused at HELLO -> never good, not learned again (" + c.text + ")");
    }
    // A HELLO carrying this node's nonce: the dial target behind the link is retired for good.
    void on_self_hello(std::uint64_t p, const HelloLink& link) {
        const std::string& oh = link.out_host;
        const std::uint16_t op = link.out_port;
        std::lock_guard<std::mutex> lk(tmtx_);
        for (Target& t : targets_)
            if (!t.self && (t.pid == p || (!oh.empty() && t.host == oh && t.port == op))) {
                t.self = true;
                note_tried_locked(rly::peer_key(t.host, t.port));
                if (t.learned) t.used = true;
                log("relay: dial target " + rly::peer_key(t.host, t.port) + " is THIS node -> never dialed again");
            }
    }
    // HELLO ok: a dialed address becomes good, so does an inbound peer's announced address; a second link to the
    // same node is dropped (both ends keep the link dialed by the lower node nonce). false: this link is dropped.
    bool disc_hello_ok(std::uint64_t p, std::uint64_t their_nonce, std::uint16_t their_listen) {
        const std::uint64_t now = clock_.wall_s();
        std::string out_host;
        std::uint16_t out_port = 0;
        std::uint64_t dup = 0;
        bool dup_out = false;
        std::string dup_key;
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            const auto it = peers_.find(p);
            if (it == peers_.end()) return false;
            out_host = it->second.out_host;
            out_port = it->second.out_port;
            for (const auto& [q, s] : peers_)
                if (q != p && s.hello_ok && s.remote_nonce == their_nonce) {
                    dup = q;
                    dup_out = !s.out_host.empty();
                    dup_key = s.addr_key;
                    break;
                }
        }
        std::string key, rip;
        if (!out_host.empty()) {
            book_.mark_good(out_host, out_port, now);
            key = rly::peer_key(out_host, out_port);
            bool learned = false;
            {
                std::lock_guard<std::mutex> lk(tmtx_);
                for (const Target& t : targets_)
                    if (t.learned && t.host == out_host && t.port == out_port) learned = true;
            }
            if (learned) st_.disc_dial_ok++;
        } else {
            rip = links_.remote_ip(p);
            if (!rip.empty() && their_listen != 0) {
                key = rly::peer_key(rip, their_listen);
                book_.mark_good(rip, their_listen, now);
            }
        }
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            const auto it = peers_.find(p);
            if (it == peers_.end()) return false;
            it->second.addr_key = key;
            it->second.remote_ip = rip;
            if (!key.empty()) {
                if (addr_nonce_.size() >= kAddrNonceMax && addr_nonce_.count(key) == 0) addr_nonce_.erase(addr_nonce_.begin());
                addr_nonce_[key] = their_nonce;
            }
        }
        if (dup != 0) {
            const rly::DupPick pick = rly::dup_link_rule(nonce_, their_nonce, !out_host.empty(), dup_out);
            if (pick == rly::DupPick::Defer) {
                st_.dup_deferred++;
            } else {
                const bool drop_p = pick == rly::DupPick::DropNew;
                st_.disc_dup_dropped++;
                name_listed(drop_p ? key : dup_key, drop_p ? dup : p);  // the link that stays is the listed server's too
                links_.disconnect(drop_p ? p : dup);
                if (drop_p) return false;
            }
        }
        send_getaddr(p);
        return true;
    }
    void on_getaddr(std::uint64_t p, const std::vector<std::uint8_t>& f) {
        std::uint32_t chain = 0;
        std::uint16_t want = 0;
        if (!rly::decode_getaddr(f, chain, want)) {
            st_.malformed++;
            return;
        }
        if (chain != chain_id_) {
            st_.wrong_chain++;
            return;
        }
        st_.getaddr_rx++;
        std::string asker_key, asker_ip;
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            const auto it = peers_.find(p);
            if (it == peers_.end()) return;
            PeerSt& s = it->second;
            const std::uint64_t now = now_ms();
            if (s.getaddr_rx_ms != 0 && now - s.getaddr_rx_ms < o_.addr_answer_min_ms) {
                st_.getaddr_throttled++;
                return;
            }
            s.getaddr_rx_ms = now;
            asker_key = s.addr_key;
            asker_ip = s.out_host.empty() ? s.remote_ip : s.out_host;
        }
        const bool asker_public = is_public_host(asker_ip);
        const auto sample = book_.sample_good(std::min<std::size_t>(want, o_.addr_answer_max), [&](const rly::PeerRecord& r) {
            if (rly::peer_key(r.host, r.port) == asker_key) return false;
            rly::AddrEntry e;
            if (!rly::addr_entry_of(r.host, r.port, r.last_seen, e)) return false;
            return !asker_public || rly::addr_routable(e);
        });
        std::vector<rly::AddrEntry> v;
        for (const rly::PeerRecord& r : sample) {
            rly::AddrEntry e;
            if (rly::addr_entry_of(r.host, r.port, r.last_seen, e)) v.push_back(e);
        }
        if (send_link(p, rly::encode_addr(chain_id_, v))) st_.addr_tx++;
    }
    void on_addr(std::uint64_t p, const std::vector<std::uint8_t>& f) {
        std::uint32_t chain = 0;
        std::vector<rly::AddrEntry> v;
        if (!rly::decode_addr(f, chain, v)) {
            st_.malformed++;
            return;
        }
        if (chain != chain_id_) {
            st_.wrong_chain++;
            return;
        }
        std::string src_ip;
        std::size_t budget = 0;
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            const auto it = peers_.find(p);
            if (it == peers_.end()) return;
            PeerSt& s = it->second;
            if (!s.addr_pending) {  // an FB_ADDR this node did not ask for: ignored
                st_.addr_unsolicited++;
                return;
            }
            s.addr_pending = false;
            src_ip = s.out_host.empty() ? s.remote_ip : s.out_host;
            budget = s.addr_learned >= o_.addr_learn_per_peer ? 0 : o_.addr_learn_per_peer - s.addr_learned;
        }
        st_.addr_rx++;
        const bool src_public = is_public_host(src_ip);
        const std::size_t take = std::min({v.size(), o_.addr_learn_per_answer, budget});
        const std::uint64_t now = clock_.wall_s();
        std::size_t learned = 0;
        for (std::size_t i = 0; i < take; ++i) {
            const rly::AddrEntry& e = v[i];
            if (!dialable_v4(e) || (src_public && !rly::addr_routable(e))) {
                st_.addr_ignored++;
                continue;
            }
            if (book_.is_self(rly::addr_host(e), e.port)) {
                st_.self_skipped++;
                continue;
            }
            if (book_.learn(rly::addr_host(e), e.port, e.last_seen, now)) ++learned;
        }
        st_.addr_ignored += v.size() - take;
        st_.addr_learned += learned;
        std::lock_guard<std::mutex> lk(pmtx_);
        const auto it = peers_.find(p);
        if (it != peers_.end()) it->second.addr_learned += take;
    }
    // About once a second: retire used learned targets, dial candidates up to max_outbound, ask addresses again while
    // below it, refresh the connected good peers, expire stale entries, save a dirty book.
    void disc_tick() {
        const std::uint64_t nowc = now_ms();
        if (nowc - disc_tick_ms_ < 1000) return;
        disc_tick_ms_ = nowc;
        const std::uint64_t now = clock_.wall_s();
        {
            std::lock_guard<std::mutex> lk(tmtx_);
            targets_.erase(std::remove_if(targets_.begin(), targets_.end(),
                                          [](const Target& t) { return t.learned && t.used && t.pid == 0; }),
                           targets_.end());
        }
        std::size_t out = 0;
        std::vector<std::pair<std::string, std::uint16_t>> outs;
        std::vector<std::uint64_t> reask;
        {
            std::lock_guard<std::mutex> lk(pmtx_);
            for (const auto& [p, s] : peers_) {
                if (s.hello_ok && s.out_host.empty() && !s.remote_ip.empty() && s.remote_listen != 0)
                    outs.emplace_back(s.remote_ip, s.remote_listen);
                if (s.out_host.empty()) continue;
                ++out;
                if (s.hello_ok) outs.emplace_back(s.out_host, s.out_port);
            }
            const std::uint64_t now_tx = now_ms();  // read under pmtx_, as send_getaddr's stamp: no stamp is later
            for (const auto& [p, s] : peers_)
                if (s.hello_ok && now_tx - s.getaddr_tx_ms >= o_.addr_reask_ms) reask.push_back(p);
        }
        std::set<std::string> skip = linked_keys();
        for (const auto& kv : linked_node_keys()) skip.insert(kv.first);
        {
            std::lock_guard<std::mutex> lk(tmtx_);
            for (const Target& t : targets_) {
                skip.insert(rly::peer_key(t.host, t.port));
                if (t.learned && !t.used) ++out;
            }
        }
        if (dialing_ && !partitioned_ && out < o_.max_outbound) {
            const auto c = book_.dial_candidates(o_.max_outbound - out, now, skip);
            std::lock_guard<std::mutex> lk(tmtx_);
            for (const rly::PeerRecord& r : c) {
                Target t;
                t.host = r.host;
                t.port = r.port;
                t.learned = true;
                targets_.push_back(t);
                st_.disc_dialed++;
            }
        }
        if (out < o_.max_outbound)
            for (std::uint64_t p : reask) send_getaddr(p);
        if (nowc - disc_slow_ms_ >= 60000) {
            disc_slow_ms_ = nowc;
            for (const auto& [h, pt] : outs) book_.mark_good(h, pt, now);
            st_.disc_expired += book_.expire(now);
        }
        if (nowc - disc_saved_ms_ >= o_.book_save_ms) {
            disc_saved_ms_ = nowc;
            save_book(false);
        }
    }

    // ---- Monero contexts (FB_GETCTX / FB_CTX) ----
    void serve_getctx(std::uint64_t p, const std::vector<std::uint8_t>& f) {
        std::uint32_t chain = 0;
        std::vector<Hash32> ids;
        std::string why;
        if (!rly::decode_getctx(f, chain, ids, &why)) {
            st_.malformed++;
            token(p, FrameToken::Strike);
            return;
        }
        if (chain != chain_id_) {
            st_.wrong_chain++;
            return;
        }
        std::vector<std::uint8_t> blob;
        for (const Hash32& id : ids) {
            blob.clear();
            const std::size_t cap = ctx_frame_cap();
            const bool have = ctx_.block_blob && ctx_.block_blob(id, blob) && !blob.empty() && blob.size() <= cap;
            if (!have) blob.clear();
            const std::vector<std::uint8_t> r = rly::encode_ctx(chain_id_, id, blob, cap);
            if (r.empty() || !send_link(p, r)) continue;
            if (have)
                st_.ctx_served++;
            else
                st_.ctx_unknown_tx++;
        }
    }
    void on_ctx(std::uint64_t p, const std::vector<std::uint8_t>& f) {
        std::uint32_t chain = 0;
        Hash32 id{};
        std::vector<std::uint8_t> blob;
        std::string why;
        const std::size_t cap = ctx_frame_cap();
        if (f.size() >= rly::kCtxHeader && f[0] == rly::FB_CTX && rly::le::get32(f.data() + 38) > cap &&
            f.size() == rly::kCtxHeader + rly::le::get32(f.data() + 38)) {
            st_.ctx_over_cap++;  // P-13: a well-formed frame of a block over the cap is dropped (no token)
            return;
        }
        if (!rly::decode_ctx(f, chain, id, blob, cap, &why)) {
            st_.malformed++;
            token(p, FrameToken::Strike);
            return;
        }
        if (chain != chain_id_) {
            st_.wrong_chain++;
            return;
        }
        st_.ctx_rx++;
        (void)offer_ctx(id, blob, p);
    }
    // P-13 for an FB_CTX frame read or served: max(the policy, blob_cap_ctx at the node's view), never below
    // blob_cap_ctx(16, zone(16)) (a view that answers 0, or none).
    std::size_t ctx_frame_cap() const {
        const std::uint64_t floor = blob_cap_ctx(kHf16, zone(kHf16)).value_or(0);
        const std::uint64_t view = ctx_.view_cap ? ctx_.view_cap() : 0;
        return static_cast<std::size_t>(std::max({view, floor, o_.ctx_block_cap}));
    }
    std::uint32_t ctx_bound_of(CtxClass c) const noexcept {
        return c == CtxClass::Receipt ? o_.ctx_max_depth : o_.ctx_join_depth;
    }
    std::size_t ctx_cap_of(CtxClass c) const noexcept {
        return c == CtxClass::Receipt ? o_.ctx_want_max : static_cast<std::size_t>(o_.ctx_join_depth);
    }
    // A want of class `cls`: counted in its own class only. A held want is raised to a higher class (and its bound)
    // within that class's cap; a new want past its class's cap is held as a receipt's (P-06) within that cap. The want of
    // the node's own template (`own`) and its climb go past that cap: P-06 blocks at most, one want at a time.
    void want_ctx(const Hash32& id, std::uint64_t from, std::uint32_t depth, CtxClass cls, OwnNeed own = OwnNeed::None) {
        // a frame's or a catch-up's DEFER (not a join attempt's own, nor the node's own need)
        const bool by_object = cls != CtxClass::Join && own == OwnNeed::None;
        std::lock_guard<std::mutex> lk(cmtx_);
        std::array<std::size_t, 3> n{};
        for (const auto& kv : ctx_want_) ++n[static_cast<std::size_t>(kv.second.cls)];
        const auto ci = static_cast<std::size_t>(cls);
        const auto it = ctx_want_.find(id);
        if (it != ctx_want_.end()) {
            if (it->second.from == 0 && from != 0) it->second.from = from;
            if (own == OwnNeed::None) it->second.own = OwnNeed::None;  // another waits for it too: it outlives that need
            if (cls > it->second.cls && n[ci] < ctx_cap_of(cls)) {
                it->second.cls = cls;
                it->second.bound = ctx_bound_of(cls);
            }
            return;
        }
        if (cls != CtxClass::Receipt && n[ci] >= ctx_cap_of(cls)) cls = CtxClass::Receipt;  // past its class's cap
        const std::uint32_t bound = ctx_bound_of(cls);
        if (depth >= bound) return;
        if (cls == CtxClass::Receipt && own != OwnNeed::Template && n[0] >= ctx_cap_of(CtxClass::Receipt)) {
            st_.ctx_refused++;
            return;
        }
        CtxWant w;
        w.own = own;
        w.from = from;
        w.depth = depth;
        w.bound = bound;
        w.cls = cls;
        w.since_ms = now_ms();
        ctx_want_.emplace(id, std::move(w));
        st_.ctx_wanted++;
        if (const auto g = std::find(ctx_gave_up_ids_.begin(), ctx_gave_up_ids_.end(), id);
            by_object && g != ctx_gave_up_ids_.end()) {
            ctx_gave_up_ids_.erase(g);  // re-made by a DEFER after it gave up: a join pair waiting on it is tried again
            ctx_remade_.push_back(id);
        }
    }
    // Under cmtx_: a want that gave up, kept by id (at most the wants' bound, the oldest out first).
    void note_gave_up_locked(const Hash32& id) {
        if (std::find(ctx_gave_up_ids_.begin(), ctx_gave_up_ids_.end(), id) != ctx_gave_up_ids_.end()) return;
        ctx_gave_up_ids_.push_back(id);
        while (ctx_gave_up_ids_.size() > o_.ctx_want_max + 2 * std::size_t{o_.ctx_join_depth}) ctx_gave_up_ids_.pop_front();
    }
    bool ctx_resolved(const Hash32& id) const {
        std::lock_guard<std::mutex> lk(cmtx_);
        return std::find(ctx_done_.begin(), ctx_done_.end(), id) != ctx_done_.end();
    }
    // A block blob for a wanted id, from a peer or this node's own source (from 0): verified, its work judged, then
    // fed to the follower. True: resolved.
    bool offer_ctx(const Hash32& id, const std::vector<std::uint8_t>& blob, std::uint64_t from) {
        if (from != 0 && !ctx_.chain && !blob.empty()) {  // nothing to judge a peer's block against
            st_.ctx_unchecked++;
            return false;
        }
        {
            std::lock_guard<std::mutex> lk(cmtx_);
            const auto it = ctx_want_.find(id);
            if (it == ctx_want_.end() || it->second.have_proof) return false;
            if (blob.empty()) {
                if (from != 0) {
                    st_.ctx_unknown_rx++;
                    it->second.last_ask_ms = 0;  // "unknown here": the next peer is asked now
                }
                return false;
            }
        }
        rly::BlockCtx bc;
        std::string why;
        if (!rly::verify_block_ctx(id, blob, bc, &why)) {
            st_.ctx_bad++;
            log("relay: context " + hex_short(id) + " from peer " + std::to_string(from) + " REJECTED: " + why);
            if (from != 0) token(from, FrameToken::Strike);
            return false;
        }
        {
            std::lock_guard<std::mutex> lk(cmtx_);
            const auto it = ctx_want_.find(id);
            if (it == ctx_want_.end()) return false;
            it->second.have_proof = true;
            it->second.proof = bc;
            it->second.blob = blob;
            it->second.proof_from = from;
            std::size_t held = 0;
            for (const auto& kv : ctx_want_) held += kv.second.blob.size();
            if (held > ctx_want_bytes_peak_) ctx_want_bytes_peak_ = held;
        }
        return judge_ctx(id);
    }
    // The work behind a held proof (the node's own chain index); usable: accepted; forged: its sender banned; not
    // judgeable now: kept (its parent wanted while within ctx_max_depth).
    bool judge_ctx(Hash32 id) {
        for (std::size_t guard = 0; guard < o_.ctx_want_max + 2 * std::size_t{o_.ctx_join_depth}; ++guard) {
            CtxWant w;
            {
                std::lock_guard<std::mutex> lk(cmtx_);
                const auto it = ctx_want_.find(id);
                if (it == ctx_want_.end() || !it->second.have_proof) return false;
                w = it->second;
            }
            rly::CtxPowVerdict v;
            if (ctx_.chain) {
                try {
                    v = rly::judge_block_ctx(
                            w.proof, ctx_.chain,
                            [this](const Hash32& b) -> std::optional<rly::CtxPowRec> {
                                std::lock_guard<std::mutex> lk(cmtx_);
                                const auto it = ctx_pow_.find(b);
                                if (it == ctx_pow_.end()) return std::nullopt;
                                return it->second;
                            },
                            w.bound, ctx_.rx, o_.ctx_block_cap);
                } catch (const RandomxFailure& e) {  // node-internal, a local alarm; the context is judged again later
                    if (not_keyed_seed(e)) st_.rx_not_keyed++;
                    else rx_alarm("context " + hex_short(id), e.what());
                    return false;
                }
            } else {
                v.kind = rly::CtxPow::Indexed;  // this node's own source, with no index wired
            }
            if (v.kind == rly::CtxPow::Forged) {
                st_.ctx_forged++;
                {
                    std::lock_guard<std::mutex> lk(cmtx_);
                    ctx_want_.erase(id);
                }
                log("relay: context " + hex_short(id) + " FORGED (" + v.why + ")");
                if (w.proof_from != 0) ban(w.proof_from, "context " + hex_short(id) + " FORGED (" + v.why + ")");
                return false;
            }
            if (v.kind == rly::CtxPow::OverCap) {  // P-13: dropped before hashing; no token; another peer may serve it
                st_.ctx_over_cap++;
                {
                    std::lock_guard<std::mutex> lk(cmtx_);
                    const auto it = ctx_want_.find(id);
                    if (it != ctx_want_.end()) {
                        it->second.have_proof = false;
                        it->second.proof = rly::BlockCtx{};
                        it->second.blob.clear();
                        it->second.last_ask_ms = 0;
                    }
                }
                log("relay: context " + hex_short(id) + " DROPPED (" + v.why + ")");
                return false;
            }
            if (v.kind == rly::CtxPow::Defer) {
                bool first = false;
                {
                    std::lock_guard<std::mutex> lk(cmtx_);
                    const auto it = ctx_want_.find(id);
                    if (it != ctx_want_.end() && !it->second.defer_noted) {
                        it->second.defer_noted = true;
                        first = true;
                    }
                }
                if (first) st_.ctx_deferred++;
                const bool parent_known = ctx_.chain && ctx_.chain.verified(w.proof.parent);
                bool parent_pow = false;
                {
                    std::lock_guard<std::mutex> lk(cmtx_);
                    parent_pow = ctx_pow_.count(w.proof.parent) != 0;
                }
                if (!parent_known && !parent_pow && w.depth + 1 < w.bound)
                    want_ctx(w.proof.parent, w.proof_from != 0 ? w.proof_from : w.from, w.depth + 1, w.cls, w.own);
                return false;
            }
            if (v.kind == rly::CtxPow::Accept) {
                std::lock_guard<std::mutex> lk(cmtx_);
                if (ctx_pow_.emplace(id, rly::CtxPowRec{w.proof.parent, v.step}).second) {
                    ctx_pow_order_.push_back(id);
                    while (ctx_pow_order_.size() > kCtxPowKeep) {
                        ctx_pow_.erase(ctx_pow_order_.front());
                        ctx_pow_order_.pop_front();
                    }
                }
            }
            if (ctx_.accept) {
                const NodeGuard g(*this);
                ctx_.accept(w.proof, w.blob);
            }
            st_.ctx_resolved++;
            Hash32 child{};
            bool has_child = false;
            {
                std::lock_guard<std::mutex> lk(cmtx_);
                ctx_want_.erase(id);
                ctx_done_.push_back(id);
                while (ctx_done_.size() > o_.ctx_want_max + 2 * std::size_t{o_.ctx_join_depth}) ctx_done_.pop_front();
                for (const auto& [cid, cw] : ctx_want_)
                    if (cw.have_proof && cw.proof.parent == id) {
                        child = cid;
                        has_child = true;
                        break;
                    }
            }
            ccv_.notify_all();
            rerun_ready_ctx(id);  // the frames parked on this id's inputs, those held now
            if (!has_child) return true;
            id = child;
        }
        return false;
    }
    // Maintenance: the Monero block that the node's own work lacks, one at a time: the one its template waits for
    // (PathbNode::template_lacks: the parent of its best tip, or a block that tip's window reads), else the one of the
    // oldest pending receipt that its lists leave out (PathbNode::list_lacks). It is wanted as a parked receipt's is
    // (P-06): the own source first, then the linked peers in turn, one ask at a time, at the pace and within the rounds of
    // every want (drive_ctx); no peer sends it unasked, for no frame waits for it. The template's goes past the cap of the
    // receipts' wants, the receipt's stays within it. With the block the next list takes the receipt, and the template is
    // made again when the node's own Monero chain is as high as the block; below it the block's weights are missing still,
    // and no peer gives those. The want ends with the need: the block is held, the template is another one's, the receipt
    // is pending no more. One that gave up, or whose block came and did not stay, is made again P-53 after its end, for as
    // long as the need lasts. Nothing of this is stored: a restart finds the template's need again.
    void drive_own_want() {
        std::optional<Hash32> id;
        OwnNeed need = OwnNeed::Template;
        {
            const NodeGuard g(*this);
            id = node_->template_lacks();
            if (!id) {
                need = OwnNeed::List;
                id = node_->list_lacks();
            }
        }
        const std::uint64_t now = now_ms();
        {
            std::lock_guard<std::mutex> lk(cmtx_);
            for (auto it = ctx_want_.begin(); it != ctx_want_.end();) {
                if (it->second.own != OwnNeed::None && own_want_ != id) {
                    it = ctx_want_.erase(it);
                    continue;
                }
                if (it->second.own != OwnNeed::None) it->second.own = need;
                ++it;
            }
            own_want_ = id;
            if (!id) return;
            const bool wanted = ctx_want_.count(*id) != 0;
            const std::pair<Hash32, OwnNeed> last{*id, need};
            if (!wanted && last == own_last_ && now < own_seen_ms_ + abandon_s_ * 1000) return;
            own_last_ = last;
            own_seen_ms_ = now;
            if (wanted) return;
        }
        want_ctx(*id, 0, 0, CtxClass::Receipt, need);
    }
    // Maintenance: own source first, then the sender, then every other ready peer, each once per round (bounded
    // rounds); a kept proof judged again at the ask pace.
    void drive_ctx() {
        const std::vector<std::uint64_t> ready = ready_peers();
        std::map<std::uint64_t, std::vector<Hash32>> ask;
        std::vector<Hash32> retry, local;
        {
            std::lock_guard<std::mutex> lk(cmtx_);
            const std::uint64_t now = now_ms();  // read under cmtx_, as a want's stamps: no stamp is later
            for (auto it = ctx_local_ms_.begin(); it != ctx_local_ms_.end();)  // the looks older than the pace leave
                it = now - it->second >= kCtxLocalMs ? ctx_local_ms_.erase(it) : std::next(it);
            for (auto it = ctx_want_.begin(); it != ctx_want_.end();) {
                CtxWant& w = it->second;
                if (now - w.since_ms > kCtxTtlMs) {
                    st_.ctx_gave_up++;
                    note_gave_up_locked(it->first);
                    it = ctx_want_.erase(it);
                    continue;
                }
                if (w.have_proof) {
                    if (now - w.last_ask_ms >= o_.ctx_retry_ms) {
                        w.last_ask_ms = now;
                        retry.push_back(it->first);
                    }
                    ++it;
                    continue;
                }
                if (ctx_.block_blob) {  // the own source at most once per kCtxLocalMs per id, across wants
                    const auto [lm, fresh] = ctx_local_ms_.emplace(it->first, now);
                    if (fresh || now - lm->second >= kCtxLocalMs) {
                        lm->second = now;
                        local.push_back(it->first);
                    }
                }
                if (w.last_ask_ms != 0 && now - w.last_ask_ms < o_.ctx_retry_ms) {
                    ++it;
                    continue;
                }
                if (!ctx_.chain) {  // nothing to check a peer's block against: own sources only
                    ++it;
                    continue;
                }
                std::uint64_t pick = 0;
                if (w.from != 0 && w.asked.count(w.from) == 0 && std::find(ready.begin(), ready.end(), w.from) != ready.end())
                    pick = w.from;
                for (std::uint64_t q : ready)
                    if (pick == 0 && w.asked.count(q) == 0) pick = q;
                if (pick == 0) {
                    if (!ready.empty() && !w.asked.empty()) {
                        w.asked.clear();
                        ++w.rounds;
                        w.last_ask_ms = now;
                    }
                    if (w.rounds >= o_.ctx_max_rounds) {
                        st_.ctx_gave_up++;
                        note_gave_up_locked(it->first);
                        it = ctx_want_.erase(it);
                        continue;
                    }
                    ++it;
                    continue;
                }
                std::vector<Hash32>& v = ask[pick];
                if (v.size() >= rly::kCtxMaxIds) {
                    ++it;
                    continue;
                }
                v.push_back(it->first);
                w.asked.insert(pick);
                w.last_ask_ms = now;
                ++it;
            }
        }
        for (const Hash32& id : local) {
            std::vector<std::uint8_t> blob;
            if (ctx_.block_blob(id, blob) && !blob.empty()) (void)offer_ctx(id, blob, 0);
        }
        for (const auto& [p, ids] : ask) {
            const std::vector<std::uint8_t> f = rly::encode_getctx(chain_id_, ids);
            if (!f.empty() && send_link(p, f)) st_.ctx_asked += ids.size();
        }
        for (const Hash32& id : retry) (void)judge_ctx(id);
    }
    // PathbNodeIo::fetch_context (a join attempt's Monero context): the block from this node's own source or any
    // peer within timeout_s.
    bool fetch_context(const Hash32& id, std::uint64_t timeout_s) {
        const JoinRelease rel(*this);
        const std::uint64_t deadline = now_ms() + timeout_s * 1000;
        if (ctx_.block_blob) {
            std::vector<std::uint8_t> blob;
            want_ctx(id, 0, 0, CtxClass::Join);
            if (ctx_.block_blob(id, blob) && !blob.empty() && offer_ctx(id, blob, 0)) return true;
        }
        want_ctx(id, 0, 0, CtxClass::Join);
        drive_ctx();
        if (!o_.threads) {
            while (!ctx_resolved(id) && now_ms() < deadline && drive_ && drive_()) {
            }
            return ctx_resolved(id);
        }
        std::unique_lock<std::mutex> lk(ccv_m_);
        while (running_ && now_ms() < deadline) {
            if (ctx_resolved(id)) return true;
            ccv_.wait_for(lk, std::chrono::milliseconds(std::min<std::uint64_t>(deadline - now_ms(), o_.ctx_retry_ms)));
            lk.unlock();
            drive_ctx();
            lk.lock();
        }
        return ctx_resolved(id);
    }

    // ---- members ----
    struct NetDrop {
        std::uint64_t peer = 0;
        std::uint64_t src = 0;
        bool ban = false;
    };

    PathbRelayOptions o_;
    RelayLinks& links_;
    RelayClock clock_;
    LogFn log_;
    LogFn on_long_hold_;  // set_on_long_hold, before start()
    PathbNode* node_ = nullptr;
    PathbCtxSource ctx_;
    std::function<bool()> drive_;
    std::uint64_t nonce_ = 0;
    std::set<std::string> self_keys_;
    PathbRelayStats st_;
    RelayBudget budget_;

    // the node's values (attach)
    std::uint32_t chain_id_ = 0;
    LaneParams p_ = kRuledLaneParams;
    RelayBuffers buffers_{};
    std::uint64_t headers_frame_ = 0;
    std::uint64_t bucket_frame_ = 0;
    std::uint64_t abandon_s_ = kAbandonTimeoutDefault;
    std::uint16_t header_max_ = 1;

    RelayNodeLock lock_;  // the node lock
    std::function<void()> on_best_moved_;  // set_on_best_moved, before start()
    // owned by the node lock
    Hash32 best_told_{};  // the best tip on_best_moved_ was called for last
    std::uint64_t mark_told_ = 0;               // ... and the work mark then
    bool gate_shut_told_ = false;               // the template gate as the last hold left it
    std::atomic<std::uint64_t> gate_opens_{0};  // gate_opens (read without the lock)
    std::map<Missing, std::set<Hash32>> parked_by_cause_;
    std::map<std::pair<Missing, Hash32>, CtxParked> parked_ctx_;  // Monero-input DEFERs by (cause, id)
    // for the status line (waits): the keys of parked_ctx_ made since start, by cause; the inputs that pairs of the join
    // queue wait for, with the time each wait began, and those waits since start
    std::map<Missing, std::uint64_t> ctx_keys_begun_;
    std::map<std::pair<Missing, Hash32>, std::uint64_t> pair_since_;
    std::uint64_t pair_waits_begun_ = 0;
    // for the owner's lines on the links (say_links_locked), under cumtx_
    std::vector<std::string> link_lines_;
    std::string split_said_;           // the state of the split that the log was told last (empty: none)
    std::uint64_t split_peer_ = 0;     // ... its peer
    std::uint64_t split_taken_ = 0;    // ... the chains that the joiner had taken over by then
    std::uint64_t swept_frames_record_ = 0;
    std::uint64_t index_adds_ = 0;  // digests indexed since the last prune of the park index  // the best chain's H(L) at the last seal sweep of the parked frames
    std::map<Hash32, std::pair<std::uint64_t, Job>> parked_receipts_;  // DEFERred receipts by key: (seq, job and asks)
    Lines<ParkTurn> receipt_lines_;  // ... those the peers gave, by line (P-09); none that the node itself brought
    std::uint64_t parked_receipt_seq_ = 0;
    std::map<std::uint64_t, Hash32> receipt_due_;  // parked receipts whose cause resolved, by seq: run again with room
    std::vector<PathbNode::OwnEnd> own_ends_;      // own shares at their end, their note gone from the node (take_own_ends)
    std::set<Hash32> own_unjudged_;                // own shares in the park that the node could not judge, by key
    std::pair<Hash32, bool> own_unjudged_at_{};    // the best tip and can_judge_own as they were made due last
    std::uint64_t own_ask_turn_ = 0;               // own_ask_peer_locked: the requests with no record so far
    std::uint64_t swept_record_ = 0;               // the best chain's H(L) at the last seal sweep of the receipt park
    bool bucket_stalled_ = false;
    std::uint64_t bucket_wake_s_ = 0;  // when it ends by itself (bucket_fetch)
    // The want for the template's sealed bins (drive_bin_want).
    struct BinsWant {
        Hash32 at{};                       // the carrier they are asked at
        std::uint64_t lo = 0, hi = 0;      // the run asked for: hi is the newest bin missing
        std::uint64_t asked_ms = 0;        // the last ask of it
        std::vector<std::uint64_t> asked;  // the peers it was asked of, in their order
    };
    std::optional<BinsWant> bins_want_;
    std::uint64_t bins_run_ = 1;             // the length of the next run
    std::vector<std::uint64_t> bins_order_;  // the peers in the order they are asked
    bool bins_whole_ = false;                // the want ended and the serve loop was not told yet
    struct OldWant {                         // for the two lines about it
        const BinStore* store = nullptr;
        std::size_t held = 0;       // the old bins held at its beginning
        std::uint64_t since_s = 0;
    };
    std::optional<OldWant> old_want_;
    std::uint64_t old_served_ = 0;               // sealed bins given to peers since the last line about it
    std::optional<std::uint64_t> served_said_s_;  // when that was
    bool reask_due_ = false;

    std::mutex rmtx_;  // re-offer cursors
    std::map<std::uint64_t, std::set<Offer>> reoffer_;  // by peer: the receipts to offer, in their order
    std::map<std::uint64_t, std::uint64_t> reoffer_t0_;  // a re-offer's start (ms), by peer
    std::set<std::uint64_t> pumping_;  // the peers whose re-offer a thread is pumping
    std::atomic<std::uint64_t> rx_ok_{0};    // RandomX hashes computed (node and context)
    std::atomic<std::uint64_t> rx_mark_{0};  // rx_ok_ at the last RandomX failure
    std::atomic<bool> rx_failing_{false};    // a RandomX failure since the last hash computed
    mutable std::mutex emtx_;  // events
    std::condition_variable ecv_;
    std::condition_variable fcv_;      // a reader waiting for its peer's event in flight
    std::set<std::uint64_t> inflight_;  // peers with a posted event in flight (emtx_)
    std::multiset<std::uint64_t> waiting_;  // the links whose reader waits for that (emtx_; ReaderWaits)
    std::deque<std::function<void()>> events_;

    mutable std::mutex vmtx_;  // verify queues, parked list, the budget, the strikes
    std::condition_variable vcv_;
    TurnCount job_turns_;
    JobLines carrier_q_{job_turns_}, receipt_q_{job_turns_};  // the peers' verify queue, each kind up to verify_queue_max
    JobLines parked_{job_turns_};    // the peers' jobs that wait for a token or for RandomX, up to parked_max
    std::deque<Job> own_q_;      // the node's own work to run again (run_own): no cap, never dropped
    std::deque<Job> own_retry_;  // ... after a RandomX failure, each at its time
    std::deque<Job> own_run_;    // ... taken from own_q_ and not settled yet, a copy each: one a verify worker
    bool own_turn_ = false;      // the verify workers take the peers' jobs and own_q_'s in turn
    bool carrier_turn_ = false;  // ... and of the peers' the last one taken was a carrier
    struct SeedHeld {
        std::uint64_t seq = 0;
        Job job;
    };
    struct SeedTurn {
        std::uint64_t seq = 0;
        Hash32 seed{};
        std::int64_t turn = 0;  // a receipt's (Job::turn); 0: a carrier
    };
    std::map<Hash32, std::deque<SeedHeld>> seed_held_;           // under vmtx_
    std::map<std::uint64_t, std::deque<SeedTurn>> seed_src_;     // per source, as they came here
    std::size_t seed_held_n_ = 0;
    std::uint64_t seed_seq_ = 0;
    std::function<bool(const Hash32&)> seed_resident_;
    std::set<Hash32> key_failed_;  // the seeds whose keying failed since the last tip event that counts (vmtx_)
    std::optional<std::uint64_t> seed_counted_ms_;  // when an event last counted a failed keying (vmtx_)
    std::mutex nkmtx_;                                     // fold_wait_, join_wait_seed_ (a leaf lock)
    std::map<std::uint64_t, Hash32> fold_wait_;            // a catch-up comparison stopped on a seed not keyed
    std::optional<Hash32> join_wait_seed_;                 // a join attempt ended on a seed not keyed
    std::atomic<std::size_t> vbusy_{0};        // verify jobs taken from their queue and still running (taken under vmtx_)
    std::atomic<std::int64_t> rx_events_{0};   // received frames whose owner event has not run, and pages_ (E-193)
    std::deque<HeaderPage> pages_;             // header pages not judged yet, the first at work (the owner's alone)
    std::atomic<std::uint64_t> ahead_ms_{0};   // own_ms: the pages' hashes made while the node lock was free
    std::atomic<bool> caught_due_{false};      // every HELLO catch-up ended; K_CAUGHT waits for the drain (E-193)
    std::atomic<bool> defer_ends_{false};      // test_defer_ends
    std::atomic<bool> kept_due_{false};        // a kept join attempt or an adoption; K_CAUGHT waits for the drain
    ::c2pool::xmr::CarrierDosBudget dos_;
    std::map<std::uint64_t, std::uint64_t> strikes_by_peer_;
    std::map<std::uint64_t, ValidBucket> valid_;  // P-15 (vmtx_)
    ClaimAlarmBudget claim_budget_{kRuledLaneParams};  // P-50 (vmtx_)
    double valid_rate_ = 0;
    double valid_cap_ = 0;
    double solicited_ = 0;          // P-21 credits
    std::uint64_t solicited_ms_ = 0;

    mutable std::mutex pmtx_;  // peers
    std::map<std::uint64_t, PeerSt> peers_;
    std::set<std::uint64_t> up_done_;
    std::condition_variable upcv_;
    std::map<std::string, std::uint64_t> addr_nonce_;

    mutable std::mutex tmtx_;  // dial targets, deferred drops
    std::vector<Target> targets_;
    std::map<std::string, Listed> listed_;    // the owner's list and the bootstrap list, by address (tmtx_)
    std::atomic<bool> dial_listed_{false};    // a comparison began: the listed addresses not tried yet are dialled
    std::vector<NetDrop> to_drop_;

    mutable std::mutex kmtx_;  // tickets
    std::condition_variable kcv_;
    std::map<std::uint64_t, Ticket> tickets_;
    std::uint64_t took_ms_ = 0;    // the time of the last ticket's server (ticket_collect; the join worker's)
    bool join_unfetched_ = false;  // the attempt's last fetch of a block did not bring it (bind_io; the join worker's)
    std::map<std::uint64_t, std::deque<HdrWait>> hdr_fifo_;
    std::map<std::uint64_t, std::uint64_t> hdr_arrived_;  // replies to node requests arrived, not handled yet (kmtx_)
    std::map<std::uint64_t, std::deque<PathbNode::Arrival>> hdr_at_;  // ... their arrivals in link order (kmtx_)
    AskedRecord asked_{2 * waiting_cap_default()};  // the node's own asks, per peer (kmtx_); attach: 2 x the deferred cap
    RelayRecord relay_asked_{kAskedMax};  // the relay's own asks, per peer, each with its kind (kmtx_)
    RelayTurns turns_{waiting_cap_default()};  // ... and what parked objects wait for after them (kmtx_)
    FrameMeter meter_;                    // the frame meter (its own lock)
    std::function<void(std::uint64_t)> test_up_mid_;  // KATs only (manual mode): see on_peer_up
    bool test_turns_ = true;                          // KATs only: see set_test_turns
    std::uint64_t next_ticket_ = 0;
    JoinPort port_;

    mutable std::mutex cumtx_;  // catch-up and t's branch headers waiting for a free request (under the node lock)
    std::map<std::uint64_t, Catchup> catchup_;
    std::map<std::uint64_t, Hash32> handed_over_;  // catch-ups handed to the joiner: peer -> its HELLO tip (cumtx_)
    std::map<std::uint64_t, std::uint64_t> last_ask_ms_;  // the catch-up's last header ask, by connected peer (cumtx_)
    std::map<std::uint64_t, std::deque<HdrWant>> header_wants_;  // peer -> its waiting header requests, oldest first
    std::map<std::uint64_t, std::vector<HdrOnCtx>> headers_on_ctx_;  // deferred on a P_r: peer -> per (owner, from, stop)
    std::map<std::uint64_t, HdrSent> hdr_sent_;  // the tip request in flight per peer and its objects (cumtx_)

    mutable std::mutex omtx_;                          // the omission log
    std::map<std::uint64_t, std::uint64_t> omissions_;  // link id -> receipts omitted (at most the links up)
    std::uint64_t omitted_total_ = 0;
    std::map<std::uint64_t, Given> given_;  // link id -> what it was given again
    VerdictCounts verdicts_{};  // [row][verdict]
    mutable std::mutex cmtx_;  // contexts
    std::map<Hash32, CtxWant> ctx_want_;
    std::map<Hash32, std::uint64_t> ctx_local_ms_;  // the last own-source look per id (kept for kCtxLocalMs)
    std::deque<Hash32> ctx_gave_up_ids_;            // ids whose want gave up (the wants' bound)
    std::vector<Hash32> ctx_remade_;                // ... wanted again since (the join pairs on them released)
    std::optional<Hash32> own_want_;                // the block the node's own work lacks (drive_own_want)
    std::pair<Hash32, OwnNeed> own_last_{};         // ... the last one and its need, and when its want was last held
    std::uint64_t own_seen_ms_ = 0;
    std::size_t ctx_want_bytes_peak_ = 0;  // the most blob bytes ctx_want_ held at once
    std::deque<Hash32> ctx_done_;
    std::map<Hash32, rly::CtxPowRec> ctx_pow_;
    std::deque<Hash32> ctx_pow_order_;
    std::mutex ccv_m_;
    std::condition_variable ccv_;

    std::mutex jmtx_;  // the join worker
    std::condition_variable jcv_;
    bool join_due_ = false;
    std::atomic<std::uint64_t> join_not_before_ms_{0};

    std::mutex mmtx_;  // the maintenance thread
    std::condition_variable mcv_;
    bool maint_wake_ = false;
    std::mutex lmtx_;  // the sign-of-life thread: its wait alone
    std::condition_variable lcv_;

    rly::PeerBook book_;
    std::string dial_host_;  // the address being dialed (the maintenance thread)
    std::uint16_t dial_port_ = 0;
    std::uint64_t disc_tick_ms_ = 0;
    std::uint64_t disc_slow_ms_ = 0;
    std::uint64_t disc_saved_ms_ = 0;
    std::uint64_t live_tick_ms_ = 0;  // the last pass of the signs of life (its thread; manual mode: the tick)
    std::uint64_t upkeep_ms_ = 0;     // the last tick (the maintenance thread)
    std::atomic<std::uint64_t> ping_nonce_{0};
    std::atomic<bool> dialing_{true};
    std::atomic<bool> partitioned_{false};
    std::atomic<std::uint64_t> partition_until_ms_{0};

    std::atomic<bool> running_{false};
    std::thread owner_;
    std::vector<std::thread> verify_;
    std::thread join_;
    std::thread maint_;
    std::thread live_;

    static inline thread_local const PathbRelayNode* t_node_held = nullptr;  // the relay whose node lock this thread holds
    static inline thread_local const PathbRelayNode* t_join_relay = nullptr;     // the join worker's relay
    static inline thread_local const PathbRelayNode* t_dialing_relay = nullptr;  // the relay dialing on this thread
};

}  // namespace c2pool::xmr::pathb
