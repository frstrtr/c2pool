// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Process-wide p2p wire observability — OBSERVE ONLY.
//
// WHY THIS EXISTS
// ---------------
// Before this file, not one of the 13 canonical p2pool pool-protocol message
// types emitted anything at any verbosity: no log line, no counter, no JSON
// field. "Is `remember_tx` actually moving on the wire?" could only be answered
// by reading the source and hoping. A live investigation grepped the logs for a
// message name, got zero hits, and concluded the feature was unimplemented —
// when in fact it was fully wired and running. A log-grep of zero is not
// evidence when nothing ever logs.
//
// So: one cheap relaxed atomic per (message type x direction), incremented at
// the two choke points every pool message must pass through
//   * inbound  — pool::NodeBridge::handle()   (src/pool/node.hpp)
//   * outbound — pool::Peer::write()          (src/pool/peer.hpp)
// plus a handful of gauges the coin lane publishes (known-tx pool size, last
// have_tx advert size, sharechain embedded-timestamp health), read back through
// the read-only /p2p_stats endpoint.
//
// Instrumenting the two shared choke points is deliberate: it means NO per-coin
// protocol file has to be touched, and every coin lane (btc/ltc/dgb/bch/dash/
// doge/nmc) gets the counters from the same code.
//
// CONSENSUS SAFETY: nothing here is read by share validation, minting, payout,
// coinbase construction or peer behaviour. Every member is a counter or a
// display gauge; nothing in this header can change a byte that goes on the wire.
//
// COST: one relaxed fetch_add per message, plus a length-first string_view
// compare against at most 15 short literals. Messages arrive at single-digit
// per-second rates per peer; this is not measurable.

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

namespace core::obs
{

// The canonical p2pool pool-protocol message set. `verack` and `pong` are NOT
// part of the p2pool pool protocol (they belong to the coin-daemon p2p layer);
// they are carried here so the endpoint answers "is this type on the wire?" for
// the full operator-facing list rather than silently omitting two names. They
// read 0 on a healthy pool node — that zero is the answer, not a gap.
enum class P2PMessage : std::size_t
{
    version = 0,
    verack,
    ping,
    pong,
    addrme,
    addrs,
    getaddrs,
    shares,
    sharereq,
    sharereply,
    have_tx,
    losing_tx,
    remember_tx,
    forget_tx,
    bestblock,
    tx_inject,   // #157 M2: miner/user tx-injection over the sharechain p2p
    alert,       // D-MINER.7: miner-offline alert relay (dash, non-consensus)
    alertack,    // D-MINER.7: signed relay ack for an alert
    unknown,     // catch-all bucket; MUST stay last
    COUNT
};

inline constexpr std::size_t P2P_MESSAGE_COUNT = static_cast<std::size_t>(P2PMessage::COUNT);

inline constexpr std::array<std::string_view, P2P_MESSAGE_COUNT> P2P_MESSAGE_NAMES = {
    "version", "verack", "ping", "pong", "addrme", "addrs", "getaddrs",
    "shares", "sharereq", "sharereply",
    "have_tx", "losing_tx", "remember_tx", "forget_tx", "bestblock",
    "tx_inject",
    "alert", "alertack",
    "unknown"
};

inline constexpr std::string_view p2p_message_name(P2PMessage m)
{
    auto i = static_cast<std::size_t>(m);
    return i < P2P_MESSAGE_COUNT ? P2P_MESSAGE_NAMES[i] : P2P_MESSAGE_NAMES[P2P_MESSAGE_COUNT - 1];
}

// Wire command fields are fixed-width and NUL-padded; RawMessage::m_command
// still carries that padding until MessageHandler::parse() strips it, and the
// inbound counter runs BEFORE parse. Trim here so "ping\0\0\0\0" matches "ping".
inline constexpr std::string_view trim_command(std::string_view cmd)
{
    const auto z = cmd.find('\0');
    return z == std::string_view::npos ? cmd : cmd.substr(0, z);
}

inline constexpr P2PMessage p2p_message_from_command(std::string_view cmd)
{
    const auto trimmed = trim_command(cmd);
    // string_view::operator== compares size first, so this is 15 cheap
    // length checks and at most one memcmp.
    for (std::size_t i = 0; i + 1 < P2P_MESSAGE_COUNT; ++i)
        if (trimmed == P2P_MESSAGE_NAMES[i])
            return static_cast<P2PMessage>(i);
    return P2PMessage::unknown;
}

// ── sharechain embedded-timestamp health (pure, KAT-able) ────────────────────
//
// Upstream p2pool clips every share's EMBEDDED timestamp into
//   [prev.timestamp + 1, prev.timestamp + 2*SHARE_PERIOD - 1]
// (p2pool data.py:239-242). When the real share cadence is faster than that
// upper bound the embedded clock SATURATES: consecutive embedded deltas all sit
// exactly on the bound, the embedded chain clock falls further and further
// behind wall-clock, and the difficulty retarget — which reads embedded
// timestamps, not wall-clock — goes blind to actual hashrate.
//
// Under saturation the aggregate gauges LIE: pool_hash_rate and min_difficulty
// are computed from that same saturated embedded history, so they report the
// decaying floor rather than the pool. The two honest early-warning signals are
// (a) tip lag against wall-clock and (b) the fraction of recent embedded deltas
// pinned to the clip bound — which is what this computes.
struct TimestampSaturation
{
    std::uint32_t samples{0};     // number of consecutive-share deltas examined
    std::uint32_t saturated{0};   // deltas exactly equal to the clip upper bound
    double fraction{0.0};         // saturated / samples (0 when samples == 0)
};

/// @param ts_newest_first embedded share timestamps walked tip-first along
///        prev_hash (index 0 = chain tip, index i+1 = parent of index i).
/// @param clip_upper_bound 2*SHARE_PERIOD - 1 for the coin (39 s on DASH).
/// N timestamps yield N-1 deltas. A delta is "saturated" when it equals the
/// bound exactly. Out-of-order pairs (child older than parent — only reachable
/// on a malformed/forked walk) count as a sample but never as saturated, so a
/// corrupt walk can never manufacture a false all-clear OR a false alarm.
inline TimestampSaturation compute_timestamp_saturation(
    const std::vector<std::uint32_t>& ts_newest_first,
    std::uint32_t clip_upper_bound)
{
    TimestampSaturation out;
    if (ts_newest_first.size() < 2 || clip_upper_bound == 0)
        return out;

    for (std::size_t i = 0; i + 1 < ts_newest_first.size(); ++i)
    {
        const std::uint32_t child  = ts_newest_first[i];
        const std::uint32_t parent = ts_newest_first[i + 1];
        ++out.samples;
        if (child >= parent && (child - parent) == clip_upper_bound)
            ++out.saturated;
    }
    if (out.samples > 0)
        out.fraction = static_cast<double>(out.saturated) / static_cast<double>(out.samples);
    return out;
}

/// Wall-clock now MINUS the tip's EMBEDDED timestamp, in seconds. Positive =
/// the embedded chain clock trails real time (6.81 HOURS was measured live on
/// DASH under saturation). Returns 0 when no tip timestamp is known.
inline std::int64_t compute_tip_lag_seconds(std::int64_t now_unix, std::uint32_t tip_embedded_timestamp)
{
    if (tip_embedded_timestamp == 0)
        return 0;
    return now_unix - static_cast<std::int64_t>(tip_embedded_timestamp);
}

// ── the counters themselves ──────────────────────────────────────────────────
struct P2PMessageStats
{
    // DELIVERABLE 1 — per-message-type, per-direction wire counters.
    std::array<std::atomic<std::uint64_t>, P2P_MESSAGE_COUNT> in{};
    std::array<std::atomic<std::uint64_t>, P2P_MESSAGE_COUNT> out{};

    // DELIVERABLE 2 — tx-pool visibility. Settles "is TXPOOL=0 on a peer
    // dashboard our pool being genuinely empty, or the advert being suppressed?"
    std::atomic<std::uint64_t> known_txs_size{0};
    // -1 = this coin lane has no m_known_txs_order recency deque (DASH does
    // not; btc/ltc/dgb do). Rendered as JSON null so an absent sidecar is never
    // confused with an empty one.
    std::atomic<std::int64_t>  known_txs_order_size{-1};
    std::atomic<std::uint64_t> last_have_tx_advert_size{0};
    std::atomic<std::uint64_t> last_losing_tx_advert_size{0};
    std::atomic<std::uint64_t> have_tx_adverts_sent{0};
    std::atomic<std::int64_t>  known_txs_updated_at{0};   // unix seconds, 0 = never

    // DELIVERABLE 3 — sharechain embedded-timestamp diagnostics.
    std::atomic<std::uint32_t> tip_embedded_timestamp{0};
    std::atomic<std::int64_t>  tip_lag_seconds{0};
    std::atomic<std::uint32_t> ts_delta_samples{0};
    std::atomic<std::uint32_t> ts_delta_saturated{0};
    std::atomic<std::uint32_t> ts_clip_upper_bound{0};    // 2*SHARE_PERIOD - 1
    std::atomic<std::int64_t>  sharechain_updated_at{0};  // unix seconds, 0 = never

    // DELIVERABLE 4 — inbound-share accounting (observe-only). -1 = this lane
    // does not publish it (rendered as JSON null). The two counters are
    // cumulative since start: share objects the sharechain adopted from peer
    // batches, and share objects freed because nothing adopted them. The
    // entries/bytes pairs are the wire bytes held for adopted shares not yet
    // verified (pending) and for verified ones (cache).
    std::atomic<std::int64_t>  ingest_shares_adopted{-1};
    std::atomic<std::int64_t>  ingest_shares_freed{-1};
    std::atomic<std::int64_t>  raw_share_pending_entries{-1};
    std::atomic<std::int64_t>  raw_share_pending_bytes{-1};
    std::atomic<std::int64_t>  raw_share_cache_entries{-1};
    std::atomic<std::int64_t>  raw_share_cache_bytes{-1};
    std::atomic<std::int64_t>  ingest_updated_at{0};      // unix seconds, 0 = never

    // Debug-gated per-message trace. OFF by default and never enabled by any
    // code path in-tree — an operator flips it deliberately. The counters, not
    // logs, are the hot-path mechanism.
    std::atomic<bool> trace_enabled{false};

    void count_in(std::string_view command) noexcept
    {
        in[static_cast<std::size_t>(p2p_message_from_command(command))]
            .fetch_add(1, std::memory_order_relaxed);
    }

    void count_out(std::string_view command) noexcept
    {
        out[static_cast<std::size_t>(p2p_message_from_command(command))]
            .fetch_add(1, std::memory_order_relaxed);
    }

    std::uint64_t get_in(P2PMessage m) const noexcept
    {
        return in[static_cast<std::size_t>(m)].load(std::memory_order_relaxed);
    }

    std::uint64_t get_out(P2PMessage m) const noexcept
    {
        return out[static_cast<std::size_t>(m)].load(std::memory_order_relaxed);
    }

    std::uint64_t total_in() const noexcept
    {
        std::uint64_t t = 0;
        for (const auto& c : in) t += c.load(std::memory_order_relaxed);
        return t;
    }

    std::uint64_t total_out() const noexcept
    {
        std::uint64_t t = 0;
        for (const auto& c : out) t += c.load(std::memory_order_relaxed);
        return t;
    }

    /// Test-only helper; never called by the node.
    void reset() noexcept
    {
        for (auto& c : in)  c.store(0, std::memory_order_relaxed);
        for (auto& c : out) c.store(0, std::memory_order_relaxed);
        known_txs_size.store(0, std::memory_order_relaxed);
        known_txs_order_size.store(-1, std::memory_order_relaxed);
        last_have_tx_advert_size.store(0, std::memory_order_relaxed);
        last_losing_tx_advert_size.store(0, std::memory_order_relaxed);
        have_tx_adverts_sent.store(0, std::memory_order_relaxed);
        known_txs_updated_at.store(0, std::memory_order_relaxed);
        tip_embedded_timestamp.store(0, std::memory_order_relaxed);
        tip_lag_seconds.store(0, std::memory_order_relaxed);
        ts_delta_samples.store(0, std::memory_order_relaxed);
        ts_delta_saturated.store(0, std::memory_order_relaxed);
        ts_clip_upper_bound.store(0, std::memory_order_relaxed);
        sharechain_updated_at.store(0, std::memory_order_relaxed);
    }
};

/// Process-wide instance. c2pool runs ONE pool node per process (the per-coin
/// binary invariant), so a process-global is exactly per-node scope and needs no
/// plumbing through the node -> web-server seam.
inline P2PMessageStats& p2p_stats()
{
    static P2PMessageStats stats;
    return stats;
}

// ── #157 tx-inject status — read-only observability ──────────────────────────
//
// Process-global snapshot of the DASH miner/user tx-injection lane
// (--embedded-tx-inject, default OFF), published by the ARMED
// dash::coin::NodeCoinState (main_dash's standalone instance) and read by the
// loopback-only /api/tx-inject-status endpoint. Same one-node-per-process
// rationale as p2p_stats(): a process-global is exactly per-node scope, so no
// node -> web-server plumbing is needed.
//
// REWARD-SAFE / read-only: every member is a plain flag/counter. Nothing here
// changes what lands in a block, arms a flag, or writes config — it only
// MIRRORS state the node already owns so a panel can DISPLAY it.
// `updated_at == 0` means the lane has never published (flag-OFF build, or a
// coin with no injection lane) — the endpoint reports "wired": false.
//
// The M3 (#1606) rate-limiter / sandbox counters ARE now published here (Slice 2,
// #157): the node's submit_inject gate stores the per-scope refusal tallies and
// window/cap state below, and the endpoint renders them as the `rate_limit` /
// `sandbox` objects. They stay a pure MIRROR — plain relaxed-atomic counters the
// node already owns; nothing here changes a gate decision or the accept-set.
// While the lane has never published (updated_at == 0) the endpoint still renders
// both objects null (dormant), never 0-as-"unknown".
struct InjectStatus
{
    std::atomic<bool>          enabled{false};        // --embedded-tx-inject armed?
    std::atomic<std::uint64_t> pool_entries{0};       // inflight tracked injects
    std::atomic<std::uint64_t> pool_bytes{0};         // cumulative tracked bytes
    std::atomic<std::uint64_t> max_entries{0};        // TxInjectPool entry cap (0 = unpublished)
    std::atomic<std::uint64_t> max_total_bytes{0};    // TxInjectPool cumulative byte cap
    std::atomic<std::uint64_t> max_tx_bytes{0};       // per-tx size cap
    std::atomic<std::int64_t>  updated_at{0};         // unix seconds, 0 = never published

    // ── #157 M3 rate limiter (node-wide count + byte window, split Local/Peers) ─
    // Cumulative refusal tallies, incremented on the submit_inject rate-limit
    // branch by SCOPE (which budget) + VERDICT (count vs bytes). A refused
    // attempt mutates nothing else, so a tally is the only trace it leaves.
    // These tallies are cumulative for the process lifetime and are not reset
    // on disarm/re-arm.
    std::atomic<std::uint64_t> rl_local_count_refused{0};   // Local budget, count cap tripped
    std::atomic<std::uint64_t> rl_local_bytes_refused{0};   // Local budget, byte cap tripped
    std::atomic<std::uint64_t> rl_peer_count_refused{0};    // Peer budget, count cap tripped
    std::atomic<std::uint64_t> rl_peer_bytes_refused{0};    // Peer budget, byte cap tripped
    // Occupancy as of updated_at (mirror is refreshed on arm/accept/reconcile,
    // not on every refusal or on wall-clock aging) — not a live read of the window.
    std::atomic<std::uint64_t> rl_local_in_window{0};       // Local injects in the window
    std::atomic<std::uint64_t> rl_peer_in_window{0};        // Peer injects in the window
    std::atomic<std::uint64_t> rl_local_bytes_in_window{0}; // Local bytes in the window
    std::atomic<std::uint64_t> rl_peer_bytes_in_window{0};  // Peer bytes in the window
    // Caps (constants, published so a panel need not hard-code them).
    std::atomic<std::uint64_t> rl_max_per_window{0};        // kMaxInjectsPerWindow (0 = unpublished)
    std::atomic<std::uint64_t> rl_max_bytes_per_window{0};  // kMaxBytesPerWindow
    std::atomic<std::uint64_t> rl_window_sec{0};            // kWindowSeconds

    // ── #157 M3 sandbox (bounded-work script-verify guard) ──────────────────────
    // Cumulative refusal tallies, incremented on the submit_inject sandbox branch
    // by VERDICT (which bound tripped). `sb_refused_total` sums the by-cause tallies.
    std::atomic<std::uint64_t> sb_refused_total{0};          // any sandbox refusal
    std::atomic<std::uint64_t> sb_refused_inputs{0};         // TooManyInputs
    std::atomic<std::uint64_t> sb_refused_outputs{0};        // TooManyOutputs
    std::atomic<std::uint64_t> sb_refused_scriptsig{0};      // ScriptSigTooLarge
    std::atomic<std::uint64_t> sb_refused_total_scriptsig{0};// TotalScriptSigTooLarge
    std::atomic<std::uint64_t> sb_refused_sigops{0};         // TooManySigOps
    // Caps (constants).
    std::atomic<std::uint64_t> sb_max_inputs{0};            // kMaxInputs (0 = unpublished)
    std::atomic<std::uint64_t> sb_max_outputs{0};           // kMaxOutputs
    std::atomic<std::uint64_t> sb_max_scriptsig{0};         // kMaxScriptSigBytes
    std::atomic<std::uint64_t> sb_max_total_scriptsig{0};   // kMaxTotalScriptSigBytes
    std::atomic<std::uint64_t> sb_max_sigops{0};            // kMaxLegacySigOps
};

/// Process-wide instance. Same rationale as p2p_stats() above.
inline InjectStatus& inject_status()
{
    static InjectStatus s;
    return s;
}

} // namespace core::obs
