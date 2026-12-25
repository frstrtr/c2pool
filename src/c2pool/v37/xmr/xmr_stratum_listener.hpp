// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ===========================================================================
// src/c2pool/v37/xmr/xmr_stratum_listener.hpp   (Track A2 / X9 O-2 — wire 1)
//
// STRATUM LISTENER — the host / TCP layer that the X5 stratum front-end
// (impl/xmr/stratum/xmr_stratum.hpp, PR #1507) deliberately left to the host:
// it BINDS the XMR stratum port, ACCEPTS RandomX miners (xmrig), newline-frames
// and tokenises their CryptoNote/xmrig JSON dialect, and DRIVES the merged
// XmrStratumServer (login / job / submit). It IS the server's ITransport seam.
//
// What it owns:
//   * one POSIX poll() event loop on ONE background thread ("the listener
//     thread"): listen fd + a self-pipe wake fd + every client fd;
//   * one XmrStratumSession per connection (its newest 4 jobs, and older ones while the template source holds them);
//   * the XmrStratumServer itself, constructed over the three X5 seams the
//     assembler passes in (ITemplateSource / IPowVerifier / IShareSink) and
//     over `*this` as the transport;
//   * per-client read/write buffers (non-blocking sockets; a slow reader is
//     buffered up to max_write_backlog, then dropped — never blocks the loop).
//
// What it delivers:
//   * RandomX WORK: the first job in the login reply (X5 handle_login) and a
//     `job` push to EVERY logged-in session whenever the main loop signals a
//     new template via notify_new_template() — the NEW-TEMPLATE PUSH that X5's
//     broadcast_job() existed for but nothing called. Before the push it runs
//     the assembler's TemplateHook on the listener thread with a peek of the
//     new template, which is where the RandomX seed epoch gets prefetched (so
//     the ~seconds Argon2d cache init never lands inside a miner's submit and
//     the verifier — not thread-safe — is only ever touched from this thread).
//   * SHARES: every "submit" is handed to XmrStratumServer::handle_submit,
//     which rebuilds the blob, re-hashes it with the IPowVerifier, and calls
//     the assembler's IShareSink (on_accepted_share / submit_network_block) —
//     ON THE LISTENER THREAD. The sink must do its own submit and hand results
//     to the main thread through a queue (nothing here touches XmrNode).
//   * OBSERVABILITY: counters (stats()) and a bounded log the main loop drains
//     (drain_log()) — the listener never prints; all stdout stays on main.
//
// NET-DOS (network policy; the defaults are in StratumListenerOptions):
//   * a submit is QUEUED on its connection (at most max_pending_submits) and
//     verified later on the listener thread, ONE RandomX hash per loop pass, in
//     turns: one of each connection with queued submits a turn, its newest
//     first; socket I/O and logins are served between two hashes, so a
//     connection that floods submits delays the others by at most one hash per
//     turn;
//   * a submit whose `result` claims a Monero block goes before the others of
//     its connection, and that connection before the others once a turn. An
//     order only: the claim is believed by nobody, the hash decides;
//   * with the queue full the OLDEST queued submit goes unverified ("Busy:
//     share not checked"), its token and its pair given back; one that claims a
//     Monero block goes last, a repeated submit displaces nobody. After
//     submit_burst such answers without a verdict the connection is read no
//     further until its next verdict (also "Couldn't check PoW" is one): the
//     rest waits in its buffer and its socket, no ban, no close. A miner
//     program may close the connection at "Busy" by itself; what is queued is
//     verified all the same;
//   * per-connection submit budget (submit_burst, then a refill per s): a
//     submit over it is dropped unverified and the connection is BANNED. It
//     bounds what is UNPROVEN: a submit whose hash meets its job's target gives
//     its token back, whatever the reply says ("Stale share" too), and so does
//     one that this node could not hash, or whose job went while it waited in
//     the queue; nothing else does. The job's target is the lane's, or the
//     miner's "+diff" down to min_difficulty: at
//     --stratum-min-diff-shift s a token comes back for d_at / 2^s hashes. The
//     refill is submit_rate (2 x 2^s / T, s = --stratum-min-diff-shift; 0.2/s
//     at s 0), or the budget set from d_at (set_stratum_budget). With
//     submit_vardiff (off by default) the refill is 2 x S_t from the tip,
//     S_t = 2^s x n* / t_W, t_W = COVERAGE x 120 / s_pool, clamped at
//     s_pool = 100 %; s_pool unknown: the refill above;
//   * a queued submit holds its job until its turn has come (ITemplateSource::
//     hold_job), whatever became of the job's time or of its connection: at most
//     as many jobs as submits are queued, let go on this thread;
//   * a submit that this node could not hash (no memory, no cache for the job's
//     seed, an exception) goes back to its place in the queue, its token given
//     back, and is tried again while its share can still count (ITemplateSource::
//     hash_may_wait). ONE WAITING submit is tried each hash_retry_ms, for all
//     connections together, in their turns; a new submit is tried at once, and one
//     that comes as a try is due is that try. The job's seed is asked for again
//     before it (TemplateHook); once a hash is computed the others follow in their
//     turns. The miner is told once, by the verdict; a share that can count no
//     more gets "Couldn't check PoW" at its next try. The same share sent again
//     meanwhile, its job still in the session's ring or not, is answered
//     "Couldn't check PoW", with no points and no token taken. The bounds of the
//     queue hold for it as for any;
//   * a repeated (job id, nonce) is refused unverified ("Duplicate share"): a
//     pair is remembered as long as its job is in the session's ring, so one
//     finished work gives one token back; the pair of a submit that this node
//     could not hash and tries no more is forgotten: it may come again;
//   * share score per connection: a low-difficulty or duplicate share
//     bad_share_points, an accepted one good_share_points (capped at
//     max_score); at ban_score or below the connection is BANNED;
//   * a connection that sent no login within login_timeout_ms is BANNED;
//   * BANNED = closed, and its address (IPv4, IPv6 /64; never 127.0.0.1 /
//     ::1) refused at accept for ban_seconds;
//   * a connection that ends (by its peer, an error or a ban) leaves its work
//     here: the submits read before the end and those its socket still holds
//     are taken by the same bounds (past them it has one place more, for a
//     submit that claims a Monero block), and they and the queued ones are
//     verified without it (no reply, no score, no ban), when no open connection
//     has a submit queued. Its place among max_clients is free at once; at most
//     max_clients x max_pending_submits submits wait so, and over them one that
//     claims a Monero block of each connection, at most max_clients of those;
//   * a miner's "+diff" below min_difficulty is raised to it
//     (XmrStratumServer::set_min_difficulty); the budget set from d_at
//     replaces min_difficulty with max(1, d_at >> s).
//
// LOGIN: params["login"] and params["pass"] go to the login hook (when set),
// which refuses the login (an error reply, the connection closed) or accepts
// it with the session's stated vote; the login reply hook gives the members
// added to that login reply's result; the session binder gets (extra_nonce,
// address, stated vote) right before each job of the session is built.
//
// Startup race handled: a miner that logs in BEFORE the daemon has its first
// template (or while the lane is SUSPENDED) is PARKED (no reply) and answered
// with a real login_ok the moment a template is available again:
// notify_new_template(), the lane RESUME edge, or -- if neither signal comes --
// the idle tick re-probing the template source. A parked login is NEVER answered
// "No job available" (STRATUM-RESUME, cold-boot smoke D3): with a single pool,
// xmrig treats a login error as non-fatal, keeps the connection open and idles
// on it forever -- it never logs in again, so nothing could reach it after the
// lane resumed. xmrig 6.22 closes a connection whose login got no reply for
// 20 s, but ANY line it receives resets that timer: a parked login is sent a
// benign keepalive every parked_keepalive_ms, so it stays connected and parked.
// The one exception: a suspension that does not end by itself (set_lane_refusal).
// Its login gets the reason as an error AND its connection is closed. A miner
// leaves its first pool only after closes in a row (docs/xmr-lane/miner-programs.md),
// so parked it would never go to its next one.
//
// THREADING CONTRACT (see the O-2 survey §E):
//   listener thread: sockets, sessions, XmrStratumServer, ITemplateSource reads
//                    (get_job/rebuild_blob — the source must be safe for a
//                    concurrent reader), IPowVerifier, IShareSink callbacks.
//   any thread:      notify_new_template(), set_stratum_budget(),
//                    request_stop(), stats(), drain_log(), bound_port(),
//                    share_not_counted(), share_counted().
//   main thread:     bind(), start(), stop() (joins), reopen(), destructor;
//                    stop_intake() (waits for the loop's next pass);
//                    drain_submits() (joins the loop, then runs the
//                    listener thread's objects itself, with no other user).
//
// CONSUMER-TREE ONLY: defines no consensus digest; calls only the merged X5
// front-end. Linux/POSIX sockets (the daemon is Linux-only; CI = ubuntu).
// ===========================================================================
#pragma once

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <exception>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include "impl/xmr/node/minijson.hpp"          // xmrig JSON tokeniser (header-only)
#include "impl/xmr/stratum/xmr_stratum.hpp"    // X5 seams + XmrStratumServer
#include "c2pool/v37/net_addr_ban.hpp"         // NET-DOS: address keys + ban table
#include "c2pool/v37/xmr/xmr_lane_constants.hpp"   // T (kXmrTargetIntervalS)
#include "c2pool/v37/xmr/pathb/pathb_stratum_hooks.hpp"   // the stratum budget from d_at

namespace c2pool::v37n::xmr::o2 {

namespace strat = ::v37::xmr::stratum;
namespace mj    = ::c2pool::xmr::node::minijson;
namespace pbs   = ::c2pool::xmr::pathb::stratum;

// NET-DOS submit-budget defaults (no vardiff): burst 24; refill 2 x 2^s / T
// submits/s (s = --stratum-min-diff-shift, default 0); address ban
// ceil(burst / refill) s = ceil(burst x T / (2 x 2^s)), integer arithmetic.
inline constexpr std::uint32_t kStratumSubmitBurst   = 24;
inline constexpr std::uint32_t kStratumRefillPerT    =
    std::uint32_t(pbs::kStratumRefillFactor << pbs::kStratumMinDiffShiftDefault);   // 2 x 2^s submits per T
inline constexpr double        kStratumSubmitRate    = double(kStratumRefillPerT) / double(kXmrTargetIntervalS);
inline constexpr int           kStratumBanSeconds    =
    int((kStratumSubmitBurst * kXmrTargetIntervalS + kStratumRefillPerT - 1) / kStratumRefillPerT);
static_assert(kStratumRefillPerT == 2 && kXmrTargetIntervalS == 10 && kStratumBanSeconds == 120,
              "stratum submit-budget defaults: 0.2/s, ban 120 s at s 0, T 10 s, burst 24");

// ---------------------------------------------------------------------------
// Tunables. Defaults suit a single-rig regtest/stagenet demo.
// ---------------------------------------------------------------------------
struct StratumListenerOptions {
    std::string   bind_host = "127.0.0.1";   // cfg.stratum_bind_host (dotted quad or resolvable name)
    std::uint16_t bind_port = 3333;          // cfg.stratum_bind_port (0 = ephemeral; see bound_port())
    int           backlog = 16;
    std::size_t   max_clients = 256;         // beyond this, accept() + close immediately
    // A connection closed at once because every place is taken gets a log line, at most one in this time (the status
    // period); all are counted. 0: a line each.
    std::uint32_t full_line_every_s = 0;
    std::size_t   max_line_bytes = 64 * 1024;      // one JSON request line
    std::size_t   max_write_backlog = 1u << 20;    // pending bytes per slow client before drop
    int           poll_timeout_ms = 250;     // idle tick (parked-login re-probe granularity)
    // STRATUM-RESUME: a parked login is kept open until a template exists (never
    // expired into a "No job available" dead end); this only paces the
    // "login still PARKED" log line (0 = never log it).
    int           parked_login_ttl_ms = 15000;
    // STRATUM-RESUME: while parked, a benign line ({"id":0,...,"result":{"status":
    // "KEEPALIVED"}}: an unknown-id response every miner ignores) is sent this
    // often; it resets xmrig's 20 s login-response timer (0 = never send).
    int           parked_keepalive_ms = 10000;
    int           max_json_depth = 8;        // login/submit are depth-3 objects; guards the recursive parser
    std::size_t   max_log_lines = 2048;      // bounded log (oldest dropped)
    std::size_t   max_empty_lines = 64;      // consecutive blank request lines before close
    std::size_t   max_log_field = 64;        // bytes of a peer-supplied string kept in a log line
    // NET-DOS (see the header note). Every value below is network policy.
    std::uint64_t min_difficulty = 16000;    // a "+diff" request below this is raised to it
    double        submit_rate = kStratumSubmitRate;      // submits/s per connection, sustained (2 x 2^s / T = 0.2)
    double        submit_burst = kStratumSubmitBurst;    // submits per connection, burst (24)
    std::size_t   max_pending_submits = kStratumSubmitBurst;   // submits queued per connection for verification (= submit_burst)
    // A submit that this node could not hash is tried again at this pace, one for all connections: the pace of the kept own
    // shares and of the template passes (the default --poll-ms; main gives the node's own).
    std::uint32_t hash_retry_ms = 5000;
    int           login_timeout_ms = 5000;   // no login by then: banned (0 = off)
    int           ban_seconds = kStratumBanSeconds;      // address ban, ceil(submit_burst / submit_rate) = 120 (127.0.0.1 / ::1: closed only)
    int           bad_share_points = -3;     // low-difficulty or duplicate share
    int           good_share_points = 1;     // accepted share
    int           ban_score = -9;            // banned at or below this score
    int           max_score = 0;             // the score never rises above this
    // VARDIFF (policy). Off (the default): the refill is submit_rate. On: the
    // refill is 2 x S_t, S_t = 2^s x n* / t_W, t_W = COVERAGE x 120 / s_pool,
    // s_pool read from the job's lane target vs the Monero target, S_t clamped
    // at s_pool = 100 %; s_pool unknown: submit_rate.
    bool          submit_vardiff = false;
    std::uint32_t vardiff_shares_per_window = kXmrVardiffSharesPerWindow;   // n*
    std::uint32_t min_diff_shift = pbs::kStratumMinDiffShiftDefault;        // s (--stratum-min-diff-shift)
    // Tell a miner that a share answered OK did not count (share_not_counted): one line, once per connection and reason
    // until a share of that connection counts again. Off: not one byte more goes to a miner; the node's log says it
    // either way.
    bool          tell_not_counted = false;
};

// Point-in-time counters (all monotone since start(), except `active`).
struct StratumListenerStats {
    std::uint64_t connections = 0;       // accepted
    std::uint64_t active = 0;            // open right now
    std::uint64_t closed = 0;            // closed for any reason (peer or server)
    std::uint64_t logins = 0;            // successful (session logged in)
    std::uint64_t parked_logins = 0;     // logins that waited for the first template
    std::uint64_t submits = 0;           // "submit" requests seen
    std::uint64_t accepted_shares = 0;   // IShareSink::on_accepted_share calls
    std::uint64_t network_blocks = 0;    // IShareSink::submit_network_block calls
    std::uint64_t rejected_submits = 0;  // submit refused with an error (stale/low-diff/…; not written to a closed connection)
    std::uint64_t job_pushes = 0;        // `job` notifications pushed (broadcast)
    std::uint64_t template_signals = 0;  // notify_new_template() calls
    std::uint64_t malformed = 0;         // unparseable / too-deep request lines
    // R-C rework-2 (lane SUSPEND): sessions closed on the suspend EDGE (the job is
    // withdrawn by disconnect: a CryptoNote-stratum client cannot be told "stop
    // hashing" -- a reconnect then PARKS its login until the lane resumes). Their
    // submits stay and are verified.
    std::uint64_t suspend_edges = 0, suspend_disconnects = 0;
    // R-C rework-3 (D4): job pushes / first-job logins refused by the suspend
    // GATE (the flag re-checked under the gate lock right before the push).
    std::uint64_t suspended_push_refused = 0;
    // NET-DOS: submits dropped over the budget / refused as duplicates / gone
    // unverified for want of room in the connection's queue (one kept all the
    // same for the Monero block it claims is counted too); connections banned
    // (any cause; over the budget among them) and refused at accept as banned;
    // logins timed out; the most submits queued on one connection; connections
    // closed at once because every place was taken.
    std::uint64_t submits_over_budget = 0, submits_duplicate = 0, submits_busy = 0;
    std::uint64_t bans = 0, refused_banned = 0, login_timeouts = 0, pending_max = 0;
    std::uint64_t over_budget_bans = 0, refused_full = 0;
    // Connections closed by the intake stop (stop_intake), also counted in `closed`.
    std::uint64_t stop_closed = 0;
    // The submits queued now that this node could not hash and tries again.
    std::uint64_t unhashed = 0;
};

// ---------------------------------------------------------------------------
// StratumListener
// ---------------------------------------------------------------------------
class StratumListener final : public strat::ITransport {
public:
    // Runs on the listener thread, BEFORE jobs are pushed, with a peek of the
    // current template (extra_nonce 0). Use it to prefetch the RandomX seed
    // epoch: verifier.prefetch(peek.seed_hash, peek.next_seed_hash).
    using TemplateHook = std::function<void(const strat::TemplateJob& peek)>;

    StratumListener(strat::ITemplateSource& templates,
                    strat::IPowVerifier& verifier,
                    strat::IShareSink& sink,
                    StratumListenerOptions opts = {})
        : m_opts(std::move(opts)),
          m_templates(templates),
          m_verifier(verifier),
          m_tap(*this, sink),
          m_server(templates, verifier, m_tap, *this) {
        m_server.set_min_difficulty(m_opts.min_difficulty);   // NET-DOS
        m_min_diff_effective.store(m_opts.min_difficulty, std::memory_order_relaxed);
        m_submit_rate_effective.store(m_opts.submit_rate, std::memory_order_relaxed);   // VARDIFF: floor until the first tip
    }

    // NET-DOS test seam: the clock of every session timer (login deadline,
    // submit budget, bans, parked logins). Default std::chrono::steady_clock.
    // Call before start().
    using NowFn = std::function<std::chrono::steady_clock::time_point()>;
    void set_now_fn(NowFn f) { m_now_fn = std::move(f); }

    // The per-connection submit-rate budget refill now in force (submits/s),
    // recomputed on every template; submit_rate when vardiff is off or s is
    // unknown.
    double submit_rate_effective() const { return m_submit_rate_effective.load(std::memory_order_relaxed); }

    // GAP-2: a node-chosen extra_nonce base (see XmrStratumServer::seed_extra_nonce).
    // Call before start().
    void seed_extra_nonce(std::uint32_t base) { m_server.seed_extra_nonce(base); }
    // SEAM-1: per-job binding hook (see XmrStratumServer::set_job_binder). Call before start().
    void set_job_binder(::v37::xmr::stratum::XmrStratumServer::JobBinder f) { m_server.set_job_binder(std::move(f)); }
    // FEE DISCLOSURE (see XmrStratumServer::set_login_extra). Call before start().
    void set_login_extra(std::string json_members) { m_server.set_login_extra(std::move(json_members)); }

    // LOGIN HOOK (listener thread): params["login"] and params["pass"] of a
    // login request; a refusal is answered as an error and the connection
    // closed; else the session's stated vote. Call before start().
    struct LoginDecision {
        std::string refusal;                      // "" = accepted
        std::optional<std::uint32_t> vote;        // the session's stated vote
    };
    using LoginHook = std::function<LoginDecision(const std::string& login, const std::string& pass)>;
    void set_login_hook(LoginHook h) { m_login_hook = std::move(h); }
    // LOGIN REPLY HOOK (listener thread): the members added to this login
    // reply's result, from the session's stated vote. Call before start().
    using LoginReplyHook = std::function<std::string(const std::optional<std::uint32_t>& vote)>;
    void set_login_reply_hook(LoginReplyHook h) { m_login_reply_hook = std::move(h); }
    // SESSION BINDER (listener thread): (extra_nonce, the session's login
    // address, its stated vote) right before each of its jobs is built (in
    // place of set_job_binder). Call before start().
    using SessionBinder =
        std::function<void(std::uint32_t extra_nonce, const std::string& address, const std::optional<std::uint32_t>& vote)>;
    void set_session_binder(SessionBinder b) {
        m_session_binder = std::move(b);
        m_server.set_job_binder([this](std::uint32_t extra_nonce, const std::string& address) {
            if (m_session_binder) m_session_binder(extra_nonce, address, m_bind_vote);
        });
    }

    // THE STRATUM BUDGET FROM d_at (any thread): the "+diff" floor and the
    // submit refill (submits per T); applied on the listener thread at the
    // next template peek. A refill of 0 keeps submit_rate.
    void set_stratum_budget(std::uint64_t min_diff, std::uint64_t refill_per_t) {
        m_budget_min_diff.store(min_diff, std::memory_order_relaxed);
        m_budget_refill.store(refill_per_t, std::memory_order_relaxed);
        m_budget_dirty.store(true, std::memory_order_release);
    }
    std::uint64_t min_difficulty_effective() const { return m_min_diff_effective.load(std::memory_order_relaxed); }

    ~StratumListener() override { stop(); }

    StratumListener(const StratumListener&) = delete;
    StratumListener& operator=(const StratumListener&) = delete;

    // Install the seed-prefetch hook. Call before start().
    void set_template_hook(TemplateHook h) { m_hook = std::move(h); }

    // Create the wake pipe, resolve + bind + listen. Returns "" on success,
    // else a human-readable reason (port busy, bad host, …). Does NOT spawn
    // the thread — so a bind failure is reported synchronously to main.
    std::string bind() {
        if (m_listen_fd >= 0) return "";
        if (m_wake[0] < 0) {
            int p[2];
            if (::pipe(p) != 0)
                return std::string("stratum: pipe() failed: ") + std::strerror(errno);
            set_nonblock_cloexec(p[0]);
            set_nonblock_cloexec(p[1]);
            m_wake[0] = p[0];
            m_wake[1] = p[1];
        }
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port   = ::htons(m_opts.bind_port);
        if (!resolve_ipv4(m_opts.bind_host, a.sin_addr))
            return "stratum: cannot resolve bind host '" + m_opts.bind_host + "'";

        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return std::string("stratum: socket() failed: ") + std::strerror(errno);
        int on = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        if (::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) < 0) {
            std::string e = "stratum: bind " + m_opts.bind_host + ":" +
                            std::to_string(m_opts.bind_port) + " failed: " + std::strerror(errno);
            ::close(fd);
            return e;
        }
        if (::listen(fd, m_opts.backlog) < 0) {
            std::string e = std::string("stratum: listen() failed: ") + std::strerror(errno);
            ::close(fd);
            return e;
        }
        set_nonblock_cloexec(fd);
        sockaddr_in got{};
        socklen_t gl = sizeof(got);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&got), &gl) == 0)
            m_bound_port.store(::ntohs(got.sin_port), std::memory_order_release);
        else
            m_bound_port.store(m_opts.bind_port, std::memory_order_release);
        m_listen_fd = fd;
        log("listening on " + m_opts.bind_host + ":" + std::to_string(bound_port()));
        return "";
    }

    // Spawn the listener thread. Requires a successful bind(). False if not
    // bound or already running.
    bool start() {
        if (m_listen_fd < 0 || m_thread.joinable()) return false;
        m_stop.store(false, std::memory_order_release);
        m_intake_stop.store(false, std::memory_order_release);
        m_unhashed.clear();
        m_taken_over = false;
        {
            std::lock_guard<std::mutex> lk(m_intake_mtx);
            m_intake_seen = false;
        }
        m_running.store(true, std::memory_order_release);
        m_thread = std::thread([this] {
            loop();
            m_running.store(false, std::memory_order_release);
            { std::lock_guard<std::mutex> lk(m_intake_mtx); }   // a stop_intake() waiter sees the loop gone
            m_intake_cv.notify_all();
        });
        return true;
    }

    // Ask the loop to exit (non-blocking; any thread).
    void request_stop() {
        m_stop.store(true, std::memory_order_release);
        wake();
    }

    // INTAKE STOP, the first step of the ordered stop (not on the listener
    // thread). When it returns, the listening socket and every miner's
    // connection are closed, so a miner goes on to its next pool at once. The
    // listening socket went first; then each connection had one last read of
    // what its socket already held, and its close: the submits in it that its
    // budget and its queue have room for were queued, and nothing else in it
    // was served (close_intake). The queued submits stay,
    // without their connections: the loop still verifies them one by one
    // (drain_submits takes what is left). For them no reply is written, no share
    // score moves and no ban is recorded, and nothing clears the queue before
    // stop(). From here on no job is pushed and no template is read. When the
    // loop does not run, this thread closes the sockets itself.
    void stop_intake() {
        m_intake_stop.store(true, std::memory_order_release);
        wake();
        {
            std::unique_lock<std::mutex> lk(m_intake_mtx);
            m_intake_cv.wait(lk, [this] { return m_intake_seen || !m_running.load(std::memory_order_acquire); });
            if (m_intake_seen) return;
        }
        if (m_thread.joinable()) m_thread.join();   // the loop has ended: single-threaded from here
        close_intake();
    }
    bool intake_stopped() const { return m_intake_stop.load(std::memory_order_acquire); }

    // THE SUBMIT DRAIN of the ordered stop (after stop_intake; not on the
    // listener thread). The loop ends, then the queued submits are verified one
    // by one, in turns over the connections they came from, the newest of each
    // first, as the loop verifies them (service_submits), until none is queued
    // or `bound` has passed since the call (a verification started before the
    // bound may end after it).
    // `bound` is a policy time with no value here: the caller passes it. A
    // closed lane gate changes nothing here: what a share or a Monero block on
    // its job is worth is the template source's word. The submits still queued
    // go at stop().
    // One that this node cannot hash goes back to the queue, and the drain ends
    // when no other is left: it does not wait for the next try.
    struct SubmitDrain {
        std::size_t verified = 0;   // taken from the queue and verified (or tried)
        std::size_t left = 0;       // still queued when the drain ended
    };
    SubmitDrain drain_submits(std::chrono::milliseconds bound) {
        const auto until = std::chrono::steady_clock::now() + bound;
        request_stop();
        if (m_thread.joinable()) m_thread.join();
        // Single-threaded from here: the loop has ended.
        SubmitDrain d;
        while (m_pending_total != 0 && std::chrono::steady_clock::now() < until && service_submits()) ++d.verified;
        d.left = m_pending_total;
        return d;
    }

    // THE SUBMITS THAT NOBODY HAS HASHED, for the caller, who keeps them for the next start (after stop_intake; not on the
    // listener thread). The loop ends; a queued submit is named by its job, its nonce and its number, and stays queued.
    // With them those that left the queue after the intake stop without a hash, because this node could not compute one, and
    // those whose work is proven and which do not count here ("Stale share"): a node that cannot judge has taken its jobs
    // back, and that is no end of a share, so the caller decides (waiting_at_stop).
    // Their miner is gone and cannot send them again. One whose fields do not parse, or whose job was gone as it came, is
    // no share here. Called again it names what is left.
    struct Unjudged {
        std::uint32_t template_id = 0;
        std::uint32_t extra_nonce = 0;
        std::uint32_t nonce = 0;
        std::uint64_t arrival = 0;   // the read that ended its line (ITemplateSource::arrival)
        std::shared_ptr<const void> hold;   // its job stays held for the caller, past stop() too
    };
    std::vector<Unjudged> take_over() {
        request_stop();
        if (m_thread.joinable()) m_thread.join();
        // Single-threaded from here.
        m_taken_over = true;
        std::vector<Unjudged> out = m_unhashed;
        for (const auto& [cid, c] : m_clients)
            for (const Client::Pending& p : c.pending)
                if (const std::optional<Unjudged> u = unjudged(c, p)) out.push_back(*u);
        return out;
    }

    // After take_over(), with what it named on the disk: the queued submits that claim a Monero block are verified, in turns
    // over their connections, so that a block among them goes out now: a later start comes too late for it. All of them, and
    // no time bounds it: what a miner claims is not believed, so there can be as many as are queued, and a service that ends
    // the process meanwhile loses no share. How many were verified.
    std::size_t drain_claims() {
        std::size_t n = 0;
        m_retry = true;   // one that waits for another try has it now
        for (bool any = true; any;) {
            any = false;
            for (auto& [cid, c] : m_clients) {
                if (c.claims == 0) continue;
                const Client::Pending job = take_out(c, first_in(c));
                (void)verify_submit(cid, job);   // no hash: named by the next take_over()
                ++n;
                any = true;
            }
        }
        return n;
    }
    // The most submits that can be queued with `o`: those of the open connections and as many of closed ones (kept_cap), and
    // of each connection, open or closed, one more that claims a Monero block (keep_claim, close_client).
    static std::size_t queue_most(const StratumListenerOptions& o) {
        return 2 * o.max_clients * o.max_pending_submits + 2 * o.max_clients;
    }
    // The queued submits that claim a Monero block (after take_over()).
    std::size_t claims_queued() const { return m_claims; }

    // Stop + join, then close every socket. Safe to call repeatedly and when
    // never started. Call BEFORE XmrNode::stop() (donor order: network first).
    void stop() {
        request_stop();
        if (m_thread.joinable()) m_thread.join();
        // Single-threaded from here.
        for (auto& [cid, c] : m_clients) {
            (void)cid;
            if (c.fd >= 0) ::close(c.fd);
            c.fd = -1;
        }
        m_clients.clear();
        if (m_pending_total != 0)
            log("stop: " + std::to_string(m_pending_total) +
                (m_taken_over ? " queued submit(s) handed over, not verified" : " queued submit(s) dropped, not verified"));
        m_pending_total = 0;   // NET-DOS: the queued submits went with their connections
        m_kept_total = 0;
        m_claims = 0;
        m_stats.unhashed.store(0, std::memory_order_relaxed);
        m_stats.active.store(0, std::memory_order_relaxed);
        if (m_listen_fd >= 0) { ::close(m_listen_fd); m_listen_fd = -1; }
        if (m_wake[0] >= 0)   { ::close(m_wake[0]);   m_wake[0] = -1; }
        if (m_wake[1] >= 0)   { ::close(m_wake[1]);   m_wake[1] = -1; }
    }

    bool running() const { return m_running.load(std::memory_order_acquire); }

    // The loop was started and has ended by itself: its poll() failed. Asked by the thread that owns start() and stop().
    bool ended() const { return m_thread.joinable() && !running(); }

    // THE LOOP HAS ENDED BY ITSELF (ended()): the connections stand still and the port answers nobody. The thread that
    // owns start() and stop() calls this until it returns "" (PortReopener paces it). Every connection is closed, with
    // its last read (close_client), so its miner comes back; the listening socket is renewed and the loop starts again
    // with the queued submits in it: it verifies them as those of any closed connection, the open ones first. The wake
    // pipe stays, so wake() is right from any thread. Otherwise the reason why the port is not open: then no loop runs,
    // and the queued submits are verified here for `judge` (drain_submits), so that they do not wait for the port.
    std::string reopen(std::chrono::milliseconds judge) {
        if (m_thread.joinable()) m_thread.join();
        std::vector<std::uint64_t> ids;
        for (auto& [cid, c] : m_clients)
            if (!c.dead && c.fd >= 0) ids.push_back(cid);
        for (const std::uint64_t cid : ids) close_client(cid, "the listener's thread ended (its port is opened again)");
        if (m_listen_fd >= 0) { ::close(m_listen_fd); m_listen_fd = -1; }
        if (std::string e = bind(); !e.empty()) {
            (void)drain_submits(judge);
            return e;
        }
        return start() ? std::string() : std::string("stratum: the listener thread did not start");
    }

    // WITHDRAW the lane job + give out none. Set while the node holds (HOLD),
    // the Monero fork fuse is blown (FORK-FUSE) or the launch order is over:
    // the template stops and no session may go on hashing its job. The node's
    // non-lane function stays alive. Any thread.
    //
    // R-C rework-2: the flag alone was only an atomic flip -- nothing was pushed,
    // so a miner kept hashing the withdrawn (stale-root) job. Now the false->true
    // EDGE wakes the listener thread, which DISCONNECTS every session (the job is
    // withdrawn; xmrig reconnects) and answers parked logins "No job available".
    // While suspended a login is PARKED (as if no template existed) and getjob is
    // refused. The resume edge re-signals the template so parked logins are served.
    //
    // R-C rework-3 (D4, the one-pass suspend edge): the flag is flipped UNDER THE
    // SUSPEND GATE (m_gate_mtx), and every lane-job push (getjob, the template
    // push, the first job a login hands out) re-checks the flag under the same
    // lock right before it happens. So when set_lane_suspended(true) RETURNS, no
    // job can be given out any more. rework-2 only checked at the top of the
    // template push: a seed-prefetch hook running while the flag flipped still
    // pushed the job afterwards (verify D4).
    //
    // THE WORK ON THE JOBS OF BEFORE IS JUDGED, also after that return: a job is
    // right by the rules at its own tip. The edge takes what each session's
    // socket already holds, closes the session at once (it waits for no hash)
    // and keeps its submits, which are verified without it. No other submit is
    // taken: every session is closed and a login parks. Whether a share counts
    // and whether a Monero block may go out is the template source's word: a
    // source that has dropped the jobs (the launch order over) refuses both. A
    // hand-off still holds the gate: one in flight ends before the flip returns.
    void set_lane_suspended(bool v) {
        if (m_lane_suspended.load(std::memory_order_acquire) == v) return;   // not an edge (only main flips it)
        bool was = false;
        {
            std::lock_guard<std::mutex> g(m_gate_mtx);
            was = m_lane_suspended.exchange(v, std::memory_order_acq_rel);
            if (v && !was) log("lane SUSPEND: gate closed -- no job is given out after this line; the work on the jobs of "
                               "before is still judged");
            if (!v && was) log("lane RESUME: gate open");
        }
        if (v && !was) {
            m_stats.suspend_edges.fetch_add(1, std::memory_order_relaxed);
            m_suspend_kick.store(true, std::memory_order_release);
            wake();
        } else if (!v && was) {
            notify_new_template();
        }
    }
    bool lane_suspended() const { return m_lane_suspended.load(std::memory_order_acquire); }

    // THE DOOR'S WORDS while the lane is suspended for a reason that does not end by itself; empty: none, logins park. Call
    // it before set_lane_suspended, from the same thread: the suspend edge says them to every session it closes, and a
    // login while suspended is refused with them and closed. Words that come while the lane is suspended already (another
    // cause joined) go to the logins parked until then. With no words and the lane open the next login gets a job.
    void set_lane_refusal(const std::string& words) {
        {
            std::lock_guard<std::mutex> g(m_refusal_mtx);
            if (m_refusal == words) return;
            m_refusal = words;
        }
        if (words.empty() || !m_lane_suspended.load(std::memory_order_acquire)) return;
        m_suspend_kick.store(true, std::memory_order_release);
        wake();
    }

    // The port actually bound (differs from options only when 0 was asked for).
    std::uint16_t bound_port() const { return m_bound_port.load(std::memory_order_acquire); }
    const StratumListenerOptions& options() const { return m_opts; }

    // NEW-TEMPLATE PUSH (any thread; the main loop calls this whenever the
    // template source's template_id changed). On the listener thread this
    // runs: peek template -> TemplateHook (seed prefetch) -> answer parked
    // logins -> broadcast_job() to every already-logged-in session.
    void notify_new_template() {
        m_stats.template_signals.fetch_add(1, std::memory_order_relaxed);
        m_template_dirty.store(true, std::memory_order_release);
        wake();
    }

    // A SHARE THAT WAS ANSWERED OK AND DOES NOT COUNT (any thread). `client`: the connection it came on
    // (AcceptedShare::client; 0: the node's own miner), `what` names the share, `why` the reason. One log line per
    // share. With tell_not_counted the miner is told as well: the line is queued here and sent by the listener thread
    // after its verification step, so it never touches the verdict on a submit, and to a connection looked up again
    // then: nothing is sent to a closed one.
    void share_not_counted(std::uint64_t client, const std::string& what, const std::string& why) {
        log((client ? "client " + std::to_string(client) : std::string("the node's own miner")) + " share NOT COUNTED: " +
            why + (what.empty() ? std::string() : " (" + what + ")"));
        queue_word(client, why);
    }
    // A share of `client` counts (any thread): a reason told before is told again when it comes back.
    void share_counted(std::uint64_t client) { queue_word(client, std::string()); }
    // A word to a logged-in miner. A CryptoNote-stratum miner reads a message with a method, an error object and no
    // number as id as no answer to a request: it is printed in the miner's log and the connection stays (read for XMRig
    // 6.27.0; other programs and proxies: not shown).
    static std::string word_line(const std::string& text) {  // text: no quote, no backslash, no full stop at the end
        return "{\"id\":null,\"jsonrpc\":\"2.0\",\"method\":\"message\",\"error\":{\"message\":\"" + text + ".\"}}\n";
    }
    // The line of share_not_counted.
    static std::string not_counted_line(const std::string& why) { return word_line("Share not counted: " + why); }

    StratumListenerStats stats() const {
        StratumListenerStats s;
        s.connections      = m_stats.connections.load(std::memory_order_relaxed);
        s.active           = m_stats.active.load(std::memory_order_relaxed);
        s.closed           = m_stats.closed.load(std::memory_order_relaxed);
        s.logins           = m_stats.logins.load(std::memory_order_relaxed);
        s.parked_logins    = m_stats.parked_logins.load(std::memory_order_relaxed);
        s.submits          = m_stats.submits.load(std::memory_order_relaxed);
        s.accepted_shares  = m_stats.accepted_shares.load(std::memory_order_relaxed);
        s.network_blocks   = m_stats.network_blocks.load(std::memory_order_relaxed);
        s.rejected_submits = m_stats.rejected_submits.load(std::memory_order_relaxed);
        s.job_pushes       = m_stats.job_pushes.load(std::memory_order_relaxed);
        s.template_signals = m_stats.template_signals.load(std::memory_order_relaxed);
        s.malformed        = m_stats.malformed.load(std::memory_order_relaxed);
        s.suspend_edges          = m_stats.suspend_edges.load(std::memory_order_relaxed);
        s.suspend_disconnects    = m_stats.suspend_disconnects.load(std::memory_order_relaxed);
        s.suspended_push_refused = m_stats.suspended_push_refused.load(std::memory_order_relaxed);
        s.submits_over_budget    = m_stats.submits_over_budget.load(std::memory_order_relaxed);
        s.submits_duplicate      = m_stats.submits_duplicate.load(std::memory_order_relaxed);
        s.submits_busy           = m_stats.submits_busy.load(std::memory_order_relaxed);
        s.bans                   = m_stats.bans.load(std::memory_order_relaxed);
        s.refused_banned         = m_stats.refused_banned.load(std::memory_order_relaxed);
        s.login_timeouts         = m_stats.login_timeouts.load(std::memory_order_relaxed);
        s.pending_max            = m_stats.pending_max.load(std::memory_order_relaxed);
        s.over_budget_bans       = m_stats.over_budget_bans.load(std::memory_order_relaxed);
        s.refused_full           = m_stats.refused_full.load(std::memory_order_relaxed);
        s.stop_closed            = m_stats.stop_closed.load(std::memory_order_relaxed);
        s.unhashed               = m_stats.unhashed.load(std::memory_order_relaxed);
        return s;
    }

    // Take every pending log line (oldest first). Any thread. The main loop
    // prints these (prefix them as it likes); the listener itself never prints.
    std::vector<std::string> drain_log() {
        std::vector<std::string> out;
        std::lock_guard<std::mutex> lk(m_log_mtx);
        out.assign(m_log.begin(), m_log.end());
        m_log.clear();
        return out;
    }

    // ── ITransport (called by XmrStratumServer on the listener thread) ─────
    bool send_line(std::uint64_t client_id, std::string_view line) override {
        Client* c = held(client_id);
        if (!c) return false;
        classify_reply(*c, line);
        if (c->stopped) return true;   // closed: not written; the verdict on the submit counts
        if (c->wbuf.empty()) {
            // Fast path: write straight to the socket; buffer only the rest.
            for (;;) {
                const ssize_t n = ::send(c->fd, line.data(), line.size(), MSG_NOSIGNAL);
                if (n >= 0) {
                    line.remove_prefix(static_cast<std::size_t>(n));
                    break;
                }
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                close_client(client_id, std::string("send failed: ") + std::strerror(errno));
                return false;
            }
            if (line.empty()) return true;
        }
        if (c->wbuf.size() + line.size() > m_opts.max_write_backlog) {
            close_client(client_id, "write backlog exceeded (slow reader)");
            return false;
        }
        c->wbuf.append(line.data(), line.size());
        return true;
    }

    void close(std::uint64_t client_id) override {
        close_client(client_id, "closed by server");
    }

private:
    // ── per-connection state ───────────────────────────────────────────────
    struct ParkedLogin {
        std::uint32_t req_id = 0;
        std::string   login;
        std::string   agent;
        std::chrono::steady_clock::time_point since;
        std::chrono::steady_clock::time_point noted;   // last "still PARKED" log line
        std::chrono::steady_clock::time_point pinged;  // last parked keepalive sent
        // The template id at which the login's own job read last found no job; 0: none (a first park). A template id
        // is never 0.
        std::uint32_t failed_tid = 0;
    };

    struct Client {
        int         fd = -1;
        bool        dead = false;          // fd closed; erased by reap() after the current pass
        bool        stopped = false;       // fd closed, submits still queued; the entry stays until they are verified
        std::string peer;                  // "ip:port" for the log
        std::string rbuf;                  // unframed inbound bytes
        std::string wbuf;                  // unsent outbound bytes (slow reader)
        std::size_t empty_run = 0;         // consecutive blank lines seen so far
        std::size_t scan_pos = 0;          // rbuf bytes already scanned for '\n' (partial line)
        std::size_t served = 0;            // rbuf bytes already dispatched (do_read's pass; 0 between two passes)
        std::uint64_t arrived = 0;         // the source's number (ITemplateSource::arrival) taken after its last read
        std::optional<ParkedLogin> parked; // login waiting for the first template
        std::unique_ptr<strat::XmrStratumSession> session;
        std::optional<std::uint32_t> vote;  // the session's stated vote (login hook)
        bool        last_reply_error = false;
        std::string last_reply_msg;
        // STRATUM-RESUME: template id of the last job this session was handed
        // (login result or push; 0 = unknown). A template signal for the SAME id
        // is not re-pushed -- a parked login served by the idle-tick re-probe just
        // before the pending notify lands must not get the same template twice.
        std::uint32_t served_tid = 0;
        // NET-DOS
        ::c2pool::v37n::net::AddrKey addr = 0;      // remote address key (0 = none: never banned)
        std::chrono::steady_clock::time_point connected{};
        bool login_seen = false;                     // a "login" request arrived
        double tokens = 0;                           // submit budget
        std::chrono::steady_clock::time_point tokens_at{};
        int score = 0;
        struct Pending {
            std::uint32_t req_id = 0;
            strat::SubmitFields f;
            std::uint64_t arrival = 0;               // the read that ended its line
            std::optional<std::pair<std::uint32_t, std::uint32_t>> pair;   // its (job id, nonce); none: it does not parse
            bool claims = false;                     // its `result` claims a Monero block (the order only)
            std::optional<strat::XmrStratumSession::SavedJob> job;   // its job, held for it; none: gone as its line was read
            std::shared_ptr<const void> hold;        // ... until this goes (hold_job)
            bool waits = false;                      // this node could not hash it: due again at m_retry_at, its token given back
        };
        std::deque<Pending> pending;                 // submits awaiting verification, by arrival
        std::size_t claims = 0;                      // ... those that claim a Monero block among them
        bool end_place_taken = false;                // the one place more that it has at its end (keep_claim)
        std::size_t displaced = 0;                   // submits that went unverified since its last verdict
        std::uint64_t turn = 0;                      // the last turn in which one of it was verified (next_due)
        // The nonces submitted, by job id (remember). For the jobs of the session's ring: what this node verified on them
        // and what is queued. For one other id, never given or gone, until the next first submit on a job: what the budget
        // lets by, since nothing is hashed on it. All connections together: the verifications of the time a job stays in a
        // ring, the queues and the budgets.
        std::map<std::uint32_t, std::set<std::uint32_t>> seen;
        std::set<std::string> told;                  // the reasons told since a share of it last counted (tell_not_counted)
    };

    struct AtomicStats {
        std::atomic<std::uint64_t> connections{0}, active{0}, closed{0}, logins{0},
            parked_logins{0}, submits{0}, accepted_shares{0}, network_blocks{0},
            rejected_submits{0}, job_pushes{0}, template_signals{0}, malformed{0},
            suspend_edges{0}, suspend_disconnects{0},
            suspended_push_refused{0},
            submits_over_budget{0}, submits_duplicate{0}, submits_busy{0},
            bans{0}, refused_banned{0}, login_timeouts{0}, pending_max{0},
            over_budget_bans{0}, refused_full{0}, stop_closed{0}, unhashed{0};
    };

    // Forwarding IShareSink: counts + logs, then hands everything to the
    // assembler's sink unchanged (same thread, same order as X5 calls them:
    // submit_network_block BEFORE on_accepted_share). Under the suspend gate: a
    // hand-off in flight ends before set_lane_suspended() returns; a closed gate
    // refuses none.
    class SinkTap final : public strat::IShareSink {
    public:
        SinkTap(StratumListener& owner, strat::IShareSink& inner)
            : m_owner(owner), m_inner(inner) {}
        void on_accepted_share(const strat::AcceptedShare& s) override {
            std::lock_guard<std::mutex> g(m_owner.m_gate_mtx);
            m_owner.m_stats.accepted_shares.fetch_add(1, std::memory_order_relaxed);
            m_owner.log("share ACCEPTED height=" + std::to_string(s.height) +
                        " template=" + std::to_string(s.template_id) +
                        " nonce=" + hex_u32(s.nonce) +
                        " worker='" + log_clip(s.worker, m_owner.m_opts.max_log_field) + "'" +
                        (s.is_network_block ? " NETWORK-BLOCK" : ""));
            m_inner.on_accepted_share(s);
        }
        void submit_network_block(std::uint32_t template_id, std::uint32_t nonce,
                                  std::uint32_t extra_nonce) override {
            std::lock_guard<std::mutex> g(m_owner.m_gate_mtx);
            m_owner.m_stats.network_blocks.fetch_add(1, std::memory_order_relaxed);
            m_owner.log("NETWORK BLOCK candidate: template=" + std::to_string(template_id) +
                        " nonce=" + hex_u32(nonce) + " extra_nonce=" + std::to_string(extra_nonce) +
                        " -> sink.submit_network_block");
            m_inner.submit_network_block(template_id, nonce, extra_nonce);
        }
    private:
        StratumListener&  m_owner;
        strat::IShareSink& m_inner;
    };

    // ── small helpers ──────────────────────────────────────────────────────
    static void set_nonblock_cloexec(int fd) {
        int fl = ::fcntl(fd, F_GETFL, 0);
        if (fl >= 0) ::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        int fd_fl = ::fcntl(fd, F_GETFD, 0);
        if (fd_fl >= 0) ::fcntl(fd, F_SETFD, fd_fl | FD_CLOEXEC);
    }

    static bool resolve_ipv4(const std::string& host, in_addr& out) {
        if (host.empty()) { out.s_addr = ::htonl(INADDR_LOOPBACK); return true; }
        if (::inet_pton(AF_INET, host.c_str(), &out) == 1) return true;
        addrinfo hints{};
        hints.ai_family   = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res = nullptr;
        if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) return false;
        bool ok = false;
        for (addrinfo* p = res; p; p = p->ai_next) {
            if (p->ai_family == AF_INET && p->ai_addrlen >= sizeof(sockaddr_in)) {
                out = reinterpret_cast<sockaddr_in*>(p->ai_addr)->sin_addr;
                ok = true;
                break;
            }
        }
        ::freeaddrinfo(res);
        return ok;
    }

    static std::string peer_string(const sockaddr_in& sa) {
        char buf[INET_ADDRSTRLEN] = {0};
        if (!::inet_ntop(AF_INET, &sa.sin_addr, buf, sizeof(buf))) return "?";
        return std::string(buf) + ":" + std::to_string(::ntohs(sa.sin_port));
    }

    static std::string hex_u32(std::uint32_t v) {
        char b[16];
        std::snprintf(b, sizeof(b), "0x%08x", static_cast<unsigned>(v));
        return b;
    }

    // A peer-supplied string for a log line: at most n bytes (then "..."),
    // control bytes written as '?'.
    static std::string log_clip(const std::string& s, std::size_t n) {
        std::string out = s.size() <= n ? s : s.substr(0, n) + "...";
        for (char& ch : out) {
            const unsigned char u = static_cast<unsigned char>(ch);
            if (u < 0x20 || u == 0x7f) ch = '?';
        }
        return out;
    }

    // Request id: xmrig sends a JSON number; tolerate a numeric string.
    static std::uint32_t req_id_of(const mj::Value& v) {
        if (v.is_number()) return v.as_u32();
        if (v.is_string()) return static_cast<std::uint32_t>(std::strtoul(v.text.c_str(), nullptr, 10));
        return 0;
    }

    // Pre-check: bracket nesting outside strings at most max_depth. The parser
    // then applies max_json_depth itself and requires four hex digits after \u.
    static bool depth_ok(std::string_view s, int max_depth) {
        int depth = 0;
        bool in_str = false, esc = false;
        for (char c : s) {
            if (in_str) {
                if (esc) esc = false;
                else if (c == '\\') esc = true;
                else if (c == '"') in_str = false;
                continue;
            }
            if (c == '"') in_str = true;
            else if (c == '{' || c == '[') { if (++depth > max_depth) return false; }
            else if (c == '}' || c == ']') { if (depth > 0) --depth; }
        }
        return true;
    }

    // Remember whether the line we are about to send is a dialect error reply
    // ({"id":N,"jsonrpc":"2.0","error":{"message":"…"}}) so a submit can be
    // logged as rejected without wrapping the server.
    static void classify_reply(Client& c, std::string_view line) {
        static constexpr std::string_view kErr = "\"error\":{";
        static constexpr std::string_view kMsg = "\"message\":\"";
        const std::size_t e = line.find(kErr);
        c.last_reply_error = (e != std::string_view::npos);
        c.last_reply_msg.clear();
        if (!c.last_reply_error) return;
        const std::size_t m = line.find(kMsg, e);
        if (m == std::string_view::npos) return;
        const std::size_t b = m + kMsg.size();
        const std::size_t q = line.find('"', b);
        c.last_reply_msg.assign(line.substr(b, q == std::string_view::npos ? std::string_view::npos : q - b));
    }

    void log(std::string line) {
        std::lock_guard<std::mutex> lk(m_log_mtx);
        if (m_log.size() >= m_opts.max_log_lines) m_log.pop_front();
        m_log.push_back(std::move(line));
    }

    void wake() {
        const int fd = m_wake[1];
        if (fd < 0) return;
        const char b = 1;
        (void)!::write(fd, &b, 1);   // EAGAIN == a wake is already pending; fine
    }

    void drain_wake() {
        char buf[64];
        while (::read(m_wake[0], buf, sizeof(buf)) > 0) {}
    }

    Client* live(std::uint64_t cid) {
        auto it = m_clients.find(cid);
        if (it == m_clients.end() || it->second.dead || it->second.fd < 0) return nullptr;
        return &it->second;
    }
    // A live connection's entry, or a closed one's whose submits still wait.
    Client* held(std::uint64_t cid) {
        auto it = m_clients.find(cid);
        return it == m_clients.end() || it->second.dead ? nullptr : &it->second;
    }

    // The most submits of closed connections that wait here: as many as the open ones can have queued. Over it one that
    // claims a Monero block of each connection, at most max_clients of those (close_client).
    std::size_t kept_cap() const { return m_opts.max_clients * m_opts.max_pending_submits; }

    // Deferred close: shut the fd now, erase the entry in reap() so callers
    // iterating m_clients (broadcast, expiry) never see an invalidated iterator.
    // What was read before the end and what the socket still holds is looked at first (last_read). The queued submits
    // stay, whatever closed the connection, and are verified without it as after the intake stop, up to kept_cap() for
    // all closed connections together (the intake stop keeps them all); those over it go, in the order of a full queue
    // (first_out), and the log says how many. With no room at all one that claims a Monero block stays all the same, the
    // newest: it is verified in its turn before the others, so it does not wait for the room.
    void close_client(std::uint64_t cid, const std::string& why) {
        auto it = m_clients.find(cid);
        if (it == m_clients.end() || it->second.dead || it->second.stopped) return;
        Client& c = it->second;
        last_read(c);
        if (c.fd >= 0) { ::close(c.fd); c.fd = -1; }
        std::string().swap(c.wbuf);
        trim_pending(c);
        c.parked.reset();
        c.seen.clear();   // nothing more is taken on it
        const std::size_t room =
            intake_stopped() ? c.pending.size() : kept_cap() - std::min(kept_cap(), m_kept_total);
        const bool claim_stays = room == 0 && c.claims != 0 && m_kept_total < kept_cap() + m_opts.max_clients;
        const std::size_t stay = claim_stays ? 1 : room;
        if (c.pending.size() > stay) {
            const std::size_t over = c.pending.size() - stay;
            for (std::size_t k = 0; k < over; ++k) (void)take_out(c, first_out(c));
            log("client " + std::to_string(cid) + " (" + c.peer + "): " + std::to_string(over) +
                " queued submit(s) dropped, not verified: " + std::to_string(m_kept_total) +
                " of closed connections wait already");
        }
        c.stopped = !c.pending.empty();
        c.dead = !c.stopped;
        m_kept_total += c.pending.size();
        m_stats.active.fetch_sub(1, std::memory_order_relaxed);
        m_stats.closed.fetch_add(1, std::memory_order_relaxed);
        log("client " + std::to_string(cid) + " (" + c.peer + ") closed: " + why +
            (c.stopped ? "; " + std::to_string(c.pending.size()) + " queued submit(s) stay to be verified"
                       : std::string()));
    }

    // Of the submits that a closed connection leaves, what their check needs: one whose fields do not parse goes (it has
    // no share, and there is no reply and no score left for it); of the others the job id is written anew and the
    // login's id, which nothing reads after the parse, goes. So each is of a fixed small size, whatever its line was.
    void trim_pending(Client& c) {
        for (std::size_t i = 0; i < c.pending.size();) {
            Client::Pending& p = c.pending[i];
            strat::ParsedSubmit ps;
            if (strat::StratumDialect::parse_submit(p.f, ps) != strat::SubmitError::None) {
                (void)take_out(c, i);
                m_stats.rejected_submits.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            char id[9];
            std::snprintf(id, sizeof(id), "%x", static_cast<unsigned>(ps.job_id));
            std::string(id).swap(p.f.job_id);
            std::string().swap(p.f.rpc_id);
            ++i;
        }
    }

    void reap() {
        for (auto it = m_clients.begin(); it != m_clients.end();) {
            if (it->second.dead) it = m_clients.erase(it);
            else ++it;
        }
    }

    // ── the event loop (listener thread) ───────────────────────────────────
    void loop() {
        std::vector<pollfd> pfds;
        std::vector<std::uint64_t> ids;
        bool intake_closed = false;
        while (!m_stop.load(std::memory_order_acquire)) {
            // INTAKE STOP: the pass that sees it closes the listening socket and every connection (stop_intake waits for
            // that); from then on the loop only verifies what is queued
            const bool intake = !m_intake_stop.load(std::memory_order_acquire);
            if (!intake && !intake_closed) {
                intake_closed = true;
                close_intake();
            }
            if (m_suspend_kick.exchange(false, std::memory_order_acq_rel))
                on_suspend_edge();
            if (intake && m_template_dirty.exchange(false, std::memory_order_acq_rel))
                on_template_changed();

            pfds.clear();
            ids.clear();
            pfds.push_back(pollfd{m_listen_fd, POLLIN, 0});   // closed by the intake stop: negative, not polled
            pfds.push_back(pollfd{m_wake[0], POLLIN, 0});
            for (auto& [cid, c] : m_clients) {
                if (c.dead || c.fd < 0) continue;
                short ev = reads_no_further(c) ? 0 : POLLIN;
                if (!c.wbuf.empty()) ev |= POLLOUT;
                pfds.push_back(pollfd{c.fd, ev, 0});
                ids.push_back(cid);
            }

            // NET-DOS: with submits queued that are due, poll without waiting: one hash per pass.
            const int rc = ::poll(pfds.data(), pfds.size(), submits_due() ? 0 : m_opts.poll_timeout_ms);
            if (rc < 0) {
                if (errno == EINTR) continue;
                log(std::string("poll() failed, listener exiting: ") + std::strerror(errno));
                break;
            }
            if (rc > 0) {
                if (pfds[1].revents & POLLIN) drain_wake();
                if (pfds[0].revents & POLLIN) do_accept();
                for (std::size_t i = 2; i < pfds.size(); ++i) {
                    const short re = pfds[i].revents;
                    if (!re) continue;
                    const std::uint64_t cid = ids[i - 2];
                    if (re & POLLOUT) flush(cid);
                    if (re & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) do_read(cid);
                }
            }
            service_submits();   // NET-DOS: at most one RandomX verification per pass
            if (intake) {   // after the intake stop no connection is open: no login is owed, none is parked
                service_words();
                service_login_deadline();
                service_parked();
            }
            reap();
        }
    }

    // THE INTAKE STOP, once: on the listener thread in the pass that sees it, or on stop_intake()'s thread when no loop
    // runs. The listening socket goes first, so a miner that comes back is refused and never waits in a socket nobody
    // reads. Then each connection: one last read, one attempt to send what it was still owed, the close. Its entry stays
    // while submits of it are queued: they are verified as before, the connection is not needed for it.
    void close_intake() {
        if (m_listen_fd >= 0) { ::close(m_listen_fd); m_listen_fd = -1; }
        std::size_t closed = 0;
        for (auto& [cid, c] : m_clients) {
            if (c.dead || c.fd < 0) continue;
            last_read(c);
            if (!c.wbuf.empty()) (void)!::send(c.fd, c.wbuf.data(), c.wbuf.size(), MSG_NOSIGNAL);   // once, whatever it says
            ::close(c.fd);
            c.fd = -1;
            c.wbuf.clear();
            c.parked.reset();
            c.stopped = true;
            c.dead = c.pending.empty();
            m_kept_total += c.pending.size();
            ++closed;
            m_stats.active.fetch_sub(1, std::memory_order_relaxed);
            m_stats.closed.fetch_add(1, std::memory_order_relaxed);
            m_stats.stop_closed.fetch_add(1, std::memory_order_relaxed);
            log("client " + std::to_string(cid) + " (" + c.peer + ") closed: the node stops");
        }
        log("the node stops: the listening socket and " + std::to_string(closed) + " connection(s) closed, " +
            std::to_string(m_pending_total) + " queued submit(s) kept to be verified");
        {
            std::lock_guard<std::mutex> lk(m_intake_mtx);
            m_intake_seen = true;
        }
        m_intake_cv.notify_all();
    }

    // The last read of a connection before its close: what was read before and not dispatched yet, with the number of its
    // own read; then the bytes its socket already holds, up to the inbound cap of do_read and never past it. They are
    // read from every connection (a close over unread bytes resets it, and a reply on its way could be lost); a session
    // that is not logged in has no submit among them.
    void last_read(Client& c) {
        const bool takes = c.session->logged_in();
        if (takes)
            take_read(c);
        else
            c.rbuf.clear();
        const std::size_t cap = inbound_cap();
        char buf[8192];
        while (c.rbuf.size() < cap) {
            const ssize_t n = ::recv(c.fd, buf, std::min(sizeof(buf), cap - c.rbuf.size()), 0);
            if (n > 0) {
                c.rbuf.append(buf, static_cast<std::size_t>(n));
                c.arrived = m_templates.arrival();
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            break;   // nothing more now, or the peer is gone: what it sent before counts
        }
        if (takes) take_read(c);
        std::string().swap(c.rbuf);
        c.scan_pos = 0;
        c.served = 0;
    }

    // What was read from a connection that ends and not dispatched yet. Only the complete lines that are submits are
    // taken, by the same budget, duplicate test and queue bound as any other (take_submit); a line over the line cap, a
    // line of another kind or one that does not parse is left out; an unfinished last line stays in the buffer. With the
    // queue full a later submit takes the place of the oldest one here too, so the newest stay and those that claim a
    // Monero block; nobody is told. Nothing here replies, bans, scores or clears. Over the budget, or over what a
    // connection may displace without a verdict (none comes any more on this one), the lines are left unchecked, all but
    // the first one that claims a Monero block: it has a place of its own (keep_claim), so one hash more is made at the
    // most. The scan goes on for it to the end of what was read: two inbound caps of bytes at a close at the most.
    void take_read(Client& c) {
        const std::string in = std::move(c.rbuf);
        std::size_t rpos = c.served;
        c.rbuf.clear();
        c.scan_pos = 0;
        c.served = 0;
        for (;;) {
            const std::size_t nl = in.find('\n', rpos);
            if (nl == std::string::npos) {
                c.rbuf = in.substr(rpos);
                return;
            }
            std::size_t len = nl - rpos;
            if (len && in[nl - 1] == '\r') --len;   // "\r\n" terminator
            const std::string line = len <= m_opts.max_line_bytes ? in.substr(rpos, len) : std::string();
            rpos = nl + 1;
            mj::Value req;
            if (line.empty() || !depth_ok(line, m_opts.max_json_depth) ||
                !mj::parse(line, req, static_cast<std::size_t>(m_opts.max_json_depth)) || !req.is_object() ||
                req["method"].as_string() != "submit")
                continue;
            m_stats.submits.fetch_add(1, std::memory_order_relaxed);
            strat::SubmitFields f = submit_fields(req["params"]);
            std::optional<std::uint32_t> untold;
            (void)take_submit(c, req_id_of(req["id"]), f, untold);
        }
    }

    void do_accept() {
        for (;;) {
            sockaddr_in sa{};
            socklen_t sl = sizeof(sa);
            const int fd = ::accept(m_listen_fd, reinterpret_cast<sockaddr*>(&sa), &sl);
            if (fd < 0) {
                if (errno == EINTR) continue;
                if (errno != EAGAIN && errno != EWOULDBLOCK)
                    log(std::string("accept() failed: ") + std::strerror(errno));
                break;
            }
            set_nonblock_cloexec(fd);
            int one = 1;
            ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            const std::string peer = peer_string(sa);
            const ::c2pool::v37n::net::AddrKey akey = ::c2pool::v37n::net::addr_key_of(reinterpret_cast<const sockaddr*>(&sa));
            const auto t = now();
            if (akey && m_bans.banned(akey, t)) {   // NET-DOS: a banned address is refused at accept
                m_stats.refused_banned.fetch_add(1, std::memory_order_relaxed);
                if (m_refusal_logged == std::chrono::steady_clock::time_point{} || t - m_refusal_logged >= std::chrono::seconds(5)) {
                    m_refusal_logged = t;
                    log("refused " + peer + ": address banned");
                }
                ::close(fd);
                continue;
            }
            if (m_stats.active.load(std::memory_order_relaxed) >= m_opts.max_clients) {
                const std::uint64_t n = m_stats.refused_full.fetch_add(1, std::memory_order_relaxed) + 1;
                if (!m_full_logged || t - *m_full_logged >= std::chrono::seconds(m_opts.full_line_every_s)) {
                    m_full_logged = t;
                    log("refused " + peer + ": all " + std::to_string(m_opts.max_clients) +
                        " places for miners are taken (" + std::to_string(n) + " connection(s) refused so since the start)");
                }
                ::close(fd);
                continue;
            }
            const std::uint64_t cid = ++m_next_cid;
            Client c;
            c.fd = fd;
            c.peer = peer;
            c.addr = akey;
            c.connected = t;
            c.tokens = m_opts.submit_burst;
            c.tokens_at = t;
            c.session = std::make_unique<strat::XmrStratumSession>(cid);
            m_clients.emplace(cid, std::move(c));
            m_stats.connections.fetch_add(1, std::memory_order_relaxed);
            m_stats.active.fetch_add(1, std::memory_order_relaxed);
            log("client " + std::to_string(cid) + " connected from " + peer);
        }
    }

    void flush(std::uint64_t cid) {
        Client* c = live(cid);
        if (!c || c->wbuf.empty()) return;
        for (;;) {
            const ssize_t n = ::send(c->fd, c->wbuf.data(), c->wbuf.size(), MSG_NOSIGNAL);
            if (n >= 0) { c->wbuf.erase(0, static_cast<std::size_t>(n)); return; }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            close_client(cid, std::string("send failed: ") + std::strerror(errno));
            return;
        }
    }

    // The most unframed bytes a connection may have waiting here; what is over it waits in its socket.
    std::size_t inbound_cap() const { return 4 * m_opts.max_line_bytes; }

    // The connection's queue is full and submit_burst of its submits went unverified since its last verdict: nothing more
    // of it is read or served until the next one (service_submits), which its queue makes sure of.
    bool reads_no_further(const Client& c) const {
        return !c.pending.empty() && c.displaced >= static_cast<std::size_t>(m_opts.submit_burst);
    }

    void do_read(std::uint64_t cid) {
        Client* c = live(cid);
        if (!c || reads_no_further(*c)) return;
        char buf[8192];
        while (c->rbuf.size() < inbound_cap()) {
            const ssize_t n = ::recv(c->fd, buf, std::min(sizeof(buf), inbound_cap() - c->rbuf.size()), 0);
            if (n > 0) {
                c->rbuf.append(buf, static_cast<std::size_t>(n));
                c->arrived = m_templates.arrival();   // the lines it ends came now
                continue;
            }
            if (n == 0) { close_client(cid, "peer closed"); return; }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            close_client(cid, std::string("recv failed: ") + std::strerror(errno));
            return;
        }
        serve_lines(cid);
    }

    void serve_lines(std::uint64_t cid) {
        // Drain complete newline-framed requests: advance an offset, compact
        // the buffer once at the end (the offset is the client's, `served`: a
        // close in between takes the lines behind it), and resume the '\n'
        // scan of a partial line where the previous read left it (scan_pos).
        // The line cap counts the line without its terminating "\n" or "\r\n".
        for (;;) {
            Client* c = live(cid);
            if (!c) return;                          // dispatch closed us
            const std::size_t rpos = c->served;
            if (reads_no_further(*c)) {              // the lines behind it wait here for its next verdict
                c->rbuf.erase(0, rpos);
                c->served = 0;
                c->scan_pos = 0;
                return;
            }
            const std::size_t nl = c->rbuf.find('\n', std::max(rpos, c->scan_pos));
            if (nl == std::string::npos) {
                if (rpos) c->rbuf.erase(0, rpos);
                c->served = 0;
                c->scan_pos = c->rbuf.size();
                const std::size_t pend = c->rbuf.size();
                const std::size_t cr = (pend && c->rbuf.back() == '\r') ? 1 : 0;
                if (pend - cr > m_opts.max_line_bytes)
                    close_client(cid, "request line too long");
                return;
            }
            c->scan_pos = 0;
            std::size_t len = nl - rpos;
            if (len && c->rbuf[nl - 1] == '\r') --len;   // "\r\n" terminator
            if (len > m_opts.max_line_bytes) {
                close_client(cid, "request line too long");
                return;
            }
            std::string line = c->rbuf.substr(rpos, len);
            c->served = nl + 1;
            if (line.empty()) {
                if (++c->empty_run > m_opts.max_empty_lines) {
                    close_client(cid, "too many empty request lines");
                    return;
                }
                continue;
            }
            c->empty_run = 0;
            dispatch(cid, line);
        }
    }

    // ── the xmrig dialect → X5 server ─────────────────────────────────────
    void dispatch(std::uint64_t cid, const std::string& line) {
        Client* c = live(cid);
        if (!c) return;
        if (!depth_ok(line, m_opts.max_json_depth)) {
            m_stats.malformed.fetch_add(1, std::memory_order_relaxed);
            close_client(cid, "request nested too deep");
            return;
        }
        mj::Value req;
        if (!mj::parse(line, req, static_cast<std::size_t>(m_opts.max_json_depth)) || !req.is_object()) {
            m_stats.malformed.fetch_add(1, std::memory_order_relaxed);
            send_line(cid, strat::StratumDialect::build_error(0, "Malformed request"));
            close_client(cid, "malformed JSON");
            return;
        }
        const std::uint32_t req_id = req_id_of(req["id"]);
        const std::string   method = req["method"].as_string();
        const mj::Value&    params = req["params"];
        strat::XmrStratumSession& s = *c->session;

        if (method == "login") {
            c->login_seen = true;   // NET-DOS: the login deadline is met by the request (a parked login too)
            const std::string login = params["login"].as_string();
            const std::string pass  = params["pass"].as_string();
            const std::string agent = params["agent"].as_string();
            if (s.logged_in()) { close_client(cid, "duplicate login"); return; }   // p2pool semantics
            if (c->parked) {
                // A login sent while a first park waits is closed. A login sent while parked after a failed own job
                // read is the client's retry: the park is dropped (its request id is not answered) and the request
                // goes on as a new login.
                if (c->parked->failed_tid == 0) { close_client(cid, "login while a login is pending"); return; }
                c->parked.reset();
            }
            if (login.empty()) {
                send_line(cid, strat::StratumDialect::build_error(req_id, "Missing login"));
                close_client(cid, "empty login");
                return;
            }
            if (m_login_hook) {
                const LoginDecision d = m_login_hook(login, pass);
                if (!d.refusal.empty()) return refuse_login(cid, req_id, d.refusal);
                c->vote = d.vote;
            }
            strat::TemplateJob peek;
            const bool suspended = m_lane_suspended.load(std::memory_order_acquire);
            if (suspended)
                if (const std::string words = lane_refusal(); !words.empty()) return refuse_login(cid, req_id, words);
            if (suspended || !m_templates.get_job(0, peek)) {
                // No template yet (or the lane is SUSPENDED -- R-C rework-2: the
                // withdrawn job must not be handed out on a reconnect): park,
                // answer when a template is available again (notify_new_template(),
                // the resume edge, or the idle-tick re-probe in service_parked()).
                const auto t = now();
                c->parked = ParkedLogin{req_id, login, agent, t, t, t};
                m_stats.parked_logins.fetch_add(1, std::memory_order_relaxed);
                log("client " + std::to_string(cid) + " login PARKED (" +
                    (suspended ? "lane suspended" : "no template yet") + ") agent='" +
                    log_clip(agent, m_opts.max_log_field) + "'");
                return;
            }
            update_submit_rate(peek);   // VARDIFF: retarget the budget to this tip's lane window
            do_login(cid, req_id, login, agent);
            return;
        }

        if (method == "submit") {
            m_stats.submits.fetch_add(1, std::memory_order_relaxed);
            if (!s.logged_in()) {
                send_line(cid, strat::StratumDialect::build_error(req_id, "Unauthenticated"));
                return;
            }
            queue_submit(cid, req_id, submit_fields(params));   // NET-DOS: budget, duplicate check, bounded queue
            return;
        }

        if (method == "keepalived") {
            send_line(cid, strat::StratumDialect::build_status_ok(req_id));
            return;
        }

        if (method == "getjob") {
            // Legacy CryptoNote-stratum request: acknowledge; then the served-template gate: a session that does not
            // hold m_seen_tid is pushed one job and then holds it; a session that holds it is pushed nothing (no
            // template read, no job built). At most one job per session per template id from getjob.
            if (!s.logged_in()) {
                send_line(cid, strat::StratumDialect::build_error(req_id, "Unauthenticated"));
                return;
            }
            if (m_lane_suspended.load(std::memory_order_acquire)) {   // R-C rework-2
                send_line(cid, strat::StratumDialect::build_error(req_id, "lane suspended: no job"));
                return;
            }
            send_line(cid, strat::StratumDialect::build_status_ok(req_id));
            bool holds = false;
            if (Client* cl = live(cid); cl && m_seen_tid != 0 && push_job(*cl, m_seen_tid, &holds))
                m_stats.job_pushes.fetch_add(1, std::memory_order_relaxed);
            return;
        }

        send_line(cid, strat::StratumDialect::build_error(req_id, "Unknown method"));
    }

    // A login that gets no job here, now or later: the reason, then the close.
    void refuse_login(std::uint64_t cid, std::uint32_t req_id, const std::string& why) {
        send_line(cid, strat::StratumDialect::build_error(req_id, why));
        close_client(cid, "login refused: " + log_clip(why, m_opts.max_log_field));
    }
    std::string lane_refusal() {
        std::lock_guard<std::mutex> g(m_refusal_mtx);
        return m_refusal;
    }

    // `from`: the park this try was taken from (its times go to a re-park after a failed own job read); none for a
    // login request.
    void do_login(std::uint64_t cid, std::uint32_t req_id, const std::string& login,
                  const std::string& agent, const ParkedLogin* from = nullptr) {
        Client* c = live(cid);
        if (!c) return;
        strat::XmrStratumSession& s = *c->session;
        bool ok = false;
        strat::TemplateJob probe;
        {
            // R-C rework-3 (D4): the first job a login hands out is a job push --
            // re-check under the suspend gate; a login that lost the race is
            // PARKED again (served on the resume edge), never handed the job.
            std::lock_guard<std::mutex> g(m_gate_mtx);
            const auto t = now();
            if (m_lane_suspended.load(std::memory_order_acquire)) {
                c->parked = ParkedLogin{req_id, login, agent, t, t, t};
                m_stats.suspended_push_refused.fetch_add(1, std::memory_order_relaxed);
                log("client " + std::to_string(cid) + " login RE-PARKED: lane suspended at the gate (no job handed out)");
                return;
            }
            // STRATUM-RESUME: never let handle_login answer "No job available" --
            // that reply leaves xmrig idle on an open connection for good. A login
            // whose template vanished since the peek is parked again instead, and so
            // is a login whose own job read then finds no job (below).
            if (!m_templates.get_job(0, probe)) {
                c->parked = ParkedLogin{req_id, login, agent, t, t, t};
                log("client " + std::to_string(cid) + " login RE-PARKED: the template source has no job right now");
                return;
            }
            m_seen_tid = probe.template_id;   // the served-template gate's id (getjob)
            if (m_login_reply_hook) m_server.set_login_extra(m_login_reply_hook(c->vote));
            m_bind_vote = c->vote;
            bool no_job = false;
            ok = m_server.handle_login(s, req_id, login, &no_job);
            if (ok && no_job) {
                // The session's own job read found no job after the probe found one (the template moved, or the
                // job's build failed): no reply; parked again under the probe's template id and tried again at
                // another template id. A try taken from the parked set keeps that park's times.
                c->parked = from ? ParkedLogin{req_id, login, agent, from->since, from->noted, from->pinged}
                                 : ParkedLogin{req_id, login, agent, t, t, t};
                c->parked->failed_tid = probe.template_id;
                log("client " + std::to_string(cid) + " login RE-PARKED: no job at template " +
                    std::to_string(probe.template_id) + " (no reply; tried again at another template id)");
                return;
            }
        }
        if (!ok) {
            close_client(cid, "login refused by server");
            return;
        }
        if (s.logged_in()) {
            if (Client* cl = live(cid)) cl->served_tid = probe.template_id;
            m_stats.logins.fetch_add(1, std::memory_order_relaxed);
            const strat::LoginString& ls = s.login();
            log("client " + std::to_string(cid) + " LOGIN OK address=" +
                log_clip(ls.address, m_opts.max_log_field) +
                " worker='" + log_clip(ls.worker, m_opts.max_log_field) + "'" +
                (ls.custom_diff ? " custom_diff=" + std::to_string(*ls.custom_diff) : "") +
                " agent='" + log_clip(agent, m_opts.max_log_field) + "' -> first job sent");
        } else {
            // Not reached while the report is requested above: a login with no job
            // is parked there, and the server's other failures return false.
            log("client " + std::to_string(cid) + " login answered 'No job available'");
        }
    }

    // Answer the parked logins now that a template exists (template id `tid`): every first park, and with `moved`
    // also every login parked after a failed own job read at another template id than `tid`. Each taken park goes
    // with its try (its times kept on a re-park).
    void flush_parked(std::uint32_t tid, bool moved) {
        std::vector<std::pair<std::uint64_t, ParkedLogin>> todo;
        for (auto& [cid, c] : m_clients) {
            if (c.dead || !c.parked) continue;
            const std::uint32_t f = c.parked->failed_tid;
            const bool take = f == 0 || (moved && f != tid);
            if (!take) continue;
            todo.emplace_back(cid, *c.parked);
            c.parked.reset();
        }
        for (auto& [cid, p] : todo) do_login(cid, p.req_id, p.login, p.agent, &p);
    }

    // In a template signal's turn, after the turn's own steps: one more try for each login parked after a failed own
    // job read at another template id than the last one this thread saw (read once, here). A login parked again by
    // one of these tries waits for the next signal.
    void retry_failed_parks() {
        const std::uint32_t seen = m_seen_tid;
        std::vector<std::pair<std::uint64_t, ParkedLogin>> todo;
        for (auto& [cid, c] : m_clients) {
            if (c.dead || !c.parked) continue;
            const std::uint32_t f = c.parked->failed_tid;
            if (f == 0 || f == seen) continue;
            todo.emplace_back(cid, *c.parked);
            c.parked.reset();
        }
        if (todo.empty()) return;
        log("template " + std::to_string(seen) + ": trying " + std::to_string(todo.size()) +
            " login(s) parked after a failed job read");
        for (auto& [cid, p] : todo) do_login(cid, p.req_id, p.login, p.agent, &p);
    }

    // STRATUM-RESUME (idle tick, listener thread). A parked login is kept open
    // -- the pre-fix TTL answered it "No job available", which xmrig (single
    // pool) logs and then idles on the open connection forever, so a miner that
    // logged in during a lane suspension never mined again after the resume.
    // Here: (a) a periodic "still PARKED" note (parked_login_ttl_ms) and a
    // keepalive line (parked_keepalive_ms) so the miner's login-response timer
    // never drops the connection, and (b) while a first park waits, if
    // the lane is not suspended and the template source has a job again, the
    // parked logins are completed now (login_ok + job), even when no
    // notify_new_template() arrives (a transient template gap that ends on the
    // SAME template id is never signalled); a login parked after a failed own
    // job read is taken there only at another template id than its failed one,
    // and does not start this re-probe by itself. (c) In a template signal's
    // turn, after the turn's reads and (b): one more try for each login parked
    // after a failed own job read at another template id than the last one this
    // thread saw. Only parked logins are served here:
    // logged-in sessions are never re-pushed by the tick (no job storm).
    void service_parked() {
        const auto now = this->now();
        const auto every = std::chrono::milliseconds(m_opts.parked_login_ttl_ms);
        const auto ping_every = std::chrono::milliseconds(m_opts.parked_keepalive_ms);
        static constexpr std::string_view kParkedKeepalive =
            "{\"id\":0,\"jsonrpc\":\"2.0\",\"error\":null,\"result\":{\"status\":\"KEEPALIVED\"}}\n";
        std::size_t parked = 0, waiting = 0;
        for (auto& [cid, c] : m_clients) {
            if (c.dead || !c.parked) continue;
            if (m_opts.parked_keepalive_ms > 0 && now - c.parked->pinged >= ping_every) {
                c.parked->pinged = now;
                if (!send_line(cid, kParkedKeepalive) || c.dead || !c.parked) continue;   // closed on a send failure
            }
            ++parked;
            if (c.parked->failed_tid == 0) ++waiting;   // a first park: it starts the re-probe below
            if (m_opts.parked_login_ttl_ms > 0 && now - c.parked->noted >= every) {
                c.parked->noted = now;
                const auto waited = std::chrono::duration_cast<std::chrono::milliseconds>(now - c.parked->since).count();
                log("client " + std::to_string(cid) + " login still PARKED after " + std::to_string(waited) + " ms (" +
                    (m_lane_suspended.load(std::memory_order_acquire) ? "lane suspended" : "no template") +
                    "): kept open, served on the first template");
            }
        }
        if (waiting != 0 && !m_lane_suspended.load(std::memory_order_acquire)) reprobe_parked(parked);
        if (m_signal_turn_tid != 0) {   // a template signal's turn
            if (!m_lane_suspended.load(std::memory_order_acquire)) retry_failed_parks();
            m_signal_turn_tid = 0;
        }
    }

    // (b) of service_parked: the template source has a job again: complete the parked logins it may serve.
    void reprobe_parked(std::size_t parked) {
        strat::TemplateJob peek;
        if (!m_templates.get_job(0, peek)) return;
        m_seen_tid = peek.template_id;   // the served-template gate's id (getjob)
        if (m_hook) m_hook(peek);   // seed prefetch before the first job, as on the template push
        update_submit_rate(peek);   // VARDIFF: retarget the budget to this tip's lane window
        log("template available again (template " + std::to_string(peek.template_id) + "): serving " +
            std::to_string(parked) + " parked login(s)");
        flush_parked(peek.template_id, true);
    }

    // R-C rework-2: the SUSPEND edge, on the listener thread. Withdraw the job: parked logins get "No job available",
    // every live session is closed after a last read of its socket. Its submits stay (close_client) and are verified
    // after the edge: no session waits for a hash. With words (set_lane_refusal) each of them is told those first; this
    // runs once more when words come while the lane is suspended already: then only logins without a session are left.
    void on_suspend_edge() {
        const std::string words = lane_refusal();
        std::vector<std::uint64_t> ids;
        for (auto& [cid, c] : m_clients) if (!c.dead && c.fd >= 0) ids.push_back(cid);   // none after the intake stop
        for (std::uint64_t cid : ids) {
            Client* c = live(cid);
            if (!c) continue;
            if (c->parked) {
                const std::uint32_t rid = c->parked->req_id;
                c->parked.reset();
                send_line(cid, strat::StratumDialect::build_error(rid, words.empty() ? "No job available" : words));
            } else if (!words.empty() && c->session->logged_in()) {
                send_line(cid, word_line(words));
            }
            close_client(cid, words.empty() ? "lane SUSPENDED: job withdrawn (reconnect parks until the lane resumes)"
                                            : "lane SUSPENDED: job withdrawn, the reason told (a login is refused with it)");
            m_stats.suspend_disconnects.fetch_add(1, std::memory_order_relaxed);
        }
        log("lane suspend edge: " + std::to_string(ids.size()) + " session(s) disconnected, job withdrawn, " +
            std::to_string(m_kept_total) + " submit(s) stay to be verified");
    }

    // The NEW-TEMPLATE PUSH, on the listener thread.
    void on_template_changed() {
        if (m_lane_suspended.load(std::memory_order_acquire)) {   // R-C rework-2: never push a job while suspended
            log("template signal ignored: lane suspended (logins stay parked)");
            return;
        }
        strat::TemplateJob peek;
        if (!m_templates.get_job(0, peek)) {
            log("template signal received but the template source has no job");
            return;
        }
        m_seen_tid = peek.template_id;   // the served-template gate's id (getjob)
        m_signal_turn_tid = peek.template_id;   // service_parked tries the logins parked after a failed job read
        if (m_hook) m_hook(peek);   // seed prefetch (may take seconds; miners idle meanwhile)
        update_submit_rate(peek);   // VARDIFF: retarget the budget to this tip's lane window

        // Sessions already logged in get a `job` push; parked logins get their
        // login_ok (which carries the new job) — never both.
        std::vector<std::uint64_t> already;
        for (auto& [cid, c] : m_clients)
            if (!c.dead && c.session && c.session->logged_in()) already.push_back(cid);

        // First parks only: a login parked after a failed own job read is tried in this turn's service_parked.
        flush_parked(peek.template_id, false);

        std::size_t pushed = 0, current = 0;
        for (std::uint64_t cid : already) {
            Client* c = live(cid);
            if (!c) continue;
            bool holds = false;
            if (push_job(*c, peek.template_id, &holds)) ++pushed;   // R-C rework-3 (D4): gated per push
            else if (holds) ++current;
        }
        m_stats.job_pushes.fetch_add(pushed, std::memory_order_relaxed);
        log("template " + std::to_string(peek.template_id) + " height=" + std::to_string(peek.height) +
            " -> job pushed to " + std::to_string(pushed) + " session(s)" +
            (current ? " (" + std::to_string(current) + " already on it)" : ""));
    }

    // R-C rework-3 (D4): ONE lane-job push, gated: the suspend flag is re-checked
    // under m_gate_mtx right before the push (set_lane_suspended flips it under
    // the same lock). The template push can run a seed-prefetch hook for seconds
    // between its entry check and the pushes -- the rework-2 window.
    //
    // STRATUM-RESUME: the template push passes its template id; a session that
    // already holds that template (served_tid) is not pushed it again (*holds).
    // getjob passes m_seen_tid (the served-template gate): every lane-job push is
    // gated by its template id.
    bool push_job(Client& c, std::uint32_t tid, bool* holds) {
        {
            std::lock_guard<std::mutex> g(m_gate_mtx);
            if (m_lane_suspended.load(std::memory_order_acquire)) {
                m_stats.suspended_push_refused.fetch_add(1, std::memory_order_relaxed);
                return false;
            }
            if (tid != 0 && c.served_tid == tid) { *holds = true; return false; }
            m_bind_vote = c.vote;
            m_server.broadcast_job(*c.session);
        }
        // Recorded also when broadcast_job built no job (a getjob included); the next template id serves the session.
        c.served_tid = tid;
        return true;
    }

    // ── NET-DOS (listener thread only, except now()) ──────────────────────
    std::chrono::steady_clock::time_point now() const {
        return m_now_fn ? m_now_fn() : std::chrono::steady_clock::now();
    }

    // The per-connection submit-rate budget refill for `peek` (the current
    // tip), submits/s, the budget set from d_at, and the Monero target that a
    // claim is read by. Listener thread; call on every template peek.
    void update_submit_rate(const strat::TemplateJob& peek) {
        m_mainchain_target = peek.mainchain_target;
        if (m_budget_dirty.exchange(false, std::memory_order_acq_rel)) {
            const std::uint64_t md = m_budget_min_diff.load(std::memory_order_relaxed);
            if (md != 0) {
                m_server.set_min_difficulty(md);
                m_min_diff_effective.store(md, std::memory_order_relaxed);
            }
        }
        const std::uint64_t refill = m_budget_refill.load(std::memory_order_relaxed);
        const double floor = refill ? double(refill) / double(kXmrTargetIntervalS) : m_opts.submit_rate;
        m_submit_rate_effective.store(
            m_opts.submit_vardiff ? vardiff_submit_rate(peek.lane_target, peek.mainchain_target, floor) : floor,
            std::memory_order_relaxed);
    }
    // VARDIFF: 2 x S_t from the tip. s_pool = the pool's share of Monero
    // hashrate = (D_lane / T) / (D_net / 120), D_lane = MAX_TARGET / lane_target,
    // D_net = MAX_TARGET / mainchain_target, so s_pool = 120 x mainchain_target /
    // (T x lane_target). S_t = 2^s x n* / t_W, t_W = COVERAGE x 120 /
    // min(s_pool, 1) (the clamp is the S_t upper bound at s_pool = 100 %); 2^s =
    // the refill per T / 2. No lane/Monero target at the tip (s_pool not
    // computable): `floor`.
    double vardiff_submit_rate(std::uint64_t lane_target, std::uint64_t mainchain_target, double floor) const {
        namespace xc = ::c2pool::v37n::xmr;
        if (lane_target == 0 || mainchain_target == 0) return floor;   // s_pool unknown -> floor
        const double s = 120.0 * double(mainchain_target) /
                         (double(xc::kXmrTargetIntervalS) * double(lane_target));
        if (!(s > 0.0)) return floor;                                  // s_pool unknown -> floor
        const double s_eff = s < 1.0 ? s : 1.0;                        // clamp at s_pool = 100 %
        const double t_W = double(xc::kXmrWindowCoverage) * double(xc::kXmrMoneroBlockIntervalS) / s_eff;
        const std::uint64_t refill = m_budget_refill.load(std::memory_order_relaxed);
        const double two_s = refill ? double(refill) / double(pbs::kStratumRefillFactor)
                                    : double(std::uint64_t(1) << m_opts.min_diff_shift);
        const double S_t = two_s * double(m_opts.vardiff_shares_per_window) / t_W;
        return 2.0 * S_t;
    }

    // Close a connection and ban its address for ban_seconds (an address-less
    // connection -- 127.0.0.1 / ::1 -- is only closed).
    void ban_client(std::uint64_t cid, const std::string& why) {
        Client* c = live(cid);
        if (!c) return;
        m_stats.bans.fetch_add(1, std::memory_order_relaxed);
        if (c->addr && m_opts.ban_seconds > 0) {
            const auto t = now();
            m_bans.ban(c->addr, t, t + std::chrono::seconds(m_opts.ban_seconds));
            log("client " + std::to_string(cid) + " (" + c->peer + ") BANNED for " + std::to_string(m_opts.ban_seconds) +
                " s: " + why);
        } else {
            log("client " + std::to_string(cid) + " (" + c->peer + ") dropped (no address ban): " + why);
        }
        close_client(cid, "banned: " + why);
    }
    void score_share(std::uint64_t cid, bool good, const std::string& why) {
        Client* c = live(cid);
        if (!c) return;
        c->score = std::min(c->score + (good ? m_opts.good_share_points : m_opts.bad_share_points), m_opts.max_score);
        if (!good && c->score <= m_opts.ban_score)
            ban_client(cid, why + " (share score " + std::to_string(c->score) + ")");
    }

    static strat::SubmitFields submit_fields(const mj::Value& params) {
        strat::SubmitFields f;
        f.rpc_id = params["id"].as_string();
        f.job_id = params["job_id"].as_string();
        f.nonce  = params["nonce"].as_string();
        f.result = params["result"].as_string();
        return f;
    }

    // One token of the submit budget back (verify_submit says when; a displaced submit's own: take_submit).
    void give_back(Client& c) const { c.tokens = std::min(m_opts.submit_burst, c.tokens + 1.0); }

    // A (job id, nonce) that this connection has submitted, its job still in the session's ring.
    static bool repeated(const Client& c, const strat::ParsedSubmit& ps) {
        const auto j = c.seen.find(ps.job_id);
        return j != c.seen.end() && j->second.count(ps.nonce) != 0;
    }
    // ... and one that it submits now. At the first one on a job the jobs that have left the ring are forgotten: on those
    // nothing is hashed any more, so nothing on them gives a token back.
    static void remember(Client& c, const strat::ParsedSubmit& ps) {
        const auto [at, first] = c.seen.try_emplace(ps.job_id);
        at->second.insert(ps.nonce);
        if (!first) return;
        strat::XmrStratumSession::SavedJob job;
        for (auto j = c.seen.begin(); j != c.seen.end();) {
            if (j == at || c.session->find_job(j->first, job))
                ++j;
            else
                j = c.seen.erase(j);
        }
    }
    // ... and one that went unverified: it may come again.
    static void forget(Client& c, const std::pair<std::uint32_t, std::uint32_t>& pair) {
        if (const auto j = c.seen.find(pair.first); j != c.seen.end()) j->second.erase(pair.second);
    }

    // The session keeps the job and the template source has it: the submit holds it from now on, as its line is read, until
    // it leaves the queue with its verdict or without one. When its turn comes and the job is gone all the same, it was
    // taken back so that nothing on it is taken.
    void hold_job(const Client& c, std::uint32_t job_id, Client::Pending& p) const {
        strat::XmrStratumSession::SavedJob job;
        if (!c.session->find_job(job_id, job)) return;
        p.hold = m_templates.hold_job(job.template_id, job.extra_nonce);
        if (p.hold) p.job = job;
    }

    // A submit by its job, its nonce and its number (take_over); none: it does not parse, or its session has no such job.
    static std::optional<Unjudged> unjudged(const Client& c, const Client::Pending& p) {
        strat::ParsedSubmit ps;
        strat::XmrStratumSession::SavedJob job;
        if (strat::StratumDialect::parse_submit(p.f, ps) != strat::SubmitError::None) return std::nullopt;
        if (p.job)
            job = *p.job;
        else if (!c.session->find_job(ps.job_id, job))
            return std::nullopt;
        return Unjudged{job.template_id, job.extra_nonce, ps.nonce, p.arrival, p.hold};
    }

    // The submit's `result` claims a Monero block, by the newest template's difficulty. Read for the order only: nobody
    // believes it, the hash that this node computes decides.
    bool claims_block(const strat::ParsedSubmit& ps) const {
        return m_mainchain_target != 0 && m_verifier.meets_target(ps.result, m_mainchain_target);
    }
    // The queued submit that goes when there is no room for another one: the oldest that claims no Monero block, else the
    // oldest.
    static std::size_t first_out(const Client& c) {
        if (c.claims != c.pending.size())
            for (std::size_t i = 0; i < c.pending.size(); ++i)
                if (!c.pending[i].claims) return i;
        return 0;
    }
    // ... and the one that is verified next: the newest that claims a Monero block, else the newest. One that waits for its
    // next try is passed over until then (m_retry). The queue's size: none is due.
    std::size_t first_in(const Client& c) const {
        std::size_t at = c.pending.size();
        for (std::size_t i = c.pending.size(); i-- > 0;) {
            const Client::Pending& p = c.pending[i];
            if (p.waits && !m_retry) continue;
            if (p.claims || c.claims == 0) return i;
            if (at == c.pending.size()) at = i;
        }
        return at;
    }
    // A queued submit is due: one that is no other try, or any once the pause between two tries is over.
    bool retry_due() const { return m_stats.unhashed.load(std::memory_order_relaxed) != 0 && now() >= m_retry_at; }
    bool submits_due() const {
        return m_pending_total > m_stats.unhashed.load(std::memory_order_relaxed) || retry_due();
    }
    // One submit leaves the queue of `c`: verified, displaced or dropped.
    Client::Pending take_out(Client& c, std::size_t i) {
        Client::Pending p = std::move(c.pending[i]);
        c.pending.erase(c.pending.begin() + static_cast<std::ptrdiff_t>(i));
        --m_pending_total;
        if (c.stopped) --m_kept_total;
        if (p.waits) m_stats.unhashed.fetch_sub(1, std::memory_order_relaxed);
        if (p.claims) {
            --c.claims;
            --m_claims;
        }
        return p;
    }
    // ... and comes back to its place `at`, nobody having hashed it: it is tried again (service_submits). Its token is given
    // back now, once: the miner works on meanwhile, and no hash was made.
    void put_back(Client& c, std::size_t at, Client::Pending&& p) {
        if (!p.waits) give_back(c);
        p.waits = true;
        ++m_pending_total;
        if (c.stopped) ++m_kept_total;
        m_stats.unhashed.fetch_add(1, std::memory_order_relaxed);
        if (p.claims) {
            ++c.claims;
            ++m_claims;
        }
        c.pending.insert(c.pending.begin() + static_cast<std::ptrdiff_t>(at), std::move(p));
    }
    // The submit waits in the queue for its next try. Its place there says so, not the jobs that the session still knows
    // (repeated): it can wait far longer than its job stays in the ring.
    static bool waits_again(const Client& c, const strat::ParsedSubmit& ps) {
        const auto pair = std::make_pair(ps.job_id, ps.nonce);
        return std::any_of(c.pending.begin(), c.pending.end(),
                           [&](const Client::Pending& p) { return p.waits && p.pair == pair; });
    }
    // ... and one joins it, the newest (`f` is moved from).
    void put_in(Client& c, std::uint32_t req_id, strat::SubmitFields& f, const strat::ParsedSubmit& ps, bool parsed,
                bool claims) {
        Client::Pending p{req_id, std::move(f), c.arrived, std::nullopt, claims, std::nullopt, nullptr, false};
        if (parsed) {
            remember(c, ps);
            p.pair = std::make_pair(ps.job_id, ps.nonce);
            hold_job(c, ps.job_id, p);
        }
        c.pending.push_back(std::move(p));
        ++m_pending_total;
        if (claims) {
            ++c.claims;
            ++m_claims;
        }
        const std::uint64_t depth = c.pending.size();
        if (depth > m_stats.pending_max.load(std::memory_order_relaxed))
            m_stats.pending_max.store(depth, std::memory_order_relaxed);
    }
    // A submit that its connection's bounds refuse as the connection ends, by the budget's ban or in a last read: when it
    // claims a Monero block it has a place of its own, one for a connection. It needs no token and displaces nobody, so a
    // connection costs one hash more at the most, whether the claim is true or not. One that claims none, or that finds the
    // place taken, is left.
    void keep_claim(Client& c, std::uint32_t req_id, strat::SubmitFields& f, const strat::ParsedSubmit& ps, bool claims) {
        if (!claims || c.end_place_taken) return;
        c.end_place_taken = true;
        put_in(c, req_id, f, ps, true, true);
    }

    // A "submit" of a logged-in session against its connection's bounds: the repeated (job id, nonce) test, the queue
    // bound, one token of the budget; it is queued for service_submits() (`f` is moved from then) or not. With the queue
    // full the first one out goes unverified: a queued one, its token and its pair given back (`displaced`: its request
    // id), or this one (Busy). A repeated one takes a token and displaces nobody. Full: the connection has displaced as
    // many as it may since its last verdict; only a last read meets it, an open connection is not read then. OverBudget: it
    // is the end of an open connection. At both a submit that claims a Monero block may be queued all the same
    // (keep_claim); it is counted as refused like the others. Waits: the same submit is queued already, for a next try,
    // because this node could not hash it; the one that came again is no repeated one, takes no token and is not queued.
    // Counts the verdict; replies, bans and scores nothing: queue_submit() does that, the last read does not.
    enum class Take { Queued, OverBudget, Duplicate, Busy, Full, Waits };
    Take take_submit(Client& c, std::uint32_t req_id, strat::SubmitFields& f, std::optional<std::uint32_t>& displaced) {
        const auto t = now();
        const double dt = std::chrono::duration<double>(t - c.tokens_at).count();
        c.tokens_at = t;
        const double rate = m_submit_rate_effective.load(std::memory_order_relaxed);   // VARDIFF refill
        if (dt > 0) c.tokens = std::min(m_opts.submit_burst, c.tokens + dt * rate);
        strat::ParsedSubmit ps;
        const bool parsed = strat::StratumDialect::parse_submit(f, ps) == strat::SubmitError::None;
        const bool again = parsed && repeated(c, ps);
        if (parsed && waits_again(c, ps)) {
            m_stats.rejected_submits.fetch_add(1, std::memory_order_relaxed);
            return Take::Waits;
        }
        const bool claims = parsed && claims_block(ps);
        if (!again && c.pending.size() >= m_opts.max_pending_submits) {
            m_stats.submits_busy.fetch_add(1, std::memory_order_relaxed);
            m_stats.rejected_submits.fetch_add(1, std::memory_order_relaxed);
            if (reads_no_further(c)) {
                keep_claim(c, req_id, f, ps, claims);
                return Take::Full;
            }
            ++c.displaced;
            if (c.pending.empty() || (!claims && c.claims == c.pending.size())) return Take::Busy;
            const Client::Pending out = take_out(c, first_out(c));
            if (out.pair) forget(c, *out.pair);
            if (!out.waits) give_back(c);
            displaced = out.req_id;
        }
        if (c.tokens < 1.0) {
            m_stats.submits_over_budget.fetch_add(1, std::memory_order_relaxed);
            if (!again) keep_claim(c, req_id, f, ps, claims);
            return Take::OverBudget;
        }
        c.tokens -= 1.0;
        if (again) {
            m_stats.submits_duplicate.fetch_add(1, std::memory_order_relaxed);
            m_stats.rejected_submits.fetch_add(1, std::memory_order_relaxed);
            return Take::Duplicate;
        }
        put_in(c, req_id, f, ps, parsed, claims);
        return Take::Queued;
    }

    // A "submit" of a logged-in session, on the listener thread: over the budget the connection is banned and the
    // submit not verified, unless it claims a Monero block (keep_claim); a repeated (job id, nonce) is refused
    // unverified; the one that goes for want of room in the queue is answered busy.
    void queue_submit(std::uint64_t cid, std::uint32_t req_id, strat::SubmitFields f) {
        Client* c = live(cid);
        if (!c) return;
        std::optional<std::uint32_t> displaced;
        const Take took = take_submit(*c, req_id, f, displaced);
        if (displaced) send_line(cid, strat::StratumDialect::build_error(*displaced, "Busy: share not checked"));
        switch (took) {
            case Take::Queued:
                return;
            case Take::OverBudget:
                m_stats.over_budget_bans.fetch_add(1, std::memory_order_relaxed);
                ban_client(cid, "submit budget exceeded (" + std::to_string(m_opts.submit_burst) + " burst, " +
                                    std::to_string(m_submit_rate_effective.load(std::memory_order_relaxed)) + "/s)");
                return;
            case Take::Duplicate:
                send_line(cid, strat::StratumDialect::build_error(req_id, "Duplicate share"));
                log("client " + std::to_string(cid) + " submit REJECTED: duplicate (job_id=" +
                    log_clip(f.job_id, m_opts.max_log_field) + " nonce=" +
                    log_clip(f.nonce, m_opts.max_log_field) + ")");
                score_share(cid, false, "duplicate share");
                return;
            case Take::Waits:
                send_line(cid, strat::StratumDialect::build_error(
                                   req_id, strat::submit_error_message(strat::SubmitError::CouldNotCheck)));
                return;
            case Take::Busy:
            case Take::Full:
                send_line(cid, strat::StratumDialect::build_error(req_id, "Busy: share not checked"));
                return;
        }
    }

    // Whose queued submit is verified next, in turns: a turn takes one of each connection with one queued. First those
    // with one that claims a Monero block, open or closed, the closed ones together once a turn: so a claim that is not
    // true costs the others one hash a turn at most. Then the open ones, so a live miner waits for no other submit of a
    // closed connection but one already begun; with none due on them, those of the closed ones. None at all: every queued
    // submit waits for its next try. The turn stands meanwhile, so the tries, one a pause, go round the connections.
    std::map<std::uint64_t, Client>::iterator next_due() {
        for (int again = 0; again < 2; ++again) {            // this turn, then the next one
            auto open = m_clients.end(), kept = m_clients.end();
            bool due = false;                                // a connection has one due, whether it had its turn or not
            bool open_due = false;                           // ... an open one
            for (auto it = m_clients.begin(); it != m_clients.end(); ++it) {
                const Client& c = it->second;
                const std::size_t i = c.dead ? c.pending.size() : first_in(c);
                if (i == c.pending.size()) continue;
                due = true;
                open_due = open_due || !c.stopped;
                if (c.turn == m_turn) continue;
                if (c.pending[i].claims && !(c.stopped && m_kept_claim_turn == m_turn)) {
                    if (c.stopped) m_kept_claim_turn = m_turn;
                    return it;
                }
                auto& pick = c.stopped ? kept : open;
                if (pick == m_clients.end()) pick = it;
                if (m_claims == 0 && (!c.stopped || m_pending_total == m_kept_total)) break;   // none goes before it
            }
            if (open != m_clients.end()) return open;
            if (!open_due && kept != m_clients.end()) return kept;
            if (!due) break;
            ++m_turn;
        }
        return m_clients.end();
    }

    // One queued submit verified per call; false: none is due. One that this node could not hash goes back to its place
    // and is tried again.
    bool service_submits() {
        if (!m_pending_total) return false;
        m_retry = retry_due();
        const auto it = next_due();
        if (it == m_clients.end()) return false;
        const std::uint64_t cid = it->first;
        it->second.turn = m_turn;
        const bool waited = reads_no_further(it->second);
        const std::size_t at = first_in(it->second);
        Client::Pending job = take_out(it->second, at);
        if (verify_submit(cid, job)) put_back(it->second, at, std::move(job));
        if (Client* c = held(cid); c && c->stopped && c->pending.empty()) c->dead = true;   // its last one: reap() erases it
        if (waited) serve_lines(cid);   // it has its verdict or its try: the lines that waited for it are served
        return true;
    }

    // The job's seed is asked for again before another try, as at its template: that one try to make its cache may have been
    // the one that failed. A new submit that is read as the pause ends goes before those that wait: it is that try then, and
    // the seed is asked for before it too.
    void ask_seed(const Client::Pending& s) {
        strat::TemplateJob tj;
        if (!m_hook || !s.job || !m_templates.rebuild_blob(s.job->template_id, s.job->extra_nonce, tj)) return;
        try {
            m_hook(tj);
        } catch (const std::exception&) {   // no memory for the cache: the try behind it says so
        }
    }
    // This node could not compute a hash; and it computed one. A log line at the first one and at the end, when none waits.
    // A new share that fails during the pause does not put the next try off.
    void hash_failed() {
        if (const auto t = now(); t >= m_retry_at) m_retry_at = t + std::chrono::milliseconds(m_opts.hash_retry_ms);
        if (!m_hash_fails)
            log("ALARM: this node could not compute a share's RandomX hash (is there memory for its cache?): the share waits "
                "and is tried again every " + std::to_string(m_opts.hash_retry_ms) + " ms, as long as it can count");
        m_hash_fails = true;
    }
    void hash_made() {
        m_retry_at = {};   // the others follow at once, in their turns
        if (m_hash_fails && m_stats.unhashed.load(std::memory_order_relaxed) == 0) {
            m_hash_fails = false;
            log("this node computes RandomX hashes again: no share waits for its hash any more");
        }
    }

    // With the connection closed the submit is verified, and its share and Monero block go to the sink, as with it
    // open: the session (its login) is the entry's, its job the submit's. Only the reply, the score and the ban are the
    // connection's: none is left, so a malformed or low-difficulty submit just leaves the queue.
    // true: this node could not hash it and its share can still count. Nothing was replied; the caller puts it back.
    bool verify_submit(std::uint64_t cid, const Client::Pending& s) {
        Client* c = held(cid);
        if (!c) return false;
        const strat::SubmitFields& f = s.f;
        c->last_reply_error = false;
        c->last_reply_msg.clear();
        c->displaced = 0;   // its verdict comes, whatever it is, or its try was made
        const bool was_closed = c->stopped;   // no reply can fail then: false says malformed
        if (s.waits || m_retry) ask_seed(s);
        strat::SubmitProof proof = strat::SubmitProof::None;
        if (!m_server.handle_submit(*c->session, s.req_id, f, s.arrival, &proof, s.job ? &*s.job : nullptr)) {
            if (was_closed) {
                m_stats.rejected_submits.fetch_add(1, std::memory_order_relaxed);
                log("client " + std::to_string(cid) + " submit REJECTED: malformed fields");
                return false;
            }
            ban_client(cid, "submit rejected at parse level (malformed fields)");
            return false;
        }
        c = held(cid);
        if (!c) return false;
        // after the intake stop nobody can send it again, and no next try is waited for: it goes to the next start (take_over),
        // and so does one with proven work that does not count here: a proven one gets no other error than "Stale share"
        const bool ends = intake_stopped() || m_taken_over;
        const bool unhashed = proof == strat::SubmitProof::NotChecked || proof == strat::SubmitProof::Later;
        if (ends && (unhashed || (proof == strat::SubmitProof::Met && c->last_reply_error)))
            if (const std::optional<Unjudged> u = unjudged(*c, s)) m_unhashed.push_back(*u);
        if (proof == strat::SubmitProof::Later) {
            if (!ends) hash_failed();
            return !ends;
        }
        if (proof == strat::SubmitProof::Met || proof == strat::SubmitProof::Below) hash_made();
        // Its token comes back when its work is proven, and when it has no hash through this node's doing: none could be
        // computed, or its job was taken back while it waited here. No hash was made for it then, so none is wasted. One
        // that waited for another try has its token back already, and pays it when it proves nothing.
        const bool went = proof == strat::SubmitProof::None && s.job.has_value();
        if (s.waits) {
            if (proof == strat::SubmitProof::Below) c->tokens = std::max(0.0, c->tokens - 1.0);
        } else if (proof == strat::SubmitProof::Met || proof == strat::SubmitProof::NotChecked || went) {
            give_back(*c);
        }
        // not judged: the same share may come again and is no repeated one then
        if (proof == strat::SubmitProof::NotChecked && s.pair) forget(*c, *s.pair);
        if (c->last_reply_error) {
            m_stats.rejected_submits.fetch_add(1, std::memory_order_relaxed);
            log("client " + std::to_string(cid) + " submit REJECTED: " +
                log_clip(c->last_reply_msg, m_opts.max_log_field) +
                " (job_id=" + log_clip(f.job_id, m_opts.max_log_field) +
                " nonce=" + log_clip(f.nonce, m_opts.max_log_field) + ")" +
                (s.waits && proof == strat::SubmitProof::NotChecked ? ": tried again until its share could count no more" : ""));
            if (c->last_reply_msg == strat::submit_error_message(strat::SubmitError::LowDiff))
                score_share(cid, false, "low difficulty share");
        } else {
            score_share(cid, true, "");
        }
        return false;
    }

    // ── the words about shares that did not count (tell_not_counted) ───────
    struct Word {
        std::uint64_t client = 0;
        std::string   why;   // empty: a share of it counts
    };
    void queue_word(std::uint64_t client, const std::string& why) {
        if (!m_opts.tell_not_counted || client == 0) return;
        {
            std::lock_guard<std::mutex> lk(m_words_mtx);
            m_words.push_back(Word{client, why});
        }
        wake();
    }
    void service_words() {
        std::vector<Word> words;
        {
            std::lock_guard<std::mutex> lk(m_words_mtx);
            words.swap(m_words);
        }
        for (const Word& w : words) {
            Client* c = live(w.client);
            if (!c) continue;   // closed meanwhile
            if (w.why.empty()) c->told.clear();
            else if (c->told.insert(w.why).second) (void)send_line(w.client, not_counted_line(w.why));
        }
    }

    // A connection that sent no login request within login_timeout_ms is banned. What its socket holds is read right before
    // its own verdict: a check, or the login of the one before it, can take this thread long, and a login that came meanwhile
    // lies unread. Not called after the intake stop.
    void service_login_deadline() {
        if (m_opts.login_timeout_ms <= 0) return;
        const auto t = now();
        const auto limit = std::chrono::milliseconds(m_opts.login_timeout_ms);
        std::vector<std::uint64_t> late;
        for (const auto& [cid, c] : m_clients)
            if (!c.dead && !c.login_seen && t - c.connected >= limit) late.push_back(cid);
        for (std::uint64_t cid : late) {
            do_read(cid);
            const Client* c = live(cid);   // the read may have closed it
            if (!c || c->login_seen) continue;
            m_stats.login_timeouts.fetch_add(1, std::memory_order_relaxed);
            ban_client(cid, "no login within " + std::to_string(m_opts.login_timeout_ms) + " ms");
        }
    }

    // ── members (declaration order == construction order; m_tap before m_server)
    StratumListenerOptions   m_opts;
    strat::ITemplateSource&  m_templates;
    strat::IPowVerifier&     m_verifier;             // claims_block; the hashes are m_server's
    SinkTap                  m_tap;
    strat::XmrStratumServer  m_server;
    TemplateHook             m_hook;
    LoginHook                m_login_hook;           // set before start()
    LoginReplyHook           m_login_reply_hook;     // set before start()
    SessionBinder            m_session_binder;       // set before start()
    std::optional<std::uint32_t> m_bind_vote;        // listener thread: the vote of the session whose job is built
    std::atomic<std::uint64_t> m_budget_min_diff{0}, m_budget_refill{0};   // set_stratum_budget (0 = not set)
    std::atomic<bool>        m_budget_dirty{false};
    std::atomic<std::uint64_t> m_min_diff_effective{0};

    int                      m_listen_fd = -1;
    int                      m_wake[2] = {-1, -1};
    std::atomic<std::uint16_t> m_bound_port{0};
    std::atomic<bool>        m_stop{false};
    std::atomic<bool>        m_running{false};
    std::atomic<bool>        m_template_dirty{false};
    std::atomic<bool>        m_lane_suspended{false};   // R-C (defect 4): lane job withdrawn, none given out
    std::atomic<bool>        m_suspend_kick{false};     // R-C rework-2: suspend edge pending on the listener thread
    std::mutex               m_gate_mtx;                // R-C rework-3 (D4): the suspend gate (flip vs push; a hand-off holds it)
    std::mutex               m_refusal_mtx;             // m_refusal alone; no other lock is taken under it
    std::string              m_refusal;                 // the door's words while the lane is suspended (set_lane_refusal)
    std::thread              m_thread;

    std::map<std::uint64_t, Client> m_clients;   // listener thread only
    std::uint64_t            m_next_cid = 0;
    // Listener thread only: the template id of the last successful template read on this thread (the template
    // push's peek, a login's probe, the idle-tick re-probe); 0: none yet (getjob pushes nothing).
    std::uint32_t            m_seen_tid = 0;
    // Listener thread only: set by a template signal's turn where its peek answered (the peek's id), cleared by that
    // turn's service_parked after its tries of the logins parked after a failed job read; 0: not a signal's turn.
    std::uint32_t            m_signal_turn_tid = 0;

    AtomicStats              m_stats;
    mutable std::mutex       m_log_mtx;
    std::deque<std::string>  m_log;
    std::mutex               m_words_mtx;
    std::vector<Word>        m_words;                  // guarded by m_words_mtx; taken once per pass (service_words)

    // NET-DOS
    NowFn                    m_now_fn;                 // set before start()
    ::c2pool::v37n::net::AddrBanTable m_bans;
    std::size_t              m_pending_total = 0;      // submits queued, all connections (listener thread)
    std::size_t              m_kept_total = 0;         // ... those of closed connections among them
    std::size_t              m_claims = 0;             // ... those that claim a Monero block among them
    std::vector<Unjudged>    m_unhashed;               // left the queue after the intake stop with no hash, or proven and stale: at most what was queued
    bool                     m_taken_over = false;     // take_over() was called since the start
    std::uint64_t            m_mainchain_target = 0;   // the newest template's Monero target (0: none)
    std::uint64_t            m_turn = 1;               // the turn of service_submits() (next_due)
    std::uint64_t            m_kept_claim_turn = 0;    // the last turn in which a closed connection's claim went first
    std::chrono::steady_clock::time_point m_retry_at{};   // the next try of a submit that this node could not hash
    bool                     m_retry = false;          // ... it has come, for this pass (service_submits)
    bool                     m_hash_fails = false;     // the ALARM line was said, the line of its end not yet

    // INTAKE STOP (stop_intake): set once; close_intake() reports the sockets closed under m_intake_mtx
    std::atomic<bool>        m_intake_stop{false};
    std::mutex               m_intake_mtx;
    std::condition_variable  m_intake_cv;
    bool                     m_intake_seen = false;    // guarded by m_intake_mtx
    std::chrono::steady_clock::time_point m_refusal_logged{};
    std::optional<std::chrono::steady_clock::time_point> m_full_logged;   // the last line about a taken last place
    // VARDIFF: the submit-rate budget refill in force (submits/s). Written on
    // the listener thread from the tip (update_submit_rate), read there in
    // queue_submit and from any thread via submit_rate_effective().
    std::atomic<double>      m_submit_rate_effective{0.0};
};

// The status block's line about the miners' door: the submits that went unchecked, the connections that were banned and
// the ones that were refused at once, all since the start. `places`: max_clients.
inline std::string stratum_door_line(const StratumListenerStats& s, std::size_t places) {
    const auto n = [](std::uint64_t v) { return std::to_string(v); };
    return "  miners' door: not checked busy=" + n(s.submits_busy) + " repeated=" + n(s.submits_duplicate) + " over-budget=" +
           n(s.submits_over_budget) + " | bans=" + n(s.bans) + " (over budget " + n(s.over_budget_bans) + ", no login " +
           n(s.login_timeouts) + ") | refused banned=" + n(s.refused_banned) + " no-place=" + n(s.refused_full) + " (places " +
           std::to_string(s.active) + " of " + std::to_string(places) + " taken)" +
           (s.unhashed != 0 ? " | wait for this node's hash=" + n(s.unhashed) : std::string());
}

// THE PORT OF A LISTENER WHOSE LOOP ENDED BY ITSELF, opened again by the loop of the thread that owns the listener: one
// try (StratumListener::reopen) per `every_ms`, however often that loop passes; the caller gives the time (monotonic
// milliseconds). A try that finds the port taken verifies queued submits for one such interval, and the caller waits for
// that. Its lines go to `say`: one when the end is seen, one for each new reason why the port is not open, one when it
// listens again. A listener that was never started, or was stopped, is left alone.
class PortReopener {
public:
    explicit PortReopener(std::uint64_t every_ms) : m_every_ms(every_ms) {}

    // `l`: a StratumListener.
    template <class Listener, class Say>
    void pass(Listener& l, std::uint64_t now_ms, Say&& say) {
        if (!m_down && !l.ended()) return;
        if (m_tried && now_ms < m_tried_ms + m_every_ms) return;
        m_tried = true;
        m_tried_ms = now_ms;
        if (!m_down)
            say("ALARM: stratum: the listener's thread has ended: its miners are disconnected; the port will be opened again "
                "and the shares it had read will be judged");
        m_down = true;
        const std::string e = l.reopen(std::chrono::milliseconds(m_every_ms));
        if (e.empty()) {
            m_down = false;
            m_why.clear();
            say("stratum: listening again on " + l.options().bind_host + ":" + std::to_string(l.bound_port()));
        } else if (e != m_why) {
            m_why = e;
            say("ALARM: stratum: the miners' port is not open: " + e + "; tried again every " + std::to_string(m_every_ms) +
                " ms");
        }
    }

private:
    std::uint64_t m_every_ms;
    std::uint64_t m_tried_ms = 0;
    bool          m_tried = false;   // m_tried_ms is a try's time
    bool          m_down = false;    // the end was seen and the port is not open again yet
    std::string   m_why;             // the last reason said
};

} // namespace c2pool::v37n::xmr::o2
