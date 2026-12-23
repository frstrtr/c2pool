// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026, The c2pool developers (frstrtr/c2pool)
//
// This file is part of c2pool and is distributed under the terms of the GNU
// Affero General Public License, version 3 or (at your option) any later
// version. See COPYING in the repository root.
//
// ===========================================================================
// src/c2pool/v37/test/v37_xmr_lane_suspend_selfcheck.cpp   (R-C rework-2)
//
// The stratum side of LANE SUSPEND, over a real loopback socket. Before the
// rework, set_lane_suspended() was only an atomic flip: nothing was pushed, a
// connected miner kept hashing the withdrawn (stale-root) job, a reconnect was
// handed the same job at login. The suspension is driven by hold() through
// LaneSuspendState and apply_lane_gate, as the serve loop drives it. Proves:
//   LS1  a logged-in session gets a job;
//   LS2  the suspend EDGE (hold() rises) disconnects it (the job is withdrawn),
//        counted once;
//   LS3  repeated passes with hold() still set are not new edges;
//   LS4  a login while held is PARKED (no job handed out);
//   LS6  the RESUME edge (hold() clears) serves the parked login a fresh job.
// R-C rework-3:
//   LS8  (D4) a template push whose seed-prefetch hook is running when the
//        lane suspends pushes NO job afterwards (rework-2 pushed it);
//   LS9  (D4) set_lane_suspended(true) does not return while a share hand-off
//        is in flight, and no share is handed off after it returns;
//   LS10 the lane-suspend state machine counts every cause (hold, fork-fuse)
//        on its own rising edge (FORK-FUSE during a HOLD suspension is
//        counted) and resumes only when every cause is clear;
//   LS11 the launch order's cause (a job at the first position out, the order
//        no longer counts) closes a session as a HOLD does, parks a login and
//        serves it a fresh job when the order counts again;
//   LS12 that cause with each of the two others: counted on its own edge,
//        named in the line, the lane resumes when every cause is clear;
//   LS13 the rule of the cause (launch_jobs): at the first position the jobs
//        are withdrawn while the order waits and the lane suspends when it
//        cannot count again; a suspended lane stays so until the order counts,
//        above the first position until a template is built; never for a node
//        that gave no job;
//   LS14 a withdrawn template with the lane open: the session stays, its share
//        is answered "Stale share" and reaches no sink, a Monero block on the
//        job goes out, a login parks; the next template serves both.
//   LS15 the late node's cause and its line; while it stands the launch order
//        says nothing (launch_jobs);
//   LS16 the cause of a program without the pool's new rules, and which causes
//        have words for the door: those that end with the owner's new program,
//        too little room (LS18) and broken data (LS19);
//   LS17 the door with words: the edge says them to a session before its
//        connection closes, a login is refused with them and closed, one parked
//        for another cause gets them when that cause joins; without them, and
//        when the lane is open again, all is as before;
//   LS18 the cause of a node without room on its disk to take over the pool's
//        chain: its words, and the lane resumes with the room;
//   LS19 the cause of a node whose data is broken: once there it stays, also
//        when its flag falls; its words for the door, before every other
//        cause's, and the owner's line; a session is told and closed, and a
//        login is refused, also after the flag fell.
// Stub template source + stub verifier (no RandomX). Port 5771 (loopback;
// falls back to an ephemeral port if taken).
// Nonzero exit on any failure.
// ===========================================================================
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

#include <atomic>
#include <condition_variable>
#include <mutex>

#include "c2pool/v37/xmr/xmr_lane_resume_fresh.hpp"
#include "c2pool/v37/xmr/xmr_lane_suspend_state.hpp"
#include "c2pool/v37/xmr/xmr_stratum_listener.hpp"

namespace strat = ::v37::xmr::stratum;

namespace {

struct StubTemplates final : strat::ITemplateSource {
    bool get_job(std::uint32_t extra_nonce, strat::TemplateJob& out) override {
        out.blob.assign(76, 0);
        out.blob[0] = 16;   // major
        out.blob[70] = static_cast<std::uint8_t>(extra_nonce);
        out.template_id = 7;
        out.height = 100;
        out.mainchain_target = 1;
        out.lane_target = 1;
        out.monero_major_version = 16;
        return true;
    }
    bool rebuild_blob(std::uint32_t, std::uint32_t en, strat::TemplateJob& out) override { return get_job(en, out); }
    std::uint32_t max_extra_nonces() const override { return 16; }
};
struct StubVerifier final : strat::IPowVerifier {
    bool randomx_hash(const std::uint8_t*, std::size_t, std::uint64_t, const std::array<std::uint8_t, strat::HASH_SIZE>&,
                      std::array<std::uint8_t, strat::HASH_SIZE>& out, bool) override { out.fill(0xff); return true; }
    bool meets_target(const std::array<std::uint8_t, strat::HASH_SIZE>&, std::uint64_t) const override { return false; }
};
struct CountingSink final : strat::IShareSink {
    int shares = 0, blocks = 0;
    void on_accepted_share(const strat::AcceptedShare&) override { ++shares; }
    void submit_network_block(std::uint32_t, std::uint32_t, std::uint32_t) override { ++blocks; }
};

int connect_to(std::uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) { ::close(fd); return -1; }
    return fd;
}
void send_line(int fd, const std::string& s) { const std::string l = s + "\n"; (void)!::write(fd, l.data(), l.size()); }
// Read until a newline, EOF (returns "<EOF>") or the timeout (returns "").
std::string read_line(int fd, int timeout_ms) {
    std::string buf;
    const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    while (std::chrono::steady_clock::now() < until) {
        pollfd p{fd, POLLIN, 0};
        const int rc = ::poll(&p, 1, 50);
        if (rc <= 0) continue;
        char c;
        const ssize_t n = ::read(fd, &c, 1);
        if (n == 0) return buf.empty() ? "<EOF>" : buf;
        if (n < 0) return "<EOF>";
        if (c == '\n') return buf;
        buf.push_back(c);
    }
    return buf;
}
// The outer limit of a wait for an event (a reply, a close, a counter): far above what a busy machine needs; it is
// reached only when the event never comes. A window in which something must NOT happen keeps its own short time.
constexpr int kEventLimitMs = 30000;

// Polls `done` until it holds or the outer limit passes; returns whether it held.
template <class Pred>
bool wait_for_event(Pred done) {
    const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(kEventLimitMs);
    while (!done()) {
        if (std::chrono::steady_clock::now() >= until) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return true;
}

const char* kLogin = R"({"id":1,"jsonrpc":"2.0","method":"login","params":{"login":"4TESTADDRESS.w1","pass":"x","agent":"selfcheck/1"}})";

// A one-shot latch: wait() blocks until open().
struct Latch {
    std::mutex m; std::condition_variable cv; bool is_open = false;
    void open() { { std::lock_guard<std::mutex> g(m); is_open = true; } cv.notify_all(); }
    void wait() { std::unique_lock<std::mutex> g(m); cv.wait(g, [&] { return is_open; }); }
};
// Templates whose lane target (2) differs from the mainchain target (1), so a
// verifier that meets only target 2 produces SHARES, never network blocks.
struct ShareTemplates final : strat::ITemplateSource {
    bool get_job(std::uint32_t extra_nonce, strat::TemplateJob& out) override {
        out.blob.assign(76, 0); out.blob[0] = 16; out.blob[70] = static_cast<std::uint8_t>(extra_nonce);
        out.template_id = 9; out.height = 100; out.mainchain_target = 1; out.lane_target = 2;
        out.monero_major_version = 16; return true;
    }
    bool rebuild_blob(std::uint32_t, std::uint32_t en, strat::TemplateJob& out) override { return get_job(en, out); }
    std::uint32_t max_extra_nonces() const override { return 16; }
};
struct ShareVerifier final : strat::IPowVerifier {
    bool randomx_hash(const std::uint8_t*, std::size_t, std::uint64_t, const std::array<std::uint8_t, strat::HASH_SIZE>&,
                      std::array<std::uint8_t, strat::HASH_SIZE>& out, bool) override { out.fill(0x01); return true; }
    bool meets_target(const std::array<std::uint8_t, strat::HASH_SIZE>&, std::uint64_t t) const override { return t == 2; }
};
// The inner sink of LS9: the first share blocks inside the hand-off until released.
struct BlockingSink final : strat::IShareSink {
    std::atomic<int> shares{0}, blocks{0};
    Latch entered, release;
    void on_accepted_share(const strat::AcceptedShare&) override {
        if (shares.load() == 0) { entered.open(); release.wait(); }
        ++shares;
    }
    void submit_network_block(std::uint32_t, std::uint32_t, std::uint32_t) override { ++blocks; }
};
// A template source as PathbJobSource::clear() leaves it: no new job, and the issued job still rebuilt, flagged withdrawn.
struct WithdrawnTemplates final : strat::ITemplateSource {
    std::atomic<bool> withdrawn{false};
    std::atomic<std::uint32_t> tid{9};
    static void fill(std::uint32_t extra_nonce, strat::TemplateJob& out) {
        out.blob.assign(76, 0); out.blob[0] = 16; out.blob[70] = static_cast<std::uint8_t>(extra_nonce);
        out.height = 100; out.mainchain_target = 1; out.lane_target = 2; out.monero_major_version = 16;
    }
    bool get_job(std::uint32_t extra_nonce, strat::TemplateJob& out) override {
        if (withdrawn.load()) return false;
        fill(extra_nonce, out);
        out.template_id = tid.load();
        return true;
    }
    bool rebuild_blob(std::uint32_t id, std::uint32_t extra_nonce, strat::TemplateJob& out) override {
        fill(extra_nonce, out);
        out.template_id = id;
        out.withdrawn = withdrawn.load();
        return true;
    }
    std::uint32_t max_extra_nonces() const override { return 16; }
};
struct AnyVerifier final : strat::IPowVerifier {  // every hash meets every target
    bool randomx_hash(const std::uint8_t*, std::size_t, std::uint64_t, const std::array<std::uint8_t, strat::HASH_SIZE>&,
                      std::array<std::uint8_t, strat::HASH_SIZE>& out, bool) override { out.fill(0x01); return true; }
    bool meets_target(const std::array<std::uint8_t, strat::HASH_SIZE>&, std::uint64_t) const override { return true; }
};
struct AtomicSink final : strat::IShareSink {
    std::atomic<int> shares{0}, blocks{0};
    void on_accepted_share(const strat::AcceptedShare&) override { ++shares; }
    void submit_network_block(std::uint32_t, std::uint32_t, std::uint32_t) override { ++blocks; }
};
std::string job_id_of(const std::string& line) {
    const std::string k = "\"job_id\":\"";
    const std::size_t p = line.find(k);
    if (p == std::string::npos) return "";
    const std::size_t b = p + k.size(), e = line.find('"', b);
    return e == std::string::npos ? "" : line.substr(b, e - b);
}

} // namespace

int main() {
    StubTemplates tpl; StubVerifier ver; CountingSink sink;
    c2pool::v37n::xmr::o2::StratumListenerOptions lo;
    lo.bind_host = "127.0.0.1"; lo.bind_port = 5771; lo.parked_login_ttl_ms = 60000;
    // 5771 first; if it is taken (a concurrent CI leg on the same host) fall back
    // to an ephemeral port rather than flake.
    {
        c2pool::v37n::xmr::o2::StratumListener probe(tpl, ver, sink, lo);
        if (!probe.bind().empty()) lo.bind_port = 0;
        probe.stop();
    }
    c2pool::v37n::xmr::o2::StratumListener L(tpl, ver, sink, lo);
    int fails = 0, n = 0;
    auto check = [&](const char* name, bool ok, const std::string& detail = {}) {
        ++n; if (!ok) ++fails;
        std::printf("  [%s] %s%s%s\n", ok ? "PASS" : "FAIL", name, detail.empty() ? "" : "  -- ", detail.c_str());
    };
    std::printf("== v37_xmr_lane_suspend_selfcheck ==\n");
    if (std::string e = L.bind(); !e.empty()) { std::printf("  [FAIL] bind: %s\n", e.c_str()); return 1; }
    L.notify_new_template();
    L.start();

    const int c1 = connect_to(L.bound_port());
    send_line(c1, kLogin);
    const std::string r1 = read_line(c1, kEventLimitMs);
    check("LS1 logged-in session is handed a job", r1.find("\"job\"") != std::string::npos, r1.substr(0, 60));

    // The serve loop's pass: hold() -> LaneSuspendState -> apply_lane_gate.
    c2pool::v37n::xmr::LaneSuspendState lane;
    auto hold_pass = [&](bool hold) {
        const auto e = lane.update(hold, false);
        (void)c2pool::v37n::xmr::apply_lane_gate(L, lane.suspended(), [] { return true; });
        return e;
    };

    const auto h1 = hold_pass(true);
    const std::string r2 = read_line(c1, kEventLimitMs);
    // The listener counts the edge and the disconnect (the count follows the close the session saw).
    (void)wait_for_event([&] { const auto s = L.stats(); return s.suspend_edges >= 1 && s.suspend_disconnects >= 1; });
    const auto s1 = L.stats();
    check("LS2 the suspend EDGE (hold) disconnects the session (job withdrawn), counted", h1.suspend_edge &&
          h1.causes == c2pool::v37n::xmr::LaneSuspendState::kHold && r2 == "<EOF>" && s1.suspend_edges == 1 &&
          s1.suspend_disconnects == 1, "read=" + r2 + " edges=" + std::to_string(s1.suspend_edges) +
          " disconnects=" + std::to_string(s1.suspend_disconnects));
    ::close(c1);

    const auto h2 = hold_pass(true);
    const auto h3 = hold_pass(true);
    check("LS3 repeated passes with hold set are not a new edge", !h2.suspend_edge && !h3.suspend_edge &&
          lane.n_suspend == 1 && lane.n_hold == 1 && L.stats().suspend_edges == 1);

    const int c2 = connect_to(L.bound_port());
    send_line(c2, kLogin);
    const std::string r3 = read_line(c2, 800);
    check("LS4 a login while suspended is PARKED (the withdrawn job is never handed out)", r3.empty(), "read=" + r3.substr(0, 60));

    const auto h4 = hold_pass(false);
    const std::string r5 = read_line(c2, kEventLimitMs);
    check("LS6 the RESUME edge (hold cleared) serves the parked login a fresh job", h4.resume_edge &&
          r5.find("\"job\"") != std::string::npos, r5.substr(0, 60));

    // the same pass with the launch order's cause
    auto launch_pass = [&](bool over) {
        const auto e = lane.update(false, false, over);
        (void)c2pool::v37n::xmr::apply_lane_gate(L, lane.suspended(), [] { return true; });
        return e;
    };
    const auto l1 = launch_pass(true);
    const std::string r6 = read_line(c2, 3000);
    // The listener counts the disconnect after the close the session saw: wait for the count (outer limit 30 s, reached
    // only when it never comes).
    for (const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(30);
         L.stats().suspend_disconnects < 2 && std::chrono::steady_clock::now() < until;)
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    const auto s2 = L.stats();
    ::close(c2);
    const int c3 = connect_to(L.bound_port());
    send_line(c3, kLogin);
    const std::string r7 = read_line(c3, 800);
    const auto l2 = launch_pass(false);
    const std::string r8 = read_line(c3, 3000);
    check("LS11 a launch order that stopped counting closes the session, parks a login, and resumes with a fresh job",
          l1.suspend_edge && l1.causes == c2pool::v37n::xmr::LaneSuspendState::kLaunchOver && r6 == "<EOF>" &&
          s2.suspend_edges == 2 && s2.suspend_disconnects == 2 && r7.empty() && l2.resume_edge &&
          r8.find("\"job\"") != std::string::npos, "read=" + r6 + " edges=" + std::to_string(s2.suspend_edges) +
          " disconnects=" + std::to_string(s2.suspend_disconnects) + " parked=" + r7.substr(0, 60));
    ::close(c3);

    L.stop();
    check("LS7 no share / block reached the sink during the exercise", sink.shares == 0 && sink.blocks == 0);

    // ── LS8 (D4): the template-push window ─────────────────────────────────
    {
        StubTemplates t8; StubVerifier v8; CountingSink s8;
        c2pool::v37n::xmr::o2::StratumListenerOptions o8 = lo; o8.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L8(t8, v8, s8, o8);
        Latch hook_in, hook_go; std::atomic<int> hook_calls{0};
        L8.set_template_hook([&](const strat::TemplateJob&) {
            if (hook_calls.fetch_add(1) == 1) { hook_in.open(); hook_go.wait(); }   // block the 2nd push (the 1st serves the login)
        });
        if (std::string e = L8.bind(); !e.empty()) { check("LS8 bind", false, e); return 1; }
        L8.notify_new_template(); L8.start();
        const int c = connect_to(L8.bound_port());
        send_line(c, kLogin);
        const std::string first = read_line(c, kEventLimitMs);
        const auto pushes0 = L8.stats().job_pushes;
        L8.notify_new_template();          // the listener enters the hook and blocks there
        hook_in.wait();
        L8.set_lane_suspended(true);       // returns at once: the hook does not hold the gate
        hook_go.open();                    // the template push resumes AFTER the flip
        std::string got, l;
        while ((l = read_line(c, kEventLimitMs)) != "<EOF>" && !l.empty()) got += l;
        // The resumed template push has reached the re-checked gate and been refused.
        (void)wait_for_event([&] { return L8.stats().suspended_push_refused >= 1; });
        const auto s8s = L8.stats();
        check("LS8 D4: a template push whose seed-prefetch hook straddles the suspend flip pushes NO job afterwards (gate re-checked per push); the session sees only the disconnect",
              first.find("\"job\"") != std::string::npos && got.find("\"job\"") == std::string::npos &&
              s8s.job_pushes == pushes0 && s8s.suspended_push_refused >= 1,
              "after-flip read='" + got.substr(0, 60) + "' pushes " + std::to_string(pushes0) + "->" + std::to_string(s8s.job_pushes) +
              " gate_refused=" + std::to_string(s8s.suspended_push_refused));
        ::close(c);
        L8.stop();
    }

    // ── LS9 (D4): the share hand-off window ────────────────────────────────
    {
        ShareTemplates t9; ShareVerifier v9; BlockingSink s9;
        c2pool::v37n::xmr::o2::StratumListenerOptions o9 = lo; o9.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L9(t9, v9, s9, o9);
        if (std::string e = L9.bind(); !e.empty()) { check("LS9 bind", false, e); return 1; }
        L9.notify_new_template(); L9.start();
        const int c = connect_to(L9.bound_port());
        send_line(c, kLogin);
        const std::string first = read_line(c, kEventLimitMs);
        const std::string jid = job_id_of(first);
        send_line(c, std::string(R"({"id":2,"jsonrpc":"2.0","method":"submit","params":{"id":"1","job_id":")") + jid +
                     R"(","nonce":"01000000","result":")" + std::string(64, '0') + R"("}})");
        s9.entered.wait();                 // the share is INSIDE the hand-off (validated, not yet accepted)
        std::atomic<bool> returned{false}; int shares_at_return = -1;
        std::thread flipper([&] { L9.set_lane_suspended(true); shares_at_return = s9.shares.load(); returned.store(true); });
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        const bool blocked_while_in_flight = !returned.load();
        s9.release.open();
        flipper.join();
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
        const int shares_final = s9.shares.load();
        check("LS9 D4: set_lane_suspended(true) does NOT return while a share hand-off is in flight (serialized by the suspend gate); the in-flight share completed BEFORE the flip returned and nothing was handed off after it",
              !jid.empty() && blocked_while_in_flight && shares_at_return == 1 && shares_final == 1 && s9.blocks.load() == 0,
              "jid=" + jid + " blocked=" + std::to_string(blocked_while_in_flight) + " shares@return=" + std::to_string(shares_at_return) +
              " final=" + std::to_string(shares_final));
        ::close(c);
        L9.stop();
    }

    // ── LS10: the lane-suspend state machine (hold, fork-fuse) ─────────────
    {
        using S = c2pool::v37n::xmr::LaneSuspendState;
        S st;
        auto e1 = st.update(true, false);    // HOLD
        auto e2 = st.update(true, true);     // FORK-FUSE while held
        auto e3 = st.update(false, true);    // hold clears, fork-fuse still holds the lane
        auto e4 = st.update(false, false);   // fork-fuse clears -> RESUME
        auto e5 = st.update(false, true);    // FORK-FUSE alone -> suspend
        auto e6 = st.update(true, true);     // hold joins the fork-fuse suspension
        auto e7 = st.update(false, false);   // both clear -> RESUME
        check("LS10 every cause counted on ITS OWN rising edge -- FORK-FUSE during a HOLD suspension is counted; the lane resumes only when every cause (hold, fork-fuse) is clear",
              e1.suspend_edge && e1.causes == S::kHold && !e2.suspend_edge && (e2.added & S::kForkFuse) &&
              !e3.resume_edge && e3.causes == S::kForkFuse && e4.resume_edge && e5.suspend_edge && e5.causes == S::kForkFuse &&
              (e6.added & S::kHold) && !e6.suspend_edge && e7.resume_edge && st.n_hold == 2 && st.n_fork_fuse == 2 &&
              st.n_resume == 2 && st.n_suspend == 2 && S::names(e6.causes) == "hold+fork-fuse",
              "n hold/fork-fuse/resume/suspend=" + std::to_string(st.n_hold) + "/" + std::to_string(st.n_fork_fuse) + "/" +
              std::to_string(st.n_resume) + "/" + std::to_string(st.n_suspend));
    }

    // ── LS12, LS13: the launch order's cause ───────────────────────────────
    {
        using S = c2pool::v37n::xmr::LaneSuspendState;
        S st;
        auto e1 = st.update(false, false, true);   // the launch order stopped counting -> suspend
        auto e2 = st.update(true, false, true);    // HOLD joins
        auto e3 = st.update(true, false, false);   // the order counts again, the hold still holds the lane
        auto e4 = st.update(false, false, false);  // the hold clears -> RESUME
        auto e5 = st.update(false, true, true);    // FORK-FUSE and the launch order together -> one suspend
        auto e6 = st.update(false, false, true);   // FORK-FUSE clears
        auto e7 = st.update(false, false, false);  // -> RESUME
        check("LS12 the launch order's cause with each of the two others: its own edge, its own name, resumed when every cause is clear",
              e1.suspend_edge && e1.causes == S::kLaunchOver && !e2.suspend_edge && e2.added == S::kHold &&
              !e3.resume_edge && e3.cleared == S::kLaunchOver && e3.causes == S::kHold && e4.resume_edge && e5.suspend_edge &&
              e5.added == (S::kForkFuse | S::kLaunchOver) && !e6.resume_edge && e6.causes == S::kLaunchOver && e7.resume_edge &&
              st.n_launch_over == 2 && st.n_hold == 1 && st.n_fork_fuse == 1 && st.n_suspend == 2 && st.n_resume == 2 &&
              S::names(e1.causes) == "launch-order-over" && S::names(e2.causes) == "hold+launch-order-over" &&
              S::names(e5.causes) == "fork-fuse+launch-order-over",
              "n launch/hold/fork-fuse=" + std::to_string(st.n_launch_over) + "/" + std::to_string(st.n_hold) + "/" +
              std::to_string(st.n_fork_fuse) + " names=" + S::names(e2.causes) + "," + S::names(e5.causes));
    }
    {
        using c2pool::v37n::xmr::LaunchJobs;
        using c2pool::v37n::xmr::launch_jobs;
        constexpr LaunchJobs S = LaunchJobs::Stand, W = LaunchJobs::Withdrawn, O = LaunchJobs::Over;
        bool first = true, kept = true, above = true, never = true;
        for (const LaunchJobs was : {S, W, O})
            for (const bool works : {false, true})
                for (const bool again : {false, true}) {
                    first = first && launch_jobs(was, true, false, false, true, works) == O
                            && launch_jobs(was, true, true, again, true, works) == S;
                    kept = kept && launch_jobs(was, true, false, true, true, works) == (was == O ? O : W);
                    for (const bool counts : {false, true}) {
                        never = never && launch_jobs(was, true, counts, again, false, works) == S;
                        above = above && launch_jobs(was, false, counts, again, true, works) == (was == O && !works ? O : S);
                    }
                }
        check("LS13 the rule: at the first position on while the order cannot count again and off when it counts; above it kept until "
              "a template is built; nothing for a node that gave no job", first && above && never);
        check("LS13 the rule: an order that waits withdraws the jobs and suspends nothing; a suspended lane stays so for it", kept);
    }

    // ── LS14: a withdrawn template, the lane open ──────────────────────────
    {
        WithdrawnTemplates t14; AnyVerifier v14; AtomicSink s14;
        c2pool::v37n::xmr::o2::StratumListenerOptions o14 = lo; o14.bind_port = 0;
        c2pool::v37n::xmr::o2::StratumListener L14(t14, v14, s14, o14);
        if (std::string e = L14.bind(); !e.empty()) { check("LS14 bind", false, e); return 1; }
        L14.notify_new_template(); L14.start();
        const int c = connect_to(L14.bound_port());
        send_line(c, kLogin);
        const std::string jid = job_id_of(read_line(c, 3000));
        t14.withdrawn.store(true);
        send_line(c, std::string(R"({"id":2,"jsonrpc":"2.0","method":"submit","params":{"id":"1","job_id":")") + jid +
                     R"(","nonce":"01000000","result":")" + std::string(64, '0') + R"("}})");
        const std::string told = read_line(c, 3000);
        const int blocks = s14.blocks.load(), shares = s14.shares.load();
        const int c2 = connect_to(L14.bound_port());
        send_line(c2, kLogin);
        const std::string parked = read_line(c2, 800);
        t14.tid.store(10);
        t14.withdrawn.store(false);
        L14.notify_new_template();
        const std::string again = read_line(c, 3000), first = read_line(c2, 3000);
        const auto st = L14.stats();
        check("LS14 a withdrawn template with the lane open: the share is answered \"Stale share\" and reaches no sink, the Monero block on "
              "the job goes out", !jid.empty() && told.find("Stale share") != std::string::npos && blocks == 1 && shares == 0,
              "told=" + told.substr(0, 80) + " blocks=" + std::to_string(blocks) + " shares=" + std::to_string(shares));
        check("LS14 no session closes: the login waits, and the next template serves both", parked.empty() &&
              again.find("\"job\"") != std::string::npos && first.find("\"job\"") != std::string::npos &&
              st.suspend_disconnects == 0 && st.suspend_edges == 0 && st.bans == 0,
              "parked=" + parked.substr(0, 60) + " again=" + again.substr(0, 60) + " first=" + first.substr(0, 60));
        ::close(c); ::close(c2);
        L14.stop();
    }

    // ── LS15: the late node's cause and its line ───────────────────────────
    {
        using S = c2pool::v37n::xmr::LaneSuspendState;
        S st;
        auto e1 = st.update(false, false, false, true);  // the node waits -> suspend
        auto e2 = st.update(false, false, false, true);  // still waits: no edge
        auto e3 = st.update(false, false, false);  // a pool with the new rules -> RESUME
        check("LS15 a late node closes the lane by a cause of its own, once, and the lane resumes when the wait ends",
              e1.suspend_edge && e1.added == S::kLate && e1.causes == S::kLate && e2.added == 0 && !e2.suspend_edge &&
              e3.resume_edge && e3.cleared == S::kLate && st.n_late == 1 && st.n_launch_over == 0 &&
              S::names(e1.causes) == "late",
              "n late/launch/resume=" + std::to_string(st.n_late) + "/" + std::to_string(st.n_launch_over) + "/" +
              std::to_string(st.n_resume));
        const std::string line = S::late_line(1803909900);  // 2027-03-01 14:05:00 UTC
        check("LS15 the owner's line: since when, what it waits for, and what to do",
              line == "Waiting since 2027-03-01 14:05 UTC, miners get no jobs: new pool rules were due, and the pool this node "
                      "found went on with the old ones. Work starts by itself when a pool with the new rules is found. If the "
                      "pool stays with the old rules, install the next program.",
              line);
        using c2pool::v37n::xmr::LaunchJobs;
        using c2pool::v37n::xmr::launch_jobs;
        bool one = true;
        for (const LaunchJobs was : {LaunchJobs::Stand, LaunchJobs::Withdrawn, LaunchJobs::Over})
            for (unsigned m = 0; m < 32; ++m)
                one = one && launch_jobs(was, m & 1, m & 2, m & 4, m & 8, m & 16, /*late=*/true) == LaunchJobs::Stand;
        S both;
        const auto o1 = both.update(false, false, true);         // the launch order is over
        const auto o2 = both.update(false, false, false, true);  // the node finds a pool with the old rules: late alone
        check("LS15 while a node waits as a late one the launch order says nothing: one cause, and the lane stays closed",
              one && o1.suspend_edge && !o2.suspend_edge && !o2.resume_edge && o2.added == S::kLate &&
              o2.cleared == S::kLaunchOver && S::names(o2.causes) == "late", "names=" + S::names(o2.causes));
        // the time of the wait, as the loop asks for it once per pass
        S w;
        const std::uint64_t t = 1803909900;
        const bool began = w.late_wait(true, 1, 2, t + 2) && w.late_since == t;
        const bool goes_on = !w.late_wait(true, 1, 3, t + 4) && w.late_since == t;
        const bool anew = w.late_wait(true, 9, 1, t + 11) && w.late_since == t + 10;  // another wait since the last pass
        const bool over = !w.late_wait(false, 0, 0, t + 12) && w.late_since == 0;
        const bool next = w.late_wait(true, 9, 4, t + 14) && w.late_since == t + 10;
        check("LS15 the time of the wait: taken when it begins, kept while it goes on",
              began && goes_on && over && next,
              "began/goes on/over/next=" + std::to_string(began) + "/" + std::to_string(goes_on) + "/" +
              std::to_string(over) + "/" + std::to_string(next));
        check("LS15 the time of the wait: a wait that ended and began again between two passes has its own", anew,
              "since=" + std::to_string(w.late_since));
    }
    // ── LS16, LS17: a program without the pool's new rules ─────────────────
    {
        using S = c2pool::v37n::xmr::LaneSuspendState;
        S st;
        auto e1 = st.update(false, false, false, false, true);  // the change is there -> suspend
        auto e2 = st.update(false, false, false, false, true);  // still: no edge
        auto e3 = st.update(false, false);                      // a chain without the vote -> RESUME
        check("LS16 a program without the pool's new rules closes the lane by a cause of its own, once, and the lane resumes when "
              "it falls",
              e1.suspend_edge && e1.added == S::kOutdated && e1.causes == S::kOutdated && e2.added == 0 && !e2.suspend_edge &&
              e3.resume_edge && e3.cleared == S::kOutdated && st.n_outdated == 1 && st.n_late == 0 &&
              S::names(e1.causes) == "outdated-program",
              "n outdated/late/resume=" + std::to_string(st.n_outdated) + "/" + std::to_string(st.n_late) + "/" +
              std::to_string(st.n_resume) + " names=" + S::names(e1.causes));
        const std::string words = S::door_words(S::kOutdated), broken = S::door_words(S::kBroken),
                          no_room = S::door_words(S::kNoRoom);
        std::string wrong;
        for (unsigned c = 0; c < 128; ++c)  // every set of the seven causes
            if (S::door_words(c) != ((c & S::kBroken) != 0                  ? broken
                                     : (c & (S::kHold | S::kOutdated)) != 0 ? words
                                     : (c & S::kNoRoom) != 0                ? no_room
                                                                            : std::string()))
                wrong += " " + S::names(c);
        check("LS16 the door has words for a hold and for a program without the new rules, for broken data before them, for too "
              "little room after them, and for no other cause",
              wrong.empty() && words == "This pool has new rules, and this node runs an old program: it gives no work until its "
                                        "owner updates it. Go to your next pool. The shares you found before the change still "
                                        "count",
              "wrong:" + (wrong.empty() ? std::string(" none") : wrong) + " words=" + words);
        const auto r1 = st.update(false, false, false, false, false, true);
        const auto r2 = st.update(false, false);
        const std::string room = S::door_words(S::kNoRoom);
        check("LS18 a node without room for the pool's chain closes the lane by a cause of its own and says so at the door; the "
              "lane resumes with the room, and the words for new rules go before",
              r1.suspend_edge && r1.causes == S::kNoRoom && st.n_no_room == 1 && r2.resume_edge && S::names(r1.causes) == "no-room" &&
              room == "This pool node has too little free disk to go on with the pool's chain: it gives no work until its owner "
                      "makes room. Go to your next pool" &&
              S::door_words(S::kNoRoom | S::kOutdated) == words,
              "names=" + S::names(r1.causes) + " words=" + room);
    }
    {
        using S = c2pool::v37n::xmr::LaneSuspendState;
        using Listener = c2pool::v37n::xmr::o2::StratumListener;
        StubTemplates t17; StubVerifier v17; CountingSink s17;
        c2pool::v37n::xmr::o2::StratumListenerOptions o17 = lo; o17.bind_port = 0;
        Listener L17(t17, v17, s17, o17);
        if (std::string e = L17.bind(); !e.empty()) { check("LS17 bind", false, e); return 1; }
        L17.notify_new_template(); L17.start();
        S st;
        const auto pass = [&](bool fuse, bool outdated) {  // as the serve loop's
            (void)st.update(false, fuse, false, false, outdated);
            (void)c2pool::v37n::xmr::apply_lane_gate(L17, st.suspended(), S::door_words(st.causes), [] { return true; });
        };
        const auto line = [](std::string s) { return s.substr(0, s.find('\n')); };
        const std::string words = S::door_words(S::kOutdated), told = line(Listener::word_line(words)),
                          refused = line(strat::StratumDialect::build_error(1, words));
        const int a = connect_to(L17.bound_port());
        send_line(a, kLogin);
        const std::string first = read_line(a, kEventLimitMs);
        pass(false, true);
        const std::string word = read_line(a, kEventLimitMs), end = read_line(a, kEventLimitMs);
        check("LS17 the suspend edge says the words to the session, then closes its connection",
              first.find("\"job\"") != std::string::npos && word == told && end == "<EOF>", "read=" + word + " then " + end);
        ::close(a);
        const int b = connect_to(L17.bound_port());
        send_line(b, kLogin);
        const std::string no = read_line(b, kEventLimitMs), gone = read_line(b, kEventLimitMs);
        const auto timed_out = L17.stats().login_timeouts;  // closed by the refusal itself, not by the time for a login
        check("LS17 a login while the words stand is refused with them and closed at once, not parked",
              no == refused && gone == "<EOF>" && timed_out == 0,
              "read=" + no + " then " + gone + " login timeouts=" + std::to_string(timed_out));
        ::close(b);
        pass(false, false);
        const int c = connect_to(L17.bound_port());
        send_line(c, kLogin);
        const std::string again = read_line(c, kEventLimitMs);
        check("LS17 the lane open again: a login gets a job", again.find("\"job\"") != std::string::npos, again.substr(0, 60));
        pass(true, false);
        const std::string silent = read_line(c, kEventLimitMs);
        ::close(c);
        const int d = connect_to(L17.bound_port());
        send_line(d, kLogin);
        const std::string parked = read_line(d, 800);
        check("LS17 another cause has no words: the session closes without one and a login parks", silent == "<EOF>" && parked.empty(),
              "read=" + silent.substr(0, 60) + " parked=" + parked.substr(0, 60));
        pass(true, true);
        const std::string late = read_line(d, kEventLimitMs), over = read_line(d, kEventLimitMs);
        check("LS17 the cause joins while the lane is closed: the parked login gets the words and its connection closes",
              late == refused && over == "<EOF>", "read=" + late + " then " + over);
        ::close(d);
        L17.stop();
    }
    // ── LS19: a node whose data is broken ──────────────────────────────────
    {
        using S = c2pool::v37n::xmr::LaneSuspendState;
        S st;
        const auto e1 = st.update(false, false, false, false, false, false, true);  // the pass that sees it -> suspend
        const auto e2 = st.update(false, false, false, false, false, false, true);  // still: no edge
        const auto e3 = st.update(false, false);                                    // its flag falls: the cause stays
        const auto e4 = st.update(true, false);                                     // a HOLD joins
        const auto e5 = st.update(false, false);                                    // ... and ends: the lane stays closed
        const auto e6 = st.update(false, false, false, false, false, true, true);   // too little room joins
        const auto e7 = st.update(false, false);                                    // ... room is made: still closed
        check("LS19 a node whose data is broken closes the lane by a cause of its own, once, at the pass that sees it, and "
              "nothing opens the lane again",
              e1.suspend_edge && e1.added == S::kBroken && e1.causes == S::kBroken && e2.added == 0 && !e2.suspend_edge &&
              e3.cleared == 0 && !e3.resume_edge && e3.causes == S::kBroken && e4.added == S::kHold && !e4.suspend_edge &&
              e5.cleared == S::kHold && !e5.resume_edge && e6.added == S::kNoRoom &&
              e6.causes == (S::kNoRoom | S::kBroken) && S::names(e6.causes) == "no-room+broken-data" &&
              e7.cleared == S::kNoRoom && e7.causes == S::kBroken && !e7.resume_edge && st.suspended() &&
              st.n_broken == 1 && st.n_no_room == 1 && st.n_outdated == 0 && st.n_resume == 0 &&
              S::names(e1.causes) == "broken-data",
              "n broken/outdated/resume=" + std::to_string(st.n_broken) + "/" + std::to_string(st.n_outdated) + "/" +
              std::to_string(st.n_resume) + " names=" + S::names(st.causes));
        const std::string words = S::door_words(S::kBroken), owner = S::broken_line();
        check("LS19 the words for the miners: the node has stopped and needs its owner",
              words == "This node has stopped: its data is broken, and it gives no work until its owner starts it again. Go to "
                       "your next pool",
              words);
        check("LS19 the owner's line: that the node has stopped, what to look at, and what to do",
              owner.find("THIS NODE HAS STOPPED") == 0 && owner.find("Look at the disk first") != std::string::npos &&
              owner.find("start it again") != std::string::npos && owner.find("A clean stop keeps the shares") != std::string::npos,
              owner);
    }
    {
        using S = c2pool::v37n::xmr::LaneSuspendState;
        using Listener = c2pool::v37n::xmr::o2::StratumListener;
        StubTemplates t19; StubVerifier v19; CountingSink s19;
        c2pool::v37n::xmr::o2::StratumListenerOptions o19 = lo; o19.bind_port = 0;
        Listener L19(t19, v19, s19, o19);
        if (std::string e = L19.bind(); !e.empty()) { check("LS19 bind", false, e); return 1; }
        L19.notify_new_template(); L19.start();
        S st;
        const auto pass = [&](bool broken) {  // as the serve loop's
            (void)st.update(false, false, false, false, false, false, broken);
            (void)c2pool::v37n::xmr::apply_lane_gate(L19, st.suspended(), S::door_words(st.causes), [] { return true; });
        };
        const auto line = [](std::string s) { return s.substr(0, s.find('\n')); };
        const std::string words = S::door_words(S::kBroken), told = line(Listener::word_line(words)),
                          refused = line(strat::StratumDialect::build_error(1, words));
        pass(false);
        const int a = connect_to(L19.bound_port());
        send_line(a, kLogin);
        const std::string first = read_line(a, kEventLimitMs);
        pass(true);
        const std::string word = read_line(a, kEventLimitMs), end = read_line(a, kEventLimitMs);
        ::close(a);
        const int b = connect_to(L19.bound_port());
        send_line(b, kLogin);
        const std::string no = read_line(b, kEventLimitMs), gone = read_line(b, kEventLimitMs);
        ::close(b);
        check("LS19 the pass that sees broken data: the session gets the words and its connection closes, a login is refused with "
              "them and closed",
              first.find("\"job\"") != std::string::npos && word == told && end == "<EOF>" && no == refused && gone == "<EOF>",
              "read=" + word + " then " + end + "; login=" + no + " then " + gone);
        pass(false);
        const int c = connect_to(L19.bound_port());
        send_line(c, kLogin);
        const std::string still = read_line(c, kEventLimitMs), closed = read_line(c, kEventLimitMs);
        ::close(c);
        check("LS19 the flag fell while the program runs: a login is refused as before", still == refused && closed == "<EOF>",
              "read=" + still + " then " + closed);
        L19.stop();
    }
    std::printf("== %s (%d/%d passed) ==\n", fails ? "FAIL" : "OK", n - fails, n);
    return fails ? 1 : 0;
}
